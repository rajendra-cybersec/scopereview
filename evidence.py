"""Normalize existing evidence without contacting any asset."""
import ipaddress
import json
import math
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")


def asset(value):
    value = value.strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    host = urlsplit(value if "://" in value else "//" + value).hostname
    if not host:
        raise ValueError("An asset needs a hostname or IP address.")
    host = host.rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        if ":" in host or len(host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        ):
            raise ValueError("Invalid hostname.") from None
        return host


def finding(host, title, severity, evidence, remediation, category="", score=None, vector="", template=""):
    if score is not None:
        score = float(score)
        if not math.isfinite(score) or not 0 <= score <= 10:
            raise ValueError("CVSS score must be between 0 and 10.")
        severity = next(label for threshold, label in (
            (9, "critical"), (7, "high"), (4, "medium"), (0.1, "low"), (0, "info")
        ) if score >= threshold)
    return dict(asset=host, title=str(title)[:300],
                severity=severity if severity in SEVERITIES else "unknown",
                evidence=str(evidence)[:500], remediation=str(remediation)[:1000],
                owasp=category, score=score, vector=str(vector or "")[:200], template=str(template)[:200])


def parse(kind, raw):
    source = raw.decode("utf-8-sig")
    assets, services, findings = set(), [], []
    if kind == "inventory":
        assets.update(asset(line) for line in source.splitlines() if line.strip())
    elif kind == "nmap":
        if re.search(r"<!ENTITY|<!DOCTYPE\s+[^>]*[\[\"']", source, re.I):
            raise ValueError("XML entity declarations and external DTDs are unsupported.")
        root = ET.fromstring(source)
        if root.tag != "nmaprun":
            raise ValueError("Expected an Nmap XML report.")
        for item in root.findall("host"):
            addresses = [asset(n.attrib["addr"]) for n in item.findall("address")
                         if n.get("addrtype") in ("ipv4", "ipv6")]
            names = [asset(n.attrib["name"]) for n in item.findall("hostnames/hostname")]
            assets.update(names + addresses)
            identity = next(iter(names + addresses), None)
            if identity is None:
                continue
            for port in item.findall("ports/port"):
                state, service = port.find("state"), port.find("service")
                if state is not None and state.get("state") == "open":
                    details = service.attrib if service is not None else {}
                    number = int(port.attrib["portid"])
                    if not 0 <= number <= 65535:
                        raise ValueError("Invalid port number.")
                    services.append(dict(asset=identity, addresses=addresses, port=number,
                                         protocol=port.get("protocol", ""), name=details.get("name", ""),
                                         version=" ".join(details.get(k, "") for k in ("product", "version")).strip()))
    elif kind == "nuclei":
        for number, line in enumerate(source.splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                info = row["info"]
                extra = info.get("classification") or {}
                endpoint = row.get("matched-at") or row["host"]
                host = asset(row.get("host") or endpoint)
                assets.add(host)
                # Keep scope metadata and omit raw HTTP transcripts, queries, and credentials.
                findings.append(finding(host, info["name"], info.get("severity", "unknown"),
                                        f"Reported by template {row['template-id']} on {host}",
                                        info.get("remediation") or "Verify the imported finding and review the affected component's guidance.",
                                        score=extra.get("cvss-score"), vector=extra.get("cvss-metrics"),
                                        template=row["template-id"]))
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                raise ValueError(f"Invalid Nuclei record on line {number}.") from exc
    elif kind in ("headers", "tls"):
        rows = json.loads(source)
        if not isinstance(rows, list):
            raise ValueError("Expected a JSON array of observations.")
        for row in rows:
            url = urlsplit(row["url"])
            if url.scheme not in ("http", "https"):
                raise ValueError("Use an absolute HTTP or HTTPS URL.")
            host = asset(row["url"])
            assets.add(host)
            if kind == "headers":
                headers = {key.lower(): value for key, value in row["headers"].items()}
                csp = headers.get("content-security-policy", "").lower()
                checks = [
                    (url.scheme == "https" and not re.search(r"(?:^|;)\s*max-age\s*=\s*[1-9]\d*\s*(?:;|$)",
                         headers.get("strict-transport-security", ""), re.I),
                     "HSTS missing or disabled", "Configure an appropriate HSTS max-age on HTTPS responses."),
                    (not csp.strip() and row.get("html_document") is True,
                     "Content Security Policy missing", "Define a CSP for the document and test it before enforcement."),
                    (row.get("html_document") is True and not re.search(r"(?:^|;)\s*frame-ancestors\s+\S", csp)
                     and headers.get("x-frame-options", "").strip().upper() not in ("DENY", "SAMEORIGIN"),
                     "Framing protection missing", "Specify permitted framing origins with CSP frame-ancestors."),
                ]
                for triggered, title, fix in checks:
                    if triggered:
                        findings.append(finding(host, title, "low", f"Observed on {host}", fix,
                                                "OWASP Top 10 2021 A05"))
            else:
                if url.scheme != "https" or not isinstance(row["protocols"], list):
                    raise ValueError("TLS observations require HTTPS and a protocol array.")
                old = sorted({"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"} & set(row["protocols"]))
                if old:
                    findings.append(finding(host, "Legacy TLS protocols reported", "medium", ", ".join(old),
                                            "Disable obsolete protocol versions after checking client compatibility.",
                                            "OWASP Top 10 2021 A02"))
                if row.get("certificate_valid") is False:
                    findings.append(finding(host, "Certificate validation failed", "medium",
                                            "Supplied observation reports failed certificate validation.",
                                            "Verify the certificate chain, hostname and validity period.",
                                            "OWASP Top 10 2021 A02"))
    if len(assets) + len(services) + len(findings) > 5000:
        raise ValueError("An import can contain at most 5,000 normalized records.")
    return dict(assets=sorted(assets), services=services, findings=findings)
