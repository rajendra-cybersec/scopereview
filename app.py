from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
import os
import sqlite3
from typing import Literal
from xml.etree.ElementTree import ParseError
from xml.sax.saxutils import escape

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from evidence import SEVERITIES, parse

LIMIT = 2 * 1024 * 1024


@contextmanager
def database():
    dsn = os.environ.get("DATABASE_URL")
    if dsn:
        import psycopg
        connection = psycopg.connect(dsn)
    else:
        connection = sqlite3.connect(os.environ.get("SQLITE_PATH", "scope-review.sqlite3"))
    try:
        with connection:
            yield connection, "%s" if dsn else "?"
    finally:
        connection.close()


@asynccontextmanager
async def lifespan(app):
    with database() as (db, _):
        db.execute("""CREATE TABLE IF NOT EXISTS imports (
            digest TEXT PRIMARY KEY, kind TEXT NOT NULL, imported TEXT NOT NULL, payload TEXT NOT NULL
        )""")
    yield


app = FastAPI(title="ScopeReview", lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"])


@app.post("/api/import/{kind}")
async def import_evidence(kind: Literal["inventory", "nmap", "nuclei", "headers", "tls"], request: Request):
    if request.headers.get("x-scope-review") != "import":
        raise HTTPException(403, "Missing import request header.")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > LIMIT:
            raise HTTPException(413, "Evidence exceeds 2 MiB.")
        raw.extend(chunk)
    try:
        data = parse(kind, raw)
    except (ValueError, ParseError, KeyError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
        raise HTTPException(422, f"Invalid {kind} evidence. {str(exc)[:200]}") from exc
    if not data["assets"]:
        raise HTTPException(422, "No assets found in the submitted evidence.")
    digest = sha256(kind.encode() + b"\0" + raw).hexdigest()
    with database() as (db, mark):
        placeholders = ", ".join([mark] * 4)
        cursor = db.execute(f"INSERT INTO imports VALUES ({placeholders}) ON CONFLICT (digest) DO NOTHING",
                            (digest, kind, datetime.now(timezone.utc).isoformat(), json.dumps(data)))
        inserted = cursor.rowcount == 1
    return {"inserted": inserted, "assets": len(data["assets"]), "findings": len(data["findings"])}


@app.get("/api/assessment")
def assessment():
    assets, services, findings, imports = set(), {}, {}, []
    with database() as (db, _):
        entries = db.execute("SELECT kind, imported, payload FROM imports ORDER BY imported, digest").fetchall()
    for kind, imported, payload in entries:
        data = json.loads(payload)
        assets.update(data["assets"])
        for item in data["services"]:
            services[(item["asset"], item["protocol"], item["port"])] = item
        for item in data["findings"]:
            findings[(item["asset"], item["template"], item["title"])] = {**item, "source": kind, "imported": imported}
        imports.append(dict(kind=kind, imported=imported))
    ranked = sorted(findings.values(), key=lambda item: (
        SEVERITIES.index(item["severity"]), item["score"] is None, -(item["score"] or 0), item["asset"], item["title"]
    ))
    return dict(assets=sorted(assets), services=list(services.values()), findings=ranked, imports=imports)


@app.get("/api/report.pdf")
def report():
    data = assessment()
    output = BytesIO()
    styles = getSampleStyleSheet()
    styles["Title"].textColor = colors.HexColor("#123245")
    blocks = []

    def add(content, style="BodyText"):
        blocks.append(Paragraph(escape(content), styles[style]))

    add("ScopeReview | Web Security Assessment", "Title")
    add(f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}")
    add("Executive summary", "Heading2")
    add(f"{len(data['assets'])} assets, {len(data['services'])} recorded services, "
        f"{len(data['findings'])} findings across {len(data['imports'])} evidence imports.")
    add(" | ".join(f"{name.title()} {sum(item['severity'] == name for item in data['findings'])}"
                   for name in SEVERITIES))
    add("This report summarizes imported evidence. Validate each observation before remediation. "
        "A clean report only reflects the evidence reviewed.")
    add("Scope", "Heading2")
    for host in data["assets"]:
        add(host)
    if data["services"]:
        add("Recorded services", "Heading2")
        for item in data["services"]:
            service = " ".join(value for value in (item["name"], item["version"]) if value)
            add(f"{item['asset']} | {item['protocol']}/{item['port']} | {service or 'unknown service'}")
    add("Technical findings and remediation", "Heading2")
    if not data["findings"]:
        add("No findings recorded.")
    for index, item in enumerate(data["findings"], 1):
        add(f"{index}. {item['title']}", "Heading3")
        score = item["score"] if item["score"] is not None else "unscored"
        add(f"{item['severity'].upper()} | CVSS {score} | {item['asset']} | {item['source']}")
        if item["owasp"] or item["vector"]:
            add(" | ".join(value for value in (item["owasp"], item["vector"]) if value))
        add(f"Evidence — {item['evidence']}")
        add(f"Remediation — {item['remediation']}")
        blocks.append(Spacer(1, 6))

    def footer(canvas, document):
        canvas.setFont("Helvetica", 9)
        canvas.drawString(54, 35, "ScopeReview | Assessment report")
        canvas.drawRightString(document.pagesize[0] - 54, 35, str(document.page))

    SimpleDocTemplate(output, title="ScopeReview Web Security Assessment", leftMargin=54, rightMargin=54
                      ).build(blocks, onFirstPage=footer, onLaterPages=footer)
    return Response(output.getvalue(), media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="scope-review.pdf"'})


if os.path.isdir("web/dist"):
    app.mount("/", StaticFiles(directory="web/dist", html=True), name="dashboard")
