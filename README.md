# ScopeReview

A local web security assessment workbench for reviewing supplied evidence. It imports asset inventories, Nmap XML, Nuclei JSONL and offline HTTP/TLS observations. A React dashboard shows assets, services, findings and import history. FastAPI generates the PDF from the same ranked findings.

## Run

From the extracted ScopeReview directory, run:

```bash
docker compose up --build
```

Open http://127.0.0.1:8000. Import the five files in `samples/` using the matching formats, then download the report. The samples are synthetic.

The Compose app uses PostgreSQL with a named volume. This single-user project binds to loopback and has no account system. Use it locally and keep assessment evidence and reports private.

## Evidence formats

| Format | Input |
| --- | --- |
| Inventory | One hostname, IP address, or URL per line |
| Nmap | XML export with open-port and service records |
| Nuclei | JSONL export with a template ID, host and info object per line |
| HTTP headers | JSON array with `url`, `headers` (string values) and optional boolean `html_document` |
| TLS | JSON array with an HTTPS `url`, `protocols` (e.g. TLSv1.1, TLSv1.2) and optional boolean `certificate_valid` |

Imports are atomic. Identical uploads for the same format are deduplicated. The dashboard groups findings by host, template and title, keeping the latest imported observation. Re-imports add evidence and do not imply older findings are resolved. This app keeps one cumulative assessment. For a separate assessment, use a fresh Compose project name and a different local port.

The app checks HSTS presence and a positive max-age, CSP presence and framing protection on responses marked as HTML, reported legacy TLS versions, and failed certificate validation. These checks map to OWASP Top 10 2021 A05 and A02. Nuclei entries retain their reported template ID, severity and optional CVSS data. CVSS scores are taken from evidence and ranked using CVSS 3.x-style severity thresholds. Unscored findings retain a qualitative severity. Reported scores and vectors still need analyst verification. Assets are grouped at hostname level and raw request/response bodies are excluded.

## Backend development

With Python dependencies installed, run `uvicorn app:app --reload` for the API. Without `DATABASE_URL`, it uses SQLite. To enable the dashboard outside Docker, run `npm install` and `npm run build` inside `web/` before starting FastAPI.

For a direct upload to the running local API:

```bash
curl -X POST -H 'X-Scope-Review: import' \
  --data-binary @samples/headers.json http://127.0.0.1:8000/api/import/headers
```
