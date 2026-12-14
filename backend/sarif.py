"""
SARIF 2.1.0 export — findings that GitHub's Security tab understands.

The point: you scan a target, run

    myproxy scan --url https://target/ --format sarif -o myproxy.sarif

and upload the file (or commit it to .github/workflows). GitHub renders every
myproxy finding as a proper alert with severity mapping, no GitHub app, no
vendor account. Works equally for `GET /api/report.sarif` from the console.

Severity → SARIF level:
  High/Critical → error   Medium → warning   Low/Info → note
"""
import json
import os
import sqlite3

RULE_LEVEL = {"high": "error", "critical": "error", "medium": "warning",
              "low": "note", "info": "note"}

DRIVER_NAME = "myproxy"
DRIVER_URI = "https://github.com/rabeezamehmood83-ops/myproxy"
INFO_URI = ("https://docs.oasis-open.org/sarif/sarif/v2.1.0/"
            "cs01/sarif-v2.1.0-cs01.html")


def _rule_id(sev: str, title: str) -> str:
    import hashlib
    return "MPX" + hashlib.sha1(
        f"{(sev or '').lower()}|{(title or '').lower()}".encode()
    ).hexdigest()[:10].upper()


def build_sarif(findings: list) -> dict:
    """findings: [{severity,title,detail,url|host}] → SARIF 2.1.0 dict."""
    rules, results = [], []
    seen: dict[str, dict] = {}
    for f in findings:
        sev = (f.get("severity") or "Info").lower()
        title = f.get("title") or "Finding"
        rid = _rule_id(sev, title)
        if rid not in seen:
            rule = {
                "id": rid,
                "name": "".join(w.capitalize() for w in title.split())[:64]
                        or rid,
                "shortDescription": {"text": title},
                "helpUri": INFO_URI,
                "defaultConfiguration": {"level": RULE_LEVEL.get(sev, "note")},
                "properties": {"security-severity": _sanchor(sev)},
            }
            rules.append(rule)
            seen[rid] = rule
        host = f.get("host") or ""
        url = f.get("url") or host
        uri = None
        if url:
            uri = url if url.startswith(("http://", "https://"))\
                else f"https://{url}"
        loc = {"physicalLocation": {
            "artifactLocation": {"uri": uri or "unknown", "uriBaseId": "%SRCROOT%"}
            if uri else {"uri": "unknown"},
        }}
        results.append({
            "ruleId": rid,
            "level": RULE_LEVEL.get(sev, "note"),
            "message": {"text": (f.get("detail") or title)[:1500]},
            "locations": [loc],
            "properties": {"host": host, "toolSeverity": sev},
        })
    return {
        "$schema": ("https://json.schemastore.org/sarif-2.1.0.json"),
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": DRIVER_NAME,
                "informationUri": DRIVER_URI,
                "rules": rules,
            }},
            "results": results,
        }],
    }


def _sanchor(sev: str) -> str:
    """GitHub 'security-severity' anchors: 0.0-10.0 (CVSS-like)."""
    return {"critical": "9.5", "high": "8.0", "medium": "5.0",
            "low": "3.0", "info": "1.0"}.get(sev, "1.0")


def issues_from_db(db_path: str | None = None) -> list:
    """All findings (passive + active) with their request URL, for export."""
    from . import db as dbm
    conn = dbm.connect(db_path)
    rows = conn.execute(
        """SELECT i.severity, i.title, i.detail, h.url, h.host
           FROM issues i JOIN history h ON h.id = i.history_id
           ORDER BY i.severity, i.id""").fetchall()
    return [dict(r) for r in rows]


def sarif_from_db(db_path: str | None = None) -> str:
    return json.dumps(build_sarif(issues_from_db(db_path)), indent=2)


def write_sarif(path: str, findings: list) -> str:
    doc = json.dumps(build_sarif(findings), indent=2)
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return doc
