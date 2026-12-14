"""
Markdown report generation.

Burp's XML/HTML reporting is heavyweight and clunky. Ours is a one-click
Markdown file you can paste into Notion/GitHub/a pentest doc — grouped by
severity, with evidence and per-host roll-ups.
"""
import time

from . import db

SEV_ORDER = ["High", "Medium", "Low", "Info"]


def build_markdown() -> str:
    rows = db.connect().execute(
        """SELECT i.severity, i.title, i.detail, h.url, h.host
           FROM issues i JOIN history h ON h.id = i.history_id
           ORDER BY CASE i.severity WHEN 'High' THEN 0 WHEN 'Medium' THEN 1
                    WHEN 'Low' THEN 2 ELSE 3 END, i.title""").fetchall()

    counts = {s: 0 for s in SEV_ORDER}
    hosts: dict[str, set] = {}
    for r in rows:
        counts[r["severity"]] = counts.get(r["severity"], 0) + 1
        hosts.setdefault(r["host"], set()).add(r["severity"])

    lines = [
        "# MyProxy assessment report",
        f"_Generated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}_",
        "",
        "## Summary",
        "",
        "| Severity | Findings |",
        "|---|---|",
    ]
    for s in SEV_ORDER:
        lines.append(f"| {s} | {counts.get(s, 0)} |")
    lines += ["", f"**Total:** {len(rows)} findings across {len(hosts)} host(s).", ""]

    if hosts:
        lines += ["## Targets", ""]
        for h, sevs in sorted(hosts.items()):
            lines.append(f"- `{h}` — {', '.join(sorted(sevs))}")
        lines.append("")

    if not rows:
        lines += ["_No findings captured yet._"]
        return "\n".join(lines) + "\n"

    lines.append("## Findings")
    current = None
    for r in rows:
        if r["severity"] != current:
            current = r["severity"]
            lines += ["", f"### {current}", ""]
        lines += [f"#### {r['title']}", "",
                  f"- **URL:** {r['url']}",
                  f"- **Evidence:** `{r['detail']}`", ""]
    return "\n".join(lines) + "\n"


def build_html() -> str:
    """Self-contained HTML report.

    Every dynamic string is HTML-escaped (captured evidence may contain
    markup from the tested application) and the API serves it with a
    `sandbox` CSP so nothing in it can execute script even if escaping
    were ever bypassed.
    """
    import html as _h
    rows = db.connect().execute(
        """SELECT i.severity, i.title, i.detail, h.url, h.host, h.id AS hid
           FROM issues i JOIN history h ON h.id = i.history_id
           ORDER BY CASE i.severity WHEN 'High' THEN 0 WHEN 'Medium' THEN 1
                    WHEN 'Low' THEN 2 ELSE 3 END, i.title""").fetchall()

    counts = {s: 0 for s in SEV_ORDER}
    hosts: dict[str, set] = {}
    for r in rows:
        counts[r["severity"]] = counts.get(r["severity"], 0) + 1
        hosts.setdefault(r["host"], set()).add(r["severity"])
    e = _h.escape

    cards = "".join(
        f'<div class="f {e(r["severity"])}"><div class="ft">'
        f'<span class="pill">{e(r["severity"])}</span> {e(r["title"])}</div>'
        f'<div class="fu">{e(r["url"])}</div>'
        f'<pre class="fd">{e(r["detail"])}</pre></div>'
        for r in rows) or '<p class="empty">No findings captured yet.</p>'

    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>MyProxy assessment report</title><style>
body{{font:14px/1.55 -apple-system,Segoe UI,Roboto,sans-serif;color:#16202e;
max-width:860px;margin:32px auto;padding:0 20px}}
h1{{font-size:24px;margin-bottom:2px}} .sub{{color:#61708a;font-size:13px}}
table{{border-collapse:collapse;margin:18px 0}} td,th{{border:1px solid #d8e0ec;
padding:6px 14px;text-align:left;font-size:13px}}
.pill{{display:inline-block;padding:1px 10px;border-radius:10px;font-size:11px;
font-weight:700;color:#fff;background:#61708a}}
.High .pill{{background:#d64545}} .Medium .pill{{background:#e08a2e}}
.Low .pill{{background:#caa53d}} .Info .pill{{background:#3d7bd6}}
.f{{border:1px solid #d8e0ec;border-left-width:4px;border-radius:8px;
padding:12px 16px;margin:10px 0}}
.High{{border-left-color:#d64545}} .Medium{{border-left-color:#e08a2e}}
.Low{{border-left-color:#caa53d}} .Info{{border-left-color:#3d7bd6}}
.ft{{font-weight:600}} .fu{{color:#3d7bd6;font-size:12px;word-break:break-all}}
.fd{{background:#f4f7fb;border-radius:6px;padding:8px 10px;font-size:12px;
white-space:pre-wrap;word-break:break-all}}
.empty{{color:#61708a}}
</style></head><body>
<h1>MyProxy assessment report</h1>
<div class="sub">Generated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}
 · {len(rows)} finding(s) across {len(hosts)} host(s) · authorized testing only</div>
<table><tr><th>Severity</th><th>Findings</th></tr>
{''.join(f'<tr><td>{s}</td><td>{counts[s]}</td></tr>' for s in SEV_ORDER)}</table>
<h2>Targets</h2>
{''.join(f'<div>· <b>{e(h)}</b> — {e(", ".join(sorted(sevs)))}</div>'
         for h, sevs in sorted(hosts.items())) or '<p class="empty">None yet.</p>'}
<h2>Findings</h2>
{cards}
</body></html>"""
