import re, sys, html
src, out, title = sys.argv[1:4]
lines = open(src, encoding="utf-8").read().split("\n")
def inline(t):
    t = html.escape(t, quote=False)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<![*\w])\*([^*]+)\*(?!\w)", r"<em>\1</em>", t)
    t = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r'<a href="\2">\1</a>', t)
    return t
body, i = [], 0
def sev(cell):
    c = cell.strip().lower()
    return {"critical":"sev-c","high":"sev-h","medium":"sev-m"}.get(c)
while i < len(lines):
    l = lines[i]
    if not l.strip(): i += 1; continue
    if l.startswith("# "): body.append(f"<h1>{inline(l[2:])}</h1>")
    elif l.startswith("## "): body.append(f"<h2>{inline(l[3:])}</h2>")
    elif l.startswith("> "):
        body.append(f'<blockquote>{inline(l[2:])}</blockquote>')
    elif l.startswith("|"):
        rows = []
        while i < len(lines) and lines[i].startswith("|"):
            rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")]); i += 1
        hdr, data = rows[0], [r for r in rows[2:]]
        t = "<table><thead><tr>" + "".join(f"<th>{inline(c)}</th>" for c in hdr) + "</tr></thead><tbody>"
        for r in data:
            cls = sev(r[0]) or ""
            t += f'<tr class="{cls}">' + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>"
        body.append(t + "</tbody></table>"); continue
    elif l.startswith("- "):
        items = []
        while i < len(lines) and (lines[i].startswith("- ") or lines[i].startswith("  - ")):
            if lines[i].startswith("  - "):
                sub = []
                while i < len(lines) and lines[i].startswith("  - "):
                    sub.append(f"<li>{inline(lines[i][4:])}</li>"); i += 1
                items[-1] = items[-1][:-5] + "<ul>" + "".join(sub) + "</ul></li>"
            else:
                items.append(f"<li>{inline(lines[i][2:])}</li>"); i += 1
        body.append("<ul>" + "".join(items) + "</ul>"); continue
    elif l.startswith("(") and l.endswith(")"):
        body.append(f'<p class="note">{inline(l)}</p>')
    else:
        body.append(f"<p>{inline(l)}</p>")
    i += 1
css = """
:root{--bg:#fff;--fg:#1f2430;--muted:#5b6475;--line:#e3e6ec;--accent:#2f5bea;--card:#f7f8fb}
*{box-sizing:border-box}body{font:15px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:var(--fg);background:var(--bg);max-width:860px;margin:40px auto;padding:0 24px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
blockquote{margin:16px 0;padding:14px 18px;background:var(--card);border-left:4px solid var(--accent);border-radius:4px}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:14px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--card);font-weight:600}code{background:var(--card);padding:1px 5px;border-radius:3px;font-size:13px}
ul{padding-left:22px}li{margin:4px 0}.note{color:var(--muted);font-size:13px}
tr.sev-c td:first-child{color:#b42318;font-weight:600}tr.sev-h td:first-child{color:#c4320a;font-weight:600}tr.sev-m td:first-child{color:#9a6700;font-weight:600}
a{color:var(--accent)}@media print{body{margin:0;max-width:none}}
"""
open(out, "w", encoding="utf-8").write(f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title><style>{css}</style></head><body>{"".join(body)}</body></html>')
