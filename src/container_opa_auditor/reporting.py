from __future__ import annotations

import html
import json
from pathlib import Path

from .models import Assessment


def write_json(report: Assessment, path: Path) -> None:
    path.write_text(json.dumps(report.as_dict(), indent=2) + "\n", encoding="utf-8")


def write_html(report: Assessment, path: Path) -> None:
    data = report.as_dict()
    rows = "\n".join(
        "<tr>"
        f"<td><span class='sev {html.escape(f['severity'].lower())}'>{html.escape(f['severity'])}</span></td>"
        f"<td><strong>{html.escape(f['id'])}</strong><small>{html.escape(f['package'])}</small></td>"
        f"<td>{html.escape(f['container'])}<small>{html.escape(f['image'])}</small></td>"
        f"<td>{html.escape(f['installed_version'])}</td>"
        f"<td>{html.escape(', '.join(f['fixed_versions']) or 'No fix published')}</td>"
        f"<td><strong>{f['risk']:.2f}</strong></td>"
        f"<td>{'Yes' if f['kev'] else 'No'}</td></tr>"
        for f in data["findings"]
    ) or "<tr><td colspan='7'>No vulnerabilities found.</td></tr>"
    cards = "".join(
        f"<article><span>{html.escape(label)}</span><strong>{html.escape(str(value))}</strong></article>"
        for label, value in [
            ("Decision", data["summary"]["decision"]),
            ("Grade", data["summary"]["grade"]),
            ("Containers", data["summary"]["container_count"]),
            ("Findings", data["summary"]["finding_count"]),
            ("Critical", data["summary"]["critical"]),
            ("Known exploited", data["summary"]["kev"]),
        ]
    )
    narrative = html.escape(data["narrative"] or "AI narrative was not requested.")
    payload = (
        json.dumps(data, separators=(",", ":"))
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    document = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Container OPA Auditor</title>
<style>
:root{{--ink:#eaf2ff;--muted:#93a4bd;--panel:#111b2e;--line:#263650;--cyan:#44d7e8;--red:#ff6374}}
*{{box-sizing:border-box}}body{{margin:0;background:#07101f;color:var(--ink);font:15px Inter,system-ui,sans-serif}}
header,main{{max-width:1280px;margin:auto;padding:32px}}header{{border-bottom:1px solid var(--line)}}
h1{{margin:0;font-size:34px}}h1 em{{color:var(--cyan);font-style:normal}}p,small{{color:var(--muted)}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin:24px 0}}
article,.narrative,.table{{background:var(--panel);border:1px solid var(--line);border-radius:14px}}
article{{padding:18px}}article span,article strong{{display:block}}article strong{{font-size:28px;margin-top:8px}}
.narrative{{padding:22px;white-space:pre-line}}input{{width:100%;padding:13px;margin:20px 0;background:#0b1527;
color:white;border:1px solid var(--line);border-radius:9px}}.table{{overflow:auto}}table{{border-collapse:collapse;width:100%}}
th,td{{padding:13px;text-align:left;border-bottom:1px solid var(--line)}}th{{color:var(--cyan)}}td small{{display:block}}
.sev{{font-weight:700}}.critical{{color:#ff6374}}.high{{color:#ffad5c}}.medium{{color:#ffe16b}}
</style></head><body><header><h1>CONTAINER <em>OPA</em> AUDITOR</h1>
<p>Generated {html.escape(data['generated_at'])} · deterministic security evidence with optional local AI narration</p></header>
<main><section class="cards">{cards}</section><section class="narrative"><h2>Executive assessment</h2>{narrative}</section>
<input id="filter" placeholder="Filter by CVE, package, container, image, severity, or version…">
<section class="table"><table id="findings"><thead><tr><th>Severity</th><th>Vulnerability</th><th>Workload</th>
<th>Installed</th><th>Fixed version</th><th>Risk</th><th>KEV</th></tr></thead><tbody>{rows}</tbody></table></section>
<script type="application/json" id="assessment">{payload}</script><script>
const q=document.querySelector('#filter');q.addEventListener('input',()=>{{for(const r of document.querySelectorAll('tbody tr'))
r.hidden=!r.innerText.toLowerCase().includes(q.value.toLowerCase())}});
</script></main></body></html>"""
    path.write_text(document, encoding="utf-8")
