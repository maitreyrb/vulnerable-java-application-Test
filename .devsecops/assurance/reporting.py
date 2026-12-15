from __future__ import annotations

import html
import json
from typing import Any


def _cell(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


def render_report(
    target: str,
    findings: list[dict[str, Any]],
    coverage: list[dict[str, Any]],
    decision: dict[str, Any],
    risk: dict[str, Any],
    triage: dict[str, Any],
    ai_review: dict[str, Any] | None,
) -> str:
    finding_rows = "".join(
        "<tr>"
        + "".join(
            f"<td>{_cell(value)}</td>"
            for value in (
                item["severity"],
                item["tool"],
                item["category"],
                item["rule_id"],
                item["file"],
                item["line"],
                item["package"],
                item["fixed_version"],
            )
        )
        + "</tr>"
        for item in findings
    ) or '<tr><td colspan="8">No normalized findings. Check scan coverage before treating this as clean.</td></tr>'
    coverage_rows = "".join(
        f'<tr class="{_cell(item["status"])}"><td>{_cell(item["tool"])}</td><td>{_cell(item["status"])}</td>'
        f'<td>{_cell(item["findings"])}</td><td>{_cell(item["error"])}</td></tr>'
        for item in coverage
    )
    verdict = "ALLOW" if decision.get("allow") else "DENY"
    ai_section = ""
    if ai_review:
        ai_rows = "".join(
            f'<article><strong>{_cell(item["finding_id"])}</strong><p>{_cell(item["explanation"])}</p></article>'
            for item in ai_review.get("enrichments", [])
        )
        ai_section = f"<h2>Advisory Kimi review</h2>{ai_rows or '<p>No AI explanations were produced.</p>'}"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Local DevSecOps Assurance Report</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #172033; }}
table {{ border-collapse: collapse; width: 100%; margin-bottom: 2rem; }}
th, td {{ border: 1px solid #ccd3df; text-align: left; padding: .5rem; vertical-align: top; }}
th {{ background: #eef2f7; }}
.allow {{ color: #126534; font-weight: 700; }} .deny, .failed {{ color: #b42318; font-weight: 700; }}
.success {{ color: #126534; }} code {{ overflow-wrap: anywhere; }}
article {{ border-left: 3px solid #667085; padding-left: 1rem; }}
</style>
</head>
<body>
<h1>Local DevSecOps Assurance Report</h1>
<p><strong>Target:</strong> <code>{_cell(target)}</code></p>
<p><strong>Release decision:</strong> <span class="{verdict.lower()}">{verdict}</span></p>
<p>This is a local advisory release decision. Enforce equivalent checks in SCM/CI/CD before production.</p>
<h2>Required scan coverage</h2>
<table><thead><tr><th>Tool</th><th>Status</th><th>Findings</th><th>Error</th></tr></thead><tbody>{coverage_rows}</tbody></table>
<h2>Deterministic risk router</h2>
<p>Risk: <strong>{_cell(risk['risk'])}</strong>; protected categories: {_cell(', '.join(risk['protected_categories']))}; recommended reviewers: {_cell(', '.join(risk['recommended_reviewers']))}</p>
<h2>Findings</h2>
<p>{_cell(triage['total'])} findings. Counts by severity: {_cell(json.dumps(triage['by_severity']))}</p>
<table><thead><tr><th>Severity</th><th>Tool</th><th>Category</th><th>Rule</th><th>File</th><th>Line</th><th>Package</th><th>Fixed version</th></tr></thead><tbody>{finding_rows}</tbody></table>
{ai_section}
<h2>Policy violations</h2>
<pre>{_cell(json.dumps(decision.get('violations', []), indent=2))}</pre>
</body>
</html>
"""
