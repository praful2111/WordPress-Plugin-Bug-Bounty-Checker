#!/usr/bin/env python3
"""
Self-contained HTML report generator.
No CDN dependencies - all CSS/JS inline.
"""

import os
import json
import html as html_module

SEVERITY_COLOR = {
    'CRITICAL': '#dc2626',
    'HIGH': '#ea580c',
    'MEDIUM': '#d97706',
    'LOW': '#2563eb',
    'INFO': '#6b7280',
}

SEVERITY_BG = {
    'CRITICAL': '#fef2f2',
    'HIGH': '#fff7ed',
    'MEDIUM': '#fffbeb',
    'LOW': '#eff6ff',
    'INFO': '#f9fafb',
}

RISK_COLOR = {
    'CRITICAL': '#dc2626',
    'HIGH': '#ea580c',
    'MEDIUM': '#d97706',
    'LOW': '#2563eb',
    'CLEAN': '#16a34a',
}


def esc(s) -> str:
    return html_module.escape(str(s or ''))


def severity_badge(sev: str) -> str:
    color = SEVERITY_COLOR.get(sev, '#6b7280')
    return f'<span style="background:{color};color:white;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:bold">{esc(sev)}</span>'


def build_pie_svg(by_severity: dict) -> str:
    """Build a simple bar chart as SVG showing severity distribution."""
    sevs = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
    counts = [by_severity.get(s, 0) for s in sevs]
    total = sum(counts) or 1
    colors = [SEVERITY_COLOR[s] for s in sevs]

    bars = ''
    x = 20
    bar_width = 60
    gap = 15
    max_h = 120
    max_val = max(counts) or 1

    for i, (sev, count, color) in enumerate(zip(sevs, counts, colors)):
        h = int((count / max_val) * max_h) if count > 0 else 2
        y = 20 + (max_h - h)
        bx = x + i * (bar_width + gap)
        bars += f'<rect x="{bx}" y="{y}" width="{bar_width}" height="{h}" fill="{color}" rx="4"/>'
        bars += f'<text x="{bx + bar_width//2}" y="{y - 5}" text-anchor="middle" font-size="14" font-weight="bold" fill="{color}">{count}</text>'
        bars += f'<text x="{bx + bar_width//2}" y="{20 + max_h + 18}" text-anchor="middle" font-size="11" fill="#555">{sev[:4]}</text>'

    width = 20 + len(sevs) * (bar_width + gap) + 20
    return f'<svg width="{width}" height="{20 + max_h + 35}" xmlns="http://www.w3.org/2000/svg">{bars}</svg>'


def generate_html_report(report_data: dict, output_dir: str) -> str:
    meta = report_data['meta']
    summary = report_data['summary']
    findings = report_data['findings']
    tool_coverage = report_data.get('tool_coverage', {})
    metadata = report_data.get('metadata', {})

    plugin_name = meta.get('plugin_name') or meta.get('plugin_slug', 'Unknown Plugin')
    risk_label = summary.get('risk_label', 'UNKNOWN')
    risk_score = summary.get('risk_score', 0)
    risk_color = RISK_COLOR.get(risk_label, '#6b7280')
    pie_svg = build_pie_svg(summary.get('by_severity', {}))

    # Build findings HTML
    findings_html = ''
    for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
        sev_findings = [f for f in findings if f['severity'] == sev]
        if not sev_findings:
            continue
        bg = SEVERITY_BG.get(sev, '#f9fafb')
        border = SEVERITY_COLOR.get(sev, '#6b7280')
        findings_html += f'<h3 style="margin-top:32px;color:{border}">{sev} ({len(sev_findings)})</h3>'
        for f in sev_findings:
            det_by = ', '.join(f.get('detected_by', []))
            snippet_html = ''
            if f.get('code_snippet'):
                snippet_html = f'<pre style="background:#1e1e1e;color:#d4d4d4;padding:12px;border-radius:6px;overflow-x:auto;font-size:13px;margin:10px 0">{esc(f["code_snippet"])}</pre>'
            cvss_html = ''
            if f.get('cvss_score', 0) > 0:
                cvss_html = f'<span style="background:#7c3aed;color:white;padding:2px 6px;border-radius:4px;font-size:11px;margin-left:6px">CVSS {f["cvss_score"]}</span>'
            cwe_html = ''
            if f.get('cwe'):
                cwe_html = f'<span style="background:#374151;color:#d1d5db;padding:2px 6px;border-radius:4px;font-size:11px;margin-left:6px">{esc(f["cwe"])}</span>'
            findings_html += f'''
<div style="border:1px solid {border};border-left:5px solid {border};background:{bg};border-radius:8px;padding:16px;margin:12px 0">
  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
    <strong style="font-size:14px;color:#111">[{esc(f["id"])}] {esc(f["title"])}</strong>
    {severity_badge(sev)}{cvss_html}{cwe_html}
  </div>
  <div style="margin-top:8px;font-size:13px;color:#555">
    <code style="background:#f3f4f6;padding:2px 6px;border-radius:3px">{esc(f["file"])}:{f["line"]}</code>
    &nbsp;|&nbsp; Category: <strong>{esc(f["category"])}</strong>
    &nbsp;|&nbsp; Confidence: {esc(f.get("confidence",""))}
    &nbsp;|&nbsp; Detected by: <em>{esc(det_by)}</em>
  </div>
  {snippet_html}
  <div style="margin-top:8px;padding:10px;background:rgba(255,255,255,0.6);border-radius:4px;font-size:13px">
    <strong>Remediation:</strong> {esc(f.get("remediation",""))}
  </div>
</div>'''

    # Category table
    by_cat = summary.get('by_category', {})
    cat_rows = ''
    for cat, count in sorted(by_cat.items(), key=lambda x: -x[1]):
        cat_rows += f'<tr><td>{esc(cat.replace("_"," ").title())}</td><td>{count}</td></tr>'

    # Tool coverage table
    tool_rows = ''
    for tool, info in tool_coverage.items():
        status_html = '<span style="color:green">✓ OK</span>' if info.get('status') == 'ok' else f'<span style="color:red">✗ {esc(info.get("error",""))}</span>'
        tool_rows += f'<tr><td><code>{esc(tool)}</code></td><td>{status_html}</td><td>{info.get("findings_count",0)}</td><td>{info.get("duration_s",0)}s</td></tr>'

    # Metadata warnings
    meta_warnings = ''
    suspicious = metadata.get('suspicious_files', [])
    bundled = metadata.get('bundled_libraries', [])
    if suspicious:
        items = ''.join(f'<li><code>{esc(s["file"])}</code> ({esc(s["extension"])})</li>' for s in suspicious[:20])
        meta_warnings += f'<div style="background:#fef3c7;border:1px solid #f59e0b;border-radius:6px;padding:12px;margin:8px 0"><strong>⚠ Suspicious file types ({len(suspicious)}):</strong><ul>{items}</ul></div>'
    if bundled:
        items = ''.join(f'<li>{esc(lib["library"])} v{esc(lib["bundled_version"])} — {esc(lib["note"])}</li>' for lib in bundled)
        meta_warnings += f'<div style="background:#eff6ff;border:1px solid #3b82f6;border-radius:6px;padding:12px;margin:8px 0"><strong>📦 Bundled Libraries:</strong><ul>{items}</ul></div>'

    html = f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Report: {esc(plugin_name)}</title>
<style>
* {{ box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin:0; background:#f8fafc; color:#1e293b; }}
.header {{ background:linear-gradient(135deg,#1e293b,#334155); color:white; padding:32px 40px; }}
.header h1 {{ margin:0 0 8px; font-size:26px; }}
.header p {{ margin:4px 0; opacity:0.8; font-size:14px; }}
.risk-badge {{ display:inline-block; background:{risk_color}; color:white; padding:6px 18px; border-radius:20px; font-size:18px; font-weight:bold; margin-top:12px; }}
.container {{ max-width:1200px; margin:0 auto; padding:24px 32px; }}
.card {{ background:white; border-radius:10px; box-shadow:0 1px 3px rgba(0,0,0,0.1); padding:24px; margin:20px 0; }}
.card h2 {{ margin-top:0; font-size:18px; border-bottom:2px solid #e2e8f0; padding-bottom:10px; }}
table {{ width:100%; border-collapse:collapse; font-size:14px; }}
th {{ background:#f1f5f9; padding:10px 12px; text-align:left; }}
td {{ padding:9px 12px; border-bottom:1px solid #f1f5f9; }}
.stats-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:16px; margin-top:16px; }}
.stat-box {{ background:#f8fafc; border-radius:8px; padding:16px; text-align:center; }}
.stat-number {{ font-size:28px; font-weight:bold; }}
.stat-label {{ font-size:12px; color:#64748b; margin-top:4px; }}
.filter-bar {{ margin:16px 0; display:flex; gap:8px; flex-wrap:wrap; }}
.filter-btn {{ padding:6px 14px; border:1px solid #cbd5e1; border-radius:20px; cursor:pointer; font-size:13px; background:white; }}
.filter-btn.active {{ background:#1e293b; color:white; border-color:#1e293b; }}
</style>
</head>
<body>
<div class="header">
  <h1>WordPress Plugin Security Report</h1>
  <p><strong>{esc(plugin_name)}</strong> v{esc(str(meta.get("plugin_version","")))} — {esc(str(meta.get("plugin_author","")))} — {esc(str(meta.get("active_installs","")))} active installs</p>
  <p>Scan date: {esc(str(meta.get("scan_date","")))} | PHP files: {meta.get("total_php_files",0)} | LOC: {meta.get("total_lines_of_code",0):,}</p>
  <div class="risk-badge">Risk: {esc(risk_label)} ({risk_score}/10)</div>
</div>
<div class="container">
  <div class="card">
    <h2>Executive Summary</h2>
    <div class="stats-grid">
      <div class="stat-box"><div class="stat-number" style="color:#dc2626">{summary.get("by_severity",{}).get("CRITICAL",0)}</div><div class="stat-label">CRITICAL</div></div>
      <div class="stat-box"><div class="stat-number" style="color:#ea580c">{summary.get("by_severity",{}).get("HIGH",0)}</div><div class="stat-label">HIGH</div></div>
      <div class="stat-box"><div class="stat-number" style="color:#d97706">{summary.get("by_severity",{}).get("MEDIUM",0)}</div><div class="stat-label">MEDIUM</div></div>
      <div class="stat-box"><div class="stat-number" style="color:#2563eb">{summary.get("by_severity",{}).get("LOW",0)}</div><div class="stat-label">LOW</div></div>
      <div class="stat-box"><div class="stat-number" style="color:#6b7280">{summary.get("by_severity",{}).get("INFO",0)}</div><div class="stat-label">INFO</div></div>
      <div class="stat-box"><div class="stat-number">{summary.get("total_findings",0)}</div><div class="stat-label">TOTAL</div></div>
    </div>
    <div style="margin-top:20px">{pie_svg}</div>
  </div>

  {"<div class='card'><h2>Metadata Warnings</h2>" + meta_warnings + "</div>" if meta_warnings else ""}

  <div class="card">
    <h2>Category Breakdown</h2>
    <table>
      <tr><th>Category</th><th>Count</th></tr>
      {cat_rows}
    </table>
  </div>

  <div class="card" id="findings">
    <h2>Findings ({summary.get("total_findings",0)})</h2>
    {findings_html if findings_html else "<p style='color:#6b7280'>No findings detected.</p>"}
  </div>

  <div class="card">
    <h2>Tool Coverage</h2>
    <table>
      <tr><th>Tool</th><th>Status</th><th>Findings</th><th>Duration</th></tr>
      {tool_rows}
    </table>
  </div>
</div>
<div style="text-align:center;padding:20px;color:#94a3b8;font-size:12px">
  Generated by WordPress Plugin Bug Bounty Checker
</div>
</body>
</html>'''

    output_path = os.path.join(output_dir, 'report.html')
    with open(output_path, 'w') as f:
        f.write(html)
    return output_path
