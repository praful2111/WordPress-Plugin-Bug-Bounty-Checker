#!/usr/bin/env python3
"""Markdown report generator for WordPress plugin bug bounty findings."""

import os


SEVERITY_EMOJI = {
    'CRITICAL': '🔴',
    'HIGH': '🟠',
    'MEDIUM': '🟡',
    'LOW': '🔵',
    'INFO': '⚪',
}

RISK_BADGE = {
    'CRITICAL': '![CRITICAL](https://img.shields.io/badge/Risk-CRITICAL-critical)',
    'HIGH': '![HIGH](https://img.shields.io/badge/Risk-HIGH-red)',
    'MEDIUM': '![MEDIUM](https://img.shields.io/badge/Risk-MEDIUM-orange)',
    'LOW': '![LOW](https://img.shields.io/badge/Risk-LOW-yellow)',
    'CLEAN': '![CLEAN](https://img.shields.io/badge/Risk-CLEAN-brightgreen)',
}


def generate_markdown_report(report_data: dict, output_dir: str) -> str:
    meta = report_data['meta']
    summary = report_data['summary']
    findings = report_data['findings']
    tool_coverage = report_data.get('tool_coverage', {})
    metadata = report_data.get('metadata', {})

    lines = []

    # Header
    plugin_name = meta.get('plugin_name') or meta.get('plugin_slug', 'Unknown Plugin')
    lines.append(f"# WordPress Plugin Security Report: {plugin_name}")
    lines.append("")
    lines.append(f"**Plugin:** {plugin_name} v{meta.get('plugin_version', 'unknown')}  ")
    lines.append(f"**Author:** {meta.get('plugin_author', 'unknown')}  ")
    lines.append(f"**Active Installs:** {meta.get('active_installs', 'unknown')}  ")
    lines.append(f"**Scan Date:** {meta.get('scan_date', 'unknown')}  ")
    lines.append(f"**PHP Files:** {meta.get('total_php_files', 0)} | **LOC:** {meta.get('total_lines_of_code', 0):,}  ")
    lines.append("")

    # Risk score
    risk_label = summary.get('risk_label', 'UNKNOWN')
    risk_score = summary.get('risk_score', 0)
    lines.append(f"## Risk Assessment")
    lines.append("")
    lines.append(f"**Overall Risk Score:** {risk_score}/10 — **{risk_label}**")
    lines.append("")

    # Summary table
    lines.append("## Executive Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    by_sev = summary.get('by_severity', {})
    for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
        count = by_sev.get(sev, 0)
        emoji = SEVERITY_EMOJI.get(sev, '')
        lines.append(f"| {emoji} {sev} | {count} |")
    lines.append(f"| **TOTAL** | **{summary.get('total_findings', 0)}** |")
    lines.append("")

    # Category breakdown
    by_cat = summary.get('by_category', {})
    if by_cat:
        lines.append("### Findings by Category")
        lines.append("")
        lines.append("| Category | Count |")
        lines.append("|----------|-------|")
        for cat, count in sorted(by_cat.items(), key=lambda x: -x[1]):
            lines.append(f"| {cat.replace('_', ' ').title()} | {count} |")
        lines.append("")

    # Metadata notes
    suspicious = metadata.get('suspicious_files', [])
    bundled = metadata.get('bundled_libraries', [])
    if suspicious or bundled:
        lines.append("## Metadata Warnings")
        lines.append("")
        if suspicious:
            lines.append(f"**Suspicious file types found ({len(suspicious)}):**")
            for s in suspicious[:10]:
                lines.append(f"- `{s['file']}` ({s['extension']})")
            lines.append("")
        if bundled:
            lines.append("**Bundled libraries (verify for CVEs):**")
            for lib in bundled:
                lines.append(f"- {lib['library']} v{lib['bundled_version']} — {lib['note']}")
            lines.append("")

    # Findings grouped by severity
    for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
        sev_findings = [f for f in findings if f['severity'] == sev]
        if not sev_findings:
            continue

        emoji = SEVERITY_EMOJI.get(sev, '')
        lines.append(f"## {emoji} {sev} Findings ({len(sev_findings)})")
        lines.append("")

        for f in sev_findings:
            lines.append(f"### [{f['id']}] {f['title']}")
            lines.append("")
            lines.append(f"- **File:** `{f['file']}:{f['line']}`")
            lines.append(f"- **Category:** {f['category'].replace('_', ' ').title()}")
            if f.get('cvss_score', 0) > 0:
                lines.append(f"- **CVSS Score:** {f['cvss_score']}")
            if f.get('cwe'):
                lines.append(f"- **CWE:** [{f['cwe']}](https://cwe.mitre.org/data/definitions/{f['cwe'].replace('CWE-', '')}.html)")
            lines.append(f"- **Confidence:** {f['confidence']}")
            lines.append(f"- **Detected by:** {', '.join(f['detected_by'])}")

            if f.get('code_snippet'):
                lines.append("")
                lines.append("**Vulnerable Code:**")
                lines.append("```php")
                lines.append(f['code_snippet'][:300])
                lines.append("```")

            if f.get('remediation'):
                lines.append("")
                lines.append(f"**Remediation:** {f['remediation']}")

            lines.append("")
            lines.append("---")
            lines.append("")

    # Tool coverage
    if tool_coverage:
        lines.append("## Tool Coverage")
        lines.append("")
        lines.append("| Tool | Status | Findings | Duration |")
        lines.append("|------|--------|----------|----------|")
        for tool, info in tool_coverage.items():
            status = "✓" if info.get('status') == 'ok' else "✗"
            error = f" ({info.get('error', '')})" if info.get('error') else ""
            lines.append(f"| {tool} | {status}{error} | {info.get('findings_count', 0)} | {info.get('duration_s', 0)}s |")
        lines.append("")

    lines.append("---")
    lines.append("*Generated by WordPress Plugin Bug Bounty Checker*")

    content = '\n'.join(lines)
    output_path = os.path.join(output_dir, 'report.md')
    with open(output_path, 'w') as f:
        f.write(content)
    return output_path
