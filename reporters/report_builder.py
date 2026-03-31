#!/usr/bin/env python3
"""
Aggregates findings from all scanners, deduplicates, assigns severity/CVSS,
and produces a unified findings list for report generation.
"""

import json
import os
import re
import hashlib
from datetime import datetime, timezone

CONFIG_FILE = "/var/www/bug-b/config/scanner-config.json"

with open(CONFIG_FILE) as f:
    CONFIG = json.load(f)

SEVERITY_ORDER = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}

SNIFF_MAP = CONFIG.get('wpcs_severity_map', {})
SEVERITY_MAP = CONFIG.get('severity_map', {})
CVSS_MAP = CONFIG.get('cvss_map', {})

CWE_MAP = {
    'sqli': 'CWE-89',
    'xss': 'CWE-79',
    'csrf': 'CWE-352',
    'lfi': 'CWE-22',
    'rce': 'CWE-78',
    'deserialization': 'CWE-502',
    'backdoor': 'CWE-506',
    'ssrf': 'CWE-918',
    'xxe': 'CWE-611',
    'open_redirect': 'CWE-601',
    'auth_bypass': 'CWE-284',
    'missing_capability': 'CWE-284',
    'missing_nonce': 'CWE-352',
    'unsafe_upload': 'CWE-434',
    'information_disclosure': 'CWE-200',
    'deprecated_function': 'CWE-477',
    'performance': '',
    'code_quality': '',
}

REMEDIATION_MAP = {
    'sqli': 'Use $wpdb->prepare() for all database queries. Never concatenate user input directly into SQL.',
    'xss': 'Escape all output with esc_html(), esc_attr(), esc_url(), or wp_kses() depending on context.',
    'csrf': 'Add nonce verification using check_ajax_referer() or wp_verify_nonce() before processing form data.',
    'lfi': 'Validate file paths with realpath() and ensure they are within expected directories. Never use user input directly in include/require.',
    'rce': 'Never pass user input to eval(), exec(), system(), or similar functions.',
    'deserialization': 'Avoid unserialize() on user data. Use JSON instead. If required, use allowed_classes parameter.',
    'backdoor': 'This pattern is characteristic of malware. Investigate file origin and integrity immediately.',
    'ssrf': 'Validate and whitelist URLs before making server-side requests.',
    'open_redirect': 'Use wp_safe_redirect() instead of wp_redirect(), or validate URLs with wp_validate_redirect().',
    'missing_capability': 'Add current_user_can() checks before performing privileged operations.',
    'missing_nonce': 'Add nonce verification with wp_verify_nonce() or check_ajax_referer().',
    'auth_bypass': 'Ensure all admin/AJAX endpoints check user capabilities with current_user_can().',
    'unsafe_upload': 'Validate file extensions against a whitelist and check MIME type. Use wp_check_filetype().',
    'information_disclosure': 'Remove debug output, hardcoded values, and internal path exposure.',
    'performance': 'Profile the query and add appropriate caching with transients or object cache.',
    'code_quality': 'Review and refactor for maintainability and correctness.',
}


def normalize_filepath(filepath: str, plugin_dir: str) -> str:
    """Make filepath relative to plugin directory."""
    try:
        return os.path.relpath(filepath, plugin_dir)
    except ValueError:
        return filepath


def categorize_phpcs_finding(sniff: str) -> tuple:
    """Map PHPCS sniff code to (category, severity, cvss)."""
    for sniff_prefix, category in SNIFF_MAP.items():
        if sniff.startswith(sniff_prefix) or sniff == sniff_prefix:
            severity = SEVERITY_MAP.get(category, 'INFO')
            cvss = CVSS_MAP.get(category, 0.0)
            return category, severity, cvss
    return 'code_quality', 'INFO', 0.0


def make_finding_id(filepath: str, line: int, category: str) -> str:
    """Create a deduplication key."""
    key = f"{filepath}:{line}:{category}"
    return hashlib.md5(key.encode()).hexdigest()[:8].upper()


def build_report(scanner_results: dict, metadata: dict, plugin_dir: str, plugin_info: dict) -> dict:
    """
    scanner_results: dict of tool_name -> {findings: [...], ...}
    metadata: output from metadata_analyzer
    plugin_dir: path to extracted plugin
    plugin_info: dict with name, slug, version, etc.
    """
    # Collect all raw findings with source attribution
    raw_findings = []

    for tool_name, result in scanner_results.items():
        if not result or 'findings' not in result:
            continue
        for f in result['findings']:
            f['_tool'] = tool_name
            raw_findings.append(f)

    # Add metadata findings
    for f in metadata.get('findings', []):
        f['_tool'] = 'metadata_analyzer'
        raw_findings.append(f)

    # Process and enrich each finding
    processed = {}  # dedup_key -> finding dict

    counter = 1
    for raw in raw_findings:
        filepath = raw.get('file', '') or ''
        line = int(raw.get('line', 0) or 0)
        tool = raw.get('_tool', '')

        # Determine category
        if tool.startswith('phpcs_'):
            sniff = raw.get('sniff', '') or raw.get('source', '')
            category, severity, cvss = categorize_phpcs_finding(sniff)
            title = raw.get('message', sniff)[:120]
            code_snippet = ''
            confidence = 'MEDIUM'
        elif tool == 'ast_taint':
            category = raw.get('type', 'xss')
            severity = raw.get('severity', SEVERITY_MAP.get(category, 'MEDIUM'))
            cvss = CVSS_MAP.get(category, 0.0)
            title = raw.get('detail', f'Taint flow to {raw.get("sink", "sink")}')
            code_snippet = ''
            confidence = raw.get('confidence', 'MEDIUM')
        elif tool == 'pattern_scanner':
            category = raw.get('category', 'security')
            severity = raw.get('severity', 'MEDIUM')
            cvss = CVSS_MAP.get(category, 0.0)
            title = raw.get('title', raw.get('id', 'Pattern match'))
            code_snippet = raw.get('code_snippet', '')
            confidence = raw.get('confidence', 'MEDIUM')
        elif tool == 'semgrep':
            category = raw.get('category', 'security')
            sev_str = raw.get('severity', 'WARNING')
            severity = 'HIGH' if sev_str == 'ERROR' else 'MEDIUM' if sev_str == 'WARNING' else 'INFO'
            cvss = CVSS_MAP.get(category, 0.0)
            title = raw.get('message', raw.get('rule_id', ''))[:120]
            code_snippet = raw.get('code_snippet', '')
            confidence = raw.get('confidence', 'MEDIUM')
        elif tool == 'phpstan':
            category = 'code_quality'
            severity = 'LOW'
            cvss = 0.0
            title = raw.get('message', '')[:120]
            code_snippet = ''
            confidence = 'MEDIUM'
        elif tool == 'phpmd':
            category = raw.get('category', 'code_quality')
            severity = raw.get('severity', 'INFO')
            cvss = CVSS_MAP.get(category, 0.0)
            title = raw.get('message', raw.get('rule', ''))[:120]
            code_snippet = ''
            confidence = raw.get('confidence', 'LOW')
        else:
            category = raw.get('category', 'code_quality')
            severity = raw.get('severity', 'INFO')
            cvss = 0.0
            title = raw.get('title', str(raw)[:80])
            code_snippet = raw.get('code_snippet', '')
            confidence = raw.get('confidence', 'LOW')

        rel_path = normalize_filepath(filepath, plugin_dir)
        dedup_key = f"{rel_path}:{line}:{category}"

        if dedup_key in processed:
            # Merge: add source, upgrade confidence if multiple tools agree
            existing = processed[dedup_key]
            if tool not in existing['detected_by']:
                existing['detected_by'].append(tool)
            if len(existing['detected_by']) >= 2:
                existing['confidence'] = 'HIGH'
            # Upgrade severity if new finding is more severe
            if SEVERITY_ORDER.get(severity, 4) < SEVERITY_ORDER.get(existing['severity'], 4):
                existing['severity'] = severity
                existing['cvss_score'] = max(existing['cvss_score'], cvss)
        else:
            finding_id = f"WPBB-{counter:03d}"
            counter += 1
            processed[dedup_key] = {
                'id': finding_id,
                'title': title,
                'category': category,
                'severity': severity,
                'cvss_score': cvss,
                'cwe': CWE_MAP.get(category, ''),
                'file': rel_path,
                'line': line,
                'code_snippet': code_snippet,
                'remediation': REMEDIATION_MAP.get(category, ''),
                'detected_by': [tool],
                'confidence': confidence,
                'raw_sniff': raw.get('sniff', '') or raw.get('rule_id', '') or raw.get('id', ''),
            }

    # Convert to sorted list
    findings_list = sorted(
        processed.values(),
        key=lambda x: (SEVERITY_ORDER.get(x['severity'], 4), x['file'], x['line'])
    )

    # Build summary
    by_severity = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    by_category = {}
    for f in findings_list:
        sev = f['severity']
        by_severity[sev] = by_severity.get(sev, 0) + 1
        cat = f['category']
        by_category[cat] = by_category.get(cat, 0) + 1

    # Risk score: weighted sum of CVSS / max possible
    if findings_list:
        security_findings = [f for f in findings_list if f['cvss_score'] > 0]
        if security_findings:
            max_cvss = max(f['cvss_score'] for f in security_findings)
            avg_cvss = sum(f['cvss_score'] for f in security_findings) / len(security_findings)
            risk_score = round((max_cvss * 0.6 + avg_cvss * 0.4), 1)
        else:
            risk_score = 0.0
    else:
        risk_score = 0.0

    if risk_score >= 9.0:
        risk_label = 'CRITICAL'
    elif risk_score >= 7.0:
        risk_label = 'HIGH'
    elif risk_score >= 4.0:
        risk_label = 'MEDIUM'
    elif risk_score > 0:
        risk_label = 'LOW'
    else:
        risk_label = 'CLEAN'

    # Tool coverage
    _noise = re.compile(r'RequestsDependencyWarning|urllib3|chardet|warnings\.warn', re.IGNORECASE)
    tool_coverage = {}
    for tool_name, result in scanner_results.items():
        if result:
            raw_error = result.get('error')
            # Suppress benign Python dependency warnings from being shown as errors
            if raw_error and _noise.search(str(raw_error)):
                raw_error = None
            tool_coverage[tool_name] = {
                'status': 'error' if raw_error else 'ok',
                'findings_count': len(result.get('findings', [])),
                'duration_s': result.get('duration_s', 0),
                'error': raw_error,
            }

    return {
        'meta': {
            'plugin_name': plugin_info.get('name', ''),
            'plugin_slug': plugin_info.get('slug', ''),
            'plugin_version': plugin_info.get('version', metadata.get('plugin_header', {}).get('Version', 'unknown')),
            'plugin_author': plugin_info.get('author', metadata.get('plugin_header', {}).get('Author', 'unknown')),
            'active_installs': plugin_info.get('active_installs', 'unknown'),
            'last_updated': plugin_info.get('last_updated', 'unknown'),
            'wordpress_requires': metadata.get('plugin_header', {}).get('Requires at least', 'unknown'),
            'scan_date': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'scanner_version': '1.0.0',
            'tools_used': list(tool_coverage.keys()),
            'total_php_files': metadata.get('file_inventory', {}).get('php', 0),
            'total_lines_of_code': metadata.get('total_loc', 0),
            'total_size_kb': metadata.get('total_size_kb', 0),
        },
        'summary': {
            'total_findings': len(findings_list),
            'by_severity': by_severity,
            'by_category': by_category,
            'risk_score': risk_score,
            'risk_label': risk_label,
        },
        'findings': findings_list,
        'metadata': {
            'plugin_header': metadata.get('plugin_header', {}),
            'readme': metadata.get('readme', {}),
            'bundled_libraries': metadata.get('bundled_libraries', []),
            'suspicious_files': metadata.get('suspicious_files', []),
            'file_inventory': metadata.get('file_inventory', {}),
        },
        'tool_coverage': tool_coverage,
    }
