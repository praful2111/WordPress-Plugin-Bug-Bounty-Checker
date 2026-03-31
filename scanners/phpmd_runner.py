#!/usr/bin/env python3
"""PHPMD runner - PHP Mess Detector for code complexity and quality issues."""

import json
import subprocess
import time
import sys
import os
import xml.etree.ElementTree as ET

PHPMD_BIN = "/var/www/bug-b/tools/vendor/bin/phpmd"
RULES_FILE = "/var/www/bug-b/config/phpmd-rules.xml"


def run_phpmd(plugin_dir: str, timeout: int = 120) -> dict:
    start = time.time()

    if not os.path.exists(PHPMD_BIN):
        return {'tool': 'phpmd', 'findings': [], 'error': 'PHPMD not installed', 'duration_s': 0}

    cmd = [
        PHPMD_BIN,
        plugin_dir,
        "xml",
        RULES_FILE,
        "--exclude", "vendor,node_modules,tests,test",
        "--suffixes", "php",
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        raw = result.stdout.strip()
        if not raw:
            return {'tool': 'phpmd', 'findings': [], 'error': result.stderr[:300], 'duration_s': round(time.time() - start, 2)}
    except subprocess.TimeoutExpired:
        return {'tool': 'phpmd', 'findings': [], 'error': 'Timeout', 'duration_s': timeout}
    except Exception as e:
        return {'tool': 'phpmd', 'findings': [], 'error': str(e), 'duration_s': round(time.time() - start, 2)}

    findings = []
    try:
        root = ET.fromstring(raw)
        for file_elem in root.findall('file'):
            filepath = file_elem.get('name', '')
            for violation in file_elem.findall('violation'):
                rule = violation.get('rule', '')
                is_eval = 'eval' in rule.lower() or 'goto' in rule.lower()
                findings.append({
                    'file': filepath,
                    'line': int(violation.get('beginline', 0)),
                    'rule': rule,
                    'priority': violation.get('priority', '3'),
                    'message': (violation.text or '').strip(),
                    'source': 'phpmd',
                    'category': 'rce' if is_eval else 'code_quality',
                    'severity': 'HIGH' if is_eval else 'INFO',
                    'confidence': 'HIGH' if is_eval else 'LOW',
                })
    except ET.ParseError as e:
        return {'tool': 'phpmd', 'findings': [], 'error': f'XML parse error: {e}', 'duration_s': round(time.time() - start, 2)}

    return {
        'tool': 'phpmd',
        'findings': findings,
        'duration_s': round(time.time() - start, 2),
        'error': None,
    }


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: phpmd_runner.py <plugin_dir>")
        sys.exit(1)
    result = run_phpmd(sys.argv[1])
    print(json.dumps(result, indent=2))
