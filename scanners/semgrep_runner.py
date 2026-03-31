#!/usr/bin/env python3
"""Semgrep runner with custom WordPress security rules."""

import json
import os
import re
import subprocess
import sys
import time

SEMGREP_BIN = "/home/krisha/.local/bin/semgrep"
RULES_FILE = "/var/www/bug-b/config/semgrep-wordpress.yaml"

# Patterns that are benign Python warnings, not real errors
_IGNORE_STDERR = re.compile(
    r'RequestsDependencyWarning|urllib3|chardet|warnings\.warn|UserWarning',
    re.IGNORECASE,
)


def _clean_stderr(stderr: str) -> str:
    """Return stderr with known harmless warnings removed. Empty string = no real error."""
    lines = [l for l in stderr.splitlines() if not _IGNORE_STDERR.search(l)]
    return '\n'.join(lines).strip()


def run_semgrep(plugin_dir: str, timeout: int = 120) -> dict:
    start = time.time()

    if not os.path.exists(SEMGREP_BIN):
        return {'tool': 'semgrep', 'findings': [], 'error': 'Semgrep not installed', 'duration_s': 0}

    env = os.environ.copy()
    # Suppress Python deprecation/dependency warnings from semgrep's own deps
    env['PYTHONWARNINGS'] = 'ignore'

    cmd = [
        SEMGREP_BIN,
        "scan",
        "--config", RULES_FILE,
        "--json",
        "--quiet",
        "--timeout", "30",
        "--exclude", "vendor",
        "--exclude", "node_modules",
        "--exclude", "tests",
        plugin_dir,
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        # Strip any warning lines that may have leaked before the JSON
        raw = result.stdout.strip()

        # If stdout is empty or not JSON, check for a real error in stderr
        if not raw or not raw.startswith('{'):
            real_error = _clean_stderr(result.stderr)
            return {
                'tool': 'semgrep',
                'findings': [],
                'error': real_error or None,
                'duration_s': round(time.time() - start, 2),
            }

        data = json.loads(raw)
    except subprocess.TimeoutExpired:
        return {'tool': 'semgrep', 'findings': [], 'error': 'Timeout', 'duration_s': timeout}
    except Exception as e:
        return {'tool': 'semgrep', 'findings': [], 'error': str(e), 'duration_s': round(time.time() - start, 2)}

    findings = []
    for match in data.get('results', []):
        meta = match.get('extra', {}).get('metadata', {})
        category = meta.get('category', 'security')
        cwe = meta.get('cwe', '')
        findings.append({
            'file': match.get('path', ''),
            'line': match.get('start', {}).get('line', 0),
            'rule_id': match.get('check_id', ''),
            'message': match.get('extra', {}).get('message', ''),
            'code_snippet': match.get('extra', {}).get('lines', '').strip(),
            'severity': match.get('extra', {}).get('severity', 'WARNING'),
            'category': category,
            'cwe': cwe,
            'source': 'semgrep',
            'confidence': 'MEDIUM',
        })

    return {
        'tool': 'semgrep',
        'findings': findings,
        'duration_s': round(time.time() - start, 2),
        'error': None,
    }


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: semgrep_runner.py <plugin_dir>")
        sys.exit(1)
    result = run_semgrep(sys.argv[1])
    print(json.dumps(result, indent=2))
