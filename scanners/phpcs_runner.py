#!/usr/bin/env python3
"""PHPCS scanner runner - executes PHPCS with WordPress rulesets and parses JSON output."""

import json
import subprocess
import time
import sys
import os


PHPCS_BIN = "/home/krisha/.config/composer/vendor/bin/phpcs"
CONFIG_DIR = "/var/www/bug-b/config"


def run_phpcs(plugin_dir: str, ruleset: str, timeout: int = 120) -> dict:
    """
    Run PHPCS with the given ruleset against the plugin directory.
    ruleset: 'security' or 'performance'
    """
    ruleset_file = os.path.join(CONFIG_DIR, f"phpcs-{ruleset}.xml")
    start = time.time()

    cmd = [
        PHPCS_BIN,
        f"--standard={ruleset_file}",
        "--report=json",
        "--extensions=php",
        "--ignore=*/vendor/*,*/node_modules/*,*/tests/*,*/test/*",
        "-s",
        "-q",
        plugin_dir,
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        raw_output = result.stdout.strip()
        if not raw_output:
            return {
                'tool': f'phpcs_{ruleset}',
                'findings': [],
                'duration_s': round(time.time() - start, 2),
                'error': result.stderr[:500] if result.stderr else None,
            }

        data = json.loads(raw_output)
    except subprocess.TimeoutExpired:
        return {'tool': f'phpcs_{ruleset}', 'findings': [], 'error': 'Timeout', 'duration_s': timeout}
    except (json.JSONDecodeError, Exception) as e:
        return {'tool': f'phpcs_{ruleset}', 'findings': [], 'error': str(e), 'duration_s': round(time.time() - start, 2)}

    findings = []
    for filepath, file_data in data.get('files', {}).items():
        for msg in file_data.get('messages', []):
            findings.append({
                'file': filepath,
                'line': msg.get('line', 0),
                'column': msg.get('column', 0),
                'sniff': msg.get('source', ''),
                'message': msg.get('message', ''),
                'type': msg.get('type', 'WARNING'),
                'source': f'phpcs_{ruleset}',
            })

    return {
        'tool': f'phpcs_{ruleset}',
        'findings': findings,
        'duration_s': round(time.time() - start, 2),
        'totals': data.get('totals', {}),
        'error': None,
    }


if __name__ == '__main__':
    if len(sys.argv) < 3:
        print("Usage: phpcs_runner.py <plugin_dir> <security|performance>")
        sys.exit(1)
    result = run_phpcs(sys.argv[1], sys.argv[2])
    print(json.dumps(result, indent=2))
