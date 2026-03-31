#!/usr/bin/env python3
"""PHPStan runner - static analysis for type errors and potential bugs."""

import json
import subprocess
import time
import sys
import os
import tempfile

PHPSTAN_BIN = "/var/www/bug-b/tools/vendor/bin/phpstan"
CONFIG_FILE = "/var/www/bug-b/config/phpstan.neon"
STUBS_FILE = "/var/www/bug-b/stubs/wordpress-stubs.php"


def run_phpstan(plugin_dir: str, timeout: int = 120) -> dict:
    start = time.time()

    if not os.path.exists(PHPSTAN_BIN):
        return {'tool': 'phpstan', 'findings': [], 'error': 'PHPStan not installed', 'duration_s': 0}

    # Build a temp neon config with the actual plugin path
    neon_content = f"""
parameters:
    level: 5
    paths:
        - {plugin_dir}
    reportUnmatchedIgnoredErrors: false
    ignoreErrors:
        - '#Undefined variable: \\$wpdb#'
        - '#Undefined variable: \\$wp_version#'
        - '#Undefined variable: \\$post#'
        - '#Call to an undefined function#'
        - '#Class .* not found#'
        - '#Constant .* not defined#'
        - '#PHPDoc tag .* contains unknown type#'
    excludePaths:
        - '*/vendor/*'
        - '*/node_modules/*'
        - '*/tests/*'
        - '*/test/*'
"""
    if os.path.exists(STUBS_FILE):
        neon_content += f"\n    bootstrapFiles:\n        - {STUBS_FILE}\n"

    with tempfile.NamedTemporaryFile(mode='w', suffix='.neon', delete=False) as tmp:
        tmp.write(neon_content)
        tmp_config = tmp.name

    cmd = [
        PHPSTAN_BIN,
        "analyse",
        f"--configuration={tmp_config}",
        "--error-format=json",
        "--no-progress",
        "--memory-limit=512M",
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        os.unlink(tmp_config)

        raw = result.stdout.strip()
        if not raw:
            return {'tool': 'phpstan', 'findings': [], 'error': result.stderr[:300], 'duration_s': round(time.time() - start, 2)}

        data = json.loads(raw)
    except subprocess.TimeoutExpired:
        try:
            os.unlink(tmp_config)
        except Exception:
            pass
        return {'tool': 'phpstan', 'findings': [], 'error': 'Timeout', 'duration_s': timeout}
    except Exception as e:
        try:
            os.unlink(tmp_config)
        except Exception:
            pass
        return {'tool': 'phpstan', 'findings': [], 'error': str(e), 'duration_s': round(time.time() - start, 2)}

    findings = []
    for err in data.get('files', {}).values():
        for msg in err.get('messages', []):
            findings.append({
                'file': msg.get('file', ''),
                'line': msg.get('line', 0),
                'message': msg.get('message', ''),
                'source': 'phpstan',
                'category': 'code_quality',
                'severity': 'LOW',
                'confidence': 'MEDIUM',
            })

    return {
        'tool': 'phpstan',
        'findings': findings,
        'duration_s': round(time.time() - start, 2),
        'error': None,
    }


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: phpstan_runner.py <plugin_dir>")
        sys.exit(1)
    result = run_phpstan(sys.argv[1])
    print(json.dumps(result, indent=2))
