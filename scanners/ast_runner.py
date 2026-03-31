#!/usr/bin/env python3
"""Python wrapper for the PHP AST taint analysis scanner."""

import json
import subprocess
import time
import sys

AST_SCANNER = "/var/www/bug-b/scanners/ast_scanner.php"
PHP_BIN = "/usr/bin/php"


def run_ast_scanner(plugin_dir: str, timeout: int = 120) -> dict:
    start = time.time()
    cmd = [PHP_BIN, AST_SCANNER, plugin_dir]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if result.returncode != 0 and not result.stdout.strip():
            return {
                'tool': 'ast_taint',
                'findings': [],
                'error': result.stderr[:500],
                'duration_s': round(time.time() - start, 2),
            }
        data = json.loads(result.stdout)
        data['duration_s'] = round(time.time() - start, 2)
        return data
    except subprocess.TimeoutExpired:
        return {'tool': 'ast_taint', 'findings': [], 'error': 'Timeout', 'duration_s': timeout}
    except Exception as e:
        return {'tool': 'ast_taint', 'findings': [], 'error': str(e), 'duration_s': round(time.time() - start, 2)}


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: ast_runner.py <plugin_dir>")
        sys.exit(1)
    result = run_ast_scanner(sys.argv[1])
    print(json.dumps(result, indent=2))
