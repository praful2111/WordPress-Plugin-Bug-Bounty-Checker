#!/usr/bin/env python3
"""
Analyze WordPress plugin metadata: headers, structure, file inventory,
outdated bundled libraries, suspicious file types.
"""

import re
import os
import json
import time
import sys
from pathlib import Path


KNOWN_OUTDATED_PATTERNS = [
    (r'jquery[\-\.](\d+\.\d+\.\d+)', '3.7.0', 'jQuery'),
    (r'bootstrap[\-\.](\d+\.\d+\.\d+)', '5.3.0', 'Bootstrap'),
    (r'lodash[\-\.](\d+\.\d+\.\d+)', '4.17.21', 'Lodash'),
    (r'moment[\-\.](\d+\.\d+\.\d+)', '2.29.4', 'Moment.js'),
]

SUSPICIOUS_EXTENSIONS = ['.exe', '.sh', '.bat', '.ps1', '.py', '.rb', '.pl', '.cgi']


def parse_plugin_header(plugin_dir: str) -> dict:
    """Find and parse the main plugin file header comment."""
    header = {}
    main_file = None

    for fname in os.listdir(plugin_dir):
        if not fname.endswith('.php'):
            continue
        fpath = os.path.join(plugin_dir, fname)
        try:
            with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(4096)
            if 'Plugin Name' in content:
                main_file = fpath
                fields = {
                    'Plugin Name': r'Plugin Name:\s*(.+)',
                    'Plugin URI': r'Plugin URI:\s*(.+)',
                    'Description': r'Description:\s*(.+)',
                    'Version': r'Version:\s*(.+)',
                    'Author': r'Author:\s*(.+)',
                    'Author URI': r'Author URI:\s*(.+)',
                    'Text Domain': r'Text Domain:\s*(.+)',
                    'Requires at least': r'Requires at least:\s*(.+)',
                    'Requires PHP': r'Requires PHP:\s*(.+)',
                    'Tested up to': r'Tested up to:\s*(.+)',
                    'License': r'License:\s*(.+)',
                }
                for field, pattern in fields.items():
                    m = re.search(pattern, content)
                    if m:
                        header[field] = m.group(1).strip()
                break
        except (IOError, OSError):
            continue

    header['_main_file'] = main_file
    return header


def inventory_files(plugin_dir: str) -> dict:
    """Count files by type and flag suspicious files."""
    counts = {'php': 0, 'js': 0, 'css': 0, 'html': 0, 'json': 0, 'xml': 0, 'other': 0}
    suspicious = []
    total_size = 0
    php_files = []

    skip_dirs = {'vendor', 'node_modules', '.git', 'tests', 'test'}

    for root, dirs, files in os.walk(plugin_dir):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fname in files:
            fpath = os.path.join(root, fname)
            ext = Path(fname).suffix.lower()
            try:
                size = os.path.getsize(fpath)
                total_size += size
            except OSError:
                size = 0

            if ext == '.php':
                counts['php'] += 1
                php_files.append(fpath)
            elif ext == '.js':
                counts['js'] += 1
            elif ext == '.css':
                counts['css'] += 1
            elif ext in ('.html', '.htm'):
                counts['html'] += 1
            elif ext == '.json':
                counts['json'] += 1
            elif ext == '.xml':
                counts['xml'] += 1
            else:
                counts['other'] += 1

            if ext in SUSPICIOUS_EXTENSIONS:
                suspicious.append({'file': fpath, 'extension': ext})

    return {
        'file_counts': counts,
        'total_files': sum(counts.values()),
        'total_size_kb': round(total_size / 1024, 1),
        'suspicious_files': suspicious,
        'php_files': php_files,
    }


def check_bundled_libraries(plugin_dir: str) -> list:
    """Detect bundled JS libraries that might be outdated."""
    issues = []
    for root, dirs, files in os.walk(plugin_dir):
        dirs[:] = [d for d in dirs if d not in {'vendor', 'node_modules', '.git'}]
        for fname in files:
            if not fname.endswith('.js'):
                continue
            fname_lower = fname.lower()
            for pattern, min_version, lib_name in KNOWN_OUTDATED_PATTERNS:
                m = re.search(pattern, fname_lower)
                if m:
                    issues.append({
                        'library': lib_name,
                        'bundled_version': m.group(1),
                        'recommended_min': min_version,
                        'file': os.path.join(root, fname),
                        'note': f'Bundled {lib_name} {m.group(1)} - verify no known CVEs',
                    })
    return issues


def check_readme(plugin_dir: str) -> dict:
    """Parse readme.txt for version and changelog info."""
    readme_path = os.path.join(plugin_dir, 'readme.txt')
    if not os.path.exists(readme_path):
        return {'found': False}

    with open(readme_path, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()

    info = {'found': True}
    for field in ['Stable tag', 'Tested up to', 'Requires at least', 'Requires PHP']:
        m = re.search(rf'{field}:\s*(.+)', content, re.IGNORECASE)
        if m:
            info[field.lower().replace(' ', '_')] = m.group(1).strip()

    # Count changelog entries
    changelog_entries = len(re.findall(r'^=\s*\d', content, re.MULTILINE))
    info['changelog_entries'] = changelog_entries

    return info


def check_sensitive_patterns(plugin_dir: str, php_files: list) -> list:
    """Look for debug flags, hardcoded IPs, TODO security notes, etc."""
    findings = []
    patterns = [
        (r'define\s*\(\s*[\'"]WP_DEBUG[\'"]\s*,\s*true', 'DEBUG mode enabled in plugin', 'LOW'),
        (r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', 'Hardcoded IP address', 'INFO'),
        (r'//\s*(TODO|FIXME|HACK|XXX|BUG).*(security|auth|sql|xss|sanitize)', 'Security-related TODO comment', 'LOW'),
        (r'error_reporting\s*\(\s*E_ALL\s*\)', 'error_reporting(E_ALL) left in production code', 'LOW'),
        (r'var_dump\s*\(|print_r\s*\(|var_export\s*\(', 'Debug output function found', 'INFO'),
    ]

    for fpath in php_files[:100]:  # limit to avoid too many results
        try:
            with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            for pattern, title, severity in patterns:
                for m in re.finditer(pattern, content, re.IGNORECASE):
                    line = content[:m.start()].count('\n') + 1
                    findings.append({
                        'file': fpath,
                        'line': line,
                        'title': title,
                        'severity': severity,
                        'category': 'information_disclosure',
                        'source': 'metadata_analyzer',
                    })
        except (IOError, OSError):
            pass

    return findings


def analyze(plugin_dir: str) -> dict:
    start = time.time()
    header = parse_plugin_header(plugin_dir)
    inventory = inventory_files(plugin_dir)
    bundled_libs = check_bundled_libraries(plugin_dir)
    readme = check_readme(plugin_dir)
    sensitive = check_sensitive_patterns(plugin_dir, inventory['php_files'])

    # Count lines of PHP code (rough estimate)
    total_loc = 0
    for fpath in inventory['php_files'][:200]:
        try:
            with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
                total_loc += sum(1 for _ in f)
        except (IOError, OSError):
            pass

    return {
        'tool': 'metadata_analyzer',
        'plugin_header': header,
        'readme': readme,
        'file_inventory': inventory['file_counts'],
        'total_files': inventory['total_files'],
        'total_size_kb': inventory['total_size_kb'],
        'total_loc': total_loc,
        'suspicious_files': inventory['suspicious_files'],
        'bundled_libraries': bundled_libs,
        'findings': sensitive,
        'duration_s': round(time.time() - start, 2),
        'error': None,
    }


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: metadata_analyzer.py <plugin_dir>")
        sys.exit(1)
    result = analyze(sys.argv[1])
    print(json.dumps(result, indent=2))
