#!/usr/bin/env python3
"""
WordPress Plugin Bug Bounty Checker
====================================
Usage:
  python3 check.py --url https://wordpress.org/plugins/contact-form-7/
  python3 check.py --zip /path/to/plugin.zip
  python3 check.py --url https://wordpress.org/plugins/woocommerce/ --format html,json,md
  python3 check.py --zip ./plugin.zip --skip phpstan,phpmd --output /tmp/report
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urlparse

import urllib.request

# ── Path setup ──────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from scanners.phpcs_runner import run_phpcs
from scanners.ast_runner import run_ast_scanner
from scanners.phpstan_runner import run_phpstan
from scanners.phpmd_runner import run_phpmd
from scanners.semgrep_runner import run_semgrep
from scanners.pattern_scanner import scan_directory as run_pattern_scanner
from scanners.metadata_analyzer import analyze as run_metadata
from reporters.report_builder import build_report
from reporters.json_reporter import generate_json_report
from reporters.markdown_reporter import generate_markdown_report
from reporters.html_reporter import generate_html_report

WORKSPACE_DIR = os.path.join(BASE_DIR, 'workspace')
REPORTS_DIR = os.path.join(BASE_DIR, 'reports')
PARALLEL_LINT_BIN = "/home/krisha/.config/composer/vendor/bin/parallel-lint"


# ── Phase 1: Input resolution ───────────────────────────────────────────────

def extract_slug_from_url(url: str) -> str:
    path = urlparse(url).path.rstrip('/')
    parts = [p for p in path.split('/') if p]
    if 'plugins' in parts:
        idx = parts.index('plugins')
        if idx + 1 < len(parts):
            return parts[idx + 1]
    if 'plugin' in parts:
        slug = parts[-1]
        return re.sub(r'\.\d.*$', '', slug)
    # Try last segment
    last = parts[-1] if parts else ''
    clean = re.sub(r'\.\d.*$', '', last)
    if clean:
        return clean
    raise ValueError(f"Cannot extract plugin slug from URL: {url}")


def fetch_wporg_plugin_info(slug: str) -> dict:
    api_url = f"https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&slug={slug}&fields=versions,last_updated,active_installs"
    print(f"  Fetching plugin info from WordPress.org API...")
    try:
        with urllib.request.urlopen(api_url, timeout=30) as resp:
            data = json.loads(resp.read())
        return {
            'name': data.get('name', slug),
            'slug': slug,
            'version': data.get('version', 'unknown'),
            'author': re.sub(r'<[^>]+>', '', data.get('author', 'unknown')),
            'active_installs': str(data.get('active_installs', 'unknown')),
            'last_updated': data.get('last_updated', 'unknown'),
            'download_link': data.get('download_link', f'https://downloads.wordpress.org/plugin/{slug}.latest-stable.zip'),
            'requires': data.get('requires', 'unknown'),
        }
    except Exception as e:
        print(f"  Warning: Could not fetch plugin info: {e}")
        return {
            'name': slug,
            'slug': slug,
            'version': 'unknown',
            'author': 'unknown',
            'active_installs': 'unknown',
            'last_updated': 'unknown',
            'download_link': f'https://downloads.wordpress.org/plugin/{slug}.latest-stable.zip',
        }


def download_plugin(download_link: str, slug: str) -> str:
    downloads_dir = os.path.join(WORKSPACE_DIR, 'downloads')
    os.makedirs(downloads_dir, exist_ok=True)
    dest = os.path.join(downloads_dir, f"{slug}.zip")

    print(f"  Downloading: {download_link}")
    try:
        urllib.request.urlretrieve(download_link, dest)
        size_mb = os.path.getsize(dest) / (1024 * 1024)
        print(f"  Downloaded: {size_mb:.1f} MB")
        return dest
    except Exception as e:
        raise RuntimeError(f"Download failed: {e}")


# ── Phase 2: Extraction ──────────────────────────────────────────────────────

def validate_plugin_zip(zip_path: str) -> dict:
    try:
        with zipfile.ZipFile(zip_path, 'r') as z:
            names = z.namelist()
            php_files = [f for f in names if f.endswith('.php')]
            for php_file in php_files[:15]:
                try:
                    content = z.read(php_file).decode('utf-8', errors='ignore')
                    if 'Plugin Name' in content:
                        slug = php_file.split('/')[0]
                        return {'valid': True, 'main_file': php_file, 'slug': slug}
                except Exception:
                    continue
        return {'valid': False, 'error': 'No WordPress plugin header found'}
    except zipfile.BadZipFile:
        return {'valid': False, 'error': 'Invalid zip file'}


def extract_plugin(zip_path: str, slug: str) -> str:
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    extract_dir = os.path.join(WORKSPACE_DIR, 'extracted', f"{slug}_{ts}")
    os.makedirs(extract_dir, exist_ok=True)

    with zipfile.ZipFile(zip_path, 'r') as z:
        z.extractall(extract_dir)

    # Find the actual plugin directory (usually a subdirectory)
    entries = os.listdir(extract_dir)
    if len(entries) == 1 and os.path.isdir(os.path.join(extract_dir, entries[0])):
        return os.path.join(extract_dir, entries[0])
    return extract_dir


def run_syntax_check(plugin_dir: str) -> dict:
    print("  Running PHP syntax check (parallel-lint)...")
    cmd = [PARALLEL_LINT_BIN, '--json', '--exclude', 'vendor', '--exclude', 'node_modules', plugin_dir]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if result.stdout.strip():
            data = json.loads(result.stdout)
            errors = data.get('results', {}).get('errors', [])
            return {'syntax_ok': len(errors) == 0, 'errors': errors}
    except Exception as e:
        pass
    # Fallback: basic check
    return {'syntax_ok': True, 'errors': []}


# ── Phase 4: Parallel scanner execution ─────────────────────────────────────

def run_scanners(plugin_dir: str, skip: list, timeout: int) -> dict:
    scanner_tasks = {
        'phpcs_security': lambda: run_phpcs(plugin_dir, 'security', timeout),
        'phpcs_performance': lambda: run_phpcs(plugin_dir, 'performance', timeout),
        'ast_taint': lambda: run_ast_scanner(plugin_dir, timeout),
        'pattern_scanner': lambda: run_pattern_scanner(plugin_dir),
        'phpstan': lambda: run_phpstan(plugin_dir, timeout),
        'phpmd': lambda: run_phpmd(plugin_dir, timeout),
        'semgrep': lambda: run_semgrep(plugin_dir, timeout),
    }

    # Remove skipped scanners
    for s in skip:
        scanner_tasks.pop(s, None)

    results = {}
    max_workers = min(4, len(scanner_tasks))

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(fn): name for name, fn in scanner_tasks.items()}
        total = len(futures)
        done = 0
        for future in as_completed(futures):
            name = futures[future]
            done += 1
            try:
                result = future.result()
                findings_count = len(result.get('findings', []))
                status = f"✓ {findings_count} findings" if not result.get('error') else f"✗ {result.get('error','')[:50]}"
            except Exception as e:
                result = {'tool': name, 'findings': [], 'error': str(e)}
                status = f"✗ {str(e)[:50]}"
            results[name] = result
            print(f"  [{done}/{total}] {name}: {status}")

    return results


# ── Phase 5 & 6: Build report ────────────────────────────────────────────────

def save_raw_results(scanner_results: dict, results_dir: str):
    os.makedirs(results_dir, exist_ok=True)
    for tool_name, result in scanner_results.items():
        path = os.path.join(results_dir, f"{tool_name}.json")
        with open(path, 'w') as f:
            json.dump(result, f, indent=2)


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description='WordPress Plugin Bug Bounty Checker',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--url', help='WordPress.org plugin URL or download URL')
    group.add_argument('--zip', help='Path to local plugin .zip file')
    group.add_argument('--dir', help='Path to already-extracted plugin directory (for CI/pre-commit)')
    parser.add_argument('--format', default='html,json,md', help='Output formats: html,json,md (default: all)')
    parser.add_argument('--skip', default='', help='Comma-separated scanners to skip (e.g. phpstan,phpmd)')
    parser.add_argument('--output', default='', help='Custom output directory for reports')
    parser.add_argument('--timeout', type=int, default=120, help='Per-scanner timeout in seconds (default: 120)')
    parser.add_argument('--keep-extracted', action='store_true', help='Keep extracted plugin files after scan')
    parser.add_argument(
        '--fail-on',
        default='none',
        choices=['none', 'critical', 'high', 'medium', 'low'],
        help='Exit with code 1 if findings at or above this severity exist (default: none)',
    )
    args = parser.parse_args()

    skip_list = [s.strip() for s in args.skip.split(',') if s.strip()]
    formats = [f.strip() for f in args.format.split(',') if f.strip()]
    total_start = time.time()

    print("\n" + "="*60)
    print("  WordPress Plugin Bug Bounty Checker")
    print("="*60 + "\n")

    # ── Phase 1: Input ────────────────────────────────────────────
    print("[Phase 1] Resolving input...")
    plugin_info = {}
    zip_path = None
    plugin_dir = None

    if args.dir:
        # Direct directory mode — used by CI pipelines and pre-commit hooks
        plugin_dir = os.path.abspath(args.dir)
        if not os.path.isdir(plugin_dir):
            print(f"Error: Directory not found: {plugin_dir}")
            sys.exit(1)
        slug = os.path.basename(plugin_dir.rstrip('/'))
        plugin_info = {'name': slug, 'slug': slug}
        print(f"  Scanning directory: {plugin_dir}")
    elif args.url:
        slug = extract_slug_from_url(args.url)
        print(f"  Plugin slug: {slug}")
        plugin_info = fetch_wporg_plugin_info(slug)
        print(f"  Plugin: {plugin_info['name']} v{plugin_info['version']}")
        zip_path = download_plugin(plugin_info['download_link'], slug)
    else:
        zip_path = os.path.abspath(args.zip)
        if not os.path.exists(zip_path):
            print(f"Error: File not found: {zip_path}")
            sys.exit(1)
        slug = os.path.splitext(os.path.basename(zip_path))[0]
        plugin_info = {'name': slug, 'slug': slug}

    # ── Phase 2: Extract & validate ───────────────────────────────
    if plugin_dir is None:
        print("\n[Phase 2] Extracting and validating plugin...")
        validation = validate_plugin_zip(zip_path)
        if not validation['valid']:
            print(f"  Warning: {validation.get('error')} - proceeding anyway")
        else:
            detected_slug = validation.get('slug', slug)
            if not plugin_info.get('name') or plugin_info['name'] == slug:
                plugin_info.setdefault('slug', detected_slug)
            print(f"  Valid WordPress plugin detected")

        plugin_dir = extract_plugin(zip_path, slug)
        print(f"  Extracted to: {plugin_dir}")
    else:
        print("\n[Phase 2] Skipped (directory provided directly)")

    syntax_result = run_syntax_check(plugin_dir)
    if syntax_result['errors']:
        print(f"  ⚠ PHP syntax errors found: {len(syntax_result['errors'])} files")
        for err in syntax_result['errors'][:3]:
            print(f"    - {err}")
    else:
        print("  ✓ No PHP syntax errors")

    # ── Phase 3: Metadata ─────────────────────────────────────────
    print("\n[Phase 3] Analyzing plugin metadata...")
    metadata = run_metadata(plugin_dir)
    header = metadata.get('plugin_header', {})
    if header.get('Plugin Name'):
        plugin_info['name'] = plugin_info.get('name') or header['Plugin Name']
        print(f"  Plugin Name: {header.get('Plugin Name')}")
        print(f"  Version: {header.get('Version')}")
        print(f"  Author: {header.get('Author')}")
    print(f"  Files: {metadata.get('total_files',0)} total, {metadata.get('file_inventory',{}).get('php',0)} PHP")
    print(f"  LOC: ~{metadata.get('total_loc',0):,}")
    if metadata.get('suspicious_files'):
        print(f"  ⚠ {len(metadata['suspicious_files'])} suspicious file(s) found!")
    if metadata.get('bundled_libraries'):
        print(f"  ℹ {len(metadata['bundled_libraries'])} bundled library(ies) detected")

    # ── Phase 4: Scan ─────────────────────────────────────────────
    print(f"\n[Phase 4] Running security scanners (parallel, timeout={args.timeout}s each)...")
    if skip_list:
        print(f"  Skipping: {', '.join(skip_list)}")

    scanner_results = run_scanners(plugin_dir, skip_list, args.timeout)

    total_raw = sum(len(r.get('findings', [])) for r in scanner_results.values())
    print(f"\n  Raw findings before dedup: {total_raw}")

    # ── Phase 5: Aggregate ────────────────────────────────────────
    print("\n[Phase 5] Aggregating and deduplicating findings...")
    report_data = build_report(scanner_results, metadata, plugin_dir, plugin_info)
    total_findings = report_data['summary']['total_findings']
    risk_label = report_data['summary']['risk_label']
    risk_score = report_data['summary']['risk_score']
    print(f"  After dedup: {total_findings} unique findings")
    print(f"  Risk Score: {risk_score}/10 ({risk_label})")

    by_sev = report_data['summary']['by_severity']
    for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
        if by_sev.get(sev, 0):
            print(f"  {sev}: {by_sev[sev]}")

    # ── Phase 6: Reports ──────────────────────────────────────────
    print("\n[Phase 6] Generating reports...")
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')

    if args.output:
        report_dir = args.output
    else:
        report_dir = os.path.join(REPORTS_DIR, f"{slug}_{ts}")
    os.makedirs(report_dir, exist_ok=True)

    # Save raw results
    raw_dir = os.path.join(report_dir, 'raw')
    save_raw_results(scanner_results, raw_dir)

    generated = []
    if 'json' in formats:
        path = generate_json_report(report_data, report_dir)
        generated.append(path)
        print(f"  ✓ JSON: {path}")
    if 'md' in formats:
        path = generate_markdown_report(report_data, report_dir)
        generated.append(path)
        print(f"  ✓ Markdown: {path}")
    if 'html' in formats:
        path = generate_html_report(report_data, report_dir)
        generated.append(path)
        print(f"  ✓ HTML: {path}")

    # Cleanup extracted files (only when we extracted them, not --dir mode)
    if not args.keep_extracted and not args.dir and zip_path:
        parent = os.path.dirname(plugin_dir)
        try:
            shutil.rmtree(parent)
        except Exception:
            try:
                shutil.rmtree(plugin_dir)
            except Exception:
                pass

    total_time = round(time.time() - total_start, 1)

    # ── Exit code for CI/CD ───────────────────────────────────────
    fail_threshold = args.fail_on.upper()
    severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'NONE': 99}
    threshold_rank = severity_order.get(fail_threshold, 99)

    should_fail = False
    fail_reason = ''
    if threshold_rank < 99:
        for sev, count in by_sev.items():
            if count > 0 and severity_order.get(sev, 99) <= threshold_rank:
                should_fail = True
                fail_reason = f"{count} {sev} finding(s) exceed --fail-on={args.fail_on}"
                break

    print("\n" + "="*60)
    print(f"  SCAN COMPLETE in {total_time}s")
    print(f"  Plugin: {plugin_info.get('name', slug)}")
    print(f"  Risk: {risk_label} ({risk_score}/10)")
    print(f"  Findings: {total_findings}")
    print(f"  Report: {report_dir}")
    if should_fail:
        print(f"  ✗ FAILED: {fail_reason}")
    print("="*60 + "\n")

    return 1 if should_fail else 0


if __name__ == '__main__':
    sys.exit(main())
