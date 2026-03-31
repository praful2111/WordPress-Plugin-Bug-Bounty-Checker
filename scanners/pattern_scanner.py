#!/usr/bin/env python3
"""
Fast regex-based pattern scanner for WordPress plugin security and performance issues.
Runs before heavy AST analysis to flag obvious issues quickly.
"""

import re
import os
import json
import time
import argparse
from pathlib import Path

SECURITY_PATTERNS = [
    {
        "id": "backdoor_base64_eval",
        "regex": r"eval\s*\(\s*base64_decode\s*\(",
        "severity": "CRITICAL",
        "category": "backdoor",
        "title": "Backdoor: eval(base64_decode(...))",
        "description": "Classic backdoor pattern - obfuscated PHP execution",
        "cwe": "CWE-506",
        "confidence": "HIGH",
    },
    {
        "id": "backdoor_gzinflate_eval",
        "regex": r"eval\s*\(\s*gzinflate\s*\(",
        "severity": "CRITICAL",
        "category": "backdoor",
        "title": "Backdoor: eval(gzinflate(...))",
        "description": "Compressed payload backdoor pattern",
        "cwe": "CWE-506",
        "confidence": "HIGH",
    },
    {
        "id": "backdoor_str_rot13",
        "regex": r"eval\s*\(\s*str_rot13\s*\(",
        "severity": "CRITICAL",
        "category": "backdoor",
        "title": "Backdoor: eval(str_rot13(...))",
        "description": "ROT13 obfuscated backdoor",
        "cwe": "CWE-506",
        "confidence": "HIGH",
    },
    {
        "id": "php_object_injection",
        "regex": r"unserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[",
        "severity": "CRITICAL",
        "category": "deserialization",
        "title": "PHP Object Injection via unserialize()",
        "description": "Direct unserialize() on user-controlled superglobal input",
        "cwe": "CWE-502",
        "confidence": "HIGH",
    },
    {
        "id": "sqli_direct_concat",
        "regex": r"\$wpdb\s*->\s*(query|get_results|get_row|get_var)\s*\([^)]*\.\s*\$_(GET|POST|REQUEST)",
        "severity": "CRITICAL",
        "category": "sqli",
        "title": "SQL Injection: direct concat with superglobal",
        "description": "$wpdb query method with unescaped GET/POST concatenation",
        "cwe": "CWE-89",
        "confidence": "HIGH",
    },
    {
        "id": "sqli_where_clause",
        "regex": r"\$wpdb\s*->\s*(query|get_results)\s*\(['\"]SELECT[^)]*WHERE[^)]*\$_(GET|POST|REQUEST)",
        "severity": "CRITICAL",
        "category": "sqli",
        "title": "SQL Injection: user input in WHERE clause",
        "description": "SQL WHERE clause includes unescaped user input",
        "cwe": "CWE-89",
        "confidence": "HIGH",
    },
    {
        "id": "xss_echo_superglobal",
        "regex": r"echo\s+\$_(GET|POST|REQUEST|COOKIE)\s*\[",
        "severity": "HIGH",
        "category": "xss",
        "title": "XSS: echo superglobal without escaping",
        "description": "User input echoed directly without esc_html/esc_attr",
        "cwe": "CWE-79",
        "confidence": "HIGH",
    },
    {
        "id": "xss_print_superglobal",
        "regex": r"print\s*\(?(\s*\$_(GET|POST|REQUEST))\s*\[",
        "severity": "HIGH",
        "category": "xss",
        "title": "XSS: print superglobal without escaping",
        "description": "User input printed directly without escaping",
        "cwe": "CWE-79",
        "confidence": "HIGH",
    },
    {
        "id": "rce_system_superglobal",
        "regex": r"(system|exec|shell_exec|passthru|popen)\s*\(\s*\$_(GET|POST|REQUEST)",
        "severity": "CRITICAL",
        "category": "rce",
        "title": "RCE: system command with user input",
        "description": "System execution function called with unvalidated user input",
        "cwe": "CWE-78",
        "confidence": "HIGH",
    },
    {
        "id": "lfi_file_get_contents",
        "regex": r"file_get_contents\s*\(\s*\$_(GET|POST|REQUEST)",
        "severity": "HIGH",
        "category": "lfi",
        "title": "LFI/SSRF: file_get_contents with user-controlled path",
        "description": "File read with user-controlled path - potential local/remote file inclusion",
        "cwe": "CWE-22",
        "confidence": "HIGH",
    },
    {
        "id": "lfi_include_superglobal",
        "regex": r"(include|require|include_once|require_once)\s*\(?[\s\"']*\$_(GET|POST|REQUEST)",
        "severity": "CRITICAL",
        "category": "lfi",
        "title": "LFI: include/require with user-controlled path",
        "description": "File inclusion with user-controlled input - remote/local file inclusion",
        "cwe": "CWE-98",
        "confidence": "HIGH",
    },
    {
        "id": "ssrf_curl_user_url",
        "regex": r"curl_setopt\s*\([^,]+,\s*CURLOPT_URL\s*,\s*\$_(GET|POST|REQUEST)",
        "severity": "HIGH",
        "category": "ssrf",
        "title": "SSRF: curl with user-controlled URL",
        "description": "SSRF risk - curl URL set from user input without validation",
        "cwe": "CWE-918",
        "confidence": "HIGH",
    },
    {
        "id": "open_redirect_wp_redirect",
        "regex": r"wp_redirect\s*\(\s*\$_(GET|POST|REQUEST)",
        "severity": "MEDIUM",
        "category": "open_redirect",
        "title": "Open Redirect via wp_redirect()",
        "description": "wp_redirect() with user-controlled URL - use wp_safe_redirect()",
        "cwe": "CWE-601",
        "confidence": "HIGH",
    },
    {
        "id": "rest_api_permission_true",
        "regex": r"['\"]permission_callback['\"]\s*=>\s*['\"]__return_true['\"]",
        "severity": "MEDIUM",
        "category": "auth_bypass",
        "title": "REST API route open to unauthenticated access",
        "description": "permission_callback set to __return_true - anyone can call this endpoint",
        "cwe": "CWE-284",
        "confidence": "HIGH",
    },
    {
        "id": "xxe_simplexml_noent",
        "regex": r"simplexml_load_(string|file)\s*\(",
        "severity": "MEDIUM",
        "category": "xxe",
        "title": "Potential XXE via SimpleXML",
        "description": "SimpleXML without LIBXML_NOENT disabled - verify XXE protection",
        "cwe": "CWE-611",
        "confidence": "LOW",
    },
    {
        "id": "timing_attack_strcmp",
        "regex": r"strcmp\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)",
        "severity": "LOW",
        "category": "information_disclosure",
        "title": "Timing attack risk: strcmp() for secret comparison",
        "description": "Use hash_equals() instead of strcmp() for constant-time comparison",
        "cwe": "CWE-208",
        "confidence": "MEDIUM",
    },
    {
        "id": "wp_filesystem_direct",
        "regex": r"new\s+WP_Filesystem_Direct\s*\(",
        "severity": "LOW",
        "category": "information_disclosure",
        "title": "Direct filesystem access bypasses WP abstraction",
        "description": "WP_Filesystem_Direct skips the WP filesystem API layer",
        "cwe": "CWE-552",
        "confidence": "MEDIUM",
    },
    {
        "id": "hardcoded_password",
        "regex": r"(password|passwd|secret|api_key|apikey|token)\s*=\s*['\"][a-zA-Z0-9+/=]{8,}['\"]",
        "severity": "MEDIUM",
        "category": "information_disclosure",
        "title": "Potential hardcoded credential",
        "description": "Hardcoded secret detected - verify this is not a real credential",
        "cwe": "CWE-798",
        "confidence": "LOW",
        "flags": re.IGNORECASE,
    },
    {
        "id": "extract_superglobal",
        "regex": r"extract\s*\(\s*\$_(GET|POST|REQUEST)",
        "severity": "HIGH",
        "category": "rce",
        "title": "extract() on superglobal - variable injection",
        "description": "extract() on user input allows injecting arbitrary variable names",
        "cwe": "CWE-95",
        "confidence": "HIGH",
    },
]

PERFORMANCE_PATTERNS = [
    {
        "id": "posts_per_page_unlimited",
        "regex": r"['\"]posts_per_page['\"]\s*=>\s*-1",
        "severity": "HIGH",
        "category": "performance",
        "title": "posts_per_page=-1 loads all posts",
        "description": "Unlimited post queries will cause full table scans on large sites",
        "confidence": "HIGH",
    },
    {
        "id": "numberposts_unlimited",
        "regex": r"['\"]numberposts['\"]\s*=>\s*-1",
        "severity": "HIGH",
        "category": "performance",
        "title": "numberposts=-1 loads all posts",
        "description": "Unlimited post queries will cause full table scans",
        "confidence": "HIGH",
    },
    {
        "id": "order_by_rand",
        "regex": r"['\"]orderby['\"]\s*=>\s*['\"]rand['\"]",
        "severity": "HIGH",
        "category": "performance",
        "title": "ORDER BY RAND() causes full table scan",
        "description": "Random ordering requires scanning entire table - use alternative sampling",
        "confidence": "HIGH",
    },
    {
        "id": "autoloaded_option_yes",
        "regex": r"add_option\s*\([^,]+,[^,]+,[^,]*,\s*['\"]yes['\"]",
        "severity": "MEDIUM",
        "category": "performance",
        "title": "Option autoloaded=yes",
        "description": "This option loads on every WordPress page load - increases memory/query overhead",
        "confidence": "HIGH",
    },
    {
        "id": "get_post_meta_in_loop",
        "regex": r"(foreach|for\s*\(|while\s*\()[^{]*\{[^}]*get_post_meta\s*\(",
        "severity": "HIGH",
        "category": "performance",
        "title": "N+1 query: get_post_meta() inside loop",
        "description": "Fetching meta inside a loop causes N+1 queries - preload with get_post_custom()",
        "confidence": "MEDIUM",
        "flags": re.DOTALL,
    },
    {
        "id": "get_posts_in_loop",
        "regex": r"(foreach|for\s*\(|while\s*\()[^{]*\{[^}]*get_posts\s*\(",
        "severity": "HIGH",
        "category": "performance",
        "title": "N+1 query: get_posts() inside loop",
        "description": "Running WP_Query inside a loop causes N+1 queries - preload data",
        "confidence": "MEDIUM",
        "flags": re.DOTALL,
    },
    {
        "id": "wpdb_select_star",
        "regex": r"\$wpdb\s*->\s*get_results\s*\(\s*[\"']SELECT \*",
        "severity": "MEDIUM",
        "category": "performance",
        "title": "SELECT * fetches all columns",
        "description": "Fetching only needed columns reduces memory usage and I/O",
        "confidence": "HIGH",
    },
    {
        "id": "missing_transient_wpquery",
        "regex": r"new\s+WP_Query\s*\(",
        "severity": "INFO",
        "category": "performance",
        "title": "WP_Query without caching check",
        "description": "Consider wrapping expensive WP_Query with get_transient/set_transient",
        "confidence": "LOW",
    },
    {
        "id": "suppress_filters_true",
        "regex": r"['\"]suppress_filters['\"]\s*=>\s*true",
        "severity": "MEDIUM",
        "category": "performance",
        "title": "suppress_filters=true bypasses caching plugins",
        "description": "Suppressing filters prevents query caching layers from working",
        "confidence": "HIGH",
    },
    {
        "id": "direct_db_bypass",
        "regex": r"(mysqli_query|mysql_query)\s*\(",
        "severity": "HIGH",
        "category": "performance",
        "title": "Direct mysqli/mysql calls bypass $wpdb",
        "description": "Use $wpdb for database access - direct calls bypass error handling and logging",
        "confidence": "HIGH",
    },
    {
        "id": "enqueue_outside_hook",
        "regex": r"wp_enqueue_script\s*\(|wp_enqueue_style\s*\(",
        "severity": "INFO",
        "category": "performance",
        "title": "wp_enqueue outside proper hook",
        "description": "Scripts/styles should be enqueued via wp_enqueue_scripts or admin_enqueue_scripts hook",
        "confidence": "LOW",
    },
]

ALL_PATTERNS = SECURITY_PATTERNS + PERFORMANCE_PATTERNS


def scan_file(filepath: str) -> list:
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
            content = ''.join(lines)
    except (IOError, OSError):
        return findings

    for pattern in ALL_PATTERNS:
        regex_flags = pattern.get('flags', 0)
        try:
            compiled = re.compile(pattern['regex'], regex_flags)
            for match in compiled.finditer(content):
                # Calculate line number
                line_num = content[:match.start()].count('\n') + 1
                code_line = lines[line_num - 1].strip() if line_num <= len(lines) else ''

                findings.append({
                    'id': pattern['id'],
                    'title': pattern['title'],
                    'description': pattern['description'],
                    'category': pattern['category'],
                    'severity': pattern['severity'],
                    'confidence': pattern['confidence'],
                    'cwe': pattern.get('cwe', ''),
                    'file': filepath,
                    'line': line_num,
                    'code_snippet': code_line[:200],
                    'source': 'pattern_scanner',
                })
        except re.error:
            pass

    return findings


def scan_directory(plugin_dir: str) -> dict:
    start = time.time()
    all_findings = []
    files_scanned = 0
    skipped_dirs = {'vendor', 'node_modules', '.git', 'tests', 'test', 'coverage'}

    for root, dirs, files in os.walk(plugin_dir):
        # Prune skip dirs
        dirs[:] = [d for d in dirs if d not in skipped_dirs]

        for fname in files:
            if not fname.endswith('.php'):
                continue
            fpath = os.path.join(root, fname)
            findings = scan_file(fpath)
            all_findings.extend(findings)
            files_scanned += 1

    return {
        'tool': 'pattern_scanner',
        'files_scanned': files_scanned,
        'duration_s': round(time.time() - start, 2),
        'findings': all_findings,
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='WordPress plugin regex pattern scanner')
    parser.add_argument('plugin_dir', help='Path to extracted plugin directory')
    parser.add_argument('--output', help='Output JSON file path (default: stdout)')
    args = parser.parse_args()

    result = scan_directory(args.plugin_dir)
    output = json.dumps(result, indent=2)

    if args.output:
        with open(args.output, 'w') as f:
            f.write(output)
    else:
        print(output)
