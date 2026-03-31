#!/usr/bin/env bash
# ============================================================
# WordPress Plugin Bug Bounty Checker — Git Pre-Commit Hook
# ============================================================
#
# HOW TO INSTALL (run once in your WordPress plugin repo):
#
#   bash /var/www/bug-b/tools/setup-hooks.sh /path/to/your/plugin
#
# Or manually:
#   cp /var/www/bug-b/ci/pre-commit-hook.sh /path/to/your/plugin/.git/hooks/pre-commit
#   chmod +x /path/to/your/plugin/.git/hooks/pre-commit
#
# WHAT IT DOES:
#   - Triggers only when .php files are part of the staged commit
#   - Runs a fast scan (skips phpstan/phpmd to stay under ~10s)
#   - Blocks the commit if CRITICAL findings are found
#   - Warns (but allows commit) for HIGH and below
#   - Saves full report to .git/security-report/ for review
# ============================================================

CHECKER="python3 /var/www/bug-b/check.py"
PLUGIN_DIR="$(git rev-parse --show-toplevel)"
REPORT_DIR="$PLUGIN_DIR/.git/security-report"
# Severity level that BLOCKS the commit: critical | high | medium | low | none
FAIL_ON="critical"
# Scanners to skip for speed (pre-commit should be fast)
SKIP_SCANNERS="phpstan,phpmd"

# ── Check if any PHP files are staged ────────────────────────
staged_php=$(git diff --cached --name-only --diff-filter=ACM | grep -c '\.php$' || true)

if [ "$staged_php" -eq 0 ]; then
  # No PHP files staged — nothing to check
  exit 0
fi

echo ""
echo "┌─────────────────────────────────────────────┐"
echo "│  WordPress Plugin Security Check (pre-commit) │"
echo "└─────────────────────────────────────────────┘"
echo "  Staged PHP files: $staged_php"
echo "  Scanning: $PLUGIN_DIR"
echo ""

# ── Run the checker ───────────────────────────────────────────
$CHECKER \
  --dir "$PLUGIN_DIR" \
  --format html,json,md \
  --output "$REPORT_DIR" \
  --fail-on "$FAIL_ON" \
  --skip "$SKIP_SCANNERS" \
  --timeout 60

EXIT_CODE=$?

# ── Show result ───────────────────────────────────────────────
echo ""
if [ $EXIT_CODE -ne 0 ]; then
  echo "╔══════════════════════════════════════════════════╗"
  echo "║  COMMIT BLOCKED — CRITICAL security issues found ║"
  echo "╚══════════════════════════════════════════════════╝"
  echo ""
  echo "  Full report: $REPORT_DIR/report.html"
  echo "  Quick view:  cat $REPORT_DIR/report.md"
  echo ""
  echo "  To bypass this check (NOT recommended):"
  echo "    git commit --no-verify"
  echo ""
  exit 1
else
  echo "  ✓ Security check passed. Proceeding with commit."
  echo "  Report saved to: $REPORT_DIR"
  echo ""
  exit 0
fi
