#!/usr/bin/env bash
# ============================================================
# Install the security pre-commit hook into a WordPress plugin repo
#
# Usage:
#   bash /var/www/bug-b/tools/setup-hooks.sh [/path/to/your/plugin]
#
# If no path is given, installs into the current directory.
# ============================================================

CHECKER_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:-$(pwd)}"
TARGET="$(realpath "$TARGET")"

if [ ! -d "$TARGET/.git" ]; then
  echo "Error: $TARGET is not a git repository (no .git directory found)"
  echo "Usage: bash setup-hooks.sh /path/to/your/plugin-repo"
  exit 1
fi

HOOK_SRC="$CHECKER_DIR/ci/pre-commit-hook.sh"
HOOK_DST="$TARGET/.git/hooks/pre-commit"

cp "$HOOK_SRC" "$HOOK_DST"
chmod +x "$HOOK_DST"

echo ""
echo "✓ Pre-commit hook installed at: $HOOK_DST"
echo ""
echo "  The hook will scan PHP files before each commit."
echo "  Commits are BLOCKED only on CRITICAL findings."
echo ""
echo "  To change the block threshold, edit:"
echo "    $HOOK_DST"
echo "  and change FAIL_ON= to: critical | high | medium | none"
echo ""
echo "  To uninstall:"
echo "    rm $HOOK_DST"
echo ""
