#!/usr/bin/env bash
# Verify all tools are available for the bug bounty checker
PASS=0; FAIL=0

check() {
  local name="$1"; local cmd="$2"
  if eval "$cmd" &>/dev/null; then
    echo "  ✓ $name"
    ((PASS++))
  else
    echo "  ✗ $name (not available - scanner will be skipped)"
    ((FAIL++))
  fi
}

echo "=== Tool Verification ==="
check "PHP 8.x"          "php --version"
check "PHPCS"            "/home/krisha/.config/composer/vendor/bin/phpcs --version"
check "parallel-lint"    "/home/krisha/.config/composer/vendor/bin/parallel-lint --version"
check "WPCS installed"   "/home/krisha/.config/composer/vendor/bin/phpcs -i | grep -q WordPress"
check "VIP WPCS"         "/home/krisha/.config/composer/vendor/bin/phpcs -i | grep -q WordPressVIPMinimum"
check "VariableAnalysis" "/home/krisha/.config/composer/vendor/bin/phpcs -i | grep -q VariableAnalysis"
check "PHPCompatibility" "/home/krisha/.config/composer/vendor/bin/phpcs -i | grep -q PHPCompatibility"
check "nikic/php-parser" "php -r \"require '/home/krisha/.config/composer/vendor/autoload.php'; new PhpParser\Parser\Php7(new PhpParser\Lexer());\""
check "PHPStan"          "/var/www/bug-b/tools/vendor/bin/phpstan --version"
check "PHPMD"            "/var/www/bug-b/tools/vendor/bin/phpmd --version"
check "Semgrep"          "/home/krisha/.local/bin/semgrep --version"
check "Python 3"         "python3 --version"
check "curl"             "curl --version"
check "unzip"            "unzip -v"

echo ""
echo "=== $PASS tools ready, $FAIL optional tools missing ==="
