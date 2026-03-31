#!/usr/bin/env bash
# WordPress Plugin Bug Bounty Checker - Tool Installer
set -e

echo "=== WordPress Plugin Bug Bounty Checker - Tool Setup ==="
echo ""

TOOLS_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$TOOLS_DIR")"

# ── PHPStan + PHPMD via local Composer ─────────────────────────────────────
echo "[1/4] Installing PHPStan + PHPMD via Composer (local)..."
cd "$TOOLS_DIR"

if [ ! -f "composer.json" ]; then
  composer init --no-interaction --name="wpbb/tools" --description="WP Bug Bounty tools" 2>/dev/null || true
fi

composer require --dev --no-interaction \
  phpstan/phpstan \
  phpmd/phpmd \
  szepeviktor/phpstan-wordpress 2>/dev/null

echo "  ✓ PHPStan + PHPMD installed"

# ── Semgrep via pip ─────────────────────────────────────────────────────────
echo "[2/4] Installing Semgrep via pip..."
if command -v semgrep &>/dev/null; then
  echo "  ✓ Semgrep already installed: $(semgrep --version)"
else
  pip3 install --user semgrep --quiet
  echo "  ✓ Semgrep installed"
fi

# ── Jinja2 for HTML report templating ───────────────────────────────────────
echo "[3/4] Installing Python dependencies..."
pip3 install --user jinja2 requests 2>/dev/null || true
echo "  ✓ Python dependencies installed"

# ── WordPress stubs for PHPStan ─────────────────────────────────────────────
echo "[4/4] Setting up WordPress stubs..."
mkdir -p "$PROJECT_DIR/stubs"

if [ ! -f "$TOOLS_DIR/vendor/szepeviktor/phpstan-wordpress/bootstrap.php" ]; then
  # Generate minimal stubs if package didn't create them
  cat > "$PROJECT_DIR/stubs/wordpress-stubs.php" << 'STUBS'
<?php
// Minimal WordPress stubs for PHPStan - suppresses undefined function errors
function add_action($tag, $function_to_add, $priority = 10, $accepted_args = 1) {}
function add_filter($tag, $function_to_add, $priority = 10, $accepted_args = 1) {}
function apply_filters($tag, $value) { return $value; }
function do_action($tag) {}
function wp_die($message = '', $title = '', $args = []) { exit; }
function esc_html($text) { return $text; }
function esc_attr($text) { return $text; }
function esc_url($url, $protocols = null, $_context = 'display') { return $url; }
function esc_js($text) { return $text; }
function esc_html_e($text, $domain = 'default') {}
function esc_attr_e($text, $domain = 'default') {}
function wp_kses($string, $allowed_html, $allowed_protocols = []) { return $string; }
function wp_kses_post($data) { return $data; }
function sanitize_text_field($str) { return $str; }
function sanitize_email($email) { return $email; }
function absint($maybeint) { return abs((int)$maybeint); }
function current_user_can($capability, ...$args) { return false; }
function is_user_logged_in() { return false; }
function check_ajax_referer($action = -1, $query_arg = false, $die = true) { return false; }
function wp_verify_nonce($nonce, $action = -1) { return false; }
function check_admin_referer($action = -1, $query_arg = '_wpnonce') { return false; }
function wp_nonce_field($action = -1, $name = '_wpnonce', $referer = true, $echo = true) {}
function wp_create_nonce($action = -1) { return ''; }
function get_option($option, $default = false) { return $default; }
function update_option($option, $value, $autoload = null) { return false; }
function delete_option($option) { return false; }
function add_option($option, $value = '', $deprecated = '', $autoload = 'yes') { return false; }
function get_transient($transient) { return false; }
function set_transient($transient, $value, $expiration = 0) { return false; }
function delete_transient($transient) { return false; }
function wp_redirect($location, $status = 302, $x_redirect_by = 'WordPress') { return false; }
function wp_safe_redirect($location, $status = 302, $x_redirect_by = 'WordPress') { return false; }
function wp_send_json($response, $status_code = null, $flags = 0) {}
function wp_send_json_success($data = null, $status_code = null, $flags = 0) {}
function wp_send_json_error($data = null, $status_code = null, $flags = 0) {}
function get_post_meta($post_id, $key = '', $single = false) { return ''; }
function update_post_meta($post_id, $meta_key, $meta_value, $prev_value = '') { return false; }
function delete_post_meta($post_id, $meta_key, $meta_value = '') { return false; }
function register_rest_route($route_namespace, $route, $args = [], $override = false) {}
function rest_ensure_response($response) { return $response; }
class WP_REST_Response {}
class WP_Error {
    public function __construct($code = '', $message = '', $data = '') {}
    public function get_error_message($code = '') { return ''; }
}
class WP_Query {
    public $posts = [];
    public $found_posts = 0;
    public function __construct($args = []) {}
    public function have_posts() { return false; }
    public function the_post() {}
    public function get_posts() { return []; }
}
class wpdb {
    public $prefix = 'wp_';
    public $last_error = '';
    public function query($query) { return false; }
    public function get_results($query = null, $output = OBJECT) { return []; }
    public function get_row($query = null, $output = OBJECT, $y = 0) { return null; }
    public function get_var($query = null, $x = 0, $y = 0) { return null; }
    public function prepare($query, ...$args) { return ''; }
    public function insert($table, $data, $format = null) { return false; }
    public function update($table, $data, $where, $format = null, $where_format = null) { return false; }
    public function delete($table, $where, $where_format = null) { return false; }
    public function esc_like($text) { return $text; }
}
global $wpdb;
$wpdb = new wpdb();
STUBS
  echo "  ✓ WordPress stubs generated"
else
  echo "  ✓ Using phpstan-wordpress stubs"
fi

echo ""
echo "=== Installation complete! Run tools/verify.sh to confirm ==="
