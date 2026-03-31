<?php
/**
 * WordPress Plugin AST Taint Analysis Scanner
 * Uses nikic/php-parser to track data flow from user inputs to dangerous sinks
 */

require '/home/krisha/.config/composer/vendor/autoload.php';

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use PhpParser\ParserFactory;
use PhpParser\Error;

if ($argc < 2) {
    fwrite(STDERR, "Usage: php ast_scanner.php <plugin_directory>\n");
    exit(1);
}

$pluginDir = rtrim($argv[1], '/');
if (!is_dir($pluginDir)) {
    fwrite(STDERR, "Directory not found: $pluginDir\n");
    exit(1);
}

class TaintTracker extends NodeVisitorAbstract {
    private string $file;
    private array $findings = [];
    private array $taintedVars = [];
    private int $confidence = 0;

    // User-controlled taint sources
    private array $taintSources = [
        '_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES', '_SERVER',
    ];

    // Functions that sanitize/escape output (remove taint)
    private array $sanitizers = [
        'esc_html', 'esc_attr', 'esc_url', 'esc_js', 'esc_textarea',
        'esc_sql', 'wp_kses', 'wp_kses_post', 'wp_kses_allowed_html',
        'sanitize_text_field', 'sanitize_email', 'sanitize_key',
        'sanitize_title', 'sanitize_file_name', 'sanitize_user',
        'absint', 'intval', 'floatval', 'boolval',
        'htmlspecialchars', 'htmlentities', 'strip_tags',
        'preg_quote', 'addslashes', 'mysqli_real_escape_string',
    ];

    // Functions that verify nonces
    private array $nonceChecks = [
        'wp_verify_nonce', 'check_ajax_referer', 'check_admin_referer',
    ];

    // Dangerous sinks
    private array $sqlSinks = [
        // $wpdb methods
    ];
    private array $outputSinks = ['echo', 'print'];
    private array $evalSinks = ['eval'];
    private array $includeSinks = ['include', 'require', 'include_once', 'require_once'];
    private array $commandSinks = ['system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open'];
    private array $unserializeSinks = ['unserialize'];
    private array $fileSinks = ['file_get_contents', 'file_put_contents', 'fopen', 'readfile', 'move_uploaded_file'];
    private array $redirectSinks = ['wp_redirect', 'header'];

    public function __construct(string $file) {
        $this->file = $file;
    }

    public function getFindings(): array {
        return $this->findings;
    }

    private function isTainted(Node $node): bool {
        if ($node instanceof Expr\Variable) {
            $name = is_string($node->name) ? $node->name : null;
            return $name !== null && in_array($name, $this->taintedVars);
        }
        if ($node instanceof Expr\ArrayDimFetch) {
            if ($node->var instanceof Expr\Variable) {
                $varName = is_string($node->var->name) ? $node->var->name : null;
                return $varName !== null && in_array($varName, $this->taintSources);
            }
            return $this->isTainted($node->var);
        }
        if ($node instanceof Expr\BinaryOp\Concat) {
            return $this->isTainted($node->left) || $this->isTainted($node->right);
        }
        if ($node instanceof Expr\FuncCall) {
            // Check if it's a sanitizer - if so, not tainted
            $funcName = null;
            if ($node->name instanceof Node\Name) {
                $funcName = strtolower((string)$node->name);
            }
            if ($funcName && in_array($funcName, $this->sanitizers)) {
                return false;
            }
            // get_option, get_post_meta can return user-controlled data
            if ($funcName && in_array($funcName, ['get_option', 'get_post_meta', 'get_user_meta', 'get_site_option'])) {
                return true; // conservative: treat as tainted
            }
        }
        if ($node instanceof Expr\Isset_) {
            return false;
        }
        return false;
    }

    private function isSanitized(Node $node): bool {
        if ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name) {
            return in_array(strtolower((string)$node->name), $this->sanitizers);
        }
        return false;
    }

    private function addFinding(string $type, int $line, string $sink, string $detail, string $confidence, string $severity): void {
        $this->findings[] = [
            'type' => $type,
            'file' => $this->file,
            'line' => $line,
            'sink' => $sink,
            'detail' => $detail,
            'confidence' => $confidence,
            'severity' => $severity,
            'source' => 'ast_taint',
        ];
    }

    public function enterNode(Node $node) {
        // Track variable assignments from tainted sources
        if ($node instanceof Expr\Assign) {
            if ($node->var instanceof Expr\Variable && is_string($node->var->name)) {
                if ($this->isTainted($node->expr)) {
                    if (!in_array($node->var->name, $this->taintedVars)) {
                        $this->taintedVars[] = $node->var->name;
                    }
                }
            }
        }

        // Check echo/print with tainted args
        if ($node instanceof Stmt\Echo_) {
            foreach ($node->exprs as $expr) {
                if ($this->isTainted($expr)) {
                    $this->addFinding(
                        'xss', $node->getLine(), 'echo',
                        'Potentially tainted value echoed without escaping',
                        'MEDIUM', 'HIGH'
                    );
                }
            }
        }

        // Check function calls
        if ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name) {
            $funcName = strtolower((string)$node->name);
            $args = $node->args;

            // eval() with tainted args
            if ($funcName === 'eval' && !empty($args)) {
                if ($this->isTainted($args[0]->value)) {
                    $this->addFinding('rce', $node->getLine(), 'eval()',
                        'eval() called with potentially tainted input', 'HIGH', 'CRITICAL');
                }
            }

            // unserialize() with tainted args
            if ($funcName === 'unserialize' && !empty($args)) {
                if ($this->isTainted($args[0]->value)) {
                    $this->addFinding('deserialization', $node->getLine(), 'unserialize()',
                        'unserialize() called with potentially tainted input', 'HIGH', 'CRITICAL');
                }
            }

            // Command injection
            if (in_array($funcName, $this->commandSinks) && !empty($args)) {
                if ($this->isTainted($args[0]->value)) {
                    $this->addFinding('rce', $node->getLine(), $funcName . '()',
                        'System command called with potentially tainted input', 'HIGH', 'CRITICAL');
                }
            }

            // File read/write with tainted path
            if (in_array($funcName, ['file_get_contents', 'readfile', 'fopen']) && !empty($args)) {
                if ($this->isTainted($args[0]->value)) {
                    $this->addFinding('lfi', $node->getLine(), $funcName . '()',
                        'File operation with potentially tainted path', 'MEDIUM', 'HIGH');
                }
            }

            // wp_redirect with tainted URL
            if ($funcName === 'wp_redirect' && !empty($args)) {
                if ($this->isTainted($args[0]->value)) {
                    $this->addFinding('open_redirect', $node->getLine(), 'wp_redirect()',
                        'wp_redirect() with user-controlled URL - use wp_safe_redirect()', 'MEDIUM', 'MEDIUM');
                }
            }

            // Backdoor patterns
            if ($funcName === 'eval') {
                // Check for base64_decode/gzinflate wrapping (common backdoor pattern)
                if (!empty($args) && $args[0]->value instanceof Expr\FuncCall) {
                    $innerFunc = strtolower((string)($args[0]->value->name ?? ''));
                    if (in_array($innerFunc, ['base64_decode', 'gzinflate', 'str_rot13', 'gzuncompress'])) {
                        $this->addFinding('backdoor', $node->getLine(), 'eval(' . $innerFunc . '())',
                            'Potential backdoor: eval with obfuscation wrapper', 'HIGH', 'CRITICAL');
                    }
                }
            }
        }

        // Check $wpdb method calls
        if ($node instanceof Expr\MethodCall && $node->var instanceof Expr\Variable) {
            $varName = is_string($node->var->name) ? $node->var->name : '';
            $methodName = is_string($node->name) ? strtolower($node->name) : '';

            if ($varName === 'wpdb' && in_array($methodName, ['query', 'get_results', 'get_row', 'get_var', 'prepare'])) {
                if (!empty($node->args)) {
                    $firstArg = $node->args[0]->value;
                    if ($this->isTainted($firstArg)) {
                        if ($methodName === 'prepare') {
                            // prepare() is ok - it sanitizes
                        } else {
                            $this->addFinding('sqli', $node->getLine(), '$wpdb->' . $methodName . '()',
                                'Database query with potentially tainted input without prepare()', 'HIGH', 'CRITICAL');
                        }
                    }
                    // Check for string concatenation with SQL
                    if ($firstArg instanceof Expr\BinaryOp\Concat && $this->isTainted($firstArg)) {
                        $this->addFinding('sqli', $node->getLine(), '$wpdb->' . $methodName . '()',
                            'SQL query built with string concatenation from tainted data', 'HIGH', 'CRITICAL');
                    }
                }
            }
        }

        return null;
    }
}

// Main scanning logic
$factory = new ParserFactory();
$parser = $factory->createForHostVersion();

$iterator = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($pluginDir, RecursiveDirectoryIterator::SKIP_DOTS)
);

$allFindings = [];
$filesScanned = 0;
$errors = [];

foreach ($iterator as $file) {
    if ($file->getExtension() !== 'php') continue;
    // Skip vendor, node_modules, tests
    $path = $file->getPathname();
    if (preg_match('#/(vendor|node_modules|tests?|\.git)/#', $path)) continue;

    $code = file_get_contents($path);
    if ($code === false) continue;

    try {
        $stmts = $parser->parse($code);
        if ($stmts === null) continue;

        $traverser = new NodeTraverser();
        $visitor = new TaintTracker($path);
        $traverser->addVisitor($visitor);
        $traverser->traverse($stmts);

        $findings = $visitor->getFindings();
        $allFindings = array_merge($allFindings, $findings);
        $filesScanned++;
    } catch (Error $e) {
        $errors[] = ['file' => $path, 'error' => $e->getMessage()];
    }
}

echo json_encode([
    'tool' => 'ast_taint',
    'files_scanned' => $filesScanned,
    'findings' => $allFindings,
    'errors' => $errors,
], JSON_PRETTY_PRINT);
