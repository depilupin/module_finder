<?php
require __DIR__ . '/vendor/autoload.php';

use PhpParser\Error;
use PhpParser\NodeDumper;
use PhpParser\ParserFactory;
use PhpParser\NodeVisitorAbstract;
use PhpParser\Node;
use PhpParser\NodeTraverser;

class DependencyVisitor extends NodeVisitorAbstract {
    public $dependencies = [];
    private $filename;

    public function __construct($filename) {
        $this->filename = $filename;
    }

    public function leaveNode(Node $node) {
        // Look for 'use X\Y;' (single-segment names such as Exception are PHP built-ins)
        if ($node instanceof Node\Stmt\Use_) {
            foreach ($node->uses as $use) {
                $dep = $use->name->toString();
                if (strpos($dep, '\\') !== false) {
                    $this->addDependency('php_package', $dep);
                }
            }
        }
        // Grouped imports: 'use X\{Y, Z};'
        if ($node instanceof Node\Stmt\GroupUse) {
            $prefix = $node->prefix->toString();
            foreach ($node->uses as $use) {
                $this->addDependency('php_package', $prefix . '\\' . $use->name->toString());
            }
        }
        // Look for 'require' or 'include'
        if ($node instanceof Node\Expr\Include_) {
            if ($node->expr instanceof Node\Scalar\String_) {
                $dep = $node->expr->value;
                // include/require always load files, never Composer packages by name
                $this->addDependency('php_local_file', $dep);
            }
        }
        // Look for $wp_version = 'X';
        if ($node instanceof Node\Expr\Assign) {
            if ($node->var instanceof Node\Expr\Variable && $node->var->name === 'wp_version') {
                if ($node->expr instanceof Node\Scalar\String_) {
                    $version = $node->expr->value;
                    $this->addDependency('wp_core', 'wordpress', $version);
                }
            }
        }
    }

    private function addDependency($type, $dependency, $version = "") {
        $evidence = "PHP_IMPORT";
        if ($type === "php_local_file") {
            $evidence = "PHP_INCLUDE";
        } elseif ($type === "wp_core") {
            $evidence = "WORDPRESS_CORE_VERSION";
        }
        $this->dependencies[] = [
            "type" => $type,
            "filename" => $this->filename,
            "sourceEndpoint" => $this->filename,
            "dependency" => $dependency,
            "version" => $version,
            "evidence" => [$evidence]
        ];
    }
}

$parser = (new ParserFactory())->createForNewestSupportedVersion();
$buffer = "";

while (($line = fgets(STDIN)) !== false) {
    $line = trim($line);
    if ($line === "") continue;

    try {
        if (strpos($line, "EXECUTE_FILE|") === 0) {
            $rest = substr($line, strlen("EXECUTE_FILE|"));
            $lastPipe = strrpos($rest, "|");
            $url = $lastPipe !== false ? substr($rest, 0, $lastPipe) : "unknown";
            $filePath = $lastPipe !== false ? substr($rest, $lastPipe + 1) : "";
            $sourceCode = ($filePath !== "" && is_file($filePath)) ? file_get_contents($filePath) : "";
            if ($sourceCode !== false && $sourceCode !== "") {
                try {
                    $stmts = $parser->parse($sourceCode);
                    if ($stmts !== null) {
                        $traverser = new NodeTraverser();
                        $visitor = new DependencyVisitor($url !== "" ? $url : "unknown");
                        $traverser->addVisitor($visitor);
                        $traverser->traverse($stmts);
                        foreach ($visitor->dependencies as $dep) {
                            echo json_encode($dep, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
                        }
                    }
                } catch (\Throwable $e) {
                    file_put_contents('php://stderr', json_encode(["error" => "Parse Error: " . $e->getMessage()]) . "\n");
                }
            }
            echo "IPC_DONE\n";
            fflush(STDOUT);
        } elseif (strpos($line, "CHUNK|") === 0) {
            // The base64 slice follows the last '|' (the URL may contain '|')
            $buffer .= substr($line, strrpos($line, "|") + 1);
        } elseif (strpos($line, "EXECUTE|") === 0) {
            $url = substr($line, strlen("EXECUTE|"));
            if ($url === "" || $url === false) $url = "unknown";
            $sourceCode = base64_decode($buffer);
            $buffer = "";
            
            try {
                $stmts = $parser->parse($sourceCode);
                $traverser = new NodeTraverser();
                $visitor = new DependencyVisitor($url);
                $traverser->addVisitor($visitor);
                $traverser->traverse($stmts);

                foreach ($visitor->dependencies as $dep) {
                    echo json_encode($dep, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
                }
            } catch (\Throwable $e) {
                file_put_contents('php://stderr', json_encode(["error" => "Parse Error: " . $e->getMessage()]) . "\n");
            }
            
            $buffer = "";
            echo "IPC_DONE\n";
            fflush(STDOUT);
        }
    } catch (\Throwable $e) {
        $buffer = "";
        file_put_contents('php://stderr', json_encode(["error" => $e->getMessage()]) . "\n");
        echo "IPC_DONE\n";
        fflush(STDOUT);
    }
}
