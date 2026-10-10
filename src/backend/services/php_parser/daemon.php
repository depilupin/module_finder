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
        // Look for 'use X\Y;'
        if ($node instanceof Node\Stmt\Use_) {
            foreach ($node->uses as $use) {
                $dep = $use->name->toString();
                $this->addDependency('php_package', $dep);
            }
        }
        // Look for 'require' or 'include'
        if ($node instanceof Node\Expr\Include_) {
            if ($node->expr instanceof Node\Scalar\String_) {
                $dep = $node->expr->value;
                $isLocal = (substr($dep, -4) === '.php') || (strpos($dep, './') === 0) || (strpos($dep, '/') === 0);
                $type = $isLocal ? 'php_local_file' : 'php_package';
                $this->addDependency($type, $dep);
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
        if (strpos($line, "CHUNK|") === 0) {
            $parts = explode("|", $line, 3);
            if (count($parts) === 3) {
                $buffer .= $parts[2];
            }
        } elseif (strpos($line, "EXECUTE|") === 0) {
            $parts = explode("|", $line, 2);
            $url = isset($parts[1]) ? $parts[1] : "unknown";
            $sourceCode = base64_decode($buffer);
            
            try {
                $stmts = $parser->parse($sourceCode);
                $traverser = new NodeTraverser();
                $visitor = new DependencyVisitor($url);
                $traverser->addVisitor($visitor);
                $traverser->traverse($stmts);

                foreach ($visitor->dependencies as $dep) {
                    echo json_encode($dep) . "\n";
                }
            } catch (Error $e) {
                file_put_contents('php://stderr', json_encode(["error" => "Parse Error: " . $e->getMessage()]) . "\n");
            }
            
            $buffer = "";
            echo "IPC_DONE\n";
            fflush(STDOUT);
        }
    } catch (Exception $e) {
        $buffer = "";
        file_put_contents('php://stderr', json_encode(["error" => $e->getMessage()]) . "\n");
        echo "IPC_DONE\n";
        fflush(STDOUT);
    }
}
