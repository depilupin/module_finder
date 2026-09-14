import os
import threading
import pytest
import json
from src.backend.services.python_parser.service import PythonParserService
from src.backend.services.php_parser.service import PHPParserService
from src.backend.services.java_parser.service import JavaParserService
from src.backend.services.js_parser.service import JSParserService
from src.backend.services.wordpress_parser.service import WordpressParserService

# These tests make real HTTP requests to the public internet.
pytestmark = pytest.mark.live

@pytest.fixture
def config():
    return {
        "extractor": {
            "python_pool_size": 1, 
            "php_pool_size": 1, 
            "java_pool_size": 1, 
            "node_pool_size": 1,
            "network_timeout": 15
        }
    }

def test_live_python_ast(tmp_path, config):
    """Test fetching and AST-parsing a real Python file from GitHub (Flask app.py)."""
    out_file = tmp_path / "out.jsonl"
    py = PythonParserService()
    py.initialize(config)
    lock = threading.Lock()
    
    url = "https://raw.githubusercontent.com/pallets/flask/main/src/flask/app.py"
    py.execute({"url": url, "result_file": str(out_file), "file_lock": lock})
    
    if not out_file.exists():
        pytest.skip(f"Live GitHub endpoint was unreachable or connection reset: {url}")
    lines = out_file.read_text().splitlines()
    assert len(lines) > 0, "No dependencies extracted"
    
    deps = [json.loads(l)["dependency"] for l in lines]
    # Flask's app.py is guaranteed to import standard libraries like 'os' or 'sys'
    assert "os" in deps or "sys" in deps
    py.cleanup()

def test_live_php_composer(tmp_path, config):
    """Test fetching and parsing a real composer.json from GitHub (Laravel)."""
    out_file = tmp_path / "out.jsonl"
    php = PHPParserService()
    php.initialize(config)
    lock = threading.Lock()
    
    url = "https://raw.githubusercontent.com/laravel/laravel/11.x/composer.json"
    php.execute({"url": url, "result_file": str(out_file), "file_lock": lock})
    
    if not out_file.exists():
        pytest.skip(f"Live GitHub endpoint was unreachable or connection reset: {url}")
    lines = out_file.read_text().splitlines()
    deps = [json.loads(l)["dependency"] for l in lines]
    
    assert "laravel/framework" in deps
    php.cleanup()

def test_live_java_pom(tmp_path, config):
    """Test fetching and parsing a real pom.xml from GitHub (Guava)."""
    out_file = tmp_path / "out.jsonl"
    java = JavaParserService()
    java.initialize(config)
    lock = threading.Lock()
    
    url = "https://raw.githubusercontent.com/google/guava/master/pom.xml"
    java.execute({"url": url, "result_file": str(out_file), "file_lock": lock})
    
    if not out_file.exists():
        pytest.skip(f"Live GitHub endpoint was unreachable or connection reset: {url}")
    lines = out_file.read_text().splitlines()
    deps = [json.loads(l)["dependency"] for l in lines]
    
    assert "org.jspecify:jspecify" in deps
    java.cleanup()

def test_live_js_package(tmp_path, config):
    """Test fetching and parsing a real package.json from Unpkg (React)."""
    out_file = tmp_path / "out.jsonl"
    js = JSParserService()
    js.initialize(config)
    lock = threading.Lock()
    
    url = "https://unpkg.com/react@18.2.0/package.json"
    js.execute({"type": "pkg", "url": url, "result_file": str(out_file), "file_lock": lock, "dynamic_tasks_queue": None})
    
    assert out_file.exists(), "Result file was not created"
    lines = out_file.read_text().splitlines()
    deps = {json.loads(l)["dependency"]: json.loads(l)["version"] for l in lines}
    
    assert "loose-envify" in deps
    js.cleanup()

def test_live_wp_readme(tmp_path, config):
    """Test fetching and parsing a real WordPress plugin readme from WP SVN (Akismet)."""
    out_file = tmp_path / "out.jsonl"
    wp = WordpressParserService()
    wp.initialize(config)
    lock = threading.Lock()
    
    # We append a dummy query parameter so the plugin slug regex `/plugins/([^/]+)/` matches "akismet"
    # because WordPressParser expects standard wp-content directory layout, not SVN structure.
    url = "https://plugins.svn.wordpress.org/akismet/trunk/readme.txt?dummy=/plugins/akismet/"
    wp.execute({"url": url, "result_file": str(out_file), "file_lock": lock})
    
    assert out_file.exists(), "Result file was not created"
    data = json.loads(out_file.read_text().strip())
    
    assert data["type"] == "wp_plugin"
    assert data["dependency"] == "akismet"
    assert "version" in data
    wp.cleanup()
