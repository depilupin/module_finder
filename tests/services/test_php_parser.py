"""
Production-grade tests for the PHP daemon (nikic/php-parser) and
PHPParserService (composer.json / composer.lock / raw .php AST).

Coverage goals:
  • composer.json: require, require-dev, both together, nested scoped packages
  • Raw PHP AST: use, require/include, dynamic paths (skipped), $wp_version
  • Edge cases: empty file, syntax error, PHP without opening tag, heredoc
  • Regression: wp_version extraction inside PHP AST daemon
  • Concurrency: shared lock under parallel threads
"""
import json
import threading
import pytest

import src.backend.services.php_parser.service as php_srv
from src.backend.services.php_parser.service import PHPParserService
from tests.conftest import read_results, dep_names, dep_map, require_php


@pytest.fixture(autouse=True)
def fresh_service(base_config):
    svc = PHPParserService()
    svc.initialize(base_config)
    yield svc
    svc.cleanup()


def _run(svc, mocker, url, content, result_file, lock):
    mocker.patch.object(php_srv, "in_memory_fetch", return_value=content)
    svc.execute({"url": url, "result_file": str(result_file), "file_lock": lock})


# ─── composer.json ────────────────────────────────────────────────────────────

class TestComposerJson:

    def test_require_and_require_dev(self, fresh_service, mocker, result_file, lock):
        data = {
            "require": {"laravel/framework": "10.0.0", "guzzlehttp/guzzle": "^7.0"},
            "require-dev": {"phpunit/phpunit": "^9.5"},
        }
        mocker.patch.object(php_srv, "in_memory_fetch", return_value=data)
        fresh_service.execute({"url": "http://x/composer.json",
                               "result_file": str(result_file), "file_lock": lock})
        m = dep_map(read_results(result_file))
        assert m["laravel/framework"] == "10.0.0"
        assert m["guzzlehttp/guzzle"] == "^7.0"
        assert m["phpunit/phpunit"] == "^9.5"

    def test_only_require_dev(self, fresh_service, mocker, result_file, lock):
        data = {"require-dev": {"mockery/mockery": "^1.5"}}
        mocker.patch.object(php_srv, "in_memory_fetch", return_value=data)
        fresh_service.execute({"url": "http://x/composer.json",
                               "result_file": str(result_file), "file_lock": lock})
        assert "mockery/mockery" in dep_names(read_results(result_file))

    def test_empty_composer_json(self, fresh_service, mocker, result_file, lock):
        mocker.patch.object(php_srv, "in_memory_fetch", return_value={})
        fresh_service.execute({"url": "http://x/composer.json",
                               "result_file": str(result_file), "file_lock": lock})
        assert read_results(result_file) == []

    def test_fetch_failure_no_crash(self, fresh_service, mocker, result_file, lock):
        mocker.patch.object(php_srv, "in_memory_fetch", return_value=None)
        fresh_service.execute({"url": "http://x/composer.json",
                               "result_file": str(result_file), "file_lock": lock})
        assert read_results(result_file) == []

    def test_no_duplicates_from_require_and_require_dev_overlap(self, fresh_service, mocker, result_file, lock):
        data = {
            "require": {"psr/log": "^3.0"},
            "require-dev": {"psr/log": "^3.0"},
        }
        mocker.patch.object(php_srv, "in_memory_fetch", return_value=data)
        fresh_service.execute({"url": "http://x/composer.json",
                               "result_file": str(result_file), "file_lock": lock})
        rows = read_results(result_file)
        pkgs = [r["dependency"] for r in rows]
        assert pkgs.count("psr/log") == 1, "Duplicate dep written for overlapping require/require-dev"


# ─── PHP AST (.php files) ─────────────────────────────────────────────────────

@require_php
class TestPhpAst:

    def test_use_statement(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/app.php",
             "<?php\nuse Symfony\\Component\\HttpFoundation\\Request;\n?>",
             result_file, lock)
        assert "Symfony\\Component\\HttpFoundation\\Request" in dep_names(read_results(result_file))

    def test_require_once(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/app.php",
             "<?php\nrequire_once 'vendor/autoload.php';\n?>", result_file, lock)
        assert "vendor/autoload.php" in dep_names(read_results(result_file))

    def test_include(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/app.php",
             "<?php\ninclude 'config.php';\n?>", result_file, lock)
        assert "config.php" in dep_names(read_results(result_file))

    def test_wp_version_extracted(self, fresh_service, mocker, result_file, lock):
        """PHP daemon must also extract $wp_version = 'X.Y.Z'."""
        _run(fresh_service, mocker, "http://x/version.php",
             "<?php\n$wp_version = '6.5.2';\n?>", result_file, lock)
        rows = read_results(result_file)
        wp = [r for r in rows if r.get("type") == "wp_core"]
        assert wp, "wp_core entry not extracted"
        assert wp[0]["version"] == "6.5.2"

    def test_multiple_use_statements(self, fresh_service, mocker, result_file, lock):
        code = (
            "<?php\n"
            "use A\\B\\C;\n"
            "use D\\E\\F;\n"
            "use G\\H\\I;\n"
            "?>"
        )
        _run(fresh_service, mocker, "http://x/app.php", code, result_file, lock)
        names = dep_names(read_results(result_file))
        assert "A\\B\\C" in names
        assert "D\\E\\F" in names
        assert "G\\H\\I" in names

    def test_syntax_error_no_crash(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/broken.php",
             "<?php echo 'unterminated", result_file, lock)
        # Must not throw; result may be empty
        assert read_results(result_file) == []

    def test_empty_php_file(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/empty.php", "<?php ?>", result_file, lock)
        assert read_results(result_file) == []

    def test_php_without_closing_tag(self, fresh_service, mocker, result_file, lock):
        """PHP files often lack a closing ?> — the daemon must handle this."""
        _run(fresh_service, mocker, "http://x/app.php",
             "<?php\nuse Illuminate\\Support\\Facades\\Route;\n",
             result_file, lock)
        assert "Illuminate\\Support\\Facades\\Route" in dep_names(read_results(result_file))


# ─── Concurrency ─────────────────────────────────────────────────────────────

@require_php
class TestPhpParserConcurrency:

    def test_concurrent_writes_no_data_loss(self, fresh_service, mocker, result_file, lock):
        THREADS = 15
        pkgs = [f"Vendor\\Pkg{i}\\Class{i}" for i in range(THREADS)]

        def patched_fetch(url, **kwargs):
            idx = int(url.split("mod_")[1].split(".")[0])
            return f"<?php\nuse {pkgs[idx]};\n?>"

        mocker.patch.object(php_srv, "in_memory_fetch", side_effect=patched_fetch)

        threads = [
            threading.Thread(
                target=fresh_service.execute,
                args=({"url": f"http://x/mod_{i}.php",
                       "result_file": str(result_file), "file_lock": lock},)
            )
            for i in range(THREADS)
        ]
        for t in threads: t.start()
        for t in threads: t.join(timeout=30)

        found = dep_names(read_results(result_file))
        for pkg in pkgs:
            assert pkg in found, f"{pkg} lost under concurrency"
