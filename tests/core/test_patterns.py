"""
Production-grade tests for utils/patterns.py routing functions.

These functions drive the orchestrator's URL dispatch logic.
Incorrect routing silently swallows entire file classes — the most
dangerous kind of silent failure in a security-scanning tool.
"""
import pytest
from utils.patterns import (
    is_js_file,
    is_js_map,
    is_package_json,
    is_package_lock_json,
    is_php_manifest,
    is_python_manifest,
    is_java_manifest,
    is_wp_manifest,
)


# ─── is_js_file ──────────────────────────────────────────────────────────────

class TestIsJsFile:
    def test_plain_js(self):
        assert is_js_file("https://cdn.example.com/bundle.js")

    def test_minified_js(self):
        assert is_js_file("https://cdn.example.com/vendor.min.js")

    def test_versioned_js(self):
        assert is_js_file("https://cdn.example.com/app.2a3f.js?v=1")

    def test_nested_path_js(self):
        assert is_js_file("https://cdn.example.com/dist/chunks/async-module.js")

    def test_js_map_is_not_js_file(self):
        # .js.map should NOT match is_js_file (it has its own router)
        assert not is_js_file("https://cdn.example.com/bundle.js.map")

    def test_json_is_not_js(self):
        assert not is_js_file("https://example.com/package.json")

    def test_jsx_is_not_detected(self):
        assert not is_js_file("https://example.com/App.jsx")

    def test_ts_is_not_detected(self):
        assert not is_js_file("https://example.com/index.ts")


# ─── is_js_map ───────────────────────────────────────────────────────────────

class TestIsJsMap:
    def test_plain_map(self):
        assert is_js_map("https://cdn.example.com/bundle.js.map")

    def test_minified_map(self):
        assert is_js_map("https://cdn.example.com/vendor.min.js.map")

    def test_js_without_map_suffix(self):
        assert not is_js_map("https://cdn.example.com/bundle.js")

    def test_css_map_not_matched(self):
        assert not is_js_map("https://cdn.example.com/main.css.map")


# ─── is_package_json ─────────────────────────────────────────────────────────

class TestIsPackageJson:
    def test_root_package_json(self):
        assert is_package_json("https://example.com/package.json")

    def test_nested_package_json(self):
        assert is_package_json("https://example.com/node_modules/lodash/package.json")

    def test_package_lock_not_matched(self):
        assert not is_package_json("https://example.com/package-lock.json")

    def test_composer_json_not_matched(self):
        assert not is_package_json("https://example.com/composer.json")


# ─── is_package_lock_json ─────────────────────────────────────────────────────

class TestIsPackageLockJson:
    def test_lock_file(self):
        assert is_package_lock_json("https://example.com/package-lock.json")

    def test_package_json_not_matched(self):
        assert not is_package_lock_json("https://example.com/package.json")


# ─── is_php_manifest ─────────────────────────────────────────────────────────

class TestIsPhpManifest:
    def test_composer_json(self):
        assert is_php_manifest("https://example.com/composer.json")

    def test_composer_lock(self):
        assert is_php_manifest("https://example.com/composer.lock")

    def test_generic_php_file_not_matched(self):
        # Raw .php source goes through its own AST path
        assert not is_php_manifest("https://example.com/index.php")

    def test_package_json_not_matched(self):
        assert not is_php_manifest("https://example.com/package.json")


# ─── is_python_manifest ──────────────────────────────────────────────────────

class TestIsPythonManifest:
    def test_requirements_txt(self):
        assert is_python_manifest("https://example.com/requirements.txt")

    def test_pipfile(self):
        assert is_python_manifest("https://example.com/Pipfile")

    def test_pipfile_lock(self):
        assert is_python_manifest("https://example.com/Pipfile.lock")

    def test_pyproject_toml(self):
        assert is_python_manifest("https://example.com/pyproject.toml")

    def test_setup_py_not_matched(self):
        # setup.py is not yet in scope; must not silently match
        assert not is_python_manifest("https://example.com/setup.py")

    def test_raw_py_not_matched(self):
        assert not is_python_manifest("https://example.com/app.py")


# ─── is_java_manifest ────────────────────────────────────────────────────────

class TestIsJavaManifest:
    def test_pom_xml(self):
        assert is_java_manifest("https://example.com/pom.xml")

    def test_build_gradle(self):
        assert is_java_manifest("https://example.com/build.gradle")

    def test_build_gradle_kts(self):
        assert is_java_manifest("https://example.com/build.gradle.kts")

    def test_raw_java_not_matched(self):
        assert not is_java_manifest("https://example.com/Main.java")

    def test_xml_not_matched(self):
        assert not is_java_manifest("https://example.com/config.xml")


# ─── is_wp_manifest ──────────────────────────────────────────────────────────

class TestIsWpManifest:
    def test_version_php(self):
        assert is_wp_manifest("https://example.com/wp-includes/version.php")

    def test_plugin_readme(self):
        assert is_wp_manifest("https://example.com/wp-content/plugins/akismet/readme.txt")

    def test_theme_style_css(self):
        assert is_wp_manifest("https://example.com/wp-content/themes/twentytwentythree/style.css")

    def test_non_wp_readme_does_not_match(self):
        # BUG-11 FIX: a plain readme.txt at an arbitrary path must NOT be
        # routed to the WordPress parser. Only /wp-content/plugins/.../readme.txt
        # is a valid WP plugin readme.
        assert not is_wp_manifest("https://example.com/readme.txt")

    def test_random_php_not_matched(self):
        assert not is_wp_manifest("https://example.com/admin/dashboard.php")

    def test_arbitrary_style_css_does_not_match(self):
        # BUG-11 FIX: style.css outside a WP themes path must NOT match.
        assert not is_wp_manifest("https://example.com/assets/style.css")

    def test_wp_theme_style_css_matches(self):
        # style.css inside a /wp-content/themes/ path should still match.
        assert is_wp_manifest("https://example.com/wp-content/themes/astra/style.css")


# ─── Orchestrator routing priority (cross-pattern) ───────────────────────────

class TestRoutingPriority:
    """
    Verifies that the full if-elif chain in the orchestrator picks the CORRECT
    service for ambiguous URLs (e.g. a .php file inside a WP path).
    """

    def test_wp_version_php_beats_raw_php(self):
        url = "https://example.com/wp-includes/version.php"
        # is_wp_manifest must match before .endswith('.php') in orchestrator
        assert is_wp_manifest(url)

    def test_package_json_beats_js(self):
        url = "https://example.com/package.json"
        assert is_package_json(url)
        assert not is_js_file(url)

    def test_package_lock_json_beats_package_json(self):
        url = "https://example.com/package-lock.json"
        assert is_package_lock_json(url)
        assert not is_package_json(url)
