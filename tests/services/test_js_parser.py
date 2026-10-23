"""
Production-grade tests for the JS parser service.

Coverage goals:
  • package.json: all dependency sections, scoped packages, bundledDeps list
  • package-lock.json: v2/v3 format, scoped packages, root entry skipped
  • source map (.js.map): node_modules extraction, scoped packages
  • JS AST (Meriyah): ES module imports, CommonJS require, dynamic require
  • Edge cases: empty files, malformed JSON, fetch failure
  • Deduplication: same package in multiple sections
  • Concurrency: 15 threads writing to shared result file
"""
import json
import threading
import pytest

import src.backend.services.js_parser.service as js_srv
from src.backend.services.js_parser.service import JSParserService
from src.backend.services.js_parser.parsers.json_map_parser import (
    extract_dependencies_from_package_json,
    extract_dependencies_from_package_lock_json,
    extract_dependencies_from_js_map,
    extract_dependencies_from_har,
)
import src.backend.services.js_parser.parsers.json_map_parser as json_map_mod
from tests.conftest import read_results, dep_names, dep_map, require_node

# The correct patch target for functions in json_map_parser.py which do:
#   from utils.fetcher import in_memory_fetch
JSON_MAP_FETCH = "src.backend.services.js_parser.parsers.json_map_parser.in_memory_fetch"


@pytest.fixture(autouse=True)
def fresh_service(base_config):
    svc = JSParserService()
    svc.initialize(base_config)
    yield svc
    svc.cleanup()


# ─── package.json ─────────────────────────────────────────────────────────────

class TestPackageJson:

    def test_all_dependency_sections(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {
            "dependencies": {"react": "18.2.0"},
            "devDependencies": {"jest": "^29.0"},
            "peerDependencies": {"react-dom": ">=18"},
            "optionalDependencies": {"fsevents": "^2.3"},
        }
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_package_json("http://x/package.json", out, None, lock)
        m = dep_map(read_results(out))
        assert m["react"] == "18.2.0"
        assert m["jest"] == "^29.0"
        assert m["react-dom"] == ">=18"
        assert m["fsevents"] == "^2.3"

    def test_scoped_packages(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {"dependencies": {"@babel/core": "7.23.0", "@types/node": "^20.0"}}
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_package_json("http://x/package.json", out, None, lock)
        names = dep_names(read_results(out))
        assert "@babel/core" in names
        assert "@types/node" in names

    def test_bundled_dependencies_list_format(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {"bundledDependencies": ["lodash", "moment"]}
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_package_json("http://x/package.json", out, None, lock)
        names = dep_names(read_results(out))
        assert "lodash" in names
        assert "moment" in names

    def test_no_duplicates_across_sections(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {
            "dependencies": {"lodash": "4.17.21"},
            "devDependencies": {"lodash": "4.17.21"},
        }
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_package_json("http://x/package.json", out, None, lock)
        rows = read_results(out)
        assert [r["dependency"] for r in rows].count("lodash") == 1

    def test_empty_package_json(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        mocker.patch(JSON_MAP_FETCH, return_value={})
        extract_dependencies_from_package_json("http://x/package.json", out, None, lock)
        assert read_results(out) == []

    def test_fetch_failure_no_crash(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        mocker.patch(JSON_MAP_FETCH, return_value=None)
        extract_dependencies_from_package_json("http://x/package.json", out, None, lock)
        assert read_results(out) == []


# ─── package-lock.json ────────────────────────────────────────────────────────

class TestPackageLockJson:

    def test_v2_format(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {
            "lockfileVersion": 2,
            "packages": {
                "": {"name": "myapp", "version": "1.0.0"},
                "node_modules/express": {"version": "4.18.2"},
                "node_modules/lodash": {"version": "4.17.21"},
            }
        }
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_package_lock_json("http://x/package-lock.json", out, None, lock)
        rows = read_results(out)
        m = dep_map(rows)
        assert m["express"] == "4.18.2"
        assert m["lodash"] == "4.17.21"
        assert "" not in m, "Root project entry must be skipped"
        express = next(row for row in rows if row["dependency"] == "express")
        assert express["sourceEndpoint"] == "http://x/package-lock.json"
        assert {"PACKAGE_LOCK", "NODE_MODULES"}.issubset(express["evidence"])

    def test_scoped_packages_in_lock(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {
            "packages": {
                "node_modules/@babel/core": {"version": "7.23.0"},
                "node_modules/@types/node": {"version": "20.0.0"},
            }
        }
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_package_lock_json("http://x/package-lock.json", out, None, lock)
        names = dep_names(read_results(out))
        assert "@babel/core" in names
        assert "@types/node" in names

    def test_no_duplicates_in_lock(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {
            "packages": {
                "node_modules/react": {"version": "18.2.0"},
                "node_modules/some-pkg/node_modules/react": {"version": "17.0.2"},
                "node_modules/other/node_modules/react": {"version": "18.2.0"},
            }
        }
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_package_lock_json("http://x/package-lock.json", out, None, lock)
        rows = read_results(out)
        # Each installed version is kept (nested copies matter for vulnerability
        # correlation), but identical name+version pairs are written once.
        assert sorted((r["dependency"], r["version"]) for r in rows) == [
            ("react", "17.0.2"), ("react", "18.2.0"),
        ]

    def test_v1_lockfile_dependencies_tree(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {
            "lockfileVersion": 1,
            "dependencies": {
                "express": {"version": "4.17.1", "dependencies": {
                    "debug": {"version": "2.6.9"},
                }},
                "@acme/internal": {"version": "1.0.0"},
            },
        }
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_package_lock_json("http://x/package-lock.json", out, None, lock)
        assert dep_map(read_results(out)) == {
            "express": "4.17.1", "debug": "2.6.9", "@acme/internal": "1.0.0",
        }

    def test_workspace_entries_use_declared_name(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {
            "packages": {
                "": {"name": "root"},
                "packages/ui": {"name": "@acme/ui", "version": "0.1.0"},
                "packages/unnamed": {"version": "0.0.1"},
                "node_modules/@acme/ui": {"resolved": "packages/ui", "link": True},
            }
        }
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_package_lock_json("http://x/package-lock.json", out, None, lock)
        names = dep_names(read_results(out))
        assert "@acme/ui" in names
        assert "packages" not in names

    def test_empty_lock_file(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        mocker.patch(JSON_MAP_FETCH, return_value={"packages": {}})
        extract_dependencies_from_package_lock_json("http://x/package-lock.json", out, None, lock)
        assert read_results(out) == []


# ─── Source maps (.js.map) ────────────────────────────────────────────────────

class TestHar:

    def test_har_entries_produce_package_names(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {
            "log": {
                "entries": [
                    {"request": {"url": "https://cdn.jsdelivr.net/npm/react@18.2.0/index.js"}, "response": {"content": {"text": "import 'lodash';"}}},
                    {"request": {"url": "https://example.com/@babel/runtime/helpers.js"}, "response": {"content": {"text": ""}}},
                ]
            }
        }
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_har("http://x/trace.har", out, None, lock)
        rows = read_results(out)
        names = dep_names(rows)
        assert "react" in names
        assert "lodash" in names
        assert "@babel/runtime" in names
        react = next(row for row in rows if row["dependency"] == "react")
        assert react["sourceEndpoint"] == "https://cdn.jsdelivr.net/npm/react@18.2.0/index.js"
        assert "HAR_REQUEST_URL" in react["evidence"]


class TestJsMap:

    def test_node_modules_extracted(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {"sources": [
            "webpack://./node_modules/react/index.js",
            "webpack://./node_modules/lodash/cloneDeep.js",
        ]}
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_js_map("http://x/bundle.js.map", out, None, lock)
        names = dep_names(read_results(out))
        assert "react" in names
        assert "lodash" in names

    def test_scoped_package_from_map(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {"sources": ["webpack://./node_modules/@babel/runtime/helpers/asyncToGenerator.js"]}
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_js_map("http://x/bundle.js.map", out, None, lock)
        names = dep_names(read_results(out))
        assert "@babel/runtime" in names

    def test_pnpm_store_path_from_map(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {"sources": [
            "webpack://./node_modules/.pnpm/react@18.2.0/node_modules/react/index.js",
            "webpack://./node_modules/.pnpm/@babel+runtime@7.23.0/node_modules/@babel/runtime/helpers/asyncToGenerator.js",
        ]}
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_js_map("http://x/bundle.js.map", out, None, lock)
        names = dep_names(read_results(out))
        assert "react" in names
        assert "@babel/runtime" in names

    def test_nested_node_modules_path_from_map(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {"sources": [
            "webpack:///node_modules/outer/node_modules/react/index.js",
            "webpack:///node_modules/outer/node_modules/@babel/runtime/helpers/asyncToGenerator.js",
        ]}
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_js_map("http://x/bundle.js.map", out, None, lock)
        names = dep_names(read_results(out))
        assert "react" in names
        assert "@babel/runtime" in names

    def test_non_node_modules_sources_ignored(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        data = {"sources": ["webpack://./src/App.js", "webpack://./components/Header.jsx"]}
        mocker.patch(JSON_MAP_FETCH, return_value=data)
        extract_dependencies_from_js_map("http://x/bundle.js.map", out, None, lock)
        assert read_results(out) == []

    def test_empty_sources_list(self, tmp_path, lock, mocker):
        out = str(tmp_path / "out.jsonl")
        mocker.patch(JSON_MAP_FETCH, return_value={"sources": []})
        extract_dependencies_from_js_map("http://x/bundle.js.map", out, None, lock)
        assert read_results(out) == []


# ─── JS AST (Meriyah) ─────────────────────────────────────────────────────────

@require_node
class TestJsAst:

    def _js_run(self, svc, mocker, code, out, lock):
        mock_resp = mocker.MagicMock()
        mock_resp.status_code = 200
        mock_resp.content = code.encode("utf-8")
        mock_resp.text = code
        mocker.patch("requests.Session.get", return_value=mock_resp)
        svc.execute({"type": "js", "url": "http://x/bundle.js",
                     "result_file": out, "file_lock": lock, "dynamic_tasks_queue": None})

    def test_esm_import(self, fresh_service, mocker, tmp_path, lock):
        out = str(tmp_path / "out.jsonl")
        self._js_run(fresh_service, mocker,
                     "import { useState } from 'react';\nimport axios from 'axios';",
                     out, lock)
        names = dep_names(read_results(out))
        assert "react" in names
        assert "axios" in names

    def test_cjs_require(self, fresh_service, mocker, tmp_path, lock):
        out = str(tmp_path / "out.jsonl")
        self._js_run(fresh_service, mocker,
                     "const express = require('express');\nconst _ = require('lodash');",
                     out, lock)
        names = dep_names(read_results(out))
        assert "express" in names
        assert "lodash" in names

    def test_dynamic_import_and_require_evidence_are_retained(self, fresh_service, mocker, tmp_path, lock):
        out = str(tmp_path / "out.jsonl")
        self._js_run(
            fresh_service,
            mocker,
            "import axios from 'axios';\n"
            "const later = import('axios');\n"
            "const lodash = require('axios');",
            out,
            lock,
        )
        row = next(row for row in read_results(out) if row["dependency"] == "axios")
        assert {"IMPORT", "DYNAMIC_IMPORT", "REQUIRE"}.issubset(row["evidence"])
        assert row["sourceEndpoint"] == "http://x/bundle.js"

    def test_syntax_error_no_crash(self, fresh_service, mocker, tmp_path, lock):
        out = str(tmp_path / "out.jsonl")
        self._js_run(fresh_service, mocker, "const x = { unclosed:", out, lock)
        assert read_results(out) == []

    def test_short_packages_allowlist_preserved(self, fresh_service, mocker, tmp_path, lock):
        out = str(tmp_path / "out.jsonl")
        # 'ws' and 'got' are in the allowlist; 'ab' and 'zz' are not
        code = "import ws from 'ws';\nimport got from 'got';\nimport ab from 'ab';\nimport zz from 'zz';"
        self._js_run(fresh_service, mocker, code, out, lock)
        names = dep_names(read_results(out))
        assert "ws" in names
        assert "got" in names
        assert "ab" not in names
        assert "zz" not in names

    def test_generic_version_property_ignored(self, fresh_service, mocker, tmp_path, lock):
        out = str(tmp_path / "out.jsonl")
        code = (
            "api.version = '1.0.0';\n"
            "config.version = '2.0.0';\n"
            "schema.version = '3.0.0';\n"
            "app.version = '4.0.0';\n"
        )
        self._js_run(fresh_service, mocker, code, out, lock)
        names = dep_names(read_results(out))
        assert "api" not in names
        assert "config" not in names
        assert "schema" not in names
        assert "app" not in names

    def test_valid_library_version_extracted(self, fresh_service, mocker, tmp_path, lock):
        out = str(tmp_path / "out.jsonl")
        code = (
            "React.version = '18.2.0';\n"
            "const axios = require('axios');\n"
            "axios.version = '1.6.0';\n"
        )
        self._js_run(fresh_service, mocker, code, out, lock)
        results = read_results(out)
        m = dep_map(results)
        assert m.get("react") == "18.2.0"
        assert m.get("axios") == "1.6.0"

    def test_frontend_internal_paths_ignored(self, fresh_service, mocker, tmp_path, lock):
        out = str(tmp_path / "out.jsonl")
        code = (
            "import { api } from 'services/api';\n"
            "import { User } from 'models/user';\n"
            "import { useTheme } from 'hooks/useTheme';\n"
            "import { Header } from 'components/Header';\n"
            "import lodash from 'lodash';\n"
        )
        self._js_run(fresh_service, mocker, code, out, lock)
        names = dep_names(read_results(out))
        assert "lodash" in names
        assert not any(n.startswith("services/") for n in names)
        assert not any(n.startswith("models/") for n in names)
        assert not any(n.startswith("hooks/") for n in names)
        assert not any(n.startswith("components/") for n in names)

    def test_template_and_amd_false_positives_filtered(self, fresh_service, mocker, tmp_path, lock):
        out = str(tmp_path / "out.jsonl")
        code = (
            "define(['exports', 'require', 'module', 'facets_item_cell_list.tpl', "
            "'LiveOrder.Model', 'Cart.Detailed.View', 'Backbone.Plugin.{Your neeeded plugin}', "
            "'vault/adapters/application', 'core/components/alert-inline', 'lodash'], function() {});\n"
        )
        self._js_run(fresh_service, mocker, code, out, lock)
        names = dep_names(read_results(out))
        assert "lodash" in names
        assert "facets_item_cell_list.tpl" not in names
        assert "exports" not in names
        assert "require" not in names
        assert "module" not in names
        assert "LiveOrder.Model" not in names
        assert "Cart.Detailed.View" not in names
        assert "vault/adapters/application" not in names
        assert "core/components/alert-inline" not in names
        assert not any("{" in n for n in names)



# ─── Concurrency ─────────────────────────────────────────────────────────────

class TestJsParserConcurrency:

    def test_concurrent_package_json_no_data_loss(self, fresh_service, mocker, tmp_path, lock):
        THREADS = 15
        pkgs = [f"pkg-{i}" for i in range(THREADS)]
        out = str(tmp_path / "out.jsonl")

        def patched_fetch(url, **kwargs):
            idx = int(url.split("pkg")[1].split("/")[0])
            return {idx: None, "dependencies": {f"pkg-{idx}": f"{idx}.0.0"}}

        def thread_fn(i):
            data = {"dependencies": {f"pkg-{i}": f"{i}.0.0"}}
            mocker.patch(JSON_MAP_FETCH, return_value=data)
            extract_dependencies_from_package_json(
                f"http://x/pkg{i}/package.json", out, None, lock)

        threads = [threading.Thread(target=thread_fn, args=(i,)) for i in range(THREADS)]
        for t in threads: t.start()
        for t in threads: t.join(timeout=30)

        names = dep_names(read_results(out))
        for pkg in pkgs:
            assert pkg in names, f"{pkg} was lost under concurrency"
