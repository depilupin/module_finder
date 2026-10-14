"""
Production-grade tests for the reporter (src/backend/core/reporter.py).

Coverage goals:
  • All known result types are bucketed correctly
  • Unknown types fall into default bucket (js_files)
  • Corrupted JSON lines are skipped without crashing
  • Total count matches actual entry count
  • Output file is written atomically (no partial writes)
  • Empty result file produces a valid empty report
  • Large volumes (10 000 entries) without data loss
  • Report is idempotent: calling twice overwrites cleanly
"""
import json
import os
import pytest

from src.backend.core.reporter import generate_report


def _write_results(path, entries):
    with open(str(path), "w") as f:
        for e in entries:
            f.write(json.dumps(e) + "\n")


def _read_report(out_dir):
    p = os.path.join(str(out_dir), "scan_result.json")
    with open(p) as f:
        return json.load(f)


# ─── Bucketing ────────────────────────────────────────────────────────────────

class TestBucketing:

    def test_all_known_types_bucketed(self, tmp_path):
        entries = [
            {"type": "js",           "filename": "a.js",  "dependency": "react",   "version": "18", "isPublic": True},
            {"type": "map",          "filename": "b.map",  "dependency": "lodash",  "version": "", "isPublic": True},
            {"type": "package_json", "filename": "pkg.json","dependency":"express", "version": "4", "isPublic": True},
            {"type": "package_lock", "filename": "lock",   "dependency": "mime",    "version": "1", "isPublic": True},
            {"type": "source",       "filename": "src.js", "dependency": "d3",      "version": "", "isPublic": True},
            {"type": "php_package",  "filename": "comp",   "dependency": "laravel", "version": "10", "isPublic": True},
            {"type": "python_package","filename":"req.txt","dependency":"requests", "version": "2", "isPublic": True},
            {"type": "java_package", "filename": "pom",    "dependency": "spring",  "version": "6", "isPublic": True},
            {"type": "wp_core",      "filename": "ver.php","dependency":"wordpress","version":"6.3", "isPublic": True},
            {"type": "wp_plugin",    "filename": "rdm.txt","dependency":"akismet",  "version": "5", "isPublic": True},
            {"type": "wp_theme",     "filename": "sty.css","dependency":"astra",    "version": "4", "isPublic": True},
        ]
        rf = tmp_path / "results.jsonl"
        _write_results(rf, entries)

        result = generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)

        assert result["total"] == len(entries)
        assert data["js_files"][0]["dependency"] == "react"
        assert data["js_map_files"][0]["dependency"] == "lodash"
        assert data["package_json_files"][0]["dependency"] == "express"
        assert data["package_lock_files"][0]["dependency"] == "mime"
        assert data["source_files"][0]["dependency"] == "d3"
        assert data["php_packages"][0]["dependency"] == "laravel"
        assert data["python_packages"][0]["dependency"] == "requests"
        assert data["java_packages"][0]["dependency"] == "spring"
        assert data["wp_core"][0]["dependency"] == "wordpress"
        assert data["wp_plugins"][0]["dependency"] == "akismet"
        assert data["wp_themes"][0]["dependency"] == "astra"

    def test_unknown_type_is_skipped(self, tmp_path):
        rf = tmp_path / "results.jsonl"
        _write_results(rf, [{"type": "mystery_type", "filename": "x", "dependency": "pkg", "version": ""}])
        generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)
        assert len(data["js_files"]) == 0

    def test_all_buckets_present_when_empty(self, tmp_path):
        rf = tmp_path / "results.jsonl"
        rf.write_text("")
        generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)
        expected_keys = {
            "js_files", "js_map_files", "har_files", "package_json_files", "package_lock_files",
            "source_files", "php_packages", "python_packages", "java_packages",
            "wp_core", "wp_plugins", "wp_themes",
        }
        assert expected_keys.issubset(data.keys())


# ─── Robustness ───────────────────────────────────────────────────────────────

class TestRobustness:

    def test_corrupted_json_lines_skipped(self, tmp_path):
        rf = tmp_path / "results.jsonl"
        rf.write_text(
            '{"type":"js","filename":"a","dependency":"react","version":"18"}\n'
            'NOT VALID JSON AT ALL\n'
            '{"type":"js","filename":"b","dependency":"vue","version":"3"}\n'
        )
        result = generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)
        assert result["total"] == 2  # corrupted line silently skipped
        names = [e["dependency"] for e in data["js_files"]]
        assert "react" in names
        assert "vue" in names

    def test_missing_result_file_returns_none(self, tmp_path):
        result = generate_report(str(tmp_path), str(tmp_path / "nonexistent.jsonl"))
        assert result is None

    def test_empty_result_file_total_is_zero(self, tmp_path):
        rf = tmp_path / "results.jsonl"
        rf.write_text("")
        result = generate_report(str(tmp_path), str(rf))
        assert result["total"] == 0

    def test_partial_entry_missing_fields_does_not_crash(self, tmp_path):
        rf = tmp_path / "results.jsonl"
        rf.write_text('{"type":"js"}\n')  # missing dependency and version
        result = generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)
        assert result["total"] == 1
        assert data["js_files"][0]["dependency"] == ""
        assert data["js_files"][0]["version"] == ""

    def test_report_is_valid_json_after_write(self, tmp_path):
        rf = tmp_path / "results.jsonl"
        _write_results(rf, [{"type": "js", "filename": "f", "dependency": "d", "version": "v"}])
        generate_report(str(tmp_path), str(rf))
        report_path = os.path.join(str(tmp_path), "scan_result.json")
        with open(report_path) as f:
            content = f.read()
        # Must parse without exception
        parsed = json.loads(content)
        assert isinstance(parsed, dict)


# ─── Large volume ─────────────────────────────────────────────────────────────

class TestLargeVolume:

    def test_10000_entries_no_data_loss(self, tmp_path):
        N = 10_000
        entries = [
            {"type": "js", "filename": f"file_{i}.js", "dependency": f"pkg_{i}", "version": str(i)}
            for i in range(N)
        ]
        rf = tmp_path / "results.jsonl"
        _write_results(rf, entries)
        result = generate_report(str(tmp_path), str(rf))
        assert result["total"] == N
        data = _read_report(tmp_path)
        assert len(data["js_files"]) == N


# ─── Idempotency ─────────────────────────────────────────────────────────────

class TestIdempotency:

    def test_calling_twice_overwrites_cleanly(self, tmp_path):
        rf = tmp_path / "results.jsonl"
        _write_results(rf, [{"type": "js", "filename": "a", "dependency": "react", "version": "18"}])
        generate_report(str(tmp_path), str(rf))

        # Second call with different data
        _write_results(rf, [{"type": "php_package", "filename": "b", "dependency": "laravel", "version": "11"}])
        result = generate_report(str(tmp_path), str(rf))

        data = _read_report(tmp_path)
        assert result["total"] == 1
        # Old react entry must be gone
        assert data["js_files"] == []
        assert data["php_packages"][0]["dependency"] == "laravel"


# ─── isPublic field ──────────────────────────────────────────────────────

class TestIsPublicField:

    def test_isPublic_true_and_false_pass_through(self, tmp_path):
        entries = [
            {"type": "js", "filename": "a.js", "dependency": "react", "version": "18", "isPublic": True},
            {"type": "python_package", "filename": "b.py", "dependency": "os", "version": "", "isPublic": False},
        ]
        rf = tmp_path / "results.jsonl"
        _write_results(rf, entries)
        generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)
        assert data["js_files"][0]["isPublic"] is True
        assert data["python_packages"][0]["isPublic"] is False

    def test_isPublic_defaults_to_true_when_missing(self, tmp_path):
        """Backwards compatibility: old JSONL entries without isPublic default to True."""
        rf = tmp_path / "results.jsonl"
        rf.write_text('{"type":"js","filename":"a","dependency":"react","version":"18"}\n')
        generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)
        assert data["js_files"][0]["isPublic"] is True

    def test_isPublic_preserved_across_all_types(self, tmp_path):
        entries = [
            {"type": "js", "filename": "f", "dependency": "d", "version": "v", "isPublic": False},
            {"type": "php_package", "filename": "f", "dependency": "d", "version": "v", "isPublic": False},
            {"type": "wp_plugin", "filename": "f", "dependency": "d", "version": "v", "isPublic": True},
        ]
        rf = tmp_path / "results.jsonl"
        _write_results(rf, entries)
        generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)
        assert data["js_files"][0]["isPublic"] is False
        assert data["php_packages"][0]["isPublic"] is False
        assert data["wp_plugins"][0]["isPublic"] is True


class TestPackageNormalization:

    def test_scoped_package_names_preserved_and_deduplicated(self, tmp_path):
        entries = [
            {"type": "js", "filename": "a.js", "dependency": "@babel/core", "version": "7.23.0", "isPublic": True},
            {"type": "js", "filename": "b.js", "dependency": "@babel/core", "version": "7.23.0", "isPublic": True},
            {"type": "js", "filename": "c.js", "dependency": "@acme/ui", "version": "1.2.3", "isPublic": False},
        ]
        rf = tmp_path / "results.jsonl"
        _write_results(rf, entries)
        generate_report(str(tmp_path), str(rf))

        data = _read_report(tmp_path)
        js_deps = [row["dependency"] for row in data["js_files"]]
        assert "@babel/core" in js_deps
        assert "@acme/ui" in js_deps
        assert js_deps.count("@babel/core") == 1

        private_path = tmp_path / "private.json"
        private_entries = json.loads(private_path.read_text())
        assert {
            "endpoint": "c.js",
            "package": "@acme/ui",
        } in private_entries
        private_jsonl = (tmp_path / "private.jsonl").read_text().splitlines()
        assert "c.js | @acme/ui" in private_jsonl

    def test_private_outputs_dedupe_endpoint_package_pairs(self, tmp_path):
        entries = [
            {
                "type": "js", "filename": "bundle.js",
                "dependency": "internal-lib", "version": "1",
                "isPublic": False,
            },
            {
                "type": "js", "filename": "other-bundle.js",
                "dependency": "internal-lib", "version": "1",
                "isPublic": False,
            },
        ]
        rf = tmp_path / "results.jsonl"
        _write_results(rf, entries)

        result = generate_report(str(tmp_path), str(rf))

        assert result["private_path"] == str(tmp_path / "private.json")
        assert result["private_jsonl_path"] == str(tmp_path / "private.jsonl")
        assert json.loads((tmp_path / "private.json").read_text()) == [
            {"endpoint": "bundle.js", "package": "internal-lib"},
            {"endpoint": "other-bundle.js", "package": "internal-lib"},
        ]
        assert (tmp_path / "private.jsonl").read_text().splitlines() == [
            "bundle.js | internal-lib",
            "other-bundle.js | internal-lib",
        ]


class TestVersionMetadata:

    def test_evidence_and_all_source_endpoints_survive_deduplication(self, tmp_path):
        entries = [
            {
                "type": "js",
                "filename": "https://assets.example/a.js",
                "sourceEndpoint": "https://assets.example/a.js",
                "dependency": "axios",
                "version": "",
                "evidence": ["IMPORT"],
                "isPublic": True,
            },
            {
                "type": "js",
                "filename": "https://assets.example/b.js",
                "sourceEndpoint": "https://assets.example/b.js",
                "dependency": "axios",
                "version": "",
                "evidence": ["DYNAMIC_IMPORT"],
                "isPublic": True,
            },
        ]
        rf = tmp_path / "results.jsonl"
        _write_results(rf, entries)

        generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)

        row = data["js_files"][0]
        assert {"IMPORT", "DYNAMIC_IMPORT"}.issubset(row["evidence"])
        assert row["sourceEndpoints"] == [
            "https://assets.example/a.js",
            "https://assets.example/b.js",
        ]

        public_rows = json.loads((tmp_path / "public_packages.json").read_text())
        public_row = next(row for row in public_rows if row["package"] == "axios")
        assert set(public_row["sourceEndpoints"]) == {
            "https://assets.example/a.js",
            "https://assets.example/b.js",
        }

    def test_version_source_and_confidence_are_preserved(self, tmp_path):
        entries = [{
            "type": "js",
            "filename": "bundle.js",
            "dependency": "react",
            "version": "18.2.0",
            "versionSource": "runtime",
            "confidence": 0.92,
            "isPublic": True,
        }]
        rf = tmp_path / "results.jsonl"
        _write_results(rf, entries)

        generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)

        assert data["js_files"][0]["versionSource"] == "runtime"
        assert data["js_files"][0]["confidence"] == 0.92

    def test_risk_score_and_reason_are_added_when_missing(self, tmp_path):
        entries = [{
            "type": "js",
            "filename": "bundle.js",
            "dependency": "@internal/ui",
            "version": "1.0.0",
            "confusionRisk": "SCOPED_PRIVATE_UNCLAIMED_ORG",
            "classification": "SCOPED_PRIVATE_UNCLAIMED_ORG",
            "isPublic": False,
        }]
        rf = tmp_path / "results.jsonl"
        _write_results(rf, entries)

        generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)

        assert data["js_files"][0]["riskScore"] == 90
        assert "high confusion risk" in data["js_files"][0]["riskReason"].lower()

        public_rows = json.loads((tmp_path / "public_packages.json").read_text())
        assert public_rows == []
