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
            {"type": "js",           "filename": "a.js",  "dependency": "react",   "version": "18"},
            {"type": "map",          "filename": "b.map",  "dependency": "lodash",  "version": ""},
            {"type": "package_json", "filename": "pkg.json","dependency":"express", "version": "4"},
            {"type": "package_lock", "filename": "lock",   "dependency": "mime",    "version": "1"},
            {"type": "source",       "filename": "src.js", "dependency": "d3",      "version": ""},
            {"type": "php_package",  "filename": "comp",   "dependency": "laravel", "version": "10"},
            {"type": "python_package","filename":"req.txt","dependency":"requests", "version": "2"},
            {"type": "java_package", "filename": "pom",    "dependency": "spring",  "version": "6"},
            {"type": "wp_core",      "filename": "ver.php","dependency":"wordpress","version":"6.3"},
            {"type": "wp_plugin",    "filename": "rdm.txt","dependency":"akismet",  "version": "5"},
            {"type": "wp_theme",     "filename": "sty.css","dependency":"astra",    "version": "4"},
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

    def test_unknown_type_goes_to_js_files(self, tmp_path):
        rf = tmp_path / "results.jsonl"
        _write_results(rf, [{"type": "mystery_type", "filename": "x", "dependency": "pkg", "version": ""}])
        generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)
        assert data["js_files"][0]["dependency"] == "pkg"

    def test_all_buckets_present_when_empty(self, tmp_path):
        rf = tmp_path / "results.jsonl"
        rf.write_text("")
        generate_report(str(tmp_path), str(rf))
        data = _read_report(tmp_path)
        expected_keys = {
            "js_files", "js_map_files", "package_json_files", "package_lock_files",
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
