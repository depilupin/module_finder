import os
import pytest
from unittest.mock import MagicMock
from src.backend.core.orchestrator import run_pipeline, _run_parsing_phase

def test_run_parsing_phase(mocker, tmp_path):
    path_file = tmp_path / "paths.txt"
    path_file.write_text("http://test.com/app.js\nhttp://test.com/package.json\nhttp://test.com/wp-includes/version.php\n")
    
    result_file = str(tmp_path / "results.jsonl")
    
    # Mock all parsers
    mock_js = MagicMock()
    mock_php = MagicMock()
    mock_wp = MagicMock()
    mock_py = MagicMock()
    mock_java = MagicMock()
    
    parsers = {
        "js": mock_js,
        "php": mock_php,
        "python": mock_py,
        "java": mock_java,
        "wp": mock_wp
    }
    
    import threading
    lock = threading.Lock()
    
    config = {"extractor": {"max_workers": 2}}
    
    _run_parsing_phase(str(path_file), result_file, parsers, lock, config,
                       lambda x: None, lambda x, y: None, lambda x: None, lambda: None)
                       
    # Ensure correct routing
    assert mock_js.execute.call_count == 2 # app.js and package.json
    assert mock_wp.execute.call_count == 1 # wp-includes/version.php
    assert mock_php.execute.call_count == 0
    assert mock_py.execute.call_count == 0
    assert mock_java.execute.call_count == 0

def test_run_pipeline_full_mock(mocker, tmp_path):
    # Mock ServiceRegistry
    mock_registry = mocker.patch("src.backend.core.orchestrator.ServiceRegistry")
    mock_recon_cls = MagicMock()
    mock_recon_inst = MagicMock()
    
    alive_file = tmp_path / "alive.txt"
    alive_file.write_text("ok")
    paths_file = tmp_path / "paths.txt"
    paths_file.write_text("ok")
    
    mock_recon_inst.execute.return_value = {
        "success": True,
        "alive_file": str(alive_file),
        "paths_file": str(paths_file)
    }
    mock_recon_cls.return_value = mock_recon_inst
    
    # Mock find_root_files
    mocker.patch("src.backend.core.orchestrator.find_root_files")
    
    # Mock _run_parsing_phase
    mock_run_parsing = mocker.patch("src.backend.core.orchestrator._run_parsing_phase")
    
    # Setup registry returns
    def get_service_mock(name):
        if name == "recon": return mock_recon_cls
        m = MagicMock()
        return m
    
    mock_registry.get_service.side_effect = get_service_mock
    
    config = {"extractor": {"max_workers": 2}}
    run_pipeline("1", "test.com", None, "123", str(tmp_path / "out.jsonl"), str(tmp_path), config)
    
    assert mock_recon_inst.execute.call_count == 1
    assert mock_run_parsing.call_count == 1

def test_run_parsing_phase_selective(mocker, tmp_path):
    path_file = tmp_path / "paths.txt"
    path_file.write_text("http://test.com/app.js\nhttp://test.com/app.py\nhttp://test.com/wp-includes/version.php\n")
    
    result_file = str(tmp_path / "results.jsonl")
    
    # We only enable JS and WP parsers, NOT Python
    mock_js = MagicMock()
    mock_wp = MagicMock()
    
    parsers = {
        "js": mock_js,
        "wp": mock_wp
    }
    
    import threading
    lock = threading.Lock()
    
    config = {"extractor": {"max_workers": 2}}
    
    _run_parsing_phase(str(path_file), result_file, parsers, lock, config,
                       lambda x: None, lambda x, y: None, lambda x: None, lambda: None)
                       
    # Ensure ONLY correct and enabled parsers are called, and disabled ones (like python) are skipped cleanly
    assert mock_js.execute.call_count == 1 # app.js
    assert mock_wp.execute.call_count == 1 # wp-includes/version.php
    # python parser not in parsers dictionary, must NOT raise KeyError, must just skip

