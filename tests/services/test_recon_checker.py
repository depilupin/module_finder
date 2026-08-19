import pytest
import os
from unittest.mock import MagicMock
from src.backend.services.recon.checker import find_root_files

def test_find_root_files(mocker, tmp_path):
    # Mock subprocess.Popen
    mock_popen_cls = mocker.patch('subprocess.Popen')
    mock_process = MagicMock()
    mock_process.stdout = ["http://test1.com/package.json\n", "http://test2.com/composer.json\n"]
    mock_popen_cls.return_value = mock_process

    alive_file = tmp_path / "alive.txt"
    alive_file.write_text("http://test1.com\nhttp://test2.com\n")
    paths_file = tmp_path / "paths.txt"
    
    config = {"checker": {"threads": 50, "timeout": 10}}
    find_root_files(str(alive_file), str(paths_file), config)
    
    lines = paths_file.read_text().splitlines()
    assert "http://test1.com/package.json" in lines
    assert "http://test2.com/composer.json" in lines
    
    # Assert httpx-toolkit was called correctly
    args, kwargs = mock_popen_cls.call_args
    cmd = args[0]
    assert cmd[0] == "httpx-toolkit"
    assert cmd[1] == "-l"
    assert cmd[2] == str(alive_file)
    assert "-path" in cmd

