import pytest
from unittest.mock import MagicMock
from utils.fetcher import in_memory_fetch, registry_check

def test_fetch_success(mocker):
    mock_get = mocker.patch("requests.Session.get")
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.text = "success data"
    mock_get.return_value = mock_response

    result = in_memory_fetch("http://test.com/data.txt")
    assert result == "success data"


def test_fetch_uses_tls_verification_by_default(mocker):
    mock_get = mocker.patch("requests.Session.get")
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.text = "success data"
    mock_get.return_value = mock_response

    in_memory_fetch("https://test.com/data.txt")
    assert mock_get.call_args.kwargs["verify"] is True


def test_registry_check_uses_tls_verification_by_default(mocker):
    mock_request = mocker.patch("requests.Session.request")
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_request.return_value = mock_response

    registry_check("https://example.com/package")
    assert mock_request.call_args.kwargs["verify"] is True


@pytest.mark.parametrize(
    ("status_code", "expected"),
    [(200, True), (404, False), (403, None), (429, None), (500, None)],
)
def test_registry_check_only_classifies_definitive_statuses(
    mocker, status_code, expected
):
    mock_request = mocker.patch("requests.Session.request")
    mock_response = MagicMock()
    mock_response.status_code = status_code
    mock_request.return_value = mock_response

    assert registry_check("https://example.com/package") is expected


def test_fetch_json_success(mocker):
    mock_get = mocker.patch("requests.Session.get")
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"key": "value"}
    mock_get.return_value = mock_response

    result = in_memory_fetch("http://test.com/data.json", as_json=True)
    assert result == {"key": "value"}

def test_fetch_404_silent(mocker, capsys):
    mock_get = mocker.patch("requests.Session.get")
    mock_response = MagicMock()
    mock_response.status_code = 404
    mock_response.raise_for_status.side_effect = Exception("404 Not Found")
    mock_get.return_value = mock_response

    result = in_memory_fetch("http://test.com/missing.txt", silent=True)
    assert result is None
    # Ensure it didn't print any logs because silent=True
    captured = capsys.readouterr()
    assert "404 Not Found" not in captured.out
    assert "404 Not Found" not in captured.err

def test_fetch_timeout(mocker):
    mock_get = mocker.patch("requests.Session.get")
    import requests
    mock_get.side_effect = requests.exceptions.Timeout("Connection timed out")

    result = in_memory_fetch("http://test.com/timeout.txt", silent=True)
    assert result is None

def test_fetch_json_decode_error(mocker):
    mock_get = mocker.patch("requests.Session.get")
    mock_response = MagicMock()
    mock_response.status_code = 200
    import json
    mock_response.json.side_effect = json.JSONDecodeError("Expecting value", "", 0)
    mock_get.return_value = mock_response

    result = in_memory_fetch("http://test.com/bad.json", as_json=True, silent=True)
    assert result is None
