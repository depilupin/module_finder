import os

from utils.env import load_env


def test_load_env_parses_file_and_never_overrides_real_environment(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\n\nMF_TEST_A=plain\nexport MF_TEST_B=\"quoted value\"\n"
        "MF_TEST_C=value # inline comment\nMF_TEST_EMPTY=\nMF_TEST_SET=from-file\nnot a line\n"
    )
    for key in ("MF_TEST_A", "MF_TEST_B", "MF_TEST_C", "MF_TEST_EMPTY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("MF_TEST_SET", "from-shell")

    load_env(str(env_file))

    assert os.environ["MF_TEST_A"] == "plain"
    assert os.environ["MF_TEST_B"] == "quoted value"
    assert os.environ["MF_TEST_C"] == "value"
    assert os.environ["MF_TEST_EMPTY"] == ""
    assert os.environ["MF_TEST_SET"] == "from-shell"
    for key in ("MF_TEST_A", "MF_TEST_B", "MF_TEST_C", "MF_TEST_EMPTY"):
        monkeypatch.delenv(key)


def test_missing_env_file_is_ignored(tmp_path):
    load_env(str(tmp_path / "nope.env"))
