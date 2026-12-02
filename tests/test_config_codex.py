"""config_codex.sh renders a valid config.toml from env vars."""
import subprocess
import tomllib
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "config_codex.sh"
TEMPLATE = Path(__file__).resolve().parents[1] / "configs" / "codex.template.toml"


@pytest.mark.skipif(not SCRIPT.exists(), reason="script not created yet")
def test_render(tmp_path):
    out = tmp_path / "config.toml"
    env = {
        "PATH": "/usr/bin:/bin",
        "CODEX_HOME": str(tmp_path),
        "CODEX_BASE_URL": "https://example.openai.azure.com/openai/v1",
        "CODEX_WIRE_API": "responses",
        "CODEX_REASONING_EFFORT": "high",
        "CODEX_MEDIUM_MODEL": "gpt-5-codex",
    }
    subprocess.run(["bash", str(SCRIPT), str(TEMPLATE), str(out)],
                   check=True, env=env)
    text = out.read_text()
    assert 'base_url = "https://example.openai.azure.com/openai/v1"' in text
    assert 'wire_api = "responses"' in text
    assert 'env_key = "CODEX_API_KEY"' in text
    assert 'model_reasoning_effort = "high"' in text
    assert "${" not in text  # every placeholder substituted


@pytest.mark.skipif(not SCRIPT.exists(), reason="script not created yet")
def test_render_uses_defaults(tmp_path):
    out = tmp_path / "config.toml"
    env = {"PATH": "/usr/bin:/bin", "CODEX_HOME": str(tmp_path)}
    subprocess.run(["bash", str(SCRIPT), str(TEMPLATE), str(out)],
                   check=True, env=env)
    text = out.read_text()
    assert 'base_url = "https://api.openai.com/v1"' in text
    assert "${" not in text
    config = tomllib.loads(text)
    assert "daybreak" not in config
    assert "model_catalog_url" not in config["model_providers"]["vigilo"]


@pytest.mark.parametrize("program,enabled", [
    ("standard", False), ("daybreak_blue", True), ("daybreak_red", True),
])
@pytest.mark.parametrize("catalog", ["", "https://gateway.example/catalog?team=security&v=1"])
def test_daybreak_config(tmp_path, program, enabled, catalog):
    out = tmp_path / "config.toml"
    env = {"PATH": "/usr/bin:/bin", "CODEX_HOME": str(tmp_path),
           "CODEX_CYBER_ACCESS_PROGRAM": program, "CODEX_MODEL_CATALOG_URL": catalog}
    subprocess.run(["bash", str(SCRIPT), str(TEMPLATE), str(out)], check=True, env=env)
    config = tomllib.loads(out.read_text())
    assert config["daybreak"] is enabled
    provider = config["model_providers"]["vigilo"]
    assert provider["capabilities"]["cyber_access_programs"] is True
    assert provider["requires_openai_auth"] is True
    assert provider["model_catalog_url"] == (
        catalog or "https://chatgpt.com/backend-api/codex/models")


def test_chatgpt_plan_config(tmp_path):
    out = tmp_path / "config.toml"
    env = {"PATH": "/usr/bin:/bin", "CODEX_HOME": str(tmp_path),
           "VIGILO_CODEX_AUTH": "chatgpt_plan",
           "CODEX_CYBER_ACCESS_PROGRAM": "daybreak_blue"}
    subprocess.run(["bash", str(SCRIPT), str(TEMPLATE), str(out)], check=True, env=env)
    config = tomllib.loads(out.read_text())
    assert config["daybreak"] is True
    assert config["model"] == "gpt-5-codex"
    assert "model_provider" not in config


@pytest.mark.parametrize("program,wire", [("blue", "responses"), ("daybreak_blue", "chat"),
                                          ("standard", "chat")])
def test_invalid_daybreak_config_fails(tmp_path, program, wire):
    result = subprocess.run(
        ["bash", str(SCRIPT), str(TEMPLATE)], capture_output=True, text=True,
        env={"PATH": "/usr/bin:/bin", "CODEX_HOME": str(tmp_path),
             "CODEX_CYBER_ACCESS_PROGRAM": program, "CODEX_WIRE_API": wire})
    assert result.returncode != 0
    assert "CODEX_CYBER_ACCESS_PROGRAM" in result.stderr
    assert not (tmp_path / "config.toml").exists()


def _render_base_url(tmp_path, base_url):
    out = tmp_path / "config.toml"
    env = {
        "PATH": "/usr/bin:/bin",
        "CODEX_HOME": str(tmp_path),
        "CODEX_BASE_URL": base_url,
    }
    subprocess.run(["bash", str(SCRIPT), str(TEMPLATE), str(out)],
                   check=True, env=env)
    return out.read_text()


@pytest.mark.skipif(not SCRIPT.exists(), reason="script not created yet")
def test_appends_missing_version_path(tmp_path):
    # No /v1 in the operator's value -> config-codex must add it.
    text = _render_base_url(tmp_path, "https://example.openai.azure.com/openai")
    assert 'base_url = "https://example.openai.azure.com/openai/v1"' in text


@pytest.mark.skipif(not SCRIPT.exists(), reason="script not created yet")
def test_trailing_whitespace_does_not_double_version_path(tmp_path):
    # Regression: a stray trailing space defeated the "*/v1" glob and produced
    # ".../openai/v1 /v1/responses" (404). Whitespace must be trimmed, and the
    # single existing /v1 preserved — never doubled, never left with a space.
    text = _render_base_url(tmp_path, "https://example.openai.azure.com/openai/v1  ")
    assert 'base_url = "https://example.openai.azure.com/openai/v1"' in text
    assert "/v1/v1" not in text
    assert "/v1 " not in text


@pytest.mark.skipif(not SCRIPT.exists(), reason="script not created yet")
def test_crlf_carriage_return_is_trimmed(tmp_path):
    # A CR from a CRLF-terminated .env line is whitespace too.
    text = _render_base_url(tmp_path, "https://example.openai.azure.com/openai/v1\r")
    assert 'base_url = "https://example.openai.azure.com/openai/v1"' in text
    assert "\\r" not in text and "\r" not in text
