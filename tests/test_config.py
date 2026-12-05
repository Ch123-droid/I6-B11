import pytest

from i6_b11.config import ConfigError, Settings
from i6_b11.main import main


def test_defaults_when_env_empty():
    s = Settings.from_env({})
    assert s.llm_provider == "ollama"
    assert s.llm_temperature == 0.0
    assert s.random_seed == 42


def test_values_are_parsed_and_normalised():
    s = Settings.from_env(
        {"LLM_PROVIDER": " Ollama ", "LLM_MODEL": "llama3.1:8b", "LLM_TEMPERATURE": "0.7", "RANDOM_SEED": "7"}
    )
    assert (s.llm_provider, s.llm_model, s.llm_temperature, s.random_seed) == (
        "ollama",
        "llama3.1:8b",
        0.7,
        7,
    )


@pytest.mark.parametrize(
    "env",
    [
        {"LLM_PROVIDER": "inconnu"},
        {"LLM_TEMPERATURE": "chaud"},
        {"LLM_TEMPERATURE": "3"},
        {"RANDOM_SEED": "1.5"},
    ],
)
def test_invalid_values_raise(env):
    with pytest.raises(ConfigError):
        Settings.from_env(env)


def test_api_key_hidden_from_repr():
    assert "secret" not in repr(Settings.from_env({"API_KEY": "secret"}))


def test_main_exit_codes(monkeypatch):
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    assert main() == 0
    monkeypatch.setenv("LLM_PROVIDER", "inconnu")
    assert main() == 2
