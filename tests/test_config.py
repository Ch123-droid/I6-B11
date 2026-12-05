import pytest

from i6_b11.config import DEFAULT_MODEL, ConfigError, Settings
from i6_b11.main import main


def test_defaults_when_env_empty():
    s = Settings.from_env({})
    assert s.llm_provider == "ollama"
    assert s.llm_model == DEFAULT_MODEL
    assert s.llm_temperature == 0.0
    assert s.random_seed == 42
    assert s.date_gel == ""
    assert s.llm_enabled


def test_values_are_parsed_and_normalised():
    s = Settings.from_env(
        {
            "LLM_PROVIDER": " Aucun ",
            "LLM_MODEL": "m:1b",
            "LLM_TEMPERATURE": "0.7",
            "RANDOM_SEED": "7",
            "DATE_GEL": "2026-11-15",
        }
    )
    assert (s.llm_provider, s.llm_model, s.llm_temperature, s.random_seed, s.date_gel) == (
        "aucun",
        "m:1b",
        0.7,
        7,
        "2026-11-15",
    )
    assert not s.llm_enabled


@pytest.mark.parametrize(
    "env",
    [
        {"LLM_PROVIDER": "inconnu"},
        {"LLM_TEMPERATURE": "chaud"},
        {"LLM_TEMPERATURE": "3"},
        {"RANDOM_SEED": "1.5"},
        {"DATE_GEL": "15/11/2026"},
    ],
)
def test_invalid_values_raise(env):
    with pytest.raises(ConfigError):
        Settings.from_env(env)


def test_secrets_hidden_from_repr():
    r = repr(Settings.from_env({"NEO4J_PASSWORD": "motdepasse", "NVD_API_KEY": "cle"}))
    assert "motdepasse" not in r
    assert "cle'" not in r


def test_main_exit_codes(monkeypatch):
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    assert main([]) == 0
    monkeypatch.setenv("LLM_PROVIDER", "inconnu")
    assert main([]) == 2
