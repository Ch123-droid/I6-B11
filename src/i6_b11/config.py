"""Configuration lue depuis l'environnement (fichier `.env` en local, variables en CI).

Un seul endroit lit les variables : le reste du code reçoit un objet `Settings` typé.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field

SUPPORTED_PROVIDERS = frozenset({"ollama", "openai_compatible"})
DEFAULT_PROVIDER = "ollama"
DEFAULT_OLLAMA_URL = "http://ollama:11434"
DEFAULT_SEED = 42


class ConfigError(ValueError):
    """Variable d'environnement absente ou invalide."""


@dataclass(frozen=True, slots=True)
class Settings:
    llm_provider: str = DEFAULT_PROVIDER
    llm_model: str = ""
    llm_temperature: float = 0.0
    ollama_base_url: str = DEFAULT_OLLAMA_URL
    api_key: str = field(default="", repr=False)  # jamais affichée dans les logs
    random_seed: int = DEFAULT_SEED

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if env is None else env

        provider = env.get("LLM_PROVIDER", DEFAULT_PROVIDER).strip().lower()
        if provider not in SUPPORTED_PROVIDERS:
            raise ConfigError(
                f"LLM_PROVIDER={provider!r} non supporté (attendu : {', '.join(sorted(SUPPORTED_PROVIDERS))})"
            )

        return cls(
            llm_provider=provider,
            llm_model=env.get("LLM_MODEL", "").strip(),
            llm_temperature=_parse_float(env, "LLM_TEMPERATURE", 0.0, low=0.0, high=2.0),
            ollama_base_url=env.get("OLLAMA_BASE_URL", DEFAULT_OLLAMA_URL).strip(),
            api_key=env.get("API_KEY", ""),
            random_seed=_parse_int(env, "RANDOM_SEED", DEFAULT_SEED),
        )


def _parse_float(env: Mapping[str, str], name: str, default: float, *, low: float, high: float) -> float:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name}={raw!r} n'est pas un nombre") from exc
    if not low <= value <= high:
        raise ConfigError(f"{name}={value} hors de l'intervalle [{low}, {high}]")
    return value


def _parse_int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name}={raw!r} n'est pas un entier") from exc
