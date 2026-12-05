"""Configuration lue depuis l'environnement (fichier `.env` en local, variables en CI).

Un seul endroit lit les variables : le reste du code reçoit un objet `Settings` typé.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

SUPPORTED_PROVIDERS = frozenset({"ollama", "aucun"})
DEFAULT_PROVIDER = "ollama"
DEFAULT_MODEL = "qwen2.5:3b-instruct-q4_K_M"
DEFAULT_OLLAMA_URL = "http://ollama:11434"
DEFAULT_NEO4J_URI = "bolt://neo4j:7687"
DEFAULT_SEED = 42


class ConfigError(ValueError):
    """Variable d'environnement absente ou invalide."""


@dataclass(frozen=True, slots=True)
class Settings:
    llm_provider: str = DEFAULT_PROVIDER
    llm_model: str = DEFAULT_MODEL
    llm_temperature: float = 0.0
    ollama_base_url: str = DEFAULT_OLLAMA_URL
    neo4j_uri: str = DEFAULT_NEO4J_URI
    neo4j_user: str = "neo4j"
    neo4j_password: str = field(default="", repr=False)  # jamais affiché dans les logs
    nvd_api_key: str = field(default="", repr=False)
    random_seed: int = DEFAULT_SEED
    date_gel: str = ""  # AAAA-MM-JJ : instantané NVD figé (N1)
    data_dir: Path = Path("data")

    @property
    def llm_enabled(self) -> bool:
        return self.llm_provider != "aucun"

    @property
    def raw_dir(self) -> Path:
        return self.data_dir / "raw"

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
            llm_model=env.get("LLM_MODEL", "").strip() or DEFAULT_MODEL,
            llm_temperature=_parse_float(env, "LLM_TEMPERATURE", 0.0, low=0.0, high=2.0),
            ollama_base_url=env.get("OLLAMA_BASE_URL", "").strip() or DEFAULT_OLLAMA_URL,
            neo4j_uri=env.get("NEO4J_URI", "").strip() or DEFAULT_NEO4J_URI,
            neo4j_user=env.get("NEO4J_USER", "").strip() or "neo4j",
            neo4j_password=env.get("NEO4J_PASSWORD", ""),
            nvd_api_key=env.get("NVD_API_KEY", "").strip(),
            random_seed=_parse_int(env, "RANDOM_SEED", DEFAULT_SEED),
            date_gel=_parse_date(env, "DATE_GEL"),
            data_dir=Path(env.get("DATA_DIR", "").strip() or "data"),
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


def _parse_date(env: Mapping[str, str], name: str) -> str:
    raw = env.get(name, "").strip()
    if raw and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        raise ConfigError(f"{name}={raw!r} n'est pas au format AAAA-MM-JJ")
    return raw
