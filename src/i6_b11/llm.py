"""Client minimal pour un modèle local servi par Ollama (N4 : coût nul)."""

from __future__ import annotations

import httpx

from i6_b11.config import Settings


class LLMIndisponible(RuntimeError):
    """Le serveur de modèle ne répond pas ou le modèle n'est pas téléchargé."""


class ClientLLM:
    def __init__(self, settings: Settings, *, timeout: float = 600.0) -> None:
        self.modele = settings.llm_model
        self.temperature = settings.llm_temperature
        self.graine = settings.random_seed
        self._client = httpx.Client(base_url=settings.ollama_base_url, timeout=timeout)

    def discuter(self, messages: list[dict[str, str]], *, max_jetons: int = 400) -> str:
        try:
            reponse = self._client.post(
                "/api/chat",
                json={
                    "model": self.modele,
                    "messages": messages,
                    "stream": False,
                    "options": {
                        "temperature": self.temperature,
                        "seed": self.graine,  # reproductibilité (N1)
                        "num_predict": max_jetons,
                        "num_ctx": 4096,
                    },
                },
            )
            reponse.raise_for_status()
        except httpx.HTTPError as exc:
            raise LLMIndisponible(f"Ollama ({self.modele}) indisponible : {exc}") from exc
        return reponse.json()["message"]["content"].strip()

    def close(self) -> None:
        self._client.close()
