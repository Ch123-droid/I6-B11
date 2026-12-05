"""Client HTTP commun : délai entre requêtes et reprises sur erreur temporaire."""

from __future__ import annotations

import logging
import time

import httpx

logger = logging.getLogger(__name__)

USER_AGENT = "i6-b11-projet-academique/0.2 (+https://github.com/emsi-projets-s9-2026/I6-B11)"
REPRISES = 5
CODES_TEMPORAIRES = {403, 429, 500, 502, 503, 504}  # NVD répond 403 quand la limite est dépassée


class ClientLimite:
    """Respecte un intervalle minimal entre deux requêtes (limite de débit de l'API NVD)."""

    def __init__(self, intervalle: float = 0.0, headers: dict[str, str] | None = None) -> None:
        self.intervalle = intervalle
        self._dernier = 0.0
        self._client = httpx.Client(
            timeout=httpx.Timeout(120.0),
            follow_redirects=True,
            headers={"User-Agent": USER_AGENT, **(headers or {})},
        )

    def get(self, url: str, params: dict[str, str | int] | None = None) -> httpx.Response:
        for essai in range(1, REPRISES + 1):
            attente = self._dernier + self.intervalle - time.monotonic()
            if attente > 0:
                time.sleep(attente)
            self._dernier = time.monotonic()
            try:
                reponse = self._client.get(url, params=params)
            except httpx.TransportError as exc:
                logger.warning("Erreur réseau (%s), essai %d/%d", exc, essai, REPRISES)
            else:
                if reponse.status_code not in CODES_TEMPORAIRES:
                    reponse.raise_for_status()
                    return reponse
                logger.warning("HTTP %d sur %s, essai %d/%d", reponse.status_code, url, essai, REPRISES)
            time.sleep(min(60, 2**essai * 3))
        raise RuntimeError(f"Échec après {REPRISES} essais : {url}")

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ClientLimite:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
