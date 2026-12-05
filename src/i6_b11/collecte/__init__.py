"""Collecte des sources publiques (F1) avec copie locale dans `data/raw/`."""

from __future__ import annotations

import logging
from pathlib import Path

from i6_b11.collecte import attack, epss, kev, nvd
from i6_b11.collecte.http import ClientLimite

logger = logging.getLogger(__name__)


def collecter_tout(cpes: list[str], raw_dir: Path, *, nvd_api_key: str = "", forcer: bool = False) -> None:
    """Télécharge ce qui manque ; une seconde exécution ne refait aucune requête NVD."""
    with nvd.client_nvd(nvd_api_key) as client:
        for i, cpe in enumerate(cpes, start=1):
            logger.info("NVD %d/%d : %s", i, len(cpes), cpe)
            nvd.telecharger_cpe(client, cpe, raw_dir, forcer=forcer)
    vulns = nvd.lire_nvd(raw_dir, cpes)
    with ClientLimite(1.0) as client:
        epss.telecharger_epss(client, sorted(vulns), raw_dir)
        attack.telecharger_attack(client, raw_dir, forcer=forcer)
        kev.telecharger_kev(client, raw_dir, forcer=forcer)
    logger.info("Collecte terminée : %d CVE sur %d CPE", len(vulns), len(cpes))
