"""CISA KEV : vulnérabilités exploitées connues.

**Réservé à l'évaluation (A1).** Ce module n'est importé que par `i6_b11.evaluation` :
KEV n'entre jamais dans le graphe ni dans le score de priorité.
"""

from __future__ import annotations

import json
from pathlib import Path

from i6_b11.collecte.http import ClientLimite

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fichier_kev(raw_dir: Path) -> Path:
    return raw_dir / "kev.json"


def telecharger_kev(client: ClientLimite, raw_dir: Path, *, forcer: bool = False) -> Path:
    cible = fichier_kev(raw_dir)
    if cible.exists() and not forcer:
        return cible
    cible.parent.mkdir(parents=True, exist_ok=True)
    cible.write_bytes(client.get(URL).content)
    return cible


def lire_kev(raw_dir: Path) -> tuple[set[str], str]:
    """Ensemble des CVE de KEV et version du catalogue."""
    donnees = json.loads(fichier_kev(raw_dir).read_text(encoding="utf-8"))
    return {v["cveID"] for v in donnees["vulnerabilities"]}, donnees.get("catalogVersion", "")
