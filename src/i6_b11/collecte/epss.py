"""EPSS (FIRST) : probabilité d'exploitation dans les 30 jours (F1)."""

from __future__ import annotations

import json
from pathlib import Path

from i6_b11.collecte.http import ClientLimite
from i6_b11.modeles import Epss

API = "https://api.first.org/data/v1/epss"
LOT = 100  # nombre de CVE par requête


def fichier_epss(raw_dir: Path) -> Path:
    return raw_dir / "epss.json"


def telecharger_epss(client: ClientLimite, cves: list[str], raw_dir: Path) -> Path:
    cible = fichier_epss(raw_dir)
    existant: dict[str, dict[str, str]] = {}
    if cible.exists():
        existant = json.loads(cible.read_text(encoding="utf-8"))
    manquants = sorted(set(cves) - set(existant))
    for i in range(0, len(manquants), LOT):
        lot = manquants[i : i + LOT]
        donnees = client.get(API, params={"cve": ",".join(lot), "limit": LOT}).json()
        for ligne in donnees.get("data", []):
            existant[ligne["cve"]] = {k: ligne[k] for k in ("epss", "percentile", "date")}
    cible.parent.mkdir(parents=True, exist_ok=True)
    cible.write_text(json.dumps(existant, indent=0, sort_keys=True), encoding="utf-8")
    return cible


def lire_epss(raw_dir: Path) -> dict[str, Epss]:
    chemin = fichier_epss(raw_dir)
    if not chemin.exists():
        return {}
    return {
        cve: Epss(float(v["epss"]), float(v["percentile"]), v["date"])
        for cve, v in json.loads(chemin.read_text(encoding="utf-8")).items()
    }
