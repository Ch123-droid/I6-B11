"""Inventaire fictif du parc (F2) : chargement et validation."""

from __future__ import annotations

import csv
import re
from pathlib import Path

from i6_b11.modeles import CRITICITES, Actif

MIN_ACTIFS = 50
CPE_RE = re.compile(r"^cpe:2\.3:[aho]:[^:\s]+:[^:\s]+:[^:\s]+(:[^:\s]+)*$")


class InventaireInvalide(ValueError):
    """L'inventaire ne respecte pas les exigences de F2."""


def charger_inventaire(chemin: Path, *, minimum: int = MIN_ACTIFS) -> list[Actif]:
    with chemin.open(encoding="utf-8", newline="") as f:
        lignes = list(csv.DictReader(f))

    actifs: list[Actif] = []
    vus: set[str] = set()
    for n, ligne in enumerate(lignes, start=2):  # ligne 1 = en-tête
        try:
            criticite = int(ligne["criticite"])
        except (KeyError, ValueError) as exc:
            raise InventaireInvalide(f"ligne {n} : criticité absente ou non entière") from exc
        if criticite not in CRITICITES:
            raise InventaireInvalide(f"ligne {n} : criticité {criticite} hors de 1..4")
        if ligne["id"] in vus:
            raise InventaireInvalide(f"ligne {n} : identifiant {ligne['id']} en double")
        logiciels = tuple(c.strip() for c in ligne["logiciels"].split(";") if c.strip())
        if not logiciels:
            raise InventaireInvalide(f"ligne {n} : aucun logiciel")
        for cpe in logiciels:
            if not CPE_RE.match(cpe):
                raise InventaireInvalide(f"ligne {n} : CPE invalide {cpe!r}")
        vus.add(ligne["id"])
        actifs.append(
            Actif(
                id=ligne["id"],
                nom=ligne["nom"],
                type=ligne["type"],
                service=ligne["service"],
                criticite=criticite,
                logiciels=logiciels,
            )
        )

    if len(actifs) < minimum:
        raise InventaireInvalide(f"{len(actifs)} actifs, il en faut au moins {minimum} (F2)")
    return actifs


def cpes_distincts(actifs: list[Actif]) -> list[str]:
    return sorted({cpe for a in actifs for cpe in a.logiciels})


def decrire_cpe(cpe: str) -> tuple[str, str, str]:
    """`cpe:2.3:a:apache:log4j:2.14.1` → ("apache", "log4j", "2.14.1")."""
    parties = cpe.split(":")
    return parties[3], parties[4], parties[5]
