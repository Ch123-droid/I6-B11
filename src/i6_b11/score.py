"""Score de priorité (F6). Formule détaillée dans `docs/score_priorite.md`.

    priorité(v) = gravité(v) × probabilité(v) × criticité(v)

- gravité     = CVSS de base / 10                       (NVD ; 0,5 si aucun score publié)
- probabilité = EPSS, probabilité d'exploitation à 30 j (FIRST ; 0 si absent)
- criticité   = max des criticités des actifs touchés / 4 (inventaire, 1 à 4)

Le produit s'interprète comme un risque : impact × vraisemblance × valeur de l'actif.
KEV n'intervient pas : il sert de vérité terrain à l'évaluation (A1).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

GRAVITE_INCONNUE = 0.5
CRITICITE_MAX = 4


@dataclass(frozen=True, slots=True)
class Entree:
    cve: str
    cvss: float | None
    epss: float | None
    criticite_max: int  # criticité la plus haute parmi les actifs touchés


@dataclass(frozen=True, slots=True)
class Priorite:
    cve: str
    gravite: float
    probabilite: float
    criticite: float
    score: float


def gravite(cvss: float | None) -> float:
    if cvss is None:
        return GRAVITE_INCONNUE
    if not 0 <= cvss <= 10:
        raise ValueError(f"CVSS hors de [0, 10] : {cvss}")
    return round(cvss / 10, 4)


def probabilite(epss: float | None) -> float:
    if epss is None:
        return 0.0
    if not 0 <= epss <= 1:
        raise ValueError(f"EPSS hors de [0, 1] : {epss}")
    return epss


def criticite(niveau: int) -> float:
    if not 1 <= niveau <= CRITICITE_MAX:
        raise ValueError(f"criticité hors de 1..{CRITICITE_MAX} : {niveau}")
    return niveau / CRITICITE_MAX


def calculer(e: Entree) -> Priorite:
    g, p, c = gravite(e.cvss), probabilite(e.epss), criticite(e.criticite_max)
    return Priorite(e.cve, g, p, c, round(g * p * c, 6))


def classer(entrees: Iterable[Entree]) -> list[Priorite]:
    """Du plus prioritaire au moins prioritaire ; égalités départagées par gravité puis identifiant."""
    return sorted(map(calculer, entrees), key=lambda p: (-p.score, -p.gravite, p.cve))


def classer_par_cvss(entrees: Iterable[Entree]) -> list[str]:
    """Baseline : tri par CVSS seul (égalités départagées par identifiant)."""
    return [e.cve for e in sorted(entrees, key=lambda e: (-(e.cvss if e.cvss is not None else -1), e.cve))]
