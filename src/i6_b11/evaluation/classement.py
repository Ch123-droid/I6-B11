"""Métriques de classement (A1) robustes aux ex æquo.

Le tri par CVSS produit beaucoup d'égalités (ex. des dizaines de CVE à 9,8) : un départage
arbitraire avantagerait ou pénaliserait la baseline. On utilise donc :
- le rang fractionnaire : les éléments à égalité reçoivent la moyenne de leurs rangs ;
- la précision@k attendue : pour le groupe d'ex æquo coupé par k, on compte la part attendue
  de pertinents si l'ordre interne du groupe était aléatoire.
"""

from __future__ import annotations

import statistics
from collections.abc import Hashable, Mapping
from itertools import groupby


def _groupes(cles: Mapping[str, Hashable]) -> list[list[str]]:
    """Groupes d'ex æquo, du meilleur au moins bon (clé de tri croissante)."""
    ordre = sorted(cles, key=lambda x: (cles[x], x))
    return [list(g) for _, g in groupby(ordre, key=lambda x: cles[x])]


def rangs_fractionnaires(cles: Mapping[str, Hashable]) -> dict[str, float]:
    rangs: dict[str, float] = {}
    debut = 1
    for groupe in _groupes(cles):
        moyen = debut + (len(groupe) - 1) / 2
        rangs.update(dict.fromkeys(groupe, moyen))
        debut += len(groupe)
    return rangs


def pertinents_attendus_dans_top(cles: Mapping[str, Hashable], pertinents: set[str], k: int) -> float:
    total, places = 0.0, k
    for groupe in _groupes(cles):
        if places <= 0:
            break
        nb_pertinents = sum(x in pertinents for x in groupe)
        if len(groupe) <= places:
            total += nb_pertinents
        else:
            total += nb_pertinents * places / len(groupe)
        places -= len(groupe)
    return total


def precision_a_k(cles: Mapping[str, Hashable], pertinents: set[str], k: int) -> float:
    return pertinents_attendus_dans_top(cles, pertinents, k) / k


def rappel_a_k(cles: Mapping[str, Hashable], pertinents: set[str], k: int) -> float:
    n = len(pertinents & set(cles))
    return pertinents_attendus_dans_top(cles, pertinents, k) / n if n else 0.0


def resume(cles: Mapping[str, Hashable], pertinents: set[str], ks: tuple[int, ...]) -> dict[str, float]:
    rangs = rangs_fractionnaires(cles)
    rangs_pertinents = [rangs[x] for x in cles if x in pertinents]
    res: dict[str, float] = {}
    for k in ks:
        res[f"precision@{k}"] = round(precision_a_k(cles, pertinents, k), 4)
    res[f"rappel@{max(ks)}"] = round(rappel_a_k(cles, pertinents, max(ks)), 4)
    if rangs_pertinents:
        res["rang_moyen_kev"] = round(statistics.mean(rangs_pertinents), 2)
        res["rang_median_kev"] = round(statistics.median(rangs_pertinents), 2)
    return res
