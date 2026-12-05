"""Exactitude des requêtes Cypher de l'agent de corrélation (A2).

Une réponse est correcte si son résultat est identique à celui de la requête de référence
(« execution accuracy ») : mêmes lignes, valeurs comparées sans tenir compte des noms de
colonnes ; l'ordre des lignes compte seulement si la question l'exige.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Question:
    id: str
    question: str
    cypher_reference: str
    ordre: bool = False


def charger_questions(chemin: Path) -> list[Question]:
    return [Question(**q) for q in json.loads(chemin.read_text(encoding="utf-8"))]


def _normaliser_valeur(x: Any) -> Any:
    if isinstance(x, float):
        return round(x, 6)
    if isinstance(x, list):
        return tuple(sorted(map(repr, map(_normaliser_valeur, x))))
    return x


def _ligne(ligne: dict[str, Any]) -> tuple[str, ...]:
    return tuple(sorted(repr(_normaliser_valeur(v)) for v in ligne.values()))


def resultats_egaux(obtenu: list[dict[str, Any]], attendu: list[dict[str, Any]], *, ordre: bool) -> bool:
    a, b = [_ligne(x) for x in obtenu], [_ligne(x) for x in attendu]
    return a == b if ordre else sorted(a) == sorted(b)
