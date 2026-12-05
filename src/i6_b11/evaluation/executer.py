"""Exécution des évaluations A1–A3 et traçabilité dans `eval/runs_log.csv` (N5)."""

from __future__ import annotations

import csv
import json
import logging
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from neo4j import Driver

from i6_b11 import __version__, graphe
from i6_b11.agents import correlation
from i6_b11.agents.redaction import Recommandation
from i6_b11.collecte import kev
from i6_b11.config import Settings
from i6_b11.evaluation import classement
from i6_b11.evaluation.cypher import charger_questions, resultats_egaux
from i6_b11.evaluation.sources import verifier
from i6_b11.llm import ClientLLM
from i6_b11.score import calculer
from i6_b11.systeme import Sources, commit_courant

logger = logging.getLogger(__name__)

KS = (10, 20, 50)
EVAL_DIR = Path("eval")
QUESTIONS = EVAL_DIR / "questions_cypher.json"
JOURNAL = EVAL_DIR / "runs_log.csv"
SORTIES = EVAL_DIR / "runs"
CHAMPS = [
    "date",
    "commit",
    "modele",
    "version",
    "temperature",
    "jeu_de_test",
    "metrique",
    "valeur",
    "remarque",
]


def a1(driver: Driver, settings: Settings) -> dict[str, Any]:
    """Comparaison au tri par CVSS ; KEV (absent du graphe) sert de vérité terrain."""
    entrees = graphe.entrees_score(driver)
    kev_cves, version_kev = kev.lire_kev(settings.raw_dir)
    cves = {e.cve for e in entrees}
    pertinents = kev_cves & cves
    systemes = {
        "notre_systeme": {e.cve: (-calculer(e).score,) for e in entrees},
        "baseline_cvss": {e.cve: (-(e.cvss if e.cvss is not None else -1),) for e in entrees},
        "epss_seul": {e.cve: (-(e.epss or 0.0),) for e in entrees},  # analyse complémentaire
    }
    return {
        "jeu": f"{len(cves)} CVE du parc, {len(pertinents)} dans KEV {version_kev}",
        "kev_dans_parc": len(pertinents),
        "resultats": {nom: classement.resume(cles, pertinents, KS) for nom, cles in systemes.items()},
    }


def a2(driver: Driver, settings: Settings) -> dict[str, Any]:
    questions = charger_questions(QUESTIONS)
    llm = ClientLLM(settings)
    details = []
    try:
        for q in questions:
            attendu = graphe.lire(driver, q.cypher_reference)
            rep = correlation.repondre(driver, llm, q.question)
            ok = rep.erreur is None and resultats_egaux(rep.lignes, attendu, ordre=q.ordre)
            details.append(
                {
                    "id": q.id,
                    "question": q.question,
                    "correct": ok,
                    "cypher": rep.cypher,
                    "erreur": rep.erreur,
                    "essais": rep.essais,
                }
            )
            logger.info("A2 %s : %s", q.id, "correct" if ok else "incorrect")
    finally:
        llm.close()
    corrects = sum(d["correct"] for d in details)
    return {
        "jeu": f"{len(questions)} questions",
        "taux": round(corrects / len(questions), 4),
        "corrects": corrects,
        "details": details,
    }


def a3(recos: list[Recommandation], sources: Sources) -> dict[str, Any]:
    actifs = {a.id: a for a in sources.actifs}
    verifs = [verifier(r.cve, r.justification, sources.vulns, sources.epss, sources.cwe_vers_t, actifs) for r in recos]
    valides = sum(v.valide for v in verifs)
    return {
        "jeu": f"{len(recos)} recommandations",
        "taux": round(valides / len(recos), 4) if recos else 0.0,
        "valides": valides,
        "details": [asdict(v) for v in verifs],
    }


def journaliser(settings: Settings, jeu: str, mesures: dict[str, float], remarque: str = "") -> None:
    nouveau = not JOURNAL.exists() or JOURNAL.stat().st_size == 0
    with JOURNAL.open("a", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CHAMPS, lineterminator="\n")
        if nouveau:
            w.writeheader()
        for metrique, valeur in mesures.items():
            w.writerow(
                {
                    "date": datetime.now().isoformat(timespec="seconds"),
                    "commit": commit_courant(),
                    "modele": settings.llm_model if settings.llm_enabled else "aucun",
                    "version": __version__,
                    "temperature": settings.llm_temperature,
                    "jeu_de_test": jeu,
                    "metrique": metrique,
                    "valeur": valeur,
                    "remarque": remarque,
                }
            )


def sauver(nom: str, contenu: dict[str, Any]) -> Path:
    SORTIES.mkdir(parents=True, exist_ok=True)
    chemin = SORTIES / f"{datetime.now():%Y%m%d-%H%M%S}_{nom}.json"
    chemin.write_text(json.dumps(contenu, ensure_ascii=False, indent=1), encoding="utf-8")
    return chemin
