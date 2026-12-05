"""Ligne de commande : `python -m i6_b11 <commande>`.

collecter       télécharge NVD, EPSS, ATT&CK et KEV dans data/raw/ (F1)
pipeline        chaîne complète d'agents → bulletin de priorités (F1–F6)
demander        question en langage naturel → Cypher → résultat (F4)
ajouter-cve     ajoute une nouvelle CVE et montre sa place dans le bulletin (A4)
evaluer         mesures A1, A2, A3, journalisées dans eval/runs_log.csv (N5)
"""

from __future__ import annotations

import argparse
import json
import logging
import random
import sys
from pathlib import Path

from i6_b11 import __version__
from i6_b11.config import ConfigError, Settings

logger = logging.getLogger("i6_b11")
SORTIE_BULLETIN = Path("sorties/bulletin.md")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="i6_b11", description="Priorisation des CVE d'un parc fictif (I6).")
    p.add_argument("--version", action="version", version=__version__)
    sous = p.add_subparsers(dest="commande")

    c = sous.add_parser("collecter", help="copie locale des sources (F1)")
    c.add_argument("--forcer", action="store_true", help="retélécharger même si la copie existe")

    pl = sous.add_parser("pipeline", help="chaîne complète → bulletin")
    pl.add_argument("--sans-collecte", action="store_true", help="utiliser la copie locale existante")
    pl.add_argument("--top", type=int, default=30)
    pl.add_argument("--sortie", type=Path, default=SORTIE_BULLETIN)

    d = sous.add_parser("demander", help="question → Cypher (F4)")
    d.add_argument("question")

    a = sous.add_parser("ajouter-cve", help="démonstration A4")
    a.add_argument("cve")
    a.add_argument("--sortie", type=Path, default=SORTIE_BULLETIN)

    e = sous.add_parser("evaluer", help="mesures A1–A3")
    e.add_argument("--criteres", default="a1,a2,a3", help="liste parmi a1,a2,a3")
    e.add_argument("--remarque", default="")
    return p


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    args = _parser().parse_args(argv)
    try:
        settings = Settings.from_env()
    except ConfigError as exc:
        logger.error("Configuration invalide : %s", exc)
        return 2

    random.seed(settings.random_seed)  # reproductibilité (N1)
    if args.commande is None:
        logger.info("I6-B11 v%s : environnement prêt. Commandes : python -m i6_b11 --help", __version__)
        return 0

    from i6_b11 import commandes  # import tardif : dépendances lourdes (neo4j, langgraph)

    return commandes.executer(args, settings)


def ecrire(chemin: Path, contenu: str) -> None:
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_text(contenu, encoding="utf-8")


def afficher(obj: object) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=1, default=str))


if __name__ == "__main__":
    sys.exit(main())
