"""Opérations de bout en bout et chaîne d'agents LangGraph.

collecte (F1) → graphe (F2, F3) → corrélation + score (F4, F6) → rédaction (F5)
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import TypedDict

from langgraph.graph import END, START, StateGraph
from neo4j import Driver

from i6_b11 import __version__, graphe
from i6_b11.agents import redaction
from i6_b11.collecte import attack, collecter_tout, epss, nvd
from i6_b11.config import Settings
from i6_b11.inventaire import charger_inventaire, cpes_distincts
from i6_b11.llm import ClientLLM
from i6_b11.modeles import Actif, Epss, Technique, Vulnerabilite
from i6_b11.score import Priorite, classer

logger = logging.getLogger(__name__)

TOP_BULLETIN = 30  # A3 : au moins 30 recommandations


@dataclass
class Sources:
    actifs: list[Actif]
    vulns: dict[str, Vulnerabilite]
    epss: dict[str, Epss]
    techniques: dict[str, Technique]
    cwe_vers_t: dict[str, list[str]]

    @property
    def cpes(self) -> list[str]:
        return cpes_distincts(self.actifs)


def chemin_inventaire(settings: Settings) -> Path:
    return settings.data_dir / "inventaire.csv"


def lire_sources(settings: Settings) -> Sources:
    actifs = charger_inventaire(chemin_inventaire(settings))
    raw = settings.raw_dir
    techniques, cwe_vers_t = attack.lire_attack(raw)
    return Sources(
        actifs=actifs,
        vulns=nvd.lire_nvd(raw, cpes_distincts(actifs), settings.date_gel),
        epss=epss.lire_epss(raw),
        techniques=techniques,
        cwe_vers_t=cwe_vers_t,
    )


def commit_courant() -> str:
    if os.environ.get("GIT_COMMIT"):
        return os.environ["GIT_COMMIT"][:7]
    git = shutil.which("git")
    if git:
        try:
            return subprocess.run(  # noqa: S603 - commande fixe, sans entrée utilisateur
                [git, "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True
            ).stdout.strip()
        except subprocess.CalledProcessError:
            pass
    return "inconnu"


def construire_graphe(driver: Driver, settings: Settings) -> tuple[Sources, dict[str, int]]:
    sources = lire_sources(settings)
    comptes = graphe.charger(
        driver, sources.actifs, sources.vulns, sources.epss, sources.techniques, sources.cwe_vers_t
    )
    logger.info("Graphe chargé : %s", comptes)
    return sources, comptes


def prioriser(driver: Driver) -> list[Priorite]:
    priorites = classer(graphe.entrees_score(driver))
    graphe.enregistrer_priorites(driver, priorites)
    return priorites


def produire_bulletin(
    driver: Driver, settings: Settings, priorites: list[Priorite], *, top: int = TOP_BULLETIN
) -> list[redaction.Recommandation]:
    recos = redaction.construire(driver, priorites, top)
    llm = ClientLLM(settings) if settings.llm_enabled else None
    try:
        return redaction.rediger(recos, llm)
    finally:
        if llm:
            llm.close()


def meta_bulletin(settings: Settings, sources: Sources, nb_correlees: int) -> dict[str, str]:
    return {
        "date": date.today().isoformat(),
        "commit": commit_courant(),
        "version": __version__,
        "redaction": settings.llm_model if settings.llm_enabled else "gabarit (sans LLM)",
        "actifs": str(len(sources.actifs)),
        "vulns": str(nb_correlees),
    }


# ---- Chaîne d'agents LangGraph ------------------------------------------------------------


class Etat(TypedDict, total=False):
    collecter: bool
    top: int
    sources: Sources
    comptes: dict[str, int]
    priorites: list[Priorite]
    recommandations: list[redaction.Recommandation]
    bulletin: str


def chaine(settings: Settings, driver: Driver):
    """Compile le graphe d'agents ; chaque nœud est une étape testable séparément."""

    def agent_collecte(etat: Etat) -> Etat:
        if etat.get("collecter", True):
            actifs = charger_inventaire(chemin_inventaire(settings))
            collecter_tout(cpes_distincts(actifs), settings.raw_dir, nvd_api_key=settings.nvd_api_key)
        return {}

    def chargement(etat: Etat) -> Etat:
        sources, comptes = construire_graphe(driver, settings)
        return {"sources": sources, "comptes": comptes}

    def agent_correlation(etat: Etat) -> Etat:
        return {"priorites": prioriser(driver)}

    def agent_redaction(etat: Etat) -> Etat:
        recos = produire_bulletin(driver, settings, etat["priorites"], top=etat.get("top", TOP_BULLETIN))
        meta = meta_bulletin(settings, etat["sources"], len(etat["priorites"]))
        return {"recommandations": recos, "bulletin": redaction.bulletin_markdown(recos, meta)}

    g = StateGraph(Etat)
    g.add_node("collecte", agent_collecte)
    g.add_node("graphe", chargement)
    g.add_node("correlation", agent_correlation)
    g.add_node("redaction", agent_redaction)
    g.add_edge(START, "collecte")
    g.add_edge("collecte", "graphe")
    g.add_edge("graphe", "correlation")
    g.add_edge("correlation", "redaction")
    g.add_edge("redaction", END)
    return g.compile()
