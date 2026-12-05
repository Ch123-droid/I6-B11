"""Implémentation des commandes de la ligne de commande."""

from __future__ import annotations

import argparse
import logging

from i6_b11 import graphe, systeme
from i6_b11.agents import correlation, redaction
from i6_b11.collecte import collecter_tout, epss, nvd
from i6_b11.collecte.http import ClientLimite
from i6_b11.config import Settings
from i6_b11.evaluation import executer as ev
from i6_b11.inventaire import charger_inventaire, cpes_distincts
from i6_b11.llm import ClientLLM, LLMIndisponible
from i6_b11.main import afficher, ecrire

logger = logging.getLogger("i6_b11")


def executer(args: argparse.Namespace, settings: Settings) -> int:
    try:
        return COMMANDES[args.commande](args, settings)
    except LLMIndisponible as exc:
        logger.error("%s. Lancer `ollama pull %s` ou LLM_PROVIDER=aucun.", exc, settings.llm_model)
        return 3


def cmd_collecter(args: argparse.Namespace, settings: Settings) -> int:
    actifs = charger_inventaire(systeme.chemin_inventaire(settings))
    collecter_tout(cpes_distincts(actifs), settings.raw_dir, nvd_api_key=settings.nvd_api_key, forcer=args.forcer)
    return 0


def _publier(recos: list[redaction.Recommandation], md: str, sortie) -> None:
    ecrire(sortie, md)
    ecrire(sortie.with_suffix(".json"), redaction.en_json(recos))
    logger.info("Bulletin écrit : %s (%d recommandations)", sortie, len(recos))


def cmd_pipeline(args: argparse.Namespace, settings: Settings) -> int:
    with graphe.connexion(settings) as driver:
        etat = systeme.chaine(settings, driver).invoke({"collecter": not args.sans_collecte, "top": args.top})
    _publier(etat["recommandations"], etat["bulletin"], args.sortie)
    return 0


def cmd_demander(args: argparse.Namespace, settings: Settings) -> int:
    llm = ClientLLM(settings)
    try:
        with graphe.connexion(settings) as driver:
            rep = correlation.repondre(driver, llm, args.question)
    finally:
        llm.close()
    afficher({"cypher": rep.cypher, "erreur": rep.erreur, "lignes": rep.lignes})
    return 0 if rep.erreur is None else 1


def cmd_ajouter_cve(args: argparse.Namespace, settings: Settings) -> int:
    """A4 : la CVE est récupérée dans NVD, reliée au parc, notée puis rédigée dans le bulletin."""
    cve = args.cve.strip().upper()
    sources = systeme.lire_sources(settings)
    if cve in sources.vulns:
        logger.warning("%s est déjà dans l'instantané (date de gel : %s)", cve, settings.date_gel or "aucune")
    with nvd.client_nvd(settings.nvd_api_key) as client:
        item = nvd.telecharger_cve(client, cve)
    touches = nvd.cpes_affectes(item, sources.cpes)
    if not touches:
        logger.error("%s ne touche aucun logiciel du parc : rien à prioriser.", cve)
        return 1
    nvd.enregistrer_ajout(settings.raw_dir, item, touches)
    with ClientLimite(1.0) as client:
        epss.telecharger_epss(client, [cve], settings.raw_dir)

    with graphe.connexion(settings) as driver:
        sources, _ = systeme.construire_graphe(driver, settings)
        priorites = systeme.prioriser(driver)
        rang = next(i for i, p in enumerate(priorites, start=1) if p.cve == cve)
        top = max(30, rang)
        recos = systeme.produire_bulletin(driver, settings, priorites, top=top)
        md = redaction.bulletin_markdown(recos, systeme.meta_bulletin(settings, sources, len(priorites)))
    _publier(recos, md, args.sortie)
    r = next(r for r in recos if r.cve == cve)
    afficher(
        {
            "cve": cve,
            "rang": rang,
            "sur": len(priorites),
            "score": r.score,
            "logiciels": touches,
            "justification": r.justification,
            "sources": [s.url for s in r.sources],
        }
    )
    return 0


def cmd_evaluer(args: argparse.Namespace, settings: Settings) -> int:
    criteres = {c.strip().lower() for c in args.criteres.split(",")}
    resume = {}
    with graphe.connexion(settings) as driver:
        sources, _ = systeme.construire_graphe(driver, settings)
        priorites = systeme.prioriser(driver)
        if "a1" in criteres:
            r = ev.a1(driver, settings)
            ev.sauver("a1", r)
            for systeme_nom, mesures in r["resultats"].items():
                ev.journaliser(
                    settings,
                    r["jeu"],
                    {f"A1 {systeme_nom} {k}": v for k, v in mesures.items()},
                    args.remarque,
                )
            resume["A1"] = r
        if "a2" in criteres:
            r = ev.a2(driver, settings)
            ev.sauver("a2", r)
            ev.journaliser(settings, r["jeu"], {"A2 taux requetes Cypher correctes": r["taux"]}, args.remarque)
            resume["A2"] = {k: v for k, v in r.items() if k != "details"}
        if "a3" in criteres:
            recos = systeme.produire_bulletin(driver, settings, priorites)
            r = ev.a3(recos, sources)
            ev.sauver("a3", r)
            ev.journaliser(settings, r["jeu"], {"A3 taux sources verifiees": r["taux"]}, args.remarque)
            resume["A3"] = {k: v for k, v in r.items() if k != "details"}
    afficher(resume)
    return 0


COMMANDES = {
    "collecter": cmd_collecter,
    "pipeline": cmd_pipeline,
    "demander": cmd_demander,
    "ajouter-cve": cmd_ajouter_cve,
    "evaluer": cmd_evaluer,
}
