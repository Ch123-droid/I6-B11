"""Graphe Neo4j (F3) : modèle, chargement idempotent et requêtes de lecture.

(:Actif)-[:EXECUTE]->(:Logiciel)<-[:AFFECTE]-(:Vulnerabilite)-[:PERMET]->(:Technique)
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from typing import Any

from neo4j import Driver, GraphDatabase, RoutingControl

from i6_b11.config import Settings
from i6_b11.inventaire import decrire_cpe
from i6_b11.modeles import Actif, Epss, Technique, Vulnerabilite
from i6_b11.score import Entree, Priorite

logger = logging.getLogger(__name__)

LABELS = ("Actif", "Logiciel", "Vulnerabilite", "Technique")
CONTRAINTES = (
    "CREATE CONSTRAINT actif_id IF NOT EXISTS FOR (n:Actif) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT logiciel_cpe IF NOT EXISTS FOR (n:Logiciel) REQUIRE n.cpe IS UNIQUE",
    "CREATE CONSTRAINT vuln_cve IF NOT EXISTS FOR (n:Vulnerabilite) REQUIRE n.cve IS UNIQUE",
    "CREATE CONSTRAINT technique_id IF NOT EXISTS FOR (n:Technique) REQUIRE n.id IS UNIQUE",
)

SCHEMA = """\
Nœuds :
- Actif {id, nom, type, service, criticite (entier 1 = faible à 4 = critique)}
- Logiciel {cpe, editeur, produit, version}
- Vulnerabilite {cve, description, cvss (0-10), severite (LOW, MEDIUM, HIGH, CRITICAL), epss (0-1),
  epss_percentile (0-1), publiee (date 'AAAA-MM-JJ'), cwe (liste), priorite (score 0-1)}
- Technique {id (ex. 'T1190'), nom, tactiques (liste)}
Relations :
- (:Actif)-[:EXECUTE]->(:Logiciel)
- (:Vulnerabilite)-[:AFFECTE]->(:Logiciel)
- (:Vulnerabilite)-[:PERMET]->(:Technique)"""

TAILLE_LOT = 500


@contextmanager
def connexion(settings: Settings) -> Iterator[Driver]:
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        driver.verify_connectivity()
        yield driver
    finally:
        driver.close()


def _par_lots(lignes: list[dict[str, Any]]) -> Iterator[list[dict[str, Any]]]:
    for i in range(0, len(lignes), TAILLE_LOT):
        yield lignes[i : i + TAILLE_LOT]


def charger(
    driver: Driver,
    actifs: list[Actif],
    vulns: dict[str, Vulnerabilite],
    epss: dict[str, Epss],
    techniques: dict[str, Technique],
    cwe_vers_t: dict[str, list[str]],
) -> dict[str, int]:
    """Recharge tout le graphe : le résultat ne dépend que des copies locales (N1)."""
    for c in CONTRAINTES:
        driver.execute_query(c)
    driver.execute_query("MATCH (n) WHERE any(l IN labels(n) WHERE l IN $labels) DETACH DELETE n", labels=LABELS)

    logiciels = sorted({cpe for a in actifs for cpe in a.logiciels})
    _ecrire(
        driver,
        "UNWIND $lot AS l MERGE (n:Logiciel {cpe: l.cpe}) SET n.editeur = l.editeur, n.produit = l.produit, "
        "n.version = l.version",
        [dict(zip(("editeur", "produit", "version"), decrire_cpe(c), strict=True), cpe=c) for c in logiciels],
    )
    _ecrire(
        driver,
        "UNWIND $lot AS a MERGE (n:Actif {id: a.id}) SET n.nom = a.nom, n.type = a.type, n.service = a.service, "
        "n.criticite = a.criticite WITH n, a UNWIND a.logiciels AS cpe "
        "MATCH (l:Logiciel {cpe: cpe}) MERGE (n)-[:EXECUTE]->(l)",
        [
            {
                "id": a.id,
                "nom": a.nom,
                "type": a.type,
                "service": a.service,
                "criticite": a.criticite,
                "logiciels": list(a.logiciels),
            }
            for a in actifs
        ],
    )
    _ecrire(
        driver,
        "UNWIND $lot AS t MERGE (n:Technique {id: t.id}) SET n.nom = t.nom, n.tactiques = t.tactiques",
        [{"id": t.id, "nom": t.nom, "tactiques": list(t.tactiques)} for t in techniques.values()],
    )
    lignes_v = []
    for v in vulns.values():
        e = epss.get(v.cve)
        lignes_v.append(
            {
                "cve": v.cve,
                "description": v.description,
                "cvss": v.cvss,
                "cvss_version": v.cvss_version,
                "severite": v.severite,
                "publiee": v.publiee,
                "cwe": list(v.cwe),
                "cpes": list(v.cpes),
                "epss": e.probabilite if e else None,
                "epss_percentile": e.percentile if e else None,
                "epss_date": e.date if e else None,
                "techniques": sorted({t for c in v.cwe for t in cwe_vers_t.get(c, [])}),
            }
        )
    _ecrire(
        driver,
        "UNWIND $lot AS v MERGE (n:Vulnerabilite {cve: v.cve}) "
        "SET n += v {.description, .cvss, .cvss_version, .severite, .publiee, .cwe, .epss, .epss_percentile, "
        ".epss_date} WITH n, v "
        "CALL (n, v) { UNWIND v.cpes AS cpe MATCH (l:Logiciel {cpe: cpe}) MERGE (n)-[:AFFECTE]->(l) } "
        "CALL (n, v) { UNWIND v.techniques AS tid MATCH (t:Technique {id: tid}) MERGE (n)-[:PERMET]->(t) }",
        lignes_v,
    )
    # Les techniques sans vulnérabilité du parc n'apportent rien au graphe.
    driver.execute_query("MATCH (t:Technique) WHERE NOT (t)<-[:PERMET]-() DELETE t")
    return compter(driver)


def _ecrire(driver: Driver, requete: str, lignes: list[dict[str, Any]]) -> None:
    for lot in _par_lots(lignes):
        driver.execute_query(requete, lot=lot)


def compter(driver: Driver) -> dict[str, int]:
    resultat = {}
    for label in LABELS:
        records, _, _ = driver.execute_query(f"MATCH (n:{label}) RETURN count(n) AS n", routing_=RoutingControl.READ)
        resultat[label] = records[0]["n"]
    return resultat


# Corrélation de base (F4) : vulnérabilités qui touchent au moins un actif, avec leurs signaux.
REQUETE_CORRELATION = """
MATCH (a:Actif)-[:EXECUTE]->(:Logiciel)<-[:AFFECTE]-(v:Vulnerabilite)
RETURN v.cve AS cve, v.cvss AS cvss, v.epss AS epss, max(a.criticite) AS criticite_max
ORDER BY cve
"""


def entrees_score(driver: Driver) -> list[Entree]:
    records, _, _ = driver.execute_query(REQUETE_CORRELATION, routing_=RoutingControl.READ)
    return [Entree(r["cve"], r["cvss"], r["epss"], r["criticite_max"]) for r in records]


def enregistrer_priorites(driver: Driver, priorites: Iterable[Priorite]) -> None:
    _ecrire(
        driver,
        "UNWIND $lot AS p MATCH (v:Vulnerabilite {cve: p.cve}) SET v.priorite = p.score",
        [{"cve": p.cve, "score": p.score} for p in priorites],
    )


REQUETE_DETAIL = """
MATCH (v:Vulnerabilite {cve: $cve})-[:AFFECTE]->(l:Logiciel)<-[:EXECUTE]-(a:Actif)
WITH v, collect(DISTINCT {id: a.id, nom: a.nom, criticite: a.criticite, service: a.service}) AS actifs,
     collect(DISTINCT l.cpe) AS logiciels
OPTIONAL MATCH (v)-[:PERMET]->(t:Technique)
RETURN v {.*} AS vuln, actifs, logiciels, collect(DISTINCT {id: t.id, nom: t.nom}) AS techniques
"""


def detail(driver: Driver, cve: str) -> dict[str, Any] | None:
    records, _, _ = driver.execute_query(REQUETE_DETAIL, cve=cve, routing_=RoutingControl.READ)
    if not records:
        return None
    r = records[0]
    return {
        "vuln": r["vuln"],
        "actifs": sorted(r["actifs"], key=lambda a: (-a["criticite"], a["id"])),
        "logiciels": sorted(r["logiciels"]),
        "techniques": sorted((t for t in r["techniques"] if t["id"]), key=lambda t: t["id"]),
    }


def lire(driver: Driver, requete: str, limite: int = 200) -> list[dict[str, Any]]:
    """Exécute une requête en **lecture seule** (transaction READ : le serveur refuse toute écriture)."""
    with driver.session(default_access_mode="READ") as session:
        return session.execute_read(lambda tx: [r.data() for r in tx.run(requete).fetch(limite)])
