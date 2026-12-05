"""Agent de corrélation (F4) : question en langage naturel → requête Cypher en lecture seule → résultat.

Garde-fous (N6) : refus de toute clause d'écriture avant exécution, puis exécution dans une
transaction READ que le serveur Neo4j refuse d'utiliser pour écrire.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from neo4j import Driver
from neo4j.exceptions import Neo4jError

from i6_b11.graphe import SCHEMA, lire
from i6_b11.llm import ClientLLM

ECRITURE_RE = re.compile(
    r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|FOREACH|LOAD\s+CSV|CALL|GRANT|REVOKE|DENY)\b",
    re.IGNORECASE,
)
BLOC_RE = re.compile(r"```(?:cypher)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)
ESSAIS = 2

# Exemples d'apprentissage : volontairement différents des 30 questions d'évaluation (A2).
EXEMPLES = [
    (
        "Quels actifs du service Comptabilité existe-t-il ?",
        "MATCH (a:Actif) WHERE a.service = 'Comptabilité' RETURN a.id, a.nom ORDER BY a.id",
    ),
    (
        "Combien de vulnérabilités affectent OpenVPN ?",
        "MATCH (v:Vulnerabilite)-[:AFFECTE]->(l:Logiciel {produit: 'openvpn'}) RETURN count(DISTINCT v) AS n",
    ),
    (
        "Quelles techniques ATT&CK sont liées à CVE-2019-0708 ?",
        "MATCH (:Vulnerabilite {cve: 'CVE-2019-0708'})-[:PERMET]->(t:Technique) RETURN t.id, t.nom ORDER BY t.id",
    ),
]

SYSTEME = f"""Tu traduis des questions en une seule requête Cypher Neo4j en LECTURE SEULE.
Schéma du graphe :
{SCHEMA}
Règles : utilise uniquement ces labels, relations et propriétés ; jamais CREATE, MERGE, SET, DELETE,
REMOVE, DROP ni CALL. Les noms de produits sont en minuscules (ex. 'log4j', 'http_server', 'tomcat').
Réponds uniquement par la requête, sans explication."""


@dataclass
class Reponse:
    question: str
    cypher: str
    lignes: list[dict[str, Any]] = field(default_factory=list)
    erreur: str | None = None
    essais: int = 0


class RequeteRefusee(ValueError):
    """La requête contient une clause d'écriture."""


def extraire_cypher(texte: str) -> str:
    bloc = BLOC_RE.search(texte)
    requete = (bloc.group(1) if bloc else texte).strip().rstrip(";").strip()
    return requete


def verifier_lecture_seule(cypher: str) -> None:
    sans_chaines = re.sub(r"'[^']*'|\"[^\"]*\"", "''", cypher)
    trouve = ECRITURE_RE.search(sans_chaines)
    if trouve:
        raise RequeteRefusee(f"clause interdite : {trouve.group(1).upper()}")


def messages_pour(question: str) -> list[dict[str, str]]:
    messages = [{"role": "system", "content": SYSTEME}]
    for q, c in EXEMPLES:
        messages += [{"role": "user", "content": q}, {"role": "assistant", "content": c}]
    messages.append({"role": "user", "content": question})
    return messages


def repondre(driver: Driver, llm: ClientLLM, question: str) -> Reponse:
    """Boucle agentique courte : en cas d'erreur, l'erreur est renvoyée au modèle pour correction."""
    messages = messages_pour(question)
    reponse = Reponse(question=question, cypher="")
    for essai in range(1, ESSAIS + 1):
        reponse.essais = essai
        reponse.cypher = extraire_cypher(llm.discuter(messages, max_jetons=200))
        try:
            verifier_lecture_seule(reponse.cypher)
            reponse.lignes = lire(driver, reponse.cypher)
            reponse.erreur = None
            return reponse
        except (RequeteRefusee, Neo4jError) as exc:
            reponse.erreur = str(exc).splitlines()[0][:300]
            messages += [
                {"role": "assistant", "content": reponse.cypher},
                {"role": "user", "content": f"Erreur : {reponse.erreur}. Corrige la requête."},
            ]
    return reponse
