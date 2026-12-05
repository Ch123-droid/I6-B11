"""Tests d'intégration avec un vrai Neo4j : lancés si NEO4J_TEST_URI est défini (CI, ou en local)."""

import os

import pytest
from neo4j.exceptions import Neo4jError

from conftest import LOG4J, TOMCAT
from i6_b11 import graphe
from i6_b11.config import Settings
from i6_b11.modeles import Technique
from i6_b11.score import classer

pytestmark = pytest.mark.skipif(not os.environ.get("NEO4J_TEST_URI"), reason="NEO4J_TEST_URI non défini")


@pytest.fixture
def driver():
    s = Settings.from_env(
        {"NEO4J_URI": os.environ["NEO4J_TEST_URI"], "NEO4J_PASSWORD": os.environ.get("NEO4J_TEST_PASSWORD", "")}
    )
    with graphe.connexion(s) as d:
        yield d


def test_chargement_correlation_et_lecture_seule(driver, actifs, vulns, epss, cwe_vers_t):
    techniques = {"T1027": Technique("T1027", "Obfuscated Files or Information", ("defense-evasion",))}
    comptes = graphe.charger(driver, list(actifs.values()), vulns, epss, techniques, cwe_vers_t)
    assert comptes == {"Actif": 2, "Logiciel": 2, "Vulnerabilite": 2, "Technique": 1}

    # Idempotent : un second chargement donne le même graphe.
    assert graphe.charger(driver, list(actifs.values()), vulns, epss, techniques, cwe_vers_t) == comptes

    entrees = {e.cve: e for e in graphe.entrees_score(driver)}
    assert entrees["CVE-2021-44228"].criticite_max == 4
    assert entrees["CVE-2020-1938"].criticite_max == 4  # A04 exécute aussi Tomcat

    priorites = classer(entrees.values())
    graphe.enregistrer_priorites(driver, priorites)
    d = graphe.detail(driver, "CVE-2021-44228")
    assert d["logiciels"] == [LOG4J]
    assert [t["id"] for t in d["techniques"]] == ["T1027"]
    assert d["vuln"]["priorite"] == priorites[0].score

    assert graphe.lire(driver, "MATCH (l:Logiciel) RETURN l.cpe ORDER BY l.cpe") == [
        {"l.cpe": LOG4J},
        {"l.cpe": TOMCAT},
    ]
    with pytest.raises(Neo4jError):
        graphe.lire(driver, "CREATE (:Actif {id: 'intrus'})")
