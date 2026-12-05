import pytest

from i6_b11.agents import correlation, redaction
from i6_b11.evaluation.cypher import resultats_egaux
from i6_b11.evaluation.sources import verifier


@pytest.mark.parametrize(
    "requete",
    [
        "MATCH (n) DETACH DELETE n",
        "CREATE (:Actif {id: 'X'})",
        "MATCH (v:Vulnerabilite) SET v.cvss = 0",
        "merge (a:Actif {id: 'x'})",
        "CALL dbms.components()",
        "LOAD CSV FROM 'file:///x' AS l RETURN l",
    ],
)
def test_garde_refuse_les_ecritures(requete):
    with pytest.raises(correlation.RequeteRefusee):
        correlation.verifier_lecture_seule(requete)


def test_garde_accepte_la_lecture_et_les_mots_dans_les_chaines():
    correlation.verifier_lecture_seule("MATCH (a:Actif {service: 'Reset des mots de passe'}) RETURN a.id")
    correlation.verifier_lecture_seule("MATCH (v:Vulnerabilite) WHERE v.description CONTAINS 'create' RETURN v")


def test_extraire_cypher_depuis_un_bloc():
    assert correlation.extraire_cypher("Voici :\n```cypher\nMATCH (n) RETURN n;\n```") == "MATCH (n) RETURN n"
    assert correlation.extraire_cypher(" MATCH (n) RETURN n ") == "MATCH (n) RETURN n"


class _LLMFactice:
    def __init__(self, reponses):
        self.reponses = list(reponses)
        self.messages = []

    def discuter(self, messages, max_jetons=0):
        self.messages.append(messages)
        return self.reponses.pop(0)


def test_repondre_corrige_apres_une_requete_refusee(monkeypatch):
    monkeypatch.setattr(correlation, "lire", lambda driver, q: [{"n": 50}])
    llm = _LLMFactice(["MATCH (a) DELETE a", "MATCH (a:Actif) RETURN count(a) AS n"])
    rep = correlation.repondre(None, llm, "Combien d'actifs ?")
    assert rep.erreur is None
    assert rep.essais == 2
    assert rep.lignes == [{"n": 50}]
    assert "clause interdite" in llm.messages[1][-1]["content"]


def test_resultats_egaux_ignore_noms_de_colonnes_et_ordre():
    assert resultats_egaux([{"x": 1}, {"x": 2}], [{"y": 2}, {"y": 1}], ordre=False)
    assert not resultats_egaux([{"x": 1}, {"x": 2}], [{"y": 2}, {"y": 1}], ordre=True)
    assert resultats_egaux([{"a": 0.1 + 0.2}], [{"b": 0.3}], ordre=True)
    assert not resultats_egaux([{"x": 1}], [], ordre=False)


def _reco(vulns, epss, actifs):
    v = vulns["CVE-2021-44228"]
    return redaction.Recommandation(
        rang=1,
        cve=v.cve,
        score=1.0,
        gravite=1.0,
        probabilite=1.0,
        criticite=1.0,
        cvss=v.cvss,
        severite=v.severite,
        epss=epss[v.cve].probabilite,
        epss_percentile=1.0,
        description=v.description,
        actifs=[{"id": "A04", "nom": "SRV-APP-01", "criticite": 4, "service": "Extranet"}],
        logiciels=list(v.cpes),
        techniques=[{"id": "T1027", "nom": "Obfuscated Files or Information"}],
        action="Mettre à jour log4j",
    )


def test_justification_gabarit_passe_la_verification_a3(vulns, epss, actifs, cwe_vers_t):
    r = _reco(vulns, epss, actifs)
    texte = redaction.justification_gabarit(r)
    assert "[NVD]" in texte and "[EPSS]" in texte and "[ATT&CK T1027]" in texte
    assert verifier(r.cve, texte, vulns, epss, cwe_vers_t, actifs).valide


@pytest.mark.parametrize(
    ("texte", "probleme"),
    [
        ("Score CVSS de 10.0.", "aucune citation"),
        ("Score CVSS de 9.1 [NVD].", "CVSS cité 9.1"),
        ("EPSS de 50 % [EPSS].", "EPSS cité 50%"),
        ("Liée à T1190 [ATT&CK T1190].", "technique T1190 non reliée"),
        ("Touche A34 [Inventaire].", "n'exécute aucun logiciel affecté"),
        ("Touche A99 [Inventaire].", "absent de l'inventaire"),
        ("Comme CVE-2020-1938 [NVD].", "CVE étrangère"),
        ("Grave [Wikipédia].", "étiquette non autorisée"),
    ],
)
def test_verification_a3_detecte_les_affirmations_fausses(vulns, epss, actifs, cwe_vers_t, texte, probleme):
    v = verifier("CVE-2021-44228", texte, vulns, epss, cwe_vers_t, actifs)
    assert not v.valide
    assert any(probleme in p for p in v.problemes), v.problemes


def test_verification_a3_accepte_l_arrondi_affiche(vulns, epss, actifs, cwe_vers_t):
    texte = "CVSS de 10.0 [NVD], EPSS de 100.0 % [EPSS], actif A04 [Inventaire]."
    assert verifier("CVE-2021-44228", texte, vulns, epss, cwe_vers_t, actifs).valide


def test_bulletin_markdown_cite_les_sources(vulns, epss, actifs):
    r = _reco(vulns, epss, actifs)
    r.justification = "Texte [NVD]."
    r.sources = [redaction.Source("NVD", r.cve)]
    md = redaction.bulletin_markdown([r], {"date": "2026-12-05", "commit": "abc", "actifs": "50"})
    assert "## 1. CVE-2021-44228" in md
    assert "**Sources :** [NVD]" in md
    assert "aucun correctif n'est appliqué automatiquement" in md
