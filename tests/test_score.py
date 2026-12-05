import pytest

from i6_b11.score import GRAVITE_INCONNUE, Entree, calculer, classer, classer_par_cvss


def test_formule_produit():
    p = calculer(Entree("CVE-1", cvss=9.8, epss=0.5, criticite_max=2))
    assert (p.gravite, p.probabilite, p.criticite) == (0.98, 0.5, 0.5)
    assert p.score == pytest.approx(0.245)


def test_valeurs_manquantes():
    p = calculer(Entree("CVE-1", cvss=None, epss=None, criticite_max=4))
    assert p.gravite == GRAVITE_INCONNUE
    assert p.score == 0.0


@pytest.mark.parametrize(
    "entree",
    [Entree("C", 11, 0.1, 1), Entree("C", 5, 1.5, 1), Entree("C", 5, 0.1, 0), Entree("C", 5, 0.1, 5)],
)
def test_bornes(entree):
    with pytest.raises(ValueError):
        calculer(entree)


def test_criticite_et_exploitation_changent_l_ordre_par_rapport_au_cvss():
    entrees = [
        Entree("CVE-A", cvss=9.8, epss=0.001, criticite_max=1),  # grave mais peu exploitée, actif peu critique
        Entree("CVE-B", cvss=7.5, epss=0.9, criticite_max=4),  # exploitée sur un actif critique
    ]
    assert [p.cve for p in classer(entrees)] == ["CVE-B", "CVE-A"]
    assert classer_par_cvss(entrees) == ["CVE-A", "CVE-B"]


def test_departage_deterministe():
    entrees = [Entree("CVE-2", 5.0, 0.2, 2), Entree("CVE-1", 5.0, 0.2, 2), Entree("CVE-3", None, 0.1, 1)]
    assert [p.cve for p in classer(entrees)] == ["CVE-1", "CVE-2", "CVE-3"]
    assert classer_par_cvss(entrees) == ["CVE-1", "CVE-2", "CVE-3"]
