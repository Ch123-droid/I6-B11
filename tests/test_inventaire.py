import pytest

from conftest import RACINE
from i6_b11.inventaire import InventaireInvalide, charger_inventaire, cpes_distincts, decrire_cpe

ENTETE = "id,nom,type,service,criticite,logiciels\n"


def test_inventaire_du_depot_respecte_f2():
    actifs = charger_inventaire(RACINE / "data" / "inventaire.csv")
    assert len(actifs) >= 50
    assert {a.criticite for a in actifs} == {1, 2, 3, 4}
    assert all(a.logiciels for a in actifs)
    assert len(cpes_distincts(actifs)) >= 20


def _ecrire(tmp_path, lignes):
    p = tmp_path / "inv.csv"
    p.write_text(ENTETE + "".join(lignes), encoding="utf-8")
    return p


@pytest.mark.parametrize(
    ("ligne", "message"),
    [
        ("A1,x,serveur,s,5,cpe:2.3:a:v:p:1\n", "hors de 1..4"),
        ("A1,x,serveur,s,deux,cpe:2.3:a:v:p:1\n", "non entière"),
        ("A1,x,serveur,s,2,pas-un-cpe\n", "CPE invalide"),
        ("A1,x,serveur,s,2,\n", "aucun logiciel"),
    ],
)
def test_lignes_invalides(tmp_path, ligne, message):
    with pytest.raises(InventaireInvalide, match=message):
        charger_inventaire(_ecrire(tmp_path, [ligne]), minimum=1)


def test_doublon_et_minimum(tmp_path):
    ligne = "A1,x,serveur,s,2,cpe:2.3:a:v:p:1\n"
    with pytest.raises(InventaireInvalide, match="en double"):
        charger_inventaire(_ecrire(tmp_path, [ligne, ligne]), minimum=1)
    with pytest.raises(InventaireInvalide, match="au moins 50"):
        charger_inventaire(_ecrire(tmp_path, [ligne]))


def test_decrire_cpe():
    assert decrire_cpe("cpe:2.3:a:apache:log4j:2.14.1") == ("apache", "log4j", "2.14.1")
