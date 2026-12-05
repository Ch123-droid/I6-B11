import pytest

from i6_b11.evaluation.classement import precision_a_k, rangs_fractionnaires, rappel_a_k, resume


def test_rangs_fractionnaires_avec_ex_aequo():
    cles = {"a": (1,), "b": (2,), "c": (2,), "d": (3,)}
    assert rangs_fractionnaires(cles) == {"a": 1, "b": 2.5, "c": 2.5, "d": 4}


def test_precision_sans_ex_aequo():
    cles = {"a": 1, "b": 2, "c": 3, "d": 4}
    assert precision_a_k(cles, {"a", "c"}, 2) == 0.5
    assert rappel_a_k(cles, {"a", "c"}, 3) == 1.0


def test_precision_attendue_quand_k_coupe_un_groupe_d_ex_aequo():
    # 4 éléments à égalité, 1 pertinent : en moyenne 2/4 de ce pertinent tombe dans un top-2.
    cles = dict.fromkeys("abcd", 0)
    assert precision_a_k(cles, {"a"}, 2) == pytest.approx(0.25)


def test_resume():
    cles = {"a": 1, "b": 2, "c": 3}
    r = resume(cles, {"a", "c", "absent"}, (1, 2))
    assert r == {"precision@1": 1.0, "precision@2": 0.5, "rappel@2": 0.5, "rang_moyen_kev": 2.0, "rang_median_kev": 2.0}
