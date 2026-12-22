"""Non-régression des règles de détection sur le journal fourni (données simulées)."""
from conftest import RACINE

from scripts.detection import charger, regle_r1, regle_r2

JOURNAL = charger(RACINE / "donnees" / "journal_auth.csv")


def test_r1_detecte_la_force_brute_ciblee():
    alertes = regle_r1(JOURNAL)
    assert [a["cle"] for a in alertes] == ["+221770000101"]
    assert alertes[0]["echecs"] >= 400 and alertes[0]["compromis"] == {"+221770000101"}


def test_r2_detecte_les_deux_campagnes_de_bourrage():
    alertes = regle_r2(JOURNAL)
    assert len(alertes) == 2
    assert all(len(a["telephones"]) >= 290 for a in alertes)
    assert sum(len(a["compromis"]) for a in alertes) > 0
