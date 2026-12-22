"""Tests de sécurité automatisés de l'API KoriPay.

Les tests T01 à T13 ÉCHOUENT sur la version vulnérable (KORIPAY_CIBLE=vulnerable) et RÉUSSISSENT
sur la version corrigée : ils prouvent chaque correction et empêchent toute régression.
T14 à T17 : propres à la version corrigée (jetons JWT) ou tests de non-régression fonctionnelle.
"""
import base64
import json
import logging

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from conftest import ADMIN, AWA, MOUSSA, PINS_DEMO, RACINE, TELEPHONES, VULNERABLE, Cible
from outils_contrat import analyser_contrat, charger, verifier_reponse

corrigee_seulement = pytest.mark.skipif(VULNERABLE, reason="propre aux jetons JWT de la version corrigée")


# --------------------------------------------------------------- contrôle d'accès (API1, API3, API5)
def test_T01_bola_lecture_du_compte_d_autrui_refusee(cible):
    """API1:2023 BOLA — Moussa ne lit pas le compte d'Awa."""
    assert cible.client.get("/v1/comptes/1", headers=cible.entetes(MOUSSA)).status_code == 403


def test_T02_bola_transfert_depuis_le_compte_d_autrui_refuse(cible):
    """API1:2023 BOLA — Moussa n'ordonne pas un transfert depuis le compte d'Awa."""
    avant = cible.comptes[AWA]["solde"]
    r = cible.transferer(MOUSSA, AWA, MOUSSA, 1000)
    assert r.status_code == 403
    assert cible.comptes[AWA]["solde"] == avant


def test_T03_affectation_de_masse_refusee(cible):
    """API3:2023 — Awa ne s'octroie ni le rôle admin ni un solde via PATCH /profil."""
    r = cible.client.patch("/v1/profil", headers=cible.entetes(AWA),
                           json={"nom": "Awa N.", "role": "admin", "solde": 999_999_999})
    assert r.status_code == 400
    assert cible.comptes[AWA]["role"] == "client"
    assert cible.comptes[AWA]["solde"] == 152_500


def test_T04_reponse_sans_donnees_sensibles(cible):
    """API3:2023 exposition excessive — ni empreinte du PIN, ni n° de pièce, ni plafond."""
    r = cible.client.get("/v1/comptes/1", headers=cible.entetes(AWA))
    assert r.status_code == 200
    assert not {"pin_hash", "numero_piece", "plafond_journalier"} & set(r.get_json())


def test_T05_bfla_statistiques_reservees_a_l_admin(cible):
    """API5:2023 BFLA — une cliente n'accède pas à une fonction d'administration."""
    assert cible.client.get("/v1/admin/statistiques", headers=cible.entetes(AWA)).status_code == 403
    r = cible.client.get("/v1/admin/statistiques", headers=cible.entetes(ADMIN))
    assert r.status_code == 200 and "telephones" not in r.get_json()


# --------------------------------------------------------------- authentification (API2, API4)
def test_T06_pin_errone_refuse_et_pin_correct_accepte(cible):
    """API2:2023 — le PIN est réellement vérifié (empreinte argon2id)."""
    assert cible.verifier_pin(AWA, "8642").get_json().get("valide") is False
    assert cible.verifier_pin(AWA, PINS_DEMO[AWA]).get_json().get("valide") is True


def test_T07_limitation_de_debit_apres_5_echecs(cible):
    """API4:2023 / A07 — après 5 PIN erronés, même le bon PIN est refusé (429)."""
    for _ in range(5):
        cible.verifier_pin(AWA, "8642")
    assert cible.verifier_pin(AWA, PINS_DEMO[AWA]).status_code == 429


# --------------------------------------------------------------- validation par le contrat, logique métier
@pytest.mark.parametrize("montant", [-50_000, 0, 99, 2_000_001, "5000", None, 5000.5, True, [5000]])
def test_T08_montant_hors_contrat_refuse_sans_erreur_500(cible, montant):
    """API8:2023 / A04 — montant négatif, nul, hors bornes ou non entier : 400, soldes intacts."""
    avant = (cible.somme_soldes(), cible.comptes[AWA]["solde"])
    r = cible.transferer(AWA, AWA, MOUSSA, montant)
    assert r.status_code == 400
    assert (cible.somme_soldes(), cible.comptes[AWA]["solde"]) == avant


JSON_QUELCONQUE = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=12),
    lambda enfants: st.lists(enfants, max_size=3) | st.dictionaries(st.text(max_size=5), enfants, max_size=3),
    max_leaves=6)


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(montant=st.one_of(st.integers(), JSON_QUELCONQUE))
def test_T09_propriete_invariants_du_transfert(montant):
    """Test de PROPRIÉTÉ (Hypothesis) — pour tout montant : jamais de 5xx ; si accepté, montant
    conforme au contrat ; somme des soldes conservée ; aucun solde négatif."""
    c = Cible()
    total = c.somme_soldes()
    r = c.transferer(AWA, AWA, MOUSSA, montant)
    assert r.status_code < 500
    if r.status_code == 201:
        assert type(montant) is int and 100 <= montant <= 2_000_000
    assert c.somme_soldes() == total
    assert all(x["solde"] >= 0 for x in c.comptes.values())


def test_T10_transfert_idempotent(cible):
    """API6:2023 / A04 — un ordre rejoué avec la même clé n'est débité qu'une fois."""
    entetes = {"Idempotency-Key": "commande-awa-000001"}
    r1 = cible.transferer(AWA, AWA, MOUSSA, 5000, **entetes)
    r2 = cible.transferer(AWA, AWA, MOUSSA, 5000, **entetes)
    assert r1.status_code == r2.status_code == 201
    assert r1.get_json()["id"] == r2.get_json()["id"]
    assert cible.comptes[AWA]["solde"] == 152_500 - 5000


# --------------------------------------------------------------- contrat
REQUETES = [   # (méthode, URL, utilisateur ou None, corps, chemin dans le contrat)
    ("GET", "/v1/sante", None, None, "/sante"),
    ("GET", "/v1/marchands?q=a", None, None, "/marchands"),
    ("GET", "/v1/comptes/1", AWA, None, "/comptes/{id}"),
    ("GET", "/v1/comptes/1", None, None, "/comptes/{id}"),
    ("POST", "/v1/transferts", AWA, {"source": 1, "destination": 2, "montant": 5000}, "/transferts"),
    ("GET", "/v1/comptes/1/transactions?limit=5", AWA, None, "/comptes/{id}/transactions"),
    ("PATCH", "/v1/profil", AWA, {"nom": "Awa N."}, "/profil"),
]


def test_T11_contrat_fournisseur_reponses_conformes(cible):
    """Test de CONTRAT (fournisseur) — chaque réponse a un statut documenté et un corps conforme."""
    spec = charger(cible.contrat)
    ecarts = []
    for methode, url, uid, corps, chemin in REQUETES:
        r = cible.client.open(url, method=methode, headers=cible.entetes(uid) if uid else {}, json=corps)
        ecarts += verifier_reponse(spec, chemin, methode, r)
    assert ecarts == []


def test_T12_contrat_statique_sans_constat_majeur(cible):
    """Analyse statique du contrat — aucune opération sans authentification déclarée, aucun secret
    dans l'URL, aucun objet ouvert (additionalProperties: false partout)."""
    majeurs = [c for c in analyser_contrat(charger(cible.contrat)) if c[0] in ("haute", "moyenne")]
    assert majeurs == []


# --------------------------------------------------------------- journalisation (A09)
def test_T13_echec_d_authentification_journalise_sans_secret(cible, caplog):
    """A09 — l'échec est journalisé ; ni le PIN, ni le jeton, ni le téléphone en clair."""
    caplog.set_level(logging.INFO, logger="koripay.securite")
    entetes = cible.entetes(AWA)
    cible.verifier_pin(AWA, "8642")
    lignes = [r.getMessage() for r in caplog.records if r.name == "koripay.securite"]
    assert any(json.loads(l)["evenement"] == "PIN_VERIFICATION_ECHEC" for l in lignes)
    texte = "\n".join(caplog.messages)
    for secret in ("8642", TELEPHONES[AWA], entetes["Authorization"][7:], "$argon2id$"):
        assert secret not in texte


# --------------------------------------------------------------- jetons JWT (version corrigée)
def _b64(objet):
    return base64.urlsafe_b64encode(json.dumps(objet).encode()).rstrip(b"=").decode()


@corrigee_seulement
def test_T14_jetons_falsifies_alg_none_ou_fixes_refuses(cible):
    entete, charge, signature = cible.app.config["EMETTRE_JETON"](AWA).split(".")
    claims = json.loads(base64.urlsafe_b64decode(charge + "=="))
    claims["sub"] = "2"                                           # usurpation de Moussa
    jetons = [
        _b64({"alg": "none", "typ": "JWT"}) + "." + _b64(claims) + ".",   # alg:none
        entete + "." + _b64(claims) + "." + signature,                     # charge modifiée
        "tok-moussa-91be",                                                 # ancien jeton fixe
    ]
    for jeton in jetons:
        r = cible.client.get("/v1/comptes/2", headers={"Authorization": f"Bearer {jeton}"})
        assert r.status_code == 401


@corrigee_seulement
def test_T15_jeton_expire_refuse(cible):
    jeton = cible.app.config["EMETTRE_JETON"](AWA, duree=-120)          # expiré au-delà de la tolérance
    assert cible.client.get("/v1/comptes/1", headers={"Authorization": f"Bearer {jeton}"}).status_code == 401


@corrigee_seulement
def test_T16_connexion_par_pin_et_message_generique(cible):
    ok = cible.client.post("/v1/jetons", json={"telephone": TELEPHONES[AWA], "pin": PINS_DEMO[AWA]})
    assert ok.status_code == 201
    jeton = ok.get_json()["jeton"]
    assert cible.client.get("/v1/comptes/1", headers={"Authorization": f"Bearer {jeton}"}).status_code == 200
    faux_pin = cible.client.post("/v1/jetons", json={"telephone": TELEPHONES[AWA], "pin": "8642"})
    inconnu = cible.client.post("/v1/jetons", json={"telephone": "+221779999999", "pin": "8642"})
    assert faux_pin.status_code == inconnu.status_code == 401
    assert faux_pin.get_json() == inconnu.get_json()               # pas d'énumération des comptes


# --------------------------------------------------------------- non-régression : l'app mobile 3.2.0
def test_T17_contrat_consommateur_app_mobile(cible):
    """Contrat piloté par le consommateur (TP6 partie C) : la version déployée ne casse pas l'app."""
    contrat = json.loads((RACINE / "contrat" / "contrat_app_mobile.json").read_text(encoding="utf-8"))
    for inter in contrat["interactions"]:
        req, attendu = inter["requete"], inter["reponse"]
        # état du fournisseur « Awa est connectée » : jeton valide de la version testée
        entetes = cible.entetes(AWA) if "Authorization" in req.get("entetes", {}) else {}
        r = cible.client.open(req["chemin"], method=req["methode"], headers=entetes, json=req.get("corps"))
        assert r.status_code == attendu["statut"], inter["description"]
        corps = r.get_json()
        if attendu.get("corps_type") == "array":
            assert isinstance(corps, list)
        for champ, type_attendu in attendu.get("corps", {}).items():
            valeur = corps[champ]
            assert (isinstance(valeur, int) and not isinstance(valeur, bool)) if type_attendu == "integer" \
                else isinstance(valeur, str), f"{inter['description']} : {champ}"
