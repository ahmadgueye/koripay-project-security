"""Adaptateur de test : les MÊMES scénarios s'exécutent sur la version vulnérable ou corrigée.

    pytest                              -> version corrigée   (koripay/)    : tout doit passer
    KORIPAY_CIBLE=vulnerable pytest     -> version vulnérable (vulnerable/) : les tests de sécurité échouent
"""
import os
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parent.parent
CIBLE = os.environ.get("KORIPAY_CIBLE", "corrigee")
VULNERABLE = CIBLE == "vulnerable"

AWA, MOUSSA, FATOU, ADMIN = 1, 2, 3, 9
TELEPHONES = {AWA: "+221770000001", MOUSSA: "+221770000002", FATOU: "+221770000003", ADMIN: "+221770000009"}
PINS_DEMO = {AWA: "4821", MOUSSA: "7395", FATOU: "2604", ADMIN: "9157"}   # PIN fictifs de démonstration


class Cible:
    """Instance neuve de l'API cible + aides pour écrire des scénarios indépendants de la version."""

    def __init__(self):
        if VULNERABLE:
            from vulnerable import koripay_api as module
            self.app = module.create_app("1.4")
            self._jetons_fixes = {uid: jeton for jeton, uid in module.JETONS.items()}
            self.contrat = RACINE / "vulnerable" / "koripay_openapi.yaml"
        else:
            from koripay import api as module
            self.app = module.create_app()
            self.contrat = RACINE / "contrat" / "koripay_openapi.yaml"
        self.app.logger.disabled = True               # les 500 de la version vulnérable sont attendus
        self.client = self.app.test_client()
        self.comptes = self.app.config["COMPTES"]

    def entetes(self, uid, **extra):
        jeton = self._jetons_fixes[uid] if VULNERABLE else self.app.config["EMETTRE_JETON"](uid)
        return {"Authorization": f"Bearer {jeton}", **extra}

    def verifier_pin(self, uid, pin):
        if VULNERABLE:                                # PIN dans l'URL, sans authentification
            return self.client.get("/v1/verification-pin", query_string={"telephone": TELEPHONES[uid], "pin": pin})
        return self.client.post("/v1/verification-pin", headers=self.entetes(uid), json={"pin": pin})

    def transferer(self, uid, source, destination, montant, **entetes):
        return self.client.post("/v1/transferts", headers=self.entetes(uid, **entetes),
                                json={"source": source, "destination": destination, "montant": montant})

    def somme_soldes(self):
        return sum(c["solde"] for c in self.comptes.values())


@pytest.fixture
def cible():
    return Cible()
