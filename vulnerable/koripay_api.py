"""KoriPay — API REST partenaires et application mobile (VERSION VOLONTAIREMENT VULNÉRABLE).

EC 1SIBD 2303 Sécurité des SI — TP6 et projet (sujet A). Application pédagogique FICTIVE.
NE JAMAIS DÉPLOYER CE CODE : il se teste dans le notebook avec app.test_client().

Authentification : en-tête « Authorization: Bearer <jeton> » (jetons de démonstration dans JETONS).
Le contrat attendu est décrit dans koripay_openapi.yaml.

create_app(version="1.4") : version actuelle de l'API.
create_app(version="2.0") : version en préparation (pour le test de rupture de contrat).
"""
import copy
import itertools

from flask import Flask, jsonify, request

JETONS = {  # jeton -> identifiant de l'utilisateur
    "tok-awa-7f3c": 1,
    "tok-moussa-91be": 2,
    "tok-keurfatou-55d0": 3,
    "tok-admin-0a1e": 9,
}

COMPTES_INITIAUX = {
    1: {"id": 1, "telephone": "+221770000001", "nom": "Awa Ndiaye", "email": "awa@example.sn", "role": "client",
        "solde": 152500, "devise": "XOF", "statut_kyc": "VALIDE", "numero_piece": "1 755 1990 01234",
        "pin_hash": "$argon2id$v=19$m=65536,t=3,p=4$c2VsLWF3YQ$Zm9vYmFyYmF6cXV4", "plafond_journalier": 500000},
    2: {"id": 2, "telephone": "+221770000002", "nom": "Moussa Diop", "email": "moussa@example.sn", "role": "client",
        "solde": 48200, "devise": "XOF", "statut_kyc": "VALIDE", "numero_piece": "1 812 1988 04567",
        "pin_hash": "$argon2id$v=19$m=65536,t=3,p=4$c2VsLW1vdXNzYQ$YmFyYmF6cXV4Zm9v", "plafond_journalier": 200000},
    3: {"id": 3, "telephone": "+221770000003", "nom": "Boutique Keur Fatou", "email": "keurfatou@example.sn", "role": "marchand",
        "solde": 1230000, "devise": "XOF", "statut_kyc": "VALIDE", "numero_piece": "SN-DKR-2019-B-1234",
        "pin_hash": "$argon2id$v=19$m=65536,t=3,p=4$c2VsLWtm$cXV4Zm9vYmFyYmF6", "plafond_journalier": 5000000},
    9: {"id": 9, "telephone": "+221770000009", "nom": "Admin KoriPay", "email": "admin@koripay.example", "role": "admin",
        "solde": 0, "devise": "XOF", "statut_kyc": "VALIDE", "numero_piece": "-",
        "pin_hash": "$argon2id$v=19$m=65536,t=3,p=4$c2VsLWFkbWlu$YmF6cXV4Zm9vYmFy", "plafond_journalier": 0},
}

MARCHANDS = [
    {"id": 3, "nom": "Boutique Keur Fatou", "ville": "Dakar", "categorie": "alimentation"},
    {"id": 4, "nom": "Pharmacie Teranga", "ville": "Thiès", "categorie": "sante"},
    {"id": 5, "nom": "Quincaillerie Ndar", "ville": "Saint-Louis", "categorie": "bricolage"},
]


def create_app(version: str = "1.4") -> Flask:
    app = Flask(__name__)
    comptes = copy.deepcopy(COMPTES_INITIAUX)
    transactions = {i: [] for i in comptes}
    compteur = itertools.count(1)
    app.config["COMPTES"] = comptes          # accès direct pour les tests (invariants)
    app.config["VERSION"] = version

    def utilisateur():
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        return JETONS.get(auth[7:])

    def vue_compte(c):
        d = dict(c)                        # renvoie l'objet complet
        if version.startswith("2."):
            d["solde"] = f"{c['solde']} {c['devise']}"
        return d

    @app.get("/v1/sante")
    def sante():
        return jsonify(statut="ok", version=version)

    @app.get("/v1/marchands")
    def marchands():
        q = request.args.get("q", "").lower()
        return jsonify([m for m in MARCHANDS if q in m["nom"].lower()])

    @app.get("/v1/comptes/<int:cid>")
    def compte(cid):
        if utilisateur() is None:
            return jsonify(erreur="authentification requise"), 401
        if cid not in comptes:
            return jsonify(erreur="compte introuvable"), 404
        return jsonify(vue_compte(comptes[cid]))

    @app.get("/v1/comptes/<int:cid>/transactions")
    def lister_transactions(cid):
        uid = utilisateur()
        if uid is None:
            return jsonify(erreur="authentification requise"), 401
        if uid != cid:
            return jsonify(erreur="accès refusé"), 403
        limit = int(request.args.get("limit", 20))
        return jsonify(transactions.get(cid, [])[:limit])

    @app.post("/v1/transferts")
    def transfert():
        uid = utilisateur()
        if uid is None:
            return jsonify(erreur="authentification requise"), 401
        d = request.get_json(silent=True) or {}
        src, dst, montant = d.get("source"), d.get("destination"), d.get("montant")
        if src not in comptes or dst not in comptes:
            return jsonify(erreur="compte inconnu"), 400
        if comptes[src]["solde"] < montant:
            return jsonify(erreur="solde insuffisant"), 422
        comptes[src]["solde"] -= montant
        comptes[dst]["solde"] += montant
        tid = f"TR{next(compteur):06d}"
        transactions[src].append({"id": tid, "montant": -montant, "contrepartie": dst})
        transactions[dst].append({"id": tid, "montant": montant, "contrepartie": src})
        return jsonify(id=tid, statut="EFFECTUE", montant=montant), 201

    @app.patch("/v1/profil")
    def profil():
        uid = utilisateur()
        if uid is None:
            return jsonify(erreur="authentification requise"), 401
        d = request.get_json(silent=True) or {}
        comptes[uid].update(d)
        return jsonify(vue_compte(comptes[uid]))

    @app.get("/v1/admin/statistiques")
    def stats():
        if utilisateur() is None:
            return jsonify(erreur="authentification requise"), 401
        return jsonify(nb_comptes=len(comptes), encours_total=sum(c["solde"] for c in comptes.values()),
                       telephones=[c["telephone"] for c in comptes.values()])

    @app.get("/v1/verification-pin")
    def verification_pin():
        tel = request.args.get("telephone", "")
        pin = request.args.get("pin", "")
        ok = any(c["telephone"] == tel for c in comptes.values()) and len(pin) == 4
        return jsonify(valide=ok)

    return app
