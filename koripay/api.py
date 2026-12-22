"""KoriPay — API REST partenaires et application mobile, VERSION CORRIGÉE (security by design).

EC 1SIBD 2303 — projet, sujet A. Application pédagogique FICTIVE, données simulées.

Corrections par rapport à vulnerable/koripay_api.py (liste issue du TP6), à la racine :
  C1  BOLA (lecture)         /comptes/{id} et /transactions réservés au titulaire (403)        API1:2023 · A01
  C2  BOLA (transfert)       la source d'un transfert doit être le compte de l'appelant (403)  API1:2023 · A01
  C3  Affectation de masse   /profil n'accepte que nom et email (validation par le contrat)    API3:2023 · A01
  C4  Exposition excessive   réponses en liste blanche (ni pin_hash, ni n° de pièce, ni plafond) API3:2023 · A01
  C5  BFLA                   /admin/statistiques réservé au rôle admin, agrégats seulement      API5:2023 · A01
  C6  Authentification       JWT RS256 validés (alg, iss, aud, exp, jti) au lieu de jetons fixes API2:2023 · A07
  C7  PIN                    vérification argon2id + limitation de débit ; PIN hors de l'URL     API2/API4 · A07/A04
  C8  Validation             corps validés par le contrat ; montant entier 100..2 000 000       API8:2023 · A04/A05
  C9  Logique métier         transferts atomiques, idempotents, plafond journalier, KYC          API6:2023 · A04
  C10 Erreurs et journaux    erreurs JSON génériques (jamais de 500 détaillé), en-têtes de
                             sécurité, journal des événements de sécurité sans donnée sensible  API8:2023 · A05/A09

Lancement local : python -m koripay  (127.0.0.1:8000) — en CI : gunicorn koripay.wsgi:application
Clé de signature : fichier PEM désigné par KORIPAY_CLE_PRIVEE_PEM (gestionnaire de secrets) ;
à défaut, clé RSA éphémère générée au démarrage (développement / CI). Aucun secret dans le dépôt.
"""
import copy
import hashlib
import itertools
import json
import logging
import os
import re
import secrets
import threading
import time
from functools import wraps

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException

from .contrat import premiere_erreur, validateur
from .journal import journaliser

VERSION = "1.5"
EMETTEUR = "https://auth.koripay.example"
AUDIENCE = "koripay-api"
KID = "koripay-1"
DUREE_JETON = 600                      # 10 minutes (menace M07 : rejeu d'un jeton volé)
MAX_ECHECS_COMPTE = 5                  # blocage du compte après 5 PIN erronés
MAX_ECHECS_IP = 20                     # blocage d'une IP après 20 échecs (bourrage d'identifiants)
DUREE_BLOCAGE = 900                    # 15 minutes
MONTANT_MIN, MONTANT_MAX = 100, 2_000_000
LIMITE_MAX = 100                       # pagination imposée (menace M26)
CHAMPS_PUBLICS = ("id", "telephone", "nom", "email", "solde", "devise", "statut_kyc")
RE_CLE_IDEMPOTENCE = re.compile(r"[A-Za-z0-9_-]{8,64}")
RE_LIMITE = re.compile(r"[0-9]{1,3}")

# Données de démonstration (fictives). Les PIN ne sont stockés que sous forme d'empreinte argon2id.
COMPTES_INITIAUX = {
    1: {"id": 1, "telephone": "+221770000001", "nom": "Awa Ndiaye", "email": "awa@example.sn", "role": "client",
        "solde": 152500, "devise": "XOF", "statut_kyc": "VALIDE", "numero_piece": "1 755 1990 01234",
        "pin_hash": "$argon2id$v=19$m=65536,t=3,p=4$9rY9uUSf+HXVeV/WpyRIlQ$zR6F//mURJ86f7W4q/aAzf6/wQ7VWHRxEPpeF68v97c",
        "plafond_journalier": 500000},
    2: {"id": 2, "telephone": "+221770000002", "nom": "Moussa Diop", "email": "moussa@example.sn", "role": "client",
        "solde": 48200, "devise": "XOF", "statut_kyc": "VALIDE", "numero_piece": "1 812 1988 04567",
        "pin_hash": "$argon2id$v=19$m=65536,t=3,p=4$aSKt13z1pWIu3lZMURJ7fg$GoBTO9AgQli9KNQ/ufTgVv2OvoYD02jzps+SB5Oa39E",
        "plafond_journalier": 200000},
    3: {"id": 3, "telephone": "+221770000003", "nom": "Boutique Keur Fatou", "email": "keurfatou@example.sn",
        "role": "marchand", "solde": 1230000, "devise": "XOF", "statut_kyc": "VALIDE",
        "numero_piece": "SN-DKR-2019-B-1234",
        "pin_hash": "$argon2id$v=19$m=65536,t=3,p=4$LfQOog+3nBtkCEVAbEb8tA$wqG99HvnnvNSwUV3QMsx2yoNySfT9CZbgYyWNQwLW+c",
        "plafond_journalier": 5000000},
    9: {"id": 9, "telephone": "+221770000009", "nom": "Admin KoriPay", "email": "admin@koripay.example", "role": "admin",
        "solde": 0, "devise": "XOF", "statut_kyc": "VALIDE", "numero_piece": "-",
        "pin_hash": "$argon2id$v=19$m=65536,t=3,p=4$8U0qLcyWvuspB8ksakiO6A$D3AsZK8jqNjIKo4Jed+JWNSBlsKDwgiUJd+sAueItJ0",
        "plafond_journalier": 0},
}

MARCHANDS = [
    {"id": 3, "nom": "Boutique Keur Fatou", "ville": "Dakar", "categorie": "alimentation"},
    {"id": 4, "nom": "Pharmacie Teranga", "ville": "Thiès", "categorie": "sante"},
    {"id": 5, "nom": "Quincaillerie Ndar", "ville": "Saint-Louis", "categorie": "bricolage"},
]

ENTETES_SECURITE = {
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}

_ph = PasswordHasher()                                 # argon2id (m=64 Mio, t=3, p=4)
_HASH_FACTICE = _ph.hash(secrets.token_hex(16))        # même coût de calcul si le compte n'existe pas
_cle_privee = None
_verrou_cle = threading.Lock()


def cle_privee():
    """Clé RSA de signature des jetons : chargée depuis un PEM externe, sinon éphémère."""
    global _cle_privee
    with _verrou_cle:
        if _cle_privee is None:
            chemin = os.environ.get("KORIPAY_CLE_PRIVEE_PEM")
            if chemin:
                with open(chemin, "rb") as f:
                    _cle_privee = serialization.load_pem_private_key(f.read(), password=None)
            else:
                _cle_privee = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _cle_privee


class Limiteur:
    """Bloque une clé (compte, IP) pendant `duree` secondes après `max_echecs` échecs consécutifs."""

    def __init__(self, max_echecs, duree=DUREE_BLOCAGE, horloge=time.monotonic):
        self.max_echecs, self.duree, self.horloge = max_echecs, duree, horloge
        self._etat = {}                                # clé -> (nombre d'échecs, fin du blocage)
        self._verrou = threading.Lock()

    def bloque(self, cle):
        """Secondes de blocage restantes (0 si la clé n'est pas bloquée)."""
        with self._verrou:
            reste = self._etat.get(cle, (0, 0.0))[1] - self.horloge()
            return int(reste) + 1 if reste > 0 else 0

    def echec(self, cle):
        with self._verrou:
            n, fin = self._etat.get(cle, (0, 0.0))
            if fin and fin <= self.horloge():          # blocage expiré : on repart de zéro
                n, fin = 0, 0.0
            n += 1
            if n >= self.max_echecs:
                fin = self.horloge() + self.duree
            self._etat[cle] = (n, fin)

    def succes(self, cle):
        with self._verrou:
            self._etat.pop(cle, None)


def create_app(version: str = VERSION) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024       # corps volumineux refusés (413)
    comptes = copy.deepcopy(COMPTES_INITIAUX)
    par_telephone = {c["telephone"]: uid for uid, c in comptes.items()}
    transactions = {uid: [] for uid in comptes}
    debits = {uid: [] for uid in comptes}              # (horodatage, montant) pour le plafond journalier
    idempotence = {}                                   # (uid, clé) -> (empreinte du corps, résultat)
    compteur = itertools.count(1)
    verrou_transferts = threading.Lock()
    limiteur_compte = Limiteur(MAX_ECHECS_COMPTE)
    limiteur_ip = Limiteur(MAX_ECHECS_IP)
    revoques = set()                                   # jti révoqués (déconnexion, vol d'appareil)
    cle = cle_privee()
    cle_publique = cle.public_key()
    v_transfert, v_profil = validateur("DemandeTransfert"), validateur("MiseAJourProfil")
    v_jeton, v_pin = validateur("DemandeJeton"), validateur("DemandeVerificationPin")

    # ------------------------------------------------------------------ outils
    def ip():
        return request.remote_addr or "inconnue"

    def erreur(code, message, retry_after=None):
        rep = jsonify(erreur=message)
        rep.status_code = code
        if retry_after:
            rep.headers["Retry-After"] = str(retry_after)
        return rep

    def vue_compte(c):                                 # C4 : liste blanche des champs exposés
        return {k: c[k] for k in CHAMPS_PUBLICS if k in c}

    def lire_corps(valid):
        """C8 : renvoie (corps, None) si conforme au contrat, sinon (None, réponse 400)."""
        d = request.get_json(silent=True)
        msg = "corps JSON attendu" if not isinstance(d, dict) else premiere_erreur(valid, d)
        if msg is None:
            return d, None
        journaliser("REQUETE_INVALIDE", logging.WARNING, uid=g.get("uid"), ip=ip(), ressource=request.path,
                    raison=msg, champs=sorted(d) if isinstance(d, dict) else None)
        return None, erreur(400, msg)

    def emettre_jeton(uid, duree=DUREE_JETON):
        maintenant = int(time.time())
        charge = {"iss": EMETTEUR, "aud": AUDIENCE, "sub": str(uid), "role": comptes[uid]["role"],
                  "iat": maintenant, "exp": maintenant + duree, "jti": secrets.token_hex(16)}
        return jwt.encode(charge, cle, algorithm="RS256", headers={"kid": KID})

    def uid_authentifie():                             # C6 : validation stricte du JWT
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        try:
            claims = jwt.decode(auth[7:].strip(), cle_publique, algorithms=["RS256"],   # liste blanche : ni none ni HS256
                                audience=AUDIENCE, issuer=EMETTEUR, leeway=30,
                                options={"require": ["exp", "iat", "sub", "iss", "aud", "jti"]})
        except jwt.InvalidTokenError as e:
            journaliser("JETON_INVALIDE", logging.WARNING, ip=ip(), raison=type(e).__name__)
            return None
        uid = int(claims["sub"]) if str(claims["sub"]).isdigit() else None
        if uid not in comptes or claims["jti"] in revoques:
            journaliser("JETON_INVALIDE", logging.WARNING, ip=ip(), raison="sujet inconnu ou jeton révoqué")
            return None
        return uid

    def authentification_requise(vue):
        @wraps(vue)
        def enveloppe(*args, **kwargs):
            uid = uid_authentifie()
            if uid is None:
                return erreur(401, "authentification requise")
            g.uid = uid
            return vue(*args, **kwargs)
        return enveloppe

    def role_requis(role):                             # C5 : contrôle d'accès au niveau fonction
        def decorateur(vue):
            @wraps(vue)
            def enveloppe(*args, **kwargs):
                if comptes[g.uid]["role"] != role:     # rôle lu côté serveur, pas dans le jeton
                    journaliser("ACCES_REFUSE", logging.WARNING, uid=g.uid, ip=ip(), ressource=request.path,
                                raison=f"rôle {role} requis")
                    return erreur(403, "accès refusé")
                return vue(*args, **kwargs)
            return enveloppe
        return decorateur

    def refuser_objet(cid):                            # C1 / C2 : contrôle d'appartenance
        journaliser("ACCES_REFUSE", logging.WARNING, uid=g.uid, ip=ip(), ressource=f"compte:{cid}",
                    raison="objet d'un autre titulaire (BOLA)")
        return erreur(403, "accès refusé")

    def pin_correct(uid, pin):                         # C7 : vérification réelle argon2id
        empreinte = comptes[uid]["pin_hash"] if uid in comptes else _HASH_FACTICE
        try:
            return _ph.verify(empreinte, pin) and uid in comptes
        except (VerificationError, InvalidHashError):
            return False

    # ------------------------------------------------------------------ routes
    @app.get("/v1/sante")
    def sante():
        return jsonify(statut="ok", version=version)

    @app.get("/v1/marchands")
    def marchands():
        q = request.args.get("q", "")
        if len(q) > 50:
            return erreur(400, "paramètre q trop long (50 caractères maximum)")
        return jsonify([m for m in MARCHANDS if q.lower() in m["nom"].lower()][:LIMITE_MAX])

    @app.post("/v1/jetons")
    def obtenir_jeton():
        d, refus = lire_corps(v_jeton)
        if refus:
            return refus
        tel = d["telephone"]
        uid = par_telephone.get(tel)
        cle_compte, cle_ip = f"compte:{uid if uid else tel}", f"ip:{ip()}"
        reste = max(limiteur_compte.bloque(cle_compte), limiteur_ip.bloque(cle_ip))
        if reste:
            journaliser("AUTH_BLOCAGE", logging.WARNING, telephone=tel, ip=ip())
            return erreur(429, "trop de tentatives, réessayez plus tard", retry_after=reste)
        if pin_correct(uid, d["pin"]):
            limiteur_compte.succes(cle_compte)
            journaliser("AUTH_SUCCES", uid=uid, ip=ip())
            return jsonify(jeton=emettre_jeton(uid), type="Bearer", expire_dans=DUREE_JETON), 201
        limiteur_compte.echec(cle_compte)
        limiteur_ip.echec(cle_ip)
        journaliser("AUTH_ECHEC", logging.WARNING, telephone=tel, ip=ip(),
                    raison="compte inconnu" if uid is None else "PIN invalide")
        return erreur(401, "identifiants invalides")   # message générique : pas d'énumération

    @app.post("/v1/verification-pin")
    @authentification_requise
    def verification_pin():
        d, refus = lire_corps(v_pin)
        if refus:
            return refus
        cle_compte = f"compte:{g.uid}"
        reste = limiteur_compte.bloque(cle_compte)
        if reste:
            journaliser("AUTH_BLOCAGE", logging.WARNING, uid=g.uid, ip=ip())
            return erreur(429, "trop de tentatives, réessayez plus tard", retry_after=reste)
        if pin_correct(g.uid, d["pin"]):
            limiteur_compte.succes(cle_compte)
            return jsonify(valide=True)
        limiteur_compte.echec(cle_compte)
        journaliser("PIN_VERIFICATION_ECHEC", logging.WARNING, uid=g.uid, ip=ip())
        return jsonify(valide=False)

    @app.get("/v1/comptes/<int:cid>")
    @authentification_requise
    def lire_compte(cid):
        if cid != g.uid:
            return refuser_objet(cid)
        return jsonify(vue_compte(comptes[cid]))

    @app.get("/v1/comptes/<int:cid>/transactions")
    @authentification_requise
    def lister_transactions(cid):
        if cid != g.uid:
            return refuser_objet(cid)
        brut = request.args.get("limit", "20")
        if not RE_LIMITE.fullmatch(brut) or not 1 <= int(brut) <= LIMITE_MAX:
            return erreur(400, f"paramètre limit invalide (entier de 1 à {LIMITE_MAX})")
        return jsonify(transactions[cid][:int(brut)])

    @app.post("/v1/transferts")
    @authentification_requise
    def creer_transfert():
        cle_idem = request.headers.get("Idempotency-Key")
        if cle_idem is not None and not RE_CLE_IDEMPOTENCE.fullmatch(cle_idem):
            return erreur(400, "en-tête Idempotency-Key invalide")
        d, refus = lire_corps(v_transfert)
        if refus:
            return refus
        src, dst, montant = d["source"], d["destination"], d["montant"]
        if not all(type(x) is int for x in (src, dst, montant)):     # 5000.0 passe le schéma : refusé ici
            return erreur(400, "source, destination et montant doivent être des entiers")
        if src != g.uid:
            return refuser_objet(src)
        if dst not in comptes or dst == src:
            return erreur(400, "compte destinataire invalide")
        empreinte = hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()
        with verrou_transferts:                        # C9 : contrôles + débit + crédit indivisibles
            if cle_idem:
                deja = idempotence.get((g.uid, cle_idem))
                if deja and deja[0] != empreinte:
                    return erreur(409, "clé d'idempotence déjà utilisée pour un autre transfert")
                if deja:
                    journaliser("TRANSFERT_REJOUE", uid=g.uid, ip=ip(), transfert=deja[1]["id"])
                    return jsonify(deja[1]), 201
            c_src, c_dst = comptes[src], comptes[dst]
            maintenant = time.time()
            debite_24h = sum(m for t, m in debits[src] if maintenant - t < 86400)
            raison = None
            if c_src["statut_kyc"] != "VALIDE":
                raison, code = "KYC non validé", 403
            elif debite_24h + montant > c_src["plafond_journalier"]:
                raison, code = "plafond journalier dépassé", 422
            elif c_src["solde"] < montant:
                raison, code = "solde insuffisant", 422
            if raison:
                journaliser("TRANSFERT_REFUSE", logging.WARNING, uid=g.uid, ip=ip(), montant=montant, raison=raison)
                return erreur(code, raison)
            tid = f"TR{next(compteur):06d}"
            c_src["solde"], c_dst["solde"] = c_src["solde"] - montant, c_dst["solde"] + montant
            debits[src].append((maintenant, montant))
            transactions[src].append({"id": tid, "montant": -montant, "contrepartie": dst})
            transactions[dst].append({"id": tid, "montant": montant, "contrepartie": src})
            resultat = {"id": tid, "statut": "EFFECTUE", "montant": montant}
            if cle_idem:
                idempotence[(g.uid, cle_idem)] = (empreinte, resultat)
        journaliser("TRANSFERT_EFFECTUE", uid=g.uid, ip=ip(), transfert=tid, montant=montant, destination=dst)
        return jsonify(resultat), 201

    @app.patch("/v1/profil")
    @authentification_requise
    def modifier_profil():
        d, refus = lire_corps(v_profil)                # C3 : role, solde… refusés par le contrat
        if refus:
            return refus
        comptes[g.uid].update({k: d[k] for k in ("nom", "email") if k in d})
        journaliser("PROFIL_MODIFIE", uid=g.uid, ip=ip(), champs=sorted(d))
        return jsonify(vue_compte(comptes[g.uid]))

    @app.get("/v1/admin/statistiques")
    @authentification_requise
    @role_requis("admin")
    def statistiques():
        journaliser("ADMIN_CONSULTATION", uid=g.uid, ip=ip(), ressource=request.path)
        return jsonify(nb_comptes=len(comptes), encours_total=sum(c["solde"] for c in comptes.values()))

    # ------------------------------------------------------------------ C10 : erreurs et en-têtes
    @app.errorhandler(HTTPException)
    def erreur_http(e):
        messages = {404: "ressource introuvable", 405: "méthode non autorisée", 413: "requête trop volumineuse"}
        return erreur(e.code, messages.get(e.code, "requête invalide"))

    @app.errorhandler(Exception)
    def erreur_inattendue(e):
        journaliser("ERREUR_INTERNE", logging.ERROR, ressource=request.path, type=type(e).__name__)
        return erreur(500, "erreur interne")           # ni pile d'appels ni détail technique

    @app.after_request
    def entetes_securite(rep):
        rep.headers.update(ENTETES_SECURITE)
        return rep

    app.config.update(VERSION=version, COMPTES=comptes, EMETTRE_JETON=emettre_jeton, REVOQUES=revoques)
    return app
