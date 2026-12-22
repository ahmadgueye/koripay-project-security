"""Journalisation des événements de sécurité (une ligne JSON par événement).

Règles : aucune donnée sensible (PIN, empreinte, jeton, numéro de pièce) n'est écrite ;
le téléphone est masqué ; JSON échappe les retours à la ligne (pas d'injection dans les journaux).
"""
import hashlib
import hmac
import json
import logging
import os
import secrets
from datetime import datetime, timezone

journal = logging.getLogger("koripay.securite")

# Clé de pseudonymisation (gestionnaire de secrets en production ; aléatoire par processus sinon).
_CLE_PSEUDO = os.environ.get("KORIPAY_CLE_PSEUDONYMISATION", "").encode() or secrets.token_bytes(32)

CHAMPS_INTERDITS = frozenset({
    "pin", "pin_hash", "jeton", "token", "authorization", "mot_de_passe", "password",
    "numero_piece", "otp", "cle", "secret",
})

EVENEMENTS = {
    "AUTH_SUCCES": "connexion réussie (jeton émis)",
    "AUTH_ECHEC": "connexion refusée (téléphone ou PIN invalide)",
    "AUTH_BLOCAGE": "tentative pendant un blocage (limitation de débit, 429)",
    "PIN_VERIFICATION_ECHEC": "PIN erroné lors d'une confirmation",
    "JETON_INVALIDE": "jeton absent de la liste blanche d'algorithmes, expiré, falsifié ou inconnu",
    "ACCES_REFUSE": "accès refusé à un objet ou à une fonction (BOLA / BFLA)",
    "REQUETE_INVALIDE": "requête non conforme au contrat (champ en trop, type, bornes)",
    "TRANSFERT_EFFECTUE": "transfert exécuté",
    "TRANSFERT_REFUSE": "transfert refusé (solde, plafond, destination)",
    "TRANSFERT_REJOUE": "transfert rejoué via la clé d'idempotence (pas de nouveau débit)",
    "PROFIL_MODIFIE": "profil modifié (liste des champs, sans les valeurs)",
    "ADMIN_CONSULTATION": "consultation d'une fonction d'administration",
    "ERREUR_INTERNE": "exception non gérée (type seulement, sans pile ni données)",
}


def masquer_telephone(tel):
    tel = str(tel)
    return tel[:4] + "*" * (len(tel) - 6) + tel[-2:] if len(tel) > 6 else "***"


def pseudonyme(valeur):
    """HMAC-SHA256 tronqué : stable (corrélation par les règles de détection), non réversible sans la clé."""
    return hmac.new(_CLE_PSEUDO, str(valeur).encode(), hashlib.sha256).hexdigest()[:16]


def journaliser(evenement, niveau=logging.INFO, **champs):
    donnees = {"horodatage": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "evenement": evenement}
    for cle, valeur in champs.items():
        if cle.lower() in CHAMPS_INTERDITS:
            continue                                   # filtrage des champs sensibles
        if cle == "telephone" and valeur:
            donnees["compte_pseudo"] = pseudonyme(valeur)   # clé de corrélation de la règle R1
            valeur = masquer_telephone(valeur)
        donnees[cle] = valeur
    journal.log(niveau, json.dumps(donnees, ensure_ascii=False, default=str))
