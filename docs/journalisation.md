# Journalisation de sécurité et détection

## Format
Une ligne JSON par événement, horodatée en UTC, écrite par `koripay/journal.py` (logger `koripay.securite`) :

```json
{"horodatage": "2026-12-22T00:04:36+00:00", "evenement": "AUTH_ECHEC", "compte_pseudo": "3499e8548b52065e",
 "telephone": "+221*******01", "ip": "127.0.0.1", "raison": "PIN invalide"}
```

## Événements journalisés
| Événement | Quand | Champs |
|---|---|---|
| `AUTH_SUCCES` | jeton émis | uid, ip |
| `AUTH_ECHEC` | téléphone inconnu ou PIN erroné | compte_pseudo, téléphone masqué, ip, raison |
| `AUTH_BLOCAGE` | tentative pendant un blocage (429) | compte_pseudo ou uid, ip |
| `PIN_VERIFICATION_ECHEC` | PIN erroné lors d'une confirmation | uid, ip |
| `JETON_INVALIDE` | jeton expiré, falsifié, alg non autorisé, révoqué | ip, raison (type d'erreur) |
| `ACCES_REFUSE` | BOLA ou BFLA refusé (403) | uid, ip, ressource, raison |
| `REQUETE_INVALIDE` | corps non conforme au contrat (ex. affectation de masse) | uid, ip, ressource, raison, noms des champs |
| `TRANSFERT_EFFECTUE` / `_REFUSE` / `_REJOUE` | transfert exécuté, refusé (solde, plafond, KYC), rejoué | uid, ip, montant, transfert, raison |
| `PROFIL_MODIFIE` | profil modifié | uid, ip, noms des champs (pas les valeurs) |
| `ADMIN_CONSULTATION` | appel d'une fonction d'administration | uid, ip, ressource |
| `ERREUR_INTERNE` | exception non gérée | ressource, type d'exception (sans pile) |

## Données jamais journalisées
PIN, empreinte de PIN, jeton (JWT), en-tête `Authorization`, numéro de pièce d'identité, OTP, secrets.
Le téléphone est **masqué** (`+221*******01`) ; la corrélation utilise un **pseudonyme HMAC-SHA256** (clé
`KORIPAY_CLE_PSEUDONYMISATION`), non réversible sans la clé. JSON échappe les retours à la ligne (pas d'injection de journal).
Vérifié par le test T13.

## Deux règles de détection (`scripts/detection.py`)
| Règle | Logique | Réponse |
|---|---|---|
| **R1 — force brute ciblée** | ≥ 5 échecs sur un même compte (téléphone ou `compte_pseudo`) en 10 min glissantes | alerte haute ; compte déjà bloqué par l'API ; contacter le client |
| **R2 — bourrage d'identifiants** | un même préfixe IP /24 échoue sur ≥ 10 comptes distincts en 60 min glissantes | alerte haute ; blocage du préfixe au WAF ; revue des comptes touchés |

Pour chaque incident, un **succès** obtenu depuis une IP de l'attaquant pendant l'incident signale un **compte probablement compromis**.

### Résultat sur `donnees/journal_auth.csv` (6 380 événements, 9–15 juin 2025)
| Incident | Période | Échecs | Comptes visés | IP | Comptes compromis |
|---|---|---|---|---|---|
| R1 force brute sur +221770000101 | 11/06 02:10–02:27 | 420 | 1 | 1 (python-requests) | **1** |
| R2 bourrage depuis 203.0.113.0/24 | 12/06 22:00 – 13/06 00:53 | 294 | 294 | 1 | **6** |
| R2 bourrage distribué 203.0.113.0/24 | 14/06 03:00–03:35 | 1 177 | 1 177 | 61 | **23** |

3 incidents (au lieu de 61 alertes par IP sans agrégation /24), **30 comptes à réinitialiser**.
Limite : le /24 peut regrouper des clients derrière le NAT d'un opérateur mobile → seuil à ajuster sur l'historique.
