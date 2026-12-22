# Identités et accès — RBAC + attributs (ABAC) et moindre privilège

## Identités
| Identité | Authentification | Ce qu'elle porte |
|---|---|---|
| Client, marchand, admin | `POST /v1/jetons` (téléphone + PIN vérifié argon2id) → JWT RS256, 10 min | `sub` (id du compte), `role` (indicatif), `jti` |
| Pipeline CI (GitHub Actions) | `GITHUB_TOKEN` éphémère du dépôt | `contents: read` uniquement |
| Processus de l'API | compte système non privilégié | lecture de la clé `KORIPAY_CLE_PRIVEE_PEM` uniquement |

Le **rôle est relu côté serveur** dans le compte à chaque requête (`role_requis`) : un rôle modifié ou un jeton
ancien ne donne jamais plus de droits que le compte n'en a aujourd'hui.

## Matrice rôle × opération (RBAC)
| Opération | anonyme | client | marchand | admin |
|---|:-:|:-:|:-:|:-:|
| `GET /sante`, `GET /marchands` | ✓ | ✓ | ✓ | ✓ |
| `POST /jetons` (connexion) | ✓ | ✓ | ✓ | ✓ |
| `POST /verification-pin` | – | son PIN | son PIN | son PIN |
| `GET /comptes/{id}`, `/transactions` | – | **son** compte | **son** compte | **son** compte |
| `POST /transferts` | – | depuis **son** compte* | depuis **son** compte* | ✗ (plafond 0) |
| `PATCH /profil` | – | nom, email | nom, email | nom, email |
| `GET /admin/statistiques` | – | ✗ | ✗ | ✓ agrégats |

\* Conditions d'attributs (ABAC) vérifiées à chaque transfert : `source == sub` du jeton, `statut_kyc == VALIDE`,
montant ≤ solde, débits des dernières 24 h + montant ≤ `plafond_journalier`. Refus par défaut.

## Justification du moindre privilège
- **Propriété avant tout** : aucune route ne permet de lire ou débiter l'objet d'autrui, même à l'admin (BOLA, T01–T02).
- **Admin séparé de l'argent** (séparation des tâches, TP5) : l'admin ne voit que des **agrégats** (nombre de comptes,
  encours) — plus la liste des téléphones — et ne peut ni lire un compte ni transférer (plafond 0).
- **Écriture minimale** : `PATCH /profil` n'accepte que `nom` et `email` ; `role` et `solde` ne sont modifiables par aucune route (T03).
- **Pipeline** : permissions `contents: read`, pas d'écriture d'issues par ZAP, jeton non persisté après checkout,
  actions épinglées par SHA (une action ne peut pas être remplacée en silence).
- **Secrets** : la clé de signature n'est jamais dans le dépôt (gitleaks bloquant) ; en CI, clé éphémère.

## Limites (voir plan d'action)
Pas de MFA pour l'admin (R20) ; pas de rôle « support » nominatif ; révocation des jetons en mémoire (non partagée).
