---
title: "KoriPay by design — rapport de projet"
lang: fr
---

# KoriPay by design — sécuriser l'API complète (sujet A)

::: soustitre
Sécurité des SI · Master Génie Logiciel M2 / ISI — **{{AUTEURS}}**<br>
Dépôt : {{DEPOT}} · Livrable : code, tests, workflow CI, modèle de menaces, SBOM, README
:::

## 1. Périmètre et démarche

**Périmètre.** L'API REST KoriPay (`koripay_api.py` du TP6, version 1.4) qui sert l'application mobile, les marchands
et l'administration : connexion, consultation des comptes, historique, transferts, profil, statistiques d'administration.
Les données sont simulées ; l'application vulnérable n'est jamais exposée sur un réseau (tests en client Flask, DAST sur
la boucle locale `127.0.0.1`).

**Démarche *security by design*.** (1) Modéliser les menaces sur un DFD à frontières de confiance et coter un registre
STRIDE ; (2) corriger **à la racine** les vulnérabilités relevées au TP6 ; (3) **prouver** chaque correction par un test
automatisé qui échoue sur la version vulnérable et réussit sur la version corrigée ; (4) outiller un pipeline DevSecOps
dont la barrière bloque toute régression ; (5) rendre compte des risques résiduels.

**Organisation du dépôt.** `koripay/` version corrigée (1.5) · `vulnerable/` version d'origine, conservée comme témoin
des tests · `contrat/` contrat OpenAPI corrigé et contrat consommateur de l'app mobile · `tests/` 17 tests de sécurité
(+2 de détection) · `.github/workflows/securite.yml` pipeline · `docs/` modèle de menaces, IAM, journalisation ·
`sbom/` SBOM CycloneDX · `scripts/` règles de détection, DFD.

## 2. Modèle de menaces

<figure><img src="../docs/dfd.png" style="width:88%"><figcaption>Figure 1 — DFD de l'API KoriPay : 3 frontières de confiance (Internet, administration → DMZ → réseau interne), 10 flux.</figcaption></figure>

**Cotation.** Vraisemblance V et impact I de 1 à 4, **risque = V × I** (12–16 critique, 8–11 élevé, 4–7 moyen, 1–3 faible),
exigences OWASP ASVS 4.0.3. Registre complet : `docs/registre_stride.csv` (22 menaces : S 4, T 5, R 1, I 6, D 1, E 5).

| Id | Élt | STRIDE | Menace | V×I | Mesure (correction) | ASVS | Preuve | Résid. |
|---|----|---|---------------|---|------------------|------|-----|---|
| R01 | E1→P2 | S | Force brute / bourrage du PIN à 4 chiffres | 16 | argon2id, blocage 5 échecs/compte et 20/IP, R1/R2 (C7) | 2.2.1 2.4.1 | T07 T16 | 6 |
| R02 | P2 | S | Jeton fixe ou falsifié (alg:none, confusion RS256→HS256) | 12 | JWT RS256, liste blanche d'alg., claims requis (C6) | 3.5.2 3.5.3 | T14 | 4 |
| R03 | P2 | S | Rejeu d'un jeton volé | 6 | durée 10 min, `jti` révocable | 3.5.3 | T15 | 4 |
| R04 | P1 | E | BOLA en lecture (`/comptes/{id}`) | 12 | contrôle d'appartenance côté serveur (C1) | 4.2.1 | T01 | 3 |
| R05 | P3 | E | BOLA en écriture : transfert depuis le compte d'autrui | 12 | source = appelant (C2) | 4.2.1 | T02 | 4 |
| R06 | P1 | E | Affectation de masse (`role`, `solde`) | 12 | contrat fermé, liste blanche (C3) | 5.1.2 | T03 | 4 |
| R07 | P1 | E | BFLA : cliente sur `/admin/statistiques` | 9 | `role_requis(admin)` relu côté serveur (C5) | 4.1.1 | T05 | 3 |
| R08 | P1 | I | Exposition : empreinte du PIN, n° de pièce | 12 | sérialisation en liste blanche (C4) | 8.3 13.2.2 | T04 T11 | 3 |
| R09 | P1 | I | PIN et téléphone dans l'URL | 9 | PIN en corps POST, contrat sans paramètre sensible | 8.3.1 | T12 | 2 |
| R10 | P3 | T | Montant négatif / hors bornes / non entier | 12 | validation par le contrat + type strict (C8) | 5.1.4 11.1.5 | T08 T09 | 4 |
| R11 | P3 | T | Double débit (rejeu, concurrence) | 9 | clé d'idempotence, section atomique (C9) | 11.1.1 | T10 | 4 |
| R12 | P3 | T | Vidage d'un compte compromis | 8 | plafond 24 h glissantes, KYC (C9) | 11.1.3 | T09 | 6 |
| R13 | P1 | D | DoS applicatif (corps, listes, volume) | 9 | corps ≤ 16 Kio, `limit` ≤ 100, `q` ≤ 50 | 11.1.4 | T11 | 6 |
| R14 | P1 | I | Erreurs détaillées (pile) | 6 | gestionnaire générique, jamais de 5xx (C10) | 7.4.1 | T09, ZAP | 1 |
| R15 | D3 | I | Secrets en clair dans les journaux | 9 | filtrage, masquage, pseudonyme HMAC | 7.1.1 | T13 | 2 |
| R16 | D3 | R | Transfert contesté, attaque sans trace | 9 | 13 événements JSON horodatés | 7.2.1 7.2.2 | T13 | 4 |
| R17 | E1→P1 | T | Interception en transit | 8 | TLS + HSTS (déploiement) | 9.1.1 | ZAP | 4 |
| R18 | P1 | I | Clickjacking, MIME sniffing, cross-origin | 4 | en-têtes CSP, XFO, nosniff, CORP/COOP | 14.4.3–7 | ZAP | 1 |
| R19 | P2 | S | Énumération des comptes | 6 | message unique, empreinte factice | 7.4.1 | T16 | 2 |
| R20 | P2 | E | Compte admin compromis (pas de MFA) | 8 | admin sans argent, agrégats seuls | 4.3.1 | T05 | 6 |
| R21 | CI | T | Chaîne d'approvisionnement (dépendance, action) | 12 | pip-audit, SBOM, épinglage SHA | 14.2.1 14.2.5 | CI | 6 |
| R22 | CI | I | Clé de signature committée | 8 | clé par variable d'env., gitleaks | 2.10.4 | CI | 4 |

**Bilan.** Avant correction : 8 risques critiques et 10 élevés. Après : **aucun risque critique ni élevé**, risque
maximal 6, risque cumulé **208 → 83 (−60 %)**.

## 3. Vulnérabilités et corrections à la racine

Les dix corrections couvrent **7 catégories de l'OWASP API Security Top 10 2023** et **5 du Top 10 2021**
(A01, A04, A05, A07, A09). Chacune est corrigée là où naît le défaut, pas par un filtre en aval.

| | Vulnérabilité (TP6) | Catégorie | Cause racine | Correction (fichier `koripay/api.py`) |
|--|------------|--------|------------|---------------|
| C1 | Moussa lit le compte d'Awa | API1 BOLA · A01 | authentification sans contrôle d'appartenance | `cid != g.uid` → 403 journalisé |
| C2 | Transfert depuis le compte d'autrui | API1 BOLA · A01 | `source` prise dans le corps sans contrôle | `source != g.uid` → 403 |
| C3 | `PATCH /profil` modifie `role`, `solde` | API3 · A01 | `comptes[uid].update(d)` sur tout le corps | contrat `MiseAJourProfil` fermé ; seuls `nom`, `email` |
| C4 | Réponses avec `pin_hash`, n° de pièce | API3 · A01 | sérialisation de l'objet complet | `vue_compte` en liste blanche |
| C5 | Cliente sur `/admin/statistiques` | API5 BFLA · A01 | aucune vérification de rôle | décorateur `role_requis("admin")`, agrégats seuls |
| C6 | Jetons fixes codés en dur | API2 · A07 | secret statique, jamais expiré | JWT RS256 (10 min, `iss`, `aud`, `jti`), alg. en liste blanche |
| C7 | PIN non vérifié, dans l'URL | API2 / API4 · A07 | `len(pin) == 4` suffisait | argon2id + blocage (429), `POST` avec corps |
| C8 | Montant négatif, texte → 500 | API8 · A04 / A05 | aucune validation d'entrée | corps validé par le contrat OpenAPI (`jsonschema`) |
| C9 | Double débit, pas de plafond | API6 · A04 | opération non atomique, non idempotente | verrou, `Idempotency-Key`, plafond 24 h, KYC |
| C10 | Pile d'appels, en-têtes, journaux | API8 · A05 / A09 | gestion d'erreurs absente | erreurs JSON génériques, 10 en-têtes, journal de sécurité |

**Validation par le contrat.** Le serveur charge `contrat/koripay_openapi.yaml` et valide chaque corps contre le schéma
déclaré : le contrat n'est plus seulement une documentation, il est la **règle exécutée** (un seul endroit à maintenir).
Le contrat lui-même a été corrigé : `security` sur toutes les opérations, PIN hors URL, `additionalProperties: false`
partout, bornes sur toutes les chaînes et tous les entiers, réponses d'erreur explicites (401, 403, 409, 422, 429).
Le solde reste un **entier** : la version 1.5 ne casse pas l'application mobile 3.2.0 (la 2.0 du TP6 la cassait).

## 4. Tests de sécurité automatisés

Un adaptateur (`tests/conftest.py`) exécute **les mêmes scénarios** sur les deux versions : `pytest` teste la version
corrigée, `KORIPAY_CIBLE=vulnerable pytest` la version d'origine.

| Test | Ce qu'il prouve | Vulnérable | Corrigée |
|-----|-------------------------|---------|----|
| T01, T02 | BOLA en lecture et en transfert | 200 / 201 ✗ | 403 ✓ |
| T03, T04 | affectation de masse ; aucune donnée sensible renvoyée | ✗ | ✓ |
| T05 | BFLA : statistiques réservées à l'admin | ✗ | ✓ |
| T06, T07 | PIN réellement vérifié ; blocage après 5 échecs (429) | ✗ | ✓ |
| T08 (9 cas) | montants −50 000, 0, 99, 2 000 001, `"5000"`, `None`, 5000.5, `true`, `[5000]` → 400 | ✗ (201 ou 500) | ✓ |
| **T09 propriété** | Hypothesis, 150 montants JSON quelconques : jamais de 5xx, monnaie conservée, aucun solde négatif | ✗ `None`→500, `0` accepté | ✓ |
| T10 | idempotence : même clé rejouée = un seul débit | ✗ | ✓ |
| **T11 contrat** | contrat fournisseur : statuts documentés, corps conformes au schéma | ✗ | ✓ |
| T12 | analyse statique du contrat : aucun constat haut ou moyen | ✗ | ✓ |
| T13 | échec journalisé sans PIN, jeton, empreinte ni téléphone | ✗ | ✓ |
| T14–T16 | JWT falsifié, `alg:none`, expiré refusés ; message de connexion générique | — | ✓ |
| T17 | contrat consommateur (app mobile 3.2.0) : non-régression | ✓ | ✓ |

**Résultat :** version corrigée **27 tests réussis / 27** (dont 2 tests des règles de détection) ; version vulnérable
**21 échecs** (les 13 tests T01–T13, avec les 9 cas de T08). Le pipeline vérifie aussi ce second résultat : si la version
vulnérable passait les tests, c'est que les tests ne détectent plus rien, et le job échoue.

## 5. Pipeline DevSecOps et résultats des outils

Workflow `.github/workflows/securite.yml`, déclenché sur `push`, `pull_request` vers `main` et à la demande.

| Job | Outil | Barrière : bloque si… | Résultat |
|----|---------|------------|---------|
| tests | pytest + Hypothesis | un test échoue sur la corrigée, ou aucun n'échoue sur la vulnérable | 27/27 ; 21 échecs sur la vulnérable |
| sast | bandit 1.9.4 | alerte de sévérité **et** confiance ≥ moyenne | 641 lignes, **0 alerte** (3 exceptions `nosec` justifiées, script du rapport) |
| secrets | gitleaks (action v3.0.0) | un secret dans tout l'historique git | **0 fuite** |
| sca-sbom | pip-audit 2.10.1, CycloneDX 9.0.2 | une vulnérabilité connue (base OSV/PyPI) | **0 vulnérabilité**, SBOM 21 composants |
| dast | ZAP baseline (action v0.15.0) | une règle **FAIL** de `.zap/rules.tsv` (25 règles bloquantes) | 67 PASS, **0 FAIL** |
| barriere | — | l'un des jobs précédents n'est pas `success` | vérification obligatoire de `main` |

**Barrière démontrée.** Le même scan ZAP sur la version vulnérable sort en **échec (code 1)** sur 4 règles
bloquantes : en-tête `X-Content-Type-Options` absent (10021), CSP absente (10038), `Permissions-Policy` absente (10063),
isolation cross-origin absente (90004). L'avertissement 10049 (contenu non mis en cache) est ignoré **volontairement** :
`Cache-Control: no-store` est voulu sur des données financières.

**Durcissement du pipeline.** Les 5 actions tierces sont **épinglées par SHA de commit** (version en commentaire) ;
`permissions: contents: read` au niveau du workflow ; `persist-credentials: false` ; ZAP sans droit d'écriture sur les
issues ; dépendances Python toutes épinglées (directes et transitives) ; durée de chaque job bornée ; l'API n'écoute que
sur `127.0.0.1` pendant le DAST. {{RESULTAT_CI}}

<figure><img src="../docs/ci_succes.png" style="width:92%"><figcaption>Figure 2 — Exécution réelle du workflow <code>securite</code> sur GitHub Actions : les 6 jobs réussissent, la barrière de sécurité est verte.</figcaption></figure>

<figure><img src="../docs/ci_artefacts.png" style="width:70%"><figcaption>Figure 3 — Artefacts publiés par le pipeline : résultats gitleaks (SARIF), rapport ZAP, rapports de tests, SBOM et audit SCA.</figcaption></figure>

## 6. Identités et accès

RBAC à 4 rôles (anonyme, client, marchand, admin) complété par des **conditions d'attributs** (ABAC) sur les transferts :
`source == sub du jeton`, `statut_kyc == VALIDE`, montant ≤ solde, débits sur 24 h ≤ plafond. Refus par défaut.

| Opération | anonyme | client / marchand | admin |
|-------------|:---:|:---------:|:-------:|
| `/sante`, `/marchands`, `POST /jetons` | ✓ | ✓ | ✓ |
| `GET /comptes/{id}`, `/transactions`, `/verification-pin` | – | **son** compte uniquement | **son** compte uniquement |
| `POST /transferts` | – | depuis **son** compte, sous conditions ABAC | ✗ (plafond 0) |
| `PATCH /profil` | – | `nom`, `email` seulement | `nom`, `email` seulement |
| `GET /admin/statistiques` | – | ✗ | ✓ agrégats seulement |

**Moindre privilège.** Le rôle est relu côté serveur à chaque requête (un vieux jeton ne garde pas un rôle retiré).
L'admin est **séparé de l'argent** (séparation des tâches, TP5) : ni lecture de compte individuel, ni transfert, et des
statistiques sans la liste des téléphones. Aucune route ne modifie `role` ou `solde`. Côté CI, le jeton GitHub n'a que
la lecture du code ; la clé de signature JWT n'est jamais dans le dépôt (`KORIPAY_CLE_PRIVEE_PEM`).

## 7. Journalisation et détection

**13 événements de sécurité** en JSON horodaté UTC : connexions réussies, échouées et bloquées, jetons invalides,
accès refusés (BOLA/BFLA), requêtes non conformes, transferts effectués, refusés et rejoués, profil modifié, consultation
admin, erreurs internes. **Jamais journalisés** : PIN, empreinte, jeton, en-tête `Authorization`, n° de pièce.
Le téléphone est masqué (`+221*******01`) et remplacé, pour la corrélation, par un **pseudonyme HMAC-SHA256**.

| Règle | Logique | Résultat sur `journal_auth.csv` (6 380 événements) |
|------|------------|--------------|
| **R1 force brute ciblée** | ≥ 5 échecs sur un même compte en 10 min | 1 incident : 420 échecs sur +221770000101 depuis 1 IP (python-requests), **compte compromis** |
| **R2 bourrage d'identifiants** | un préfixe IP /24 échoue sur ≥ 10 comptes distincts en 60 min | 2 incidents : 294 comptes (1 IP, **6 compromis**) puis 1 177 comptes (61 IP, **23 compromis**) |

Un succès obtenu depuis une IP de l'attaquant pendant l'incident marque le compte comme probablement compromis :
**30 comptes à réinitialiser**. L'agrégation par /24 réduit 61 alertes par IP à 1 incident lisible.

## 8. Risques résiduels et plan d'action

| Priorité | Risque résiduel | Action | Échéance |
|---|------------|-------------|-----|
| **Immédiat** | 30 comptes compromis détectés dans le journal | réinitialiser les PIN, invalider les jetons, prévenir les clients | J+1 |
| **P1** | IP réelle masquée derrière un proxy : le blocage par IP viserait le proxy | `ProxyFix` limité au proxy de confiance (`X-Forwarded-For`) | avant mise en production |
| **P1** | R01 — PIN à 4 chiffres, attaque distribuée sous les seuils | PIN à 6 chiffres, liaison à l'appareil, passkeys | 1 mois |
| **P1** | Compteurs, révocation et clé en mémoire (une seule instance) | Redis partagé ; clé dans un KMS/HSM, rotation par `kid` et JWKS | 1 mois |
| **P1** | R20 — admin sans second facteur | MFA résistante au hameçonnage (FIDO2) pour l'admin | 1 mois |
| **P2** | R13 — pas de quota global par jeton ni par IP | quotas à la passerelle / WAF | 2 mois |
| **P2** | R11 — idempotence facultative (rétrocompatibilité) | `Idempotency-Key` obligatoire dans une API v2 négociée avec l'app mobile | 3 mois |
| **P2** | R16 — journal non signé, modifiable | envoi au SIEM, stockage immuable (WORM), alertes R1/R2 temps réel | 2 mois |
| **P2** | DAST limité au point de terminaison public | ZAP *API scan* piloté par le contrat OpenAPI, authentifié (`ZAP_AUTH_HEADER`) | 2 mois |
| **P2** | Données en mémoire, pas de base | base transactionnelle ACID, compte SQL minimal, chiffrement au repos | 3 mois |

## 9. Déclaration d'usage d'un assistant de code IA

Conformément aux règles du projet, je déclare avoir utilisé un **assistant de code IA (Claude, Anthropic)** pour :
proposer la structure du dépôt, rédiger une première version du code corrigé, des tests, du workflow et des documents,
et générer le DFD.
