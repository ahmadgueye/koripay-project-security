# KoriPay by design — API sécurisée (projet EC 1SIBD 2303, sujet A)

[![securite](https://github.com/ahmadgueye/koripay-project-security/actions/workflows/securite.yml/badge.svg)](https://github.com/ahmadgueye/koripay-project-security/actions/workflows/securite.yml)

Sécurisation *by design* de l'API REST KoriPay (`koripay_api.py` du TP6) : modèle de menaces, corrections à la racine,
tests de sécurité automatisés, pipeline DevSecOps avec barrière bloquante, IAM et journalisation.
**Application pédagogique fictive — toutes les données sont simulées.**

| Livrable | Emplacement |
|---|---|
| API corrigée (v1.5) | [`koripay/`](koripay/) — corrections C1 à C10 listées en tête de [`api.py`](koripay/api.py) |
| Version vulnérable d'origine (témoin des tests, **ne jamais déployer**) | [`vulnerable/`](vulnerable/) |
| Contrat OpenAPI corrigé + contrat consommateur de l'app mobile | [`contrat/`](contrat/) |
| Tests de sécurité (pytest, Hypothesis, contrats) | [`tests/`](tests/) |
| Pipeline DevSecOps | [`.github/workflows/securite.yml`](.github/workflows/securite.yml) · règles ZAP [`.zap/rules.tsv`](.zap/rules.tsv) |
| Modèle de menaces (DFD + registre STRIDE, 22 menaces) | [`docs/modele_menaces.md`](docs/modele_menaces.md) · [`docs/registre_stride.csv`](docs/registre_stride.csv) |
| Identités et accès (RBAC/ABAC, moindre privilège) | [`docs/iam.md`](docs/iam.md) |
| Journalisation et 2 règles de détection | [`docs/journalisation.md`](docs/journalisation.md) · [`scripts/detection.py`](scripts/detection.py) |
| SBOM CycloneDX | [`sbom/sbom.cdx.json`](sbom/sbom.cdx.json) |
| Rapport (PDF, 5 pages) | [`rapport/rapport.pdf`](rapport/rapport.pdf) |

## Tout relancer

Prérequis : Python 3.12 ou plus récent ; Docker pour gitleaks et ZAP en local.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

# 1. Tests sur la version CORRIGÉE : tout doit passer (27 tests)
pytest -v

# 2. Mêmes tests sur la version VULNÉRABLE : les tests de sécurité T01–T13 doivent échouer (21 échecs)
KORIPAY_CIBLE=vulnerable pytest tests/test_securite.py

# 3. SAST, SCA, SBOM (mêmes commandes que le pipeline)
bandit -c pyproject.toml -r koripay scripts --severity-level medium --confidence-level medium
pip-audit -r requirements.txt --strict --desc
python -m venv /tmp/runtime && /tmp/runtime/bin/pip install -r requirements.txt
cyclonedx-py environment --of JSON --output-reproducible -o sbom/sbom.cdx.json /tmp/runtime/bin/python

# 4. Secrets (Docker)
docker run --rm -v "$PWD":/repo ghcr.io/gitleaks/gitleaks:latest dir /repo --redact

# 5. Lancer l'API (boucle locale uniquement) puis le DAST ZAP baseline (Docker Desktop)
gunicorn --workers 1 --bind 127.0.0.1:8000 koripay.wsgi:application &
mkdir -p zap && cp .zap/rules.tsv zap/
docker run --rm -v "$PWD/zap":/zap/wrk:rw -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
  -t http://host.docker.internal:8000/v1/sante -c rules.tsv -I -r rapport_zap.html

# 6. Règles de détection sur le journal d'authentification fourni
python scripts/detection.py donnees/journal_auth.csv

# 7. Régénérer le DFD et le rapport PDF (pandoc + Chrome)
python scripts/dessiner_dfd.py
python scripts/construire_rapport.py --auteurs "Nom 1 · Nom 2" --depot "https://github.com/…"
```

### Essayer l'API à la main
```bash
python -m koripay        # http://127.0.0.1:8000
curl -s -X POST 127.0.0.1:8000/v1/jetons -H 'Content-Type: application/json' \
     -d '{"telephone": "+221770000001", "pin": "4821"}'        # -> {"jeton": "eyJ…", "type": "Bearer", …}
curl -s 127.0.0.1:8000/v1/comptes/1 -H "Authorization: Bearer <jeton>"
```
Comptes de démonstration (fictifs) — Awa : `+221770000001` / `4821` · Moussa : `+221770000002` / `7395` ·
Keur Fatou (marchand) : `+221770000003` / `2604` · Admin : `+221770000009` / `9157`.
Seules les **empreintes argon2id** de ces PIN figurent dans le code.

## Configuration
| Variable | Rôle | Par défaut |
|---|---|---|
| `KORIPAY_CLE_PRIVEE_PEM` | chemin du PEM RSA de signature des JWT (gestionnaire de secrets) | clé éphémère générée au démarrage |
| `KORIPAY_CLE_PSEUDONYMISATION` | clé HMAC de pseudonymisation des téléphones dans les journaux | aléatoire par processus |
| `KORIPAY_CIBLE` | `vulnerable` pour lancer les tests sur la version d'origine | `corrigee` |

Aucun secret n'est versionné (`*.pem`, `.env` ignorés ; gitleaks bloquant dans le pipeline).

## Pipeline DevSecOps et barrière
Six jobs sur chaque `push` et `pull_request` vers `main` : **tests** (corrigée = tout passe ; vulnérable = doit échouer),
**sast** (bandit), **secrets** (gitleaks, tout l'historique), **sca-sbom** (pip-audit + SBOM CycloneDX publié en artefact),
**dast** (ZAP baseline ; les 25 règles `FAIL` de `.zap/rules.tsv` bloquent), puis **barriere** qui échoue si un seul
contrôle échoue. Actions épinglées par SHA de commit, `permissions: contents: read`, `persist-credentials: false`.

Pour rendre la barrière **bloquante** : *Settings → Branches → Add branch protection rule* sur `main` →
« Require status checks to pass before merging » → cocher **Barrière de sécurité**.

## Sécurité du laboratoire
La version vulnérable n'est exécutée que dans le client de test Flask ou sur `127.0.0.1`, jamais exposée sur un réseau.
Les tests DAST ne visent que la machine locale (ou le runner CI).

## Usage d'un assistant de code IA
Un assistant de code IA (Claude, Anthropic) a été utilisé ; la déclaration figure en section 9 du rapport.
