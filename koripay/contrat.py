"""Chargement du contrat OpenAPI et validation des requêtes par le contrat.

Le contrat (contrat/koripay_openapi.yaml) est la source de vérité : le serveur valide chaque
corps de requête contre le schéma qui y est déclaré. Un champ non prévu, un type incorrect ou
une valeur hors bornes est refusé (400) avant tout traitement métier.
"""
from pathlib import Path

import yaml
from jsonschema import Draft7Validator

CHEMIN_CONTRAT = Path(__file__).resolve().parent.parent / "contrat" / "koripay_openapi.yaml"
SPEC = yaml.safe_load(CHEMIN_CONTRAT.read_text(encoding="utf-8"))   # safe_load : pas d'objets Python arbitraires


def resoudre(schema, spec=SPEC):
    """Remplace récursivement les $ref internes (#/components/schemas/...) par leur contenu."""
    if isinstance(schema, dict):
        if "$ref" in schema:
            return resoudre(spec["components"]["schemas"][schema["$ref"].split("/")[-1]], spec)
        return {k: resoudre(v, spec) for k, v in schema.items()}
    if isinstance(schema, list):
        return [resoudre(x, spec) for x in schema]
    return schema


def validateur(nom_schema):
    """Validateur JSON Schema pour un schéma de components (formats vérifiés, ex. email)."""
    return Draft7Validator(resoudre(SPEC["components"]["schemas"][nom_schema]),
                           format_checker=Draft7Validator.FORMAT_CHECKER)


def premiere_erreur(valid, donnees):
    """Message court de la première violation du contrat, ou None si conforme."""
    erreurs = sorted(valid.iter_errors(donnees), key=lambda e: list(e.path))
    if not erreurs:
        return None
    e = erreurs[0]
    champ = ".".join(str(p) for p in e.path)
    if e.validator == "additionalProperties":
        return "champ non autorisé par le contrat"
    return f"champ « {champ} » invalide" if champ else "corps non conforme au contrat"
