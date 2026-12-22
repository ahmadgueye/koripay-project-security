"""Outils de test de contrat (repris et généralisés du TP6, parties A et B)."""
from pathlib import Path

import yaml
from jsonschema import Draft7Validator

SENSIBLES_HAUTE = {"pin", "mot_de_passe", "password", "token", "otp"}
SENSIBLES_MOYENNE = {"telephone", "email"}


def charger(chemin: Path):
    return yaml.safe_load(Path(chemin).read_text(encoding="utf-8"))


def resoudre(schema, spec):
    if isinstance(schema, dict):
        if "$ref" in schema:
            return resoudre(spec["components"]["schemas"][schema["$ref"].split("/")[-1]], spec)
        return {k: resoudre(v, spec) for k, v in schema.items()}
    if isinstance(schema, list):
        return [resoudre(x, spec) for x in schema]
    return schema


def _parcourir_schema(schema, emplacement):
    constats = []
    if not isinstance(schema, dict):
        return constats
    t = schema.get("type")
    if t == "object":
        if schema.get("additionalProperties", True) is not False:
            constats.append(("moyenne", emplacement, "objet sans additionalProperties: false"))
        for nom, sous in (schema.get("properties") or {}).items():
            constats += _parcourir_schema(sous, f"{emplacement}.{nom}")
    elif t == "string" and not {"maxLength", "enum", "pattern"} & set(schema):
        constats.append(("faible", emplacement, "chaîne sans maxLength / enum / pattern"))
    elif t == "array":
        constats += _parcourir_schema(schema.get("items", {}), f"{emplacement}[]")
    return constats


def analyser_contrat(spec):
    """Analyse statique (TP6 partie A) : liste de (gravité, emplacement, constat)."""
    lignes = []
    for chemin, operations in spec["paths"].items():
        for methode, op in operations.items():
            emp = f"{methode.upper()} {chemin}"
            if "security" not in op:
                lignes.append(("haute", emp, "exigence d'authentification non déclarée"))
            for p in op.get("parameters", []):
                nom, sch = p.get("name", ""), p.get("schema", {})
                if p.get("in") == "query" and nom in SENSIBLES_HAUTE:
                    lignes.append(("haute", f"{emp} ?{nom}", "paramètre sensible dans l'URL"))
                elif p.get("in") == "query" and nom in SENSIBLES_MOYENNE:
                    lignes.append(("moyenne", f"{emp} ?{nom}", "donnée personnelle dans l'URL"))
                if sch.get("type") == "integer" and "maximum" not in sch:
                    lignes.append(("faible", f"{emp} ?{nom}", "entier sans maximum"))
                lignes += _parcourir_schema(sch, f"{emp} ?{nom}")
            sch = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema")
            if sch:
                lignes += _parcourir_schema(resoudre(sch, spec), f"{emp} (corps)")
            for code, rep in op.get("responses", {}).items():
                sch = rep.get("content", {}).get("application/json", {}).get("schema")
                if sch:
                    lignes += _parcourir_schema(resoudre(sch, spec), f"{emp} {code}")
    return lignes


def verifier_reponse(spec, chemin_spec, methode, reponse):
    """Test de contrat côté fournisseur (TP6 partie B) : liste des écarts au contrat."""
    op = spec["paths"][chemin_spec][methode.lower()]
    code = str(reponse.status_code)
    if code not in op.get("responses", {}):
        return [f"{methode} {chemin_spec} : statut {code} non documenté"]
    sch = op["responses"][code].get("content", {}).get("application/json", {}).get("schema")
    if not sch:
        return []
    return [f"{methode} {chemin_spec} {code} {'.'.join(map(str, e.path)) or '(racine)'} : {e.message}"
            for e in Draft7Validator(resoudre(sch, spec)).iter_errors(reponse.get_json(silent=True))]
