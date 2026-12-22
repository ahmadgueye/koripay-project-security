"""Deux règles de détection appliquées à un journal d'authentification (format donnees/journal_auth.csv).

R1 — Force brute ciblée : >= 5 échecs sur un MÊME téléphone en 10 minutes glissantes.
R2 — Bourrage d'identifiants : un même préfixe d'IP /24 échoue sur >= 10 téléphones DISTINCTS
     en 60 minutes glissantes (le /24 regroupe une attaque distribuée sur plusieurs IP voisines).

Un incident reste ouvert tant que les échecs continuent (moins d'une fenêtre d'écart). Un SUCCÈS
obtenu pendant l'incident depuis une IP de l'attaquant signale un compte probablement compromis.

Usage : python scripts/detection.py donnees/journal_auth.csv [--sortie alertes.csv]
"""
import argparse
import csv
from collections import defaultdict, deque
from datetime import datetime, timedelta

ECHECS = {"ECHEC_MDP", "COMPTE_INCONNU"}


def charger(chemin):
    with open(chemin, encoding="utf-8", newline="") as f:
        lignes = list(csv.DictReader(f))
    for l in lignes:
        l["horodatage"] = datetime.fromisoformat(l["horodatage"])
    return sorted(lignes, key=lambda l: l["horodatage"])


def prefixe_24(ip):
    return ".".join(ip.split(".")[:3]) + ".0/24"


def _incidents(lignes, regle, cle, fenetre, seuil, mesure):
    fenetres, ouverts, incidents = defaultdict(deque), {}, []
    for l in lignes:
        k, t = cle(l), l["horodatage"]
        inc = ouverts.get(k)
        if inc and t - inc["fin"] > fenetre:            # plus d'échec depuis une fenêtre : incident clos
            del ouverts[k]
            inc = None
        if l["resultat"] == "SUCCES":
            if inc and l["ip"] in inc["ips"]:
                inc["compromis"].add(l["telephone"])     # l'attaquant a trouvé le bon PIN
            continue
        if l["resultat"] not in ECHECS:
            continue
        f = fenetres[k]
        f.append(l)
        while t - f[0]["horodatage"] > fenetre:
            f.popleft()
        if inc is None and mesure(f) >= seuil:
            inc = {"regle": regle, "cle": k, "debut": f[0]["horodatage"], "fin": t, "echecs": 0,
                   "telephones": set(), "ips": set(), "user_agents": set(), "compromis": set()}
            ouverts[k] = inc
            incidents.append(inc)
            nouveaux = list(f)
        elif inc is not None:
            nouveaux = [l]
        else:
            continue
        for x in nouveaux:
            inc["echecs"] += 1
            inc["fin"] = x["horodatage"]
            inc["telephones"].add(x["telephone"])
            inc["ips"].add(x["ip"])
            inc["user_agents"].add(x["user_agent"])
    return incidents


def regle_r1(lignes):
    return _incidents(lignes, "R1 force brute ciblée", cle=lambda l: l["telephone"],
                      fenetre=timedelta(minutes=10), seuil=5, mesure=len)


def regle_r2(lignes):
    return _incidents(lignes, "R2 bourrage d'identifiants", cle=lambda l: prefixe_24(l["ip"]),
                      fenetre=timedelta(minutes=60), seuil=10,
                      mesure=lambda f: len({x["telephone"] for x in f}))


def detecter(lignes):
    return regle_r1(lignes) + regle_r2(lignes)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("journal")
    p.add_argument("--sortie")
    a = p.parse_args()
    lignes = charger(a.journal)
    alertes = detecter(lignes)
    print(f"{len(lignes)} événements analysés — {len(alertes)} incident(s)\n")
    for x in alertes:
        print(f"[{x['regle']}] clé={x['cle']}  du {x['debut']:%Y-%m-%d %H:%M} au {x['fin']:%Y-%m-%d %H:%M}\n"
              f"    échecs={x['echecs']}  téléphones visés={len(x['telephones'])}  IP={len(x['ips'])}  "
              f"user-agents={', '.join(sorted(x['user_agents']))}\n"
              f"    comptes probablement compromis : {len(x['compromis'])}"
              + (f" ({', '.join(sorted(x['compromis'])[:3])}{'…' if len(x['compromis']) > 3 else ''})"
                 if x["compromis"] else "") + "\n")
    if a.sortie:
        with open(a.sortie, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["regle", "cle", "debut", "fin", "echecs", "nb_telephones", "nb_ip", "nb_comptes_compromis"])
            for x in alertes:
                w.writerow([x["regle"], x["cle"], x["debut"].isoformat(), x["fin"].isoformat(), x["echecs"],
                            len(x["telephones"]), len(x["ips"]), len(x["compromis"])])


if __name__ == "__main__":
    main()
