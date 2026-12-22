"""Génère docs/dfd.png : diagramme de flux de données (DFD) de l'API KoriPay avec frontières de confiance.

Notation : entité externe = rectangle ; processus = cercle ; stockage = deux traits parallèles ;
frontière de confiance = cadre rouge en pointillés. Usage : python scripts/dessiner_dfd.py
"""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Circle, FancyArrowPatch, Rectangle  # noqa: E402

SORTIE = Path(__file__).resolve().parent.parent / "docs" / "dfd.png"
ENCRE, GRIS, ROUGE, BLEU = "#1f2937", "#6b7280", "#b91c1c", "#1d4ed8"

fig, ax = plt.subplots(figsize=(15, 8.6))
ax.set_xlim(0, 15)
ax.set_ylim(0, 8.6)
ax.axis("off")


def zone(x, y, l, h, nom):
    ax.add_patch(Rectangle((x, y), l, h, fill=False, ls=(0, (6, 4)), lw=1.6, ec=ROUGE))
    ax.text(x + 0.12, y + h - 0.12, nom, color=ROUGE, fontsize=10, fontweight="bold", va="top")


def entite(x, y, texte):
    ax.add_patch(Rectangle((x - 1.05, y - 0.42), 2.1, 0.84, fc="#f3f4f6", ec=ENCRE, lw=1.4))
    ax.text(x, y, texte, ha="center", va="center", fontsize=9, color=ENCRE)


def processus(x, y, texte, r=0.95):
    ax.add_patch(Circle((x, y), r, fc="#eff6ff", ec=BLEU, lw=1.6))
    ax.text(x, y, texte, ha="center", va="center", fontsize=8.4, color=ENCRE)


def stockage(x, y, texte, l=2.5):
    ax.plot([x - l / 2, x + l / 2], [y + 0.36, y + 0.36], color=ENCRE, lw=1.4)
    ax.plot([x - l / 2, x + l / 2], [y - 0.36, y - 0.36], color=ENCRE, lw=1.4)
    ax.text(x, y, texte, ha="center", va="center", fontsize=8.6, color=ENCRE)


def flux(a, b, texte, decalage=(0, 0.16), courbe=0.0):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle="-|>", mutation_scale=13, lw=1.2, color=GRIS,
                                 connectionstyle=f"arc3,rad={courbe}"))
    mx, my = (a[0] + b[0]) / 2 + decalage[0], (a[1] + b[1]) / 2 + decalage[1]
    ax.text(mx, my, texte, ha="center", va="bottom", fontsize=7.6, color=GRIS,
            bbox=dict(fc="white", ec="none", pad=0.4))


zone(0.15, 2.45, 3.0, 5.85, "Internet (non maîtrisé)")
zone(0.15, 0.15, 3.0, 2.05, "Administration")
zone(3.55, 0.15, 3.1, 8.15, "DMZ")
zone(7.0, 0.15, 7.85, 8.15, "Réseau interne KoriPay")

entite(1.65, 6.7, "E1 Client\n(app mobile 3.2)")
entite(1.65, 4.1, "E2 Marchand\n(app caisse)")
entite(1.65, 1.0, "E3 Administrateur\nKoriPay")
processus(5.1, 4.3, "P1 API KoriPay\n(passerelle)\nvalidation par\nle contrat", r=1.15)
processus(8.9, 6.6, "P2 Authentification\nJWT RS256 · argon2id\nlimitation de débit", r=1.12)
processus(8.9, 2.35, "P3 Transferts\natomiques\nidempotents\nplafond · KYC", r=1.12)
stockage(12.75, 6.6, "D1 Comptes, soldes,\nempreintes de PIN")
stockage(11.6, 0.85, "D2 Transactions +\nclés d'idempotence")
stockage(12.75, 4.45, "D3 Journal de sécurité\n(JSON, sans secret)")
entite(13.55, 2.45, "Détection R1 / R2\n(SIEM)")

flux((2.7, 6.55), (4.15, 4.95), "F1 HTTPS · JWT\nordres de transfert", decalage=(-0.15, 0.1))
flux((2.7, 4.1), (3.95, 4.2), "F2 HTTPS · JWT", decalage=(0, 0.05))
flux((2.7, 1.15), (4.25, 3.55), "F3 HTTPS · JWT\nrôle admin", decalage=(-0.2, -0.35))
flux((6.1, 4.95), (7.9, 6.25), "F4 téléphone + PIN\n(corps) / jeton", decalage=(-0.35, 0.05))
flux((6.1, 3.65), (7.9, 2.75), "F5 ordre validé\n(source = appelant)", decalage=(-0.3, -0.55))
flux((10.0, 6.6), (11.45, 6.6), "F6 empreintes", decalage=(0, 0.05))
flux((9.6, 3.3), (11.6, 6.2), "F7 soldes\n(verrou)", decalage=(-0.95, -1.05))
flux((9.75, 1.6), (10.4, 1.05), "F8 écritures", decalage=(0.95, 0.1))
flux((6.25, 4.3), (11.45, 4.45), "F9 événements de sécurité\n(masqués, pseudonymisés)", decalage=(-0.55, 0.05))
flux((13.4, 4.05), (13.55, 2.9), "F10 corrélation", decalage=(-0.95, -0.15))

ax.text(7.5, 8.45, "DFD — API KoriPay (périmètre du projet) et frontières de confiance",
        ha="center", fontsize=12.5, fontweight="bold", color=ENCRE)
ax.text(0.2, -0.05, "Chaque flux qui franchit une frontière rouge est authentifié (JWT RS256) et validé par le contrat OpenAPI.",
        fontsize=8.5, color=GRIS, va="top")
fig.savefig(SORTIE, dpi=170, bbox_inches="tight")
print(f"DFD écrit : {SORTIE}")
