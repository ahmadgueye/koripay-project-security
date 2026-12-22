# Modèle de menaces — API KoriPay (sujet A)

## Périmètre
L'API REST KoriPay 1.5 (`koripay/`) utilisée par l'application mobile, les marchands et l'administration :
authentification (P2), transferts (P3), passerelle et validation par le contrat (P1), données (D1, D2) et
journal de sécurité (D3). Hors périmètre : opérateur SMS, banque de règlement, back-office support
(menaces M02, M17–M19, M23–M24 du registre initial `koripay_architecture.json`).

## DFD et frontières de confiance
![DFD](dfd.png)

| Frontière | Flux qui la franchissent | Contrôle à la frontière |
|---|---|---|
| Internet → DMZ | F1, F2 | TLS + HSTS, JWT RS256 validé, corps validé par le contrat, limitation de débit |
| Administration → DMZ | F3 | JWT + rôle `admin` relu côté serveur (BFLA) |
| DMZ → interne | F4, F5, F9 | seules des requêtes déjà authentifiées et validées passent ; source = appelant (BOLA) |
| Interne → SIEM | F10 | événements sans secret (téléphone masqué, pseudonyme HMAC) |

## Méthode de cotation
Vraisemblance (V) et impact (I) de 1 à 4 ; **risque = V × I** : 12–16 critique · 8–11 élevé · 4–7 moyen · 1–3 faible.
Le risque résiduel est recoté après la mesure, en tenant compte de ce qui reste possible.
Exigences : OWASP ASVS 4.0.3. Chaque mesure est **prouvée** par un test automatisé ou un outil du pipeline (colonne *verification*).

## Registre STRIDE
Le registre complet (22 menaces) est dans [`registre_stride.csv`](registre_stride.csv).

| Répartition STRIDE | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| Nombre de menaces | 4 | 5 | 1 | 6 | 1 | 5 |

**Avant / après :** 8 risques critiques (≥ 12 : R01, R02, R04, R05, R06, R08, R10, R21) et 10 élevés avant correction ;
après correction, **aucun risque critique ni élevé** : le plus haut risque résiduel est **6** (R01 force brute,
R12 vidage d'un compte compromis, R13 déni de service, R20 admin sans MFA, R21 chaîne d'approvisionnement).
Risque cumulé : **208 → 83 (−60 %)**. Voir le plan d'action du rapport.
