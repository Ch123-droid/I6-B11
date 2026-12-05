# Données

Données publiques ou fictives uniquement (N3). Aucune donnée personnelle réelle, aucun inventaire réel d'organisation.

| Jeu | Origine (lien) | Licence | Taille | Utilisation |
|---|---|---|---|---|
| NVD (CVE, CPE, CVSS) | <https://nvd.nist.gov/> | [à vérifier sur le site] | [ ] | Collecte, graphe (F1, F3) |
| EPSS | <https://www.first.org/epss/> | [à vérifier sur le site] | [ ] | Probabilité d'exploitation (F1, F6) |
| MITRE ATT&CK | <https://attack.mitre.org/> | [à vérifier sur le site] | [ ] | Techniques d'attaque (F1, F3) |
| CISA KEV | <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> | [à vérifier sur le site] | [ ] | **Évaluation uniquement** (vérité terrain A1), jamais signal de priorisation |
| Inventaire fictif | Créé par l'équipe | — | ≥ 50 actifs | Parc : logiciels, versions, criticité métier (F2) |

- Les copies locales des sources vont dans `data/raw/` (exclu du dépôt) avec un script de téléchargement ; noter leur date dans `eval/protocole.md`.
- L'API NVD limite le débit : télécharger une fois et travailler sur la copie locale.
- La correspondance logiciel → CPE de l'inventaire est documentée ici : [tableau ou fichier].
