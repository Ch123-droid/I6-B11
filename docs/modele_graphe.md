# Modèle du graphe (livrable du sujet, F3)

Base : Neo4j Community 5.26 (LTS), conteneur Docker. Chargement : `src/i6_b11/graphe.py`.

```mermaid
graph LR
    A[Actif] -->|EXECUTE| L[Logiciel]
    V[Vulnerabilite] -->|AFFECTE| L
    V -->|PERMET| T[Technique]
```

## Nœuds

| Label | Clé unique | Propriétés | Source |
|---|---|---|---|
| `Actif` | `id` | `nom`, `type`, `service`, `criticite` (1 faible … 4 critique) | inventaire fictif (F2) |
| `Logiciel` | `cpe` | `editeur`, `produit`, `version` | inventaire, CPE 2.3 de NVD |
| `Vulnerabilite` | `cve` | `description`, `cvss`, `cvss_version`, `severite`, `publiee`, `cwe`, `epss`, `epss_percentile`, `epss_date`, `priorite` | NVD, EPSS, score F6 |
| `Technique` | `id` | `nom`, `tactiques` | MITRE ATT&CK Enterprise |

## Relations

| Relation | Sens | Signification | Origine |
|---|---|---|---|
| `EXECUTE` | Actif → Logiciel | le logiciel est installé sur l'actif | inventaire |
| `AFFECTE` | Vulnerabilite → Logiciel | la version installée est vulnérable | configurations CPE de NVD (`virtualMatchString`) |
| `PERMET` | Vulnerabilite → Technique | la faiblesse (CWE) de la CVE peut servir la technique | chaîne MITRE CWE → CAPEC → ATT&CK |

## Choix et limites

- **KEV n'est pas dans le graphe** : il reste la vérité terrain de l'évaluation A1, jamais un signal.
- Le lien CVE → ATT&CK passe par la faiblesse (CWE), pas par l'exploit réel : il est **indicatif**.
  Une CVE sans CWE précise (`NVD-CWE-noinfo`) n'a pas de technique.
- Chaque chargement recrée le graphe à partir des copies locales : même entrée, même graphe (N1).
- Contraintes d'unicité sur les quatre clés ; les requêtes de l'agent de corrélation passent par
  une transaction en lecture seule (N6).

## Instantané de référence (date de gel 2026-11-15)

| Actifs | Logiciels | Vulnérabilités | Techniques |
|---:|---:|---:|---:|
| 50 | 30 | 1 246 | 144 |
