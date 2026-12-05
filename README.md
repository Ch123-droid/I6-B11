# I6-B11 · Prioriser les CVE d'un parc de 50 actifs : graphe Neo4j et agents NVD, EPSS et ATT&CK, comparés au tri par CVSS

[![CI](https://github.com/emsi-projets-s9-2026/I6-B11/actions/workflows/ci.yml/badge.svg)](https://github.com/emsi-projets-s9-2026/I6-B11/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/emsi-projets-s9-2026/I6-B11)](https://github.com/emsi-projets-s9-2026/I6-B11/releases)

Projet encadré S9 · EMSI · 2026/2027 · Filière IA & Data · Axe : IA agentique pour la sécurité
Encadrement : Pr. Lalla Amina Charaf · Période : 9 novembre 2026 – 7 janvier 2027
Cahier des charges : [`docs/cahier_des_charges.md`](docs/cahier_des_charges.md)

## Équipe et rôles

| Membre | Rôle(s) |
|---|---|
| [Nom Prénom] | Chef de projet, responsable rapport |
| [Nom Prénom] | Responsable évaluation, responsable infrastructure |

## Organisation du travail

- Tableau du sprint : voir [`docs/SPRINT.md`](docs/SPRINT.md) (GitHub Projects, un sprint par semaine).
- Règles du dépôt : voir [`docs/REGLES_DU_DEPOT.md`](docs/REGLES_DU_DEPOT.md) · flux de travail : [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Tâches et blocages : onglet *Issues*, modèles « Tâche de sprint », « Point de blocage » et « Anomalie ».
- Jalons : onglet *Milestones* (J1, J2, J3, dépôt final). Versions : [`CHANGELOG.md`](CHANGELOG.md) et onglet *Releases*.

## Objectif

Collecter les vulnérabilités publiques (NVD, EPSS, MITRE ATT&CK), les relier à un parc fictif d'au moins 50 actifs dans un graphe Neo4j, et produire un bulletin de priorités justifié, où chaque recommandation cite ses sources. On mesure si cette priorisation fait mieux que le tri par score CVSS seul, en utilisant le catalogue CISA KEV comme vérité terrain.

## Architecture

Composants prévus par le cahier des charges (détail dans [`docs/note_de_cadrage.md`](docs/note_de_cadrage.md)) :

```mermaid
flowchart LR
    NVD[NVD<br/>CVE, CPE, CVSS] --> C[Agent de collecte]
    EPSS[EPSS<br/>probabilité d'exploitation] --> C
    ATT[MITRE ATT&CK] --> C
    INV[Inventaire fictif<br/>≥ 50 actifs] --> G
    C --> G[(Graphe Neo4j<br/>actifs · logiciels · CVE · techniques)]
    G -->|Cypher| K[Agent de corrélation]
    K --> S[Score de priorité<br/>gravité × exploitation × criticité]
    S --> R[Agent de rédaction]
    R --> B[Bulletin de priorités<br/>avec sources]
    KEV[CISA KEV] -.->|évaluation uniquement| E[Comparaison au tri CVSS]
    B --> E
```

## Structure

```
src/i6_b11/     code du système (config.py = lecture de l'environnement)
tests/          tests pytest
eval/           protocole et journal des mesures
data/           inventaire fictif et copies locales des sources (origine et licence documentées)
docs/           cahier des charges, note de cadrage, règles, sprint
```

## Installation (une seule commande)

```bash
cp .env.example .env      # puis compléter .env, jamais commité
docker compose up --build
```

Modèle de langage utilisé : [nom et version exacte, par exemple via Ollama]
Base de graphe : Neo4j Community (conteneur Docker), version : [à figer]

Développement local (sans Docker) :

```bash
pip install -r requirements-dev.txt && pre-commit install
pytest && ruff check .
```

## Utilisation

[Commande pour lancer une démonstration de bout en bout : collecte → graphe → bulletin.]

Démonstration attendue (critère A4) : ajouter une nouvelle CVE et vérifier qu'elle apparaît dans le bulletin avec sa justification.

## Reproduire l'évaluation

```bash
[commande unique qui relance toute l'évaluation]
```

Le protocole est décrit dans [`eval/protocole.md`](eval/protocole.md). Chaque exécution est notée dans [`eval/runs_log.csv`](eval/runs_log.csv).

## Résultats

| Critère | Système | Métrique | Valeur | Jeu de test |
|---|---|---|---|---|
| A1 | Baseline : tri par CVSS seul | Rang des CVE présentes dans KEV | [ ] | [ ] |
| A1 | Notre système | Rang des CVE présentes dans KEV | [ ] | [ ] |
| A2 | Agent de corrélation | Taux de requêtes Cypher correctes | [ ] | ≥ 30 questions |
| A3 | Agent de rédaction | Taux de sources vérifiées | [ ] | ≥ 30 recommandations |

## Limites, sécurité et éthique

- Hors périmètre : aucun scan actif de réseau, aucune application automatique de correctifs, aucun inventaire réel d'organisation.
- Données publiques (NVD, EPSS, ATT&CK, KEV) ou fictives (inventaire) uniquement.
- KEV n'est jamais utilisé comme signal de priorisation : il sert uniquement à l'évaluation.
- [Limites observées et risques identifiés, à compléter avec les résultats.]
