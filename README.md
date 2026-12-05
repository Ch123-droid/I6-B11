# I6-B11 · Prioriser les CVE d'un parc de 50 actifs : graphe Neo4j et agents NVD, EPSS et ATT&CK, comparés au tri par CVSS

[![CI](https://github.com/emsi-projets-s9-2026/I6-B11/actions/workflows/ci.yml/badge.svg)](https://github.com/emsi-projets-s9-2026/I6-B11/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/emsi-projets-s9-2026/I6-B11)](https://github.com/emsi-projets-s9-2026/I6-B11/releases)

Projet encadré S9 · EMSI · 2026/2027 · Filière IA & Data · Axe : IA agentique pour la sécurité
Encadrement : Pr. Lalla Amina Charaf · Période : 9 novembre 2026 – 7 janvier 2027
Cahier des charges : [`docs/cahier_des_charges.md`](docs/cahier_des_charges.md)

## Équipe et rôles

| Membre | GitHub | Rôle(s) |
|---|---|---|
| BAKAROUM Salma | [@salmarypro](https://github.com/salmarypro) | Chef de projet ; responsable infrastructure (Neo4j, Docker, collecte, agents) |
| ERRACHDI Chaimae | [@Ch123-droid](https://github.com/Ch123-droid) | Responsable évaluation (score, comparaison au CVSS, vérité terrain KEV) ; responsable rapport |

## Organisation du travail

- Tableau du sprint : [`docs/SPRINT.md`](docs/SPRINT.md) (GitHub Projects, un sprint par semaine).
- Règles du dépôt : [`docs/REGLES_DU_DEPOT.md`](docs/REGLES_DU_DEPOT.md) · flux de travail : [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Tâches : onglet *Issues* (une issue par exigence, rattachée à son jalon) · jalons : onglet *Milestones*.
- Versions : [`CHANGELOG.md`](CHANGELOG.md) et onglet *Releases* (une release par jalon).

## Objectif

Collecter les vulnérabilités publiques (NVD, EPSS, MITRE ATT&CK), les relier à un parc fictif de 50 actifs dans un
graphe Neo4j, et produire un bulletin de priorités où chaque recommandation cite ses sources. On mesure si cette
priorisation classe mieux les vulnérabilités réellement exploitées (catalogue CISA KEV, utilisé uniquement comme
vérité terrain) que le tri par score CVSS seul.

## Architecture

```mermaid
flowchart LR
    NVD[NVD<br/>CVE, CPE, CVSS, CWE] --> C[Agent de collecte]
    EPSS[EPSS<br/>probabilité d'exploitation] --> C
    ATT[MITRE ATT&CK + CAPEC] --> C
    C --> RAW[(Copie locale<br/>data/raw)]
    INV[Inventaire fictif<br/>50 actifs] --> G
    RAW --> G[(Graphe Neo4j)]
    G -->|Cypher| K[Agent de corrélation]
    K --> S[Score F6<br/>CVSS × EPSS × criticité]
    S --> R[Agent de rédaction<br/>modèle local Ollama]
    R --> B[Bulletin sourcé]
    Q[Question en langage naturel] --> K
    KEV[CISA KEV] -.->|évaluation uniquement| E[Comparaison A1]
    S --> E
```

Les quatre étapes sont enchaînées par LangGraph (`src/i6_b11/systeme.py`). Détails :
[modèle du graphe](docs/modele_graphe.md) · [score de priorité](docs/score_priorite.md) ·
[note de cadrage](docs/note_de_cadrage.md).

## Installation (une seule commande)

Prérequis : Docker (8 Go de mémoire allouée conseillés). Aucun GPU ni clé payante (N4).

```bash
cp .env.example .env      # puis renseigner NEO4J_PASSWORD ; .env n'est jamais commité
docker compose up --build
```

Cette commande démarre Neo4j 5.26 et Ollama 0.40.21, télécharge le modèle `qwen2.5:3b-instruct-q4_K_M`
(une seule fois), collecte les sources (copie locale réutilisée ensuite), charge le graphe et écrit le
bulletin dans `sorties/bulletin.md`.

Développement local :

```bash
python -m venv .venv && .venv/Scripts/activate      # Linux/macOS : source .venv/bin/activate
pip install -r requirements-dev.txt && pre-commit install
pytest && ruff check .
```

## Utilisation

```bash
docker compose run --rm app pipeline --sans-collecte             # bulletin à partir de la copie locale
docker compose run --rm app demander "Quels actifs exécutent log4j ?"   # agent de corrélation (F4)
docker compose run --rm app ajouter-cve CVE-2026-133637          # démonstration A4
```

Exemple de bulletin (livrable) : [`docs/bulletin_exemple.md`](docs/bulletin_exemple.md).
Navigateur Neo4j : <http://localhost:7474>.

## Reproduire l'évaluation

```bash
docker compose run --rm app evaluer
```

Protocole : [`eval/protocole.md`](eval/protocole.md). Chaque mesure est ajoutée à
[`eval/runs_log.csv`](eval/runs_log.csv) avec la date, le commit, le modèle et la version (N5) ;
le détail de chaque exécution est écrit dans `eval/runs/`.

## Résultats

Instantané : collecte du 5 décembre 2026, date de gel 2026-11-15, catalogue KEV 2026.12.04.
1 246 CVE touchent le parc, dont 68 sont dans KEV.

**A1 – Comparaison au tri par CVSS** (KEV retiré des signaux ; métriques robustes aux ex æquo)

| Classement | précision@10 | précision@20 | précision@50 | rappel@50 | rang moyen KEV | rang médian KEV |
|---|---:|---:|---:|---:|---:|---:|
| Baseline : CVSS seul | 0,22 | 0,21 | 0,21 | 0,15 | 350,1 | 306,0 |
| **Notre système** | **1,00** | **0,90** | **0,72** | **0,53** | **81,4** | **45,5** |
| EPSS seul (analyse complémentaire) | 0,92 | 0,90 | 0,80 | 0,59 | 74,5 | 37,5 |

**A2 – Requêtes Cypher** · **A3 – Sources vérifiées** · **A4 – Démonstration** : voir le tableau ci-dessous.

| Critère | Jeu | Résultat |
|---|---|---|
| A2 | 30 questions ([`eval/questions_cypher.json`](eval/questions_cypher.json)) | [à reporter après `evaluer`] |
| A3 | 30 recommandations du bulletin | [à reporter après `evaluer`] |
| A4 | CVE-2026-133637 (Struts, publiée le 30/11/2026, après la date de gel) | absente avant ; après ajout : rang 419 / 1 247, justification et sources dans le bulletin |

## Limites, sécurité et éthique

- **Hors périmètre** : aucun scan actif de réseau, aucune application automatique de correctifs, aucun inventaire réel.
- **Données** : publiques (NVD, EPSS, ATT&CK, CAPEC, KEV) ou fictives (inventaire). Aucune donnée personnelle.
- **KEV** n'est jamais chargé dans le graphe ni utilisé par le score (`collecte/kev.py` n'est importé que par l'évaluation).
- **EPSS et KEV sont corrélés** : EPSS s'appuie sur des signaux d'exploitation. Le gain contre KEV vient surtout
  d'EPSS ; la criticité métier, non prise en compte par KEV, fait légèrement baisser la précision@50 par rapport à
  EPSS seul. C'est voulu : le score vise le risque pour **ce** parc, pas la seule exploitation mondiale.
- **Lien CVE → ATT&CK indicatif** : il passe par la faiblesse (CWE → CAPEC → ATT&CK), pas par l'exploit observé.
- **Agent de corrélation** : il ne peut pas modifier le graphe (refus des clauses d'écriture, puis transaction READ).
- **Recommandations seulement** (N6) : chaque action indique qu'elle doit être validée par un humain.
- **Modèle 3B sur CPU** : choisi pour le coût nul (N4) ; ses erreurs sont mesurées (A2, A3) et non masquées.
