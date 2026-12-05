# I6-B11 · Prioriser les CVE d'un parc de 50 actifs : graphe Neo4j et agents NVD, EPSS et ATT&CK, comparés au tri par CVSS

Projet encadré S9 · EMSI · 2026/2027
Encadrement : Pr. Lalla Amina Charaf

> Ce dépôt est créé à partir du modèle commun. Remplacez chaque passage entre crochets.

## Équipe et rôles

| Membre | Rôle(s) |
|---|---|
| BAKAROUM Salma | Chef de projet, responsable infrastructure (Neo4j, Docker, collecte, agents) |
| ERRACHDI Chaimae | Responsable évaluation (score, comparaison au CVSS, vérité terrain KEV), responsable rapport |

Secteur choisi (C1 et C2 uniquement) : non applicable (sujet I6)

## Organisation du travail

- Tableau du sprint : voir [`docs/SPRINT.md`](docs/SPRINT.md) (GitHub Projects, un sprint par semaine).
- Règles du dépôt : voir [`docs/REGLES_DU_DEPOT.md`](docs/REGLES_DU_DEPOT.md).
- Tâches et blocages : onglet *Issues*, modèles « Tâche de sprint » et « Point de blocage ».

## Objectif

Le système collecte les vulnérabilités publiques (NVD, EPSS, MITRE ATT&CK), les relie à un parc fictif de 50 actifs dans un graphe Neo4j et produit un bulletin de priorités sourcé ; on mesure s'il classe mieux les vulnérabilités réellement exploitées (CISA KEV, vérité terrain) que le tri par score CVSS seul.

## Architecture

Agent de collecte (NVD, EPSS, ATT&CK via CAPEC) → graphe Neo4j (Actif, Logiciel, Vulnérabilité, Technique) → agent de corrélation (question → Cypher en lecture seule) → score (CVSS × EPSS × criticité) → agent de rédaction (bulletin sourcé), enchaînés par LangGraph. Détail : [`docs/note_de_cadrage.md`](docs/note_de_cadrage.md).

## Installation (une seule commande)

```bash
cp .env.example .env      # puis compléter .env, jamais commité
docker compose up --build
```

Modèle de langage utilisé : `qwen2.5:3b-instruct-q4_K_M` via Ollama 0.40.21 (local, sans GPU, coût nul)

## Utilisation

`docker compose run --rm app pipeline --sans-collecte` (bulletin de priorités écrit dans `sorties/bulletin.md`)

## Reproduire l'évaluation

```bash
docker compose run --rm app evaluer
```

Le protocole est décrit dans `eval/protocole.md`. Chaque exécution est notée dans `eval/runs_log.csv`.

## Résultats

| Système | Métrique | Valeur | Jeu de test |
|---|---|---|---|
| Baseline | Précision@10 / rang moyen des CVE KEV (A1) | 0,22 / 350,1 | 1 246 CVE du parc (gel au 2026-11-15), dont 68 dans KEV |
| Notre système | Précision@10 / rang moyen des CVE KEV (A1) | 1,00 / 81,4 | 1 246 CVE du parc (gel au 2026-11-15), dont 68 dans KEV |

## Limites, sécurité et éthique

Le système ne fait ni scan actif, ni application automatique de correctifs, ni inventaire réel : il ne produit que des recommandations, à valider par un humain. Les données sont publiques (NVD, EPSS, ATT&CK, CAPEC, KEV) ou fictives (inventaire), sans aucune donnée personnelle. KEV ne sert qu'à l'évaluation, jamais au score. Le lien CVE → ATT&CK reste indicatif, car il passe par CWE → CAPEC. Risques identifiés (OWASP Top 10 LLM) : l'injection de prompt (LLM01) et les sorties incorrectes (LLM05) sont limitées par un Cypher filtré et exécuté en lecture seule ; la désinformation (LLM09) est limitée par la vérification automatique des sources (A3).
