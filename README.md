# I6-B11 · [Titre du sujet]

[![CI](https://github.com/emsi-projets-s9-2026/I6-B11/actions/workflows/ci.yml/badge.svg)](https://github.com/emsi-projets-s9-2026/I6-B11/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/emsi-projets-s9-2026/I6-B11)](https://github.com/emsi-projets-s9-2026/I6-B11/releases)

Projet encadré S9 · EMSI · 2026/2027
Encadrement : Pr. Lalla Amina Charaf

> Ce dépôt est créé à partir du modèle commun. Remplacez chaque passage entre crochets.

## Équipe et rôles

| Membre | Rôle(s) |
|---|---|
| [Nom Prénom] | Chef de projet, responsable rapport |
| [Nom Prénom] | Responsable évaluation, responsable infrastructure |

Secteur choisi (C1 et C2 uniquement) : [secteur]

## Organisation du travail

- Tableau du sprint : voir [`docs/SPRINT.md`](docs/SPRINT.md) (GitHub Projects, un sprint par semaine).
- Règles du dépôt : voir [`docs/REGLES_DU_DEPOT.md`](docs/REGLES_DU_DEPOT.md) · flux de travail : [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Tâches et blocages : onglet *Issues*, modèles « Tâche de sprint », « Point de blocage » et « Anomalie ».
- Versions : [`CHANGELOG.md`](CHANGELOG.md) et onglet *Releases* (une release par jalon).

## Objectif

[Une phrase : ce que fait le système et ce que l'on mesure.]

## Architecture

[Schéma ou lien vers `docs/note_de_cadrage.md`.]

## Structure

```
src/i6_b11/     code du système (config.py = lecture de l'environnement)
tests/          tests pytest
eval/           protocole et journal des mesures
data/           jeux de données (origine et licence documentées)
docs/           note de cadrage, règles, sprint
```

## Installation (une seule commande)

```bash
cp .env.example .env      # puis compléter .env, jamais commité
docker compose up --build
```

Modèle de langage utilisé : [nom et version exacte, par exemple via Ollama]

Développement local (sans Docker) :

```bash
pip install -r requirements-dev.txt && pre-commit install
pytest && ruff check .
```

## Utilisation

[Commande pour lancer une démonstration de bout en bout.]

## Reproduire l'évaluation

```bash
[commande unique qui relance toute l'évaluation]
```

Le protocole est décrit dans `eval/protocole.md`. Chaque exécution est notée dans `eval/runs_log.csv`.

## Résultats

| Système | Métrique | Valeur | Jeu de test |
|---|---|---|---|
| Baseline | [ ] | [ ] | [ ] |
| Notre système | [ ] | [ ] | [ ] |

## Limites, sécurité et éthique

[Ce que le système ne fait pas, les risques identifiés, les données utilisées.]
