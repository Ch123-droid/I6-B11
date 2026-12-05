# CLAUDE.md · I6-B11

Projet encadré S9 EMSI 2026/2027 (binôme), sujet I6 : prioriser les CVE d'un parc fictif de ≥ 50 actifs
avec un graphe Neo4j et des agents (collecte NVD/EPSS/ATT&CK, corrélation Cypher, rédaction d'un bulletin sourcé),
comparé au tri par CVSS seul. KEV = vérité terrain d'évaluation, **jamais** signal de priorisation.
Spécification de référence : `docs/cahier_des_charges.md` (exigences F1–F6, N1–N6, critères A1–A4). Ne pas dépasser son périmètre.

Jalons : J2 MVP 7–12 déc. 2026 · J3 gel fonctionnel 21–26 déc. · dépôt 3 janv. 2027 · soutenance 4–7 janv.
Langue du dépôt : **français** (docs, issues, messages de commit).

## Commandes
- Installer : `pip install -r requirements-dev.txt && pre-commit install`
- Lancer : `PYTHONPATH=src python -m i6_b11` ou `docker compose up --build`
- Tests : `pytest` · Lint : `ruff check . && ruff format --check .`

## Structure
- `src/i6_b11/` : code (un module par agent/composant). `config.py` est le **seul** lecteur des variables d'environnement.
- `tests/` : pytest, un fichier par module.
- `eval/` : `protocole.md` (fixé avant de développer), `runs_log.csv` (une ligne par exécution).
- `data/` : origine/licence dans `data/README.md` ; `data/raw/` n'est pas versionné.
- `docs/` : note de cadrage, règles du dépôt, sprint.

## Règles impératives
- Jamais de secret commité ; `.env` est ignoré, seul `.env.example` est versionné.
- Données publiques ou fictives uniquement.
- Versions figées (`==`) dans `requirements*.txt` ; graine fixée via `RANDOM_SEED`.
- Une branche + une PR par tâche, `main` protégée ; commits au format Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`).
- Hors périmètre : scan actif de réseau, application automatique de correctifs, inventaire réel.
- Toute action à effet réel est simulée ou validée par un humain (N6). Coût nul : modèle local ou API gratuite (N4).
- API NVD : télécharger une fois, travailler sur la copie locale `data/raw/`.
- Chaque mesure → ligne dans `eval/runs_log.csv`.
- Version : `src/i6_b11/__init__.py` + `CHANGELOG.md`, puis tag `vX.Y.Z` (le workflow crée la release).

## Économie de contexte
- Ne pas lire `data/raw/`, `eval/runs/`, `models/` ni les gros fichiers de sortie.
- Préférer Grep/LSP ciblés à la lecture de fichiers entiers.
