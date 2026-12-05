# CLAUDE.md · I6-B11

Projet encadré S9 EMSI 2026/2027, binôme Salma Bakaroum (`salmarypro` : chef de projet, infrastructure) et Chaimae Errachdi (`Ch123-droid` : évaluation, rapport).
Sujet I6 : prioriser les CVE d'un parc fictif de 50 actifs avec un graphe Neo4j et des agents (collecte NVD/EPSS/ATT&CK,
corrélation Cypher, rédaction d'un bulletin sourcé), comparé au tri par CVSS seul.
KEV = vérité terrain d'évaluation, **jamais** signal de priorisation (seul `evaluation/` importe `collecte/kev.py`).
Spécification de référence : `docs/cahier_des_charges.md` (F1–F6, N1–N6, A1–A4). Ne pas dépasser son périmètre.
Langue du dépôt : **français** (docs, issues, messages de commit).

Jalons : J2 MVP 7–12 déc. 2026 · J3 gel fonctionnel 21–26 déc. · dépôt 3 janv. 2027 · soutenance 4–7 janv.

## Commandes
- Tout lancer : `docker compose up --build` · évaluer : `docker compose run --rm app evaluer`
- Local : `.venv` Python 3.12, `pip install -r requirements-dev.txt`, `PYTHONPATH=src python -m i6_b11 <commande>`
  (collecter, pipeline, demander, ajouter-cve, evaluer) ; Neo4j local = `bolt://localhost:7687`.
- Tests : `pytest` (intégration si `NEO4J_TEST_URI`) · Lint : `ruff check . && ruff format --check .`
- `LLM_PROVIDER=aucun` : bulletin par gabarit, sans modèle.

## Structure
- `src/i6_b11/` : voir `src/README.md`. `config.py` est le **seul** lecteur des variables d'environnement.
- `data/inventaire.csv` (versionné) ; `data/raw/` copie locale des sources (non versionnée).
- `eval/` : `protocole.md`, `questions_cypher.json`, `runs_log.csv` (une ligne par mesure) ; `eval/runs/` non versionné.
- `docs/` : cahier des charges, note de cadrage, modèle du graphe, score, bulletin d'exemple, règles, sprint.

## Règles impératives
- Jamais de secret commité ; `.env` ignoré, seul `.env.example` versionné.
- Commits **uniquement** au nom du compte GitHub de l'utilisateur ; jamais de `Co-Authored-By` ni mention de Claude.
- Données publiques ou fictives uniquement. Hors périmètre : scan actif, correctifs automatiques, inventaire réel.
- Versions figées (`==`, y compris indirectes) ; graine `RANDOM_SEED` ; instantané `DATE_GEL`.
- Une branche + une PR par tâche, Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`), `Closes #n`.
- Mesures : seulement sur du code committé, via `evaluer` (journal `eval/runs_log.csv`).
- Version : `src/i6_b11/__init__.py` + `CHANGELOG.md`, puis tag `vX.Y.Z` (le workflow crée la release).

## Économie de contexte
- Ne pas lire `data/raw/` (copies JSON volumineuses), `eval/runs/`, `sorties/` en entier : utiliser Grep ou un script.
- Préférer Grep/LSP ciblés à la lecture de fichiers entiers.
