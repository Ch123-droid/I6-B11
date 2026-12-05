# Journal des modifications

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) · versions : [SemVer](https://semver.org/lang/fr/).
Versions alignées sur les jalons du cahier des charges :
`0.1.0` = squelette de bout en bout (séance 3) · `0.2.0` = J2, MVP (séance 4, 7–12 déc.) · `0.3.0` = J3, gel fonctionnel (séance 6, 21–26 déc.) · `1.0.0` = dépôt final (3 janv. 2027).

## [Non publié]

## [0.1.0] - 2026-12-05

### Ajouté
- Cahier des charges I6 dans `docs/` ; README, note de cadrage, protocole d'évaluation et `data/README.md` complétés à partir du cahier des charges.
- Paquet Python `src/i6_b11/` avec configuration typée et validée (`config.py`) et tests `pytest`.
- `pyproject.toml` (ruff, pytest), `requirements-dev.txt`, `pre-commit` (ruff, gitleaks, protection de `main`).
- CI GitHub Actions : lint, tests, recherche de secrets, build Docker.
- Workflow de release sur tag `vX.Y.Z`, Dependabot, étiquettes versionnées et alignées sur les étiquettes existantes.
- Formulaires d'issues (tâche, blocage, anomalie), `SECURITY.md`, `CONTRIBUTING.md`, `CLAUDE.md`.
- `.dockerignore`, `.gitattributes`, `.editorconfig`.

### Modifié
- Dockerfile : image Python figée, utilisateur non root, couches de cache.
- docker-compose : version d'Ollama figée, port lié à `127.0.0.1`, healthcheck.
- `REGLES_DU_DEPOT.md` et `SPRINT.md` déplacés dans `docs/`.

### Corrigé
- Le modèle « Point de blocage » référençait une étiquette inexistante (`blocage` → `bloqué`).

### Sécurité
- `.env` n'est plus copié dans l'image Docker (absence de `.dockerignore`).
