# Journal des modifications

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) · versions : [SemVer](https://semver.org/lang/fr/).
Convention du projet : `0.1.0` = squelette, `0.2.0` = jalon 1, `0.3.0` = jalon 2, `1.0.0` = soutenance.

## [Non publié]

## [0.1.0] - 2026-12-05

### Ajouté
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
