# Contribuer

Les règles obligatoires sont dans [`docs/REGLES_DU_DEPOT.md`](docs/REGLES_DU_DEPOT.md). Ce guide décrit le flux de travail.

## Mise en place (une fois)
```bash
python -m venv .venv && source .venv/bin/activate   # Windows : .venv\Scripts\activate
pip install -r requirements-dev.txt
pre-commit install
cp .env.example .env
```

## Flux d'une tâche
1. Créer l'issue avec le modèle **Tâche de sprint**.
2. Créer la branche depuis `main` : `<type>/<numéro>-<sujet>`, ex. `feat/12-agent-collecte`.
3. Commits au format [Conventional Commits](https://www.conventionalcommits.org/fr/) :
   `feat: …`, `fix: …`, `docs: …`, `test: …`, `chore: …`, `refactor: …`. Mentionner l'issue : `feat: agent de collecte (#12)`.
4. Ouvrir la PR (le modèle se remplit), `Closes #12` dans la description.
5. CI verte + relecture de l'autre membre → fusion par **squash**.

## Publier une version (à chaque jalon)
Correspondance : `v0.2.0` = J2 (MVP), `v0.3.0` = J3 (gel fonctionnel), `v1.0.0` = dépôt final du 3 janv. 2027.

1. Mettre à jour `__version__` dans `src/i6_b11/__init__.py` et déplacer la section *Non publié* du `CHANGELOG.md` sous le nouveau numéro, via une PR.
2. Après fusion : `git tag -a v0.2.0 -m "J2 · MVP" && git push origin v0.2.0`.
3. Le workflow **Release** crée la release GitHub avec les notes du changelog.
