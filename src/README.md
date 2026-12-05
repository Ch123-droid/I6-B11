# Code du système

Paquet `i6_b11`. Point d'entrée : `python -m i6_b11` (avec `PYTHONPATH=src`, déjà défini dans l'image Docker).

- `config.py` : seul module qui lit l'environnement ; renvoie un objet `Settings` validé.
- `main.py` : orchestration.
- Ajouter un module par agent ou composant, avec son fichier de test dans `tests/`.
