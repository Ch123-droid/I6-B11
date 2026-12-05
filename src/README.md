# Code du système

Paquet `i6_b11`. Point d'entrée : `python -m i6_b11` (avec `PYTHONPATH=src`, déjà défini dans l'image Docker).

- `config.py` : seul module qui lit l'environnement ; renvoie un objet `Settings` validé.
- `main.py` : orchestration.

Un module par composant du cahier des charges, chacun avec son fichier de test dans `tests/` :

| Composant | Exigence |
|---|---|
| Collecte NVD, EPSS, ATT&CK | F1 |
| Inventaire fictif | F2 |
| Chargement du graphe Neo4j | F3 |
| Agent de corrélation (Cypher) | F4 |
| Agent de rédaction (bulletin sourcé) | F5 |
| Score de priorité | F6 |
