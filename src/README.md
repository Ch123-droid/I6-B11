# Code du système

Paquet `i6_b11`. Point d'entrée : `python -m i6_b11 <commande>` (`PYTHONPATH=src`, déjà défini dans l'image Docker).

| Module | Rôle | Exigence |
|---|---|---|
| `config.py` | seul lecteur de l'environnement ; objet `Settings` validé | N1, N2 |
| `modeles.py` | objets du domaine (Actif, Vulnerabilite, Epss, Technique) | |
| `inventaire.py` | chargement et validation de l'inventaire fictif | F2 |
| `collecte/` | `nvd.py`, `epss.py`, `attack.py` (CWE → CAPEC → ATT&CK), `kev.py` (évaluation seulement), `http.py` (limite de débit, reprises) | F1 |
| `graphe.py` | modèle Neo4j, chargement idempotent, requêtes de lecture | F3 |
| `score.py` | score de priorité | F6 |
| `agents/correlation.py` | question → Cypher en lecture seule | F4 |
| `agents/redaction.py` | bulletin, justifications sourcées | F5 |
| `llm.py` | client Ollama (modèle local) | N4 |
| `systeme.py` | chaîne d'agents LangGraph : collecte → graphe → corrélation → rédaction | |
| `evaluation/` | A1 (`classement.py`), A2 (`cypher.py`), A3 (`sources.py`), journal (`executer.py`) | A1–A3, N5 |
| `main.py`, `commandes.py` | ligne de commande | |

Tests : `tests/`, un fichier par module ; `test_integration_neo4j.py` s'exécute si `NEO4J_TEST_URI` est défini (c'est le cas en CI).
