# Protocole d'évaluation

Fixé avant les mesures. Toute modification ultérieure est justifiée et datée en bas de page.
Référence : critères d'acceptation A1 à A4 du [cahier des charges](../docs/cahier_des_charges.md).
Commande unique : `docker compose run --rm app evaluer` (ou `python -m i6_b11 evaluer`).

| Élément | Choix |
|---|---|
| Question posée | La priorisation par graphe (gravité, probabilité d'exploitation, criticité de l'actif) classe-t-elle mieux les vulnérabilités réellement exploitées que le tri par CVSS seul ? |
| Métriques | **A1** : précision@k (k = 10, 20, 50), rappel@50, rang moyen et médian des CVE présentes dans KEV. **A2** : taux de requêtes Cypher correctes. **A3** : taux de recommandations dont toutes les affirmations sont vérifiées. |
| Jeu de test | **A1** : toutes les CVE qui touchent le parc fictif (50 actifs), vérité terrain = CVE présentes dans KEV. **A2** : 30 questions en langage naturel avec requête de référence (`eval/questions_cypher.json`). **A3** : les 30 premières recommandations du bulletin. |
| Baseline | Tri par score CVSS seul. Analyse complémentaire : tri par EPSS seul. |
| Conditions | KEV **retiré des signaux de priorisation** (absent du graphe et du score). Modèle `qwen2.5:3b-instruct-q4_K_M` via Ollama 0.40.21, température 0, graine `RANDOM_SEED=42`, 1 exécution (sortie déterministe à température 0 et graine fixe). Instantané : collecte du 2026-12-05, `DATE_GEL=2026-11-15`, KEV 2026.12.04. |
| Critère de succès | A1 : précision@10 et rang moyen KEV meilleurs que la baseline. A2 : ≥ 70 % de requêtes correctes. A3 : ≥ 90 % de recommandations vérifiées. A4 : la CVE ajoutée apparaît dans le bulletin avec justification et sources. |

## Détail des mesures

- **Ex æquo (A1).** Le tri par CVSS produit beaucoup d'égalités. On utilise le rang fractionnaire (moyenne des
  rangs du groupe) et la précision@k *attendue* : si k coupe un groupe d'ex æquo, on compte la part de pertinents
  attendue pour un ordre aléatoire dans ce groupe. Aucun des deux systèmes n'est avantagé par un départage arbitraire.
- **Exactitude Cypher (A2).** Une réponse est correcte si son résultat est identique à celui de la requête de
  référence (mêmes lignes ; noms de colonnes ignorés ; ordre pris en compte seulement si la question l'exige).
  Les exemples donnés au modèle sont différents des 30 questions de test.
- **Vérification des sources (A3).** Chaque justification est recontrôlée automatiquement contre les copies locales
  des sources, et non contre le graphe : citation présente et autorisée, CVE, valeurs CVSS et EPSS, techniques
  reliées par CWE → CAPEC → ATT&CK, actifs exécutant un logiciel affecté. Une seule erreur rend la recommandation
  non vérifiée.
- **Démonstration (A4).** `ajouter-cve CVE-2026-133637` : CVE Struts publiée le 2026-11-30, donc absente de
  l'instantané gelé au 2026-11-15. Elle est récupérée dans NVD, reliée au parc par ses configurations CPE
  (plages de versions comprises), notée, puis rédigée dans le bulletin.

## Historique des modifications

| Date | Modification | Raison |
|---|---|---|
| 2026-12-05 | Questions Q23, Q24 et Q29 remplacées avant toute mesure A2 | Leur requête de référence renvoyait un résultat vide (T1190 non reliée par CAPEC ; aucune CVE commune à Tomcat et Struts), ce qui rendait la question triviale |
