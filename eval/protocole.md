# Protocole d'évaluation

À fixer **avant** de développer. Toute modification ultérieure est justifiée et datée ici.
Référence : critères d'acceptation A1 à A4 du [cahier des charges](../docs/cahier_des_charges.md).

| Élément | Choix |
|---|---|
| Question posée | La priorisation par graphe (gravité, probabilité d'exploitation, criticité de l'actif) classe-t-elle mieux les vulnérabilités réellement exploitées que le tri par CVSS seul ? |
| Métrique(s) | **A1** : rang des CVE présentes dans KEV, précision@k [valeur(s) de k]. **A2** : taux de requêtes Cypher correctes. **A3** : taux de sources vérifiées. [Latence, jetons…] |
| Jeu de test | A1 : CVE du parc fictif (≥ 50 actifs), vérité terrain = CISA KEV. A2 : ≥ 30 questions en langage naturel avec la requête ou le résultat attendu. A3 : échantillon ≥ 30 recommandations du bulletin. [Guide d'étiquetage] |
| Baseline | Tri par score CVSS seul. |
| Conditions | KEV **retiré des signaux de priorisation**. Modèle : [nom, version], température : [ ], répétitions : [ ], graine : `RANDOM_SEED`, date de la copie locale NVD / EPSS / ATT&CK / KEV : [ ] |
| Critère de succès | [Seuils fixés par l'équipe avant les mesures] |

## Démonstration (A4)
Ajouter une nouvelle CVE à la copie locale, relancer la chaîne, vérifier qu'elle apparaît dans le bulletin avec sa justification et ses sources.

## Historique des modifications

| Date | Modification | Raison |
|---|---|---|
