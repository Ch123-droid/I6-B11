# Note de cadrage · I6 · Prioriser les CVE d'un parc de 50 actifs : graphe Neo4j et agents NVD, EPSS et ATT&CK, comparés au tri par CVSS

Équipe : [noms] · Encadrement : Pr. Lalla Amina Charaf · Livrable de la séance 2 (jalon 1) · 2 pages maximum

## 1. Objectif
Des dizaines de CVE sont publiées chaque jour ; le tri par score CVSS mesure la gravité théorique, pas le risque réel pour un parc.
Le système collecte les vulnérabilités publiques (NVD, EPSS, MITRE ATT&CK), les relie à un parc fictif dans un graphe Neo4j et produit un bulletin de priorités justifié.
On mesure si cette priorisation classe mieux les vulnérabilités réellement exploitées (CISA KEV) que le tri par CVSS seul.

## 2. Périmètre
- Inclus : inventaire fictif, graphe, agents, bulletin de priorités et évaluation.
- Hors périmètre : scan actif d'un réseau, application automatique des correctifs, inventaire réel d'une organisation.

## 3. Architecture
Exigences couvertes : F1 à F6 du cahier des charges.

| Composant | Rôle | Exigence |
|---|---|---|
| Agent de collecte | NVD (CVE, CPE, CVSS), EPSS, MITRE ATT&CK ; copie locale pour éviter les limites de débit NVD | F1 |
| Inventaire fictif | ≥ 50 actifs avec logiciels, versions et criticité métier | F2 |
| Graphe Neo4j | Actifs, logiciels, vulnérabilités, techniques d'attaque et leurs relations | F3 |
| Agent de corrélation | Interroge le graphe en Cypher | F4 |
| Score de priorité | Combine au moins gravité, probabilité d'exploitation et criticité de l'actif ; formule documentée | F6 |
| Agent de rédaction | Bulletin de priorités, chaque recommandation cite ses sources | F5 |

Modèle du graphe (livrable du jalon 1) :

```mermaid
graph LR
    A[Actif<br/>criticité métier] --> L[Logiciel<br/>version, CPE]
    V[Vulnérabilité<br/>CVE, CVSS, EPSS] --> L
    V --> T[Technique ATT&CK]
```

[Noms des relations, propriétés des nœuds et frontières de confiance à fixer par l'équipe.]

Outils proposés : Neo4j Community (Docker), LangGraph ou équivalent, modèle local (Ollama) ou API gratuite (N4). [Choix final et justification.]

## 4. Protocole d'évaluation
Résumé de [`eval/protocole.md`](../eval/protocole.md) :
- **A1** : comparaison au tri par CVSS seul ; KEV retiré des signaux et utilisé comme vérité terrain (rang des CVE présentes dans KEV, précision@k).
- **A2** : taux de requêtes Cypher correctes sur au moins 30 questions.
- **A3** : sources vérifiées sur un échantillon d'au moins 30 recommandations.
- **A4** : démonstration d'une nouvelle CVE ajoutée qui apparaît dans le bulletin avec sa justification.

## 5. Rôles
| Membre | Rôle(s) |
|---|---|
| [ ] | Chef de projet |
| [ ] | Responsable évaluation |
| [ ] | Responsable infrastructure |
| [ ] | Responsable rapport |

## 6. Planning jusqu'au jalon 2
| Séance | Semaine | Attendu (cahier des charges) |
|---|---|---|
| 2 | 16–21 nov. 2026 | **Jalon 1 : cadrage validé** — modèle du graphe et inventaire |
| – | 23–28 nov. 2026 | Pas de séance : contrôles continus |
| 3 | 30 nov.–5 déc. 2026 | Démonstration du squelette de bout en bout |
| 4 | 7–12 déc. 2026 | **Jalon 2 : MVP démontré en direct** — graphe alimenté et première liste de priorités |

[Tâches principales des sprints 2 et 3, fixées en séance.]

## 7. Risques
| Risque | Parade |
|---|---|
| Limites de débit de l'API NVD | Télécharger une fois et travailler sur une copie locale. |
| Correspondance entre logiciels et CPE difficile | Choisir des logiciels courants et documenter la correspondance. |
| [3 risques pertinents de l'OWASP Top 10 for LLM Applications (issue #5)] | [ ] |
