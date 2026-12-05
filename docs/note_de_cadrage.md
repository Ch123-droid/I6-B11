# Note de cadrage · I6 · Prioriser les CVE d'un parc de 50 actifs : graphe Neo4j et agents NVD, EPSS et ATT&CK, comparés au tri par CVSS

Équipe : Salma Bakaroum, Chaimae Errachdi · Encadrement : Pr. Lalla Amina Charaf · Livrable de la séance 2 (jalon 1)

## 1. Objectif
Des dizaines de CVE sont publiées chaque jour ; le tri par score CVSS mesure la gravité théorique, pas le risque réel
pour un parc. Le système collecte les vulnérabilités publiques (NVD, EPSS, MITRE ATT&CK), les relie à un parc fictif
de 50 actifs dans un graphe Neo4j et produit un bulletin de priorités justifié et sourcé.
On mesure si cette priorisation classe mieux les vulnérabilités réellement exploitées (CISA KEV) que le tri par CVSS seul.

## 2. Périmètre
- **Inclus** : inventaire fictif, graphe, agents (collecte, corrélation, rédaction), bulletin de priorités, évaluation.
- **Hors périmètre** : scan actif d'un réseau, application automatique des correctifs, inventaire réel d'une organisation.

## 3. Architecture

| Composant | Rôle | Exigence |
|---|---|---|
| Agent de collecte | NVD (CVE, CPE, CVSS, CWE), EPSS, ATT&CK (via CAPEC) ; copie locale | F1 |
| Inventaire fictif | 50 actifs, 30 logiciels, criticité métier 1–4 | F2 |
| Graphe Neo4j | Actifs, logiciels, vulnérabilités, techniques | F3 |
| Agent de corrélation | Question → Cypher en lecture seule → résultat ; requête de corrélation du score | F4 |
| Score de priorité | gravité (CVSS/10) × probabilité (EPSS) × criticité (/4) | F6 |
| Agent de rédaction | Bulletin, chaque recommandation cite [NVD], [EPSS], [Inventaire], [ATT&CK Txxxx] | F5 |

Modèle du graphe (détail : [`modele_graphe.md`](modele_graphe.md)) :

```mermaid
graph LR
    A[Actif] -->|EXECUTE| L[Logiciel]
    V[Vulnerabilite] -->|AFFECTE| L
    V -->|PERMET| T[Technique]
```

**Frontières de confiance** : les sources publiques sont lues mais non modifiées ; le modèle de langage ne reçoit que
des faits issus du graphe et ne peut ni écrire dans le graphe (refus des écritures, transaction READ) ni agir sur le
parc ; ses sorties sont recontrôlées (A3).

**Outils** : Neo4j Community 5.26 (Docker), LangGraph, modèle local `qwen2.5:3b-instruct-q4_K_M` via Ollama (coût nul,
fonctionne sans GPU), Python 3.11.

## 4. Protocole d'évaluation
Résumé de [`eval/protocole.md`](../eval/protocole.md) :
- **A1** : comparaison au tri par CVSS seul ; KEV retiré des signaux et utilisé comme vérité terrain (précision@k,
  rang des CVE présentes dans KEV, métriques robustes aux ex æquo).
- **A2** : taux de requêtes Cypher correctes sur 30 questions.
- **A3** : vérification automatique des sources sur 30 recommandations.
- **A4** : une CVE publiée après la date de gel est ajoutée et apparaît dans le bulletin avec sa justification.

## 5. Rôles
| Membre | GitHub | Rôle(s) |
|---|---|---|
| BAKAROUM Salma | `salmarypro` | Chef de projet ; responsable infrastructure (Neo4j, Docker, collecte, agents) |
| ERRACHDI Chaimae | `Ch123-droid` | Responsable évaluation (score, comparaison au CVSS, vérité terrain KEV) ; responsable rapport |

## 6. Planning jusqu'au jalon 2
| Séance | Semaine | Attendu (cahier des charges) | Issues |
|---|---|---|---|
| 2 | 16–21 nov. 2026 | **Jalon 1 : cadrage validé** — modèle du graphe et inventaire | #1 à #7, #10 |
| – | 23–28 nov. 2026 | Pas de séance : contrôles continus | |
| 3 | 30 nov.–5 déc. 2026 | Démonstration du squelette de bout en bout | #8, #9, #11 |
| 4 | 7–12 déc. 2026 | **Jalon 2 : MVP démontré en direct** — graphe alimenté et première liste de priorités | #12, #16 |

## 7. Risques
| Risque | Parade |
|---|---|
| Limites de débit de l'API NVD | Télécharger une fois (une requête / 6,5 s) et travailler sur la copie locale. |
| Correspondance entre logiciels et CPE difficile | Logiciels courants ; chaque CPE vérifié dans NVD ; correspondance documentée dans `data/README.md`. |
| LLM01 Injection de prompt (OWASP Top 10 LLM) | Les descriptions NVD (texte externe) n'entrent que comme données ; le modèle n'a aucun outil d'écriture. |
| LLM05 Traitement incorrect des sorties | Requêtes Cypher filtrées et exécutées en lecture seule ; justifications recontrôlées (A3). |
| LLM09 Désinformation (hallucination) | Faits fournis par le graphe ; chaque chiffre et identifiant cité est vérifié contre les sources. |
| Modèle lent sans GPU | Modèle 3B quantifié ; mode `LLM_PROVIDER=aucun` (gabarit) pour les démonstrations de secours. |
