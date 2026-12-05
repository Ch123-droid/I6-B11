> **EMSI — École Marocaine des Sciences de l'Ingénieur** (Membre de Honoris United Universities)
> Projets encadrés S9 · 2026/2027 — Cahier des charges · I6 · Filière IA & Data — Pr. Lalla Amina Charaf

**CAHIER DES CHARGES · I6**

# Prioriser les CVE d'un parc de 50 actifs : graphe Neo4j et agents NVD, EPSS et ATT&CK, comparés au tri par CVSS

| | |
|---|---|
| **Filière** | IA & Data |
| **Axe** | IA agentique pour la sécurité |
| **Modules mobilisés** | NoSQL (S7), Architectures des données (S8), NLP (S9) |
| **Période** | 9 novembre 2026 – 7 janvier 2027 : 7 séances de 1 h 30 et une soutenance |
| **Encadrement** | Pr. Lalla Amina Charaf |
| **Équipe (noms)** | |

## 1. Contexte

Des dizaines de nouvelles vulnérabilités (CVE) sont publiées chaque jour. Une équipe ne peut pas tout corriger et trie souvent par score CVSS, qui mesure la gravité théorique, pas le risque réel pour son parc.

Croiser les vulnérabilités avec les actifs, leur criticité et la probabilité d'exploitation donne une priorité plus utile.

## 2. Objectifs

**Objectif général.** Construire un système qui collecte les vulnérabilités publiques, les relie à un parc fictif dans un graphe et produit une liste de priorités justifiée.

**Objectifs spécifiques :**

- Collecter les données de NVD, EPSS et ATT&CK.
- Modéliser le parc et les vulnérabilités dans un graphe Neo4j.
- Construire des agents de collecte, de corrélation et de rédaction.
- Comparer la priorisation au tri par CVSS.

## 3. Périmètre

### Inclus

- Inventaire fictif, graphe, agents, bulletin de priorités et évaluation.

### Hors périmètre

- Scan actif d'un réseau.
- Application automatique des correctifs.
- Inventaire réel d'une organisation.

## 4. Exigences fonctionnelles

- **F1** – Collecte depuis NVD (vulnérabilités, CPE, CVSS), EPSS (probabilité d'exploitation) et MITRE ATT&CK.
- **F2** – Inventaire fictif d'au moins 50 actifs, avec logiciels, versions et criticité métier.
- **F3** – Graphe Neo4j reliant actifs, logiciels, vulnérabilités et techniques d'attaque.
- **F4** – Agent de corrélation qui interroge le graphe en Cypher.
- **F5** – Agent de rédaction qui produit un bulletin de priorités où chaque recommandation cite ses sources.
- **F6** – Score de priorité documenté, qui combine au moins la gravité, la probabilité d'exploitation et la criticité de l'actif.

## 5. Exigences non fonctionnelles

- **N1 – Reproductibilité :** installation par docker compose ou script unique, versions figées, graines aléatoires fixées.
- **N2 – Secrets :** aucune clé d'API ni mot de passe dans le dépôt ; fichier .env exclu.
- **N3 – Données :** publiques ou fictives uniquement, aucune donnée personnelle réelle.
- **N4 – Coût nul :** modèles locaux (par exemple via Ollama), offres gratuites d'API, Google Colab ou Kaggle.
- **N5 – Traçabilité des mesures :** chaque exécution d'évaluation est enregistrée (date, version du code, modèle, paramètres).
- **N6 – Actions sensibles :** toute action à effet réel est simulée ou soumise à validation humaine.

## 6. Données, outils et environnement

Les choix ci-dessous sont des propositions. Tout autre choix est possible s'il est justifié dans la note de cadrage.

| Élément | Choix proposé | Remarque |
|---|---|---|
| **Graphe** | Neo4j Community | Conteneur Docker |
| **Sources** | NVD, EPSS, MITRE ATT&CK, CISA KEV | KEV réservé à l'évaluation |
| **Agents** | LangGraph ou équivalent | Modèle local ou API gratuite |

## 7. Critères d'acceptation

Le projet est accepté si les critères suivants sont démontrés à la soutenance et documentés dans le rapport.

- **A1** – Comparaison au tri par CVSS seul. KEV est retiré des signaux de priorisation et sert de vérité terrain : on compare le rang des vulnérabilités présentes dans KEV.
- **A2** – Taux de requêtes Cypher correctes sur au moins 30 questions.
- **A3** – Sources vérifiées sur un échantillon d'au moins 30 recommandations.
- **A4** – Démonstration : une nouvelle CVE ajoutée apparaît dans le bulletin avec sa justification.

## 8. Livrables

### Livrables communs

| Livrable | Échéance | Contenu |
|---|---|---|
| **Note de cadrage** | Séance 2 | 2 pages : objectif, périmètre, architecture, protocole d'évaluation, rôles |
| **Fiches d'avancement** | Veille de chaque séance | 1 page : fait, non fait, blocage, dernière mesure, lien vers le code |
| **MVP** | Séance 4 | Démonstration en direct |
| **Code** | 3 janv. 2027 | Dépôt Git, README, installation par docker compose ou script unique, jeux de test, commits de chaque membre |
| **Rapport final** | 3 janv. 2027 | 20 à 30 pages : contexte, architecture, résultats chiffrés, limites, sécurité et éthique |
| **Vidéo de secours** | 3 janv. 2027 | 3 minutes, en cas de panne pendant la démonstration |
| **Soutenance** | 4–7 janv. 2027 | Supports et démonstration |

### Livrables propres au sujet

- Modèle du graphe : nœuds et relations.
- Inventaire fictif.
- Exemple de bulletin de priorités.

## 9. Planning et jalons

| Séance | Semaine | Attendu |
|---|---|---|
| 1 | 9–14 nov. 2026 | Lancement : sujets, équipes, attribution, initiation |
| 2 | 16–21 nov. 2026 | **Jalon 1 : cadrage validé** — Modèle du graphe et inventaire. |
| – | 23–28 nov. 2026 | Pas de séance : contrôles continus |
| 3 | 30 nov.–5 déc. 2026 | Démonstration du squelette de bout en bout |
| 4 | 7–12 déc. 2026 | **Jalon 2 : MVP démontré en direct** — Graphe alimenté et première liste de priorités. |
| 5 | 14–19 déc. 2026 | Revue de la baseline et des premiers résultats |
| 6 | 21–26 déc. 2026 | **Jalon 3 : gel fonctionnel, résultats présentés** — Agents complets et comparaison terminée. |
| 7 | 28 déc. 2026–2 janv. 2027 | Répétition générale chronométrée |
| **Dépôt** | 3 janv. 2027 | Rapport, code, supports et vidéo de secours |
| **Soutenance** | 4–7 janv. 2027 | 15 min de présentation et de démonstration, 10 min de questions |

*Les tâches précises de chaque semaine sont fixées en séance et notées dans la fiche d'avancement.*

## 10. Évaluation

| Critère | Points sur 20 |
|---|---|
| Démonstration : le système fonctionne et respecte les exigences | 5 |
| Évaluation : protocole rigoureux, baseline, résultats reproductibles | 5 |
| Sécurité, gouvernance et analyse honnête des limites | 3 |
| Suivi : tâches hebdomadaires tenues, fiches, jalons | 3 |
| Rapport et qualité du code | 2 |
| Soutenance et réponses aux questions | 2 |
| **Total** | **20** |

## 11. Lien avec les cours

Le projet s'appuie sur des modules déjà suivis. Il prolonge aussi des modules du S9 qui se déroulent en parallèle, et demande quelques notions à acquérir en autonomie.

### Modules déjà suivis

| Module | Semestre | Utilisé dans le projet pour |
|---|---|---|
| **NoSQL** | S7 | Bases orientées graphe |
| **Architectures des données** | S8 | Ingestion de sources hétérogènes |
| **Système d'information décisionnel** | S8 | Indicateurs et bulletin de priorités |
| **Programmation Python et Framework** | S6 | Collecte via les API |

### Modules du S9 suivis en parallèle

Leur contenu arrive pendant le projet : anticiper les notions utiles avec les supports de cours ou la documentation.

- Traitement Automatique du Langage Naturel (S9)

### À apprendre en autonomie

Non couvert par le cursus : à travailler pendant les semaines 1 et 2, à partir de la documentation officielle.

- Neo4j et Cypher, si non vus en cours
- CVE, CPE, CVSS, EPSS, KEV (introduits en séance 1)

## 12. Prérequis et notions à acquérir

- Bases de données orientées graphe et Cypher.
- CVE, CPE, CVSS et EPSS (introduits en séance 1).
- Évaluation d'un classement : rang, précision@k.

## 13. Risques et parades

| Risque | Parade |
|---|---|
| Limites de débit de l'API NVD | Télécharger une fois et travailler sur une copie locale. |
| Correspondance entre logiciels et CPE difficile | Choisir des logiciels courants et documenter la correspondance. |

## 14. Références

- [NVD](https://nvd.nist.gov/)
- [EPSS](https://www.first.org/epss/)
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Neo4j](https://neo4j.com/)
- [LangGraph](https://www.langchain.com/langgraph)

## 15. Validation du cahier des charges

Validé à la séance 2 (jalon 1). Toute modification ultérieure du périmètre est notée dans la fiche d'avancement.

| Date | Encadrement : Pr. Lalla Amina Charaf | Équipe (noms, signatures) |
|---|---|---|
| | | |

---

## Annexe : modèle de fiche d'avancement

À déposer la veille de chaque séance, une page maximum.

| | |
|---|---|
| **Équipe / sujet** | |
| **Séance n°** | |
| **Fait cette semaine** | |
| **Non fait, et pourquoi** | |
| **Point de blocage** | |
| **Dernière mesure obtenue** | |
| **Lien vers le code (commit)** | |
| **Tâches fixées pour la semaine suivante** | |
