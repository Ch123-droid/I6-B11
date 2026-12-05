# Score de priorité (F6)

Implémentation : `src/i6_b11/score.py` · tests : `tests/test_score.py`.

## Formule

```
priorité(v) = gravité(v) × probabilité(v) × criticité(v)        ∈ [0, 1]
```

| Facteur | Calcul | Source | Valeur si absente |
|---|---|---|---|
| gravité | score CVSS de base / 10 (CVSS 3.1, sinon 3.0, 4.0, 2.0 ; mesure *Primary* de NVD d'abord) | NVD | 0,5 (neutre) |
| probabilité | EPSS : probabilité d'exploitation dans les 30 jours | FIRST | 0 |
| criticité | plus haute criticité métier des actifs touchés / 4 | inventaire | — (toujours définie) |

Le produit se lit comme un risque : **impact × vraisemblance × valeur de l'actif**. Un facteur
nul annule le score : une vulnérabilité grave mais jamais exploitée passe derrière une
vulnérabilité moyenne activement exploitée sur un actif critique.

Égalités départagées par la gravité, puis par l'identifiant CVE (ordre déterministe).

## Règles

- **KEV n'entre pas dans le score** : il sert uniquement de vérité terrain (A1).
- La formule a été fixée **avant** la mesure A1 et n'a pas été ajustée sur KEV.
- Baseline comparée : tri par CVSS seul.

## Limites

- EPSS est lui-même entraîné sur des signaux d'exploitation : une partie du gain mesuré
  contre KEV vient de cette corrélation (voir l'analyse complémentaire « EPSS seul » dans le README).
- La criticité est déclarative (inventaire fictif) : elle change l'ordre entre actifs, pas la
  probabilité d'exploitation.
