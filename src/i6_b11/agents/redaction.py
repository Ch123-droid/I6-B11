"""Agent de rédaction (F5) : bulletin de priorités où chaque recommandation cite ses sources.

Les faits (scores, actifs, techniques) viennent du graphe ; le modèle ne rédige que la
justification, et doit citer chaque fait avec une étiquette de source vérifiable (A3).
Sans modèle (LLM_PROVIDER=aucun), une justification déterministe est produite.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import date
from typing import Any

from neo4j import Driver

from i6_b11.graphe import detail
from i6_b11.llm import ClientLLM
from i6_b11.modeles import CRITICITES, Technique
from i6_b11.score import Priorite

MAX_ACTIFS_CITES = 5
MAX_TECHNIQUES_CITEES = 3

SYSTEME = """Tu rédiges, en français, la justification d'une recommandation de correctif pour un bulletin
de sécurité. Utilise UNIQUEMENT les faits fournis, sans rien inventer ni arrondir autrement.
Écris 2 ou 3 phrases. Après chaque fait, cite sa source entre crochets, exactement sous l'une
de ces formes : [NVD], [EPSS], [Inventaire] ou [ATT&CK Txxxx] avec l'identifiant fourni.
Ne cite que les identifiants d'actifs et de techniques fournis."""


@dataclass
class Source:
    cle: str  # NVD, EPSS, Inventaire, ATT&CK T1190
    url: str


@dataclass
class Recommandation:
    rang: int
    cve: str
    score: float
    gravite: float
    probabilite: float
    criticite: float
    cvss: float | None
    severite: str | None
    epss: float | None
    epss_percentile: float | None
    description: str
    actifs: list[dict[str, Any]]
    logiciels: list[str]
    techniques: list[dict[str, str]]
    action: str
    justification: str = ""
    sources: list[Source] = field(default_factory=list)


def construire(driver: Driver, priorites: list[Priorite], top: int) -> list[Recommandation]:
    recos = []
    for rang, p in enumerate(priorites[:top], start=1):
        d = detail(driver, p.cve)
        if d is None:
            continue
        v = d["vuln"]
        techniques = d["techniques"][:MAX_TECHNIQUES_CITEES]
        produits = sorted({c.split(":")[4] + " " + c.split(":")[5] for c in d["logiciels"]})
        recos.append(
            Recommandation(
                rang=rang,
                cve=p.cve,
                score=p.score,
                gravite=p.gravite,
                probabilite=p.probabilite,
                criticite=p.criticite,
                cvss=v.get("cvss"),
                severite=v.get("severite"),
                epss=v.get("epss"),
                epss_percentile=v.get("epss_percentile"),
                description=v.get("description", ""),
                actifs=d["actifs"],
                logiciels=d["logiciels"],
                techniques=techniques,
                action=f"Mettre à jour {', '.join(produits)} vers une version corrigée sur "
                f"{len(d['actifs'])} actif(s), après validation humaine (N6).",
                sources=[
                    Source("NVD", f"https://nvd.nist.gov/vuln/detail/{p.cve}"),
                    Source("EPSS", f"https://api.first.org/data/v1/epss?cve={p.cve}"),
                    Source("Inventaire", "data/inventaire.csv"),
                    *(Source(f"ATT&CK {t['id']}", Technique(t["id"], t["nom"], ()).url) for t in techniques),
                ],
            )
        )
    return recos


def faits(r: Recommandation) -> dict[str, Any]:
    return {
        "cve": r.cve,
        "cvss": r.cvss,
        "severite": r.severite,
        "epss_pourcentage": None if r.epss is None else round(r.epss * 100, 2),
        "actifs": [
            {"id": a["id"], "nom": a["nom"], "criticite": CRITICITES[a["criticite"]]}
            for a in r.actifs[:MAX_ACTIFS_CITES]
        ],
        "nombre_actifs": len(r.actifs),
        "techniques": r.techniques,
        "resume_nvd": r.description[:400],
    }


def justification_modele(llm: ClientLLM, r: Recommandation) -> str:
    return llm.discuter(
        [
            {"role": "system", "content": SYSTEME},
            {"role": "user", "content": json.dumps(faits(r), ensure_ascii=False)},
        ],
        max_jetons=220,
    )


def justification_gabarit(r: Recommandation) -> str:
    f = faits(r)
    cvss = "non publié" if r.cvss is None else f"{r.cvss}"
    epss = "non disponible" if f["epss_pourcentage"] is None else f"{f['epss_pourcentage']} %"
    a = r.actifs[0]
    phrases = [
        f"{r.cve} a un score CVSS de {cvss} [NVD] et une probabilité d'exploitation EPSS de {epss} [EPSS].",
        f"Elle touche {len(r.actifs)} actif(s), dont {a['id']} ({a['nom']}) de criticité "
        f"{CRITICITES[a['criticite']]} [Inventaire].",
    ]
    if r.techniques:
        t = r.techniques[0]
        phrases.append(f"Elle peut servir la technique {t['id']} ({t['nom']}) [ATT&CK {t['id']}].")
    return " ".join(phrases)


def rediger(recos: list[Recommandation], llm: ClientLLM | None) -> list[Recommandation]:
    for r in recos:
        r.justification = justification_modele(llm, r) if llm else justification_gabarit(r)
    return recos


def bulletin_markdown(recos: list[Recommandation], meta: dict[str, str]) -> str:
    lignes = [
        "# Bulletin de priorités",
        "",
        f"Généré le {meta.get('date', date.today().isoformat())} · commit `{meta.get('commit', '?')}` · "
        f"rédaction : {meta.get('redaction', '?')}",
        f"Parc fictif : {meta.get('actifs', '?')} actifs · {meta.get('vulns', '?')} vulnérabilités corrélées · "
        "score = gravité (CVSS/10) × probabilité (EPSS) × criticité (/4), voir `docs/score_priorite.md`.",
        "",
        "> Recommandations uniquement : aucun correctif n'est appliqué automatiquement (N6).",
        "",
        "| Rang | CVE | Score | CVSS | EPSS | Actifs (criticité max) |",
        "|---:|---|---:|---:|---:|---|",
    ]
    for r in recos:
        epss = "–" if r.epss is None else f"{r.epss * 100:.2f} %"
        lignes.append(
            f"| {r.rang} | [{r.cve}](https://nvd.nist.gov/vuln/detail/{r.cve}) | {r.score:.4f} | "
            f"{r.cvss if r.cvss is not None else '–'} | {epss} | {len(r.actifs)} "
            f"({CRITICITES[r.actifs[0]['criticite']]}) |"
        )
    for r in recos:
        noms = ", ".join(f"{a['id']} {a['nom']}" for a in r.actifs[:MAX_ACTIFS_CITES])
        reste = len(r.actifs) - MAX_ACTIFS_CITES
        lignes += [
            "",
            f"## {r.rang}. {r.cve} · score {r.score:.4f}",
            "",
            f"**Action :** {r.action}",
            "",
            f"**Actifs :** {noms}{f' et {reste} autre(s)' if reste > 0 else ''}",
            "",
            f"**Justification :** {r.justification}",
            "",
            "**Sources :** " + " · ".join(f"[{s.cle}]({s.url})" for s in r.sources),
        ]
    return "\n".join(lignes) + "\n"


def en_json(recos: list[Recommandation]) -> str:
    return json.dumps([asdict(r) for r in recos], ensure_ascii=False, indent=1)
