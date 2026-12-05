"""Vérification des sources des recommandations (A3).

Chaque affirmation de la justification est recontrôlée contre les **copies locales des sources**
(NVD, EPSS, ATT&CK/CAPEC, inventaire), indépendamment du graphe :
- au moins une citation, et uniquement des étiquettes autorisées ;
- CVE citée = CVE de la recommandation, présente dans la copie NVD ;
- valeur CVSS citée = valeur NVD ; valeur EPSS citée = valeur EPSS (à l'arrondi affiché près) ;
- techniques citées reliées à la CVE par CWE → CAPEC → ATT&CK ;
- actifs cités présents dans l'inventaire et exécutant un logiciel affecté.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from i6_b11.modeles import Actif, Epss, Vulnerabilite

ETIQUETTE_RE = re.compile(r"\[(NVD|EPSS|Inventaire|ATT&CK (T\d{4}(?:\.\d{3})?))\]")
CROCHETS_RE = re.compile(r"\[([^\]]+)\]")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
ACTIF_RE = re.compile(r"\bA\d{2}\b")
CVSS_RE = re.compile(r"(?<!\[)CVSS[^0-9\[\]]{0,30}(\d{1,2}(?:[.,]\d)?)")
EPSS_RE = re.compile(r"(?<!\[)EPSS[^0-9\[\]]{0,40}(\d+(?:[.,]\d+)?)\s*(%)?")


@dataclass
class Verification:
    cve: str
    valide: bool
    problemes: list[str] = field(default_factory=list)


def _nombre(texte: str) -> float:
    return float(texte.replace(",", "."))


def _decimales(texte: str) -> int:
    texte = texte.replace(",", ".")
    return len(texte.split(".")[1]) if "." in texte else 0


def verifier(
    cve: str,
    texte: str,
    vulns: dict[str, Vulnerabilite],
    epss: dict[str, Epss],
    cwe_vers_t: dict[str, list[str]],
    actifs: dict[str, Actif],
) -> Verification:
    p: list[str] = []
    v = vulns.get(cve)
    if v is None:
        return Verification(cve, False, ["CVE absente de la copie NVD"])

    citations = ETIQUETTE_RE.findall(texte)
    if not citations:
        p.append("aucune citation de source")
    for brut in CROCHETS_RE.findall(texte):
        if not ETIQUETTE_RE.fullmatch(f"[{brut}]"):
            p.append(f"étiquette non autorisée [{brut}]")

    for autre in set(CVE_RE.findall(texte)) - {cve}:
        p.append(f"CVE étrangère citée : {autre}")

    for valeur in CVSS_RE.findall(texte):
        if v.cvss is None or abs(_nombre(valeur) - v.cvss) > 0.05:
            p.append(f"CVSS cité {valeur} ≠ NVD {v.cvss}")

    e = epss.get(cve)
    for valeur, pourcent in EPSS_RE.findall(texte):
        if e is None:
            p.append("EPSS cité mais absent de la source")
            continue
        attendu = e.probabilite * (100 if pourcent else 1)
        tolerance = 0.5 * 10 ** -_decimales(valeur) + 1e-9
        if abs(_nombre(valeur) - attendu) > tolerance:
            p.append(f"EPSS cité {valeur}{pourcent} ≠ source {attendu:.4f}")

    techniques_reliees = {t for c in v.cwe for t in cwe_vers_t.get(c, [])}
    for t in set(TECH_RE.findall(texte)):
        if t not in techniques_reliees:
            p.append(f"technique {t} non reliée à {cve}")

    for aid in set(ACTIF_RE.findall(texte)):
        a = actifs.get(aid)
        if a is None:
            p.append(f"actif {aid} absent de l'inventaire")
        elif not set(a.logiciels) & set(v.cpes):
            p.append(f"actif {aid} n'exécute aucun logiciel affecté")

    return Verification(cve, not p, p)
