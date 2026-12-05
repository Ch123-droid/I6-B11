"""NVD : vulnérabilités, CPE, CVSS et CWE (F1).

L'API est interrogée une seule fois par CPE ; les réponses sont gardées dans `data/raw/nvd/`.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

from i6_b11.collecte.http import ClientLimite
from i6_b11.modeles import Vulnerabilite

logger = logging.getLogger(__name__)

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
# Limites publiques NVD : 5 requêtes / 30 s sans clé, 50 / 30 s avec clé.
INTERVALLE_SANS_CLE = 6.5
INTERVALLE_AVEC_CLE = 0.7
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def client_nvd(api_key: str = "") -> ClientLimite:
    if api_key:
        return ClientLimite(INTERVALLE_AVEC_CLE, headers={"apiKey": api_key})
    return ClientLimite(INTERVALLE_SANS_CLE)


def fichier_cpe(raw_dir: Path, cpe: str) -> Path:
    return raw_dir / "nvd" / (re.sub(r"[^A-Za-z0-9._-]", "_", cpe) + ".json")


def telecharger_cpe(client: ClientLimite, cpe: str, raw_dir: Path, *, forcer: bool = False) -> Path:
    cible = fichier_cpe(raw_dir, cpe)
    if cible.exists() and not forcer:
        return cible
    items: list[dict[str, Any]] = []
    debut = 0
    while True:
        donnees = client.get(
            API, params={"virtualMatchString": cpe, "resultsPerPage": PAGE, "startIndex": debut}
        ).json()
        items.extend(donnees.get("vulnerabilities", []))
        debut += donnees.get("resultsPerPage", PAGE)
        if debut >= donnees.get("totalResults", 0):
            break
    cible.parent.mkdir(parents=True, exist_ok=True)
    cible.write_text(json.dumps({"cpe": cpe, "vulnerabilities": items}), encoding="utf-8")
    logger.info("NVD %s : %d CVE", cpe, len(items))
    return cible


def telecharger_cve(client: ClientLimite, cve: str) -> dict[str, Any]:
    """Une seule CVE (démonstration A4)."""
    if not CVE_RE.match(cve):
        raise ValueError(f"identifiant CVE invalide : {cve!r}")
    donnees = client.get(API, params={"cveId": cve}).json()
    vulns = donnees.get("vulnerabilities", [])
    if not vulns:
        raise LookupError(f"{cve} introuvable dans NVD")
    return vulns[0]


def lire_nvd(raw_dir: Path, cpes: list[str], date_gel: str = "") -> dict[str, Vulnerabilite]:
    """Fusionne les copies locales : une entrée par CVE avec les CPE du parc qu'elle affecte.

    `date_gel` (AAAA-MM-JJ) fige l'instantané : les CVE publiées après sont ignorées, sauf celles
    ajoutées explicitement avec `ajouter-cve` (démonstration A4).
    """
    par_cve: dict[str, tuple[dict[str, Any], set[str]]] = {}
    for cpe in cpes:
        chemin = fichier_cpe(raw_dir, cpe)
        if not chemin.exists():
            raise FileNotFoundError(f"Copie locale absente pour {cpe} : lancer `collecter` d'abord")
        for item in json.loads(chemin.read_text(encoding="utf-8"))["vulnerabilities"]:
            cve = item["cve"]
            if date_gel and cve.get("published", "")[:10] > date_gel:
                continue
            par_cve.setdefault(cve["id"], (cve, set()))[1].add(cpe)
    ajouts = raw_dir / "nvd_ajouts"
    if ajouts.exists():  # CVE ajoutées à la main (A4) : on garde celles qui touchent le parc
        for chemin in sorted(ajouts.glob("*.json")):
            contenu = json.loads(chemin.read_text(encoding="utf-8"))
            cve = contenu["item"]["cve"]
            touches = set(contenu["cpes"]) & set(cpes)
            if touches:
                par_cve.setdefault(cve["id"], (cve, set()))[1].update(touches)
    return {
        cid: analyser_cve(cve, tuple(sorted(c)))
        for cid, (cve, c) in sorted(par_cve.items())
        if not cve.get("vulnStatus", "").startswith("Reject")
    }


def analyser_cve(cve: dict[str, Any], cpes: tuple[str, ...]) -> Vulnerabilite:
    description = next(
        (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
        "",
    )
    score, version, severite = _cvss(cve.get("metrics", {}))
    cwe = sorted(
        {
            d["value"]
            for w in cve.get("weaknesses", [])
            for d in w.get("description", [])
            if d.get("value", "").startswith("CWE-")
        }
    )
    return Vulnerabilite(
        cve=cve["id"],
        description=description,
        cvss=score,
        cvss_version=version,
        severite=severite,
        cwe=tuple(cwe),
        publiee=cve.get("published", "")[:10],
        cpes=cpes,
    )


def _cvss(metriques: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    """Score de base : CVSS 3.1, puis 3.0, 4.0, 2.0 ; la mesure « Primary » (NVD) d'abord."""
    for cle, version in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV2", "2.0"),
    ):
        mesures = metriques.get(cle) or []
        if not mesures:
            continue
        mesure = next((m for m in mesures if m.get("type") == "Primary"), mesures[0])
        data = mesure["cvssData"]
        return float(data["baseScore"]), version, data.get("baseSeverity") or mesure.get("baseSeverity")
    return None, None, None


def cle_version(version: str) -> tuple[tuple[int, int | str], ...]:
    """Clé de comparaison : `2.4.49` < `2.4.50`, `8.2p1` → (8, 2, 'p', 1)."""
    return tuple((0, int(x)) if x.isdigit() else (1, x) for x in re.findall(r"\d+|[a-z]+", version.lower()))


def _dans_plage(version: str, m: dict[str, Any]) -> bool:
    v = cle_version(version)
    bornes = (
        ("versionStartIncluding", lambda b: v >= b),
        ("versionStartExcluding", lambda b: v > b),
        ("versionEndIncluding", lambda b: v <= b),
        ("versionEndExcluding", lambda b: v < b),
    )
    return all(test(cle_version(m[cle])) for cle, test in bornes if cle in m)


def cpes_affectes(item: dict[str, Any], cpes_parc: list[str]) -> list[str]:
    """CPE du parc couverts par les configurations vulnérables d'une CVE (version exacte ou plage)."""
    matches = [
        m
        for conf in item["cve"].get("configurations", [])
        for noeud in conf.get("nodes", [])
        for m in noeud.get("cpeMatch", [])
        if m.get("vulnerable")
    ]
    touches = []
    for cpe in cpes_parc:
        part, vendeur, produit, version = cpe.split(":")[2:6]
        for m in matches:
            p = m["criteria"].split(":")
            if p[2:5] != [part, vendeur, produit]:
                continue
            if p[5] == version or (p[5] == "*" and _dans_plage(version, m)):
                touches.append(cpe)
                break
    return touches


def enregistrer_ajout(raw_dir: Path, item: dict[str, Any], cpes: list[str]) -> Path:
    cible = raw_dir / "nvd_ajouts" / f"{item['cve']['id']}.json"
    cible.parent.mkdir(parents=True, exist_ok=True)
    cible.write_text(json.dumps({"item": item, "cpes": cpes}), encoding="utf-8")
    return cible
