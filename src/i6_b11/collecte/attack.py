"""MITRE ATT&CK, relié aux vulnérabilités par la chaîne officielle MITRE CWE → CAPEC → ATT&CK (F1).

Sources : catalogue CAPEC (colonnes « Related Weaknesses » et « Taxonomy Mappings ») et
ATT&CK Enterprise (STIX) pour les noms et tactiques des techniques. Seul un extrait réduit
est gardé dans `data/raw/attack.json`.
"""

from __future__ import annotations

import csv
import io
import json
import re
import zipfile
from pathlib import Path

from i6_b11.collecte.http import ClientLimite
from i6_b11.modeles import Technique

URL_CAPEC = "https://capec.mitre.org/data/csv/1000.csv.zip"
URL_ATTACK = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
)
ATTACK_RE = re.compile(r"TAXONOMY NAME:ATTACK:ENTRY ID:([\d.]+)")


def fichier_attack(raw_dir: Path) -> Path:
    return raw_dir / "attack.json"


def telecharger_attack(client: ClientLimite, raw_dir: Path, *, forcer: bool = False) -> Path:
    cible = fichier_attack(raw_dir)
    if cible.exists() and not forcer:
        return cible
    techniques, version = extraire_techniques(client.get(URL_ATTACK).json())
    cwe_vers_t = extraire_capec(client.get(URL_CAPEC).content, set(techniques))
    cible.parent.mkdir(parents=True, exist_ok=True)
    cible.write_text(
        json.dumps(
            {"version_attack": version, "techniques": techniques, "cwe_vers_techniques": cwe_vers_t},
            ensure_ascii=False,
            indent=1,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return cible


def extraire_techniques(stix: dict) -> tuple[dict[str, dict], str]:
    techniques: dict[str, dict] = {}
    version = ""
    for obj in stix["objects"]:
        if obj.get("type") == "x-mitre-collection":
            version = obj.get("x_mitre_version", "")
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref = next(
            (r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
            None,
        )
        if ref:
            techniques[ref["external_id"]] = {
                "nom": obj["name"],
                "tactiques": sorted(p["phase_name"] for p in obj.get("kill_chain_phases", [])),
            }
    return techniques, version


def extraire_capec(zip_csv: bytes, techniques_connues: set[str]) -> dict[str, list[str]]:
    with zipfile.ZipFile(io.BytesIO(zip_csv)) as z:
        texte = io.TextIOWrapper(z.open(z.namelist()[0]), encoding="utf-8")
        lignes = list(csv.DictReader(texte))
    cwe_vers_t: dict[str, set[str]] = {}
    for ligne in lignes:
        ids = {"T" + t for t in ATTACK_RE.findall(ligne.get("Taxonomy Mappings") or "")}
        ids &= techniques_connues
        if not ids:
            continue
        for cwe in filter(None, (ligne.get("Related Weaknesses") or "").split("::")):
            cwe_vers_t.setdefault(f"CWE-{cwe}", set()).update(ids)
    return {cwe: sorted(t) for cwe, t in sorted(cwe_vers_t.items())}


def lire_attack(raw_dir: Path) -> tuple[dict[str, Technique], dict[str, list[str]]]:
    donnees = json.loads(fichier_attack(raw_dir).read_text(encoding="utf-8"))
    techniques = {tid: Technique(tid, t["nom"], tuple(t["tactiques"])) for tid, t in donnees["techniques"].items()}
    return techniques, donnees["cwe_vers_techniques"]
