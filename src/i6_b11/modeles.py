"""Objets du domaine, indépendants des sources et de Neo4j."""

from __future__ import annotations

from dataclasses import dataclass

CRITICITES = {1: "faible", 2: "moyenne", 3: "élevée", 4: "critique"}


@dataclass(frozen=True, slots=True)
class Actif:
    id: str
    nom: str
    type: str
    service: str
    criticite: int  # 1 (faible) à 4 (critique)
    logiciels: tuple[str, ...]  # CPE 2.3


@dataclass(frozen=True, slots=True)
class Vulnerabilite:
    cve: str
    description: str
    cvss: float | None  # score de base, 0 à 10
    cvss_version: str | None
    severite: str | None
    cwe: tuple[str, ...]
    publiee: str  # date ISO
    cpes: tuple[str, ...]  # CPE de l'inventaire affectés

    @property
    def url(self) -> str:
        return f"https://nvd.nist.gov/vuln/detail/{self.cve}"


@dataclass(frozen=True, slots=True)
class Epss:
    probabilite: float  # 0 à 1
    percentile: float  # 0 à 1
    date: str


@dataclass(frozen=True, slots=True)
class Technique:
    id: str  # ex. T1190
    nom: str
    tactiques: tuple[str, ...]

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"
