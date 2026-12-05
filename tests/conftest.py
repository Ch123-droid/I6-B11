from __future__ import annotations

from pathlib import Path

import pytest

from i6_b11.modeles import Actif, Epss, Vulnerabilite

RACINE = Path(__file__).resolve().parents[1]

LOG4J = "cpe:2.3:a:apache:log4j:2.14.1"
TOMCAT = "cpe:2.3:a:apache:tomcat:9.0.30"


@pytest.fixture
def actifs() -> dict[str, Actif]:
    return {
        "A04": Actif("A04", "SRV-APP-01", "serveur", "Extranet", 4, (TOMCAT, LOG4J)),
        "A34": Actif("A34", "SRV-TEST-01", "serveur", "Développement", 1, (TOMCAT,)),
    }


@pytest.fixture
def vulns() -> dict[str, Vulnerabilite]:
    return {
        "CVE-2021-44228": Vulnerabilite(
            "CVE-2021-44228", "Log4Shell", 10.0, "3.1", "CRITICAL", ("CWE-502",), "2021-12-10", (LOG4J,)
        ),
        "CVE-2020-1938": Vulnerabilite(
            "CVE-2020-1938", "Ghostcat", 9.8, "3.1", "CRITICAL", ("CWE-269",), "2020-02-24", (TOMCAT,)
        ),
    }


@pytest.fixture
def epss() -> dict[str, Epss]:
    return {"CVE-2021-44228": Epss(0.99999, 1.0, "2026-12-04"), "CVE-2020-1938": Epss(0.9918, 0.99, "2026-12-04")}


@pytest.fixture
def cwe_vers_t() -> dict[str, list[str]]:
    return {"CWE-502": ["T1027"], "CWE-269": ["T1548"]}


def item_nvd(cve: str, *, cvss: float = 9.8, published: str = "2021-01-01T00:00:00", matches=None) -> dict:
    """Élément au format de l'API NVD 2.0."""
    return {
        "cve": {
            "id": cve,
            "published": published,
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": "Description"}],
            "metrics": {
                "cvssMetricV31": [
                    {"type": "Secondary", "cvssData": {"baseScore": 1.0, "baseSeverity": "LOW"}},
                    {"type": "Primary", "cvssData": {"baseScore": cvss, "baseSeverity": "CRITICAL"}},
                ]
            },
            "weaknesses": [{"description": [{"value": "CWE-79"}, {"value": "NVD-CWE-noinfo"}]}],
            "configurations": [{"nodes": [{"cpeMatch": matches or []}]}],
        }
    }
