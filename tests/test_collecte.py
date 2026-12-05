import csv
import io
import json
import zipfile

from conftest import LOG4J, TOMCAT, item_nvd
from i6_b11.collecte import attack, epss, nvd


def test_analyser_cve_prefere_la_mesure_primary_et_ignore_les_cwe_nvd():
    v = nvd.analyser_cve(item_nvd("CVE-2021-0001", cvss=9.8)["cve"], (LOG4J,))
    assert (v.cvss, v.cvss_version, v.severite) == (9.8, "3.1", "CRITICAL")
    assert v.description == "Description"
    assert v.cwe == ("CWE-79",)
    assert v.publiee == "2021-01-01"


def test_cvss_v2_en_dernier_recours():
    cve = item_nvd("CVE-1")["cve"]
    cve["metrics"] = {"cvssMetricV2": [{"type": "Primary", "baseSeverity": "HIGH", "cvssData": {"baseScore": 7.5}}]}
    assert nvd.analyser_cve(cve, ()).cvss_version == "2.0"
    cve["metrics"] = {}
    assert nvd.analyser_cve(cve, ()).cvss is None


def test_cle_version():
    assert nvd.cle_version("2.4.49") < nvd.cle_version("2.4.50") < nvd.cle_version("2.10")
    assert nvd.cle_version("8.2p1") > nvd.cle_version("8.2")


def test_cpes_affectes_version_exacte_et_plages():
    matches = [
        {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "2.0",
            "versionEndExcluding": "2.15.0",
        },
        {"vulnerable": True, "criteria": "cpe:2.3:a:apache:tomcat:9.0.31:*:*:*:*:*:*:*"},
        {"vulnerable": False, "criteria": "cpe:2.3:a:apache:tomcat:9.0.30:*:*:*:*:*:*:*"},
    ]
    assert nvd.cpes_affectes(item_nvd("CVE-1", matches=matches), [LOG4J, TOMCAT]) == [LOG4J]
    hors_plage = [{**matches[0], "versionEndExcluding": "2.14.0"}]
    assert nvd.cpes_affectes(item_nvd("CVE-1", matches=hors_plage), [LOG4J]) == []


def test_lire_nvd_fusionne_filtre_date_de_gel_et_ajouts(tmp_path):
    for cpe, items in {
        LOG4J: [item_nvd("CVE-2021-1"), item_nvd("CVE-2026-9", published="2026-12-01T00:00:00")],
        TOMCAT: [item_nvd("CVE-2021-1")],
    }.items():
        chemin = nvd.fichier_cpe(tmp_path, cpe)
        chemin.parent.mkdir(parents=True, exist_ok=True)
        chemin.write_text(json.dumps({"cpe": cpe, "vulnerabilities": items}), encoding="utf-8")

    tout = nvd.lire_nvd(tmp_path, [LOG4J, TOMCAT])
    assert set(tout) == {"CVE-2021-1", "CVE-2026-9"}
    assert tout["CVE-2021-1"].cpes == tuple(sorted([LOG4J, TOMCAT]))

    gele = nvd.lire_nvd(tmp_path, [LOG4J, TOMCAT], date_gel="2026-11-15")
    assert set(gele) == {"CVE-2021-1"}

    nvd.enregistrer_ajout(tmp_path, item_nvd("CVE-2026-9", published="2026-12-01T00:00:00"), [LOG4J])
    assert "CVE-2026-9" in nvd.lire_nvd(tmp_path, [LOG4J, TOMCAT], date_gel="2026-11-15")


def test_extraire_techniques_ignore_revoquees():
    stix = {
        "objects": [
            {"type": "x-mitre-collection", "x_mitre_version": "20.1"},
            {
                "type": "attack-pattern",
                "name": "Exploit Public-Facing Application",
                "kill_chain_phases": [{"phase_name": "initial-access"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1190"}],
            },
            {
                "type": "attack-pattern",
                "name": "Ancienne",
                "revoked": True,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}],
            },
        ]
    }
    techniques, version = attack.extraire_techniques(stix)
    assert version == "20.1"
    assert techniques == {"T1190": {"nom": "Exploit Public-Facing Application", "tactiques": ["initial-access"]}}


def test_extraire_capec_relie_cwe_et_techniques_connues():
    tampon = io.StringIO()
    w = csv.DictWriter(tampon, fieldnames=["'ID", "Related Weaknesses", "Taxonomy Mappings"])
    w.writeheader()
    w.writerow(
        {
            "'ID": "1",
            "Related Weaknesses": "::79::80::",
            "Taxonomy Mappings": "TAXONOMY NAME:ATTACK:ENTRY ID:1539:ENTRY NAME:x::"
            "TAXONOMY NAME:ATTACK:ENTRY ID:9999:ENTRY NAME:inconnue::",
        }
    )
    w.writerow({"'ID": "2", "Related Weaknesses": "::20::", "Taxonomy Mappings": ""})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("1000.csv", tampon.getvalue())
    assert attack.extraire_capec(archive.getvalue(), {"T1539"}) == {"CWE-79": ["T1539"], "CWE-80": ["T1539"]}


class _ClientFactice:
    def __init__(self):
        self.appels = 0

    def get(self, url, params=None):
        self.appels += 1
        cves = params["cve"].split(",")

        class R:
            def json(self_inner):
                return {"data": [{"cve": c, "epss": "0.5", "percentile": "0.9", "date": "2026-12-04"} for c in cves]}

        return R()


def test_epss_ne_retelecharge_que_les_manquants(tmp_path):
    client = _ClientFactice()
    epss.telecharger_epss(client, ["CVE-1", "CVE-2"], tmp_path)
    epss.telecharger_epss(client, ["CVE-1", "CVE-2", "CVE-3"], tmp_path)
    assert client.appels == 2
    lu = epss.lire_epss(tmp_path)
    assert set(lu) == {"CVE-1", "CVE-2", "CVE-3"}
    assert lu["CVE-3"].probabilite == 0.5
