# Données

Données publiques ou fictives uniquement (N3). Aucune donnée personnelle réelle, aucun inventaire réel d'organisation.

| Jeu | Origine | Conditions d'utilisation | Taille (instantané) | Utilisation |
|---|---|---|---|---|
| NVD (CVE, CPE, CVSS, CWE) | [API NVD 2.0](https://nvd.nist.gov/developers/vulnerabilities) | [NVD Terms of Use](https://nvd.nist.gov/developers/terms-of-use) | 1 249 CVE sur 30 CPE | Collecte, graphe (F1, F3) |
| EPSS | [API FIRST](https://www.first.org/epss/api) | [EPSS, usage libre avec citation](https://www.first.org/epss/) | 1 249 scores | Probabilité d'exploitation (F1, F6) |
| MITRE ATT&CK Enterprise | [attack-stix-data](https://github.com/mitre-attack/attack-stix-data) | [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) | v20.1, 706 techniques | Techniques d'attaque (F1, F3) |
| MITRE CAPEC | [capec.mitre.org](https://capec.mitre.org/data/downloads.html) | [CAPEC Terms of Use](https://capec.mitre.org/about/termsofuse.html) | 149 CWE reliées à ATT&CK | Lien CWE → ATT&CK |
| CISA KEV | [Catalogue KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Données publiques du gouvernement américain | catalogue 2026.12.04, 1 814 CVE | **Évaluation uniquement** (vérité terrain A1) |
| Inventaire fictif | Créé par l'équipe : `data/inventaire.csv` | — | 50 actifs, 30 logiciels | Parc (F2) |

## Copie locale

`python -m i6_b11 collecter` télécharge tout dans `data/raw/` (exclu du dépôt, ~12 Mo).
L'API NVD est interrogée **une fois** par CPE en respectant sa limite publique (une requête toutes les 6,5 s
sans clé) ; les exécutions suivantes réutilisent la copie. Instantané de référence : collecte du
5 décembre 2026, **date de gel `DATE_GEL=2026-11-15`** (les CVE publiées après sont ignorées, sauf ajout explicite A4).

## Inventaire (`data/inventaire.csv`)

Colonnes : `id`, `nom`, `type`, `service`, `criticite` (1 faible, 2 moyenne, 3 élevée, 4 critique), `logiciels` (CPE séparés par `;`).
Validation automatique : `tests/test_inventaire.py` (≥ 50 actifs, criticité 1–4, CPE bien formés, pas de doublon).

## Correspondance logiciel → CPE

Choix de logiciels courants, versions anciennes mais réalistes. Chaque CPE a été vérifié dans NVD
(nombre de CVE renvoyées par `virtualMatchString`). Écartés : Citrix ADC (aucune correspondance), Firefox 90,
GitLab 13.10 et Vim 8.0 (plusieurs centaines de CVE chacun, qui auraient écrasé le classement).

| Logiciel | CPE 2.3 | CVE |
|---|---|---:|
| Apache HTTP Server 2.4.49 | `cpe:2.3:a:apache:http_server:2.4.49` | 88 |
| Apache Log4j 2.14.1 | `cpe:2.3:a:apache:log4j:2.14.1` | 10 |
| Apache Tomcat 9.0.30 | `cpe:2.3:a:apache:tomcat:9.0.30` | 77 |
| Apache Struts 2.5.10 | `cpe:2.3:a:apache:struts:2.5.10` | 32 |
| Apache ActiveMQ 5.15.0 | `cpe:2.3:a:apache:activemq:5.15.0` | 47 |
| Apache Solr 8.2.0 | `cpe:2.3:a:apache:solr:8.2.0` | 18 |
| OpenSSH 7.4 | `cpe:2.3:a:openbsd:openssh:7.4` | 42 |
| OpenSSL 1.0.2k | `cpe:2.3:a:openssl:openssl:1.0.2k` | 54 |
| nginx 1.18.0 | `cpe:2.3:a:f5:nginx:1.18.0` | 6 |
| MySQL 5.7.30 | `cpe:2.3:a:oracle:mysql:5.7.30` | 81 |
| PostgreSQL 12.0 | `cpe:2.3:a:postgresql:postgresql:12.0` | 39 |
| PHP 7.4.0 | `cpe:2.3:a:php:php:7.4.0` | 41 |
| WordPress 5.0 | `cpe:2.3:a:wordpress:wordpress:5.0` | 72 |
| Redis 5.0.0 | `cpe:2.3:a:redis:redis:5.0.0` | 28 |
| MongoDB 4.0.0 | `cpe:2.3:a:mongodb:mongodb:4.0.0` | 21 |
| Elasticsearch 6.8.0 | `cpe:2.3:a:elastic:elasticsearch:6.8.0` | 14 |
| Samba 4.10.0 | `cpe:2.3:a:samba:samba:4.10.0` | 68 |
| Confluence Server 7.13.0 | `cpe:2.3:a:atlassian:confluence_server:7.13.0` | 13 |
| vCenter Server 6.7 | `cpe:2.3:a:vmware:vcenter_server:6.7` | 44 |
| Jenkins 2.300 | `cpe:2.3:a:jenkins:jenkins:2.300` | 100 |
| Grafana 8.0.0 | `cpe:2.3:a:grafana:grafana:8.0.0` | 39 |
| Zabbix 5.0.0 | `cpe:2.3:a:zabbix:zabbix:5.0.0` | 26 |
| Roundcube Webmail 1.4.0 | `cpe:2.3:a:roundcube:webmail:1.4.0` | 32 |
| sudo 1.8.31 | `cpe:2.3:a:sudo_project:sudo:1.8.31` | 10 |
| OpenVPN 2.4.0 | `cpe:2.3:a:openvpn:openvpn:2.4.0` | 19 |
| BIND 9.11.0 | `cpe:2.3:a:isc:bind:9.11.0` | 47 |
| Exchange Server 2016 CU19 | `cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_19` | 40 |
| FortiOS 6.0.4 | `cpe:2.3:o:fortinet:fortios:6.0.4` | 90 |
| MOVEit Transfer 2023.0.0 | `cpe:2.3:a:progress:moveit_transfer:2023.0.0` | 38 |
| 7-Zip 19.00 | `cpe:2.3:a:7-zip:7-zip:19.00` | 17 |
