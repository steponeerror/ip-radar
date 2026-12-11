"""NetAPI honeypot feed (Source subclass) — per-row multi-family classification.

Covers: attack types grouped by canonical type via the upstream family (one
Evidence per group, mirage_feed / reportedip pattern), raw attack-type slugs
preserved in native_categories, per-group first_seen / last_seen (earliest
first / latest last of the group), cves / attack (MITRE) per group in extra,
shared sensors / category / top_threat in extra, malware-host override →
malware-distribution, null asn / as_name omitted, malformed and IPv6 lines
skipped, empty threats falling back to blacklist.

Fixture rows 1-6 are VERBATIM from the live JSON Lines face (fetched
2026-12-11, 33,228 rows); rows 7-9 are synthetic edge cases (IPv6, a broken
line, an empty threats list on a documentation address).
"""
from pathlib import Path

from ipdb._sources.netapi import NetapiSource
from ipdb._sources.netapi import NETAPI_FAMILY_MAP

SAMPLE = "\n".join([
    # malware + post-login + credential-attack on one row
    '{"ip": "1.165.34.96", "category": "A", "top_threat": "mirai-loader", "first_seen": "2026-12-08T13:28:42Z", "last_seen": "2026-12-10T16:13:41Z", "country": "TW", "asn": 3462, "as_name": "HINET - Data Communication Business Group", "sensors": 2, "threats": [{"type": "malware-download", "name": "Malware download", "family": "malware", "cve": null, "mitre": ["T1105"], "first": "2026-12-08T13:28:56Z", "last": "2026-12-10T16:13:41Z", "days": 2}, {"type": "mirai-loader", "name": "Mirai-style loader", "family": "malware", "cve": null, "mitre": ["T1059.004", "T1105"], "first": "2026-12-08T13:28:43Z", "last": "2026-12-10T16:13:11Z", "days": 2}, {"type": "shell-recon", "name": "Shell reconnaissance", "family": "post-login", "cve": null, "mitre": ["T1082"], "first": "2026-12-08T13:28:43Z", "last": "2026-12-10T16:12:18Z", "days": 2}, {"type": "telnet-bruteforce", "name": "Telnet password guessing", "family": "credential-attack", "cve": null, "mitre": ["T1110.001"], "first": "2026-12-08T13:28:42Z", "last": "2026-12-10T16:12:17Z", "days": 2}]}',
    # malware-host: payload server
    '{"ip": "100.1.99.89", "category": "A", "top_threat": "malware-host", "first_seen": "2026-12-09T12:40:36Z", "last_seen": "2026-12-09T12:40:37Z", "country": "US", "asn": 701, "as_name": "UUNET - Verizon Business", "sensors": 1, "threats": [{"type": "malware-host", "name": "Malware distribution server", "family": "malware", "cve": null, "mitre": ["T1105"], "first": "2026-12-09T12:40:36Z", "last": "2026-12-09T12:40:37Z", "days": 1}]}',
    # form spam + WordPress login guessing; empty mitre list
    '{"ip": "103.146.242.224", "category": "D", "top_threat": "wp-login-bruteforce", "first_seen": "2026-11-01T13:19:22Z", "last_seen": "2026-12-09T23:25:56Z", "country": "IN", "asn": 134926, "as_name": "MICROHOST-AS - Micro Hosting Private Limited", "sensors": 1, "threats": [{"type": "form-spam", "name": "Contact and comment form spam", "family": "spam", "cve": null, "mitre": [], "first": "2026-11-08T17:31:39Z", "last": "2026-12-09T23:25:56Z", "days": 5}, {"type": "wp-login-bruteforce", "name": "WordPress login password guessing", "family": "credential-attack", "cve": null, "mitre": ["T1110.001"], "first": "2026-11-01T13:19:22Z", "last": "2026-11-08T17:31:39Z", "days": 2}]}',
    # two secret-hunting types → one scanner group
    '{"ip": "1.13.173.62", "category": "C", "top_threat": "env-file-hunting", "first_seen": "2026-11-25T03:50:52Z", "last_seen": "2026-12-10T12:39:22Z", "country": "CN", "asn": 45090, "as_name": "TENCENT-NET-AP - Shenzhen Tencent Computer Systems Company Limited", "sensors": 2, "threats": [{"type": "service-api-probe", "name": "Service API probing", "family": "secret-hunting", "cve": null, "mitre": ["T1595.003"], "first": "2026-11-30T12:52:11Z", "last": "2026-12-10T12:39:22Z", "days": 5}, {"type": "env-file-hunting", "name": ".env file hunting", "family": "secret-hunting", "cve": null, "mitre": ["T1595.003", "T1552.001"], "first": "2026-11-25T03:50:52Z", "last": "2026-12-07T04:09:44Z", "days": 2}]}',
    # web exploit with a CVE
    '{"ip": "103.11.133.235", "category": "C", "top_threat": "webmin-rce", "first_seen": "2026-12-09T06:48:01Z", "last_seen": "2026-12-09T06:48:01Z", "country": "ID", "asn": 138829, "as_name": "CAPOENG-AS-ID - PT Capoeng Digital Nusantara", "sensors": 1, "threats": [{"type": "webmin-rce", "name": "Webmin password_change.cgi RCE", "family": "web-exploit", "cve": "CVE-2019-15107", "mitre": ["T1190"], "first": "2026-12-09T06:48:01Z", "last": "2026-12-09T06:48:01Z", "days": 1}]}',
    # EDGE: null asn and as_name
    '{"ip": "13.140.199.251", "category": "B", "top_threat": "ssh-tunnel-abuse", "first_seen": "2026-12-08T07:14:13Z", "last_seen": "2026-12-09T20:34:31Z", "country": "DE", "asn": null, "as_name": null, "sensors": 3, "threats": [{"type": "ssh-bruteforce", "name": "SSH password guessing", "family": "credential-attack", "cve": null, "mitre": ["T1110.001"], "first": "2026-12-08T07:14:13Z", "last": "2026-12-09T20:34:31Z", "days": 2}, {"type": "ssh-tunnel-abuse", "name": "SSH tunnel abuse", "family": "post-login", "cve": null, "mitre": ["T1090"], "first": "2026-12-08T13:17:02Z", "last": "2026-12-08T13:17:02Z", "days": 1}]}',
    # SYNTHETIC: IPv6 (dropped), broken line (dropped), empty threats
    '{"ip": "2001:db8::1", "category": "B", "threats": [{"type": "ssh-bruteforce", "family": "credential-attack"}]}',
    '{"ip": "198.51.100.7", "category": "B", "threats": [',
    '{"ip": "198.51.100.8", "category": "B", "top_threat": "", "first_seen": "2026-12-10T00:00:00Z", "last_seen": "2026-12-10T01:00:00Z", "country": "", "asn": null, "as_name": null, "sensors": 1, "threats": []}',
]) + "\n"


def _build(tmp_path: Path) -> NetapiSource:
    (tmp_path / "netapi.jsonl").write_text(SAMPLE, encoding="utf-8")
    return NetapiSource(data_dir=tmp_path)


def test_netapi_groups_by_family(tmp_path: Path):
    s = _build(tmp_path)
    assert s.rebuild() == 7                       # 7 IPv4 rows; IPv6 + broken line dropped

    recs = s.query("1.165.34.96")
    by_type = {e["classification_type"]: e for e in recs}
    assert set(by_type) == {"infected-system", "other", "brute-force"}
    assert by_type["infected-system"]["native_categories"] == ["malware-download", "mirai-loader"]
    assert by_type["other"]["native_categories"] == ["shell-recon"]
    assert by_type["brute-force"]["native_categories"] == ["telnet-bruteforce"]
    inf = by_type["infected-system"]
    assert inf["first_seen"] == "2026-12-08T13:28:43Z"   # earliest first of the group
    assert inf["last_seen"] == "2026-12-10T16:13:41Z"    # latest last of the group
    assert inf["extra"]["attack"] == ["T1059.004", "T1105"]
    for e in recs:                                       # shared per-row fields
        assert e["verdict"] == "malicious"
        assert e["asn"] == 3462
        assert e["as_name"] == "HINET - Data Communication Business Group"
        assert e["country_code"] == "TW"
        assert e["extra"]["sensors"] == 2
        assert e["extra"]["category"] == "A"
        assert e["extra"]["top_threat"] == "mirai-loader"
        assert "cves" not in e["extra"]                  # no CVE → omitted


def test_netapi_malware_host_is_distribution(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    rec = s.query("100.1.99.89")
    assert len(rec) == 1
    assert rec[0]["classification_type"] == "malware-distribution"
    assert rec[0]["native_categories"] == ["malware-host"]


def test_netapi_spam_and_empty_mitre(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    by_type = {e["classification_type"]: e for e in s.query("103.146.242.224")}
    assert set(by_type) == {"spam", "brute-force"}
    assert by_type["spam"]["native_categories"] == ["form-spam"]
    assert "attack" not in by_type["spam"]["extra"]      # empty mitre → omitted
    assert by_type["brute-force"]["first_seen"] == "2026-11-01T13:19:22Z"


def test_netapi_secret_hunting_one_scanner_group(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    rec = s.query("1.13.173.62")
    assert len(rec) == 1
    assert rec[0]["classification_type"] == "scanner"
    assert rec[0]["native_categories"] == ["service-api-probe", "env-file-hunting"]
    assert rec[0]["extra"]["attack"] == ["T1552.001", "T1595.003"]


def test_netapi_web_exploit_carries_cve(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    rec = s.query("103.11.133.235")
    assert len(rec) == 1
    assert rec[0]["classification_type"] == "exploit"
    assert rec[0]["extra"]["cves"] == ["CVE-2019-15107"]


def test_netapi_null_asn_omitted(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    recs = s.query("13.140.199.251")
    assert {e["classification_type"] for e in recs} == {"brute-force", "other"}
    for e in recs:
        assert "asn" not in e and "as_name" not in e
        assert e["country_code"] == "DE"


def test_netapi_empty_threats_fallback_and_dropped_lines(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    rec = s.query("198.51.100.8")
    assert len(rec) == 1
    assert rec[0]["classification_type"] == "blacklist"
    assert "country_code" not in rec[0]                  # empty country → omitted
    assert "native_categories" not in rec[0]
    assert not s.query("198.51.100.7")                    # broken JSON line dropped


def test_netapi_family_map_covers_upstream_vocabulary():
    """The upstream family vocabulary is closed (8 values on 2026-12-11);
    a rename or a new family must trip this, not fall to 'other' silently."""
    assert set(NETAPI_FAMILY_MAP) == {
        "credential-attack", "service-exploit", "web-exploit", "malware",
        "secret-hunting", "post-login", "spam", "service-scan",
    }
