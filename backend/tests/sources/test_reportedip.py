"""ReportedIP (Source subclass) — per-row multi-code classification + N-evidence.

Covers: IPv6 行采入 v6 族(rebuild() 返回 n4,计数不变), codes grouped by
canonical type (one evidence per group),
official category names in native_categories (codes 1-58 all documented per
reportedip.com v2/categories API), confidence → Evidence.confidence,
last_reported → first_seen parse. Native sub-categories ride first-class in
native_categories (design: native-category-preservation).
"""
from pathlib import Path

from ipdb._sources.reportedip import ReportedIPSource

SAMPLE = (
    "ip,confidence,categories,last_reported\n"
    '1.4.221.22,100,"18;31;55","2026-07-02 11:18:40"\n'        # 18,31→brute-force; 55→scanner → 2 evidence
    '1.12.55.42,86,"15;18;31;55","2026-08-07 04:08:01"\n'      # 15→exploit, 18,31→brute-force, 55→scanner → 3 evidence
    '2.56.248.212,90,"31","2026-08-01 10:00:00"\n'             # 31→brute-force → 1 evidence
    '2a06:6440:0:2c94::1,100,"14;15;33;18;31;4","2026-07-07 05:08:37"\n'  # IPv6 → v6 族(不在 n4 计数)
    '9.10.11.12,75,"4;6","2026-08-09 12:00:00"\n'              # 4,6→ddos → 1 ddos evidence
)


def test_reportedip_grouped_by_canonical_with_official_names(tmp_path: Path):
    (tmp_path / "reportedip.csv").write_text(SAMPLE)
    s = ReportedIPSource(data_dir=tmp_path)
    assert s.rebuild() == 4                        # 4 IPv4 IPs;IPv6 行入 v6 族,n4 计数不变

    # 1.4.221.22: 18,31→brute-force, 55→scanner
    one = s.query("1.4.221.22")
    assert len(one) == 2
    by_type = {e["classification_type"]: e for e in one}
    assert set(by_type) == {"brute-force", "scanner"}
    assert by_type["brute-force"]["native_categories"] == ["Brute-Force", "WP Login Brute Force"]
    assert by_type["scanner"]["native_categories"] == ["WP User Enumeration"]
    for e in one:                                            # shared per-row fields on every evidence
        assert e["confidence"] == 100
        assert e["last_seen"] == "2026-07-02T11:18:40"
        assert "first_seen" not in e               # #523:单时间源不再双填
        assert e["verdict"] == "malicious"
        assert "native_type" not in (e.get("extra") or {})

    # 1.12.55.42: 15→exploit, 18,31→brute-force, 55→scanner
    two = s.query("1.12.55.42")
    assert len(two) == 3
    by_type2 = {e["classification_type"]: e for e in two}
    assert set(by_type2) == {"exploit", "brute-force", "scanner"}
    assert by_type2["exploit"]["native_categories"] == ["Hacking"]
    assert by_type2["brute-force"]["native_categories"] == ["Brute-Force", "WP Login Brute Force"]
    assert by_type2["scanner"]["native_categories"] == ["WP User Enumeration"]


def test_reportedip_code23_iot_maps_infected_system(tmp_path: Path):
    """code 23 = IoT Targeted(被盯上/已感染的 IoT 主机)→ infected-system
    (IntelMQ 官方型;曾落方言 botnet,P1 2026-09-05 迁移)。"""
    header = "ip,confidence,categories,last_reported\n"
    row = '1.4.221.22,100,"23","2026-07-02 11:18:40"\n'
    (tmp_path / "reportedip.csv").write_text(header + row)
    s = ReportedIPSource(data_dir=tmp_path)
    s.rebuild()
    rec = s.query("1.4.221.22")[0]
    assert rec["classification_type"] == "infected-system"
    assert rec["native_categories"] == ["IoT Targeted"]


def test_reportedip_wp_code_classified_not_other(tmp_path: Path):
    """A WordPress code (31 = WP Login Brute Force) classifies as brute-force,
    not 'other' — the 31-58 range is officially documented (not unpublished)."""
    (tmp_path / "reportedip.csv").write_text(SAMPLE)
    s = ReportedIPSource(data_dir=tmp_path)
    s.rebuild()
    bf = s.query("2.56.248.212")
    assert len(bf) == 1
    assert bf[0]["classification_type"] == "brute-force"      # 31 → brute-force, NOT other
    assert bf[0]["native_categories"] == ["WP Login Brute Force"]
    assert "native_type" not in (bf[0].get("extra") or {})


def test_reportedip_same_type_codes_collected(tmp_path: Path):
    (tmp_path / "reportedip.csv").write_text(SAMPLE)
    s = ReportedIPSource(data_dir=tmp_path)
    s.rebuild()
    ddos = s.query("9.10.11.12")
    assert len(ddos) == 1                                    # codes 4,6 both ddos → 1 evidence
    assert ddos[0]["classification_type"] == "ddos"
    assert ddos[0]["native_categories"] == ["DDoS Attack", "Ping of Death"]  # 4,6 distinct names, same canonical


def test_reportedip_ipv6_harvested(tmp_path: Path):
    """IPv6 rows are harvested too (dual-family; bare address → v6 env)."""
    (tmp_path / "reportedip.csv").write_text(SAMPLE)
    s = ReportedIPSource(data_dir=tmp_path)
    ips = [ip for ip, _ in s.harvest()]
    assert "2a06:6440:0:2c94::1" in ips                  # yielded at harvest
    assert "1.4.221.22" in ips                           # IPv4 kept


def test_reportedip_codes_59_to_63_mapped_not_other(tmp_path):
    """#1132:上游新增码 59-63 各有一条映射 + 官方英文名(2026-12-15
    v2/categories 核对),不再落 other / 裸数字。"""
    header = "ip,confidence,categories,last_reported\n"
    rows = (
        '45.61.180.1,80,"59","2026-12-14 00:00:00"\n'
        '45.61.180.2,80,"60","2026-12-14 00:00:00"\n'
        '45.61.180.3,80,"61","2026-12-14 00:00:00"\n'
        '45.61.180.4,80,"62","2026-12-14 00:00:00"\n'
        '45.61.180.5,80,"63","2026-12-14 00:00:00"\n'
    )
    (tmp_path / "reportedip.csv").write_text(header + rows)
    s = ReportedIPSource(data_dir=tmp_path)
    s.rebuild()
    expect = {
        "45.61.180.1": ("brute-force", "Honeytoken Triggered"),  # 凭据滥用 → brute-force 槽
        "45.61.180.2": ("malware", "Webshell Access"),           # 后门/木马家族
        "45.61.180.3": ("scanner", "Indiscriminate Scan"),
        "45.61.180.4": ("scanner", "Source Code Disclosure"),    # 侦察探测,同 58 先例
        "45.61.180.5": ("scanner", "Spider Trap"),               # 低威胁爬虫,同 48 先例
    }
    for ip, (t, name) in expect.items():
        recs = s.query(ip)
        assert len(recs) == 1, ip
        assert recs[0]["classification_type"] == t, ip
        assert recs[0]["native_categories"] == [name], ip


def test_reportedip_last_reported_fills_last_seen_only(tmp_path):
    """#523 裁决 Q27:last_reported → last_seen 只写一处,不再双填 first_seen
    (时钟按 last_seen 优先,分数与旧双填同值)。"""
    header = "ip,confidence,categories,last_reported\n"
    row = '1.4.221.22,100,"18;31","2026-07-02 11:18:40"\n'
    (tmp_path / "reportedip.csv").write_text(header + row)
    s = ReportedIPSource(data_dir=tmp_path)
    s.rebuild()
    rec = s.query("1.4.221.22")[0]
    assert rec["last_seen"] == "2026-07-02T11:18:40"
    assert "first_seen" not in rec


def test_reportedip_content_guard_accepts_v6_only_body(tmp_path):
    """#1281 行为不变钉住(review-1281-r2 P1-A 所有者裁定:第一轮收紧
    到只认 IPv4 的理由不成立——harvest 的 IPv6 行也收,上游
    blacklist-all.csv 本就是双族清单,回退到不限版本)。只有 IPv6 的
    正文放行(返回 None);垃圾行(可解析 IP 一条没有)仍拒。"""
    s = ReportedIPSource(data_dir=tmp_path)
    v6_only = ('ip,confidence,categories,last_reported\n'
               '2a06:6440:0:2c94::1,100,"31","2026-07-07 05:08:37"\n')
    assert s.validate_content(v6_only.splitlines()) is None
    junk = ('ip,confidence,categories,last_reported\n'
            'not-an-ip,100,"31","2026-07-07 05:08:37"\n')
    assert s.validate_content(junk.splitlines()) == "no record-shaped row"
    assert s.validate_content(SAMPLE.splitlines()) is None
