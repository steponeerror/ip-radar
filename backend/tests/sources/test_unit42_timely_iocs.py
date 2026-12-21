"""unit42_timely_iocs — Unit42 timely-threat-intel 逐活动文本档(#1805)。

覆盖:计数(IP 库 + 键库)、query / query_key 逐字段、该丢的丢(参照链接
主机 / 可执行文件名 / 非法八位组 / 坏哈希)、defang 解码、活动名与描述进
extra、last_seen = 文件名日期(single_timestamp_means=last_seen)、无
extra.native_type。
"""

from pathlib import Path

from ipdb._sources._lmdb import count_path
from ipdb._sources.unit42_timely_iocs import Unit42TimelyIocsSource
from ipdb._strkeys import keys_base, rebuild_with_keys, scan_canonical_keys

_SHA256 = "02b2d470e1bd063d57603501d393c77ea8c5a4d3d68c974a13181d84798e3d1c"
_SHA1 = "4579c1a6d7edca7701bfa562d3b6184d76bf0a3e"           # 40 hex
_SHA1_TYPO = "zz79c1a6d7edca7701bfa562d3b6184d76bf0a3e"     # 非 hex → 丢

# 新式档:INDICATORS 分节 + 参照节(references 社交链不当 IOC)
_FILE_NEW = f"""2026-12-18 (Friday): Test Wave Deploys Node.js Backdoor

AUTHORS:

- Alice, Bob

REFERENCES:

- https://www.linkedin.com/posts/unit42-share-123/
- https://x.com/Unit42_Intel/status/2

NOTES:

- Observed C2 fitrecorscs[.]help in seven organizations.

INDICATORS:

SHA-256 hashes of matched MSI and dropped scripts:

- {_SHA256} (MSI file, ms-calidion.msi)
- {_SHA1} (VBScript launcher)
- {_SHA1_TYPO} (not hex, dropped)

Malicious delivery, injection, and C2 domains and URLs:

- fitrecorscs[.]help (MSI delivery domain)
- hxxp[:]//fitrecorscs[.]help/ms-calidion (MSI delivery URL)
- keywordstatic[.]com (ClickFix web-injection script host)
- hxxps[:]//keywordstatic[.]com/semantic.js
- javaw.exe or java.exe executing an unexpected JAR (file name, dropped)

Malicious delivery and C2 IP addresses:

- 96.62.217[.]74 (C2 server hosting fitrecorscs[.]help)
- 96.62.217.999 (invalid octet, dropped)
"""

# 旧式档:无 INDICATORS 标题,哈希直接列表;Received 头与可执行名不当 IOC
_FILE_OLD = f"""2023-03-22 (WEDNESDAY): SOME INDICATORS FOR EMOTET EPOCH 4 ACTIVITY

REFERENCE:

- https://twitter.com/Unit42_Intel/status/1638940003035398148

SHA256 HASHES FOR EMOTET EPOCH 4 ONENOTE DOCUMENTS:

- 49b6ecc7fc09944ad7ae6456458cbf0c9c7284ad8e371fcbd791d1e8cd809dee - Electronic form 03.22.2023.one
- regsvr32.exe -s C:\\XMkkdsZZ\\PUBWNG\\RNidR2AF.
- Received: from smtp.mavorion[.]com ([49.236.215[.]100]) - header line, dropped
"""

# 文件名不带日期:activity 用完整 stem,last_seen 不填
_FILE_NODATE = """Unit42-note.txt

- nodate[.]example.com (undated activity)

QAKBOT TRAFFIC TO LEGITIMATE DOMAINS:

- cisco.com
- 1.2.3.4

MALICIOUS URLS HOSTED ON LEGITIMATE DOMAINS:

- malicious[.]example.net (kept: heading says malicious)

INDICATORS:

- rwbxbmflwm7andgmxeo3my7mqqs6najhou7o6f7xnxjsiuirzcnab4yd.onion (tor c2)
- com.android.docks (Snow botnet package name)
"""


def _make_source(tmp_path: Path) -> Unit42TimelyIocsSource:
    d = tmp_path / "unit42_timely_iocs"
    d.mkdir()
    (d / "2026-12-18-Test-Wave-Deploys-Node_js-backdoor.txt").write_text(
        _FILE_NEW, encoding="utf-8")
    (d / "2023-03-22-some-IOCs-for-Emotet-E4-activity.txt").write_text(
        _FILE_OLD, encoding="utf-8")
    (d / "Unit42-note.txt").write_text(_FILE_NODATE, encoding="utf-8")
    src = Unit42TimelyIocsSource(data_dir=tmp_path)
    return src


def _expected_keys() -> dict[str, int]:
    """键 → 该键的证据行数(手账,与夹具逐行对得上的独立第三面)。"""
    return {
        # 哈希:新档 sha256 + sha1,旧档 sha256
        f"sha256:{_SHA256}": 1,
        f"sha1:{_SHA1}": 1,
        "sha256:49b6ecc7fc09944ad7ae6456458cbf0c9c7284ad8e371fcbd791d1e8"
        "cd809dee": 1,
        # 域名子弹行
        "fitrecorscs.help": 1,
        "keywordstatic.com": 1,
        "nodate.example.com": 1,
        # 网址子弹行(2 条;#1823 P0 起主机不派生域名键)
        "http://fitrecorscs.help/ms-calidion": 1,
        "https://keywordstatic.com/semantic.js": 1,
    }


def test_counts_and_queries(tmp_path):
    src = _make_source(tmp_path)
    n = rebuild_with_keys(src)
    # IP 库:唯一合法 IP 子弹行 96.62.217.74(Source 子类:count = 去重键数)
    assert n == 1
    assert src.health().record_count == 1
    kb = keys_base(src)
    # 手账:哈希 3 + 域名子弹 4 + 网址 2 = 9(#1823 P0 起:网址主机
    # 不派生域名键)
    assert int(count_path(kb).read_text()) == 9

    # IP 行证据逐字段
    ev = src.query("96.62.217.74")
    assert len(ev) == 1
    e = ev[0]
    assert e["classification_type"] == "blacklist"
    assert e["verdict"] == "malicious"
    assert e["last_seen"] == "2026-12-18"
    assert e["extra"]["activity"] == "Test-Wave-Deploys-Node_js-backdoor"
    assert e["extra"]["description"] == (
        "C2 server hosting fitrecorscs[.]help")

    # 域名键:只有域名子弹行自己(#1823 P0:网址主机不再派生域名键)
    rows = src.query_key("fitrecorscs.help")
    assert len(rows) == 1
    assert rows[0]["extra"].get("description") == "MSI delivery domain"
    assert rows[0]["last_seen"] == "2026-12-18"

    # 网址键:defang 解码后规范写法
    rows = src.query_key("http://fitrecorscs.help/ms-calidion")
    assert len(rows) == 1
    assert rows[0]["extra"]["description"] == "MSI delivery URL"

    # 哈希键:sha1 按长度定算法
    rows = src.query_key(f"sha1:{_SHA1}")
    assert len(rows) == 1
    assert rows[0]["classification_type"] == "malware"

    # 无日期档:域名收下,last_seen 不填
    rows = src.query_key("nodate.example.com")
    assert len(rows) == 1
    assert rows[0].get("last_seen") is None

    # 查不到的键回 []
    assert src.query_key("missing.example.com") == []


def test_dropped_rows_absent(tmp_path):
    src = _make_source(tmp_path)
    rebuild_with_keys(src)
    # 参照链接(twitter / linkedin)不进证据索引
    for key in ("https://twitter.com/Unit42_Intel/status/1638940003035398148",
                "https://www.linkedin.com/posts/unit42-share-123/"):
        assert src.query_key(key) == []
    # 可执行文件名 / Received 头域名不当 IOC
    assert src.query_key("javaw.exe") == []
    assert src.query_key("regsvr32.exe") == []
    assert src.query_key("smtp.mavorion.com") == []
    assert src.query_key("49.236.215.100") == []
    assert src.query("49.236.215.100") == {}     # IP 库同样不收(query 未命中回空 dict)
    # 坏哈希 / 非法八位组不进库
    assert src.query_key(f"sha1:{_SHA1_TYPO}") == []
    # 合法域名分节:cisco.com / 1.2.3.4 在 LEGITIMATE 标题下,丢弃;
    # MALICIOUS URLS HOSTED ON LEGITIMATE DOMAINS 标题下的行照收
    assert src.query_key("cisco.com") == []
    assert src.query("1.2.3.4") == {}
    assert src.query_key("malicious.example.net") != []
    # .onion 与 Android 包名反向域不收
    assert src.query_key(
        "rwbxbmflwm7andgmxeo3my7mqqs6najhou7o6f7xnxjsiuirzcnab4yd.onion"
    ) == []
    assert src.query_key("com.android.docks") == []
    # 非法八位组在解析面已拒(96.62.217.999 不在任何 harvest 输出里)


def test_no_native_type_in_extra(tmp_path):
    src = _make_source(tmp_path)
    rebuild_with_keys(src)
    for key in ("fitrecorscs.help", "keywordstatic.com",
                "http://fitrecorscs.help/ms-calidion",
                f"sha256:{_SHA256}", "nodate.example.com"):
        for row in src.query_key(key):
            assert "native_type" not in row["extra"]


def test_url_host_shared_infra_no_domain_key(tmp_path):
    """P0 评审(#1823):网址子弹行的主机不得派生域名键——语料里大量
    「攻击者把载荷放在良性共享基建上」的网址(www.facebook.com /
    mega.nz / discord.com / api.telegram.org / raw.githubusercontent.com /
    www.youtube.com / drive.google.com / www.dropbox.com /
    storage.googleapis.com,均为 2026-12-22 整仓实测派生误收判例),
    旧实现把这些主机当 malicious 域名键入库。修法照 threatfox 先例
    (#678 切法):域名键只在条目本身是域名类指标(域名子弹行)时出,
    网址行只出网址键。夹具域名取自评审件,不抄源码闭集。"""
    d = tmp_path / "unit42_timely_iocs"
    d.mkdir()
    hosts = [
        "www.facebook.com", "mega.nz", "discord.com", "api.telegram.org",
        "raw.githubusercontent.com", "www.youtube.com", "drive.google.com",
        "www.dropbox.com", "storage.googleapis.com",
    ]
    bullets = "\n".join(f"- https://{h}/payload.bin" for h in hosts)
    (d / "2026-12-21-Shared-infra-hosting.txt").write_text(
        "2026-12-21 (Monday): Shared infra hosting test\n\n"
        f"INDICATORS:\n\n{bullets}\n", encoding="utf-8")
    src = Unit42TimelyIocsSource(data_dir=tmp_path)
    rebuild_with_keys(src)
    kb = keys_base(src)
    domain_keys = {k for k in scan_canonical_keys(kb) if "://" not in k
                     and not k.startswith("sha")}
    assert domain_keys == set(), domain_keys
    # 网址键本身仍在(每行一个)
    assert int(count_path(kb).read_text()) == len(hosts)


def test_bare_defang_scheme_and_triple_slash_urls(tmp_path):
    """P1-1 评审(#1823):`hxxps://…`(scheme defang、斜杠裸)与
    `hxxps[:]///…`(三斜杠)旧正则全漏——语料实测 815 条。修后照收,
    多斜杠解码后坍缩。"""
    d = tmp_path / "unit42_timely_iocs"
    d.mkdir()
    (d / "2026-12-21-Bare-defang-scheme.txt").write_text(
        "2026-12-21 (Monday): bare defang scheme test\n\n"
        "INDICATORS:\n\n"
        "- hxxps://forms.yandex[.]com/u/62c3f1/success/\n"
        "- hxxp://170.130.165.42/lndex.php\n"
        "- hxxps[:]///ecolejilespoir[.]com/page/\n",
        encoding="utf-8")
    src = Unit42TimelyIocsSource(data_dir=tmp_path)
    rebuild_with_keys(src)
    kb = keys_base(src)
    from ipdb._strkeys import read_rows
    keys = set()
    for k in scan_canonical_keys(kb):
        if "://" in k:
            keys.add(k)
    assert keys == {
        "https://forms.yandex.com/u/62c3f1/success/",
        "http://170.130.165.42/lndex.php",
        "https://ecolejilespoir.com/page/",
    }, keys


def test_ip_port_hash_label_and_date_prefix_shapes(tmp_path):
    """P2-2 评审(#1823):`- ip:port`、`- SHA256 hash: <hex>`、
    `- YYYY-MM-DD: <token>` 三形旧解析全漏,照收。"""
    d = tmp_path / "unit42_timely_iocs"
    d.mkdir()
    sha = "14e41dbea375f923556a32ea86da94db9b860f8a3abaf6e56ec019febba04c5f"
    (d / "2026-12-21-Other-shapes.txt").write_text(
        "2026-12-21 (Monday): other shapes test\n\n"
        "INDICATORS:\n\n"
        "- 82.221.136.26:443 (C2 with port)\n"
        f"- SHA256 hash: {sha}\n"
        "- 2025-01-17: draytek[.]example.net (dated C2)\n"
        "- 2026-09-10: v0 - prototype (not an IOC, dropped)\n",
        encoding="utf-8")
    src = Unit42TimelyIocsSource(data_dir=tmp_path)
    n = rebuild_with_keys(src)
    assert n == 1
    ev = src.query("82.221.136.26")
    assert len(ev) == 1
    assert ev[0]["extra"]["port"] == "443"
    rows = src.query_key(f"sha256:{sha}")
    assert len(rows) == 1
    rows = src.query_key("draytek.example.net")
    assert len(rows) == 1
    assert rows[0]["extra"]["activity"] == "Other-shapes"


def test_legit_heading_keep_and_skip_shapes(tmp_path):
    sha64 = _SHA256
    """P2-1 + P0 评审(#1823):IMPERSONATING / MALICIOUS…LEGITIMATE 标题不跳
    (旧规则误杀),not malicious 节与纯 legitimate 观察节跳。"""
    d = tmp_path / "unit42_timely_iocs"
    d.mkdir()
    (d / "2026-12-21-Heading-shapes.txt").write_text(
        "2026-12-21 (Monday): heading shapes test\n\n"
        "ACTIVE DOMAIN AND URL HOSTING PAGES IMPERSONATING LEGITIMATE SERVICES:\n\n"
        "- lumma[.]example.com (phishing page impersonating brand)\n\n"
        "MALICIOUS DLL FOR STEALC SIDE-LOADED BY THE ABOVE LEGITIMATE EXE:\n\n"
        f"- {sha64}\n"
        "  (side-loaded dll)\n\n".replace("  (side-loaded dll)", "(side-loaded dll)") +
        "QAKBOT TRAFFIC TO LEGITIMATE DOMAINS:\n\n"
        "- cisco.com\n\n"
        "Visitor fingerprinting APIs (third-party, abused for recon, "
        "not malicious themselves):\n\n"
        "- ipapi[.]co\n"
        "- ipwho[.]is\n",
        encoding="utf-8")
    src = Unit42TimelyIocsSource(data_dir=tmp_path)
    rebuild_with_keys(src)
    kb = keys_base(src)
    assert "lumma.example.com" in scan_canonical_keys(kb)
    # MALICIOUS DLL 标题下的 64hex 子弹收(哈希)
    assert f"sha256:{sha64}" in scan_canonical_keys(kb)
    # 良性观察节与 not malicious 节不收
    assert "cisco.com" not in scan_canonical_keys(kb)
    assert "ipapi.co" not in scan_canonical_keys(kb)
    assert "ipwho.is" not in scan_canonical_keys(kb)
