"""unit42_timely_iocs — Unit42 timely-threat-intel 逐活动文本档(#1805)。

覆盖:计数(IP 库 + 键库)、query / query_key 逐字段、该丢的丢(参照链接
主机 / 可执行文件名 / 非法八位组 / 坏哈希)、defang 解码、活动名与描述进
extra、last_seen = 文件名日期(single_timestamp_means=last_seen)、无
extra.native_type。
"""

from pathlib import Path

from ipdb._sources._lmdb import count_path
from ipdb._sources.unit42_timely_iocs import Unit42TimelyIocsSource
from ipdb._strkeys import keys_base, rebuild_with_keys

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
        # 网址子弹行(2 条)+ 网址主机派生域名(2 条,共用网址证据)
        "http://fitrecorscs.help/ms-calidion": 1,
        "https://keywordstatic.com/semantic.js": 1,
        # fitrecorscs.help 与 keywordstatic.com 各多一条派生域名证据
        # (上面域名行的计数里没含这两条,这里单独对账总行数)
    }


def test_counts_and_queries(tmp_path):
    src = _make_source(tmp_path)
    n = rebuild_with_keys(src)
    # IP 库:唯一合法 IP 子弹行 96.62.217.74(Source 子类:count = 去重键数)
    assert n == 1
    assert src.health().record_count == 1
    kb = keys_base(src)
    # 手账:哈希 3 + 域名子弹 4 + 网址 2 + 网址主机派生域名 2 = 11
    assert int(count_path(kb).read_text()) == 11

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

    # 域名键:子弹行证据 + 网址主机派生证据(同一 fitrecorscs 域两条;派生
    # 行与网址行共用同一份证据,extra 相同)
    rows = src.query_key("fitrecorscs.help")
    assert len(rows) == 2
    bullets = [r for r in rows if r["extra"].get("description")
               == "MSI delivery domain"]
    assert len(bullets) == 1
    assert bullets[0]["last_seen"] == "2026-12-18"
    derived = [r for r in rows if r["extra"].get("description")
               == "MSI delivery URL"]
    assert len(derived) == 1
    assert derived[0]["extra"]["activity"] == \
        "Test-Wave-Deploys-Node_js-backdoor"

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
