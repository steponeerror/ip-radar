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
    """P2-1 + P0 评审(#1823):IMPERSONATING / MALICIOUS…LEGITIMATE 标题不跳
    (旧规则误杀),not malicious 节与纯 legitimate 观察节跳。"""
    sha64 = _SHA256
    d = tmp_path / "unit42_timely_iocs"
    d.mkdir()
    (d / "2026-12-21-Heading-shapes.txt").write_text(
        "2026-12-21 (Monday): heading shapes test\n\n"
        "ACTIVE DOMAIN AND URL HOSTING PAGES IMPERSONATING LEGITIMATE SERVICES:\n\n"
        "- lumma[.]example.com (phishing page impersonating brand)\n\n"
        "MALICIOUS DLL FOR STEALC SIDE-LOADED BY THE ABOVE LEGITIMATE EXE:\n\n"
        f"- {sha64} (side-loaded dll)\n\n"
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


def test_publisher_reference_links_not_keys(tmp_path):
    """r3 评审 P1-1(#1823):REFERENCES / ORIGINAL REFERENCES /
    More information 节下的发布方参照链接不得以 malicious 网址键入库——
    分节闸此前只认 legitimate / not malicious,参照节标题不含这些词;
    主机闭集只有 14 家,msrc.microsoft.com / nvd.nist.gov / www.cisa.gov /
    attack.mitre.org 等发布方出处链接全漏(2025-07-19-Microsoft-SharePoint
    -… 档实测误收判例)。修法:节标题含 reference / more info 即跳
    (复用分节闸),参照主机闭集补齐整仓实测误收判例。节外的指标行照收。"""
    d = tmp_path / "unit42_timely_iocs"
    d.mkdir()
    (d / "2026-12-21-Ref-links.txt").write_text(
        "2026-12-21 (Monday): reference links test\n\n"
        "ORIGINAL REFERENCES:\n\n"
        "- https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-49704\n"
        "- https://nvd.nist.gov/vuln/detail/CVE-2025-49704\n"
        "- https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-131a\n"
        "- https://attack.mitre.org/groups/G0069/\n"
        "- https://bazaar.abuse.ch/sample/abc/\n"
        "- https://malpedia.caad.fkie.fraunhofer.de/details/win.agent\n"
        "- https://www.bleepingcomputer.com/news/security/example-campaign/\n"
        "- https://research.checkpoint.com/2025/example-report/\n\n"
        "More information:\n\n"
        "- https://www.proofpoint.com/us/blog/example-report\n"
        "- https://isc.sans.edu/diary/example/12345/\n\n"
        # r4 评审 P1-1:参照节外的发布方出处——节标题只含 resources /
        # background 时旧分节正则不认(2026-10-26 CVE 档
        # ADDITIONAL RESOURCES: 下 tenable / euvd 实测判例;Passkey 档
        # BACKGROUND: 下嵌套 okta / cloud.google 判例)。
        "NOTES:\n\n"
        "- https://nvd.nist.gov/vuln/detail/CVE-2026-99999\n"
        # r5 评审 P2-5:31 家扩容要闭集单独可证红——上面 6 家在
        # ADDITIONAL RESOURCES / BACKGROUND 节下,分节闸先挡,把 31 家
        # 从 _REF_HOSTS 删掉测试也绿。sentinelone 是 31 家之一(实档
        # 2025-12-08-White-Lynx 形状),放 NOTES 节外顶层子弹,只有闭
        # 集能拒它。
        "- https://www.sentinelone.com/labs/white-lynx-example/\n\n"
        "ADDITIONAL RESOURCES:\n\n"
        "- https://www.tenable.com/cve/CVE-2026-102785\n"
        "- https://euvd.enisa.europa.eu/vulnerability/EUVD-2026-108161\n"
        "- https://yootheme.com/changelog\n\n"
        "BACKGROUND:\n\n"
        "- https://www.okta.com/blog/threat-intelligence/example/\n"
        "- https://cloud.google.com/blog/topics/threat-intelligence/example/\n\n"
        "INDICATORS:\n\n"
        "- https://malware.example.net/payload.bin (payload delivery)\n"
        "- c2.example.com\n"
        # r4 评审 P1-1 普查判例:tinyurl.com 是攻击者载荷托管(2025-05-02
        # Unknown Loader 档实测),闭集连带拒掉同域参照属宁少算——它必须
        # 照收,否则闭集扩容会把攻击者基础设施一起丢了。
        "- https://tinyurl.com/26ztenjm\n",
        encoding="utf-8")
    src = Unit42TimelyIocsSource(data_dir=tmp_path)
    rebuild_with_keys(src)
    kb = keys_base(src)
    # 参照链接:发布方出处,不进键库(修前 10 条全在键集 = 证红)
    for key in ("https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-49704",
                "https://nvd.nist.gov/vuln/detail/CVE-2025-49704",
                "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-131a",
                "https://attack.mitre.org/groups/G0069/",
                "https://bazaar.abuse.ch/sample/abc/",
                "https://malpedia.caad.fkie.fraunhofer.de/details/win.agent",
                "https://www.bleepingcomputer.com/news/security/example-campaign/",
                "https://research.checkpoint.com/2025/example-report/",
                "https://www.proofpoint.com/us/blog/example-report",
                "https://isc.sans.edu/diary/example/12345/",
                # 参照节外(r4 评审 P1-1):NOTES 下的 nvd 与 ADDITIONAL
                # RESOURCES / BACKGROUND 节的发布方出处链接——闭集单独
                # 可证红(节闸不碰 NOTES 节外的顶层子弹)。
                "https://nvd.nist.gov/vuln/detail/CVE-2026-99999",
                # r5 评审 P2-5:31 家扩容的闭集单独证红样本(见夹具注)
                "https://www.sentinelone.com/labs/white-lynx-example/",
                "https://www.tenable.com/cve/CVE-2026-102785",
                "https://euvd.enisa.europa.eu/vulnerability/EUVD-2026-108161",
                "https://yootheme.com/changelog",
                "https://www.okta.com/blog/threat-intelligence/example/",
                "https://cloud.google.com/blog/topics/threat-intelligence/example/"):
        assert src.query_key(key) == []
        assert key not in scan_canonical_keys(kb)
    # 指标行(节外)不丢:网址键与域名键照收;tinyurl.com 是攻击者载荷
    # 托管主机(整仓普查判例),不在参照闭集
    assert "https://malware.example.net/payload.bin" in scan_canonical_keys(kb)
    assert "c2.example.com" in scan_canonical_keys(kb)
    assert "https://tinyurl.com/26ztenjm" in scan_canonical_keys(kb)


# ── download():冷启动落地 / 换入 / 守卫(#1823 评审 r2 P0,照 smet_nrd
#    test_smet_nrd.py 的下载测试写法;替身走模块级公开名 download_file,
#    不碰私名 patch 基线)────────────────────────────────────────────

import io
import logging
import tarfile

import pytest


def _tarball_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, body in files.items():
            data = body.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _corpus(n_files: int, rows_per_file: int = 6,
            marker: str = "a") -> bytes:
    """合成整仓 tarball:根级 `repo/YYYY-MM-DD-act-<i>.txt`,每档
    rows_per_file 条互不相同的域名子弹行。"""
    files = {}
    for i in range(n_files):
        bullets = "\n".join(
            f"- {marker}{i}-{j}.example.com" for j in range(rows_per_file))
        files[f"Unit42-timely-threat-intel/2026-01-01-act-{i:03d}.txt"] = \
            f"2026-01-01 (Thursday): act {i}\n\nINDICATORS:\n\n{bullets}\n"
    return _tarball_bytes(files)


def _patch_download(monkeypatch, tarball: bytes) -> None:
    def fake_download_file(url, dest, token=None, headers=None):
        Path(dest).write_bytes(tarball)
    monkeypatch.setattr(
        "ipdb._sources.unit42_timely_iocs.download_file", fake_download_file)


def test_download_cold_start_lands_directory(tmp_path, monkeypatch, caplog):
    """P0 评审(#1823):数据目录不存在(冷启动:演示站数据卷 / 自托管
    首次启动 / 撤源清盘后重加)时首次下载必须把活动档换入数据目录——
    旧实现无 else 分支,解包守卫照跑、换入被跳过、finally 删暂存、日志
    照报成功,源永远为空且 health() 显示新鲜。"""
    assert not (tmp_path / "unit42_timely_iocs").exists()
    _patch_download(monkeypatch, _corpus(320))
    src = Unit42TimelyIocsSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO,
                         logger="ipdb._sources.unit42_timely_iocs"):
        src.download()
    d = tmp_path / "unit42_timely_iocs"
    assert d.is_dir()
    assert len(list(d.glob("*.txt"))) == 320
    # 换入被跳过时不得报成功:成功路径只许 INFO,无 WARNING
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("downloaded tarball" in r.message for r in caplog.records)
    # 暂存 / 下载残留不落
    assert not list(tmp_path.glob("unit42_timely_iocs*.*"))


def test_download_cold_start_guard_reject_creates_no_dir(tmp_path,
                                                         monkeypatch):
    """冷启动 + 守卫:档数低于地板拒收,数据目录不落地(不留空壳)。"""
    _patch_download(monkeypatch, _corpus(10))
    src = Unit42TimelyIocsSource(data_dir=tmp_path)
    with pytest.raises(RuntimeError, match="activity"):
        src.download()
    assert not (tmp_path / "unit42_timely_iocs").exists()
    assert not list(tmp_path.glob("unit42_timely_iocs*.*"))


def test_download_second_round_swaps_files_and_removes_old(tmp_path,
                                                           monkeypatch):
    """download() 在目录已存在与不存在两种形态都把文件换入:第二轮内容
    更新、.old 清掉、无暂存残留。"""
    _patch_download(monkeypatch, _corpus(320, marker="a"))
    src = Unit42TimelyIocsSource(data_dir=tmp_path)
    src.download()
    d = tmp_path / "unit42_timely_iocs"
    first = (d / "2026-01-01-act-000.txt").read_text()
    _patch_download(monkeypatch, _corpus(320, marker="b"))
    src.download()
    second = (d / "2026-01-01-act-000.txt").read_text()
    assert first != second
    assert "b0-0.example.com" in second
    assert not (tmp_path / "unit42_timely_iocs.old").exists()
    assert not list(tmp_path.glob("unit42_timely_iocs*.*"))


def test_download_file_shrink_guard_rejects_keeps_old(tmp_path, monkeypatch):
    """腰斩守卫(档数):新 tarball 档数不足现有的一半 → 拒收,旧目录
    一字节不动,无残留。"""
    # 档数地板是 300,档数腰斩要在旧库 >600 档时才先于地板触发:
    # 旧 650 档,新 310 档(过 300 地板、310*2 < 650 腰斩)
    _patch_download(monkeypatch, _corpus(650, marker="a"))
    src = Unit42TimelyIocsSource(data_dir=tmp_path)
    src.download()
    d = tmp_path / "unit42_timely_iocs"
    before = {p.name: p.read_bytes() for p in d.glob("*.txt")}
    _patch_download(monkeypatch, _corpus(310, marker="b"))
    with pytest.raises(RuntimeError, match="less than\\s+half"):
        src.download()
    after = {p.name: p.read_bytes() for p in d.glob("*.txt")}
    assert after == before
    assert not list(tmp_path.glob("unit42_timely_iocs*.*"))


def test_download_html_payload_rejects(tmp_path, monkeypatch, caplog):
    """r3 评审 P2-1:200-OK 换成 HTML 错误页(非 gzip 空 / HTML 体)→
    tarfile.open 抛 ReadError 拒收:守卫之前就失败,数据目录不落地、
    不报成功、无暂存 / 下载残留。caplog.at_level 钉 INFO(r4 评审
    P2-1:不设层级 INFO 不会被捕获,「不报成功」断言恒真)。"""
    _patch_download(monkeypatch, b"<html><body>502 Bad Gateway</body></html>")
    src = Unit42TimelyIocsSource(data_dir=tmp_path)
    with pytest.raises(tarfile.TarError), caplog.at_level(
            logging.INFO, logger="ipdb._sources.unit42_timely_iocs"):
        src.download()
    assert not (tmp_path / "unit42_timely_iocs").exists()
    assert not list(tmp_path.glob("unit42_timely_iocs*.*"))
    assert not [r for r in caplog.records
                if "downloaded tarball" in r.message]


def test_download_row_shrink_guard_rejects_keeps_old(tmp_path, monkeypatch):
    """腰斩守卫(行数,#1823 评审 r2 P2):上游换格式后档数守卫照过、
    可解析行数掉到原来一半以下 → 拒收,旧目录一字节不动。"""
    _patch_download(monkeypatch, _corpus(320, rows_per_file=6, marker="a"))
    src = Unit42TimelyIocsSource(data_dir=tmp_path)
    src.download()
    d = tmp_path / "unit42_timely_iocs"
    before = {p.name: p.read_bytes() for p in d.glob("*.txt")}
    # 档数持平(320 ≥ 300 过地板、320*2 ≥ 320 过档数腰斩),行数 320*1
    # 不足旧 320*6 的一半 → 行数腰斩拒收
    _patch_download(monkeypatch, _corpus(320, rows_per_file=1, marker="b"))
    with pytest.raises(RuntimeError, match="row shrink"):
        src.download()
    assert {p.name: p.read_bytes()
            for p in d.glob("*.txt")} == before
    assert not list(tmp_path.glob("unit42_timely_iocs*.*"))
