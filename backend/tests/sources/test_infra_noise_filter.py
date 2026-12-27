"""载入期基础设施噪声过滤(issue #183 / ADR 0008 8.8.8.8+114DNS 事故整改)。

Seam = 源生命周期公开面(rebuild → query),同 test_myip_ms 形制;覆盖:
- curated 集真源 = _curated_infra.CURATED_CSV 单址集(#466 卡 15 起名单住
  跨源小模块;勿复制第二真源、勿查可能纪元落后的 LMDB——勘察 §4 判例:
  本地 infra_services LMDB 落后 csv);
- 宁少算:仅排除对 curated 单址的精确指控,含 infra IP 的更大 CIDR 不排;
- 证据永不灭失:数据文件零改写,排除只发生在载入(rebuild)面;
  IP_RADAR_INFRA_NOISE_FILTER=0 重建即复原原摄取;
- 排除留痕:计数 + 被排条目进 rebuild 日志;
- 事故源逐个声明 infra_noise_filter=True(myip_ms/ziyadnz/cps_collected_iocs
  + tweetfeed/dataplane 2026-10-29 人裁接入;reportedip 2026-11-15 人裁
  接入,#347 生产 8.8.8.8 误报;gorkemgun_sgb_blocklist 2026-11-22 #392
  接入,114DNS 误列;otx 2026-11-25 #450 接入,76.76.10.11 ControlD 误列;
  nerd_medconf 2026-11-27 #514 接入,1.0.0.1 误列)。ciarm 2026-11-29 #641
  预防性翻开(当日本地快照里名单 ∩ curated = 0,不是事故源);
  otx_subscribed 2026-12-16 #1222 翻开(存量源,OpenDNS 208.67.222.222
  被订阅流误列,所有者裁决)。
  (ziyadnz 初代事故源随 2026-12-02 撤源出列,声明面随源文件删除消失;
  判例史实留本段与 GLOSSARY「载入期基础设施过滤」)
  #531 裁决(2026-11-28)
  起基类缺省 True(新源默认开——名单地址被单一源指控是反复出现的误报
  形状),存量源各显式声明(缺声明由契约测试
  tests/source_infra/test_infra_noise_filter_contract.py fail-loud)。
  harvest 车道(Source 基类)与 IpListSource/CsvSource 车道同款接线。
"""
import ipaddress
import logging
from pathlib import Path

from ipdb._sources._base import CsvSource, IpListSource

ENV_SWITCH = "IP_RADAR_INFRA_NOISE_FILTER"


class _ListSrc(IpListSource):
    name = "fake_noise_list"
    url = "https://example.com/f.txt"
    filename = "f.txt"
    fields = ("is_malicious",)
    classification_type = "blacklist"
    verdict = "malicious"
    reliability = 0.55
    infra_noise_filter = True


class _CsvSrc(CsvSource):
    name = "fake_noise_csv"
    url = "https://example.com/f.csv"
    filename = "f.csv"
    fields = ("is_malicious",)
    classification_type = "blacklist"
    verdict = "malicious"
    reliability = 0.55
    skip_lines = 1
    infra_noise_filter = True

    def parse_row(self, row: list[str]) -> dict | None:
        if len(row) < 2:
            return None
        return {"_ip": row[0].strip(),
                "classification_type": self.classification_type,
                "verdict": self.verdict,
                "reliability": self.reliability}


def test_curated_set_pins_incident_ips():
    from ipdb._sources._infra_filter import curated_infra_addresses
    nets = curated_infra_addresses()
    assert ipaddress.ip_network("8.8.8.8") in nets          # 事故 IP ①
    assert ipaddress.ip_network("114.114.114.114") in nets  # 事故 IP ②
    assert ipaddress.ip_network("223.5.5.5") in nets
    assert ipaddress.ip_network("2606:4700:4700::1111") in nets  # v6 同集
    assert ipaddress.ip_network("203.0.113.7") not in nets  # 文档段非 infra


def test_only_exact_single_address_is_infra_noise():
    from ipdb._sources._infra_filter import is_infra_noise
    assert is_infra_noise(ipaddress.ip_network("8.8.8.8"))
    assert is_infra_noise(ipaddress.ip_network("8.8.8.8/32"))
    assert is_infra_noise(ipaddress.ip_network("114.114.114.114"))
    # 宁少算:更大的 CIDR 是不同断言(不是对 curated 单址的精确指控),不排
    assert not is_infra_noise(ipaddress.ip_network("8.8.8.0/24"))
    assert not is_infra_noise(ipaddress.ip_network("0.0.0.0/0"))
    assert not is_infra_noise(ipaddress.ip_network("198.51.100.1"))


def test_env_switch_off_disables_filter(monkeypatch):
    from ipdb._sources import _infra_filter as f
    assert f.filter_enabled() is True            # 默认开(整改即生效)
    monkeypatch.setenv(ENV_SWITCH, "0")
    assert f.filter_enabled() is False
    monkeypatch.setenv(ENV_SWITCH, "false")
    assert f.filter_enabled() is False
    monkeypatch.setenv(ENV_SWITCH, "1")
    assert f.filter_enabled() is True


def test_iplist_rebuild_excludes_and_logs(tmp_path, caplog):
    (tmp_path / "f.txt").write_text("8.8.8.8\n203.0.113.7\n")
    s = _ListSrc(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._infra_filter"):
        assert s.rebuild() == 1                  # 8.8.8.8 载入面被排,仅剩 1 键
    assert not s.query("8.8.8.8")                # 事故 IP 不再是证据
    assert s.query("203.0.113.7")                # 非 infra 指控原样保留
    log = [r for r in caplog.records
           if "infra noise filter" in r.getMessage()]
    assert len(log) == 1
    msg = log[0].getMessage()
    assert "fake_noise_list" in msg and "excluded 1" in msg
    assert "8.8.8.8/32" in msg                   # 被排条目明文留痕


def test_filter_off_rebuild_restores_original_ingest(
        tmp_path, monkeypatch):
    """关过滤重建 = 原样回算复原(证据永不灭失:数据文件从未被改写)。
    mtime 显式后移防族级增量把同文件重建判成已收敛而跳过(既有判例同款)。"""
    import os
    import time
    raw = tmp_path / "f.txt"
    raw.write_text("8.8.8.8\n203.0.113.7\n")
    s = _ListSrc(data_dir=tmp_path)
    assert s.rebuild() == 1
    assert not s.query("8.8.8.8")
    monkeypatch.setenv(ENV_SWITCH, "0")
    fut = time.time() + 10
    os.utime(raw, (fut, fut))
    assert s.rebuild() == 2
    assert s.query("8.8.8.8")                    # 复原


def test_csv_rebuild_excludes_and_logs(tmp_path, caplog):
    (tmp_path / "f.csv").write_text(
        "ip,note\n114.114.114.114,x\n203.0.113.8,y\n")
    s = _CsvSrc(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._infra_filter"):
        assert s.rebuild() == 1
    assert not s.query("114.114.114.114")
    assert s.query("203.0.113.8")
    assert any("114.114.114.114/32" in r.getMessage()
               for r in caplog.records)


def test_on_by_default_for_undeclaring_sources(tmp_path):
    """基类缺省 True(#531 裁决 2026-11-28):新源默认打开载入期过滤——
    名单里的地址被单一源指控是反复出现的误报形状(114DNS/ControlD/
    1.0.0.1),不许靠「忘了写开关」漏进来;要关必须显式声明。"""

    class Plain(IpListSource):
        name = "plain"
        url = "https://example.com/p.txt"
        filename = "p.txt"
        fields = ("is_malicious",)
        classification_type = "blacklist"
        verdict = "malicious"

    assert IpListSource.infra_noise_filter is True
    assert getattr(Plain, "infra_noise_filter", None) is True   # 继承缺省
    (tmp_path / "p.txt").write_text("8.8.8.8\n203.0.113.7\n")
    s = Plain(data_dir=tmp_path)
    assert s.rebuild() == 1                      # 8.8.8.8 载入面被排
    assert not s.query("8.8.8.8")
    assert s.query("203.0.113.7")                # 非 curated 指控原样保留


def test_explicit_off_still_opt_out(tmp_path):
    """显式 False 仍可关(#531 存量源口径):行为与旧缺省关逐字同款。"""

    class OptOut(IpListSource):
        name = "optout"
        url = "https://example.com/o.txt"
        filename = "o.txt"
        fields = ("is_malicious",)
        classification_type = "blacklist"
        verdict = "malicious"
        infra_noise_filter = False               # 显式关

    assert OptOut.infra_noise_filter is False
    (tmp_path / "o.txt").write_text("8.8.8.8\n203.0.113.7\n")
    s = OptOut(data_dir=tmp_path)
    assert s.rebuild() == 2                      # 无排除
    assert s.query("8.8.8.8")


def test_reviewed_sources_declare_filter():
    from tests._declared_helpers import declared_cls as _declared
    from ipdb._sources.dataplane import DataplaneSource
    from ipdb._sources.myip_ms import MyipMsSource
    from ipdb._sources.nerd_medconf import NerdMedConfSource
    from ipdb._sources.otx import OtxSource
    from ipdb._sources.reportedip import ReportedIPSource
    from ipdb._sources.tweetfeed import TweetFeedSource
    from ipdb._sources.voipbl import VoipblSource
    from ipdb._sources.maltrail_mass_scanner import MaltrailMassScannerSource
    from ipdb._sources.ransomware_live import RansomwareLiveSource
    from ipdb._sources.offensive_agency import OffensiveAgencySource
    for cls in (MyipMsSource,
                TweetFeedSource, DataplaneSource, ReportedIPSource,
                OtxSource, NerdMedConfSource,
                VoipblSource, MaltrailMassScannerSource,
                RansomwareLiveSource, OffensiveAgencySource):
        assert cls.infra_noise_filter is True, cls.__name__
    # #1798 T2 批 1:cps_collected_iocs / gorkemgun_sgb_blocklist / ciarm
    # 迁 sources.d(声明编译类),同钉编译类。
    for name in ("cps_collected_iocs", "gorkemgun_sgb_blocklist", "ciarm"):
        assert _declared(name).infra_noise_filter is True, name


def test_declarer_roster_is_exactly_the_reviewed_sources(tmp_path):
    """开关打开面 = 登记表里声明 `infra_noise_filter = True` 的源,不写死
    人数(名单行由 python3 scripts/check_source_counts.py --fix 同步;
    下面括号里是逐源历史):事故源(#514 评审建议立,#531 起
    其余存量源显式 False 钉行为不变)+ voipbl(#642,2026-11-29 接入)
    + ciarm(#641,2026-11-29 预防性翻开——当日本地快照里名单 ∩ curated = 0,
    不是事故源)+ maltrail_mass_scanner(#685,2026-11-30 接入,#531 新源
    默认开,当日本地快照名单 ∩ curated = 0)+ netapi(#1039,2026-12-11 接入,
    #531 新源默认开,当日全量 33,228 址 ∩ curated = 0)+ threatbook_aiagent(#1020,2026-12-10 接入,#531 新源默认开)+ ransomware_live(#1017,
    2026-12-09 接入,#531 新源默认开)+ netlas_free_iocs(#1177,2026-12-16 接入,
    #531 新源默认开,对池排他率 94%,PR #1201 --exclusive 读数)
    + otx_subscribed(#1222,2026-12-16 所有者裁决翻开存量源——OpenDNS
    208.67.222.222 误列,金标锚误报同形 8 起的最新一起)
    + offensive_agency(#1350,2026-12-18 接入,#531 新源默认开,当日 kept
    6,771 址 ∩ curated = 0)
    + phishing_database(#1452,2026-12-19 接入,#531 新源默认开;无 IP 行,
    开关惰性)
    + sgitf_ai_agents(#1457,2026-12-19 接入,#531 新源默认开;无 IP 面 no-op):
    哪个源没过评审就打开开关;名单比登记表派生集合多出名字、或名单里
    哪个源的声明被删,都在这里红。名单行的增删由
    python3 scripts/check_source_counts.py --fix 按登记表派生同步
    (--fix 插的行尾票号写「待补」,由人在同一 PR 补上日期和一句为什么开)。
    ziyadnz(2026-10-18 初代事故源)随
    2026-12-02 撤源出列。"""
    import ipdb._registry as reg

    got = {s.name for s in reg._discover_sources(tmp_path)
           if getattr(s, "infra_noise_filter", False) is True}
    assert got == {
        "sgitf_ai_agents",   # #1457 (2026-12-19,新源默认开;纯域名键无 IP 面,
                             # 开关对本源是 no-op,任务书显式声明 True)
        "phishing_database", "myip_ms", "cps_collected_iocs",
        "tweetfeed", "dataplane", "honeypot_fyi",
        "reportedip", "gorkemgun_sgb_blocklist", "otx",
        "nerd_medconf", "voipbl", "ciarm",
        "maltrail_mass_scanner", "netapi", "ransomware_live", "threatbook_aiagent",
        "netlas_free_iocs",  # #1177 (2026-12-16)
        "otx_subscribed",    # #1222 (2026-12-16)
        "offensive_agency",  # #1350 (2026-12-18)
        "second_edge_intel", # #1433 (2026-12-19)
        "threatdefence",     # #1456 (2026-12-19,#531 新源默认开)
        "loldrivers",        # #1451 (2026-12-19) #531 新源默认开,纯键源无 IP 行无物可滤
        "artex_ioc_feed",    # #1458 (2026-12-19,#531 声明契约新源)
        "unit42_timely_iocs",  # #1805 (2026-12-22,#531 新源默认开)
        "codelake",          # #1455 (2026-12-19) — #531 新源默认开
        "codelake_hashes",   # #1806 (2026-12-22) — #531 声明契约新源,纯键源无 IP 行无物可滤(同 codelake 域名面写 True)
        # phishdestroy 出列(评审 P2-3,2026-12-20:#1454 无 IP 行 = 无物
        # 可滤,改与 netapi_domains / ut1_ddos 先例一致显式 False;原按
        # wave2 任务书写 True,是否统一成「无 IP 行 = False」待人裁)
    }


def test_tweetfeed_harvest_rebuild_excludes_and_logs(tmp_path, caplog):
    """harvest 车道(Source 基类)同款排除:tweetfeed 2026-10-29 人裁接入,
    样本 = 实测误列行原型(skocherhan 单推 223.5.5.5,空 tag → other)。"""
    from ipdb._sources.tweetfeed import TweetFeedSource
    raw = tmp_path / "tweetfeed.csv"
    raw.write_text(
        "2026-02-09 13:35:39,skocherhan,ip,223.5.5.5,,"
        "https://x.com/skocherhan/status/2020854107163037900\n"
        "2026-02-09 13:36:00,r2,ip,203.0.113.9,#C2,https://x.com/s/2\n")
    s = TweetFeedSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._infra_filter"):
        assert s.rebuild() == 1              # 223.5.5.5 载入面被排,仅剩 1 键
    assert not s.query("223.5.5.5")           # curated 单址不进指控
    assert s.query("203.0.113.9")             # 非 curated 指控原样保留
    log = [r for r in caplog.records
           if "infra noise filter" in r.getMessage()]
    assert len(log) == 1
    msg = log[0].getMessage()
    assert "tweetfeed" in msg and "excluded 1" in msg
    assert "223.5.5.5/32" in msg               # 被排条目明文留痕
    assert raw.read_text().count("223.5.5.5") == 1   # 原始件零改写


def test_tweetfeed_harvest_filter_off_rebuild_restores(
        tmp_path, monkeypatch):
    """关过滤重建 = 原样回算复原(证据永不灭失)。mtime 显式后移防族级
    增量把同文件重建判成已收敛而跳过(test_filter_off_rebuild_restores_
    original_ingest 判例同款)。"""
    import os
    import time
    from ipdb._sources.tweetfeed import TweetFeedSource
    raw = tmp_path / "tweetfeed.csv"
    raw.write_text(
        "2026-02-09 13:35:39,skocherhan,ip,223.5.5.5,,"
        "https://x.com/skocherhan/status/2020854107163037900\n")
    s = TweetFeedSource(data_dir=tmp_path)
    assert s.rebuild() == 0                    # 唯一行被排 → 0 键
    assert not s.query("223.5.5.5")
    monkeypatch.setenv(ENV_SWITCH, "0")
    fut = time.time() + 10
    os.utime(raw, (fut, fut))
    assert s.rebuild() == 1
    rec = s.query("223.5.5.5")[0]
    assert rec["extra"]["reporter"] == "skocherhan"   # 指控面完整复原


def test_reportedip_harvest_rebuild_excludes_and_logs(tmp_path, caplog):
    """harvest 车道真源接线:reportedip #347 人裁接入,样本 = 生产事故行
    原形(8.8.8.8,77,"15;21","2026-11-13 16:15:58" 单时刻单源无印证,
    codes 15;21 同归 exploit 组)。"""
    from ipdb._sources.reportedip import ReportedIPSource
    raw = tmp_path / "reportedip.csv"
    raw.write_text(
        "ip,confidence,categories,last_reported\n"
        '8.8.8.8,77,"15;21","2026-11-13 16:15:58"\n'
        '203.0.113.10,77,"15","2026-11-13 16:16:00"\n')
    s = ReportedIPSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._infra_filter"):
        assert s.rebuild() == 1              # 8.8.8.8 载入面被排,仅剩 1 键
    assert not s.query("8.8.8.8")            # curated 单址不进指控
    assert s.query("203.0.113.10")           # 非 curated 指控原样保留
    log = [r for r in caplog.records
           if "infra noise filter" in r.getMessage()]
    assert len(log) == 1
    msg = log[0].getMessage()
    assert "reportedip" in msg and "excluded 1" in msg
    assert "8.8.8.8/32" in msg               # 被排条目明文留痕
    assert raw.read_text().count("8.8.8.8") == 1   # 原始件零改写


def test_reportedip_harvest_filter_off_rebuild_restores(
        tmp_path, monkeypatch):
    """关过滤重建 = 原样回算复原(证据永不灭失)。mtime 显式后移防族级
    增量把同文件重建判成已收敛而跳过(test_filter_off_rebuild_restores_
    original_ingest 判例同款)。"""
    import os
    import time
    from ipdb._sources.reportedip import ReportedIPSource
    raw = tmp_path / "reportedip.csv"
    raw.write_text(
        "ip,confidence,categories,last_reported\n"
        '8.8.8.8,77,"15;21","2026-11-13 16:15:58"\n')
    s = ReportedIPSource(data_dir=tmp_path)
    assert s.rebuild() == 0                    # 唯一行被排 → 0 键
    assert not s.query("8.8.8.8")
    monkeypatch.setenv(ENV_SWITCH, "0")
    fut = time.time() + 10
    os.utime(raw, (fut, fut))
    assert s.rebuild() == 1
    rec = s.query("8.8.8.8")[0]
    # 指控面完整复原:双码同归 exploit 组,行内 conf/categories 原样回算
    assert rec["classification_type"] == "exploit"
    assert rec["confidence"] == 77
    assert rec["native_categories"] == ["Hacking", "Web App Attack"]


def test_on_by_default_for_undeclaring_harvest_sources(tmp_path):
    """Source(harvest 车道)基类缺省 True(#531):未声明源默认开过滤。
    变异 ② 靶:基类缺省改回 False 本用例红。"""
    from ipdb._evidence import Evidence
    from ipdb._source_base import Source

    class HarvestPlain(Source):
        name = "plain_harvest"
        url = "https://example.com/p.csv"
        filename = "p.csv"
        fields = ("is_malicious",)

        def harvest(self):
            yield "8.8.8.8", Evidence(classification_type="blacklist",
                                       verdict="malicious",
                                       reliability=0.55)

    assert Source.infra_noise_filter is True
    assert getattr(HarvestPlain, "infra_noise_filter", None) is True
    (tmp_path / "p.csv").write_text("8.8.8.8\n")
    s = HarvestPlain(data_dir=tmp_path)
    assert s.rebuild() == 0                    # 唯一指控在载入面被排
    assert not s.query("8.8.8.8")


def test_nerd_medconf_rebuild_excludes_and_logs(tmp_path, caplog):
    """IpListSource 车道真源接线:nerd_medconf #514 人裁接入,样本 = 生产
    事故行原型(1.0.0.1 Cloudflare 公共 DNS,单源指控 60),同文件里不在
    curated 名单的指控原样保留。"""
    from ipdb._sources.nerd_medconf import NerdMedConfSource
    raw = tmp_path / "nerd_medconf.txt"
    body = "1.0.0.1\n203.0.113.7\n"
    raw.write_text(body)
    s = NerdMedConfSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._infra_filter"):
        assert s.rebuild() == 1              # 1.0.0.1 载入面被排,仅剩 1 键
    assert not s.query("1.0.0.1")            # curated 单址不进指控
    rec = s.query("203.0.113.7")[0]          # 非 curated 指控原样保留
    assert rec["classification_type"] == "blacklist"
    assert rec["verdict"] == "malicious"
    log = [r for r in caplog.records
           if "infra noise filter" in r.getMessage()]
    assert len(log) == 1
    msg = log[0].getMessage()
    assert "nerd_medconf" in msg and "excluded 1" in msg
    assert "1.0.0.1/32" in msg                # 被排条目明文留痕
    assert raw.read_text() == body            # 原始件零改写


def test_nerd_medconf_standing_family_picks_up_filter_on_update(
        tmp_path, monkeypatch, caplog):
    """#514 未 bump HARVEST_REV,部署注记依赖的机制(2026-11-27 评审建议):
    存量族是开关关着时建的(数据文件在前、族指针在后),部署后裸 rebuild
    会被判成已收敛而跳过;手动更新会重新下载数据文件——上游一个字节没变
    也重写——数据文件变得比族指针新,重建才跑,过滤才带上。以后谁给
    download 或重建加「内容没变就不重写 / 不重建」的捷径,这里红。"""
    from ipdb._sources import _download
    from ipdb._sources.nerd_medconf import NerdMedConfSource

    payload = b"1.0.0.1\n203.0.113.7\n"
    monkeypatch.setattr(
        _download, "download_file",
        lambda url, dest, token=None, headers=None: dest.write_bytes(payload))
    s = NerdMedConfSource(data_dir=tmp_path)
    monkeypatch.setattr(NerdMedConfSource, "infra_noise_filter", False)
    s.download()                               # 改前那一路:原样摄取
    assert s.rebuild() == 2 and s.query("1.0.0.1")

    before = (tmp_path / "nerd_medconf.txt").read_bytes()
    monkeypatch.setattr(NerdMedConfSource, "infra_noise_filter", True)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._infra_filter"):
        assert s.rebuild() == 2                # 裸重建:族已收敛,被跳过
    assert s.query("1.0.0.1")                  # 所以只部署不更新不会生效
    caplog.clear()
    s.download()                               # 手动更新:上游未变,文件照重写
    assert (tmp_path / "nerd_medconf.txt").read_bytes() == before
    with caplog.at_level(logging.INFO, logger="ipdb._sources._infra_filter"):
        assert s.rebuild() == 1                # 数据文件比族指针新 → 重建
    assert not s.query("1.0.0.1")              # 过滤带上了
    assert s.query("203.0.113.7")
    log = [r for r in caplog.records
           if "infra noise filter" in r.getMessage()]
    assert len(log) == 1 and "1.0.0.1/32" in log[0].getMessage()


def test_custom_rebuild_override_wires_gate(tmp_path, monkeypatch, caplog):
    """#567:自己覆写 rebuild() 的六个源(abuseipdb/blocklist_de/echelon/
    firehol/spamhaus/tor_exits)也接了载入期闸门——开关声明 True 时
    名单地址在载入面被挡,非 curated 指控原样保留。此处用 tor_exits
    做行为样板(其余五个同款接线;形状由契约测试
    tests/source_infra/test_infra_noise_filter_contract.py::
    test_true_declarer_rebuild_wires_infra_gate 静态钉住)。开关今天都
    显式 False(行为不变),样板子类翻 True 证明接线真的生效。"""
    from ipdb._sources.tor_exits import TorExitSource

    monkeypatch.setenv(ENV_SWITCH, "1")   # 钉总开关开:环境变量被设 0 的终端里也按代码本身判红绿(#567 评审 R-2)

    class TorTrue(TorExitSource):
        infra_noise_filter = True

    (tmp_path / "tor-exit-addresses.txt").write_text("8.8.8.8\n203.0.113.7\n")
    s = TorTrue(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._infra_filter"):
        assert s.rebuild() == 1                # 8.8.8.8 载入面被排,仅剩 1 键
    assert not s.query("8.8.8.8")
    assert s.query("203.0.113.7")
    log = [r for r in caplog.records
           if "infra noise filter" in r.getMessage()]
    assert len(log) == 1 and "tor_exits" in log[0].getMessage() \
        and "8.8.8.8/32" in log[0].getMessage()   # 排除明文留痕
    # 关总开关重建 = 原样回算复原(证据永不灭失;数据文件零改写;
    # mtime 后移防族级增量判已收敛跳过,既有判例同款)
    import os
    import time
    monkeypatch.setenv(ENV_SWITCH, "0")
    fut = time.time() + 10
    os.utime(tmp_path / "tor-exit-addresses.txt", (fut, fut))
    assert s.rebuild() == 2
    assert s.query("8.8.8.8")                  # 复原
