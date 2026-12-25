"""契约门:自己写 harvest() 的 A 家族源必须自己写 download()(工单 #1068)。

规则(加源技能文档 .pi/skills/add-intel-source/SKILL.md「Source contract」
一节的 download 条款):覆写
harvest() 的 Source 子类必须同时覆写 download(),把「状态 200 但内容不可用」
当失败处理。PR #1060(NetAPI 源)漏了这条——规则只写在文档里靠人遵守。

真实后果(2026-12-16 本地回环实测,#1068 任务书 §〇 修正 2):基类
Source.download() 落盘前只拒空白体(_source_base.py _reject_blank),上游若
回 200 加错误正文(HTML 404 页、GitHub 限流提示),整页会落盘覆盖原始数据
文件;harvest() 对不认识的行是跳过,解析出 0 条。之后每次 rebuild 被零记录
守卫拒绝(_lmdb.py `_zero_records_guard`)、库里停在旧版数据、任务进失败重试,health()
按数据文件修改时间反而报「不陈旧」;该源第一次建库时会提交一个空库。
原始证据(旧数据文件)在错误页落盘那一刻就丢了——这是本闸要防的事。

补法:#1281 起分两类:单文件源覆写 ``Source.validate_content``(范例
voipbl),守卫过了再由基类默认下载原子落地;多文件编排 / md5 对账 /
zip 解包装不进单文件骨架的源自管 ``download()``(范例 netlas_free_iocs)。
确实不需要自己写 download() 的源,在本文件 EXEMPT 表登记,写一句理由并带票号。

判据取宽口径(任务书 §七-1):A 家族(isinstance Source)登记源里 download
还是基类函数对象的,一律要豁免——包括只覆写 rebuild() 不覆写 harvest() 的
写法(caida_asorg 等 4 例),它们面对的是同一个下载问题。
"""
import re

from ipdb._registry import sources
from ipdb._source_base import Source

# 公开读门快照做模块级别名(只读遍历,先例 test_feeds_manifest_sync.py:36)
_sources = sources()

_TICKET_RE = re.compile(r"#\d+")


def _default_download_names(items) -> list[str]:
    """A 家族里 download() 还是基类 Source.download 的源名,升序。"""
    return sorted(
        s.name for s in items
        if isinstance(s, Source) and type(s).download is Source.download
    )


def _unexempted_names(items, exempt: dict[str, str]) -> list[str]:
    """走默认下载、又不在豁免表里的源名,升序。"""
    return [n for n in _default_download_names(items) if n not in exempt]


# 豁免表:走基类默认下载的 A 家族源 → 理由。每条理由必须非空且带票号
# (#数字):欠着的写跟进票,长期豁免写裁定它的那张票。
# #1164(2026-12-17)落地后:基类 download() 落盘前跑可覆写的
# validate_content(缺省拒空白体与 HTML 错误页),下列五源各覆写了
# 「至少认得一条自己格式的记录」的形状校验;它们仍走默认 download()
# (没有自己的暂存-确认状态机),继续留在表里登记这个事实。
EXEMPT: dict[str, str] = {
    "artex_ioc_feed": (
        "十二列 CSV;走基类默认 download(),内容守卫走 #1164 的可覆写 "
        "validate_content(本源覆写:表头四列 + 一行 indicator 可解析,"
        "拒空白体/HTML 错误页),没有自己的暂存-确认 download()(#1458)"
    ),
    "bruteforce": (
        "明文行表(IP#备注);走基类默认 download(),内容守卫走 #1164 的"
        "可覆写 validate_content(本源覆写形状校验,拒空白体/HTML 错误页/"
        "无记录形行),没有自己的暂存-确认 download()"
    ),
    "metowolf_iplist": (
        "明文网段行表;走基类默认 download(),内容守卫走 #1164 的可覆写"
        " validate_content(本源覆写形状校验,拒空白体/HTML 错误页/"
        "无网段形行),没有自己的暂存-确认 download()"
    ),
    "mirage_feed": (
        "CSV,ip 列;走基类默认 download(),内容守卫走 #1164 的可覆写"
        " validate_content(本源覆写形状校验,拒空白体/HTML 错误页/"
        "无 ip 行),没有自己的暂存-确认 download()"
    ),
    "reportedip": (
        "CSV,ip 列;走基类默认 download(),内容守卫走 #1164 的可覆写"
        " validate_content(本源覆写形状校验,拒空白体/HTML 错误页/"
        "无 ip 行),没有自己的暂存-确认 download()"
    ),
    "tweetfeed": (
        "CSV,第 3 列类型、第 4 列 ip;走基类默认 download(),内容守卫走"
        " #1164 的可覆写 validate_content(本源覆写形状校验,拒空白体/"
        "HTML 错误页/无 ip 行),没有自己的暂存-确认 download()"
    ),
    "maltrail_mass_scanner": (
        "明文行表(地址#组织);走基类默认 download(),内容守卫走 #1164 的"
        "可覆写 validate_content(本源覆写三关:空白体/Maltrail developers"
        "表头/MIN_ENTRIES 地板),重试循环是基类拷贝,#1281 一并收口,没有"
        "自己的暂存-确认 download()"
    ),
    "voipbl": (
        "明文网段行表;走基类默认 download(),内容守卫走 #1164 的可覆写"
        " validate_content(本源覆写四关:空白体/TOTAL NETBLOCK 表头/"
        "总数对账截断防线/MIN_NETS 地板),#1281 收口,没有自己的暂存-"
        "确认 download()"
    ),
    "netapi": (
        "JSONL 行表;走基类默认 download(),内容守卫走 #1164 的可覆写"
        " validate_content(本源覆写 JSONL 活性探针:ip 可解析为 IPv4,"
        "_jsonl.has_row 共享骨架),#1281 收口,没有自己的暂存-确认 "
        "download()"
    ),
    "validin_phish_feed": (
        "明文行表(一行一个域名,带路径 / scheme / 端口的行取主机入域名"
        "键);走基类默认 download(),内容守卫走 #1164 的可覆写 "
        "validate_content(本源覆写两关:活性探针(首条非空非注释行取主机过 "
        "normalize_domain)/ 缩水守卫(新字节数 × 5 < 旧字节数拒,"
        "ransomware_live 先例)),#1804 接入,没有自己的暂存-确认 "
        "download()"
    ),
    "phishdestroy": (
        "明文行表(一行一个域名,带路径 / scheme / 端口的行取主机入域名"
        "键);走基类默认 download(),内容守卫走 #1164 的可覆写 "
        "validate_content(本源覆写两关:活性探针(首条非空行取主机过 "
        "normalize_domain)/ 缩水守卫(新字节数 × 2 < 旧字节数拒,"
        "ransomware_live 先例)),#1454 接入,没有自己的暂存-确认 "
        "download()"
    ),
    "netapi_domains": (
        "JSONL 行表;走基类默认 download(),内容守卫走 #1164 的可覆写"
        " validate_content(本源覆写 JSONL 活性探针:domain 过 "
        "normalize_domain,_jsonl.has_row 共享骨架),#1281 收口,没有"
        "自己的暂存-确认 download()"
    ),
    "spamdomains": (
        "纯文本行表(一行一个域名);走基类默认 download(),内容守卫走 "
        "#1164 的可覆写 validate_content(本源覆写活性探针:首条非空行过 "
        "normalize_domain),#1281 收口,没有自己的暂存-确认 download()"
    ),
    "dnsbunker_cti": (
        "纯文本行表(一行一个域名,前面带 ``#`` 头注释);走基类默认 "
        "download(),内容守卫走 #1164 的可覆写 validate_content(本源覆写 "
        "活性探针:首条非空、非头注释行过 normalize_domain),#1807 接入,"
        "没有自己的暂存-确认 download()"
    ),
    "certsi_hashes": (
        "纯文本行表(一行一个 sha256);走基类默认 download(),内容守卫走 "
        "#1164 的可覆写 validate_content(本源覆写形状探针:首条非空行恰 "
        "64 位 hex,403 错误页/停运公告不命中),#1498 接入,没有自己的 "
        "暂存-确认 download()"
    ),
    "aprensec_malware": (
        "CSV 行表;走基类默认 download(),内容守卫走 #1164 的可覆写"
        " validate_content(本源覆写表头探针:首条非空行 = sha256,"
        "sha1,md5,… CSV 表头),#1450 接入,没有自己的暂存-确认 "
        "download()"
    ),
    "phishunt": (
        "明文行表(每行一个完整 URL);走基类默认 download(),内容守卫走"
        " #1164 的可覆写 validate_content(本源覆写形状校验:扫到第一条"
        "过 normalize_url 的行就过),#1449 接入,没有自己的暂存-确认 "
        "download()"
    ),
    "loldrivers": (
        "CSV 行表;走基类默认 download(),内容守卫走 #1164 的可覆写"
        " validate_content(本源覆写表头探针:首行同时含 Category 与 "
        "KnownVulnerableSamples_SHA256 列名),#1451 接入,没有自己的"
        "暂存-确认 download()"
    ),
    "sgitf_ai_agents": (
        "明文域名行表;走基类默认 download(),内容守卫走 #1164 的可覆写"
        " validate_content(本源覆写域名活性探针 + 行数界 300-5,000:"
        "逐行找第一条能过 normalize_domain 的非空行),没有自己的暂存-"
        "确认 download()(#1457)"
    ),
    "threatdefence": (
        "10 列 CSV(type/value 列);走基类默认 download(),内容守卫走"
        " #1164 的可覆写 validate_content(本源覆写形状校验:表头含 "
        "type/value 两列、至少一行 value 可解析为 IP/域名/网址),#1456 "
        "接入,没有自己的暂存-确认 download()"
    ),
    "offensive_agency": (
        "NDJSON 行表;走基类默认 download(),内容守卫走 #1164 的可覆写"
        " validate_content(本源覆写逐行校验:每行带必填键的 JSON、行数"
        "下限/上限/缩水守卫、日期不晚于今天 + 余量),#1350 接入,没有"
        "自己的暂存-确认 download()"
    ),
    "codelake": (
        "TSV 行表(#1455,# 头注 + 四列);走基类默认 download(),内容"
        "守卫走 #1164 的可覆写 validate_content(本源覆写形状探针:# "
        "codelake Research 头注 + 一条四列、indicator 过 normalize_domain "
        "的数据行),#1281 收口,没有自己的暂存-确认 download()"
    ),
    "sapics_origin_asn": (
        "四列 CSV(range 起止,asn,org);走基类默认 download(),内容守卫"
        "走 #1164 的可覆写 validate_content(本源覆写形状校验:合形行数"
        "下限 = 2026-12-22 快照 577,277 行的一半,range 同族可解析 + asn"
        "数字 + start≤end),#1803 接入,没有自己的暂存-确认 download()"
    ),
    "codelake_hashes": (
        "纯文本行表(一行一个 sha256,# 头注);走基类默认 download(),"
        "内容守卫走 #1164 的可覆写 validate_content(本源覆写三层守卫:"
        "# codelake research 头注 + 5 行 64 位 hex 下限、半量层两道"
        "(头注对账严格不等即拒 + 对旧文件计数减半拒收;计数行格式"
        "漂移降级打 WARN),#1806 接入,没有自己的暂存-确认 "
        "download()"
    ),
}


def test_default_download_sources_are_exempt() -> None:
    """走基类默认下载的 A 家族源必须都在 EXEMPT 表里。"""
    missing = _unexempted_names(_sources, EXEMPT)
    assert not missing, (
        f"{len(missing)} 个源覆写了 harvest()(或只覆写 rebuild())却仍走"
        f"基类默认下载: {missing}。"
        "基类 download() 落盘前只拒空白体,上游回 200 加错误正文会整页落盘、"
        "解析 0 条。补法:在源类里覆写 download(),下到暂存文件、确认有一行"
        "能解析再替换正式文件(先例 backend/ipdb/_sources/netapi.py:137-182);"
        "确实不需要的,在本文件 EXEMPT 登记并写理由和票号。"
    )


def test_exempt_entries_are_registered_sources() -> None:
    """豁免表条目必须指向真实存在的登记源(防改名后豁免失效成幽灵)。"""
    registered = {s.name for s in _sources}
    ghosts = sorted(set(EXEMPT) - registered)
    assert not ghosts, (
        f"豁免表里的源名不是已登记源: {ghosts}。"
        f"源若已改名/退役,同步更新本文件的 EXEMPT 表。"
    )


def test_exempt_entries_still_use_default_download() -> None:
    """豁免表条目必须仍然走默认下载;源已自己写了 download() 的条目要删。"""
    defaults = set(_default_download_names(_sources))
    # 未登记的名字由上一条测试报,这里跳过,避免一条变异红两遍刷屏。
    registered = {s.name for s in _sources}
    stale = sorted(
        n for n in EXEMPT if n in registered and n not in defaults
    )
    assert not stale, (
        f"豁免表里的源已不再走基类默认下载(自己写了 download() 或已不是"
        f"A 家族): {stale}。把对应条目从 EXEMPT 表删掉。"
    )


def test_exempt_reasons_carry_text_and_ticket() -> None:
    """每条豁免理由非空(去空白后)且带票号(#数字)。"""
    bad = sorted(
        n for n, reason in EXEMPT.items()
        if not reason.strip() or not _TICKET_RE.search(reason)
    )
    assert not bad, (
        f"豁免表条目理由缺失或没带票号(#数字): {bad}。"
        "欠着的写跟进票,长期豁免写裁定它的那张票。"
    )


def test_predicate_on_synthetic_classes(tmp_path) -> None:
    """判据本身灵不灵,用三个假源类现场证明(真源将来都补了 download()
    之后,这条是判据仍生效的唯一证据)。"""
    # 只覆写 harvest() → 走默认下载,必须出现在名单里。
    class HarvestOnly(Source):
        name = "synthetic_harvest_only"
        category = "geo_asn"
        url = "https://example.invalid/feed"
        filename = "synthetic_harvest_only.txt"
        fields = ("ip_range",)

        def harvest(self):
            yield from ()

    # 在 HarvestOnly 之上再覆写 download() → 不出现在名单里。
    class HarvestAndDownload(HarvestOnly):
        name = "synthetic_harvest_and_download"

        def download(self, token=None):
            return None

    # 只覆写 rebuild()、不覆写 harvest() → 宽判据也要查(任务书 §七-1)。
    class RebuildOnly(Source):
        name = "synthetic_rebuild_only"
        category = "geo_asn"
        url = "https://example.invalid/feed"
        filename = "synthetic_rebuild_only.txt"
        fields = ("ip_range",)

        def rebuild(self, progress=None):
            return 0

    trio = [
        HarvestOnly(data_dir=tmp_path),
        HarvestAndDownload(data_dir=tmp_path),
        RebuildOnly(data_dir=tmp_path),
    ]
    defaults = _default_download_names(trio)
    assert defaults == ["synthetic_harvest_only", "synthetic_rebuild_only"], defaults

    unexempted = _unexempted_names(trio, {})
    assert unexempted == ["synthetic_harvest_only", "synthetic_rebuild_only"], (
        unexempted
    )

    exempted = _unexempted_names(
        trio, {"synthetic_harvest_only": "#1", "synthetic_rebuild_only": "#1"}
    )
    assert exempted == [], exempted
