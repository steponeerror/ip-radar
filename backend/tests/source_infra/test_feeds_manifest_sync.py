"""探测清单 ops/pipeline-core/feeds.txt 与源登记双向同步门(工单 #456)。

背景(2026-11-26):清单头写着「新增源 / 改源的下载端点 → 同 PR 更新本清单」,
但只靠人记——2026-11-20~22 合并的 7 个加源 PR 没有一个更新过它,71 个登记源
当时只有 52 个在清单。应用内「停更告警」量的是下载管道通不通,量不出上游内容
冻结(#455),运营健康轮这条探测是唯一在看上游冻结的东西,清单漏源 = 该源
上游冻结/失联永不被看见。(它能看出冻结的只有带 Last-Modified 的那些行——
2026-11-26 从生产服务器读响应头,120 行里 63 行带;GitHub 托管的 38 行全不带,
只判可达。清单头写明了这条局限,本测试只管「源在不在清单里」。)

三个方向各防一个:
- 登记 → 清单:加源后忘更新清单(本票的起因,7 个 PR 实证);
- 清单 → 登记:撤源后清单残留行(探测一个已不存在的源,读数永久噪音);
- 豁免表 → 登记:豁免条目是改名后的幽灵(源已改名或撤掉,豁免还在)。

清单的解析和七条规则都在 scripts/feeds_manifest.py(2026-12-26 卡 3 U3 起);
本文件只做三件事:给登记表、给豁免表、逐条规则断言为空。解析与生产包装是否
一致,由 scripts/test_feeds_manifest.py 的包装对照测试钉住,本文件不再自己
解析清单。豁免表 = 清单头散文「刻意不收录」名单的机读化(2026-11-26 搬入,
honyport 当时漏在散文外,补录缘由见条目)。

加源自动流程怎么过这道门(#456 评审 P1):轮内模型不写清单行(多端点源要人
选代表),所以加源轮的门跳过本文件;add-lift.mjs 在动任何文件之前先跑本文件
(新源不在清单也不在豁免表 = 停下,沙箱原样未动),清单行数变了再同步两处钉数;
人工开的 PR 由 CI 拦。
"""
import importlib.util
import sys
from pathlib import Path

from ipdb._registry import sources

# #556 9b:私名 _sources 已撤,公开读门快照做模块级别名(只读遍历)
_sources = sources()

_REPO_ROOT = Path(__file__).resolve().parents[3]
_MANIFEST = _REPO_ROOT / "ops" / "pipeline-core" / "feeds.txt"
_DECLARATIONS_DIR = _REPO_ROOT / "backend" / "ipdb" / "sources.d"

# 豁免表:已登记但刻意不进探测清单的源 → 缘由(清单头散文「刻意不收录」
# 名单的机读化;新增豁免须同 PR 在清单头分组注释里留一行指回本表)。
# 原则与清单头一致:只豁免「匿名 GET 探不到真数据端点」或「无网络抓取」
# 的源,不豁免任何有常驻数据 URL 的源。
EXEMPT: dict[str, str] = {
    # v2 exports 端点 Auth-Key 是路径段,匿名 404 必伪报不可达(票 #159);
    # 新鲜度由源健康 .last_updated 侧覆盖。
    "threatfox": "v2 exports 端点 Auth-Key 在路径段,匿名 404 伪报不可达(#159)",
    "urlhaus": "v2 exports 端点 Auth-Key 在路径段,匿名 404 伪报不可达(#159)",
    "malwarebazaar": "v2 exports 端点 Auth-Key 在路径段,匿名 401 伪报不可达(#1461;同 threatfox/urlhaus 口径)",
    # 月度滚动文件名,无常驻端点。
    "dbip_city": "月度滚动 URL(dbip-city-lite-YYYY-MM.csv.gz),无常驻端点",
    # {token} 模板 URL,匿名不可探。
    "ip2proxy": "{token} 模板 URL,匿名不可探",
    "ipinfo_lite": "{token} 模板 URL,匿名不可探",
    # 内嵌 CSV,无网络抓取。
    "infra_services": "内嵌 CSV,无网络抓取",
    # 自建 VPS 商家表:表即代码,download() no-op 无上游 URL(#824)。
    "vps_providers": "自建内存表(#824),无上游 URL 无网络抓取",
    # TAXII 端点密钥在 X-API-Key 请求头,匿名 401 / 403 伪报不可达(#1017);
    # 新鲜度由源健康 .last_updated 侧覆盖。
    "ransomware_live": "TAXII 端点密钥在 X-API-Key 请求头,匿名 401 / 403 "
                       "伪报不可达(#1017)",
    # 自建蜜罐聚合件:download() 走 docker bind mount 本地目录取件,
    # 无上游 URL(#253 url_exempt;ADR 0017)。清单头散文名单当时漏录,
    # 2026-11-26 机读化时补入(#456)。
    "honyport": "自建蜜罐,bind mount 本地取件无上游 URL(#253 url_exempt)",
    # cloud_ranges 微软段 confirmation.aspx 是下载确认页非数据,真实 download.microsoft.com
    # 链接运行时从页内解析,无常驻 URL——这是段级排除,不是豁免:源本身的七家云
    # (AWS/GCP/Oracle/Alibaba/Vultr/Linode/DigitalOcean)在清单里,所以它不进本表;整源从清单消失时
    # 「登记→清单」检查会红(#456 评审 P2-1)。
}


def _load_feeds_manifest():
    """按路径加载 scripts/feeds_manifest.py(先例:test_audit_same_start_cli._load_audit_module)。"""
    spec = importlib.util.spec_from_file_location(
        "feeds_manifest_gate", _REPO_ROOT / "scripts" / "feeds_manifest.py")
    mod = importlib.util.module_from_spec(spec)
    # 模块里用了 @dataclass 和 from __future__ import annotations:
    # dataclass 解析字符串注解时要能从 sys.modules 找到这个模块,先登记再执行。
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_fm = _load_feeds_manifest()


def _problems(*kinds: str) -> list:
    """七条规则对真清单跑一遍,只留指定 kind 的问题。"""
    text = _MANIFEST.read_text(encoding="utf-8")
    found = _fm.problems(
        text,
        declared=_fm.load_declared(_DECLARATIONS_DIR),
        registered={s.name for s in _sources},
        exempt=tuple(EXEMPT),
    )
    return [p for p in found if p.kind in kinds]


def _fmt(p) -> str:
    return f"  第 {p.lineno} 行:{p.message}" if p.lineno is not None else f"  - {p.message}"


def test_every_manifest_line_names_a_source() -> None:
    """清单每条数据行都必须解析出合法源名(#456 评审 P2-3):没有注解、注解
    首词异形、# 后是制表符的行,健康轮会回落按主机名记,登记↔清单的两个
    方向都看不见它——在这里就红。"""
    bad = _problems("shape-name")
    assert not bad, (
        f"探测清单 ops/pipeline-core/feeds.txt 这些行解析不出源名(健康轮会回落"
        f"按主机名记,同步门也看不见):\n" + "\n".join(_fmt(p) for p in bad) + "。"
        f"补法:在行内 # 后写源名([a-z0-9_],1 到 32 个字符,# 与源名之间用空格)。"
    )


def test_manifest_has_no_whitespace_only_lines() -> None:
    """清单里不能有纯空白行:旧 awk 会把它输出成一条空 URL,该缺陷已随
    #2024 换 scripts/feeds_manifest.py 包装修掉;本测试保留,拦着不让
    这种行再进清单。"""
    bad = _problems("shape-blank")
    assert not bad, (
        "探测清单里有纯空白行:\n" + "\n".join(_fmt(p) for p in bad) + "。删掉即可。"
    )


def test_registered_sources_in_manifest_or_exempt() -> None:
    """登记 → 清单:每个已登记源要么在清单,要么在豁免表(带缘由)。"""
    bad = _problems("unlisted")
    assert not bad, (
        f"{len(bad)} 个已登记源不在探测清单 ops/pipeline-core/feeds.txt,"
        f"也不在豁免表:\n" + "\n".join(_fmt(p) for p in bad) + "。"
        "补法:读该源 backend/ipdb/_sources/<名>.py 的 download(),把真实"
        "数据端点按 '<URL> # <source_name>' 写进 feeds.txt(匿名 GET 可达"
        "才收);确属探不了的(auth 路径段/{token} 模板/无网络抓取),"
        "在 test_feeds_manifest_sync.py 的 EXEMPT 表登记源名和缘由。"
    )


def test_exempt_entries_are_registered_sources() -> None:
    """豁免表条目必须指向真实存在的登记源(防改名后豁免失效成幽灵)。"""
    bad = _problems("exempt-unknown")
    assert not bad, (
        "豁免表里的源名不是已登记源:\n" + "\n".join(_fmt(p) for p in bad) + "。"
        f"源若已改名/退役,同步更新 test_feeds_manifest_sync.py 的 EXEMPT 表。"
    )


def test_manifest_sources_are_registered() -> None:
    """清单 → 登记:清单里每个源名必须是已登记源(抓撤源后的残留行)。"""
    bad = _problems("unregistered")
    assert not bad, (
        f"探测清单 ops/pipeline-core/feeds.txt 里的源名不是已登记源"
        f"(撤源残留?):\n" + "\n".join(_fmt(p) for p in bad) + "。"
        f"补法:源已退役就删掉对应行;是清单注解拼错就改行内 # 后的源名。"
    )


def test_declared_sources_are_listed():
    """声明源(backend/ipdb/sources.d/*.yaml 带 url 的)必须在探测清单,
    除非在豁免表(声明源也受豁免表约束,同登记源口径)。"""
    bad = _problems("declared-missing")
    assert not bad, "声明源不在探测清单:\n" + "\n".join(_fmt(p) for p in bad)


def test_manifest_urls_match_declarations():
    """清单里声明源的地址 = 声明文件写的下载地址,或用 @ 段写明跳转之后的落点。"""
    bad = _problems("declared-url-mismatch")
    assert not bad, "声明源的清单地址与声明文件不符:\n" + "\n".join(_fmt(p) for p in bad)
