"""共享排除表合一契约(#1511 T1,design §3)。

三件事钉住:
1. 并集完整性:threatdefence 自有表 40 条与 codelake 工作树版条目都在
   (抽样钉 + 总数钉——条数变化必须是刻意的,照 design §6 第 7 条)。
2. 统一口径:两区都是「主机等于表项,或以 .表项 结尾」;租户平台补充表
   (第 3 区)不进 ``shared_infra_reason``——它只给 §2.1 (乙) 分类用,
   不是拒收表。
3. 关键约束(design §3):并集表绝不能当行过滤器套进指控型源——AST 扫
   ``_sources/``,``shared_infra_reason`` 只许出现在 ``_shared_infra``
   本体与声明联络型语义的 ``threatdefence`` 里;第三个文件引用即红。

测试零 patch(不做 monkeypatch 私名):全走公共常量与公共函数。
"""
import ast
import importlib.util
from pathlib import Path

_SOURCES_DIR = (Path(__file__).resolve().parents[2] / "ipdb" / "_sources")

_SPEC = importlib.util.spec_from_file_location(
    "_shared_infra_under_test", _SOURCES_DIR / "_shared_infra.py")
si = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(si)


def test_union_completeness_threatdefence_entries():
    # threatdefence 自有表并入的抽样(不再有第二份表,#1456/#1503)
    for host in ("ghfast.top", "api.typesafe.ai", "opencode.ai",
                 "mirrors.ustc.edu.cn", "pypi.org", "registry.npmjs.org",
                 "api.minimaxi.com", "bedrock-runtime.us-east-1.amazonaws.com"):
        assert host in si.SHARED_SERVICE_HOSTS, host


def test_union_completeness_codelake_entries():
    # codelake 工作树版(#1455)条目抽样
    for host in ("raw.githubusercontent.com", "api.trongrid.io",
                 "web.archive.org", "dnslog.cn", "xget-cfw.fireline.fun"):
        assert host in si.SHARED_SERVICE_HOSTS, host


def test_table_sizes_and_no_duplicates():
    # 总数钉:改表必须过设计稿计数(35 后缀 / 252 端点,#1511 T1 合一并集)
    assert len(si.SHARED_INFRA_SUFFIXES) == 35
    assert len(si.SHARED_SERVICE_HOSTS) == 252
    # 后缀表是 tuple,不许有重复条目
    assert len(set(si.SHARED_INFRA_SUFFIXES)) == len(si.SHARED_INFRA_SUFFIXES)


def test_zone1_suffix_match_semantics():
    assert si.shared_infra_reason("oast.fun") == "shared-infrastructure:oast.fun"
    assert si.shared_infra_reason("c.oast.fun") == "shared-infrastructure:oast.fun"
    assert si.shared_infra_reason("notoast.fun") is None  # 后缀不外溢到非 . 分界


def test_zone2_unified_suffix_match():
    # #1511 统一口径:第 2 区也从「只比整串」放宽为后缀比(master 旧口径下
    # 子域不命中;变异证红点——改回 `h == entry` 本条即红)
    assert si.shared_infra_reason("checkip.amazonaws.com") == \
        "shared-service:checkip.amazonaws.com"
    assert si.shared_infra_reason("pool.checkip.amazonaws.com") == \
        "shared-service:pool.checkip.amazonaws.com"
    assert si.shared_infra_reason("raw.githubusercontent.com") == \
        "shared-service:raw.githubusercontent.com"
    assert si.shared_infra_reason("evil.example.com") is None


def test_tenant_zone_not_a_rejection_table():
    # 第 3 区只给 §2.1 (乙) 分类用,不进 shared_infra_reason:
    # 指控落在租户子域照收(design §3;变异证红点——把 TENANT_PLATFORM_
    # SUFFIXES 接进 shared_infra_reason 本条即红)
    assert si.shared_infra_reason("foo.weebly.com") is None
    assert si.shared_infra_reason("weebly.com") is None
    assert si.shared_infra_reason("bar.sslip.io") is None


def test_shared_infra_reason_never_called_by_accusation_sources():
    # 关键约束(design §3,实测 2026-12-20:threatdefence 40 条套 urlhaus
    # 网址行会命中 400,140 行 ≈ 九成源)。AST 扫源码:公共排除函数只许
    # 被声明联络型语义的源(threatdefence)引用;指控型源文件出现即红。
    allowed = {"_shared_infra.py", "threatdefence.py"}
    offenders = []
    for p in sorted(_SOURCES_DIR.glob("*.py")):
        if p.name in allowed:
            continue
        tree = ast.parse(p.read_bytes())
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id == "shared_infra_reason":
                offenders.append(f"{p.name}:{node.lineno}")
            if isinstance(node, ast.Attribute) and node.attr == "shared_infra_reason":
                offenders.append(f"{p.name}:{node.lineno}")
    assert not offenders, (
        "#1511 关键约束违反:并集排除表不得进指控型源(行即指控)。以下文件"
        "引用了 shared_infra_reason,要么该源声明联络型语义并改本测试白名单,"
        "要么移除引用:" + ", ".join(offenders))
