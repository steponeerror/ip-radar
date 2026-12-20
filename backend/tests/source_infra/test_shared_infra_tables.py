"""共享排除表合一契约(#1511 T1,design §3)。

三件事钉住:
1. 并集完整性:threatdefence 自有表 40 条与 codelake 工作树版条目都在
   (抽样钉 + 总数钉——条数变化必须是刻意的,照 design §6 第 7 条)。
2. 统一口径:两区都是「主机等于表项,或以 .表项 结尾」;租户平台补充表
   (第 3 区)不进 ``shared_infra_reason``——它只给 §2.1 (乙) 分类用,
   不是拒收表。
3. 关键约束(design §3):并集表绝不能当行过滤器套进指控型源——AST 扫
   ``_sources/``,``shared_infra_reason`` 只许被声明联络型语义(类体
   ``popular_hosts = "reject"``、继承 ``Source``)的源模块引用;第三个
   文件引用即红。与
   ``test_infra_noise_filter_contract.py`` 的
   ``test_non_reject_sources_never_call_popular_or_shared_reason`` 同判
   据的两份实现:那票拦热门域线接线,本票拦并集表常量,互为指引。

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
    # codelake 工作树版(#1455)独有条目抽样(raw.githubusercontent.com /
    # dnslog.cn / xget-cfw.fireline.fun 是 threatdefence 条目,测不到
    # codelake 完整性——review-1526 P3)。
    for host in ("api.trongrid.io", "ntfy.sh", "ko-fi.com",
                 "az793023.vo.msecnd.net", "api.mainnet-beta.solana.com"):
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
    # 非点分界反例(review-1526 P3):checkip.amazonaws.com 在表里,但
    # evilcheckip.amazonaws.com 不是它的子域,不许外溢。
    assert si.shared_infra_reason("evilcheckip.amazonaws.com") is None


def test_tenant_suffixes_no_dup_no_overlap():
    # 第 3 区自身无重复,且与第 1、2 区不相交(review-1526 P3):
    # 三区语义互斥,重复/相交会让 §2.1 分类与拒收判定互相污染。
    z3 = si.TENANT_PLATFORM_SUFFIXES
    assert len(set(z3)) == len(z3)
    assert not set(z3) & set(si.SHARED_INFRA_SUFFIXES)
    assert not set(z3) & si.SHARED_SERVICE_HOSTS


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
    # 被声明联络型语义的源(publishers 类体 popular_hosts = "reject",
    # #1511 T3/#1523 已落地)引用;指控型源文件出现即红。T5(#1501)
    # 起白名单按声明判:codelake 声明 reject 后自动放行(本测试原注释
    # 的过渡白名单退役)。
    allowed = {"_shared_infra.py"}

    def _declared_popular_hosts_value(cls) -> str | None:
        """类体里 ``popular_hosts`` 的声明值;没声明 → None。两种写法都
        认(AnnAssign 不认会误判红:``_base.py`` 自己就是带注解写法,
        review-1501-t5 P3-1);值不是字符串字面量 → "?"。"""
        for st in cls.body:
            target_hit = (
                (isinstance(st, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == "popular_hosts"
                    for t in st.targets))
                or (isinstance(st, ast.AnnAssign)
                    and isinstance(st.target, ast.Name)
                    and st.target.id == "popular_hosts"
                    and st.value is not None))
            if target_hit:
                v = st.value
                return v.value if isinstance(v, ast.Constant) else "?"
        return None

    def _declares_reject(tree) -> bool:
        # 声明类必须继承 Source(辅助类带同名字面量不许当通行证,
        # review-1501-t5 P3-1):基类名写 Source 或 ipdb._source_base 的
        # 末段 Source 都认。
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            if _declared_popular_hosts_value(node) != "reject":
                continue
            for b in node.bases:
                name = (b.attr if isinstance(b, ast.Attribute)
                        else b.id if isinstance(b, ast.Name) else None)
                if name == "Source":
                    return True
        return False

    offenders = []
    for p in sorted(_SOURCES_DIR.glob("*.py")):
        tree = ast.parse(p.read_bytes())
        if p.name in allowed or _declares_reject(tree):
            continue
        for node in ast.walk(tree):
            # import 级拦截(review-1526 P1-1):from .._shared_infra import
            # 什么名字、有没有 as 别名都拦——别名后调用 (_skip(host)) 不再
            # 出现原名;import 表常量自己写循环同样拦(threatdefence 当初
            # 正是自带一张表)。Name / Attribute 两查保留,兜运行期转发。
            if isinstance(node, ast.ImportFrom) and (
                    (node.module and node.module.endswith("_shared_infra"))
                    or any(a.name.endswith("_shared_infra") for a in node.names)):
                # module 为 None 时是 `from . import _shared_infra` 形
                # (review-1526-r2 P2):别名名单也查,盖住这种相对导入。
                offenders.append(f"{p.name}:{node.lineno}:import-from {node.module}")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.endswith("_shared_infra") or \
                            alias.name.startswith("ipdb._sources._shared_infra"):
                        offenders.append(f"{p.name}:{node.lineno}:import {alias.name}")
            if isinstance(node, ast.Name) and node.id == "shared_infra_reason":
                offenders.append(f"{p.name}:{node.lineno}")
            if isinstance(node, ast.Attribute) and (node.attr == "shared_infra_reason"
                    or node.attr in ("SHARED_SERVICE_HOSTS", "SHARED_INFRA_SUFFIXES")):
                offenders.append(f"{p.name}:{node.lineno}")
            # 表常量直查(review-1526 P1-1 变异):引用两份表名本身也算——
            # 拿表自己写循环等于把并集表接进本源。
            if isinstance(node, ast.Name) and node.id in (
                    "SHARED_SERVICE_HOSTS", "SHARED_INFRA_SUFFIXES"):
                offenders.append(f"{p.name}:{node.lineno}:ref {node.id}")
    assert not offenders, (
        "#1511 关键约束违反:并集排除表不得进指控型源(行即指控)。以下文件"
        "引用了 shared_infra_reason,要么该源类(继承 Source)声明 "
        "popular_hosts = \"reject\"(联络型语义,契约按声明判),"
        "要么移除引用:" + ", ".join(offenders))
