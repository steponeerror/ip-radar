"""热门域判定模块契约(#1511 T2;设计稿 §5.1 前 6 条断言逐条落测试,
变异证红记录见本票工作日志 docs 仓 work-log-1511-t2t3.md)。

清单真身(已装 pymispwarninglists 的 Tranco 前 100 万)在模块级 fixture
里加载一次,分类断言全部走 ``snapshot=`` 注入缝(不 patch 私名,
check_patch_baseline 纪律);开关断言走环境变量(不 patch)。
零网络。
"""
import logging
import time
from collections import Counter
from pathlib import Path

import pytest

from ipdb._source_base import Source
from ipdb._sources._lmdb import count_path, ptr_path
from ipdb._sources._popular_hosts import (
    ENV_SWITCH,
    TENANT_PLATFORM_SUFFIXES,
    load_tranco_snapshot,
    popular_host_reason,
    popular_hosts_enabled,
)
from ipdb._strkeys import keys_base, read_rows, rebuild_with_keys
from tests._wait import wait_until


@pytest.fixture(scope="module")
def tranco():
    hosts, version = load_tranco_snapshot()
    return hosts, version


# ── §5.1 断言 6:快照版本钉测 + 集合大小 ──────────────────────

def test_tranco_snapshot_version_and_size_pinned(tranco):
    hosts, version = tranco
    assert version == "20250115"          # 包数据件 version(constraints 钉包)
    assert len(hosts) == 1_000_000        # 前 100 万份(§6 第 2 条推荐)


def test_tenant_platform_table_contract():
    """表契约(P3-6,取代钉死条数):无重复、全小写、无前导点;
    设计稿 §3 列出的 15 家 ⊆ 表(补充表只增不减)。"""
    assert len(set(TENANT_PLATFORM_SUFFIXES)) == len(TENANT_PLATFORM_SUFFIXES)
    for entry in TENANT_PLATFORM_SUFFIXES:
        assert entry == entry.lower() and not entry.startswith(".")
    assert set((
        "weebly.com", "godaddysites.com", "wordpress.com",
        "000webhostapp.com", "teachable.com", "glitch.me",
        "mybluehost.me", "webcindario.com", "ghost.io", "zapier.app",
        "readme.io", "mystrikingly.com", "backblazeb2.com", "sslip.io",
        "nip.io",
    )) <= set(TENANT_PLATFORM_SUFFIXES)


def test_env_switch_default_on(monkeypatch):
    monkeypatch.delenv(ENV_SWITCH, raising=False)
    assert popular_hosts_enabled() is True
    monkeypatch.setenv(ENV_SWITCH, "off")
    assert popular_hosts_enabled() is False


# ── §5.1 断言 1:按主域名比,不是子串 ─────────────────────────

def test_bare_and_www_popular_host(tranco):
    hosts, _ = tranco
    assert popular_host_reason("evil.com", snapshot=hosts) == \
        "popular-host:evil.com"
    # www.nike.com 不在 Tranco 原表,主域名层面命中(§5.1 断言 5 同款)
    assert "www.nike.com" not in hosts
    assert popular_host_reason("www.nike.com", snapshot=hosts) == \
        "popular-host:www.nike.com"


def test_registrable_boundary_not_substring(tranco):
    hosts, _ = tranco
    # 主域名是 evil.cn,不因含 nike.com 字样命中
    assert popular_host_reason("nike.com.evil.cn", snapshot=hosts) is None


# ── §5.1 断言 2:PSL 私有段 → None ────────────────────────────

def test_psl_private_tenant_subdomains(tranco):
    hosts, _ = tranco
    assert popular_host_reason("foo.pages.dev", snapshot=hosts) is None
    assert popular_host_reason("foo.github.io", snapshot=hosts) is None


# ── §5.1 断言 3:租户平台补充表 → None ────────────────────────

def test_tenant_platform_subdomains(tranco):
    hosts, _ = tranco
    assert popular_host_reason("foo.weebly.com", snapshot=hosts) is None
    assert popular_host_reason("baz.weebly.com", snapshot=hosts) is None


# ── §5.1 断言 4:(丙)厂商子域 ────────────────────────────────

def test_vendor_subdomain(tranco):
    hosts, _ = tranco
    assert popular_host_reason("api.anthropic.com", snapshot=hosts) == \
        "popular-vendor-subdomain:api.anthropic.com"


# ── §5.1 断言 5:前 100 万档命中(前 1 万漏掉的痛点档)────────

def test_million_tier_hits(tranco):
    hosts, _ = tranco
    assert popular_host_reason("cursor.com", snapshot=hosts) == \
        "popular-host:cursor.com"
    assert popular_host_reason("openlibrary.org", snapshot=hosts) == \
        "popular-host:openlibrary.org"


# ── 边界与开关 ───────────────────────────────────────────────

def test_garbage_and_empty_inputs(tranco):
    hosts, _ = tranco
    assert popular_host_reason("", snapshot=hosts) is None
    assert popular_host_reason("not a domain!", snapshot=hosts) is None
    # 单标签名:registrable_domain 返回 None,不命中
    assert popular_host_reason("localhost", snapshot=hosts) is None


def test_switch_off_disables_even_popular(monkeypatch):
    # 开关优先于清单(§2.7):关掉后热门主机也返回 None。
    # 用小替身集合即可,不必加载真清单(注入缝用途示范)。
    monkeypatch.setenv(ENV_SWITCH, "0")
    assert popular_host_reason("evil.com",
                               snapshot=frozenset({"evil.com"})) is None
    monkeypatch.setenv(ENV_SWITCH, "1")
    assert popular_host_reason("evil.com",
                               snapshot=frozenset({"evil.com"})) == \
        "popular-host:evil.com"


def test_empty_snapshot_is_fail_open(monkeypatch):
    # 清单缺失(空集)→ 不丢任何行(fail-open,「证据永不灭失」)
    monkeypatch.setenv(ENV_SWITCH, "1")
    assert popular_host_reason("evil.com", snapshot=frozenset()) is None


def test_supplementary_scarf_gateway_and_dnsrd_pinned(tranco):
    """补充表新补两家钉测(评审 r2 P3:此前证据只在未入库的
    measure 读数里,T1 合并改路径后无从对账):租户子域返回 None
    (不被拒),厂商端点 api.scarf.sh 仍判丙 —— 补充表只收
    gateway.scarf.sh 后缀,不收整个 scarf.sh。"""
    hosts, _ = tranco
    assert popular_host_reason("strix.gateway.scarf.sh",
                               snapshot=hosts) is None
    assert popular_host_reason("redhatupdating432.dnsrd.com",
                               snapshot=hosts) is None
    assert popular_host_reason("api.scarf.sh", snapshot=hosts) == \
        "popular-vendor-subdomain:api.scarf.sh"


def test_load_tranco_snapshot_missing_list_key_fails_open(
        tmp_path, monkeypatch, caplog):
    """JSON 可解析但缺 ``list`` 键 → 同样 fail-open(空集 + WARNING),
    不炸重建(评审 r2 P3-2:return 挪进 try 后的行为钉测)。真身清单
    不 patch —— 用假 spec 把包目录指到 tmp_path 里的形状坏文件。"""
    list_file = (tmp_path / "data" / "misp-warninglists" / "lists"
                 / "tranco" / "list.json")
    list_file.parent.mkdir(parents=True)
    list_file.write_text('{"version": "broken"}', encoding="utf-8")

    class _FakeSpec:
        submodule_search_locations = (str(tmp_path),)

    monkeypatch.setattr("importlib.util.find_spec", lambda _: _FakeSpec())
    with caplog.at_level(logging.WARNING,
                         logger="ipdb._sources._popular_hosts"):
        hosts, version = load_tranco_snapshot()
    assert hosts == frozenset() and version == ""
    assert "fail-open" in caplog.text

# ── §5.1:联络型源拒收与 #1071 零行守卫的组合(§2.5)────────────

class _Ev:
    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


class _ContactSource(Source):
    """联络型源桩(声明 reject,#1511 T3):harvest_keys 里把热门域
    甲/丙形态的行拒掉(threatdefence 同款接线),小替身清单注入。"""

    name = "contacts"
    filename = "contacts.csv"
    url = ""
    category = "threat"
    fields = ("marker",)
    has_keys = True
    key_types = ("domain",)
    ip_rows = False
    popular_hosts = "reject"

    def __init__(self, data_dir, keys=()):
        super().__init__(Path(data_dir))
        self._path.write_text("# contacts raw\n")
        self.keys = list(keys)

    def harvest(self):
        return iter(())

    def harvest_keys(self):
        reasons: Counter[str] = Counter()
        accepted = 0
        for k in self.keys:
            # 声明门控与 threatdefence 接线同形:只有声明 reject 的源
            # 才走热门域线(P2-1;tag 源命中行照产键)。
            skip = (popular_host_reason(k, snapshot=self.snapshot)
                    if self.popular_hosts == "reject" else None)
            if skip is not None:
                reasons[skip] += 1
                continue
            accepted += 1
            yield k, _Ev({"classification_type": "c2-server",
                          "verdict": "malicious", "marker": k})
        dropped = sum(reasons.values())
        logging.getLogger("ipdb._sources.contacts").info(
            "contacts keys harvest: rows=%d accepted=%d dropped=%d top=%s",
            accepted + dropped, accepted, dropped,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")

    snapshot = frozenset({"evil.com", "weebly.com"})


def test_contact_reject_can_hit_zero_keys_and_guard_holds_epoch(
        tmp_path, monkeypatch, caplog):
    """所有行都是热门域甲/丙形态的联络型源:重建产 0 键 → #1071 守卫
    raise、旧纪元保留(设计稿 §2.5「守卫保持原样,补一条测试」)。"""
    monkeypatch.setenv(ENV_SWITCH, "1")
    src = _ContactSource(tmp_path, ["a.example", "b.example", "c.example"])
    rebuild_with_keys(src)
    key_base = keys_base(src)
    key_ptr1 = int(ptr_path(key_base).read_text())

    # 等条件:原 sleep(0.02) 是给「新 raw 的 mtime 严格晚于上一轮纪元」
    # 留墙钟余量;现在记第一轮之后的墙钟,重写 raw 直到 st_mtime_ns 越过它。
    wall_ns = time.time_ns()

    def _rewrite_raw_popular():
        src._path.write_text("# corrupted: every row is a popular host\n")
        return src._path.stat().st_mtime_ns > wall_ns
    wait_until(_rewrite_raw_popular, msg="raw mtime 未越过第一轮 wall_ns")
    src.keys = ["evil.com", "www.evil.com", "api.evil.com"]
    with caplog.at_level(logging.INFO, logger="ipdb._sources.contacts"):
        with pytest.raises(RuntimeError, match="keys harvest produced 0 rows"):
            rebuild_with_keys(src)
    # 旧键库原样(可对账:日志有 popular-host / popular-vendor-subdomain)
    assert int(ptr_path(key_base).read_text()) == key_ptr1
    assert int(count_path(key_base).read_text()) == 3
    assert len(read_rows(key_base, "a.example")) == 1
    logs = [r.getMessage() for r in caplog.records
            if r.getMessage().startswith("contacts keys harvest:")]
    assert logs and "popular-host:evil.com=1" in logs[-1]
    assert "popular-host:www.evil.com=1" in logs[-1]
    assert "popular-vendor-subdomain:api.evil.com=1" in logs[-1]


def test_contact_reject_env_off_restores_all_rows(tmp_path, monkeypatch):
    """开关关掉重建即恢复全量行(证据永不灭失;§2.7)。"""
    monkeypatch.setenv(ENV_SWITCH, "0")
    src = _ContactSource(tmp_path, ["a.example", "evil.com"])
    rebuild_with_keys(src)
    key_base = keys_base(src)
    assert int(count_path(key_base).read_text()) == 2
    assert len(read_rows(key_base, "evil.com")) == 1


def test_psl_private_platform_in_injected_list_is_tenant(monkeypatch):
    # PSL 私有段平台(哪怕主域名出现在替身清单里)也是租户(乙),不判丙
    monkeypatch.setenv(ENV_SWITCH, "1")
    assert popular_host_reason("foo.github.io",
                               snapshot=frozenset({"github.io"})) is None


class _TagContactSource(_ContactSource):
    """声明 tag 的联络型源桩(P2-1):命中行照产键、条数不变
    (设计稿 §5.1 第 8 行「声明 tag(或缺省)的源」本片唯一能落测的
    半句;查询期打标那半句归 T4)。"""

    popular_hosts = "tag"


def test_tag_source_keeps_popular_host_keys(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_SWITCH, "1")
    src = _TagContactSource(tmp_path, ["evil.com", "a.example"])
    rebuild_with_keys(src)
    key_base = keys_base(src)
    # 开关开:两条键都出(命中行照产键),dropped=0
    assert int(count_path(key_base).read_text()) == 2
    assert len(read_rows(key_base, "evil.com")) == 1
    assert len(read_rows(key_base, "a.example")) == 1
    # 开关关:同样全量(tag 源本就不拒,零变化)
    monkeypatch.setenv(ENV_SWITCH, "0")
    (tmp_path / "off").mkdir()
    src2 = _TagContactSource(tmp_path / "off", ["evil.com", "a.example"])
    rebuild_with_keys(src2)
    assert int(count_path(keys_base(src2)).read_text()) == 2


def test_invalid_popular_hosts_declaration_raises():
    """声明值闭集守卫常驻测试(P2-6,先例
    tests/core/test_keyed_only_sources.py 的守卫配对):写错拼法在
    类创建处 TypeError,不带病进重建。"""
    with pytest.raises(TypeError, match="popular_hosts must be one of"):
        class _BadDecl(Source):
            name = "baddecl"
            filename = "baddecl.csv"
            url = ""
            category = "threat"
            fields = ("x",)
            popular_hosts = "rejectx"
