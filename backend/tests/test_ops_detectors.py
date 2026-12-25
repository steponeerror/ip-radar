"""P1 确定性探测器(票 #154,spec #152 §2,TDD 红先行)。

钉住契约(独立真源 = spec §2 与票 #154 字面,不从被测模块导入常量,
防套套逻辑):

- 下载失败探测器:任务终态 failed + error_code=download → 产条
  (probe_class=download / action=retry_download / error_code 透传
  evidence / 连续失败计数);幂等 = 同源二次失败不双开(条目库语义键);
  severity 映射:连续≥3 high / 其余 medium;done/rebuild 失败清连败;
  cancelled 无证据不动;ops 伪源与非 download 码不产;error_signature =
  错误族(HTTP Error 403 → http_403,与降噪刀一同口径);
- 超龄探测器:内容年龄 > 2× 刷新周期产条(恰 2× 不产,严格大于);
  刷新周期 = 日更源 12h 槽位 / 其余 stale_days×24h(45h/12h 实证案例
  = spec §2 钉住);无数据文件不产(无内容年龄证据);幂等二次零写;
  目录型源内容 mtime = 目录内最新文件(_read_mtime 同源,2026-10-03
  线上判例:重写子文件不改目录 mtime);
- _tasks 旁挂零侵入:on_terminal 默认 None;回调吃 to_dict() 只读快照、
  每任务恰一次(_settled 幂等);回调抛错全吞,任务状态机/批次计数不变;
  真探测器装配后任务照常失败且条目即时出现(spec 验收面);
- scheduler on_scan 旁挂:扫描尾回调 (sources, now),默认 None 位等价。
"""

import re
import threading
import time
from pathlib import Path

import pytest
import yaml

# ── 独立真源字面(spec #152 §2 / 票 #154)──
TEN_FIELDS = [
    "id", "action", "args", "evidence", "impact",
    "rollback", "dedup_key", "severity", "cause_group", "status",
]
ITEM_NAME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}-item-[0-9a-f]{10}\.md$")


@pytest.fixture
def mod():
    """被测模块(RED 相位 = 模块不存在,逐测试失败;test_ops_items 同型)。"""
    import ipdb._ops_detectors as ops_detectors
    return ops_detectors


@pytest.fixture
def items_mod():
    import ipdb._ops_items as ops_items
    return ops_items


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    """ops 树落 tmp:IP_RADAR_DATA_DIR 指隔离目录,不碰真 data/。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    return tmp_path


def _items_dir(ops_env) -> Path:
    return ops_env / "ops" / "items"


def _read_items(ops_env) -> list[dict]:
    """条目全量解析(独立于被测模块:直接 glob + yaml)。"""
    if not _items_dir(ops_env).is_dir():
        return []
    out = []
    for p in sorted(_items_dir(ops_env).glob("*.md")):
        assert ITEM_NAME_RE.match(p.name), f"条目文件名形状非法: {p.name}"
        text = p.read_text(encoding="utf-8")
        assert text.startswith("---\n")
        end = text.find("\n---\n", 4)
        assert end != -1
        out.append(yaml.safe_load(text[4:end]))
    return out


def _wait_items(ops_env, timeout=5) -> list[dict]:
    """等条目落盘(终态 _set_state 先于收口 _settle,钩子在毫秒级尾随)。"""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        fms = _read_items(ops_env)
        if fms:
            return fms
        time.sleep(0.02)
    return _read_items(ops_env)


def _fail_td(source="spamhaus_drop", error="HTTP Error 403: Forbidden", **over):
    """任务终态快照(to_dict 形状;error_code=download 缺省)。"""
    td = {"id": "t1", "source": source, "host": "h", "state": "failed",
          "error": error, "error_code": "download", "batch_id": None,
          "received": 0, "total": 0}
    td.update(over)
    return td


# ══ 下载失败探测器 ═════════════════════════════════════════════════════

def test_download_failure_creates_item(mod, ops_env):
    det = mod.make_download_fail_detector()
    det(_fail_td())
    [fm] = _read_items(ops_env)
    for field in TEN_FIELDS:
        assert field in fm, f"缺冻结字段 {field}"
    assert fm["action"] == "retry_download"
    assert fm["dedup_key"]["probe_class"] == "download"
    assert fm["dedup_key"]["error_signature"] == "http_403"  # 错误族(401/403 单列)
    assert fm["cause_group"] == "download_failure"
    assert fm["status"] == "active"
    assert fm["args"] == {"source": "spamhaus_drop"}
    # error_code 透传 + 连续失败计数入 evidence(票 #154)
    assert fm["evidence"]["error_code"] == "download"
    assert fm["evidence"]["consecutive_failures"] == 1
    assert fm["evidence"]["last_error"] == "HTTP Error 403: Forbidden"
    assert fm["severity"] == "medium"          # 连续 1 < 3 → medium


def test_download_failure_idempotent_no_double_open(mod, ops_env):
    det = mod.make_download_fail_detector()
    det(_fail_td())
    det(_fail_td(id="t2"))                     # 同源二次失败(同错误族)
    fms = _read_items(ops_env)
    assert len(fms) == 1, "同源二次同族失败不双开(幂等归条目库)"


def test_download_failure_severity_high_at_three(mod, ops_env, items_mod):
    det = mod.make_download_fail_detector()
    det(_fail_td(id="t1"))
    det(_fail_td(id="t2"))                     # 连败 2,条目在飞不双开
    [first] = _read_items(ops_env)
    items_mod.set_status(first["id"], "done")  # 人审处置终态(升级沿复开链)
    det(_fail_td(id="t3"))                     # 连败 3 → 复开,severity high
    fms = _read_items(ops_env)
    assert len(fms) == 2
    reopened = next(f for f in fms if f["id"] != first["id"])
    assert reopened["supersedes"] == first["id"]
    assert reopened["severity"] == "high"      # 连续≥3 → high
    assert reopened["evidence"]["consecutive_failures"] == 3


def test_done_resets_streak(mod, ops_env, items_mod):
    det = mod.make_download_fail_detector()
    det(_fail_td(id="t1"))
    det(_fail_td(id="t2"))
    [first] = _read_items(ops_env)
    items_mod.set_status(first["id"], "dismissed")
    det({"id": "t3", "source": "spamhaus_drop", "host": None, "state": "done",
         "error": None, "error_code": None, "batch_id": None,
         "received": 0, "total": 0})           # 成功清连败
    det(_fail_td(id="t4"))                     # 重新连败 1 → medium
    reopened = [f for f in _read_items(ops_env) if f["id"] != first["id"]][0]
    assert reopened["evidence"]["consecutive_failures"] == 1
    assert reopened["severity"] == "medium"


def test_rebuild_failure_resets_and_produces_no_item(mod, ops_env):
    det = mod.make_download_fail_detector()
    det(_fail_td(id="t1"))                     # 连败 1
    det(_fail_td(id="t2", error_code="rebuild",
                 error="rebuild subprocess failed"))  # 下载已落地:清连败,不产
    det(_fail_td(id="t3"))                     # 重连败 1
    fms = _read_items(ops_env)
    assert len(fms) == 1
    assert fms[0]["evidence"]["consecutive_failures"] == 1


def test_cancelled_and_non_download_no_item(mod, ops_env):
    det = mod.make_download_fail_detector()
    det(_fail_td(id="t1", state="cancelled"))          # 取消:无证据不动
    det(_fail_td(id="t2", error_code="source_not_found"))
    det(_fail_td(id="t3", source="ops", error_code="download"))  # ops 伪源守卫
    assert _read_items(ops_env) == []


def test_error_families_observable(mod, ops_env):
    det = mod.make_download_fail_detector()
    det(_fail_td(source="src_a", error="HTTP Error 429: Too Many Requests"))
    det(_fail_td(source="src_b", error="HTTP Error 503: Service Unavailable"))
    det(_fail_td(source="src_c", error="<urlopen error timed out>"))
    det(_fail_td(source="src_d", error="weird unknown failure"))  # 认不出归 error_code
    sigs = {f["dedup_key"]["source"]: f["dedup_key"]["error_signature"]
            for f in _read_items(ops_env)}
    assert sigs == {"src_a": "http_4xx", "src_b": "http_5xx",
                    "src_c": "timeout", "src_d": "download"}


# ── #1487:「数据停更」尾巴按源分类选(2026-12-19 所有者裁;注入缝测试,
#    不依赖真实注册表;文案表 STOP_UPDATE_TAILS 单源)──

def test_download_failure_impact_tail_by_category(mod, ops_env):
    cat = {"threat_src": "threat", "geo_src": "geo_asn",
           "asset_src": "asset", "weird_src": "weird"}
    det = mod.make_download_fail_detector(category_of=lambda n: cat[n])
    for i, s in enumerate(cat):
        det(_fail_td(id=f"t{i}", source=s))
    items = {fm["dedup_key"]["source"]: fm for fm in _read_items(ops_env)}
    assert len(items) == 4
    assert "威胁覆盖面收缩" in items["threat_src"]["impact"]
    assert "归属与路由信息可能过期" in items["geo_src"]["impact"]
    assert "基础设施角色信息可能过期" in items["asset_src"]["impact"]
    # 认不出的分类 → other 中性尾巴(宁少算勿多算)
    assert "该源提供的信息可能过期" in items["weird_src"]["impact"]
    assert "威胁" not in items["geo_src"]["impact"]
    assert "威胁" not in items["weird_src"]["impact"]


def test_download_failure_impact_tail_default_unknown_source_is_other(mod, ops_env):
    """缺省注入(读注册表共享表):注册表里没有的源名按 other。"""
    det = mod.make_download_fail_detector()
    det(_fail_td(source="no_such_source_xyz"))
    [fm] = _read_items(ops_env)
    assert "该源提供的信息可能过期" in fm["impact"]
    assert "威胁" not in fm["impact"]


# ══ done-但-部分失败(#880)═══════════════════════════════════════

def _done_td(source="vps_geofeeds", partial=None, errors=None, **over):
    """done 终态快照(to_dict 形状,含 #880 partial 两键)。"""
    td = {"id": "t1", "source": source, "host": "h", "state": "done",
          "error": None, "error_code": None, "batch_id": None,
          "received": 0, "total": 0,
          "partial_failure": partial, "partial_errors": errors or {}}
    td.update(over)
    return td


def test_partial_done_creates_medium_item_with_family(mod, ops_env):
    """done-但-部分失败 → 每错误族一条 medium(http_403 单列);
    不进整源连败计数(severity 不随轮次升高,高危票留给整源失败)。"""
    det = mod.make_download_fail_detector()
    det(_done_td(partial=["InterServer"],
                 errors={"InterServer": "HTTP Error 403: Forbidden"}))
    [fm] = _read_items(ops_env)
    assert fm["dedup_key"] == {"source": "vps_geofeeds",
                               "probe_class": "download",
                               "error_signature": "http_403"}
    assert fm["severity"] == "medium"
    assert fm["cause_group"] == "download_failure"
    assert fm["action"] == "retry_download"
    assert fm["evidence"]["partial_feeds"] == ["InterServer"]
    assert fm["evidence"]["errors"] == {
        "InterServer": "HTTP Error 403: Forbidden"}


def test_partial_done_families_split(mod, ops_env):
    """两家不同错误族 → 两条(换族 = 新事实开新条目);同族合并一条。"""
    det = mod.make_download_fail_detector()
    det(_done_td(partial=["A", "B", "C"],
                 errors={"A": "HTTP Error 403: Forbidden",
                         "B": "<urlopen error timed out>",
                         "C": "HTTP Error 503: after 403"}))
    fms = _read_items(ops_env)
    sigs = {f["dedup_key"]["error_signature"] for f in fms}
    assert sigs == {"http_403", "timeout", "http_5xx"}
    by_sig = {f["dedup_key"]["error_signature"]: f for f in fms}
    assert by_sig["http_403"]["evidence"]["partial_feeds"] == ["A"]


def test_partial_done_same_family_idempotent_stays_medium(mod, ops_env):
    """同一家同一族连轮 partial → 条目库去重不双开;severity 恒 medium
    (partial 不进整源连败计数,连轮不升级 high)。"""
    det = mod.make_download_fail_detector()
    det(_done_td(id="t1", partial=["InterServer"],
                 errors={"InterServer": "HTTP Error 403: Forbidden"}))
    det(_done_td(id="t2", partial=["InterServer"],
                 errors={"InterServer": "HTTP Error 403: Forbidden"}))
    det(_done_td(id="t3", partial=["InterServer"],
                 errors={"InterServer": "HTTP Error 403: Forbidden"}))
    fms = _read_items(ops_env)
    assert len(fms) == 1
    assert fms[0]["severity"] == "medium"


def test_partial_done_recovery_is_scoped_and_streak_still_resets(
        mod, ops_env, items_mod, monkeypatch):
    """#880 修批(P2-3):partial done 不再整体跳过 source_recovered——
    keep_keys=本轮错误族定点化:本轮族键不关(坏家还挂着不是恢复),
    同源其它族整源失败旧键照常「已恢复」;整源连败计数照旧清零(done
    语义不变,下次整源失败重计 1,P2-4a:dismiss 后 t3 复开自己的
    连败数,断言真钉住清零)。"""
    from ipdb import _ops_notify
    calls: list[tuple[str, set]] = []
    monkeypatch.setattr(_ops_notify, "source_recovered",
                        lambda s, **k: calls.append((s, k.get("keep_keys"))) or [])
    det = mod.make_download_fail_detector()
    det(_fail_td(id="t1", error="HTTP Error 503: Service Unavailable"))  # 整源连败 1
    det(_done_td(id="t2", source="spamhaus_drop", partial=["InterServer"],
                 errors={"InterServer": "HTTP Error 403: Forbidden"}))
    assert calls == [("spamhaus_drop", {"http_403"})], "本轮族传进 keep_keys"
    first = [f for f in _read_items(ops_env)
             if f["evidence"].get("consecutive_failures") is not None][0]
    items_mod.set_status(first["id"], "dismissed")   # 人审处置终态(P2-4a)
    det(_fail_td(id="t3", error="HTTP Error 503: Service Unavailable"))  # 重计连败 1
    fms = _read_items(ops_env)
    # t1(http_5xx dismissed)+ t2(partial http_403)+ t3(http_5xx 复开)
    assert len(fms) == 3
    active_whole = [f for f in fms
                    if f["evidence"].get("consecutive_failures") is not None
                    and f["status"] == "active"]
    assert len(active_whole) == 1
    assert active_whole[0]["evidence"]["consecutive_failures"] == 1


def test_partial_done_without_tails_falls_back_to_download_family(
        mod, ops_env):
    """#880 修批(P2-4d):无尾摘回退路径(partial_errors 缺/空)→ 错误族
    走兑底 download,条目照产,evidence.errors 尾摘为空串——未接尾摘
    记录的聚合源的现役路径。"""
    det = mod.make_download_fail_detector()
    det(_done_td(source="blocklist_de", partial=["v6"], errors=None))
    [fm] = _read_items(ops_env)
    assert fm["dedup_key"] == {"source": "blocklist_de",
                               "probe_class": "download",
                               "error_signature": "download"}
    assert fm["severity"] == "medium"
    assert fm["evidence"]["partial_feeds"] == ["v6"]
    assert fm["evidence"]["errors"] == {"v6": ""}


# ══ 超龄探测器 ═════════════════════════════════════════════════════════

class _FakeSource:
    """最小源形状:name/stale_days/_path(scheduler/_alerts 同信号面)。"""

    def __init__(self, name, path, stale_days):
        self.name = name
        self._path = path
        self.stale_days = stale_days


def _mk_source(tmp_path, name, stale_days, age_s, now):
    p = tmp_path / f"{name}.txt"
    p.write_text("x")
    import os
    os.utime(p, (now - age_s, now - age_s))
    return _FakeSource(name, p, stale_days)


def test_staleness_exact_2x_no_item(mod, ops_env, tmp_path):
    now = 2_000_000.0
    src = _mk_source(tmp_path, "daily_src", stale_days=1,
                     age_s=2 * 43200, now=now)     # 恰 2×(12h 槽位周期)
    mod.run_staleness_detector([src], now=now)
    assert _read_items(ops_env) == [], "恰 2× 不产(严格大于)"


def test_staleness_over_2x_produces_item_45h_case(mod, ops_env, tmp_path):
    now = 2_000_000.0
    src = _mk_source(tmp_path, "daily_src", stale_days=1,
                     age_s=45 * 3600, now=now)     # 45h > 2×12h(spec §2 实证案例)
    mod.run_staleness_detector([src], now=now)
    [fm] = _read_items(ops_env)
    for field in TEN_FIELDS:
        assert field in fm
    assert fm["dedup_key"]["probe_class"] == "staleness"
    assert fm["dedup_key"]["error_signature"] == "age_gt_2x_refresh"
    assert fm["action"] == "refresh_source"
    assert fm["cause_group"] == "staleness"
    assert fm["evidence"]["content_age_h"] == pytest.approx(45.0)
    assert fm["evidence"]["refresh_period_h"] == pytest.approx(12.0)  # 日更 12h 槽位
    assert fm["evidence"]["stale_days"] == 1
    assert fm["severity"] == "medium"
    # 幂等:同轮二次扫描零写(同因在飞不双开)
    mod.run_staleness_detector([src], now=now + 60)
    assert len(_read_items(ops_env)) == 1


def test_staleness_weekly_tier_and_boundary(mod, ops_env, tmp_path):
    now = 2_000_000.0
    ok = _mk_source(tmp_path, "weekly_fresh", stale_days=7,
                    age_s=2 * 7 * 86400, now=now)          # 恰 2×(168h)
    stale = _mk_source(tmp_path, "weekly_stale", stale_days=7,
                       age_s=2 * 7 * 86400 + 60, now=now)  # 过 2× 一分钟
    mod.run_staleness_detector([ok, stale], now=now)
    [fm] = _read_items(ops_env)
    assert fm["dedup_key"]["source"] == "weekly_stale"
    assert fm["evidence"]["refresh_period_h"] == pytest.approx(168.0)


def test_staleness_no_file_no_item(mod, ops_env, tmp_path):
    now = 2_000_000.0
    src = _FakeSource("never_pulled", tmp_path / "missing.txt", stale_days=1)
    mod.run_staleness_detector([src], now=now)   # 无文件 = 无内容年龄证据
    assert _read_items(ops_env) == []


def _mk_dir_source(tmp_path, name, stale_days, child_ages_s, dir_age_s, now):
    """目录型源(cn_isp isp/、cloud_ranges/ 同型:_path 指目录)。

    子文件 mtime 与目录 mtime 脱钩(重写子文件不动目录 mtime)——复现
    2026-10-03 线上判例形状:目录停在首建日、子文件当天刷新。
    """
    import os
    d = tmp_path / name
    d.mkdir()
    for i, age in enumerate(child_ages_s):
        f = d / f"feed_{i}.txt"
        f.write_text("x")
        os.utime(f, (now - age, now - age))
    os.utime(d, (now - dir_age_s, now - dir_age_s))
    return _FakeSource(name, d, stale_days)


def test_staleness_dir_fresh_children_no_item(mod, ops_env, tmp_path):
    """目录源回归(review 发现 1):目录 mtime 停在首建日(30 天旧)、子文件
    刚刷新 → 不产——内容 mtime = 目录内最新文件(_read_mtime 规范信号源),
    只看目录 mtime 会把新鲜多 feed 源误判超龄(线上判例:46 天误报)。"""
    now = 2_000_000.0
    src = _mk_dir_source(tmp_path, "dir_fresh_kids", stale_days=7,
                         child_ages_s=[3600], dir_age_s=30 * 86400, now=now)
    mod.run_staleness_detector([src], now=now)
    assert _read_items(ops_env) == []


def test_staleness_dir_all_children_stale_produces_item(mod, ops_env, tmp_path):
    """目录源子文件全旧超 2× 周期 → 产条;内容年龄 = 最新子文件 mtime
    (非目录 mtime,钉住取数路径)。"""
    now = 2_000_000.0
    newest = 2 * 7 * 86400 + 3600             # 337h > 2×168h 一小时
    src = _mk_dir_source(tmp_path, "dir_all_stale", stale_days=7,
                         child_ages_s=[newest, 3 * 7 * 86400],
                         dir_age_s=30 * 86400, now=now)
    mod.run_staleness_detector([src], now=now)
    [fm] = _read_items(ops_env)
    assert fm["dedup_key"]["source"] == "dir_all_stale"
    assert fm["evidence"]["content_age_h"] == pytest.approx(newest / 3600.0)
    assert fm["dedup_key"]["probe_class"] == "staleness"


# ══ _tasks 旁挂零侵入 ══════════════════════════════════════════════════

class _FakeTaskSource:
    """UpdateManager 可跑的最小源(test_tasks.FakeSource 同型)。"""

    def __init__(self, name, fail=False):
        self.name = name
        self.download_host = "h"
        self._fail = fail

    def download(self, token=None):
        if self._fail:
            raise RuntimeError("HTTP Error 403: Forbidden")

    def load(self):
        pass

    def rebuild(self):
        pass


def _make_manager(sources, concurrency=2):
    from ipdb._tasks import UpdateManager
    by_name = {s.name: s for s in sources}
    locks = {}

    def lock_for(n):
        locks.setdefault(n, threading.Lock())
        return locks[n]

    return UpdateManager(resolve_source=lambda n: by_name.get(n),
                         lock_for=lock_for, concurrency=concurrency)


def _wait_terminal(mgr, timeout=5, *, wait_batch=False):
    """终态等待,#1037:事件驱动(wait_snapshot 谓词等待),不再 sleep 轮询。
    唤醒源覆盖相位转移(_set_state)与终态记账(_settle 尾 _notify_lifecycle);
    wait_batch=True 额外要求 _active_batch 已清槽(_maybe_finish_batch 把
    批次置 done 后 _active_batch=None),即批次收口已完成;注意 _maybe_finish_batch
    在 _settle 里早于 on_terminal 回调执行,断言回调结果仍须配合 _HookWaiter
    或 Event 等待。"""

    def _all_terminal(snap):
        return bool(snap["tasks"]) and all(
            t["state"] in ("done", "failed", "cancelled")
            for t in snap["tasks"])

    if wait_batch:
        return mgr.wait_snapshot(
            lambda snap: _all_terminal(snap) and snap["batch"] is None,
            timeout=timeout)
    return mgr.wait_snapshot(_all_terminal, timeout=timeout)


class _HookWaiter:
    """on_terminal 回调等待(#1037):回调在 worker 线程毫秒级尾随终态
    _set_state,只等任务状态就断言 seen 会竞态。锁内追加 + notify_all;
    wait(count) 等到 len >= count,超时返回当前副本(不截断——若生产侧
    多调/漏调,assert len(seen) == n 仍能抓住)。"""

    def __init__(self):
        self._seen: list[dict] = []
        self._cv = threading.Condition()

    def __call__(self, td: dict) -> None:
        with self._cv:
            self._seen.append(td)
            self._cv.notify_all()

    def wait(self, count: int, timeout: float = 5.0) -> list[dict]:
        deadline = time.monotonic() + timeout
        with self._cv:
            while len(self._seen) < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._cv.wait(remaining)
            return list(self._seen)


def test_on_terminal_default_none_zero_intrusion():
    mgr = _make_manager([_FakeTaskSource("ok_src")])
    assert mgr.terminal_hooks == ()         # 未装配 = 位等价(缺省面,#2014)
    mgr.enqueue_one("ok_src")
    snap = _wait_terminal(mgr)
    assert snap["tasks"][0]["state"] == "done"


def test_hook_gets_readonly_snapshot_exactly_once():
    mgr = _make_manager([_FakeTaskSource("bad_src", fail=True)])
    hook = _HookWaiter()
    mgr.register_terminal_hook(hook)
    t = mgr.enqueue_one("bad_src")
    snap = _wait_terminal(mgr)
    seen = hook.wait(1)                    # 等 worker 线程 _settle 跑完回调
    assert snap["tasks"][0]["state"] == "failed"
    assert len(seen) == 1
    td = seen[0]
    assert td["id"] == t.id                # to_dict() 快照(含 id/状态码)
    assert td["state"] == "failed"
    assert td["error_code"] == "download"
    mgr._settle(mgr._tasks[t.id])          # cancel/finally 双结算竞态再现
    assert len(hook.wait(1)) == 1, "_settled 幂等保证恰好一次"


def test_hook_exception_swallowed_state_machine_intact():
    mgr = _make_manager([_FakeTaskSource("bad_src", fail=True)])
    called = threading.Event()

    def boom(td):
        called.set()                       # 证明回调确实被调过并抛错
        raise RuntimeError("detector down")

    mgr.register_terminal_hook(boom)
    bid = mgr.enqueue_batch(["bad_src"])
    snap = _wait_terminal(mgr, wait_batch=True)    # 批次收口完再断言
    assert called.wait(5.0)                        # 回调抛错不反噬状态机
    assert snap["tasks"][0]["state"] == "failed"
    # 批次计数照常(批次完成后 _active_batch 已释放,直查批次本体)
    assert mgr._batches[bid].to_dict() == {"id": bid, "state": "done",
                                           "done": 1, "total": 1}


def test_manager_with_real_detector_item_appears_immediately(mod, ops_env):
    """spec #152 验收面:停用/失败真源 → 失败条目即时出现(装配即活)。"""
    mgr = _make_manager([_FakeTaskSource("spamhaus_drop", fail=True)])
    mgr.register_terminal_hook(mod.make_download_fail_detector())
    mgr.enqueue_one("spamhaus_drop")
    snap = _wait_terminal(mgr)
    assert snap["tasks"][0]["state"] == "failed"   # 任务面照常(旁挂只读)
    [fm] = _wait_items(ops_env)                     # 条目随终态收口即时落盘
    assert fm["dedup_key"]["source"] == "spamhaus_drop"
    assert fm["action"] == "retry_download"


class _PartialTaskSource(_FakeTaskSource):
    """聚合源形(#880):download 部分容忍,失败家记 last_partial_
    failure/last_partial_errors(每轮覆写,vps_geofeeds 同款)。"""

    def __init__(self, name):
        super().__init__(name, fail=False)
        self.last_partial_failure = ["InterServer"]
        self.last_partial_errors = {"InterServer": "HTTP Error 403: Forbidden"}


def test_terminal_snapshot_carries_partial_failure(mod, ops_env):
    """#880 任务面契约:download 成功返回后 partial 两键随终态快照出海,
    探测器由此产条;整源失败路径 partial_failure 恒 None(全败 raise)。"""
    mgr = _make_manager([_PartialTaskSource("vps_geofeeds"),
                         _FakeTaskSource("all_dead", fail=True)])
    hook = _HookWaiter()
    mgr.register_terminal_hook(hook)
    mgr.enqueue_batch(["vps_geofeeds", "all_dead"])
    snap = _wait_terminal(mgr, wait_batch=True)    # 收口完再读回调结果
    states = {t["source"]: t["state"] for t in snap["tasks"]}
    assert states == {"vps_geofeeds": "done", "all_dead": "failed"}
    seen = hook.wait(2)
    assert len(seen) == 2
    by_src = {td["source"]: td for td in seen}
    assert by_src["vps_geofeeds"]["partial_failure"] == ["InterServer"]
    assert by_src["vps_geofeeds"]["partial_errors"] == {
        "InterServer": "HTTP Error 403: Forbidden"}
    assert by_src["all_dead"]["partial_failure"] is None
    # 探测器经此快照即时产条(spec #152 验收面同型)
    mgr2 = _make_manager([_PartialTaskSource("vps_geofeeds")])
    mgr2.register_terminal_hook(mod.make_download_fail_detector())
    mgr2.enqueue_one("vps_geofeeds")
    _wait_terminal(mgr2)
    [fm] = _wait_items(ops_env)
    assert fm["evidence"]["partial_feeds"] == ["InterServer"]


# ══ scheduler on_scan 旁挂 ═════════════════════════════════════════════

def test_scheduler_on_scan_hook_fires(monkeypatch):
    from ipdb import _scheduler
    from ipdb._scheduler import RefreshScheduler
    # 告警面兑错隔离:本测只钉 on_scan,告警周期整体 no-op(既有调度测试同型)
    monkeypatch.setattr(_scheduler._alerts, "evaluate",
                        lambda *a, **k: None)
    monkeypatch.setattr(_scheduler._alerts, "push", lambda *a, **k: None)
    monkeypatch.setattr(_scheduler._alerts, "prune", lambda *a, **k: None)
    monkeypatch.setattr(_scheduler._alerts, "_heartbeat_path",
                        lambda: None)
    calls = []
    sch = RefreshScheduler(manager=None,
                           enabled_offline_sources=lambda: [],
                           needs_rebuild_of=lambda s: False,
                           interval=1800,
                           on_scan=lambda sources, now: calls.append(
                               (list(sources), now)))
    sch.scan(now=123.0)
    assert calls == [([], 123.0)], "扫描尾恰一次回调 (sources, now)"


# ── #1169:声明 refresh_period_h 的源,超龄线 = 2×声明周期 ─────────────

class _FakeSourceDeclared(_FakeSource):
    """带 refresh_period_h 声明的假源(其余面同 _FakeSource)。"""


def test_staleness_declared_24h_line_moves_to_48h(mod, ops_env, tmp_path):
    now = 2_000_000.0
    p = tmp_path / "declared_slow.txt"
    p.write_text("x")
    import os
    os.utime(p, (now - 30 * 3600, now - 30 * 3600))
    src = _FakeSourceDeclared("declared_slow", p, 1)
    src.refresh_period_h = 24
    mod.run_staleness_detector([src], now=now)          # 30h < 2×24h 不产
    assert _read_items(ops_env) == []
    os.utime(p, (now - 49 * 3600, now - 49 * 3600))
    mod.run_staleness_detector([src], now=now)          # 49h > 48h 产
    [fm] = _read_items(ops_env)
    assert fm["evidence"]["refresh_period_h"] == pytest.approx(24.0)


# ── #2014 P3-3(review-2019-r2):_ensure_ops_detectors 幂等测试搬到
# 它测的模块对应的文件(原在 test_api_tasks.py,搬后两文件各自单跑绿)。

def test_ensure_ops_detectors_registers_exactly_once(tmp_path):
    """#2014 评审 P2-2:_ensure_ops_detectors 的幂等靠进程级旗标——复位
    旗标后连调两次,terminal hook 只注册一条探测器腿(不重复装配)。
    复位走 _reset_flag 参数缝(私名 patch 基线只许降,#557)。"""
    import main
    from ipdb._tasks import UpdateManager
    mgr = UpdateManager(resolve_source=lambda n: None,
                        lock_for=lambda n: threading.Lock(),
                        concurrency=1, cost_path=tmp_path / "none.json")
    main._ensure_ops_detectors(mgr, _reset_flag=True)
    main._ensure_ops_detectors(mgr)
    main._ensure_ops_detectors(mgr)
    assert len(mgr.terminal_hooks) == 1
