"""独占率准入探针常驻线程(#2176,父票 #2150 乙2)。

行为面测试:喂假源 + 假 lookup → 有没有条目、证据里有什么、纪律门
(单槽、hash 不变不重跑、非 done 不入队、开关关时零装配)。独立真源 =
design-admission 第二部分切片 2 + checkpoint-2150.md 末节 R1/R2 字面
(25% 线、连续 3 次、只开条目不自动停用、缺省开),不从被测模块导入
常量,防套套逻辑。
"""
from types import SimpleNamespace

import pytest
import yaml


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    """ops 树 + alerts.db 落 tmp(test_ops_retire_line.ops_env 同型)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(tmp_path / "alerts.db"))
    return tmp_path


@pytest.fixture
def mod():
    import ipdb._admission_probe as admission_probe
    admission_probe._stop_ev = None
    admission_probe._thread = None
    while not admission_probe._queue.empty():
        admission_probe._queue.get_nowait()
    return admission_probe


# ── 假数据面 ──────────────────────────────────────────────────

COVER = {"classifications": {"c": {"details": [
    {"source": "other_src", "verdict": "malicious"}]}}}


def _write_feed(path, ips):
    path.write_text("\n".join(ips) + "\n", encoding="utf-8")


def _control_file(tmp_path):
    p = tmp_path / "binarydefense.txt"
    _write_feed(p, [f"10.0.0.{i}" for i in range(20)])
    return p


def _fake_lookup(calls, *, cover_control=True, cover_ratio=1.0):
    """假 lookup:控制 IP(control file 里的 20 个)按 cover_control 命中;
    候选 IP 按序 cover_ratio 比例命中(指控来自 other_src,不来自被测源)。"""
    def lookup(ip):
        calls.append(ip)
        if ip.startswith("10.0.0."):
            return COVER if cover_control else {}
        idx = int(ip.rsplit(".", 1)[1])
        return COVER if (idx % 100) < cover_ratio * 100 else {}
    return lookup


def _mk_sources(tmp_path, feed):
    return [
        SimpleNamespace(name="cand_src", _path=str(feed)),
        SimpleNamespace(name="binarydefense", _path=str(_control_file(tmp_path))),
    ]


def _read_items(ops_env) -> list[dict]:
    d = ops_env / "ops" / "items"
    if not d.is_dir():
        return []
    out = []
    for p in sorted(d.glob("*.md")):
        text = p.read_text(encoding="utf-8")
        assert text.startswith("---\n")
        end = text.find("\n---\n", 4)
        out.append(yaml.safe_load(text[4:end]))
    return out


def _run3(mod, ops_env, tmp_path, *, n_keys=100, cover_ratio, calls,
          source="cand_src"):
    feed = tmp_path / f"{source}.txt"
    _write_feed(feed, [f"192.0.2.{i}" for i in range(n_keys)])
    sources = _mk_sources(tmp_path, feed)
    outs = []
    for run in range(3):
        # 每次重建 feed 字节都变(注释行带轮次),键集不变——模拟真实重建。
        _write_feed(feed, [f"# run {run}"] +
                    [f"192.0.2.{i}" for i in range(n_keys)])
        outs.append(mod.probe_source(source, lookup=_fake_lookup(
            calls, cover_ratio=cover_ratio), sources=sources))
    return outs


def _run_seq(mod, tmp_path, *, ratios, source="cand_src"):
    """按 ratios 逐次重建 feed 并探测(ratio 1.0 = 全覆盖低独占率,
    0.5 = 高独占率),返回逐次 out。"""
    feed = tmp_path / f"{source}.txt"
    _write_feed(feed, [f"192.0.2.{i}" for i in range(100)])
    sources = _mk_sources(tmp_path, feed)
    outs = []
    for run, ratio in enumerate(ratios):
        _write_feed(feed, [f"# run {run}"] +
                    [f"192.0.2.{i}" for i in range(100)])
        outs.append(mod.probe_source(source, lookup=_fake_lookup(
            [], cover_ratio=ratio), sources=sources))
    return outs


# ── 证伪门(验证门 2)─────────────────────────────────────────

def test_low_streak_three_opens_redundancy_item(mod, ops_env, tmp_path):
    calls = []
    outs = _run3(mod, ops_env, tmp_path, cover_ratio=1.0, calls=calls)
    assert all(o is not None and o["rate"] == 0.0 for o in outs)
    items = _read_items(ops_env)
    assert len(items) == 1
    it = items[0]
    assert it["cause_group"] == "redundancy"
    assert it["dedup_key"]["probe_class"] == "exclusive_probe"
    assert it["dedup_key"]["error_signature"] == "exclusive_rate_low"
    assert it["action"] == "review_source"
    assert len(it["evidence"]["runs"]) == 3
    assert it["evidence"]["threshold"] == 0.25


def test_two_low_runs_no_item_yet(mod, ops_env, tmp_path):
    calls = []
    feed = tmp_path / "cand_src.txt"
    _write_feed(feed, [f"192.0.2.{i}" for i in range(100)])
    sources = _mk_sources(tmp_path, feed)
    for run in range(2):
        _write_feed(feed, [f"# run {run}"] +
                    [f"192.0.2.{i}" for i in range(100)])
        mod.probe_source("cand_src", lookup=_fake_lookup(
            calls, cover_ratio=1.0), sources=sources)
    assert _read_items(ops_env) == []


def test_high_exclusive_rate_no_item(mod, ops_env, tmp_path):
    """阳性对照:binarydefense 式高独占源喂探针,不出条目。"""
    calls = []
    outs = _run3(mod, ops_env, tmp_path, cover_ratio=0.5, calls=calls)
    assert all(o["rate"] > 0.25 for o in outs)
    assert _read_items(ops_env) == []


def test_fourth_low_run_no_duplicate_item(mod, ops_env, tmp_path):
    """条目幂等:同源重复触发不重复产条。"""
    calls = []
    feed = tmp_path / "cand_src.txt"
    _write_feed(feed, [f"192.0.2.{i}" for i in range(100)])
    sources = _mk_sources(tmp_path, feed)
    lk = _fake_lookup(calls, cover_ratio=1.0)
    for run in range(5):
        _write_feed(feed, [f"# run {run}"] +
                    [f"192.0.2.{i}" for i in range(100)])
        mod.probe_source("cand_src", lookup=lk, sources=sources)
    items = _read_items(ops_env)
    assert len(items) == 1


def test_default_pool_excludes_probed_source(mod, ops_env, tmp_path,
                                             monkeypatch):
    """生产路径(OCR-2178-1):不传 lookup 时取池 = 启用源减被测源。
    候选 IP 只有被测源自己指控(真独占记录):修后 rate 明显大于 0、
    不误开条;修前被测源留在池里把自己覆盖,rate≈0 三次后误开条。"""
    import ipdb._registry as reg
    seen = {}

    def fake_registry_lookup(ip, allowed_sources=None):
        seen["allowed"] = allowed_sources
        if ip.startswith("10.0.0."):
            return COVER if (allowed_sources is None
                             or "binarydefense" in allowed_sources) else {}
        if allowed_sources is None or "cand_src" in allowed_sources:
            return {"classifications": {"c": {"details": [
                {"source": "cand_src", "verdict": "malicious"}]}}}
        return {}

    monkeypatch.setattr(reg, "lookup", fake_registry_lookup)
    feed = tmp_path / "cand_src.txt"
    _write_feed(feed, [f"192.0.2.{i}" for i in range(100)])
    fakes = [SimpleNamespace(name="cand_src", _path=str(feed)),
             SimpleNamespace(name="binarydefense",
                             _path=str(_control_file(tmp_path)))]
    # r1 取池走 _registry.resolve_allowed(None)(enabled 减私源),
    # 所以直接钉在 default 实例的 enabled_sources 上;R8 评审:再钉一个
    # 假私源——私源不在池里(变异:resolve_allowed 换回 enabled_sources
    # 名单要红)。
    monkeypatch.setattr(reg.default, "enabled_sources", lambda: fakes)
    # 私源经公开缝 set_private_names 进出(#557 基线:私名 patch 只降不升)。
    old_private = reg.default.private_source_names()
    reg.default.set_private_names({"private_src"})
    fakes.append(SimpleNamespace(name="private_src", _path=str(feed)))
    monkeypatch.setattr(reg, "sources", lambda: tuple(fakes))
    outs = []
    for run in range(3):
        _write_feed(feed, [f"# run {run}"] +
                    [f"192.0.2.{i}" for i in range(100)])
        outs.append(mod.probe_source("cand_src"))
    assert seen["allowed"] == {"binarydefense"}
    reg.default.set_private_names(old_private)   # 还原私源名单
    assert all(o["rate"] > 0.25 for o in outs)
    assert all("item" not in o for o in outs)
    assert _read_items(ops_env) == []


def test_control_source_self_probe_skipped(mod, ops_env, tmp_path):
    """对照源自己的重建 done 不自查:池减掉它自己对照闸必失败,
    提前跳过不计数。"""
    p = tmp_path / "binarydefense.txt"
    _write_feed(p, [f"10.0.0.{i}" for i in range(20)])
    sources = [SimpleNamespace(name="binarydefense", _path=str(p))]
    assert mod.probe_source("binarydefense", lookup=_fake_lookup([]),
                            sources=sources) is None
    assert mod._load_state() == {}
    assert _read_items(ops_env) == []


def test_high_low_low_low_opens_on_fourth(mod, ops_env, tmp_path):
    """高、低、低、低:第 4 次开(修前窗口差一要第 5 次,OCR-2178-2)。"""
    outs = _run_seq(mod, tmp_path, ratios=[0.5, 1.0, 1.0, 1.0])
    assert [o["low_streak"] for o in outs] == [0, 0, 2, 3]
    assert outs[3].get("item")
    assert len(_read_items(ops_env)) == 1


def test_low_low_high_low_low_no_item(mod, ops_env, tmp_path):
    """低低高低低:第二段连续低只有 2 次,不开条;low_streak 报 2,
    不再是修前自相矛盾的 3(主会话裁定:任务书原句作废)。"""
    outs = _run_seq(mod, tmp_path,
                    ratios=[1.0, 1.0, 0.5, 1.0, 1.0])
    assert outs[4]["low_streak"] == 2
    assert "item" not in outs[4]
    assert _read_items(ops_env) == []


def test_second_streak_retrigger_same_stem(mod, ops_env, tmp_path):
    """低低低(第 3 次开条)高、低、低、低(第二段第 3 次再触发):
    同 stem,仍只有 1 条目(回归用例:修前旧代码此序列同样过)。"""
    outs = _run_seq(mod, tmp_path,
                    ratios=[1.0, 1.0, 1.0, 0.5, 1.0, 1.0, 1.0])
    assert outs[2].get("item")
    assert outs[6].get("item") == outs[2]["item"]
    assert len(_read_items(ops_env)) == 1


def test_control_abort_no_count(mod, ops_env, tmp_path):
    """对照闸失败(ControlAbort)不计数、不产条。"""
    calls = []
    feed = tmp_path / "cand_src.txt"
    _write_feed(feed, [f"192.0.2.{i}" for i in range(100)])
    sources = _mk_sources(tmp_path, feed)
    out = mod.probe_source("cand_src", lookup=_fake_lookup(
        calls, cover_control=False), sources=sources)
    assert out is None
    state = mod._load_state()
    assert state == {}
    assert _read_items(ops_env) == []


# ── 纪律门(验证门 3)─────────────────────────────────────────

def test_unchanged_hash_skips_rerun(mod, ops_env, tmp_path):
    calls = []
    feed = tmp_path / "cand_src.txt"
    _write_feed(feed, [f"192.0.2.{i}" for i in range(100)])
    sources = _mk_sources(tmp_path, feed)
    lk = _fake_lookup(calls, cover_ratio=0.5)
    mod.probe_source("cand_src", lookup=lk, sources=sources)
    n = len(calls)
    out = mod.probe_source("cand_src", lookup=lk, sources=sources)
    assert out == {"source": "cand_src", "skipped": "unchanged"}
    assert len(calls) == n   # 零重跑:lookup 一次都没多调


def test_single_slot_newest_wins(mod):
    mod.enqueue("a")
    mod.enqueue("b")   # 槽满:新到者顶掉旧者
    assert mod._queue.qsize() == 1
    assert mod._queue.get_nowait() == "b"


def test_hook_only_done_source_tasks_enqueue(mod, monkeypatch):
    monkeypatch.setenv("IP_RADAR_ADMISSION_PROBE", "1")
    mod.on_task_terminal({"state": "done", "source": "s1"})
    assert mod._queue.get_nowait() == "s1"
    for snap in ({"state": "failed", "source": "s1"},
                 {"state": "cancelled", "source": "s1"},
                 {"state": "done"},                # 非源任务(无 source 键)
                 {"state": "done", "source": None}):
        mod.on_task_terminal(snap)
        assert mod._queue.empty()


# ── 开关门(验证门 4)────────────────────────────────────────

def test_enabled_default_on(mod, monkeypatch):
    monkeypatch.delenv("IP_RADAR_ADMISSION_PROBE", raising=False)
    assert mod.enabled() is True


def test_disabled_zero_assembly(mod, monkeypatch):
    """开关设 0:钩子不入队、线程不起。"""
    monkeypatch.setenv("IP_RADAR_ADMISSION_PROBE", "0")
    assert mod.enabled() is False
    assert mod.start_background() is False
    mod.on_task_terminal({"state": "done", "source": "s1"})
    assert mod._queue.empty()


def test_startup_disabled_identical(monkeypatch):
    """startup._ensure_admission_probe 关闭时零装配:不装钩子不起线程。"""
    import startup
    import ipdb._admission_probe as ap
    monkeypatch.setenv("IP_RADAR_ADMISSION_PROBE", "0")
    startup._ensure_admission_probe(_reset_flag=True)
    registered = []
    startup._ensure_admission_probe(
        manager=SimpleNamespace(register_terminal_hook=registered.append))
    assert registered == []
    assert startup._admission_probe_installed is False


def test_startup_enabled_registers_hook_and_thread(monkeypatch):
    import startup
    import ipdb._admission_probe as ap
    monkeypatch.delenv("IP_RADAR_ADMISSION_PROBE", raising=False)
    startup._ensure_admission_probe(_reset_flag=True)
    registered = []
    started = []
    monkeypatch.setattr(ap, "start_background", lambda: started.append(True))
    startup._ensure_admission_probe(
        manager=SimpleNamespace(register_terminal_hook=registered.append))
    assert len(registered) == 1
    assert started == [True]
    assert startup._admission_probe_installed is True
    # 幂等:再装配一次不叠加
    startup._ensure_admission_probe(
        manager=SimpleNamespace(register_terminal_hook=registered.append))
    assert len(registered) == 1


# ── 闭集与自动关隔离 ─────────────────────────────────────────

def test_redundancy_in_cause_groups_not_autoclose():
    import ipdb._ops_detectors as d
    import ipdb._ops_autoclose as ac
    assert "redundancy" in d.CAUSE_GROUPS
    assert "redundancy" not in ac.AUTO_CLOSE_CAUSE_GROUPS


def test_readings_persisted(mod, ops_env, tmp_path):
    """读数落盘:逐次 artifact + state.json。"""
    calls = []
    _run3(mod, ops_env, tmp_path, cover_ratio=1.0, calls=calls)
    d = ops_env / "ops" / "artifacts" / "admission-probe"
    runs = sorted(p for p in d.glob("cand_src-*.json"))
    assert len(runs) == 3
    assert (d / "state.json").is_file()
    import json
    st = json.loads((d / "state.json").read_text(encoding="utf-8"))
    assert len(st["cand_src"]["history"]) == 3


# ── 二轮评审补(R1/R3/R8/R9)─────────────────────────────

def test_non_ip_list_feed_recorded_unknown_no_trace(mod, ops_env, tmp_path,
                                                    caplog):
    """R1:单文件源不是 IPv4 名单(mmdb/域名单类),exclusive.run 抽零
    个候选键抛 ValueError——不外抛、info 级不带栈、state 记上次失败
    原因、读数文件记未知与原因。"""
    import json as _json
    feed = tmp_path / "cand_src.txt"
    feed.write_text("not-an-ip-list :: nothing here\n", encoding="utf-8")
    sources = _mk_sources(tmp_path, feed)
    with caplog.at_level("INFO", logger="ipdb._admission_probe"):
        out = mod.probe_source("cand_src", lookup=_fake_lookup([]),
                               sources=sources)
    assert out is not None
    assert out["source"] == "cand_src"
    assert "unknown" in out
    # 不带栈:info 记录无 exc_info
    recs = [r for r in caplog.records if "记未知" in r.getMessage()]
    assert recs and recs[0].exc_info is None and recs[0].levelno == 20
    st = mod._load_state()
    assert st["cand_src"]["last_error"].startswith("feed 提取零个候选键")
    assert st["cand_src"]["hash"]
    d = ops_env / "ops" / "artifacts" / "admission-probe"
    runs = list(d.glob("cand_src-*.json"))
    assert len(runs) == 1
    payload = _json.loads(runs[0].read_text(encoding="utf-8"))
    assert payload["unknown"] is True
    assert "feed 提取零个候选键" in payload["reason"]
    # 同内容不重探:第二次直接 skipped
    out2 = mod.probe_source("cand_src", lookup=_fake_lookup([]),
                            sources=sources)
    assert out2 == {"source": "cand_src", "skipped": "unchanged"}
    assert _read_items(ops_env) == []


def test_notify_item_created_wiring(mod, ops_env, tmp_path, monkeypatch):
    """R3:告警接线——开条时调 _ops_notify.item_created,dedup_key 三元
    对(source/probe_class/sig),deliver 桩收到推送文案(新文案分支:
    独占率偏低不走「停用 / 继续观察」兜底)。"""
    import ipdb._ops_notify as notify
    calls = {}
    real = notify.item_created

    def spy_item_created(res, fm, **kw):
        calls["fm"] = fm
        return real(res, fm, deliver=stub_deliver)

    def stub_deliver(dedup_key, kind, msg):
        calls["deliver"] = (dedup_key, kind, msg)
        return True

    monkeypatch.setattr(notify, "item_created", spy_item_created)
    # 要裁类首见(第 3 次低)不推,第 4 次低 outcome=deduped 才推
    # (评审 R3 已知时点);跑 4 次,断言第 4 次的推送文案。
    outs = _run_seq(mod, tmp_path, ratios=[1.0, 1.0, 1.0, 1.0])
    assert outs[2].get("item")
    assert outs[3].get("item")
    fm = calls["fm"]
    assert fm["dedup_key"] == {"source": "cand_src",
                               "probe_class": "exclusive_probe",
                               "error_signature": "exclusive_rate_low"}
    dk, kind, msg = calls["deliver"]
    assert dk == "cand_src|exclusive_probe|exclusive_rate_low"
    assert kind == "event"
    assert "只记条目不停源" in msg["body"]
    assert "停用 / 继续观察" not in msg["body"]


def test_render_event_exclusive_rate_low_copy(mod, ops_env):
    """R3 文案:exclusive_rate_low 有自己的分支,不再落通用兜底。"""
    import ipdb._ops_notify as notify
    msg = notify._render_any(
        "cand_src|exclusive_probe|exclusive_rate_low", "event", None)
    assert "独占率连续偏低" in msg["body"]
    assert "机器只记条目不停源" in msg["body"]


def test_lookup_result_to_dict_payload(mod, ops_env, tmp_path):
    """R9:真库 lookup 返回 LookupResult(带 to_dict),假 lookup 用同形
    对象钉住 _as_payload_lookup 的 to_dict 分支——读数与开条照常。"""
    class FakeResult:
        def __init__(self, hit):
            self._hit = hit

        def to_dict(self):
            return COVER if self._hit else {}

    def lookup(ip):
        if ip.startswith("10.0.0."):
            return COVER   # dict 透传分支
        return FakeResult(True)   # 结果对象走 to_dict 分支

    feed = tmp_path / "cand_src.txt"
    _write_feed(feed, [f"192.0.2.{i}" for i in range(100)])
    sources = _mk_sources(tmp_path, feed)
    outs = []
    for run in range(3):
        _write_feed(feed, [f"# run {run}"] +
                    [f"192.0.2.{i}" for i in range(100)])
        outs.append(mod.probe_source("cand_src", lookup=lookup,
                                     sources=sources))
    assert all(o is not None and o["rate"] == 0.0 for o in outs)
    assert outs[2].get("item")
    assert len(_read_items(ops_env)) == 1


def test_reading_retention_purge(mod, ops_env, tmp_path, monkeypatch):
    """R7:写新读数前清过期读数文件(只删自己命名形状;state.json 不动)。"""
    import os
    d = ops_env / "ops" / "artifacts" / "admission-probe"
    d.mkdir(parents=True)
    old = d / "cand_src-20200101T000000Z-000000000.json"
    fresh = d / "cand_src-20990101T000000Z-000000000.json"
    other = d / "unrelated.json"
    for p in (old, fresh, other, d / "state.json"):
        p.write_text("{}", encoding="utf-8")
    # mtime 不可控的兜底:把保留期缩到 0 天也只清真过期的形状?不行,
    # mtime 是现在的。直接改 old 的 mtime 到 2000 年。
    past = 946684800.0   # 2000-01-01
    os.utime(old, (past, past))
    monkeypatch.setattr(mod, "READING_RETENTION_DAYS", 90)
    mod._purge_expired_readings()
    assert not old.exists()
    assert fresh.exists() and other.exists()
    assert (d / "state.json").exists()
