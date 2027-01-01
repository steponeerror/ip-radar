"""P1 ops 树存取(票 #133,TDD 红先行)。

钉住产品化批 Task P1 契约(docs/superpowers/plans/2026-10-19-ops-agent-productization.md):
ops 根解析 $IP_RADAR_DATA_DIR/ops(回落沿 _paths.data_dir 惯例,#406 单源)、树初始化幂等、
种子导入幂等(二次导入零新增)、原子写(半包不留脏文件)、待集成清单追加去重
(去重键 = action+source,T4 tools.mjs queueAction 冻结形状)、台账表头/行形状
(T4 lib.sh ledger_append 冻结形状)、rg 检索 rc≥2 报错不伪装空(T2 Minor-3 判例,
无证据≠清白)、CLI `python -m ipdb._ops_store --import-seeds <目录>`。

期望值全部取自冻结件独立真源(docs/ops/ 现存文件与 tools.mjs/lib.sh 字面),
不从被测模块导入常量,防套套逻辑。
"""

import json
import os
import re
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[2]

# T4 lib.sh ledger_append 首建表头(逐字)
LEDGER_HEADER = (
    "# 运营轮次台账\n\n"
    "| 日期 | 轮次 | model | 用量 | 备注 |\n"
    "|---|---|---|---|---|\n"
)
# 表头(逐字;首行句 #217 T3.5 翻正三写口——与 _ops_store.QUEUE_HEADER/node QUEUE_HEADER 三抄对拍)
QUEUE_HEADER = (
    "# 源生命周期动作队列(三写口:ops 轮 queue_action · 发现轮 ENQUEUE 候选行 · 发现轮候选卡 appendCandidateCard;后两路 action=PROPOSE 一词一拼;行由 host 模板渲染,rationale 只落工件)\n\n"
    "| 日期 | 轮次 | action | source | predicate | evidence | vetoable |\n"
    "|---|---|---|---|---|---|---|\n"
)


@pytest.fixture
def store():
    """被测模块(RED 相位 = 模块不存在,逐测试失败而非收集错误)。"""
    import ipdb._ops_store as ops_store
    return ops_store


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    """ops 树落 tmp:IP_RADAR_DATA_DIR 指隔离目录,不碰真 data/。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    return tmp_path


def _seed_dir(tmp_path: Path) -> Path:
    """三文件种子目录(schema 说明 + 两条判例),形状同 docs/ops/precedents/。"""
    d = tmp_path / "seeds"
    d.mkdir()
    (d / "_schema.md").write_text("# 判例库 schema\n", encoding="utf-8")
    (d / "2026-10-18-a-case.md").write_text("---\nid: a\n---\nsunset 判例\n", encoding="utf-8")
    (d / "2026-10-19-b-case.md").write_text("---\nid: b\n---\nmirror 判例\n", encoding="utf-8")
    return d


# ── ops 根解析 ───────────────────────────────────────────────────────


def test_ops_root_resolves_under_data_dir(store, ops_env):
    assert store.ops_root() == ops_env / "ops"


def test_ops_root_falls_back_to_backend_data(store, monkeypatch):
    """未设 env 时回落 <backend>/data/ops,与 _paths.data_dir 同一惯例(单源,不发明第二套)。"""
    monkeypatch.delenv("IP_RADAR_DATA_DIR", raising=False)
    expected = Path(store.__file__).resolve().parent.parent / "data" / "ops"
    assert store.ops_root() == expected


# ── 树初始化 ─────────────────────────────────────────────────────────


def test_init_ops_tree_creates_skeleton_idempotent(store, ops_env):
    root = store.init_ops_tree()
    assert root == ops_env / "ops"
    for sub in ("precedents", "packages", "artifacts"):
        assert (root / sub).is_dir(), f"缺子目录 {sub}"
    assert (root / "ledger.md").read_text(encoding="utf-8") == LEDGER_HEADER
    assert (root / "queue.md").read_text(encoding="utf-8") == QUEUE_HEADER
    # 幂等:二次初始化对既有树零改动(表头不重建、目录不报错)
    before = sorted(p.name for p in root.rglob("*"))
    texts = {p.name: p.read_text(encoding="utf-8")
             for p in root.iterdir() if p.is_file()}
    store.init_ops_tree()
    after = sorted(p.name for p in root.rglob("*"))
    assert after == before
    for name, text in texts.items():
        assert (root / name).read_text(encoding="utf-8") == text


# ── 种子导入(一次性幂等) ───────────────────────────────────────────


def test_import_seeds_idempotent_zero_new_on_second_run(store, ops_env, tmp_path):
    seeds = _seed_dir(tmp_path)
    res = store.import_seeds(seeds)
    assert res["imported"] == 3
    target = ops_env / "ops" / "precedents"
    assert sorted(p.name for p in target.glob("*.md")) == [
        "2026-10-18-a-case.md", "2026-10-19-b-case.md", "_schema.md"]
    # 二次导入零新增:目标已有一律跳过
    res2 = store.import_seeds(seeds)
    assert res2["imported"] == 0
    assert res2["skipped"] == 3
    assert sorted(p.name for p in target.glob("*.md")) == [
        "2026-10-18-a-case.md", "2026-10-19-b-case.md", "_schema.md"]


def test_import_seeds_never_overwrites_existing(store, ops_env, tmp_path):
    """种子永不覆写库内判例(无界不删):库是活副本,人裁写回后不得被导入冲掉。"""
    seeds = _seed_dir(tmp_path)
    store.import_seeds(seeds)
    live = ops_env / "ops" / "precedents" / "2026-10-18-a-case.md"
    live.write_text("---\nid: a\nsuperseded_by: 2026-10-20-c.md\n---\n改判后\n",
                    encoding="utf-8")
    store.import_seeds(seeds)
    assert "superseded_by" in live.read_text(encoding="utf-8")


def test_import_seeds_missing_dir_fails_loud(store, ops_env):
    """缺种子目录必须报错:静默零导入会伪装成「无事可做」(无证据≠清白)。"""
    with pytest.raises(FileNotFoundError):
        store.import_seeds(ops_env / "no-such-seed-dir")


# ── 原子写 ───────────────────────────────────────────────────────────


def test_atomic_write_failure_leaves_no_trace(store, tmp_path, monkeypatch):
    """rename 前故障:原文件原样、无半包、无 .tmp 残留(中断不留脏文件)。"""
    target = tmp_path / "ledger.md"
    target.write_text("original\n", encoding="utf-8")

    def boom(*a, **kw):
        raise OSError("simulated crash before rename")

    monkeypatch.setattr(store.os, "replace", boom)
    with pytest.raises(OSError):
        store.atomic_write_text(target, "half-written\n")
    monkeypatch.undo()
    assert target.read_text(encoding="utf-8") == "original\n"
    assert [p.name for p in tmp_path.iterdir() if p.name != "data"] == ["ledger.md"]   # "data"=每测数据目录夹具所建(card4 U1)


def test_atomic_write_success_no_temp_residue(store, tmp_path):
    target = tmp_path / "precedents" / "a.md"   # 父目录不存在也应自动建
    store.atomic_write_text(target, "内容\n")
    assert target.read_text(encoding="utf-8") == "内容\n"
    assert [p.name for p in (tmp_path / "precedents").iterdir()] == ["a.md"]


# ── 待集成清单(queue.md,T4 冻结形状) ──────────────────────────────


def test_append_queue_row_shape_and_dedup(store, ops_env):
    ev = [("call_x", "age_days", 252),
          ("call_x", "last_modified", "Sun, 08 Feb 2026 15:35:03 GMT")]
    # 新树直接追加:表头首建 + 行形状逐字(T4 evidence 渲染 call:field=json 值)
    res = store.append_queue(round_="discover", action="REJECT",
                             source="threatview_c2", predicate="sunset_frozen",
                             evidence=ev, today=date(2026, 10, 20))
    assert res == {"appended": True, "dedup": False}
    q = (ops_env / "ops" / "queue.md").read_text(encoding="utf-8")
    assert q.startswith(QUEUE_HEADER)
    expected_row = ('| 2026-10-20 | discover | REJECT | threatview_c2 | sunset_frozen | '
                    'call_x:age_days=252;call_x:last_modified="Sun, 08 Feb 2026 15:35:03 GMT" '
                    '| 是(否决=删除本行) |')
    assert expected_row in q.splitlines()

    # 同 action+source 二次入队(日期/轮次/证据不同)→ 幂等去重,不双写
    res2 = store.append_queue(round_="health", action="REJECT",
                              source="threatview_c2", predicate=None,
                              evidence=[("call_y", "age_days", 300)],
                              today=date(2026, 10, 21))
    assert res2 == {"appended": False, "dedup": True}
    q2 = (ops_env / "ops" / "queue.md").read_text(encoding="utf-8")
    rows = [l for l in q2.splitlines() if l.startswith("| 2026-")]
    assert len(rows) == 1

    # 不同 action → 新行(去重键 = action+source,不是 source 单独)
    res3 = store.append_queue(round_="discover", action="ENQUEUE",
                              source="threatview_c2", predicate=None,
                              evidence=ev, today=date(2026, 10, 22))
    assert res3 == {"appended": True, "dedup": False}
    q3 = (ops_env / "ops" / "queue.md").read_text(encoding="utf-8")
    rows = [l for l in q3.splitlines() if l.startswith("| 2026-")]
    assert len(rows) == 2


def test_append_queue_approve_action_human_face(store, ops_env):
    """#331 定案 9(#332 P1):APPROVE 动作词入闭集 —— 人对候选卡点头的写口。

    写口仅人面:本轮只扩 python append_queue 闭集(人裁/CLI 面),node 侧
    tools.mjs queueAction 闭集(ENQUEUE/REJECT)与 write_ruling 的建议动词正则
    (_SUGGESTION_QUEUE_RE)均**不**扩 —— 轮次/判例面永不自动写 APPROVE;
    加源轮只读消费 status=approved 的卡(轮无写口改卡状态)。
    """
    res = store.append_queue(round_="human", action="APPROVE", source="sampleblock",
                             evidence=[("human", "approved_by", "owner")],
                             today=date(2026, 11, 11))
    assert res == {"appended": True, "dedup": False}
    q = (ops_env / "ops" / "queue.md").read_text(encoding="utf-8")
    assert ('| 2026-11-11 | human | APPROVE | sampleblock | — '
            '| human:approved_by="owner" | 是(否决=删除本行) |') in q.splitlines()
    # 幂等去重键 = action+source(T4 冻结语义对 APPROVE 同律;二次点头零双写)
    res2 = store.append_queue(round_="human", action="APPROVE", source="sampleblock",
                              evidence=[("human", "approved_by", "owner-again")],
                              today=date(2026, 11, 12))
    assert res2 == {"appended": False, "dedup": True}
    # 闭集仍闭:近形词拒写
    with pytest.raises(ValueError):
        store.append_queue(round_="human", action="APPROVED", source="sampleblock")


@pytest.mark.parametrize("kwargs", [
    {"round_": "discover", "action": "PURGE", "source": "threatview_c2"},
    {"round_": "discover", "action": "REJECT", "source": "threatview_c2",
     "predicate": "not_in_set"},
    {"round_": "discover", "action": "REJECT", "source": "Bad-Source"},
])
def test_append_queue_validates_frozen_closed_sets(store, ops_env, kwargs):
    """action/predicate 闭集与 source 形状沿 T4 契约,非法输入拒绝写文件。"""
    with pytest.raises(ValueError):
        store.append_queue(**kwargs)
    assert not (ops_env / "ops" / "queue.md").exists()


# 日期炸弹(#2297):子进程驱动的行筛不能钉死年份——append_queue/append_ledger
# 无 today 注入时用 date.today(),2027 年起行首不再是 "| 2026-";按行形状筛。
_DATE_ROW_RE = re.compile(r"^\| \d{4}-\d\d-\d\d \|")

# ── #139 挂账②:queue.md 跨进程竞态双边锁(queue.md.lock) ────────────────

# 子进程驱动:每进程串行 append N 个不同 source(复现 POST /api/ops/ruling 与
# node agent 轮次两进程并发写口的互窗;真子进程而非线程,锁面=进程间 flock)
_QUEUE_RACE_DRIVER = (
    "import sys; from ipdb._ops_store import append_queue\n"
    "n = int(sys.argv[1]); tag = sys.argv[2]\n"
    "for i in range(n):\n"
    "    append_queue(round_='discover', action='REJECT', source=f'{tag}{i}',\n"
    "                 predicate='sunset_frozen', evidence=[('c', 'age_days', 300)])\n"
)


def _spawn_appenders(ops_env, per_proc, tags):
    env = {**os.environ, "IP_RADAR_DATA_DIR": str(ops_env)}
    procs = [subprocess.Popen([sys.executable, "-c", _QUEUE_RACE_DRIVER,
                               str(per_proc), tag], cwd=BACKEND_DIR, env=env)
             for tag in tags]
    for p in procs:
        assert p.wait() == 0, "子进程 append 崩殈(锁/写路径异常)"


def _queue_rows(ops_env):
    q = (ops_env / "ops" / "queue.md").read_text(encoding="utf-8")
    return [l for l in q.splitlines() if _DATE_ROW_RE.match(l)]


def test_append_queue_concurrent_processes_no_lost_rows(store, ops_env):
    """#139 挂账②:两子进程并发 append 不同 source → 行数恰 2N(不丢不重)。

    修前实证(2×40 并发,无锁):期望 80 实际 40~41,丢行近半——读-判重-写
    全段互窗,后写覆盖前写;持锁后全段串行化,行数恰等。锁文件随首次写创建。
    """
    _spawn_appenders(ops_env, 8, ("aaa_", "bbb_"))
    rows = _queue_rows(ops_env)
    assert len(rows) == 16, f"丢行/重行:期望 16,实际 {len(rows)}"
    assert (ops_env / "ops" / "queue.md").read_text(encoding="utf-8").count(QUEUE_HEADER) == 1
    assert (ops_env / "ops" / "queue.md.lock").exists(), "锁文件应随首次 append 创建"


def test_append_queue_concurrent_same_key_exactly_one_row(store, ops_env):
    """#139 挂账②:两子进程并发 append 同 action+source 键 → 每键恰 1 行。

    去重判(读 existing)也须在锁内:无锁时两进程同时读到「不在队列」→ 双写
    同键两行;判重+写入全段持锁后互斥,键唯一。
    """
    _spawn_appenders(ops_env, 6, ("same_", "same_"))
    rows = _queue_rows(ops_env)
    assert len(rows) == 6, f"同键双写:期望 6,实际 {len(rows)}"
    assert sum(1 for l in rows if "| same_3 |" in l) == 1


# 混语互操(#139 挂账②双边闭环的终验):node 侧临界段经 util-linux flock(1)
# 子进程执行,与本侧 fcntl.flock 同一 flock(2) 锁域——两语言写口真互斥才证明
# 双边锁闭环(单边锁只关自家窗)。供给面:node 可执行 + queue-lock.mjs 自含
# (零仓依赖);backend CI 无 node 供给时跳过(ubuntu-latest 预装 node,本地必跑)。
_NODE_QUEUE_LOCK = BACKEND_DIR.parent / "ops" / "pipeline-core" / "tools" / "queue-lock.mjs"  # #412 改名(终审 P1:旧路径不存在时 skipif 曾静默跳过本终验)


@pytest.mark.skipif(shutil.which("node") is None or shutil.which("flock") is None,
                    reason="node/flock 不在供给面(backend CI 无 node 供给时跳过)")
# queue-lock.mjs 是仓内受控文件,不再列入跳过条件:路径漂移要当场红,不许静默跳过(#412 终审 P1 判例)
def test_append_queue_mixed_python_node_race(store, ops_env):
    """#139 挂账②:python append_queue × node flock(1) 临界段并发 → 不丢不重。"""
    # 前提同生产:init_ops_tree 先建 ops/ 目录。flock(1) 对锁文件 O_CREAT,但
    # 父目录缺失时 cannot open → fail-closed 不写 queue.md;不预建则 node 子进程
    # 与 python 首笔 append(惰性建目录)赛跑,前者可能先撞缺目录。
    (ops_env / "ops").mkdir(parents=True, exist_ok=True)
    per_side, qfile = 8, ops_env / "ops" / "queue.md"
    env = {**os.environ, "IP_RADAR_DATA_DIR": str(ops_env)}
    py = subprocess.Popen([sys.executable, "-c", _QUEUE_RACE_DRIVER, str(per_side), "py_"],
                          cwd=BACKEND_DIR, env=env)
    # node 侧:每 append 一个 queue-lock.mjs --append 子进程(与生产路径同形:
    # registry.mjs 每次入队 spawn 一个 flock 包装的临界段子进程)
    def _node_payload(src):
        return {"queueFile": str(qfile), "round": "discover", "action": "REJECT",
                "source": src, "predicate": "sunset_frozen",
                "evidence": [{"call_id": "c", "field": "age_days", "value": 300}]}
    nds = [subprocess.Popen(
        # 生产路径同形:flock(1) 包装临界段子进程(与 python fcntl.flock 同
        # flock(2) 锁域)——直调 --append 无锁,不测互操面;选项须在锁文件前
        ["flock", "-w", "30", str(qfile) + ".lock", "node", str(_NODE_QUEUE_LOCK),
         "--append", json.dumps(_node_payload(f"nd_{i}"), ensure_ascii=False)],
        cwd=BACKEND_DIR.parent, env=env, stdout=subprocess.PIPE, text=True)
        for i in range(per_side)]
    assert py.wait() == 0
    outs = [n.communicate(timeout=60)[0] for n in nds]
    assert all(n.returncode == 0 for n in nds), "\n".join(outs)
    assert sum(json.loads(o.splitlines()[-1])["appended"] for o in outs) == per_side
    rows = _queue_rows(ops_env)
    assert len(rows) == 2 * per_side, f"混语丢行:期望 {2 * per_side},实际 {len(rows)}"
    assert sum(1 for l in rows if "| py_3 |" in l) == 1


# ── 台账(ledger.md,T4 冻结形状) ──────────────────────────────────


_LEDGER_RACE_DRIVER = (
    "import sys; from ipdb._ops_store import append_ledger\n"
    "n = int(sys.argv[1]); tag = sys.argv[2]\n"
    "for i in range(n):\n"
    "    append_ledger(round_='health', model='pipeline-real',\n"
    "                 usage=f'in=1 out=1 total=2 cost=0.0000000{i:02d}',\n"
    "                 note=f'race:{tag}{i}')\n"
)


def _spawn_ledger_appenders(ops_env, per_proc, tags):
    env = {**os.environ, "IP_RADAR_DATA_DIR": str(ops_env)}
    procs = [subprocess.Popen([sys.executable, "-c", _LEDGER_RACE_DRIVER,
                               str(per_proc), tag], cwd=BACKEND_DIR, env=env)
             for tag in tags]
    for p in procs:
        assert p.wait() == 0, "子进程 append_ledger 崩(锁/写路径异常)"


def test_append_ledger_concurrent_no_lost_rows(store, ops_env):
    """#199 A3:台账双写面加锁——两子进程并发 append_ledger → 行数恰 2N 零丢行。

    与 queue 同形制(#139 挂账②):append_ledger 是读-建头-写三段(缺文件建表头
    后整写回),无锁时两进程互窗后写覆盖前写;修后 flock(LOCK_EX) 全段串行化。
    修前实证见 reports/A-REPORT.md(#199 交付A)。锁文件随首次写创建、不删除。
    """
    _spawn_ledger_appenders(ops_env, 40, ("la_", "lb_"))
    text = (ops_env / "ops" / "ledger.md").read_text(encoding="utf-8")
    rows = [l for l in text.splitlines() if _DATE_ROW_RE.match(l)]
    assert len(rows) == 80, f"丢行/重行:期望 80,实际 {len(rows)}"
    assert text.count(LEDGER_HEADER) == 1, "表头重建多次(建头窗未入锁)"
    assert (ops_env / "ops" / "ledger.md.lock").exists(), "锁文件应随首次 append 创建"


def test_append_ledger_header_then_rows(store, ops_env):
    store.append_ledger(round_="health", model="glm-5.3-flash",
                        usage="in=671 out=859 total=5882 cost=0.00064598",
                        note="tools=1 sdk=pi-agent-core", today=date(2026, 10, 20))
    ledger = ops_env / "ops" / "ledger.md"
    text = ledger.read_text(encoding="utf-8")
    assert text.startswith(LEDGER_HEADER)
    assert ("| 2026-10-20 | health | glm-5.3-flash | "
            "in=671 out=859 total=5882 cost=0.00064598 | tools=1 sdk=pi-agent-core |"
            ) in text.splitlines()
    # 二次追加:行增、表头不重建(lib.sh ledger_append 幂等口径)
    store.append_ledger(round_="discover", model="glm-5.3", usage="in=1 out=1",
                        today=date(2026, 10, 21))
    text2 = ledger.read_text(encoding="utf-8")
    assert text2.count("| 日期 | 轮次 | model | 用量 | 备注 |") == 1
    rows = [l for l in text2.splitlines() if l.startswith("| 2026-")]
    assert len(rows) == 2


# ── rg 检索(T2 Minor-3 判例) ──────────────────────────────────────


def test_rg_search_hits_and_schema_excluded(store, ops_env):
    store.init_ops_tree()
    pdir = ops_env / "ops" / "precedents"
    (pdir / "2026-10-18-a-case.md").write_text("Sunset 冻结判死\n", encoding="utf-8")
    (pdir / "2026-10-19-b-case.md").write_text("mirror echo 判例\n", encoding="utf-8")
    (pdir / "_schema.md").write_text("sunset 字样在 schema 里也不算命中\n", encoding="utf-8")
    # 单词命中(大小写不敏感)+ _schema.md 排除
    assert store.rg_search_precedents(["sunset"]) == ["2026-10-18-a-case.md"]
    # 多检索词 = OR(rg 多 -e),命中排序返回
    assert store.rg_search_precedents(["sunset", "mirror"]) == [
        "2026-10-18-a-case.md", "2026-10-19-b-case.md"]


def test_rg_search_zero_hits_is_empty_not_error(store, ops_env):
    """rc=1 = 真零命中:空列表是合法结果,与基础设施故障分开。"""
    store.init_ops_tree()
    (ops_env / "ops" / "precedents" / "a.md").write_text("无关节例\n", encoding="utf-8")
    assert store.rg_search_precedents(["不存在的词"]) == []


def test_rg_search_rc2_raises_not_fake_empty(store, ops_env):
    """rc≥2 = 目录缺失等基础设施故障,必须报错,绝不伪装成空结果(无证据≠清白)。"""
    # ops 树未建:precedents 目录缺失 → rg rc=2
    with pytest.raises(RuntimeError, match="rc=2"):
        store.rg_search_precedents(["sunset"])


# ── CLI:python -m ipdb._ops_store --import-seeds <目录> ────────────


def test_cli_import_seeds_roundtrip_idempotent(store, ops_env, tmp_path):
    seeds = _seed_dir(tmp_path)
    env = {**os.environ, "IP_RADAR_DATA_DIR": str(ops_env)}
    r = subprocess.run(
        [sys.executable, "-m", "ipdb._ops_store", "--import-seeds", str(seeds)],
        capture_output=True, text=True, cwd=BACKEND_DIR, env=env)
    assert r.returncode == 0, r.stderr
    assert "imported 3" in r.stdout
    assert sorted(p.name for p in (ops_env / "ops" / "precedents").glob("*.md")) == [
        "2026-10-18-a-case.md", "2026-10-19-b-case.md", "_schema.md"]
    r2 = subprocess.run(
        [sys.executable, "-m", "ipdb._ops_store", "--import-seeds", str(seeds)],
        capture_output=True, text=True, cwd=BACKEND_DIR, env=env)
    assert r2.returncode == 0, r2.stderr
    assert "imported 0" in r2.stdout and "skipped 3" in r2.stdout


def test_cli_usage_error_exit_2(store, ops_env):
    """用法错 = 纯 stderr + exit 2(沿 _rebuild_child 惯例),零副作用。"""
    env = {**os.environ, "IP_RADAR_DATA_DIR": str(ops_env)}
    r = subprocess.run([sys.executable, "-m", "ipdb._ops_store"],
                       capture_output=True, text=True, cwd=BACKEND_DIR, env=env)
    assert r.returncode == 2
    assert "usage" in r.stderr
    assert not (ops_env / "ops").exists()
