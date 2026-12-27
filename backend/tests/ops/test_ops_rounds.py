"""P2 轮次端点 + agent 桥(票 #134,TDD 红先行)。

钉住产品化批 Task P2 契约(docs/superpowers/plans/2026-10-19-ops-agent-productization.md
+ 票 #134 验收标准;期望值取自冻结件独立真源 GLOSSARY「spawn 契约」「轮次信封」与
ops/pipeline-core/agent.mjs,不从被测模块导入常量,防套套逻辑):

- POST /api/ops/rounds {type: health|discover, input}:admin 鉴权(匿名 401/非超管 403);
- 串行车道(裁①闸二):源更新任务在飞(queued/downloading/loading/throttled)→
  409 eval_busy 拒绝;ops 轮在飞 → 409;ops 轮期间源任务 worker 停摆(真互斥,
  964MB 小机 OOM 前科);ops 轮 running 态不计入 has_active_offline_tasks
  (查询门无扰,冷启动验收 1「公网查询无扰」);
- spawn 契约(#558 切桥:缺省 = 薄壳 lock-proxy.mjs 代 v2 启动器,手触与定时
  同一条锁路;轮号由桥生成 <UTC 分钟戳>-<轮型>,argv = 命令体 + 轮号一位;
  发现轮另补 --model,agent-config 现读,cron 同款;内存围栏裁⑥,参数钉在拉起层);env 注入 ops 树落位(裁④:$IP_RADAR_DATA_DIR/ops
  一个根,经 DOCS_ROOT/PRECEDENTS_DIR/LEDGER_FILE 三名传导)+ 求值 CLI(OPS_EVAL_PY/
  OPS_DATA_DIR)+ zai key(裁⑤:effective env 注入子进程,绝不写盘)+ OPS_* 围栏
  透传(裁①闸二:探针键量上限 operator 可调,子进程可见);stdout 单行 JSON 轮次信封
  解析(成功/失败同形;exit 0/1/2);stderr 进度行透传回调(→任务链 SSE);
- 库锁冲突(退出码 16,#579):stdout 零信封、stderr 一句话 → 桥单独认 16 返回
  db_locked 信封(不记 infra;文案面 ops.round.err.db_locked);
- 失败信封路径:error.code/pkg 落台账(规格 §3 轮次失败≠工件灭失);exit 2(用法错,
  无 JSON)/非单行 stdout = 契约违背 → infra 兜底信封 + 台账;admin 取消 → cancelled
  + 台账行(花过真钱的轮次必须入账,九裁决 9);
- 探针超线降级(裁①闸三):降级人裁区语义在 agent 侧冻结面(tools.mjs 体量信封);
  桥的钉法 = OPS_PROBE_MAX_KEYS 围栏透传 + 一切 ok=false 信封落台账不静默丢弃。

子代理解释器形态伪桩:单测用 python 假 agent(IP_RADAR_OPS_AGENT_CMD 覆盖;真 argv
形状由纯函数测试钉死)——后端 CI runner 无 node,e2e 真跑(node+zai 凭证)单列
test_ops_rounds_e2e.py。
"""

import json
import os
import re
import shutil
import signal
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[2]

# ── 冻结件期望值(独立真源,逐字)──
# spawn 契约 argv(#558 切桥:缺省 = #583 薄壳 lock-proxy.mjs 代 v2 启动器,
# 与 cron exec 行同一条路 deploy/ops-cron-v2.sh:74 / ops-cron-v2-discover.sh:71)
DEFAULT_HEALTH_CMD = ["node", "--max-old-space-size=256",
                      "ops/agent-v2/lock-proxy.mjs", "ops/agent-v2/run-health.mjs"]
DEFAULT_DISCOVER_CMD = ["node", "--max-old-space-size=256",
                        "ops/agent-v2/lock-proxy.mjs", "ops/agent-v2/run-discover.mjs"]
# 轮次信封失败面 error.code 九词闭集(agent.mjs ERROR_CODES,此处只用到子集)
FAILURE_CODES_SAMPLE = "closure_check"


@pytest.fixture
def rounds():
    """被测模块(RED 相位 = 模块不存在,逐测试失败而非收集错误;P1 同型)。"""
    import ipdb._ops_rounds as ops_rounds
    return ops_rounds


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    """ops 树落 tmp + zai key/围栏注入面:IP_RADAR_DATA_DIR 指隔离目录。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ZAI_CODING_CN_API_KEY", "zai-secret-key-1234")
    monkeypatch.setenv("OPS_PROBE_MAX_KEYS", "424242")
    return tmp_path


# 假 agent(python 解释器形态):mode = success|sleep|usage|garbage|multiline|failure;
# out 落 argv+env 快照;pkg 模拟「包已落盘」的失败面。驱动参数走同目录
# fake-agent-cfg.json 而非 env(#196 C4 前置:spawn env 即将收白名单,测试钩子
# 不得依赖 os.environ 继承进子进程)。
FAKE_AGENT_PY = r"""
import json, os, subprocess, sys, time
cfg = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                  "fake-agent-cfg.json"), encoding="utf-8"))
mode = cfg.get("mode", "success")
out = cfg.get("out")
if out:
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"argv": sys.argv[1:], "env": dict(os.environ)}, f)
bump = cfg.get("mem_bump")  # #139 挂账①:轮中抬写假 cgroup memory.peak(钉终值读时序)
if bump:
    with open(bump[0], "w", encoding="utf-8") as f:
        f.write(str(bump[1]))
print("[turn 1] fake progress", file=sys.stderr)
if mode == "sleep":
    # #1705:pid 落盘供取消测试做事件驱动断言(写完 pid 才睡;pid 缺席 =
    # 子进程没活到这一行就被终止,同样证明取消生效)。
    po = cfg.get("pid_out")
    if po:
        with open(po, "w", encoding="utf-8") as f:
            f.write(str(os.getpid()))
    time.sleep(30)
    sys.exit(0)
if mode == "sleep-tree":
    # #558 组杀验证面:再生一级孙进程(模拟 lock-proxy 链上的 flock/引擎),
    # 全链睡 30s;孙 pid 落盘供断言。组杀必须把孙一起带走。孙用 sleep(1) 独立
    # 二进制——不用 python -c(内嵌引号串经 r-string/文件写两级转译极易失真;
    # 判例:-c 源里 \n 落成真换行 → 孙起跑即 SyntaxError 成僵尸,组杀测试假绿)。
    grand = subprocess.Popen(["sleep", "30"])
    with open(cfg.get("grand_out"), "w", encoding="utf-8") as f:
        f.write(str(grand.pid))
    time.sleep(30)
    sys.exit(0)
if mode == "sleep-tree-ignore":
    # #558 建议改5 验证面:孙进程忽略 SIGTERM(bash trap '' TERM)——SIGTERM 后
    # 组里仍有活口撑住管道,只有看门狗 SIGKILL 能收(变异④靶);孙 pid 落盘。
    grand = subprocess.Popen(["bash", "-c", "trap '' TERM; sleep 30"])
    with open(cfg.get("grand_out"), "w", encoding="utf-8") as f:
        f.write(str(grand.pid))
    time.sleep(30)
    sys.exit(0)
if mode == "proxy-dies-tree":
    # #558 建议改4 验证面:代理(直接子进程)先自尽、孙进程(flock/引擎替身)
    # 还活并撑住管道——组号仍有效,取消必须对已知组号直接 killpg(getpgid 对
    # 死 pid 抛 ProcessLookupError 退化成空操作)。
    grand = subprocess.Popen(["sleep", "30"])
    with open(cfg.get("grand_out"), "w", encoding="utf-8") as f:
        f.write(str(grand.pid))
    sys.exit(0)
if mode == "db_locked":
    # #579 拒跑面:stdout 零信封、stderr 一句话、退出码 16(与 flock -E 16 对齐)。
    # #558 建议改7:引擎链拒跑 stderr 恒带 [v2-db-lock] 前缀(db-lock.mjs 拒跑
    # 出口逐字),桥的 rc16 判据消费它;no_lock_mark=来路不明的 16(应落 infra)。
    msg = "拒绝跑轮:另一引擎进程持有库锁(agent-v2.sqlite.lock,1 live task)"
    print(f"[v2-db-lock] {msg}" if not cfg.get("no_lock_mark") else msg,
          file=sys.stderr)
    sys.exit(16)
if mode == "usage":
    print("usage: node agent.mjs <round> <input>", file=sys.stderr)
    sys.exit(2)
if mode == "garbage":
    print("not-json")
    sys.exit(1)
# 信封 round 位 = 轮型(#558:v2 composeEnvelope round=ctx.type;argv[1] 是轮号,
# 与信封 round 位不同物)
ROUND_TYPE = sys.argv[1].rsplit("-", 1)[-1] if sys.argv[1:] else "health"
if mode == "multiline":
    print("leading noise")
    print(json.dumps({"ok": True, "round": ROUND_TYPE}))
    sys.exit(0)
if mode == "failure":
    pkg = cfg.get("pkg")
    if pkg:
        with open(pkg, "w", encoding="utf-8") as f:
            f.write("# fake pkg")
    env = {"ok": False, "round": ROUND_TYPE,
           "error": {"code": "closure_check", "message": "fake failure"}}
    if pkg:
        env["pkg"] = pkg
    print(json.dumps(env))
    sys.exit(1)
print(json.dumps({"ok": True, "round": ROUND_TYPE, "pkg": "/tmp/fake-pkg.md",
                  "usage": {"input": 10, "output": 5, "totalTokens": 15, "cost": 0.001},
                  "queue_writes": [], "verify": {"ok": True, "cited": 0}}))
sys.exit(0)
"""


@pytest.fixture
def fake_agent(tmp_path, monkeypatch):
    """假 agent 落 tmp + IP_RADAR_OPS_AGENT_CMD 指向它;返回 (script, dump_path)。
    模式/驱动参数走 _fake_agent_set(cfg 文件),不经 env 继承(#196 C4 前置)。"""
    script = tmp_path / "fake-agent.py"
    script.write_text(FAKE_AGENT_PY, encoding="utf-8")
    dump = tmp_path / "child-dump.json"
    (tmp_path / "fake-agent-cfg.json").write_text(
        json.dumps({"mode": "success", "out": str(dump), "pkg": None}),
        encoding="utf-8")
    monkeypatch.setenv("IP_RADAR_OPS_AGENT_CMD",
                       f"{sys.executable} {script}")
    return script, dump


def _pid_alive(pid: int) -> bool:
    """/proc/<pid>/stat 状态位:Z=zombie——僵尸对 os.kill(pid,0) 应答成功,
    不算活着(判例:sleep-tree 孙曾是 -c 僵尸,组杀测试假绿)。"""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        return False  # /proc 缺行 = 已死且被收


def _fake_agent_set(script: Path, mode: str, pkg=None, **extra) -> None:
    """切换假 agent 模式(改写同目录 cfg;pkg 传 str 路径时写入驱动面;
    其余关键字面原样进 cfg 供模式消费)。独立于 env 继承——spawn env 白名单
    落地后子进程只见契约面。"""
    cfg_path = script.parent / "fake-agent-cfg.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["mode"] = mode
    if pkg is not None:
        cfg["pkg"] = str(pkg)
    cfg.update(extra)
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")


def _read_dump(dump_path: Path) -> dict:
    # #411 保留:子进程落盘工件的文件到达轮询——被等对象是文件系统副作用,
    # 不在任务生命周期事件面上,无从挂事件唤醒;deadline 轮询非固定窗口。
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if dump_path.exists():
            return json.loads(dump_path.read_text(encoding="utf-8"))
        time.sleep(0.02)
    raise AssertionError("假 agent 未落 env 快照(子进程未起?)")


def _ledger_text(tmp_path: Path) -> str:
    p = tmp_path / "ops" / "ledger.md"
    return p.read_text(encoding="utf-8") if p.exists() else ""


# ── #558 切桥:boot 扫描加读 v2 引擎 SQLite 孤儿轮(只读面)────────────────
# #558 返工组1(评审必须改1):夹具不许手写 record 形状——旧 _v2_record 把
# startedAt 手写进 record.state(ISO 串),与实现共享同一个错误假设,四条用例
# 全测的是夹具自己。现在夹具 = 新引擎(faux 面)真跑落下的 agent-v2.sqlite,
# 派生行(终态/子任务/缺字段等)从引擎 record 复制改字段,形状真源仍是引擎。

ENGINE_SUPPLIES = ("node", "flock", "bash")


def _engine_supply_ok() -> bool:
    return (all(shutil.which(t) for t in ENGINE_SUPPLIES)
            and (BACKEND_DIR.parent / "ops" / "node_modules").is_dir())


def _read_engine_record(db_path: str) -> dict:
    """从引擎写的库取一条真实 record dict(派生行的形状真源;不手写 startedAt
    位置——位置以引擎输出为准,#558 评审抓过手写夹具与实现一起看错字段)。"""
    import sqlite3 as _sq
    con = _sq.connect(db_path)
    try:
        row = con.execute("SELECT record FROM tasks ORDER BY id LIMIT 1").fetchone()
    finally:
        con.close()
    assert row is not None, "引擎库无任务行(注入失效)"
    return json.loads(row[0])


def _v2_orphan_record(engine_record: dict, round_id: str, started_ms: int) -> str:
    """从引擎 record 派生一行孤儿形状(只改 input.roundId / startedAt,其余原样)。"""
    d = json.loads(json.dumps(engine_record))
    d.setdefault("input", {})["roundId"] = round_id
    d["startedAt"] = started_ms
    return json.dumps(d, ensure_ascii=False)


@pytest.fixture(scope="module")
def engine_v2_world(tmp_path_factory):
    """真引擎 faux 轮世界(#558 返工组1):起一轮 faux 健康轮(TRIAGE 相位起,
    零网络零花费,不走 env_dep——同 test_ops_output_contract 判例),认领件
    (.v2-claim.json,TRIAGE 相位头 claimGuard 落盘)一出现即整组 SIGSTOP 冻结
    → SIGKILL(宿主骤死形,health-e2e.test.mjs #415 同注入),留下引擎自己写的
    agent-v2.sqlite(任务 running、startedAt=TaskRecord 顶层毫秒)。
    #558 第二轮(主会话裁 A-①):认领件出现后引擎 ≲100ms 就能把整轮提交终态
    (2026-11-29 本机实测:认领后 0.11s 杀,库行已 terminal),旧「一出现即
    SIGKILL」是输不起的竞态、三条孤儿扫描用例随机红。冻结是确定性的:引擎
    冻结面没有「认领后停住等被杀」的缝(--to-phase 是 terminal 停笔出口非
    暂停,health-round.mjs :409/:494),SIGSTOP 后引擎无法前进,轮停 running
    无竞态;若检测窗仍输了(SIGSTOP 发出前引擎已自己跑完、杀到空组),查行
    见非在飞态 → 整世界重来(上限 3 次;尽仍非在飞=显式 fail「注入失效」,
    不 skip 不 mock)。供给缺位(node/flock/bash/ops/node_modules)即 skip,
    绝不 mock 冒充真夹具。"""
    if not _engine_supply_ok():
        pytest.skip("供给面缺位:node/flock/bash 或 ops/node_modules(worktree 用 "
                    "scripts/worktree-prep.sh 拷齐)")
    import subprocess as _sp
    import sqlite3 as _sq
    # 在飞状态闭集 = pi-durable LIVE_STATUSES(_ops_rounds._V2_LIVE_STATUSES
    # 同源抄录;scheduler.js:10)。行态在此集 = SIGSTOP 赶在终态前到位,注入成。
    live = ("pending", "running", "waiting", "sleeping", "completing")
    for attempt in range(3):
        mp = pytest.MonkeyPatch()
        tmp = tmp_path_factory.mktemp("engine-v2")
        mp.setenv("IP_RADAR_DATA_DIR", str(tmp))
        mp.setenv("DOCS_ROOT", str(tmp))
        # 运营者 shell 的 OPS_*/PI_*/出口凭证不进引擎(hermetic;contract gate 同律)
        for name in list(os.environ):
            if name.startswith(("OPS_", "PI_")) or name in (
                    "ZAI_CODING_CN_API_KEY", "JINA_API_KEY", "GH_TOKEN",
                    "IP_RADAR_ALERT_URLS"):
                mp.delenv(name)
        rid = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H%M") + "-health"
        proc = _sp.Popen(
            ["node", "ops/agent-v2/lock-proxy.mjs", "ops/agent-v2/run-health.mjs",
             rid, "--fixtures", "ops/pipeline-core/fixtures/pipeline",
             "--from-phase", "TRIAGE"],
            cwd=str(BACKEND_DIR.parent), env=os.environ.copy(),
            stdout=_sp.DEVNULL, stderr=_sp.DEVNULL, start_new_session=True)
        claim = tmp / "ops" / "rounds" / rid / ".v2-claim.json"
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not claim.is_file():
            time.sleep(0.005)  # 5ms 粒度:认领→终态窗 ≈100ms,粗轮询等于送死
        if not claim.is_file():
            proc.kill()
            proc.wait()
            mp.undo()
            pytest.fail(f"faux 健康轮 30s 内未落认领件(引擎供给面故障),rid={rid}")
        # 认领即冻结再杀:SIGSTOP 后引擎无法前进(见 docstring);已退的组发
        # SIGSTOP 报 ESRCH,零动作即正确(检测窗输了的形态,下面查行会见到)。
        try:
            os.killpg(proc.pid, signal.SIGSTOP)
        except OSError:
            pass
        os.killpg(proc.pid, signal.SIGKILL)  # 宿主骤死:任务停 running、无中止标记
        proc.wait()
        db = tmp / "ops" / "agent-v2.sqlite"
        assert db.is_file(), "引擎未落库(SIGKILL 注入失效)"
        # 热日志恢复面(2026-11-29 实测):SIGKILL 可能落在事务中途,只读连接撞
        # hot journal 会报 no such table / file is not a database(生产里引擎常驻
        # 连接保 shm 面,桥 boot 扫描 ro 读无此忧;测试世界模拟「下次引擎开库」
        # 的恢复:rw 开库让 SQLite 回滚热日志)。等 parent 任务行(含顶层
        # startedAt)已提交才算「轮在飞」形——认领件只证 TRIAGE 已起步。
        deadline = time.monotonic() + 10
        status = None
        while True:
            try:
                con = _sq.connect(db)
                row = con.execute(
                    "SELECT status, record FROM tasks WHERE record LIKE ? LIMIT 1",
                    (f'%"roundId":"{rid}"%',)).fetchone()
                con.close()
                if row and isinstance(json.loads(row[1]).get("startedAt"), int):
                    status = row[0]
                    break
            except (_sq.Error, ValueError):
                pass
            if time.monotonic() > deadline:
                break
            time.sleep(0.1)
        if status in live:
            try:
                yield {"tmp": tmp, "rid": rid, "db": str(db), "claim": claim}
            finally:
                mp.undo()
            return
        # 注入输了(引擎先终态/行未见;SIGSTOP 晚于终态,杀到空组):清场重来,
        # 各次 attempt 的 tmp 相互独立,不留残行。
        mp.undo()
    pytest.fail("注入失效:SIGSTOP 晚于轮终态,3 次重试均未捕获轮 running 形"
                "(不 skip 不 mock;#558 第二轮,主会话裁 A)")


def _plant_row(db_path: str, tid: int, kind: str, status: str, record: str) -> None:
    """往引擎库插派生行(列面=pi-durable migrations.js:35 STRICT tasks 表:id
    INTEGER PK、conversation_id NOT NULL、abort_requested/background 0/1、
    status CHECK 闭集 pending/running/waiting/completing/terminal、record
    json_valid;kind 列同引擎 encodeIndexedString=JSON 编码串)。"""
    import sqlite3 as _sq
    con = _sq.connect(db_path)
    try:
        con.execute("INSERT INTO tasks (id, conversation_id, kind, status, "
                    "abort_requested, background, record) VALUES (?, 1, ?, ?, 0, 0, ?)",
                    (tid, kind, status, record))
        con.commit()
    finally:
        con.close()


def _engine_kind(kind: str) -> str:
    return json.dumps(kind)  # pi-durable 列面=encodeIndexedString(JSON 编码串)


def test_scan_v2_orphans_classifies(rounds, engine_v2_world, monkeypatch):
    """孤儿判定(夹具=引擎写的库,#558 返工组1):轮任务种类 + 在飞状态集 +
    startedAt(TaskRecord 顶层毫秒)>16h;终态/新鲜/非轮种类/record 非 JSON/
    缺 startedAt 的行不判孤儿(无证据不虚记);OPS_V2_DB 覆盖同套落位。
    变异①靶:startedAt 读回 record.state 旧位 → 引擎真库每行缺该键 → 恒空,红。"""
    import sqlite3 as _sq
    tmp, rid, db = engine_v2_world["tmp"], engine_v2_world["rid"], engine_v2_world["db"]
    # 每测数据目录夹具(card4 U1)把 IP_RADAR_DATA_DIR 换成了本测 tmp;世界 tmp
    # 是模块级引擎真库所在地,这里显式切回去(v2_db_path/ops_root 均调用期解析)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp))
    engine_rec = _read_engine_record(db)
    # 假扫描时刻 = 实时 +17h:引擎 parent 行是真跑落下的(起跑=现在),只有把
    # 「现在」推过 16h 阈值它才算孤儿(真夹具的时间锚点在引擎手里,不造假表)
    now = datetime.now(timezone.utc)
    scan_time = now + timedelta(hours=17)
    old_ms = int((scan_time - timedelta(hours=17)).timestamp() * 1000)
    fresh_ms = int((scan_time - timedelta(hours=1)).timestamp() * 1000)
    # 派生行:终态 / 新鲜 / 非轮种类(model-round 子任务)/ record 坏 / 缺 startedAt
    _plant_row(db, 9001, _engine_kind("ops-health-round"), "terminal",
               _v2_orphan_record(engine_rec, "2026-11-28-0600-health", old_ms))
    _plant_row(db, 9002, _engine_kind("ops-health-round"), "running",
               _v2_orphan_record(engine_rec, "2026-11-29-1100-health", fresh_ms))
    _plant_row(db, 9003, _engine_kind("model-round"), "running",
               _v2_orphan_record(engine_rec, "2026-11-28-0700-health", old_ms))
    d = json.loads(_v2_orphan_record(engine_rec, "2026-11-28-0800-health", old_ms))
    d.pop("startedAt")
    _plant_row(db, 9005, _engine_kind("ops-health-round"), "running",
               json.dumps(d, ensure_ascii=False))
    # record 合法 JSON 但无 input.roundId(STRICT 表 record 列带 json_valid CHECK,
    # 「record 非 JSON」分支在引擎形库插不进,只能以「缺轮号」同支验证)
    d2 = json.loads(_v2_orphan_record(engine_rec, "x", old_ms))
    d2.pop("input")
    _plant_row(db, 9004, _engine_kind("ops-health-round"), "running",
               json.dumps(d2, ensure_ascii=False))
    rows = rounds.scan_v2_orphan_rounds(scan_time)
    assert [r["round_id"] for r in rows] == [rid], rows
    row = rows[0]
    assert row["kind"] == "ops-health-round"    # kind 列(pi-durable 1.10.0 schema v3 起存纯文本)
    assert row["status"] in ("pending", "running", "waiting", "completing")  # 在飞态(kill 时点随缘)
    assert 16.9 < row["age_h"] < 17.2
    # 顶层毫秒数原样留痕 = 引擎 parent 行真值(非派生行的 old_ms)
    assert row["started_at"] == str(engine_rec["startedAt"])
    # 库路径可被 OPS_V2_DB 覆盖(resolveDbPath 同套:override 优先)
    db2 = tmp / "elsewhere.sqlite"
    con = _sq.connect(db2)  # 空库要先建引擎形 tasks 表(STRICT 形见 _plant_row docstring)
    con.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, conversation_id INTEGER NOT NULL, "
                "kind TEXT NOT NULL, status TEXT NOT NULL, abort_requested INTEGER NOT NULL, "
                "background INTEGER NOT NULL, record TEXT NOT NULL)")
    con.commit()
    con.close()
    _plant_row(str(db2), 9101, _engine_kind("ops.discover-round"), "waiting",
               _v2_orphan_record(engine_rec, "2026-11-28-0900-discover", old_ms))
    rows = rounds.scan_v2_orphan_rounds(scan_time)  # 未覆盖:仍读 ops 树下的库
    assert [r["round_id"] for r in rows] == [rid]
    monkeypatch.setenv("OPS_V2_DB", db2)
    rows = rounds.scan_v2_orphan_rounds(scan_time)  # 覆盖生效:改读覆盖路径
    assert [r["round_id"] for r in rows] == ["2026-11-28-0900-discover"]
    # 派生行清理(world db 模块级共享,不留残行给后续用例)
    con = _sq.connect(db)
    try:
        con.execute("DELETE FROM tasks WHERE id IN (9001,9002,9003,9004,9005)")
        con.commit()
    finally:
        con.close()


def test_scan_v2_missing_or_broken_db_is_silent_no_orphans(rounds, ops_env, caplog):
    """库不存在/打不开/tasks 表缺席 = 记日志当无孤儿,不炸启动(启动面尽力而为)。"""
    import sqlite3 as _sq
    now = datetime.now(timezone.utc)
    assert rounds.scan_v2_orphan_rounds(now) == []            # 库不存在
    # 库存在但 tasks 表缺席
    (ops_env / "ops").mkdir(parents=True, exist_ok=True)
    con = _sq.connect(ops_env / "ops" / "agent-v2.sqlite")
    con.execute("CREATE TABLE other (x)")
    con.commit()
    con.close()
    assert rounds.scan_v2_orphan_rounds(now) == []
    # 文件存在但非 SQLite 库
    (ops_env / "ops" / "agent-v2.sqlite").write_bytes(b"garbage" * 100)
    assert rounds.scan_v2_orphan_rounds(now) == []


def test_scan_v2_db_path_uri_escaping(rounds, ops_env, monkeypatch):
    """记一笔17:OPS_V2_DB 路径含 ?/# 特殊字符,file: URI 路径段须转义——
    修前 f"file:{path}?mode=ro" 会把路径里的 ? 当 query 起点解析错。"""
    import sqlite3 as _sq
    db = ops_env / "ops" / "we?rd#1.sqlite"
    (ops_env / "ops").mkdir(parents=True, exist_ok=True)
    con = _sq.connect(db)
    con.execute("CREATE TABLE tasks (id TEXT, kind TEXT, status TEXT, record TEXT)")
    started_ms = int(datetime(2026, 11, 28, 18, 0, tzinfo=timezone.utc).timestamp() * 1000)
    rec = json.dumps({"input": {"roundId": "2026-11-28-1800-health"},
                      "startedAt": started_ms})  # 顶层毫秒(TaskRecord 形)
    con.execute("INSERT INTO tasks VALUES (?, ?, ?, ?)",
                ("t1", '"ops-health-round"', "running", rec))
    con.commit()
    con.close()
    monkeypatch.setenv("OPS_V2_DB", str(db))
    rows = rounds.scan_v2_orphan_rounds(datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc))
    assert [r["round_id"] for r in rows] == ["2026-11-28-1800-health"]


def test_scan_v2_readonly_never_writes(rounds, engine_v2_world, monkeypatch):
    """只读纪律(变异④靶):mode=ro URI 打开,库 mtime/字节不变——启动扫描
    对生产库零写(夹具=引擎写的库)。"""
    db = Path(engine_v2_world["db"])
    # 每测数据目录夹具(card4 U1)换了 IP_RADAR_DATA_DIR,这里显式切回世界 tmp
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(engine_v2_world["tmp"]))
    before = db.read_bytes()
    rows = rounds.scan_v2_orphan_rounds(
        datetime.now(timezone.utc) + timedelta(hours=17))
    assert len(rows) == 1
    assert db.read_bytes() == before


def test_scan_v2_filters_subtask_kinds_and_dedupes(rounds, engine_v2_world, monkeypatch):
    """组7(建议改8):只认轮任务种类(子任务如 model-round 不单列);同一轮号
    只出一行;台账类型列跟着种类走(discover 孤儿行入 discover 列)。"""
    tmp, rid, db = engine_v2_world["tmp"], engine_v2_world["rid"], engine_v2_world["db"]
    # 每测数据目录夹具(card4 U1)换了 IP_RADAR_DATA_DIR,这里显式切回世界 tmp
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp))
    engine_rec = _read_engine_record(db)
    scan_time = datetime.now(timezone.utc) + timedelta(hours=17)  # parent 行也推过阈值,真测去重
    monkeypatch.setattr(rounds, "_utcnow", lambda: scan_time)  # recover 面同钟
    old_ms = int((scan_time - timedelta(hours=17)).timestamp() * 1000)
    dup = _v2_orphan_record(engine_rec, rid, old_ms)
    _plant_row(db, 9201, _engine_kind("ops-health-round"), "pending", dup)      # 同轮号同行
    _plant_row(db, 9202, _engine_kind("model-round"), "running", dup)         # 子任务同轮号
    disc = "2026-11-28-0900-discover"
    _plant_row(db, 9203, _engine_kind("ops.discover-round"), "waiting",
               _v2_orphan_record(engine_rec, disc, old_ms))
    rows = rounds.scan_v2_orphan_rounds(scan_time)
    got = {r["round_id"]: r for r in rows}
    assert set(got) == {rid, disc}, rows                       # 子任务不单列、同轮号一行
    assert len(rows) == 2, rows                                # S5(#558 第二轮):条数钉死去重(删 dedup 段必红)
    assert got[rid]["kind"] == "ops-health-round"
    assert got[disc]["kind"] == "ops.discover-round"
    # 台账类型列跟着种类走(recover 面;健康轮=health、发现轮=discover)
    handled = rounds.recover_inflight_rounds()                 # manager=None:只显示+留痕
    v2 = [h for h in handled if h.get("source") == "v2"]
    assert {h["round_id"] for h in v2} == {rid, disc}
    led = (tmp / "ops" / "ledger.md").read_text(encoding="utf-8")
    health_rows = [ln for ln in led.splitlines() if f"v2 孤儿轮 {rid}" in ln]
    disc_rows = [ln for ln in led.splitlines() if f"v2 孤儿轮 {disc}" in ln]
    assert health_rows and all(" | health |" in ln for ln in health_rows), led
    assert disc_rows and all(" | discover |" in ln for ln in disc_rows), led
    assert len(health_rows) == 1, led                          # S5(#558 第二轮):同轮台账只一行(去重面)
    assert "不判死不续跑" in led
    # 派生行清理(world db 模块级共享,不留残行给后续用例)
    import sqlite3 as _sq
    con = _sq.connect(db)
    try:
        con.execute("DELETE FROM tasks WHERE id IN (9201,9202,9203)")
        con.commit()
    finally:
        con.close()


def test_recover_inflight_reports_v2_orphans_display_only(rounds, engine_v2_world, monkeypatch):
    """#558 裁决:孤儿只如实显示——台账留一行(不判死不续跑),一次启动同一
    孤儿只写一行(组7);孤儿轮的 state.json(若同号存在于 v1 面)保持
    in_flight 原样。夹具=引擎写的库(返工组1)。"""
    import json as _json
    tmp, rid = engine_v2_world["tmp"], engine_v2_world["rid"]
    # 每测数据目录夹具(card4 U1)换了 IP_RADAR_DATA_DIR,这里显式切回世界 tmp
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp))
    # 同号 v1 轮也在:孤儿面不得改写它(两轮语义面独立)
    d = tmp / "ops" / "rounds" / rid
    d.mkdir(parents=True, exist_ok=True)
    state = {"schema": 1, "round_id": rid, "type": "health", "status": "in_flight",
             "stage": "TRIAGE", "stages": [], "resume_count": 0,
             "updated_at": datetime.now(timezone.utc).isoformat()}
    (d / "state.json").write_text(_json.dumps(state, ensure_ascii=False) + "\n",
                                  encoding="utf-8")
    before = (d / "state.json").read_text(encoding="utf-8")
    # 引擎 parent 行起跑=现在;假 _utcnow 推过 16h 阈值它才判孤儿(真夹具时间锚)
    monkeypatch.setattr(rounds, "_utcnow",
                        lambda: datetime.now(timezone.utc) + timedelta(hours=17))
    led_path = tmp / "ops" / "ledger.md"
    before_lines = set(led_path.read_text(encoding="utf-8").splitlines()) \
        if led_path.is_file() else set()   # world ops 树模块级共享,前面用例可能已留痕
    handled = rounds.recover_inflight_rounds()   # manager=None
    v2_rows = [h for h in handled if h.get("source") == "v2"]
    assert [r["round_id"] for r in v2_rows] == [rid]
    led = led_path.read_text(encoding="utf-8")
    # 一次启动同一孤儿只写一行(组7):本次启动新增台账行里 rid 恰好一行
    new_rows = [ln for ln in led.splitlines()
                if ln not in before_lines and f"v2 孤儿轮 {rid}" in ln]
    assert len(new_rows) == 1, new_rows
    assert "不判死不续跑" in new_rows[0]
    assert (d / "state.json").read_text(encoding="utf-8") == before  # v1 面未被孤儿面动过


class _FakeManager:
    """轮次线程入口(run_round / ops_lane_guard)的 manager 替身(车道占用/ops_log/收口三面)。"""

    def __init__(self, busy=None):
        self.busy = busy
        self.logs = []
        self.finished = []

    def start_ops_round(self, round_type):
        if self.busy:
            return None, self.busy
        self.task_id = f"t{len(self.finished)}"
        return type("T", (), {"id": self.task_id})(), None

    def ops_log(self, task_id, line):
        self.logs.append((task_id, line))

    def finish_ops_round(self, task_id, state, error=None, error_code=None):
        self.finished.append((task_id, state, error, error_code))


# ── B4. #196 C1:轮次线程兜底(链上异常也落终态+放车道,不停摆源 worker)──


def test_run_round_crash_settles_task_and_frees_lane(
        rounds, ops_env, fake_agent, monkeypatch):
    """C1 兑底(#196):链上未捕获异常(磁盘满 OSError 注入 append_ledger)不得
    撕线程——ops task 落 failed 终态、_ops_active 清空、车道可再占(源 worker
    车道不停摆至容器重启);失败原因照实进 task error,不吞异常信息。"""
    _fake_agent_set(fake_agent[0], "failure")  # 失败信封路径 → spawn_round 内 append_ledger

    def disk_full(*_a, **_k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(rounds._ops_store, "append_ledger", disk_full)
    mgr = _make_manager([])
    task, busy = mgr.start_ops_round("health")
    assert task is not None and busy is None
    t = threading.Thread(target=rounds.run_round,
                         args=(mgr, task, "health", "体检输入"), daemon=True)
    t.start()
    t.join(timeout=15)
    assert not t.is_alive(), "run_round 线程必须收口退出,不得死挂"
    snap = {row["id"]: row for row in mgr.snapshot()["tasks"]}
    assert snap[task.id]["state"] == "failed"
    assert snap[task.id]["error_code"] == "infra"
    assert "No space left on device" in (snap[task.id].get("error") or "")
    assert mgr._ops_active is None, "车道必须释放(_ops_active 清空)"
    again, again_busy = mgr.start_ops_round("health")  # 车道可再占 = 源 worker 不停摆
    assert again is not None and again_busy is None
    mgr.finish_ops_round(again.id, "done")


# ── #411 车道结构化收口:轮体退出未调 finish 时,车道由 guard 兜底释放 ──────


def test_lane_guard_releases_lane_when_body_raises_without_finish(rounds, ops_env):
    """#411 验收:轮体抛异常且无人调 finish_ops_round → 车道仍被释放(任务落
    failed/infra,下一轮可占道)。修复前这一场景在测试中不可表达——车道靠
    6 处 finish 调用点的人肉约定维系,漏调即源 worker 永久停摆(C1 人工兜底)。"""
    mgr = _make_manager([])
    task, busy = mgr.start_ops_round("health")
    assert task is not None and busy is None
    with rounds.ops_lane_guard(mgr, task, "health"):
        raise RuntimeError("round body explodes; nobody calls finish")
    assert mgr._ops_active is None, "车道必须由 guard 结构性释放"
    assert mgr.task_state(task.id) == "failed"
    assert mgr.task_failure_kind(task.id) == "infra"
    again, again_busy = mgr.start_ops_round("health")
    assert again is not None and again_busy is None, "车道泄漏:下一轮无法占道"
    mgr.finish_ops_round(again.id, "done")


def test_lane_guard_releases_lane_when_body_returns_without_finish(rounds, ops_env):
    """#411 同面(无异常版):轮体正常退出但忘了调 finish → guard 兜底收口,
    车道不漏。与上一测合起来覆盖「抛异常不调 finish」「return 不调 finish」
    两条漏收口路径。"""
    mgr = _make_manager([])
    task, busy = mgr.start_ops_round("health")
    assert task is not None and busy is None
    with rounds.ops_lane_guard(mgr, task, "health"):
        pass  # 轮体忘了收口:无异常、无 finish
    assert mgr._ops_active is None, "车道必须由 guard 结构性释放"
    assert mgr.task_state(task.id) == "failed"
    assert mgr.task_failure_kind(task.id) == "infra"
    again, again_busy = mgr.start_ops_round("health")
    assert again is not None and again_busy is None, "车道泄漏:下一轮无法占道"
    mgr.finish_ops_round(again.id, "done")


def test_lane_guard_body_finish_still_wins(rounds, ops_env, monkeypatch):
    """#411 guard 不越权:轮体自己调过 finish(成功/失败/取消任一)→ guard
    退出时零追加(不二次 finish、不改终态、不发多余事件)。"""
    mgr = _make_manager([])
    task, _ = mgr.start_ops_round("health")
    finishes = []
    orig = mgr.finish_ops_round

    def _counting(*a, **k):
        finishes.append(a)
        return orig(*a, **k)

    monkeypatch.setattr(mgr, "finish_ops_round", _counting)
    with rounds.ops_lane_guard(mgr, task, "health"):
        mgr.finish_ops_round(task.id, "done")
    assert finishes == [(task.id, "done")], \
        f"guard 不得在轮体已收口后追加 finish: {finishes}"
    assert mgr.task_state(task.id) == "done", "guard 越权改写了轮体的终态"


# ── #139 挂账①:轮次内存峰值(cgroup 读数三态 + run_round 收口面台账行)──


def test_read_memory_peak_cgroup_v2(rounds, tmp_path, monkeypatch):
    """cgroup v2 可读:memory.peak(P5 容器内即容器峰值高水位)。"""
    v2 = tmp_path / "cgroup2" / "memory.peak"
    v2.parent.mkdir()
    v2.write_text("838860800\n", encoding="utf-8")
    monkeypatch.setattr(rounds, "_CGROUP_V2_PEAK", v2)
    monkeypatch.setattr(rounds, "_CGROUP_V1_PEAK", tmp_path / "cgroup1" / "nope")
    assert rounds.read_memory_peak() == 838860800


def test_read_memory_peak_cgroup_v1_fallback(rounds, tmp_path, monkeypatch):
    """v2 不可读 → 回退 cgroup v1 memory.max_usage_in_bytes(旧内核容器)。"""
    v1 = tmp_path / "cgroup1" / "memory" / "memory.max_usage_in_bytes"
    v1.parent.mkdir(parents=True)
    v1.write_text("1048576\n", encoding="utf-8")
    monkeypatch.setattr(rounds, "_CGROUP_V2_PEAK", tmp_path / "cgroup2" / "nope")
    monkeypatch.setattr(rounds, "_CGROUP_V1_PEAK", v1)
    assert rounds.read_memory_peak() == 1048576


def test_read_memory_peak_absent_returns_none(rounds, tmp_path, monkeypatch):
    """两代路径皆不可读(开发机裸机无 cgroup/无权限)→ None 不抛:
    缺读数≠零用量,绝不虚构(测量建言/宁少算)。"""
    monkeypatch.setattr(rounds, "_CGROUP_V2_PEAK", tmp_path / "cgroup2" / "nope")
    monkeypatch.setattr(rounds, "_CGROUP_V1_PEAK", tmp_path / "cgroup1" / "nope")
    assert rounds.read_memory_peak() is None


def _fake_cgroup(rounds, tmp_path, monkeypatch, v2_bytes=None, v1_bytes=None):
    """假 cgroup 树落 tmp_path + monkeypatch 模块路径常量;v2_bytes/v1_bytes
    均缺省 = 两代皆不可读(None 态)。"""
    v2 = tmp_path / "cgroup2" / "memory.peak"
    v1 = tmp_path / "cgroup1" / "memory" / "memory.max_usage_in_bytes"
    if v2_bytes is not None:
        v2.parent.mkdir(parents=True, exist_ok=True)
        v2.write_text(f"{v2_bytes}\n", encoding="utf-8")
    if v1_bytes is not None:
        v1.parent.mkdir(parents=True, exist_ok=True)
        v1.write_text(f"{v1_bytes}\n", encoding="utf-8")
    monkeypatch.setattr(rounds, "_CGROUP_V2_PEAK", v2)
    monkeypatch.setattr(rounds, "_CGROUP_V1_PEAK", v1)
    return v2


def _run_round_to_finish(rounds, mgr, round_type="health", input_text="体检输入"):
    """拉起 run_round 线程并等待收口退出(#139 测试面;复用 C1 崩溃测试同型)。"""
    task, busy = mgr.start_ops_round(round_type)
    assert task is not None and busy is None
    t = threading.Thread(target=rounds.run_round,
                         args=(mgr, task, round_type, input_text), daemon=True)
    t.start()
    t.join(timeout=15)
    assert not t.is_alive(), "run_round 线程必须收口退出,不得死挂"
    return task


def test_run_round_writes_memory_peak_row_success(
        rounds, ops_env, fake_agent, monkeypatch):
    """#139 挂账①:成功轮收口面写内存峰值独立行(memory_peak_bytes=终值;
    轮内未破高水位时标注上界语义,不把容器历史峰值虚构或轮内峰值)。"""
    _fake_cgroup(rounds, ops_env, monkeypatch, v2_bytes=838860800)
    mgr = _make_manager([])
    task = _run_round_to_finish(rounds, mgr)
    snap = {row["id"]: row for row in mgr.snapshot()["tasks"]}
    assert snap[task.id]["state"] == "done"
    led = _ledger_text(ops_env)
    assert "memory_peak_bytes=838860800" in led, led
    # 独立行:既有 5 列形状零改动(轮次=health,model/用量=—);加列=改 T4 冻结表头
    assert any(" | health | — | — | memory_peak_bytes=" in ln
               for ln in led.splitlines()), led
    assert "(=轮始基线" in led  # 静态假文件:终值=基线,标注上界语义


def test_run_round_memory_peak_growth_attributed(
        rounds, ops_env, fake_agent, monkeypatch):
    """终值>基线(假 agent 轮中抬写假 memory.peak)→ 轮内破高:行记轮内真实
    峰值且无上界标注;时序钉死——终值读在 spawn 收口之后(子进程写完才读)。"""
    v2 = _fake_cgroup(rounds, ops_env, monkeypatch, v2_bytes=100)
    cfg_path = fake_agent[0].parent / "fake-agent-cfg.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["mem_bump"] = [str(v2), 200]
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    mgr = _make_manager([])
    task = _run_round_to_finish(rounds, mgr)
    snap = {row["id"]: row for row in mgr.snapshot()["tasks"]}
    assert snap[task.id]["state"] == "done"
    led = _ledger_text(ops_env)
    assert "memory_peak_bytes=200" in led, led
    assert "(=轮始基线" not in led  # 破高:无上界标注


def test_run_round_writes_memory_peak_row_on_failure(
        rounds, ops_env, fake_agent, monkeypatch):
    """失败信封轮(fail 轮):spawn error 行与内存峰值行同落台账——收口面
    finally 不挑结果(轮次失败≠工件灭失,规格 §3;峰值面同理)。"""
    _fake_cgroup(rounds, ops_env, monkeypatch, v2_bytes=838860800)
    _fake_agent_set(fake_agent[0], "failure")
    mgr = _make_manager([])
    task = _run_round_to_finish(rounds, mgr)
    snap = {row["id"]: row for row in mgr.snapshot()["tasks"]}
    assert snap[task.id]["state"] == "failed"
    assert snap[task.id]["error_code"] == "closure_check"
    led = _ledger_text(ops_env)
    assert "closure_check" in led and "memory_peak_bytes=838860800" in led, led


def test_run_round_writes_memory_peak_row_on_crash_settle(
        rounds, ops_env, fake_agent, monkeypatch):
    """兜底路径(C1 #196 异常兑底):_settle_crash 台账行 + finally 内存峰值行
    都在;线程照旧收口退出(内存行写失败也不得反向撕线程,同 C1 判例)。"""
    _fake_cgroup(rounds, ops_env, monkeypatch, v2_bytes=838860800)

    def boom(*_a, **_k):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(rounds, "spawn_round", boom)
    mgr = _make_manager([])
    task = _run_round_to_finish(rounds, mgr)
    snap = {row["id"]: row for row in mgr.snapshot()["tasks"]}
    assert snap[task.id]["state"] == "failed"
    assert snap[task.id]["error_code"] == "infra"
    led = _ledger_text(ops_env)
    assert "spawn error_code=infra" in led, led
    assert "memory_peak_bytes=838860800" in led, led


def test_run_round_no_memory_row_when_cgroup_unreadable(
        rounds, ops_env, fake_agent, monkeypatch):
    """两代 cgroup 皆缺(开发机裸机)→ 成功轮零内存行:缺读数不虚构(None
    不落行;台账不添「peak=0」式伪证)。"""
    _fake_cgroup(rounds, ops_env, monkeypatch)  # 两代皆缺
    mgr = _make_manager([])
    task = _run_round_to_finish(rounds, mgr)
    snap = {row["id"]: row for row in mgr.snapshot()["tasks"]}
    assert snap[task.id]["state"] == "done"
    assert "memory_peak_bytes" not in _ledger_text(ops_env)


# ── A. argv 契约(纯函数;真 node 命令形状)──────────────────────────────────


def test_default_agent_argv_shape(rounds):
    """缺省命令(#558 切桥):health=薄壳链 run-health、discover=薄壳链 run-discover;
    尾形 = 轮号一位(桥生成 <UTC 分钟戳>-<轮型>,与 cron date -u 同钟同形;
    input 位退役),围栏参数钉在拉起层(裁⑥)。"""
    rid = rounds.new_round_id("health", datetime(2026, 11, 29, 10, 30, tzinfo=timezone.utc))
    assert rid == "2026-11-29-1030-health"
    argv = rounds._agent_argv("health", rid)
    assert argv == DEFAULT_HEALTH_CMD + [rid]


def test_new_round_id_matches_cron_clock(rounds):
    """轮号形状/时钟律(#558):与 cron `date -u +%Y-%m-%d-%H%M` 同钟同形——
    UTC 分钟戳 + 轮型后缀,过 v2 启动器的形状律正则。"""
    for rtype in ("health", "discover"):
        rid = rounds.new_round_id(rtype)
        assert re.fullmatch(rf"\d{{4}}-\d{{2}}-\d{{2}}-\d{{4}}-{rtype}", rid), rid
        now = datetime.now(timezone.utc)
        assert rounds.new_round_id(rtype, now) == now.strftime("%Y-%m-%d-%H%M") + f"-{rtype}"


def test_discover_argv_appends_model_from_config(rounds, ops_env, monkeypatch):
    """发现轮 --model(#558 补充二:与 cron exec 行对齐):agent-config
    model_discover 现读追加;未配置 = 缺位(交引擎用法错 exit 2,桥不另设闸);
    健康轮不加 --model(cron 同款:real 面缺省 resolve);env 覆盖(测试缝)下
    不追加——命令体被整槽接管,shim 自带旗标。"""
    rid = rounds.new_round_id("discover")
    assert rounds._agent_argv("discover", rid) == DEFAULT_DISCOVER_CMD + [rid]  # 未配置:缺位
    _plant_agent_config(ops_env, {"model_discover": "zai-coding-cn/glm-5.4"})
    assert rounds._agent_argv("discover", rid) == DEFAULT_DISCOVER_CMD + [
        rid, "--model", "zai-coding-cn/glm-5.4"]
    assert "--model" not in rounds._agent_argv("health", rounds.new_round_id("health"))
    monkeypatch.setenv("IP_RADAR_OPS_AGENT_CMD", "python fake.py")
    assert rounds._agent_argv("discover", rid) == ["python", "fake.py", rid]


def test_agent_cmd_env_override_split(rounds, monkeypatch, tmp_path):
    """IP_RADAR_OPS_AGENT_CMD 覆盖(测试/P5 部署形态 seam):shlex 切分;
    尾部 = 轮号一位(#558 修约)。"""
    monkeypatch.setenv("IP_RADAR_OPS_AGENT_CMD", f"{sys.executable} {tmp_path / 'a.py'}")
    argv = rounds._agent_argv("discover", "2026-11-29-1030-discover")
    assert argv[:2] == [sys.executable, str(tmp_path / "a.py")]
    assert argv[2:] == ["2026-11-29-1030-discover"]


# ── B. spawn 层(假 agent;围栏/env/信封/台账/取消)──────────────────────────


def test_spawn_env_injects_ops_tree_and_fences(rounds, ops_env, fake_agent):
    """env 注入:ops 树三名(DOCS_ROOT/PRECEDENTS_DIR/LEDGER_FILE 指向
    $IP_RADAR_DATA_DIR/ops 树,裁④)+ 求值 CLI(OPS_EVAL_PY/OPS_DATA_DIR)+
    zai key(裁⑤ env-only)+ OPS_PROBE_MAX_KEYS 围栏透传(裁①闸二)。"""
    rounds.spawn_round("health", "输入")
    dump = _read_dump(fake_agent[1])
    root = ops_env / "ops"
    assert dump["env"]["DOCS_ROOT"] == str(ops_env)
    assert dump["env"]["PRECEDENTS_DIR"] == str(root / "precedents")
    assert dump["env"]["LEDGER_FILE"] == str(root / "ledger.md")
    assert dump["env"]["OPS_EVAL_PY"] == sys.executable
    assert Path(dump["env"]["OPS_DATA_DIR"]).is_absolute()
    assert dump["env"]["ZAI_CODING_CN_API_KEY"] == "zai-secret-key-1234"
    assert dump["env"]["OPS_PROBE_MAX_KEYS"] == "424242"
    # argv 尾部 = 轮号一位(命令体被覆盖,参数面不变;#558 修约)
    assert len(dump["argv"]) == 1 and dump["argv"][-1].endswith("-health"), dump["argv"]


# C4(#196)spawn env 白名单面(独立真源硬编码,不从被测模块导入——防套套逻辑):
# 契约单源 = ops/pipeline-core/spawn-contract.mjs SPAWN_CONTRACT_ENV(#559 票 B
# 改指,票 A 搬家后唯一详述点;跨语言对拍 = test_spawn_contract.py)
# (OPS_*/PI_* 前缀 + 精确名)+ 运行必需(PATH/HOME/TMPDIR/IP_RADAR_DATA_DIR)。
# IP_RADAR_ALERT_URLS 是 #184 finding webhook 出口契约员(与 backend _alerts.push
# 双消费面),保留透传。IP_RADAR_SAME_START_AUDIT = #479 乙审计开关(#559 票 B
# 主会话裁甲:桥白名单补列,对齐契约表已声明 consumer)。
# LANG = _round_env 桥注入面(2026-10-26 判例:C4 白名单剔 LANG→子进程 bash 退
# C locale,%q 给 CJK 包 ANSI-C 字面量→rg rc=2 健康轮 SYNTH 全灭;继承操作员值
# 缺省 C.UTF-8,DOCS_ROOT 族同型)。
SPAWN_ENV_EXACT = {"PATH", "HOME", "TMPDIR", "GH_TOKEN",
                   "IP_RADAR_DATA_DIR", "IP_RADAR_ALERT_URLS",
                   "ZAI_CODING_CN_API_KEY", "JINA_API_KEY",
                   "DOCS_ROOT", "PRECEDENTS_DIR", "LEDGER_FILE",
                   "IP_RADAR_SAME_START_AUDIT", "LANG"}


def test_spawn_env_allowlist_excludes_secrets(
        rounds, ops_env, fake_agent, monkeypatch):
    """C4(#196):子进程 env = 显式白名单(契约面),全量继承废止——仓外密钥
    (ADMIN_PASSWORD/JWT_SECRET 等)绝不透传子进程(least-privilege)。"""
    monkeypatch.setenv("ADMIN_PASSWORD", "boot-admin-pass-xyz")
    monkeypatch.setenv("JWT_SECRET", "boot-jwt-secret-xyz")
    monkeypatch.setenv("SOME_RANDOM_SECRET", "not-in-contract")
    rounds.spawn_round("health", "输入")
    env = _read_dump(fake_agent[1])["env"]
    for k in ("ADMIN_PASSWORD", "JWT_SECRET", "SOME_RANDOM_SECRET"):
        assert k not in env, f"契约外 env {k} 透传子进程"
    assert env["DOCS_ROOT"] == str(ops_env)              # 桥注入面在场
    assert env["ZAI_CODING_CN_API_KEY"] == "zai-secret-key-1234"


def test_spawn_env_exactly_contract_face(
        rounds, ops_env, fake_agent, monkeypatch):
    """C4(#196):子进程 env 键集恰为白名单面(前缀 OPS_/PI_ + 精确名集),
    契约外一概不透传;契约员 GH_TOKEN 保留(gh CLI 自读;web_read 的 GitHub 直读也读);正向透传:
    IP_RADAR_SAME_START_AUDIT 设 1 时原值过桥(#559 票 B 裁甲)。"""
    monkeypatch.setenv("GH_TOKEN", "gh-contract-token-1")
    monkeypatch.setenv("IP_RADAR_SAME_START_AUDIT", "1")
    rounds.spawn_round("health", "输入")
    env = _read_dump(fake_agent[1])["env"]
    env.pop("LC_CTYPE", None)  # python 假 agent PEP 538 locale 强注(C.UTF-8)非桥透传面;真实 node agent 无此注入
    assert env["GH_TOKEN"] == "gh-contract-token-1"      # 契约员透传
    assert env["IP_RADAR_SAME_START_AUDIT"] == "1"      # 裁甲白名单正向透传
    extra = [k for k in env if k not in SPAWN_ENV_EXACT
             and not (k.startswith("OPS_") or k.startswith("PI_"))]
    assert extra == [], f"白名单外 env 透传子进程: {extra}"


def test_round_env_injects_gh_token_from_tool_keys(
        rounds, ops_env, fake_agent, monkeypatch):
    """#958 设置页 GitHub token:tool_keys.github 配置 → env GH_TOKEN 注入(spawn
    桥 = _spawn_env 白名单透传叠 _round_env 桥注入,配置优先于 env,同 jina 律);
    未配置 = os.environ 的 GH_TOKEN 经 C4 白名单精确名透传兜底(容器 env 链不变)。"""
    monkeypatch.setenv("GH_TOKEN", "gh-env-fallback")
    assert rounds._spawn_env()["GH_TOKEN"] == "gh-env-fallback"  # 未配置:env 兜底
    _plant_agent_config(ops_env, {"tool_keys": {"github": "ghp-config-9999"}})
    assert rounds._spawn_env()["GH_TOKEN"] == "ghp-config-9999"  # 配置赢
    rounds.spawn_round("health", "输入")
    assert _read_dump(fake_agent[1])["env"]["GH_TOKEN"] == "ghp-config-9999"  # 真达子进程


def test_round_env_lang_locale_determinism(rounds, ops_env, monkeypatch):
    """2026-10-26 判例:C4 白名单剔 LANG→子进程 bash 退 C locale,%q 给 CJK 检索词
    包 ANSI-C 字面量→rg 反向引用 rc=2(线上 10-25-1900 起健康轮 SYNTH 全灭)——
    桥注入 LANG 钉 bash 面 locale 确定性:os.environ 无 LANG 缺省 C.UTF-8,
    有值继承操作员原值。"""
    monkeypatch.delenv("LANG", raising=False)
    assert rounds._round_env()["LANG"] == "C.UTF-8"
    monkeypatch.setenv("LANG", "zh_CN.UTF-8")
    assert rounds._round_env()["LANG"] == "zh_CN.UTF-8"


def test_round_env_secret_files_0600(rounds, ops_env, fake_agent):
    """C4 附带(#196):物化密钥件(auth.json/web-search.json)权限 0600——
    mkstemp 面已隐式满足,显式钉住契约防实现漂移(arch 评审 C4 附带项)。"""
    _plant_agent_config(ops_env, {"api_keys": {"zai-coding-cn": "sk-zai-1"},
                                  "tool_keys": {"jina": "jina-key-1"}})
    rounds.spawn_round("health", "输入")
    for name in ("auth.json", "web-search.json"):
        mode = (ops_env / "ops" / name).stat().st_mode & 0o777
        assert mode == 0o600, f"{name} 权限 {oct(mode)} ≠ 0600"


def test_spawn_success_envelope_roundtrip(rounds, ops_env, fake_agent):
    """成功信封逐字段透传;桥不追加台账行(agent 侧 lib.sh 自记,双记=回声);
    树形状初始化幂等建头(裁④),但零数据行。"""
    result = rounds.spawn_round("health", "输入")
    assert result["ok"] is True
    assert result["round"] == "health"
    assert result["usage"] == {"input": 10, "output": 5, "totalTokens": 15, "cost": 0.001}
    ledger = _ledger_text(ops_env)
    assert not any(ln.startswith("| 2") for ln in ledger.splitlines()), \
        ledger  # 桥零追加(表头可有可无,数据行必无)


def test_spawn_failure_envelope_ledger_keeps_pkg(rounds, ops_env, fake_agent):
    """失败信封:code/pkg 落台账(轮次失败≠工件灭失,规格 §3);包文件原样在盘。"""
    pkg = ops_env / "ops" / "packages" / "2026-10-20-health-fake.md"
    pkg.parent.mkdir(parents=True, exist_ok=True)
    _fake_agent_set(fake_agent[0], "failure", pkg=pkg)
    result = rounds.spawn_round("health", "输入")
    assert result["ok"] is False
    assert result["error"]["code"] == FAILURE_CODES_SAMPLE
    assert result["pkg"] == str(pkg)
    assert pkg.read_text(encoding="utf-8") == "# fake pkg"  # 不灭失
    ledger = _ledger_text(ops_env)
    assert "closure_check" in ledger, "失败信封 code 必须落台账"
    assert str(pkg) in ledger, "失败信封 pkg 必须落台账"


def test_spawn_usage_error_exit2_maps_infra(rounds, ops_env, fake_agent):
    """exit 2 = 用法错(纯 stderr 无 JSON,契约面)→ 桥侧 infra 兜底 + 台账。"""
    _fake_agent_set(fake_agent[0], "usage")
    result = rounds.spawn_round("health", "输入")
    assert result["ok"] is False
    assert result["error"]["code"] == "infra"
    assert "closure_check" not in _ledger_text(ops_env)
    assert "infra" in _ledger_text(ops_env)


def test_spawn_garbage_stdout_maps_infra(rounds, ops_env, fake_agent):
    """rc=1 但 stdout 非 JSON → infra 兜底信封 + 台账(不静默丢弃)。"""
    _fake_agent_set(fake_agent[0], "garbage")
    result = rounds.spawn_round("health", "输入")
    assert result["ok"] is False
    assert result["error"]["code"] == "infra"
    assert "infra" in _ledger_text(ops_env)


def test_spawn_multiline_stdout_is_contract_violation(rounds, ops_env, fake_agent):
    """stdout 必须单行 JSON(GLOSSARY「轮次信封」):多行 = 契约违背 → infra。"""
    _fake_agent_set(fake_agent[0], "multiline")
    result = rounds.spawn_round("health", "输入")
    assert result["ok"] is False
    assert result["error"]["code"] == "infra"


def test_spawn_streams_stderr_to_on_log(rounds, ops_env, fake_agent):
    """stderr 进度行逐行透传回调(→ 任务链 SSE;[turn]/[tool] 行是契约面)。"""
    logs = []
    result = rounds.spawn_round("health", "输入", on_log=logs.append)
    assert result["ok"] is True
    assert logs == ["[turn 1] fake progress"]


def test_spawn_cancelled_token_terminates_child(rounds, ops_env, fake_agent):
    """admin 取消(经任务链 cancel 路由的 CancelToken)→ 子进程终止、cancelled 面
    + 台账行(九裁决 9:取消的轮次也可能已花真钱,必须留痕)。"""
    from ipdb._sources._download import CancelToken
    pid_out = fake_agent[1].parent / "child-pid.txt"
    _fake_agent_set(fake_agent[0], "sleep", pid_out=str(pid_out))
    token = CancelToken()
    token.cancel()
    t0 = time.monotonic()
    result = rounds.spawn_round("health", "输入", cancel_token=token)
    assert result.get("cancelled") is True
    # #1705:「真被终止」改事件驱动验证(原则同 #1680 对 rebuild-log 钉测的
    # 修法,不靠 wall-clock 上限碰运气):子进程活着必然在起跑瞬间落 pid,
    # 等 pid 文件出现再验进程已死——组杀缺失时子进程活到 30s sleep 结束,
    # 此处必红。pid 文件 10s 内缺席 = 子进程没活到写 pid 那行就被终止,
    # 同样证明取消生效(杀在写 pid 之前是合法时序,不算验证面落空)。
    if _wait(pid_out.exists, timeout=5):
        child_pid = int(pid_out.read_text(encoding="utf-8").strip())
        assert not _pid_alive(child_pid), \
            f"子进程 {child_pid} 未被取消终止"
    else:
        # pid 文件没出现分不清「起跑慢」还是「写 pid 前就被终止」——退回原来的
        # wall-clock 兜底:没被终止的子进程会陪跑满 30s sleep,这里必红。
        assert time.monotonic() - t0 < 20, "子进程陪跑满 30s sleep = 没被取消终止"
    led = _ledger_text(ops_env)
    assert "取消" in led
    # S3(#558 第二轮):起跑前取消=轮尚未落库 → abort 步 rc 17=良性「无可中止
    # 任务」,不得记「落库失败」(部署核对 grep 面);node 供给缺位时 abort 步
    # 起不来 = OSError 另一句(照实,同样不该含「落库失败」)。
    # #1705 补中间态:#1705 红因(实发见 docs 2026-12-12/12-20 两份工作日志)
    # = node 在而 ops/node_modules 缺(worktree 未 prep、CI backend job 不装
    # ops 依赖):abort 步真跑起来、以 ERR_MODULE_NOT_FOUND rc=1 退出,台账记
    # 「abort 步 rc=…」——旧断言只认两头,该情形 30/30 恒红。
    if _engine_supply_ok():
        assert "无可中止任务(轮尚未落库)" in led, led
    elif shutil.which("node") is not None:
        assert "abort 步 rc=" in led, led
    else:
        assert "abort 步失败" in led, led
    assert "落库失败" not in led, led


@pytest.mark.skipif(not sys.platform.startswith("linux"),
                    reason="组杀断言面走 /proc/<pid>/stat 状态位(非 Linux 无此面,记一笔 20)")
def test_spawn_cancelled_kills_whole_process_group(rounds, ops_env, fake_agent):
    """#558 补充一②/③:取消必须整组杀——v2 缺省链代理→flock→引擎三层同组
    且同继承管道,只 terminate 直接子进程会留下孙进程照跑、锁不释。假 agent
    再生孙进程(sleep-tree),取消后断言父与孙都死。"""
    from ipdb._sources._download import CancelToken
    grand_out = fake_agent[1].parent / "grand-pid.txt"
    _fake_agent_set(fake_agent[0], "sleep-tree",
                    grand_out=str(grand_out))
    token = CancelToken()
    box = {}

    def _run():
        box["result"] = rounds.spawn_round("health", "输入", cancel_token=token)

    th = threading.Thread(target=_run, daemon=True)
    th.start()
    # 等孙进程出生再取消(先取消会在孙 Popen 前整组收掉,验证面落空)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not grand_out.exists():
        time.sleep(0.05)
    assert grand_out.exists(), "假 agent 未能在 10s 内生成孙进程"
    grand_pid = int(grand_out.read_text(encoding="utf-8").strip())

    assert _pid_alive(grand_pid), "孙进程出生即死(验证面失效,不测组杀)"
    token.cancel()
    # 组杀正确 → 管道全体写端随孙死而关闭,桥秒级返回;只杀直接子进程 →
    # 孙活着撑住管道,spawn_round 阻塞到孙自然睡醒(~30s)——两者在此分化
    t0 = time.monotonic()
    th.join(timeout=8)
    assert "result" in box, "取消后 8s 桥未返回(孙活着撑住管道 = 组杀缺失)"
    assert time.monotonic() - t0 < 8
    result = box["result"]
    assert result.get("cancelled") is True
    assert _wait(lambda: not _pid_alive(grand_pid)), f"孙进程 {grand_pid} 未被组杀带走"
    assert not _pid_alive(grand_pid)


def test_spawn_db_locked_exit16_maps_db_locked(rounds, ops_env, fake_agent):
    """#558 补充一①:退出码 16 = 库锁冲突(锁被另一引擎进程持有)——
    stdout 零信封、stderr 一句话,桥单独认 16 返回 db_locked 信封(不记 infra),
    台账留一行拒跑事实。"""
    _fake_agent_set(fake_agent[0], "db_locked")
    result = rounds.spawn_round("health", "输入")
    assert result["ok"] is False
    assert result["error"]["code"] == "db_locked"
    assert result["round"] == "health"
    assert "库锁" in result["error"]["message"]
    assert "db_locked" in _ledger_text(ops_env)
    assert "infra" not in result["error"]["code"]


def test_spawn_rc16_without_db_lock_marker_maps_infra(rounds, ops_env, fake_agent):
    """组6(建议改7):rc=16+stdout 无信封但 stderr 无 [v2-db-lock] 前缀 =
    来路不明的 16,按契约违背记 infra(前缀判据变异面同源:引擎链拒跑恒带
    前缀,db-lock.mjs 拒跑出口)。"""
    _fake_agent_set(fake_agent[0], "db_locked", no_lock_mark=True)
    result = rounds.spawn_round("health")
    assert result["ok"] is False
    assert result["error"]["code"] == "infra"
    assert "infra" in _ledger_text(ops_env)


def test_spawn_round_input_text_defaults_empty(rounds):
    """记一笔18:spawn_round 的 input_text 缺省空串(接口形状面;调用方不再
    必填占位)。"""
    import inspect
    assert inspect.signature(rounds.spawn_round).parameters["input_text"].default == ""


# ── #558 返工组3:取消必须真的取消(中止标记;评审记一笔 12)────────────────
# faux 面薄壳 shim(IP_RADAR_OPS_AGENT_CMD 测试缝):桥缺省命令整链
# lock-proxy → flock → run-health(cron exec 行同路);faux 零网络零花费。
# CLOSE 的 verify_cited_precedents 找不到判例夹具会判轮失败——本测不消费第二轮
# 的信封成败,只消费它开库续跑面留下的中止痕迹,故不播种判例树。
FAUX_HEALTH_SHIM = """#!/usr/bin/env bash
exec node --max-old-space-size=256 ops/agent-v2/lock-proxy.mjs ops/agent-v2/run-health.mjs "$1" --fixtures ops/pipeline-core/fixtures/pipeline --from-phase TRIAGE
"""
# --from-phase TRIAGE(#558 第二轮 M1):缺省从 PROBE 起跑=对每条订阅源真发
# curl(lib.sh 探测面);--fixtures 只短路模型步与发现轮 SCAN/MEASURE,挡不住
# 它;CI backend_toplevel 装 node+ops 依赖不跳过 → 每个 PR 都真联网(steps.mjs
# 「零网络红线 PROBE 的真探测/矩阵面不可入测试」同律)。


def _engine_group_pid() -> int | None:
    """cmdline 含 lock-proxy.mjs 的进程 = 桥拉起的薄壳链(spawn_round
    start_new_session:任一链成员取组号即整组)。无 = None。"""
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            cmd = (p / "cmdline").read_bytes().decode("utf-8", "replace")
        except OSError:
            continue
        if "lock-proxy.mjs" in cmd:
            return int(p.name)
    return None


def _db_record_of(db_path: Path, round_id: str) -> dict | None:
    """只读查引擎库:该轮号的任务 record(取消/中止断言面;json_extract 不依赖,
    LIKE 子串同生产 _round_id_taken 口径)。"""
    import sqlite3 as _sq
    if not db_path.is_file():
        return None
    con = _sq.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        row = con.execute("SELECT record FROM tasks WHERE record LIKE ? LIMIT 1",
                          (f'%"roundId":"{round_id}"%',)).fetchone()
    finally:
        con.close()
    return json.loads(row[0]) if row else None


def test_cancel_marks_round_aborted_and_next_engine_does_not_resume(
        rounds, ops_env, monkeypatch):
    """组3(主会话令「取消必须真的取消」;夹具=引擎自己写的库):取消一轮 faux
    健康轮(真引擎链)→ 桥锁下跑 abort-round.mjs 标中止(pi-durable abortTask)
    → 再开一次引擎(第二轮 faux 轮)→ 该轮没有被续跑:任务终态 aborted、
    rounds/<轮号>/state.json 镜像 aborted。变异②靶:abort 步拿掉 → 第二轮开库
    把 killed 轮改回 pending 续跑完,镜像 completed,红。"""
    if not _engine_supply_ok():
        pytest.skip("供给面缺位:node/flock/bash 或 ops/node_modules(worktree 用 "
                    "scripts/worktree-prep.sh 拷齐)")
    # M1 顺带(评审:与 engine_v2_world 一致):运营者 shell 的 OPS_*/PI_*/出口
    # 凭证不进引擎链(hermetic;spawn env 白名单按前缀放行,开发机上有什么
    # 就传什么,两边夹具口径应一致)。
    for name in list(os.environ):
        if name.startswith(("OPS_", "PI_")) or name in (
                "ZAI_CODING_CN_API_KEY", "JINA_API_KEY", "GH_TOKEN",
                "IP_RADAR_ALERT_URLS"):
            monkeypatch.delenv(name)
    shim = ops_env / "faux-health.sh"
    shim.write_text(FAUX_HEALTH_SHIM, encoding="utf-8")
    shim.chmod(0o755)
    monkeypatch.setenv("IP_RADAR_OPS_AGENT_CMD", f"bash {shim}")
    # M1(#558 第二轮):轮号钉死(桥内生成缝 new_round_id 逐次出列),第一轮的
    # rounds/<轮号>/ 前置工件起跑前种好——TRIAGE 起步必件(01-/02-,形状与
    # health-e2e.test.mjs 真用面逐字段同款)。缺件时
    # TRIAGE 模型面秒败(faux 罐装回合耗尽「No more faux responses queued」→
    # submission unanswered),引擎在取消落地前就自己终态,取消/中止链路根本
    # 走不到。第二轮不种:本测不消费第二轮信封成败(中止相位照跑,镜像断言
    # 照钉),health-e2e 同口径。
    rids = iter(["2026-11-29-1200-health", "2026-11-29-1201-health"])
    monkeypatch.setattr(rounds, "new_round_id", lambda _rt, _now=None: next(rids))
    rid0 = "2026-11-29-1200-health"
    cins = "https://cinsscore.com/list/ci-badguys.txt"
    bdef = "https://binarydefense.com/banlist.txt"
    d = ops_env / "ops" / "rounds" / rid0
    d.mkdir(parents=True)
    (d / "01-probe-summary.json").write_text(json.dumps({
        "ok": True, "round_id": rid0, "urls_n": 3, "attempted_n": 3,
        "buckets": {"fresh": 0, "frozen": 3, "unreachable": 0,
                    "token_required": 0, "no_lm": 0},
        "flags": [
            {"signal_id": cins, "url": cins, "bucket": "frozen",
             "source": "cinsscore", "age_days": 220, "last_modified": "canned-220d"},
            {"signal_id": bdef, "url": bdef, "bucket": "frozen",
             "source": "binarydefense", "age_days": 210, "last_modified": "canned-210d"},
            {"signal_id": "https://lists.dshield.org/block.txt",
             "url": "https://lists.dshield.org/block.txt", "bucket": "frozen",
             "source": "dshield", "age_days": 200, "last_modified": "canned-200d"},
        ],
        "matrix": {"ok": True, "exit_code": 0, "violation_n": 0}},
        ensure_ascii=False), encoding="utf-8")
    (d / "02-verify-survivors.json").write_text(json.dumps({
        "survivors": [
            {"signal_id": cins, "source": "cinsscore", "bucket": "frozen",
             "age_days": 220, "url": cins},
            {"signal_id": bdef, "source": "binarydefense", "bucket": "frozen",
             "age_days": 210, "url": bdef},
        ],
        "known_noise_digest": [{"id": "R1", "action": "suppress",
                                "match": {"bucket": "frozen",
                                          "url_shape": "*dshield.org*"},
                                "note": "fixture", "review_at": "2027-01-24"}],
        "rules_version": 1, "in_flight_n": 0}, ensure_ascii=False),
        encoding="utf-8")
    (d / "02-verify-suppressed.json").write_text(json.dumps({
        "suppressed": [{"signal_id": "https://lists.dshield.org/block.txt",
                        "source": "dshield", "bucket": "frozen", "rule_id": "R1"}],
        "rules_version": 1}, ensure_ascii=False), encoding="utf-8")
    # 判例/规则库同款(health-e2e seedWorld 逐字;让全链能走远——链越长,
    # 认领后到引擎自己终态的窗越宽,SIGSTOP 冻结越稳):
    prec = ops_env / "ops" / "precedents"
    prec.mkdir(parents=True, exist_ok=True)
    (prec / "2026-06-01-golden-aggregator.md").write_text(
        "---\nid: 2026-06-01-golden-aggregator\ndate: 2026-06-01\n"
        "subject: fixture — 聚合器候选必须实测排他率\ncontext: >\n"
        "  聚合器形状候选,上游映射推断重叠不可信。\nhuman_ruling: >\n"
        "  实测排他率 50.0%,推翻 REJECT,立项。\nreward:\n  hard_gates:\n"
        "    exclusive_rate: \"50.0%\"\n  ruling_agreement: overruled\n---\n\n"
        "正文检索词:聚合器 排他率 回声 冻结 违例。\n", encoding="utf-8")
    (prec / "_schema.md").write_text("schema 说明(注入排除面)。\n", encoding="utf-8")
    rules = ops_env / "ops" / "rules"
    rules.mkdir(parents=True, exist_ok=True)
    (rules / "suppressions.json").write_text(json.dumps({
        "version": 1, "rules": [
            {"id": "R1", "adopted": "2026-10-24", "adopted_via": "item-fixture",
             "match": {"bucket": "frozen", "url_shape": "*dshield.org*"},
             "action": "suppress", "note": "fixture:dshield 冻结读数为已知探测伪迹",
             "review_at": "2027-01-24"}]}, ensure_ascii=False), encoding="utf-8")
    from ipdb._sources._download import CancelToken
    token = CancelToken()
    box: dict = {}
    th = threading.Thread(
        target=lambda: box.update(result=rounds.spawn_round("health", cancel_token=token)),
        daemon=True)
    th.start()
    # 等桥生成的轮号落认领件(TRIAGE 相位头已起步)
    rounds_dir = ops_env / "ops" / "rounds"
    deadline = time.monotonic() + 30
    rid = None
    while time.monotonic() < deadline:
        claims = sorted(rounds_dir.glob("*/.v2-claim.json")) if rounds_dir.is_dir() else []
        if claims:
            rid = claims[0].parent.name
            break
        time.sleep(0.1)
    assert rid, "faux 轮 30s 内未落认领件(引擎供给面故障)"
    # 认领即冻结(#558 第二轮):faux 全链秒级(TRIAGE→SYNTH ≈0.3s,实测),
    # 轮询式取消(认领件 0.1s + watcher 0.2s 粒度)追不上——引擎在 SIGTERM
    # 落地前自己终态返回信封,取消/中止链路走不到。测试侧直接 SIGSTOP 引擎
    # 组(spawn_round start_new_session 组;cmdline 含 lock-proxy.mjs 的进程
    # 即链成员,任一 pid 取组号),冻结后取消链确定性:SIGTERM 对冻结进程
    # 挂起,看门狗 10s 补 SIGKILL,管道关,取消→中止标记→续跑面全走真链路。
    pid = _engine_group_pid()
    assert pid is not None, "未找到 lock-proxy 薄壳链进程"
    pgid = os.getpgid(pid)
    try:
        os.killpg(pgid, signal.SIGSTOP)
        token.cancel()
        th.join(timeout=30)
    finally:
        try:  # 断言败在此前的失败路径上时不留冻结链(组已死=ESRCH 零动作)
            os.killpg(pgid, signal.SIGCONT)
        except OSError:
            pass
    assert "result" in box and box["result"].get("cancelled") is True
    led = _ledger_text(ops_env)
    assert f"admin 取消 round={rid}" in led, led          # 取消行带轮号(记一笔 11)
    # abort 步已标中止:任务记录 abortRequested=True(引擎库只读查)
    rec = _db_record_of(ops_env / "ops" / "agent-v2.sqlite", rid)
    assert rec is not None and rec.get("abortRequested") is True, rec
    # 再开一次引擎(第二轮 faux 轮):假时钟 +1 分钟(撞号守卫会让桥重新生成,
    # _sleep 缝免真等),开库续跑面只跑 abort 相位,不续跑第一轮
    t0 = datetime.now(timezone.utc)
    monkeypatch.setattr(rounds, "_utcnow", lambda: t0 + timedelta(minutes=1))
    monkeypatch.setattr(rounds, "_sleep", lambda *_a, **_k: None)
    second = rounds.spawn_round("health")
    assert "error" not in second or second["error"].get("code") != "db_locked", second
    mirror = ops_env / "ops" / "rounds" / rid / "state.json"
    deadline = time.monotonic() + 15
    status = None
    while time.monotonic() < deadline:
        if mirror.is_file():
            try:
                status = json.loads(mirror.read_text(encoding="utf-8")).get("status")
                if status == "aborted":
                    break
            except ValueError:
                pass
        time.sleep(0.1)
    assert status == "aborted", f"取消轮镜像应 aborted,得到 {status!r}(轮被续跑了?)"
    rec = _db_record_of(ops_env / "ops" / "agent-v2.sqlite", rid)
    assert rec["state"]["outcome"]["status"] == "aborted", rec  # 终态 aborted=没续跑


# ── #558 返工组4/5:整组杀补强(评审建议改 4、5)────────────────────────────

@pytest.mark.skipif(not sys.platform.startswith("linux"),
                    reason="组杀断言面走 /proc/<pid>/stat 状态位(非 Linux 无此面,记一笔 20)")
def test_spawn_cancel_sigterm_ignored_grandchild_killed_by_watchdog(
        rounds, ops_env, fake_agent):
    """组4/5(建议改5;变异④靶):孙进程忽略 SIGTERM(bash trap '' TERM)→
    SIGTERM 后组里仍有活口撑住管道,看门狗 10s 补 SIGKILL 保读循环返回;
    拿掉看门狗,本测要等孙自然睡醒(~30s)才返回,红。"""
    grand_out = fake_agent[1].parent / "grand-pid.txt"
    _fake_agent_set(fake_agent[0], "sleep-tree-ignore", grand_out=str(grand_out))
    from ipdb._sources._download import CancelToken
    token = CancelToken()
    box: dict = {}

    def _run():
        box["result"] = rounds.spawn_round("health", cancel_token=token)

    th = threading.Thread(target=_run, daemon=True)
    th.start()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not grand_out.exists():
        time.sleep(0.05)
    assert grand_out.exists(), "假 agent 未能在 10s 内生成孙进程"
    grand_pid = int(grand_out.read_text(encoding="utf-8").strip())
    token.cancel()
    t0 = time.monotonic()
    th.join(timeout=25)
    assert "result" in box, "取消后 25s 桥未返回(看门狗 SIGKILL 缺失,孙撑住管道)"
    elapsed = time.monotonic() - t0
    assert elapsed < 20, f"取消后 {elapsed:.1f}s 才返回(看门狗未在宽限期内补 SIGKILL)"
    assert box["result"].get("cancelled") is True
    assert _wait(lambda: not _pid_alive(grand_pid)), f"孙进程 {grand_pid} 未被 SIGKILL 带走"


@pytest.mark.skipif(not sys.platform.startswith("linux"),
                    reason="组杀断言面走 /proc/<pid>/stat 状态位(非 Linux 无此面,记一笔 20)")
def test_spawn_cancel_kills_group_when_proxy_dead_first(rounds, ops_env, fake_agent):
    """组4(建议改4):代理先死、孙进程(flock/引擎替身)还活并撑住管道——
    组号仍有效,取消必须对已知组号直接 killpg(修前:getpgid 对死 pid 抛
    ProcessLookupError 退化成 proc.terminate() 空操作,孙撑管道到自然睡醒,
    且 watcher 的 poll 门让取消根本不被处理)。"""
    grand_out = fake_agent[1].parent / "grand-pid.txt"
    _fake_agent_set(fake_agent[0], "proxy-dies-tree", grand_out=str(grand_out))
    from ipdb._sources._download import CancelToken
    token = CancelToken()
    box: dict = {}

    def _run():
        box["result"] = rounds.spawn_round("health", cancel_token=token)

    th = threading.Thread(target=_run, daemon=True)
    th.start()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not grand_out.exists():
        time.sleep(0.05)
    assert grand_out.exists(), "假 agent 未能在 10s 内生成孙进程"
    grand_pid = int(grand_out.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:  # 等代理真退出(poll 门旧病的前提面)
            os.kill(grand_pid, 0)
            break
        except OSError:
            time.sleep(0.05)
    assert _pid_alive(grand_pid), "孙进程出生即死(验证面失效)"
    token.cancel()
    th.join(timeout=10)
    assert "result" in box, "代理已死、孙还活:取消后 10s 桥未返回(组杀退化成空操作)"
    assert box["result"].get("cancelled") is True
    assert f"admin 取消 round=" in _ledger_text(ops_env)
    assert _wait(lambda: not _pid_alive(grand_pid)), f"孙进程 {grand_pid} 未被组杀带走"


# ── #558 返工组5:轮号撞同一分钟(评审建议改 6)────────────────────────────

class _SeqClock:
    """定序假时钟(new_round_id 逐调用出下一个值;测试缝 _utcnow)。"""

    def __init__(self, *stamps):
        self._stamps = list(stamps)

    def __call__(self):
        return self._stamps.pop(0) if len(self._stamps) > 1 else self._stamps[0]


def test_spawn_round_id_collision_waits_next_minute(rounds, ops_env, fake_agent, monkeypatch):
    """组5(建议改6;变异③靶):起跑前只读查轮号占用(盘上镜像件);撞号等到
    下一分钟边界重新生成再起跑——同分钟先后两次启动不再复用同一任务。"""
    t0 = datetime(2026, 11, 29, 10, 30, 20, tzinfo=timezone.utc)
    monkeypatch.setattr(rounds, "_utcnow", _SeqClock(t0, t0 + timedelta(seconds=61)))
    monkeypatch.setattr(rounds, "_wait_next_minute", lambda *a, **k: None)
    rid0 = "2026-11-29-1030-health"
    d = ops_env / "ops" / "rounds" / rid0
    d.mkdir(parents=True)
    (d / "state.json").write_text('{"status": "failed"}', encoding="utf-8")
    result = rounds.spawn_round("health")
    assert result["ok"] is True
    dump = _read_dump(fake_agent[1])
    assert dump["argv"] == ["2026-11-29-1031-health"], dump   # 重新生成的轮号


def test_spawn_round_id_collision_twice_maps_db_locked(rounds, ops_env, fake_agent, monkeypatch):
    """组5(建议改6):下一分钟边界重新生成后仍被占 → 按「轮次进行中」拒
    (db_locked 信封)+ 台账留一行。"""
    t0 = datetime(2026, 11, 29, 10, 30, 20, tzinfo=timezone.utc)
    monkeypatch.setattr(rounds, "_utcnow", _SeqClock(t0, t0 + timedelta(seconds=61)))
    monkeypatch.setattr(rounds, "_wait_next_minute", lambda *a, **k: None)
    for rid in ("2026-11-29-1030-health", "2026-11-29-1031-health"):
        d = ops_env / "ops" / "rounds" / rid
        d.mkdir(parents=True)
        (d / "state.json").write_text('{"status": "running"}', encoding="utf-8")
    result = rounds.spawn_round("health")
    assert result["ok"] is False
    assert result["error"]["code"] == "db_locked"
    assert "2026-11-29-1031-health" in result["error"]["message"]
    assert "同分钟多次启动" in _ledger_text(ops_env)


def test_cancel_during_minute_wait_does_not_spawn_engine(rounds, ops_env,
                                                         fake_agent, monkeypatch):
    """组5(S6,#558 第二轮):等下一分钟边界期间点取消 → 引擎不被拉起(否则
    拉起 0.2s 后又被 SIGTERM,再跑一次多半空转的中止步),直接 cancelled +
    台账一行。假时钟:token 在 _sleep 缝内翻转(=等待期间被点取消)。"""
    monkeypatch.setattr(rounds, "_round_id_taken", lambda rid: True)  # 恒占用 → 必进等待分支
    from ipdb._sources._download import CancelToken
    token = CancelToken()
    monkeypatch.setattr(rounds, "_sleep", lambda *_a, **_k: token.cancel())
    result = rounds.spawn_round("health", cancel_token=token)
    assert result == {"cancelled": True, "round": "health"}
    assert not fake_agent[1].exists(), "引擎被拉起了(应在等待期内取消短路)"
    assert "等待下一分钟期间取消" in _ledger_text(ops_env)


# ── B2. agent-config.json 注入(票 #140:配置优先,未配置回落 effective env;
# 每次 spawn 现读 = 改完即生效,无需重启)──────────────────────────────────


def _plant_agent_config(ops_env, cfg: dict) -> None:
    """直接落配置文件(独立于被测模块写入面的独立真源)。"""
    (ops_env / "ops").mkdir(parents=True, exist_ok=True)
    (ops_env / "ops" / "agent-config.json").write_text(
        json.dumps(cfg, ensure_ascii=False), encoding="utf-8")


def test_spawn_env_injects_configured_models_and_key(rounds, ops_env, fake_agent):
    """配置三元注入:OPS_MODEL_HEALTH/OPS_MODEL_DISCOVER/ZAI_CODING_CN_API_KEY
    spawn 面可见配置值;key 配置优先于 env(ops_env fixture 已灌 env key)。"""
    _plant_agent_config(ops_env, {"model_health": "glm-5.4",
                                  "model_discover": "glm-5.3-flash",
                                  "zai_api_key": "cfg-key-9999"})
    rounds.spawn_round("health", "输入")
    dump = _read_dump(fake_agent[1])
    assert dump["env"]["OPS_MODEL_HEALTH"] == "glm-5.4"
    assert dump["env"]["OPS_MODEL_DISCOVER"] == "glm-5.3-flash"
    assert dump["env"]["ZAI_CODING_CN_API_KEY"] == "cfg-key-9999"  # 配置赢 env


def test_spawn_config_absent_falls_back_to_env(rounds, ops_env, fake_agent, monkeypatch):
    """未配置回落继承的 effective env:operator 灌的 OPS_MODEL_HEALTH 透传、
    zai key 吃 env 兜底链;未涉模型名不注入(models.mjs 缺省兜底)。"""
    monkeypatch.setenv("OPS_MODEL_HEALTH", "glm-5.4")
    rounds.spawn_round("health", "输入")
    dump = _read_dump(fake_agent[1])
    assert dump["env"]["OPS_MODEL_HEALTH"] == "glm-5.4"
    assert "OPS_MODEL_DISCOVER" not in dump["env"]  # 未配置不注入
    assert dump["env"]["ZAI_CODING_CN_API_KEY"] == "zai-secret-key-1234"  # env 兜底


def test_spawn_rereads_config_each_spawn(rounds, ops_env, fake_agent):
    """每次 spawn 现读:两轮之间改配置,第二轮即见新值(改完即生效)。"""
    _plant_agent_config(ops_env, {"model_health": "glm-5.3", "zai_api_key": "v1-key-1111"})
    rounds.spawn_round("health", "第一轮")
    first = _read_dump(fake_agent[1])
    fake_agent[1].unlink()
    _plant_agent_config(ops_env, {"model_health": "glm-5.4", "zai_api_key": "v2-key-2222"})
    rounds.spawn_round("health", "第二轮")
    second = _read_dump(fake_agent[1])
    assert first["env"]["OPS_MODEL_HEALTH"] == "glm-5.3"
    assert first["env"]["ZAI_CODING_CN_API_KEY"] == "v1-key-1111"
    assert second["env"]["OPS_MODEL_HEALTH"] == "glm-5.4"
    assert second["env"]["ZAI_CODING_CN_API_KEY"] == "v2-key-2222"


# ── B3. 多供应商注入面(票 #143:qualified 模型透传 + api_keys 物化 auth.json
# + OPS_AUTH 指它;ADR 0005 裁②)────────────────────────────────────


def test_spawn_env_qualified_models_pass_through(rounds, ops_env, fake_agent):
    """qualified 模型值(config 或 env)spawn 面逐字透传——provider 限定是值
    文法不是新 env 名(17 名 env 面不变)。"""
    _plant_agent_config(ops_env, {"model_health": "anthropic/claude-x"})
    rounds.spawn_round("health", "输入")
    dump = _read_dump(fake_agent[1])
    assert dump["env"]["OPS_MODEL_HEALTH"] == "anthropic/claude-x"


def test_spawn_materializes_merged_auth_json(rounds, ops_env, fake_agent):
    """api_keys 配置 → 每次 spawn 物化合并 auth.json 落 ops 树(pi auth.json
    同形 {providerId:{type:'api_key',key}}),OPS_AUTH 指它;旧 zai_api_key
    alias 同入;zai env 兜底链不动(ZAI env 仍注入,stored credential 优先)。"""
    _plant_agent_config(ops_env, {
        "api_keys": {"anthropic": "sk-ant-material-8888", "zai-coding-cn": "sk-zai-cfg-7777"}})
    rounds.spawn_round("health", "输入")
    dump = _read_dump(fake_agent[1])
    auth_path = ops_env / "ops" / "auth.json"
    assert dump["env"]["OPS_AUTH"] == str(auth_path)
    auth = json.loads(auth_path.read_text(encoding="utf-8"))
    assert auth == {
        "anthropic": {"type": "api_key", "key": "sk-ant-material-8888"},
        "zai-coding-cn": {"type": "api_key", "key": "sk-zai-cfg-7777"}}
    assert dump["env"]["ZAI_CODING_CN_API_KEY"] == "sk-zai-cfg-7777"  # env 链不动


def test_spawn_materializes_legacy_zai_alias(rounds, ops_env, fake_agent):
    """仅旧 zai_api_key(无 api_keys)也物化 zai 家(兼容面等价)。"""
    _plant_agent_config(ops_env, {"zai_api_key": "sk-legacy-6666"})
    rounds.spawn_round("health", "输入")
    dump = _read_dump(fake_agent[1])
    auth = json.loads((ops_env / "ops" / "auth.json").read_text(encoding="utf-8"))
    assert auth["zai-coding-cn"]["key"] == "sk-legacy-6666"
    assert dump["env"]["OPS_AUTH"] == str(ops_env / "ops" / "auth.json")


def test_spawn_no_configured_keys_no_auth_materialization(rounds, ops_env, fake_agent):
    """零 key 配置 → 不物化不注入 OPS_AUTH(models.mjs 回落 ~/.pi/agent/auth.json
    /各家 env 链,#140 时期行为零回归);zai env 兜底仍注入。"""
    rounds.spawn_round("health", "输入")
    dump = _read_dump(fake_agent[1])
    assert "OPS_AUTH" not in dump["env"]
    assert not (ops_env / "ops" / "auth.json").exists()
    assert dump["env"]["ZAI_CODING_CN_API_KEY"] == "zai-secret-key-1234"  # env 兜底


def test_spawn_rematerializes_auth_on_key_change(rounds, ops_env, fake_agent):
    """两轮间改 key → 第二轮 auth.json 内容即新值(改完即生效,同模型面)。"""
    _plant_agent_config(ops_env, {"api_keys": {"anthropic": "sk-v1-1111"}})
    rounds.spawn_round("health", "第一轮")
    first = json.loads((ops_env / "ops" / "auth.json").read_text(encoding="utf-8"))
    _plant_agent_config(ops_env, {"api_keys": {"anthropic": "sk-v2-2222"}})
    rounds.spawn_round("health", "第二轮")
    second = json.loads((ops_env / "ops" / "auth.json").read_text(encoding="utf-8"))
    assert first["anthropic"]["key"] == "sk-v1-1111"
    assert second["anthropic"]["key"] == "sk-v2-2222"


# ── B4. 派生文件单口(#977,2026-12-08):materialize_derived_files 从
#    _round_env 抽出后三写口同调(启动/配置保存/拉轮);直调面在此钉,
#    handler 面在 test_ops_config.py,启动面走真 lifespan。──


def test_materialize_writes_web_search_and_auth_0600(rounds, ops_env):
    """配 key 直调:web-search.json(链 = 独立钉,手写字面量)+ auth.json
    均落盘、均 0600;返回带 OPS_AUTH/JINA_API_KEY;jinaApiKey 进文件
    (pi-web-access 的键名,非 env 名)。"""
    _plant_agent_config(ops_env, {"api_keys": {"zai-coding-cn": "sk-zai-m-1"},
                                  "tool_keys": {"jina": "jina-m-key-1"}})
    env = rounds.materialize_derived_files()
    ops = ops_env / "ops"
    web = json.loads((ops / "web-search.json").read_text(encoding="utf-8"))
    assert web["searchRouting"] == {
        "providers": ["exa", "duckduckgo", "jina"],
        "fallbackOn": ["transient", "quota", "network", "invalid-response", "unsupported"]}
    assert web["jinaApiKey"] == "jina-m-key-1"
    auth = json.loads((ops / "auth.json").read_text(encoding="utf-8"))
    assert auth == {"zai-coding-cn": {"type": "api_key", "key": "sk-zai-m-1"}}
    assert env["OPS_AUTH"] == str(ops / "auth.json")
    assert env["JINA_API_KEY"] == "jina-m-key-1"
    for name in ("auth.json", "web-search.json"):
        mode = (ops / name).stat().st_mode & 0o777
        assert mode == 0o600, f"{name} 权限 {oct(mode)} ≠ 0600"


def test_materialize_zero_keys_no_auth_file(rounds, ops_env):
    """零 key:web-search.json 照写(链面与 key 无关,cron 直跑轮也要新链);
    不建 auth.json、返回无 OPS_AUTH(回落 ~/.pi/agent/auth.json /各家 env 链,
    #140 律)。"""
    env = rounds.materialize_derived_files()
    assert (ops_env / "ops" / "web-search.json").is_file()
    assert "OPS_AUTH" not in env
    assert not (ops_env / "ops" / "auth.json").exists()


def test_materialize_keeps_unknown_auth_deletes_only_with_prune(rounds, ops_env):
    """#977 复核(2026-12-08):默认(prune_stale_auth=False)零 key **不删**在盘
    auth.json——手工放的文件是 cron 凭证预检(缺件跳轮)的通过条件,来源不明
    不能替人保管;只有 prune_stale_auth=True(handler 写盘后同线程:文件是
    我们上次写的)才删。"""
    _plant_agent_config(ops_env, {"api_keys": {"zai-coding-cn": "sk-live-1"}})
    rounds.materialize_derived_files()
    assert (ops_env / "ops" / "auth.json").exists()
    _plant_agent_config(ops_env, {})
    env = rounds.materialize_derived_files()
    assert (ops_env / "ops" / "auth.json").exists()   # 默认保留
    assert "OPS_AUTH" not in env
    rounds.materialize_derived_files(prune_stale_auth=True)
    assert not (ops_env / "ops" / "auth.json").exists()  # 明确 prune 才删


def test_materialize_zero_keys_existing_auth_warns_and_keeps(rounds, ops_env, caplog):
    """#977 复核:零 key + auth.json 在盘 → 文件保留 + warning,文案说清
    「来源不明,可能是手工放的;不需要就手动删除」(启动面经 safe 版透传的
    logger 同样能断言到)。"""
    import logging
    auth = ops_env / "ops" / "auth.json"
    auth.parent.mkdir(parents=True, exist_ok=True)
    auth.write_text("{}", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="ipdb._ops_rounds"):
        env = rounds.materialize_derived_files()
    assert auth.exists()
    assert "OPS_AUTH" not in env
    [rec] = [r for r in caplog.records
             if r.levelno == logging.WARNING and "auth.json" in r.getMessage()]
    assert "来源不明" in rec.getMessage()


def test_materialize_safe_swallows_and_warns(rounds, ops_env, caplog):
    """safe 版:物化失败(坏配置文件)只告警返回 None,不上抛(启动面
    不阻塞);「吞」和「告警」两半都钉住(评审 P2-5:只钉吞时,把 warning
    换成 pass 仍绿)。"""
    import logging
    (ops_env / "ops").mkdir(parents=True, exist_ok=True)
    (ops_env / "ops" / "agent-config.json").write_text("{broken", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="test-safe"):
        assert rounds.materialize_derived_files_safe(logging.getLogger("test-safe")) is None
    assert any(r.levelno == logging.WARNING and "派生文件" in r.getMessage()
               for r in caplog.records), "吞异常不等于可以不告警"


def test_lifespan_materializes_derived_files(tmp_path):
    """#977 启动面:真 lifespan(startup.py)过一遍后 ops 树下有 web-search.json
    (零 key 基线不建 auth.json);删 lifespan 里 _materialize_ops_derived_files()
    一行本用例红。跑在子进程里(test_startup_service_state 同模式:同进程
    TestClient 真 _startup 会按注册表导入时冻结的数据目录开源的 LMDB 读句柄
    且不关;子进程退出即全部释放,IP_RADAR_DATA_DIR 在 import 之前就位)。"""
    import os
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items()
           if k not in ("IP_RADAR_ALERT_URLS", "IP_RADAR_AUTH_DB")}
    env.update(IP_RADAR_DATA_DIR=str(tmp_path),
               IP_RADAR_AUTH_DB=str(tmp_path / "auth.db"))
    web = tmp_path / "ops" / "web-search.json"
    auth = tmp_path / "ops" / "auth.json"
    child = (
        "import pathlib\n"
        "import main\n"
        "from fastapi.testclient import TestClient\n"
        "with TestClient(main.app):\n"
        f"    assert pathlib.Path({str(web)!r}).is_file()\n"
        f"    assert not pathlib.Path({str(auth)!r}).exists()\n"
        "print('child-ok')\n"
    )
    proc = subprocess.run([sys.executable, "-c", child], cwd=os.getcwd(),
                          env=env, capture_output=True, text=True, timeout=180)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "child-ok" in proc.stdout
    assert web.is_file()      # 子进程退出后盘上照在(lifespan 落盘面)
    assert not auth.exists()


def test_spawn_corrupt_config_maps_infra(rounds, ops_env, fake_agent):
    """坏配置文件 = 显式失败不静默:infra 兜底信封 + 台账行(消息不含 key 值)。"""
    (ops_env / "ops").mkdir(parents=True, exist_ok=True)
    (ops_env / "ops" / "agent-config.json").write_text("{broken", encoding="utf-8")
    result = rounds.spawn_round("health", "输入")
    assert result["ok"] is False
    assert result["error"]["code"] == "infra"
    assert "配置" in _ledger_text(ops_env)



# ── C. 串行车道(UpdateManager;FakeSource 模式沿 tests/core/test_tasks.py)──


class FakeSource:
    """阻塞型假源:download 挂到取消;rebuild/load 零动作。"""

    def __init__(self, name, host="h"):
        self.name = name
        self.download_host = host

    def download(self, token=None):
        # #411 保留:可取消下载的工作负载本体(轮询 cancel token 模拟逐 chunk
        # 检查);CancelToken 无公开等待面(_download 不在本票可动面),事件
        # 等待无从替代,deadline 语义由 token 检查环承载。
        from ipdb._sources._download import CancelledError
        while token is not None and not token.is_cancelled():
            time.sleep(0.05)
        if token is not None and token.is_cancelled():
            raise CancelledError()

    def load(self):
        pass

    def rebuild(self):
        pass


def _make_manager(sources):
    from ipdb._tasks import UpdateManager
    by_name = {s.name: s for s in sources}
    locks = {}

    def lock_for(n):
        locks.setdefault(n, threading.Lock())
        return locks[n]

    return UpdateManager(resolve_source=lambda n: by_name.get(n),
                         lock_for=lock_for, concurrency=2)


def _wait(predicate, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def _drain_source_lane(mgr, timeout=15.0):
    """#171 order-fragile 自愈:进 lifespan 的核心测试(`with TestClient`,
    如 test_stream_pool/test_main_routes)会经 _startup_warm → enqueue_stale
    往单例 manager 塞真实源下载任务;有网开发机上大源分钟级在飞,本文件
    排后就见 busy=sources → 路由 409(CI 不可见双因:runner 无外网下载秒
    失败落 failed + core 按 per-file 跑序隔离)。路由测试钉的是「空闲车道」
    语义 → 进门先把滞留任务 cancel 到底。cancel 后 downloading 任务在下一
    chunk 边界收 CancelledError(download_file 逐 chunk 查 token),15s 远
    大于 chunk 间隔;loading 相位在途 rebuild 不可中断,超时则放行,由
    既有 409==202 断言给出清晰失败面(不劣于修前)。"""
    def _active():
        return [t for t in mgr.snapshot()["tasks"]
                if t["state"] in ("queued", "downloading", "loading",
                                   "throttled")]
    for t in _active():
        mgr.cancel(t["id"])
    return _wait(lambda: not _active(), timeout=timeout)


def test_ops_lane_rejected_while_source_task_active():
    """源任务 downloading 中 → 车道拒绝(reason=sources;409 语义的数据面)。"""
    mgr = _make_manager([FakeSource("a")])
    task = mgr.enqueue_one("a")
    try:
        assert _wait(lambda: any(
            t["state"] == "downloading" for t in mgr.snapshot()["tasks"]))
        got, reason = mgr.start_ops_round("health")
        assert got is None and reason == "sources"
    finally:
        mgr.cancel(task.id)


def test_ops_lane_rejected_while_round_active():
    """ops 轮在飞 → 车道拒绝(reason=round;一轮一车道,不排队不并发)。"""
    mgr = _make_manager([])
    task, reason = mgr.start_ops_round("health")
    assert task is not None and reason is None
    assert task.state == "running"
    again, reason2 = mgr.start_ops_round("discover")
    assert again is None and reason2 == "round"
    mgr.finish_ops_round(task.id, "done")


def test_ops_round_blocks_source_workers():
    """ops 轮期间源任务 worker 停摆(真互斥);finish 后放行(排队语义)。"""
    mgr = _make_manager([FakeSource("a")])
    task, _ = mgr.start_ops_round("health")
    try:
        queued = mgr.enqueue_one("a")
        # #411:负不变式观察窗改挂事件面——等待「进入 downloading」至多
        # 0.6s:互斥若破,转移事件立即唤醒并返回 downloading(比固定 sleep
        # 更快抓到破绽);未破则空等到期仍 queued(挂 cv,零轮询)。
        state = mgr.wait_for_state(queued.id, ("downloading", "loading"),
                                   timeout=0.6)
        assert state == "queued", "ops 轮在飞时源任务不得进入 downloading"
    finally:
        mgr.finish_ops_round(task.id, "done")
    assert _wait(lambda: any(
        t["state"] in ("downloading", "loading") for t in mgr.snapshot()["tasks"]
        if t["source"] == "a"), timeout=5), "ops 轮结束后源任务应放行"
    mgr.cancel(queued.id)


def test_ops_running_round_not_counted_by_cold_gate():
    """ops 轮 running 态不计入 has_active_offline_tasks(查询门无扰,冷启动验收 1)。"""
    mgr = _make_manager([])
    task, _ = mgr.start_ops_round("health")
    try:
        assert mgr.has_active_offline_tasks() is False
    finally:
        mgr.finish_ops_round(task.id, "done")


def test_ops_task_visible_in_snapshot_and_finish():
    """ops 任务进任务链快照(source=ops,running);finish 落终态并释放车道;
    下一轮 start 清扫上一终态 ops 任务(快照不随轮次累积)。"""
    mgr = _make_manager([])
    t1, _ = mgr.start_ops_round("health")
    snap = {t["source"]: t for t in mgr.snapshot()["tasks"]}
    assert snap["ops"]["state"] == "running"
    mgr.finish_ops_round(t1.id, "failed", error="boom", error_code="infra")
    snap = {t["source"]: t for t in mgr.snapshot()["tasks"]}
    assert snap["ops"]["state"] == "failed"
    assert snap["ops"]["error_code"] == "infra"
    t2, _ = mgr.start_ops_round("health")
    ops_rows = [t for t in mgr.snapshot()["tasks"] if t["source"] == "ops"]
    assert len(ops_rows) == 1, "终态 ops 任务应被下一轮清扫"
    mgr.finish_ops_round(t2.id, "done")


def test_ops_log_emits_task_log_event():
    """stderr 进度行 → 任务链事件总线(task_log 事件;SSE /api/events 原生转发)。"""
    mgr = _make_manager([])
    events = []
    orig = mgr._emit
    mgr._emit = events.append
    try:
        task, _ = mgr.start_ops_round("health")
        mgr.ops_log(task.id, "[turn 1] stopReason=tool_calls usage(in=100 out=5)")
        mgr.finish_ops_round(task.id, "done")
    finally:
        mgr._emit = orig
    logs = [e for e in events if e.get("type") == "task_log"]
    assert logs and logs[0]["task_id"] == task.id
    assert logs[0]["line"].startswith("[turn 1]")


def test_ops_log_tail_snapshot_and_sweep():
    """ops stderr 行留存日志尾:快照携带 logs 面;终态后仍在(轮后开页可播);
    下一轮 start 清扫(2026-10-26 修,驾驶舱中途开页只见订阅后行的根因)。"""
    mgr = _make_manager([])
    t1, _ = mgr.start_ops_round("health")
    for i in range(3):
        mgr.ops_log(t1.id, f"line-{i}")
    mgr.finish_ops_round(t1.id, "done")
    snap = mgr.snapshot()
    assert snap["logs"][t1.id] == ["line-0", "line-1", "line-2"], "终态任务尾仍随快照出"
    t2, _ = mgr.start_ops_round("health")
    assert t1.id not in mgr.snapshot()["logs"], "下一轮清扫上一轮日志尾"
    mgr.finish_ops_round(t2.id, "done")


def test_ops_log_tail_caps_at_200():
    """日志尾窗 = _OPS_LOG_KEEP(200,与前端 LOG_KEEP_LINES 同值):更早行滑出。"""
    mgr = _make_manager([])
    t1, _ = mgr.start_ops_round("health")
    for i in range(205):
        mgr.ops_log(t1.id, f"line-{i}")
    mgr.finish_ops_round(t1.id, "done")
    tail = mgr.snapshot()["logs"][t1.id]
    assert len(tail) == 200 and tail[0] == "line-5" and tail[-1] == "line-204"


def test_ops_log_unknown_task_emits_without_tail():
    """未知 task_id(恢复轮替身等):事件仍发(即时流不因尾缺失丢行),尾面不建。"""
    mgr = _make_manager([])
    events = []
    orig = mgr._emit
    mgr._emit = events.append
    try:
        mgr.ops_log("nope", "orphan-line")
    finally:
        mgr._emit = orig
    assert events and events[0]["type"] == "task_log"
    assert "nope" not in mgr.snapshot()["logs"]


# ── D. 路由层(鉴权/校验/202/409/失败面)────────────────────────────────────

# #171 滞留清除的两档预算(2026-11-15 复盘裁定「先做 setup 共享夹具」):
# 深清 15s = 原值,本模块首条路由用例进场时对跨文件污染(早期 lifespan
# 测试经 _startup_warm→enqueue_stale 塞进单例 main.manager 的真实源任务)
# 做一次完整 cancel+等待;轻查 2s = 其余用例的进场复检,只兜本文件自身
# 的收尾尾巴(见 admin_rounds_env docstring 的「为什么一次就够」)。
_DEEP_DRAIN_TIMEOUT = 15.0
_LIGHT_DRAIN_TIMEOUT = 2.0
_deep_drained_once = False


@pytest.fixture
def admin_rounds_env(ops_env, fake_agent, auth_env):
    """路由测试面:ops 树 + 假 agent + admin 认证(惰性,不污染非路由测试);
    进门先清滞留源任务(#171,见 _drain_source_lane)——路由断言全部以
    空闲车道为前提。清除按两档去重(原为每条用例各烧一次 15s 深等,
    2026-11-15 复盘实测路由用例 setup 各 15.01-15.02s;确定性卡死复现
    轮 10 条全部中招、修前文件级 154.17s):

    - 首条用例:深清一次(≤15s)。跨文件污染只在 lifespan 启动时入队
      (startup._startup_warm→enqueue_stale),本文件不进 lifespan,
      RefreshScheduler 首扫在 interval(默认 1800s)之后,管理器级测试
      (B/C 节)用的是 _make_manager 自建实例——模块中途不可能有新污染
      进 main.manager,深清一次就够,重复深等是纯重复烧。
    - 其余用例:轻查(≤2s)兜本文件自身的收尾尾巴(busy_sources_409
      的假源任务 cancel 后 ~50ms 内落终态,2s 足够)。

    清不掉则 skip:残留只可能是 loading 相在途真实重建(cancel 语义=
    重建返回后生效,不可中断),这是测试环境串真加载的伪象而非产品
    行为,skip 掉不冒充通过;轻查窗口短于深清:stuck 相在模块中途结束后
    后续用例照常执行;恢复恰好落在 2-15s 窗内时,紧邻的一条可能多 skip
    一次(保守方向,CI 无外网下载永不触发)。
    单跑/触发组合下车道能清空,测试照常执行(CI 无外网下载秒失败,
    永不 skip)。"""
    global _deep_drained_once
    import main
    if _deep_drained_once:
        drained = _drain_source_lane(main.manager, timeout=_LIGHT_DRAIN_TIMEOUT)
    else:
        _deep_drained_once = True
        drained = _drain_source_lane(main.manager, timeout=_DEEP_DRAIN_TIMEOUT)
    if not drained:
        stuck = [f"{t['id']}:{t['state']}" for t in main.manager.snapshot()["tasks"]
                 if t["state"] in ("queued", "downloading", "loading", "throttled")]
        pytest.skip(
            "#171 全量序伪象:早期 lifespan 测试串入的真实源重建仍在 loading 相"
            f"(cancel 不可中断),串行车道无法消凑出空闲前提 → {stuck}")
    return ops_env


def _post_rounds(client, body):
    return client.post("/api/ops/rounds", json=body)


def test_rounds_route_requires_admin(admin_rounds_env, auth_client):
    r = _post_rounds(auth_client, {"type": "health", "input": "x"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthorized"


def test_rounds_route_forbidden_for_non_superuser(admin_rounds_env, auth_client):
    import asyncio
    from fastapi_users.password import PasswordHelper
    from ipdb import _auth

    async def _mk_peon():
        async with _auth._session_maker()() as s:
            s.add(_auth.User(email="peon@ipradar.local",
                             hashed_password=PasswordHelper().hash("peon-pass-123"),
                             is_superuser=False, is_active=True))
            await s.commit()

    asyncio.run(_mk_peon())
    assert auth_client.post("/api/auth/jwt/login", data={
        "username": "peon@ipradar.local", "password": "peon-pass-123"}).status_code == 204
    r = _post_rounds(auth_client, {"type": "health", "input": "x"})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden"


@pytest.mark.parametrize("body", [
    {"type": "audit", "input": "x"},          # type 闭集外
    {"input": "x"},                           # 缺 type
])
def test_rounds_route_validates_body(admin_rounds_env, client_as_admin, body):
    r = _post_rounds(client_as_admin, body)
    assert r.status_code == 422


def test_rounds_route_input_optional(admin_rounds_env, client_as_admin,
                                     rounds, monkeypatch):
    """#558 切桥:input 转可选并忽略(空串/缺位都收,202)——接口形状不变,
    前端先发后发文都不报错;新引擎不收输入文本。"""
    ops_env = admin_rounds_env
    # 台账峰值行假 cgroup 定化(同 accepts_and_runs_to_done 兄弟用例):本用例
    # 等的就是这行,不能赌宿主 cgroup 可读——PR #599 CI(ubuntu-latest runner)
    # 两代路径皆缺 → read_memory_peak()=None → 行按「缺读数不虚构」永不写,
    # 10s 等待必空(CI 日志 backend_toplevel 2026-11-28T19:03Z 台账仅表头;
    # 本机把两路径指到不存在文件即逐字复现同一失败形状。runner 侧文件清单无
    # 权威出处,据 CI 日志与本机复现推断;开发机 cgroup v2 memory.peak 可读故
    # 旧写法本地恒绿——环境依赖,非产品缺陷)。值假化后行恒在,兄弟用例同款。
    _fake_cgroup(rounds, ops_env, monkeypatch, v2_bytes=838860800)
    r = _post_rounds(client_as_admin, {"type": "health", "input": ""})
    assert r.status_code == 202
    task_id = r.json()["task_id"]
    import main
    assert _wait(lambda: any(t["id"] == task_id and t["state"] in ("done", "failed", "cancelled")
                             for t in main.manager.snapshot()["tasks"])), \
        main.manager.snapshot()
    # 等 finally 峰值行落齐再走(#354 竞态判例:线程收尾晚于终态观测,泄漏进
    # 下一条用例的 tmp 台账);第二次发起等第一轮线程完全收口后车道已空。
    assert _wait(lambda: "memory_peak_bytes=" in _ledger_text(ops_env)), _ledger_text(ops_env)
    r2 = _post_rounds(client_as_admin, {"type": "health"})   # 缺 input 键
    assert r2.status_code == 202
    task_id2 = r2.json()["task_id"]
    assert _wait(lambda: any(t["id"] == task_id2 and t["state"] in ("done", "failed", "cancelled")
                             for t in main.manager.snapshot()["tasks"])), \
        main.manager.snapshot()
    # 两轮的 finally 峰值行都落齐(下一条用例的 tmp 台账不被线程收尾泄漏污染)
    assert _wait(lambda: _ledger_text(ops_env).count("memory_peak_bytes=") >= 2), \
        _ledger_text(ops_env)


def test_rounds_route_accepts_and_runs_to_done(admin_rounds_env, ops_env,
                                               client_as_admin, rounds,
                                               monkeypatch):
    """202 + task_id;ops 树初始化(桥拉起前 init);假 agent 成功信封 → done;
    台账恰一条内存峰值行(#354 修法 A:run_round 在 finish(done) 之后的
    finally 里落 #139 峰值行,是记账工件而非回声——「done 即台账齐」是
    幻影需求,人裁承认该行;假 cgroup 定化,裸机/容器宿主读数均确定)。"""
    _fake_cgroup(rounds, ops_env, monkeypatch, v2_bytes=838860800)
    r = _post_rounds(client_as_admin, {"type": "health", "input": "体检"})
    assert r.status_code == 202
    task_id = r.json()["task_id"]
    import main
    assert _wait(lambda: any(
        t["id"] == task_id and t["state"] == "done"
        for t in main.manager.snapshot()["tasks"])), main.manager.snapshot()
    # ops 树形状就位(裁④:一个根;桥 init 幂等建目录+表头)
    assert (ops_env / "ops" / "precedents").is_dir()
    assert (ops_env / "ops" / "packages").is_dir()
    # #354:done 观测点与 finally 峰值行落盘之间有竞态窗口(收口链顺序),
    # 轮询等行落齐再断「恰一条」;行值经假 cgroup 定化(静态文件 → 终值=基线)。
    assert _wait(lambda: "memory_peak_bytes=838860800" in _ledger_text(ops_env)), \
        _ledger_text(ops_env)
    ledger = _ledger_text(ops_env)
    assert ledger.count("memory_peak_bytes=") == 1, ledger
    assert " | health | — | — | memory_peak_bytes=838860800" in ledger, ledger


def test_rounds_route_busy_round_409(admin_rounds_env, fake_agent, client_as_admin):
    """ops 轮在飞(sleep 假 agent)→ 第二发 409 eval_busy(一轮一车道)。"""
    import main
    _fake_agent_set(fake_agent[0], "sleep")
    r1 = _post_rounds(client_as_admin, {"type": "health", "input": "x"})
    assert r1.status_code == 202
    task_id = r1.json()["task_id"]
    try:
        r2 = _post_rounds(client_as_admin, {"type": "health", "input": "y"})
        assert r2.status_code == 409
        assert r2.json()["error"]["code"] == "eval_busy"
    finally:
        main.manager.cancel(task_id)
        assert _wait(lambda: any(
            t["id"] == task_id and t["state"] in ("cancelled", "done", "failed")
            for t in main.manager.snapshot()["tasks"]))


def test_rounds_route_busy_sources_409(admin_rounds_env, client_as_admin, monkeypatch):
    """源更新任务在飞 → 409 eval_busy(串行互斥的 HTTP 面)。"""
    import main
    from ipdb import _registry
    fake = FakeSource("fakeroundsrc")
    _registry.install_sources([fake])
    task = main.manager.enqueue_one("fakeroundsrc")
    try:
        assert _wait(lambda: any(
            t["state"] == "downloading" for t in main.manager.snapshot()["tasks"]))
        r = _post_rounds(client_as_admin, {"type": "health", "input": "x"})
        assert r.status_code == 409
        assert r.json()["error"]["code"] == "eval_busy"
    finally:
        main.manager.cancel(task.id)
        # #1230 在飞守卫(no_inflight_leaks)teardown 断言无新增在飞:cancel
        # 只设令牌,收口由 worker 写终态——轮询到终态再交还 teardown
        # (终态闭集口径同本文件上方收尾尾巴那条)。
        assert _wait(lambda: any(
            t["id"] == task.id
            and t["state"] in ("cancelled", "done", "failed")
            for t in main.manager.snapshot()["tasks"]))


def test_rounds_route_failure_envelope_marks_task_failed(
        admin_rounds_env, fake_agent, ops_env, client_as_admin):
    """失败信封 → 任务 failed 且 error_code = 信封 code(九词闭集透传)+
    台账行;包不灭失。"""
    import main
    pkg = ops_env / "ops" / "packages" / "2026-10-20-health-route-fake.md"
    pkg.parent.mkdir(parents=True, exist_ok=True)
    _fake_agent_set(fake_agent[0], "failure", pkg=pkg)
    r = _post_rounds(client_as_admin, {"type": "health", "input": "x"})
    assert r.status_code == 202
    task_id = r.json()["task_id"]
    assert _wait(lambda: any(
        t["id"] == task_id and t["state"] == "failed"
        for t in main.manager.snapshot()["tasks"]))
    row = next(t for t in main.manager.snapshot()["tasks"] if t["id"] == task_id)
    assert row["error_code"] == "closure_check"
    assert pkg.exists()
    ledger = _ledger_text(ops_env)
    assert "closure_check" in ledger and str(pkg) in ledger


# ── #1727(design-1714 §4b):物化点带出 failure-summary.json ────────

def test_materialize_writes_failure_summary(rounds, ops_env):
    """#1564(design-1564 §4.2)物化接线随本票钉住:materialize_derived_files
    与 web-search.json / auth.json 并排把失败账汇总写进 ops 树根
    failure-summary.json(零失败也照写,空汇总;改掉物化点里那句接线
    本用例红——round-report.mjs 读文件、缺席不写行,文件就永远不出现)。"""
    env = rounds.materialize_derived_files()
    p = ops_env / "ops" / "failure-summary.json"
    assert p.is_file()
    data = json.loads(p.read_text(encoding="utf-8"))
    assert data["failure_source_count_7d"] == 0   # 零账空汇总
    assert data["recent_failures"] == []
