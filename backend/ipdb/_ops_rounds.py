"""P2 轮次桥:任务链串行车道内 spawn 运营 agent CLI(票 #134)。

契约真源:主仓 GLOSSARY「spawn 契约」+ ops/agent-v2/db-lock.mjs/#579/#583
(开库独占锁);本模块是后端侧唯一消费方。

- argv(#558 切桥:spawn 契约第二次修约,判例 GLOSSARY「spawn 契约」2026-10-20 批):
  缺省命令 = #583 薄壳 lock-proxy.mjs 代 v2 启动器 run-health.mjs / run-discover.mjs
  ——与 cron exec 行同一条路(deploy/ops-cron-v2.sh:74、ops-cron-v2-discover.sh:71),
  手触不走薄壳则 #579 的库锁挡不住「手触与定时撞窗」(#558 补充二);轮号在桥里生成
  `<UTC 分钟戳>-<轮型>`(与 cron `date -u +%Y-%m-%d-%H%M` 同钟同形;v2 启动器的轮号
  必须由调用方给,run-health.mjs:9 用法行),启动参数 = 命令体 + 轮号一位(不再传
  input 那一位——新引擎提示词自含基准面,不收输入文本);发现轮另有 --model
  (agent-config model_discover 现读,cron 同源 ops-cron-v2-discover.sh:51/:71;
  run-discover real 面无缺省 resolve,不传=用法错 exit 2)。
  (三层内存围栏第一层 --max-old-space-size=256 钉在拉起层,裁⑥;964MB 小机 OOM
  前科);cwd = 仓根(部署形态相对路径);
- env 注入(桥侧归属名):ops 树落位三名(DOCS_ROOT/PRECEDENTS_DIR/LEDGER_FILE
  → $IP_RADAR_DATA_DIR/ops 一个根,裁④,经 P1 _ops_store.ops_root 解析;agent
  侧派生 queue.md/artifacts 挂 DOCS_ROOT/ops/*,故 DOCS_ROOT 钉在 ops 根的父
  目录)+ 求值 CLI(OPS_EVAL_PY=本进程解释器、OPS_DATA_DIR=registry 数据面,
  exclusive_probe 复用产品同一 DB)+ 票 #140 配置面三元(OPS_MODEL_HEALTH/
  OPS_MODEL_DISCOVER/ZAI_CODING_CN_API_KEY:ops 树 agent-config.json 配置
  优先,未配置回落 effective env 兜底链,每次 spawn 现读改完即生效)——key
  绝不进日志(裁⑤);其余 OPS_* 围栏(OPS_PROBE_MAX_KEYS 等,
  裁①闸二)经 env 继承透传(operator 可调,spawn 层可见);
- stdout = 单行 JSON 轮次信封(成功/失败同形);退出码(ENVELOPE.md 码表):
  0=成功面 / 1=失败面 / 2=用法错(纯 stderr 无 JSON)/ 3=运行期异常 /
  16=库锁冲突拒跑(#579;stdout 零信封,消息走 stderr)。16 单独认
  (#558 补充一):返回 error.code=db_locked 信封(文案面 ops.round.err.db_locked),
  不记 infra;2、非单行 stdout、rc×ok 组合非法 = 契约违背 → infra 兜底信封;
- 进程组取消(#579 链形):代理链 = 代理 node → flock → 引擎 node,三层都继承
  stdout/stderr 管道——引擎不退出则管道不关闭,读循环不结束;cancel 与异常
  兑底必须杀整进程组(start_new_session;health-e2e.test.mjs #415 判例
  process.kill(-pid)),只 terminate 直接子进程会留下 flock+引擎照跑、锁不释;
  组号 = proc.pid(start_new_session 定死,不经 os.getpgid——代理先死时它对
  死 pid 抛 ProcessLookupError 退化成空操作,#558 评审建议改4);SIGTERM 后
  10s 看门狗对同组补 SIGKILL(链上工具子进程可忽略/延后 SIGTERM,#558 建议
  改5),取消后 30s 仍未关=看门狗记一行台账留痕,但不强制关管道(读循环无上限,
  #558 第二轮 S1);取消后锁下跑 abort-round.mjs 把
  该轮任务标 aborted(否则 pi-durable 框架在下次任意引擎开库时把它改回
  pending 续跑、可能静默花真钱而页面显示已取消——#558 评审记一笔 12);
- 一切失败面与 admin 取消落台账(_ops_store.append_ledger;轮次失败≠工件
  灭失,规格 §3;九裁决 9:取消的轮次也可能已花真钱,留痕);成功面桥零追加
  (agent 侧 lib.sh 自记真实 usage,双记=回声);例外=内存峰值独立行
  (#139 挂账①:agent 侧无采集,桥侧 cgroup 读数是唯一记录,非回声);
- stderr 进度行([turn]/[tool],契约面)逐行回调 on_log(run_ops_round 接任务链
  SSE 的 task_log 事件)。

测试/P5 部署 seam:IP_RADAR_OPS_AGENT_CMD 覆盖命令体(shlex 切分;尾部轮号一位
不变)——后端 CI runner 无 node,单测用 python 假 agent 真过 spawn 层;契约门
(test_ops_output_contract)与 e2e 靠它换 faux 面 shim。缺省路径(薄壳链真 v2
引擎)的集成面由 #558 的集成测试盖(faux 载具,零网络零花费);v2 引擎本体另有
ops/agent-v2/tests/health-e2e.test.mjs。
"""

import contextlib
import json
import logging
import os
import re as _re
import shlex
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import quote as _urlquote

from . import _ops_store

logger = logging.getLogger(__name__)

# 测试缝:桥内一切墙钟取 _utcnow、等待走 _sleep(monkeypatch 面不掺 time 直接引用)。
def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


_sleep = time.sleep

# spawn 契约 argv(#558 切桥):缺省 = #583 薄壳 lock-proxy.mjs 代 v2 启动器(与 cron
# exec 行同一条路,见模块头);尾部轮号由 _agent_argv 调用方生成追加。
_DEFAULT_HEALTH_CMD = ["node", "--max-old-space-size=256",
                       "ops/agent-v2/lock-proxy.mjs", "ops/agent-v2/run-health.mjs"]
_DEFAULT_DISCOVER_CMD = ["node", "--max-old-space-size=256",
                         "ops/agent-v2/lock-proxy.mjs", "ops/agent-v2/run-discover.mjs"]

# 库锁冲突退出码(单源 ops/agent-v2/db-lock.mjs EXIT_DB_LOCKED;ENVELOPE.md 码表
# 新行,#579)。flock -E 16 把「锁冲突」与业务退出码分离,16 与 0/1/2/3 零交集。
_EXIT_DB_LOCKED = 16
# rc16 映射判据(#558 建议改7):引擎链的锁冲突 stderr 恒带此前缀(db-lock.mjs
# 拒跑出口三处逐字;16+无信封但无此前缀 = 来路不明的 16,按契约违背记 infra)。
_DB_LOCK_STDERR_MARK = "[v2-db-lock]"
# 取消收尾:SIGTERM 宽限(到点补 SIGKILL)与 30s 留痕窗(到点由看门狗记一行
# 台账,不强制关管道——读循环无上限,#558 第二轮 S1);abort 步上限(锁下标
# 中止是纯状态面,无模型调用)。
_GROUP_KILL_GRACE_S = 10
_GROUP_READ_CAP_S = 30
# 中止步 round_not_found 退出码(abort-round.mjs:轮尚未落库=无可中止,良性;
# #558 第二轮 S3/S7:单列退出码与「落库失败」区分——起跑前早点取消不再被记
# 成故障、误触部署核对;原 rc 1 与业务失败面同码不可辨)。
_EXIT_ABORT_NO_ROUND = 17
_ABORT_STEP_TIMEOUT_S = 60
# 新引擎轮任务种类闭集(孤儿扫描只认轮任务,子任务不单列:#558 建议改8;行号:
# ops/agent-v2/tasks/health-round.mjs:570、discover-round.mjs:60、add-round.mjs:73)
# → 台账类型列映射(健康轮=health、发现轮=discover、加源轮=add)。
_V2_ROUND_TASK_KINDS = {
    "ops-health-round": "health",
    "ops.discover-round": "discover",
    "ops.add-round": "add",
}

_REPO_ROOT = Path(__file__).resolve().parents[2]  # 仓根(agent CLI 的 cwd)
_STDERR_TAIL_CHARS = 300  # 失败面 stderr 尾部入错误消息(定位用,不倾倒)
_STDERR_KEEP_LINES = 20
# PR3a web_search(pi-web-access MCP)回退链:fallbackOn = 包的全部合法回退面
# (gemini-search.ts VALID_ROUTING_KINDS 闭集);duckduckgo keyless 起步、jina 可用性
# 门后置——选型 why 见 _round_env 注释(2026-10-24 裁定)。
_WEB_SEARCH_ROUTING = {
    "providers": ["duckduckgo", "jina"],
    "fallbackOn": ["transient", "quota", "network", "invalid-response", "unsupported"],
}


def new_round_id(round_type: str, now: datetime | None = None) -> str:
    """桥侧轮号生成(#558 切桥:轮号生成权从 v1 引擎内部搬进桥):<UTC 分钟戳>-<轮型>,
    与 cron 的 `date -u +%Y-%m-%d-%H%M` 同一个钟、同一个形状(v2 启动器形状律
    YYYY-MM-DD-HHMM-<type>,非法形状 exit 1 bad_round)。墙钟取 _utcnow(测试缝)。"""
    stamp = (now or _utcnow()).strftime("%Y-%m-%d-%H%M")
    return f"{stamp}-{round_type}"


def _wait_next_minute(now: datetime | None = None,
                      cancel_token=None) -> dict | None:
    """等到下一个 UTC 分钟边界(撞号重生成轮号用;#558 建议改6)。等待发生在
    ops 车道线程内(至多 ~60s,车道互斥面本来就在等);测试缝 = monkeypatch
    本函数或模块级 _sleep/_utcnow。等待期间点取消(#558 第二轮 S6):返回
    {"cancelled": True},调用方不再拉起引擎(否则拉起 0.2s 后又被 SIGTERM,
    再跑一次多半空转的中止步);未取消返回 None。"""
    now = now or _utcnow()
    _sleep(60.0 - now.second - now.microsecond / 1_000_000 + 0.05)
    if cancel_token is not None and cancel_token.is_cancelled():
        return {"cancelled": True}
    return None


def _agent_argv(round_type: str, round_id: str) -> list[str]:
    """完整 argv = 命令体(契约缺省=按轮型/IP_RADAR_OPS_AGENT_CMD 覆盖)+ 轮号一位
    (#558 修约:不再传 input 那一位;发现轮补 --model,agent-config 现读——
    cron 同源同款,run-discover real 面无缺省 resolve;未配置时缺位交引擎
    用法错 exit 2 兜,桥不另设校验闸)。"""
    override = os.environ.get("IP_RADAR_OPS_AGENT_CMD", "").strip()
    cmd = shlex.split(override) if override else list(
        _DEFAULT_HEALTH_CMD if round_type == "health" else _DEFAULT_DISCOVER_CMD)
    argv = cmd + [round_id]
    if round_type == "discover" and not override:
        from . import _ops_config  # 惰性(同 _round_env):无 agent-config 依赖的调用面(测试)免读盘
        model = (_ops_config.read_config().get("model_discover") or "").strip()
        if model:
            argv += ["--model", model]
    return argv


def _sqlite_ro_uri(db_path: Path) -> str:
    """file: URI,路径段带转义(#558 评审记一笔 17:?/# 等特殊字符进路径会破
    URI 解析;quote 逐段转义,safe 保留斜杠;query 串在转义段之外)。"""
    return f"file:{_urlquote(str(db_path))}?mode=ro"


def _round_id_taken(round_id: str) -> bool:
    """轮号占用查(只读,#558 建议改6):盘上镜像件在(rounds/<轮号>/state.json),
    或新引擎库里有该轮号的任意任务记录(live 或终态——先后复用两种情形:
    几秒内失败重触、手触撞定时窗跑完后 cron 复用重放)。record 是 JSON 串,
    roundId 以 `"roundId":"<id>"` 子串匹配(引擎 JSON.stringify 无空格,形状律
    钉死轮号字符集=数字/横杠/字母,LIKE 通配符不出现)。查不了的形态(库缺/
    打不开/表缺)= 当未占,不猜——引擎侧同号 prior 任务复用仍是最后兜底。"""
    if (_ops_store.ops_root() / "rounds" / round_id / "state.json").is_file():
        return True
    db = v2_db_path()
    if not db.is_file():
        return False
    try:
        con = sqlite3.connect(_sqlite_ro_uri(db), uri=True)
    except sqlite3.Error:
        return False
    try:
        row = con.execute("SELECT 1 FROM tasks WHERE record LIKE ? LIMIT 1",
                          (f'%"roundId":"{round_id}"%',)).fetchone()
        return row is not None
    except sqlite3.Error:
        return False
    finally:
        try:
            con.close()
        except sqlite3.Error:
            pass


# N2(#558 第二轮记一笔):中止步 subprocess.run(timeout) 超时只杀 lock-proxy 这个
# node,flock/abort-round 孙进程留在后端进程组里跑到自己结束——影响小,本票不做组杀。
def _abort_v2_round(round_id: str, env: dict | None = None) -> str | None:
    """取消收尾(#558 主会话令,评审记一笔 12):锁下跑 abort-round.mjs(薄壳链
    flock -n;引擎 abortTask 给该轮任务标 aborted,abort handler 在下次引擎
    开库续跑面把 rounds/<轮号>/state.json 镜像写成 aborted——#415 面;本步只
    落标记不等 handler,避免在本进程 resume 触发别的孤儿任务起跑)。返回
    None=标记落库;str=台账行后缀文案,不拦取消本身:#558 第二轮 S3——
    rc 17(轮尚未落库)=良性「无可中止任务」;rc 16/3/137/超时=「中止标记
    落库失败」并带后果(该轮可能被下次引擎续跑);其余 rc 照实不带「落库失败」。"""
    argv = ["node", "--max-old-space-size=256", "ops/agent-v2/lock-proxy.mjs",
            "ops/agent-v2/abort-round.mjs", round_id]
    try:
        proc = subprocess.run(argv, cwd=str(_REPO_ROOT), capture_output=True,
                              text=True, encoding="utf-8", errors="replace",
                              env=env if env is not None else _spawn_env(),
                              timeout=_ABORT_STEP_TIMEOUT_S)
    except subprocess.TimeoutExpired as e:
        return (f"中止标记落库失败:abort 步超时({_ABORT_STEP_TIMEOUT_S}s): "
                f"{e!r}(该轮可能被下次引擎续跑)")
    except OSError as e:
        return f"abort 步失败: {e!r}"
    tail = (proc.stderr or "").strip()[-_STDERR_TAIL_CHARS:] or "(stderr 空)"
    if proc.returncode == _EXIT_ABORT_NO_ROUND:
        return "无可中止任务(轮尚未落库)"  # 良性:没有任务就没有东西可续跑
    if proc.returncode in (_EXIT_DB_LOCKED, 3, 137):
        return (f"中止标记落库失败:abort 步 rc={proc.returncode}: {tail}"
                "(该轮可能被下次引擎续跑)")
    if proc.returncode != 0:
        return f"abort 步 rc={proc.returncode}: {tail}"
    return None


def _round_env() -> dict[str, str]:
    """桥侧注入的契约 env(其余 SPAWN_CONTRACT_ENV 名经继承透传)。

    票 #140:agent-config.json(ops 树,_ops_config)每次 spawn 现读——
    配置优先,未配置回落继承的 effective env(env 兜底链不动,override 灌
    key 语义保持);模型名未配置时不注入(继承透传 operator 的 OPS_MODEL_*,
    都无则 models.mjs 缺省)。改完即生效,无需重启。
    """
    from . import _paths  # 惰性导入沿旧位(#406:_paths 不牵源发现链,零成本)
    from . import _ops_config

    root = _ops_store.ops_root()
    cfg = _ops_config.read_config()
    env = {
        "DOCS_ROOT": str(root.parent),
        "PRECEDENTS_DIR": str(root / "precedents"),
        "LEDGER_FILE": str(root / "ledger.md"),
        # 2026-10-26:C4 白名单剔 LANG→子进程 bash 退 C locale,%q 对 CJK 输出 ANSI-C 包裹致 rg 解析炸(健康轮 SYNTH 全灭回归);bash 面 locale 敏感行为需确定性:继承操作员 LANG,缺省 C.UTF-8。
        "LANG": os.environ.get("LANG") or "C.UTF-8",
        "OPS_EVAL_PY": sys.executable,
        "OPS_DATA_DIR": str(_paths.data_dir()),
    }
    if cfg.get("model_health"):
        env["OPS_MODEL_HEALTH"] = cfg["model_health"]
    if cfg.get("model_discover"):
        env["OPS_MODEL_DISCOVER"] = cfg["model_discover"]
    # 票 #143(ADR 0005 裁②):配置面 key(api_keys + 旧 zai_api_key alias)→
    # 每次 spawn 物化合并 auth.json 落 ops 树(pi auth.json 同形),OPS_AUTH 指它
    # (models.mjs 读面 #143 起逐家);零 key 配置 → 不物化不注入(回落
    # ~/.pi/agent/auth.json / 各家 env 链,#140 行为零回归)。零硬闸:不在此设
    # 任何成本/供应商门(裁③)。
    keys = _ops_config.effective_keys()  # 配置面逐家(含旧 alias;不含 env)
    if keys:
        auth_path = root / "auth.json"
        _ops_store.atomic_write_text(auth_path, json.dumps(
            {pid: {"type": "api_key", "key": key} for pid, key in keys.items()},
            ensure_ascii=False, indent=2) + "\n")
        auth_path.chmod(0o600)  # C4 附带(#196):密钥件 0600 钉住契约(mkstemp 已隐式,防漂移)
        env["OPS_AUTH"] = str(auth_path)
    zai = keys.get("zai-coding-cn") \
        or os.environ.get("ZAI_CODING_CN_API_KEY", "").strip()
    if zai:
        env["ZAI_CODING_CN_API_KEY"] = zai  # zai env 兜底链不动(stored credential 优先)
    # PR3a 发现通道扩槽:tool_keys.jina(agent-config)→ JINA_API_KEY 注入
    # (web_search 的 jina provider 消费——pi-web-access 包自读 env;与
    # ZAI_CODING_CN_API_KEY 同型:配置优先,改完即生效;未配置不注入,
    # override 灌 env 经继承透传保持兜底链)。
    jina = (cfg.get("tool_keys") or {}).get("jina")
    if jina and jina.strip():
        env["JINA_API_KEY"] = jina.strip()
    # PR3a web_search 引擎 = pi-web-access MCP(2026-10-24 用户令「用 pi-web-access
    # 实现网络搜索」,https://pi.dev/packages/pi-web-access;pin 0.44.0)。provider 路由
    # 配置单源 web-search.json:物化进 ops 树 + PI_CODING_AGENT_DIR 指路(auth.json
    # 同型判例;包自读,tools.mjs 不读)。选型 why:显式回退链 duckduckgo(keyless,
    # isDuckDuckGoAvailable()≡true,零配置一发即活,离线确定性优先)→ jina(可用性
    # = jinaApiKey/JINA_API_KEY,充值/配置后自然入链);零配置 Exa MCP 需运行时拉起
    # 外部进程,不入链。每次 spawn 现读物化 = 改完即生效。
    web_cfg = {"searchRouting": dict(_WEB_SEARCH_ROUTING)}
    if env.get("JINA_API_KEY"):
        web_cfg["jinaApiKey"] = env["JINA_API_KEY"]  # 包的 web-search.json 键名(jinaApiKey)
    _ops_store.atomic_write_text(
        root / "web-search.json",
        json.dumps(web_cfg, ensure_ascii=False, indent=2) + "\n")
    (root / "web-search.json").chmod(0o600)  # C4 附带(#196):jinaApiKey 承载件 0600 钉住
    env["PI_CODING_AGENT_DIR"] = str(root)
    return env


# C4(#196)spawn env 白名单:契约单源 = ops/pipeline-core/agent.mjs SPAWN_CONTRACT_ENV
# (OPS_*/PI_* 前缀名 + 精确名 ZAI_CODING_CN_API_KEY/JINA_API_KEY/GH_TOKEN/
# DOCS_ROOT/PRECEDENTS_DIR/LEDGER_FILE/IP_RADAR_ALERT_URLS)。此前
# {**os.environ, **_round_env()} 全量继承把 ADMIN_PASSWORD/JWT_SECRET 等
# 仓外密钥全传子进程,违 least-privilege(arch 评审 C4)。契约外一概不透传;
# 改契约表须同步本面 + test_ops_rounds 白名单对拍(独立真源)。运行必需非密钥
# 面:PATH/HOME(node/gh CLI 找位)、TMPDIR(os.tmpdir)、IP_RADAR_DATA_DIR
# (数据面单根,_ops_store 同名回路面)。IP_RADAR_ALERT_URLS = #184 finding
# webhook 出口契约员(与 backend _alerts.push 双消费面,agent 侧自读),保留。
_SPAWN_ENV_EXACT = frozenset({
    "PATH", "HOME", "TMPDIR",
    "GH_TOKEN", "IP_RADAR_DATA_DIR", "IP_RADAR_ALERT_URLS",
    "ZAI_CODING_CN_API_KEY", "JINA_API_KEY",
    "DOCS_ROOT", "PRECEDENTS_DIR", "LEDGER_FILE",
})
_SPAWN_ENV_PREFIXES = ("OPS_", "PI_")


def _spawn_env() -> dict[str, str]:
    """白名单 env 构造(C4 #196):契约面+运行必需面,叠加 _round_env 桥注入
    (override 语义保持:桥注入赢白名单面)。"""
    base = {k: v for k, v in os.environ.items()
            if k in _SPAWN_ENV_EXACT or k.startswith(_SPAWN_ENV_PREFIXES)}
    return {**base, **_round_env()}


def _infra(round_type: str, message: str) -> dict:
    """infra 兜底信封 + 台账行(契约违背/Popen 失败;不静默丢弃)。"""
    _ops_store.append_ledger(round_type, "—", "—", f"spawn error_code=infra; {message}")
    return {"ok": False, "round": round_type,
            "error": {"code": "infra", "message": message}}


def _drain_stderr(proc, on_log):
    """stderr 泵线程(spawn_round/_spawn_resume 共用):tail 留痕 + on_log 进度回调,
    回调炸不截断泵(进度面尽力而为)。"""
    stderr_lines: deque[str] = deque(maxlen=_STDERR_KEEP_LINES)

    def _drain() -> None:
        for line in proc.stderr:
            line = line.rstrip("\n")
            stderr_lines.append(line)
            if on_log is not None:
                try:
                    on_log(line)
                except Exception:
                    logger.warning("ops on_log 回调失败", exc_info=True)

    reader = threading.Thread(target=_drain, daemon=True, name="ops-round-stderr")
    reader.start()
    return stderr_lines, reader


def _stdout_envelope(stdout_text: str) -> dict | None:
    """轮次 CLI stdout 单行 JSON 信封解析(契约违背返回 None;两 spawn 面共用)。"""
    lines = [ln for ln in stdout_text.splitlines() if ln.strip()]
    if len(lines) != 1:
        return None
    try:
        parsed = json.loads(lines[0])
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def spawn_round(
    round_type: str,
    input_text: str = "",
    *,
    on_log: Optional[Callable[[str], None]] = None,
    cancel_token=None,
) -> dict:
    """拉起运营 agent CLI 一轮,返回轮次信封(dict)。

    input_text 参数保留但忽略(#558 切桥:路由面 input 校验已转可选,接口形状
    不变防前后端错拍;新引擎不收输入文本;缺省空串——#558 评审记一笔 18)。
    轮号由桥生成(new_round_id;撞号守卫见下)。成功面:agent stdout 单行 JSON
    透传;失败面(ok=false)原样透传且 error.code/pkg 追加台账行;库锁冲突
    (rc=16 且 stderr 带 [v2-db-lock] 标记,#579)→ db_locked 信封,不记 infra;
    契约违背(exit 2/非单行/形状非法/来路不明的 16)→ infra 兜底;
    cancel_token 已取消(CancelToken,任务链 cancel 路由)→ 杀整进程组 + 锁下标
    中止该轮(abort-round.mjs,见 _abort_v2_round),返回 {"cancelled": True}
    (台账留痕,九裁决 9)。
    轮号撞同一分钟(#558 建议改6):起跑前只读查占用(rounds/<轮号>/state.json
    在,或新引擎库里有该轮号的任意任务记录);被占等到下一分钟边界重新生成,
    再被占按「轮次进行中」拒(db_locked 信封)。
    """
    round_id = new_round_id(round_type)
    if _round_id_taken(round_id):
        waited = _wait_next_minute(cancel_token=cancel_token)
        if waited is not None:  # 等下一分钟期间点取消:引擎不拉起(#558 第二轮 S6)
            _ops_store.append_ledger(
                round_type, "—", "—",
                f"admin 取消 round={round_id}:等待下一分钟期间取消,引擎未拉起")
            return {"cancelled": True, "round": round_type}
        round_id = new_round_id(round_type)
        if _round_id_taken(round_id):
            _ops_store.append_ledger(
                round_type, "—", "—",
                f"spawn 拒跑:轮号 {round_id} 已被占用(同分钟多次启动,#558 撞号守卫)")
            return {"ok": False, "round": round_type,
                    "error": {"code": "db_locked",
                              "message": f"轮号 {round_id} 已被占用(同分钟多次启动),轮次进行中;请稍后重试"}}
    argv = _agent_argv(round_type, round_id)
    try:
        env = _spawn_env()  # C4(#196):显式白名单,废止 {**os.environ} 全量继承
    except RuntimeError as e:  # agent-config.json 坏文件(读面显式报错不静默)
        return _infra(round_type, f"agent 配置读取失败: {e}")
    try:
        # ops 树形状先行（裁④一个根；幂等建目录+表头）——判例注入（lib.sh rg
        # 对 PRECEDENTS_DIR）在空树也须能跑，目录缺失会伪装成 rg rc=2 基础设施
        # 故障（T2 Minor-3：无证据≠清白）
        _ops_store.init_ops_tree()
        # start_new_session(#558 补充一):v2 缺省链 = 代理 node → flock → 引擎 node
        # 三层,全部继承本进程的 stdout/stderr 管道——引擎不退出则 read() 不结束,
        # 且只 terminate 直接子进程(代理)会留下 flock+引擎照跑、库锁不释。独立
        # 进程组让取消/兑底可整组杀(health-e2e.test.mjs #415 判例 process.kill(-pid))。
        proc = subprocess.Popen(
            argv, cwd=str(_REPO_ROOT), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8",
            errors="replace", env=env, start_new_session=True)
    except OSError as e:  # 如 node 不在 PATH(P5 镜像未装时的显式失败面)
        return _infra(round_type, f"agent 拉起失败: {e}")

    # C1(#196):Popen 后整段异常逃生而 → 终止子进程防孤儿(任务兑底在
    # 线程入口 _settle_crash,不在此重复收口)
    try:
        stderr_lines, reader = _drain_stderr(proc, on_log)  # 两 spawn 面共用泵(终审 smell 收口)

        cancelled = threading.Event()
        cancel_flags: dict[str, bool] = {}

        def _signal_group(sig: signal.Signals) -> None:
            # 整组信号:组号 = proc.pid(start_new_session 定死;不经 os.getpgid——
            # 代理先死时它对死 pid 抛 ProcessLookupError 退化成空操作,而「代理死、
            # flock+引擎还活」正是最需要组杀的时刻,#558 评审建议改4)。组已散
            # (成员死光)时 killpg 报 ESRCH,零动作即正确;非 POSIX 面(无 killpg)
            # 回落直接子进程。
            try:
                os.killpg(proc.pid, sig)
            except (OSError, AttributeError):
                with contextlib.suppress(OSError):
                    (proc.terminate if sig == signal.SIGTERM else proc.kill)()

        def _sigkill_watchdog() -> None:
            # SIGTERM 后 _GROUP_KILL_GRACE_S 补 SIGKILL(链上工具子进程可忽略/
            # 延后 SIGTERM,SIGKILL 保管道关闭、读循环不再无限阻塞,#558 建议
            # 改5)。SIGKILL 不以 proc.poll() 为前提:SIGTERM 后直接子进程可能
            # 已死而孙代仍撑管道,组号在组有成员时恒有效、组散则 ESRCH 零动作
            # (评审返工实测:sleep-tree-ignore 面,代理死+孙活,门 poll 会漏杀)。
            # SIGKILL 后 30s 读循环仍未收口(done 未置)= 管道未关:本线程当场
            # 记台账留痕(#558 第二轮 S1:主线程阻塞在 read() 永不返回,由它写
            # 这行的话恰恰在该出现的场景永远写不出来);「不强制关管道」是有意
            # 的(留痕不截断,本票不做强制关)。
            _sleep(_GROUP_KILL_GRACE_S)
            _signal_group(signal.SIGKILL)
            _sleep(max(0.0, _GROUP_READ_CAP_S - _GROUP_KILL_GRACE_S))
            if not done.is_set():
                cancel_flags["pipe_stuck"] = True
                _ops_store.append_ledger(
                    round_type, "—", "—",
                    f"admin 取消 round={round_id}:取消后 {_GROUP_READ_CAP_S}s 管道未关"
                    "(组内仍有进程未随 SIGTERM/SIGKILL 退出)")

        done = threading.Event()

        def _watch_cancel() -> None:
            # 不以「直接子进程还活着」为观察前提(#558 评审建议改4):代理先死而
            # flock/引擎还活时管道仍被孙代撑住,取消照样要整组杀——组号=proc.pid
            # 在组还有成员时恒有效(组散 = ESRCH 零动作,即全死光,无须再杀)。
            # done 在收口后置位,watcher 退出(join 帽内)。
            while not done.is_set():
                if cancel_token is not None and cancel_token.is_cancelled():
                    cancelled.set()
                    _signal_group(signal.SIGTERM)
                    threading.Thread(target=_sigkill_watchdog, daemon=True,
                                     name="ops-round-sigkill-watchdog").start()
                    return
                time.sleep(0.2)

        watcher: Optional[threading.Thread] = None
        if cancel_token is not None:
            watcher = threading.Thread(target=_watch_cancel, daemon=True,
                                       name="ops-round-cancel")
            watcher.start()

        stdout_text = proc.stdout.read()
        proc.stdout.close()
        rc = proc.wait()
        done.set()
        reader.join(timeout=5)
        if watcher is not None:
            watcher.join(timeout=5)

        if cancelled.is_set():
            # 「取消后 30s 管道未关」的台账行由看门狗当场写(#558 第二轮 S1)——
            # 本线程能走到这里=管道已关,那个场景本线程看不见。
            # 取消收尾(#558 主会话令,评审记一笔 12):锁下标中止该轮——不标的话,
            # pi-durable 框架在下次任意引擎开库时把 running 改回 pending 续跑
            # (scheduler.js open 恢复语义),可能静默花真钱而页面显示已取消。
            # 失败不拦取消本身(台账留一行)。
            abort_err = _abort_v2_round(round_id, env)
            note = f"admin 取消 round={round_id}(无轮次信封;已花用量未知,九裁决 9 留痕)"
            if abort_err is not None:
                note += f";{abort_err}"  # 后缀含良性/落库失败区分(#558 第二轮 S3)
            _ops_store.append_ledger(round_type, "—", "—", note)
            return {"cancelled": True, "round": round_type}

        envelope = _stdout_envelope(stdout_text)
        if rc == _EXIT_DB_LOCKED and envelope is None \
                and any(_DB_LOCK_STDERR_MARK in ln for ln in stderr_lines):
            # #579 库锁冲突拒跑:引擎链 stdout 零信封(拒跑发生在轮次开始前),
            # stderr 一句话(含只读查得的在飞任务;恒带 [v2-db-lock] 前缀,
            # db-lock.mjs 拒跑出口三处逐字)。单独认 16 返回 db_locked 信封
            # (错误码闭集词,error-codes.mjs),不记 infra(#558 补充一);
            # 判据带前缀(#558 建议改7):16+无信封但无前缀 = 来路不明的 16,
            # 按契约违背走 infra。台账留一行与失败信封路径同形(拒跑事实留痕)。
            tail = " | ".join(list(stderr_lines)[-3:])[-_STDERR_TAIL_CHARS:]
            _ops_store.append_ledger(round_type, "—", "—",
                                     "spawn error_code=db_locked(库锁冲突拒跑,#579)")
            return {"ok": False, "round": round_type,
                    "error": {"code": "db_locked",
                              "message": f"另一引擎进程持有库锁,轮次进行中; {tail or '(stderr 空)'}"}}
        if envelope is None or "ok" not in envelope:
            tail = " | ".join(list(stderr_lines)[-3:])[-_STDERR_TAIL_CHARS:]
            return _infra(round_type, f"轮次信封契约违背(rc={rc},stdout 非单行 JSON 含 ok): "
                                      f"{tail or '(stderr 空)'}")
        ok = envelope.get("ok")
        if rc == 0 and ok is True:
            return envelope  # 成功面:agent 侧已记账(lib.sh),桥零追加
        err = envelope.get("error")
        if rc == 1 and ok is False and isinstance(err, dict) \
                and isinstance(err.get("code"), str):
            pkg = envelope.get("pkg")
            note = f"spawn error_code={err['code']}" + (f"; pkg={pkg}" if pkg else "")
            _ops_store.append_ledger(round_type, "—", "—", note)
            return envelope
        return _infra(round_type, f"轮次信封形状非法(rc={rc}, ok={ok!r})")
    except BaseException:
        # 异常逃生不留守孤儿 agent 链(整组杀,同取消路径);发信号门槛=
        # returncode is None(#558 第二轮 S2:proc.wait() 已回收后再对组发信号,
        # pid 可能已被复用、打中无关进程组——CPython Popen.send_signal 同门槛
        # bpo-38630;「代理死但未回收」仍是 None,组杀照发);看门狗守护线程照起
        # (组里钉子进程也被 SIGKILL 兑底);done 先置位——watcher 退出不再空转,
        # 看门狗也不会把取消留痕行记到非取消路径头上。
        if proc.returncode is None:
            _signal_group(signal.SIGTERM)
        done.set()
        threading.Thread(target=_sigkill_watchdog, daemon=True,
                         name="ops-round-sigkill-watchdog").start()
        raise


# ── P5 #167 boot 恢复扫描(C稿 §4.6;轮次路由语义零改动——独立恢复面)──────────
# backend lifespan 启动时扫描 rounds/*/state.json 的 in_flight 轮:
#   ① 龄 >16h(2×8h cron)→ 标 FAILED(infra, stale)+台账(陈旧快照无恢复意义);
#   ② 自动恢复已用尽(resume_count≥1)→ 标 FAILED(infra)+台账留 replay 提示,
#      交人(每轮至多一次自动恢复);
#   ③ 其余 → 后台拉起 pipeline.mjs resume(经串行车道:借 manager.start_ops_round
#      占道,恢复轮与手动/cron 轮同一互斥面;stderr stage 行经 ops_log 进 SSE)。
# 恢复三规则在 pipeline.mjs resume 侧实施(脚本步幂等重入/工件齐补门不重花
# token/工件缺重跑);本面只做准入裁决与处置留痕。永不抛异常(启动面尽力而为;
# 处置失败轮保持 in_flight,下次 boot 再扫)。
# #558 切桥:另加一条只读读新引擎 SQLite 的路(scan_v2_orphan_rounds)——v2 轮
# 真源是 agent-v2.sqlite,硬杀任务停在中途态,对 state.json 面全盲。孤儿(在飞
# 状态集 + startedAt 距今 >16h)只如实显示 + 台账留痕,不自动判死、不自动续跑
# (裁决 #558:判死权在框架 restartLimit→parked,自动 resume=下个 cron tick 的
# 既定约定 ADR 0012 定案 5,boot 抢着收会造第二个收尾人)。v1 面与 v2 面并存
# 互不混淆,退役票 #559 再删 v1 面。
_RESUME_ARGV_HEAD = ["node", "--max-old-space-size=256",
                     "ops/pipeline-core/pipeline.mjs", "resume"]
_STALE_HOURS = 16.0        # 2× 8h cron 周期(C稿 §4.6 规则 5)
_REPLAY_DIR_RE = _re.compile(r"-r\d+$")  # 重放目录不入恢复(终态语义,pipeline 侧已终态化)


def scan_inflight_rounds(now: datetime | None = None) -> list[dict]:
    """纯读扫描:rounds/*/state.json 的 in_flight 轮 → 处置建议清单。

    action ∈ {resume, fail_stale, fail_twice, skip_unreadable};-rN 重放目录
    与非 in_flight 轮不入清单。age_h=None 表示 updated_at 不可解析(按 stale 处置:
    无证据≠清白,不赌陈旧态可恢复)。
    """
    root = _ops_store.ops_root() / "rounds"
    if not root.is_dir():
        return []
    now = now or datetime.now(timezone.utc)
    rows: list[dict] = []
    for d in sorted(root.iterdir()):
        if not d.is_dir() or _REPLAY_DIR_RE.search(d.name):
            continue
        sp = d / "state.json"
        if not sp.is_file():
            continue
        try:
            state = json.loads(sp.read_text(encoding="utf-8"))
        except ValueError:
            rows.append({"round_id": d.name, "dir": d,
                         "action": "skip_unreadable"})
            continue
        if not isinstance(state, dict) or state.get("status") != "in_flight":
            continue
        try:
            updated = datetime.fromisoformat(str(state.get("updated_at")))
            if updated.tzinfo is None:
                updated = updated.replace(tzinfo=timezone.utc)
            age_h = (now - updated).total_seconds() / 3600.0
        except ValueError:
            age_h = None
        if age_h is None or age_h > _STALE_HOURS:
            rows.append({"round_id": d.name, "dir": d, "action": "fail_stale",
                         "age_h": age_h})
        elif (state.get("resume_count") or 0) >= 1:
            rows.append({"round_id": d.name, "dir": d, "action": "fail_twice"})
        else:
            rows.append({"round_id": d.name, "dir": d, "action": "resume"})
    return rows


# ── #558 切桥:boot 扫描加读新引擎(agent-v2)SQLite 的孤儿轮 ─────────────────
# 在飞状态闭集:pi-durable LIVE_STATUSES 原样(scheduler.js:10;open 扫描面
# scheduler.js:184-187 同集;db-lock.mjs LIVE_TASK_STATUSES 同表抄录)。漏一个词,
# 孤儿就少报一类(诊断口径与「开库即抢」的改写面一字不差)。
_V2_LIVE_STATUSES = ("pending", "running", "waiting", "sleeping", "completing")
# 库落位推导与新引擎同一套(resolveDbPath,ops/agent-v2/db-path.mjs):OPS_V2_DB
# 覆盖,否则 DOCS_ROOT/ops/agent-v2.sqlite——桥的 ops_root() 即 $IP_RADAR_DATA_DIR/ops,
# 与 _round_env 注入的 DOCS_ROOT 同源,两边推导不漂。
_V2_DB_NAME = "agent-v2.sqlite"


def v2_db_path() -> Path:
    """新引擎库路径(OPS_V2_DB 覆盖,否则 ops 树下 agent-v2.sqlite;db-path.mjs
    resolveDbPath 同一套推导)。"""
    override = os.environ.get("OPS_V2_DB", "").strip()
    if override:
        return Path(override)
    return _ops_store.ops_root() / _V2_DB_NAME


def scan_v2_orphan_rounds(now: datetime | None = None) -> list[dict]:
    """纯只读扫描新引擎库的孤儿轮(硬杀后停在中途态的任务)。

    Python 标准库 sqlite3,以只读 file: URI 打开(路径段带转义,_sqlite_ro_uri;
    WAL 库只读打开不与写方抢锁,db-lock.mjs liveTasksReport 同款)。孤儿判定 =
    kind ∈ 轮任务种类闭集(#558 建议改8:子任务如 model-round 不单列)且
    status ∈ 在飞状态闭集 且 startedAt 距今 >16h(与 v1 面同阈值:_STALE_HOURS,
    2×8h cron 周期);同一轮号只出一行(去重)。返回 {round_id, kind, status,
    started_at, age_h} 清单;处置权不在本面——调用方(recover_inflight_rounds)
    只如实显示 + 台账留痕。

    startedAt 字段位置与格式以 pi-durable 的 TaskRecord 类型定义为准
    (ops/node_modules/@earendil-works/pi-durable/dist/types.d.ts:612-617:
    记录**顶层**可选字段、**毫秒数**,事务层 #stampTimes 首次转 running 时盖——
    transaction.js #stampTimes;#558 评审抓过读错 record.state.startedAt 当
    ISO 串,生产上每行被当「缺起跑时间」跳过、孤儿恒报空的静默失效)。
    startedAt 缺失/不可解析的行不判孤儿——无证据不虚记年龄(哲学②;但当
    「无证据」是读错地方造成时就是静默失效,故出处钉在此)。

    库不存在/打不开/tasks 表缺席/record 非 JSON:记日志、当没有孤儿,不炸启动
    (启动面尽力而为)。只读纪律:mode=ro 打不开写路径,函数全程零写(变异④靶)。
    """
    db_path = v2_db_path()
    if not db_path.is_file():
        logger.info("boot 扫描 v2:%s 不存在(新引擎从未起过),无孤儿", db_path)
        return []
    now = now or _utcnow()
    try:
        con = sqlite3.connect(_sqlite_ro_uri(db_path), uri=True)
    except sqlite3.Error as e:
        logger.warning("boot 扫描 v2:库打不开(%s),当没有孤儿,不猜", e)
        return []
    rows: list[dict] = []
    try:
        ph = ",".join("?" for _ in _V2_LIVE_STATUSES)
        try:
            cur = con.execute(
                f"SELECT id, kind, status, record FROM tasks WHERE status IN ({ph})",
                _V2_LIVE_STATUSES)
        except sqlite3.Error as e:  # 表缺席(空库/半建)等 schema 面
            logger.warning("boot 扫描 v2:tasks 表查不了(%s),当没有孤儿,不猜", e)
            return []
        seen_rounds: set[str] = set()
        for tid, kind, status, record in cur.fetchall():
            if isinstance(kind, str):
                try:
                    kind = json.loads(kind)  # pi-durable 列面=encodeIndexedString(JSON 编码串)
                except ValueError:
                    pass
            if kind not in _V2_ROUND_TASK_KINDS:
                continue  # 非轮任务种类(子任务如 model-round)不单列(#558 建议改8)
            try:
                rec = json.loads(record)
            except (ValueError, TypeError):
                continue  # record 非 JSON:无从取 roundId/startedAt,不猜
            round_id = (rec.get("input") or {}).get("roundId")
            started_at = rec.get("startedAt")  # 顶层毫秒数(docstring 出处;变异①靶)
            if not round_id or not isinstance(started_at, (int, float)) \
                    or isinstance(started_at, bool):
                continue  # 缺轮号/起跑时间或形状不对:不判孤儿(无证据即无话)
            try:
                started = datetime.fromtimestamp(started_at / 1000.0, tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                continue  # startedAt 不可解析:不判孤儿(不赌)
            age_h = (now - started).total_seconds() / 3600.0
            if age_h <= _STALE_HOURS:
                continue  # 刚起跑的轮不是孤儿(16h 阈值,变异③靶)
            rid = str(round_id)
            if rid in seen_rounds:
                continue  # 同一轮号只出一行(#558 建议改8)
            seen_rounds.add(rid)
            rows.append({"round_id": rid, "kind": kind, "status": status,
                         "started_at": str(started_at), "age_h": age_h})
    finally:
        try:
            con.close()
        except sqlite3.Error:
            pass
    return rows


def _mark_round_failed(rd: Path, state: dict, reason: str) -> None:
    """in_flight → FAILED(infra) 就地终态化(仅改 status/stage/updated_at 三行
    + boot_marked 留痕字段——pipeline.mjs state schema 只增不改;原子写)。"""
    state = dict(state)
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    state["status"] = "failed"
    state["stage"] = "FAILED"
    state["updated_at"] = now_iso
    state["boot_marked"] = {"code": "infra", "reason": reason,
                            "marked_at": now_iso}
    _ops_store.atomic_write_text(
        rd / "state.json",
        json.dumps(state, ensure_ascii=False, indent=2) + "\n")


def _spawn_resume(round_id: str, *, on_log: Callable[[str], None] | None = None,
                  env: dict | None = None) -> dict:
    """拉起 pipeline.mjs resume <round_id>(boot 恢复专用;不经 IP_RADAR_OPS_AGENT_CMD
    ——该覆盖面是轮次 spawn 契约「命令体+轮号」一位形,#558 后无 input 位)。
    返回轮次信封(同 spawn_round 单行 JSON 契约;形状违背 → infra 兜底信封)。"""
    argv = _RESUME_ARGV_HEAD + [round_id]
    try:
        proc = subprocess.Popen(
            argv, cwd=str(_REPO_ROOT), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8",
            errors="replace", env=env or _spawn_env())  # C4(#196):回落面同白名单
    except OSError as e:
        return _infra("health", f"resume 拉起失败: {e}")
    # C1(#196):Popen 后异常逃生 → 终止子进程防孤儿(收口在 _run_recovery_round)
    try:
        stderr_tail, reader = _drain_stderr(proc, on_log)  # 同 spawn_round 泵(终审 smell 收口)
        stdout_text = proc.stdout.read()
        proc.stdout.close()
        rc = proc.wait()
        reader.join(timeout=5)
        envelope = _stdout_envelope(stdout_text)
        if envelope is None or "ok" not in envelope:
            tail = " | ".join(list(stderr_tail)[-3:])[-_STDERR_TAIL_CHARS:]
            return _infra("health", f"resume 信封契约违背(rc={rc}): {tail or '(stderr 空)'}")
        if envelope.get("ok") is not True:
            err = envelope.get("error")
            if isinstance(err, dict):
                _ops_store.append_ledger(
                    "health", "—", "—",
                    f"boot 恢复失败 error_code={err.get('code')}; {err.get('message')}")
        return envelope
    except BaseException:
        if proc.poll() is None:
            proc.terminate()  # 异常逃生不留守孤儿 agent 进程
        raise


def _run_recovery_round(manager, round_id: str) -> None:
    """恢复轮线程入口:占串行车道(与手动/cron 轮同一互斥面)→ resume spawn → 收口。"""
    task, busy = manager.start_ops_round("health")
    if task is None:
        logger.warning("boot 恢复:车道忙(%s),%s 留待下次启动扫描", busy, round_id)
        return

    def on_log(line: str) -> None:
        manager.ops_log(task.id, line)

    # C1(#196):恢复轮线程入口同面兑底——占道后链上任何异常也落终态+放车道。
    # #411:兑底结构化——轮体在 ops_lane_guard 内运行(同 run_round;C1
    # 降级为 guard 内保险丝面,预期不可达)。
    with ops_lane_guard(manager, task, "health", label="boot 恢复轮线程"):
        try:
            env = _spawn_env()  # C4(#196):同 spawn_round 白名单面
        except RuntimeError as e:
            manager.finish_ops_round(task.id, "failed", f"agent 配置读取失败: {e}", "infra")
            return
        result = _spawn_resume(round_id, on_log=on_log, env=env)
        if result.get("ok") is True:
            manager.finish_ops_round(task.id, "done")
            return
        err = result.get("error") or {}
        manager.finish_ops_round(
            task.id, "failed",
            err.get("message") or json.dumps(result, ensure_ascii=False),
            err.get("code") if isinstance(err.get("code"), str) else "infra")


def recover_inflight_rounds(manager=None) -> list[dict]:
    """boot 处置入口(lifespan 调用;返回处置清单供测试/日志断言)。"""
    handled: list[dict] = []
    try:
        rows = scan_inflight_rounds()
    except Exception:
        logger.warning("boot 恢复扫描失败(轮次保持 in_flight,下次启动再扫)",
                       exc_info=True)
        return handled
    for row in rows:
        rid = row["round_id"]
        try:
            if row["action"] == "skip_unreadable":
                logger.warning("boot 恢复:state.json 不可解析,跳过 %s", rid)
                handled.append({**row, "done": False})
            elif row["action"] in ("fail_stale", "fail_twice"):
                state = json.loads((row["dir"] / "state.json")
                                   .read_text(encoding="utf-8"))
                _age = row.get("age_h")
                age = f"{_age:.1f}h" if _age is not None else "不可解析"
                reason = (f"in_flight 龄 {age}>16h(2×8h cron,stale)"
                          if row["action"] == "fail_stale"
                          else f"自动恢复已用尽(resume_count={state.get('resume_count')})")
                _mark_round_failed(row["dir"], state, reason)
                _ops_store.append_ledger(
                    "health", "—", "—",
                    f"boot 恢复:{reason} 标 FAILED(infra)——审计走 "
                    f"node ops/pipeline-core/pipeline.mjs replay {rid}(replay 可救,交人)")
                logger.info("boot 恢复:%s → FAILED(infra):%s", rid, reason)
                handled.append({**row, "done": True})
            elif row["action"] == "resume" and manager is not None:
                threading.Thread(
                    target=_run_recovery_round, args=(manager, rid),
                    daemon=True, name=f"ops-boot-resume-{rid}").start()
                logger.info("boot 恢复:%s → 后台 resume(车道互斥,SSE 可见)", rid)
                handled.append({**row, "done": True})
            elif row["action"] == "resume":
                logger.info("boot 恢复:%s 可 resume 但无 manager(测试面),跳过拉起", rid)
                handled.append({**row, "done": False})
        except Exception:
            logger.warning("boot 恢复处置失败:%s(轮保持 in_flight)",
                           rid, exc_info=True)
            handled.append({**row, "done": False})
    # v2 面(#558):只读扫新引擎库的孤儿轮,如实显示 + 台账留一行,不改状态、
    # 不续跑、不判死(裁决:孤儿处置=显示+留痕,判死权在框架/restart 恢复语义)。
    try:
        for row in scan_v2_orphan_rounds():
            rid = row["round_id"]
            note = (f"boot 恢复:v2 孤儿轮 {rid} 在飞 {row['age_h']:.1f}h>16h"
                    f"(status={row['status']},kind={row['kind']},"
                    f"startedAt={row['started_at']})——如实记录,不判死不续跑"
                    f"(#558:收尾权在框架,下个 cron tick resume 既定约定)")
            # 台账类型列跟着种类走(#558 建议改8;闭集映射见 _V2_ROUND_TASK_KINDS)
            _ops_store.append_ledger(_V2_ROUND_TASK_KINDS[row["kind"]], "—", "—", note)
            logger.warning("boot 扫描 v2:孤儿轮 %s(status=%s,龄 %.1fh)——台账已留痕",
                           rid, row["status"], row["age_h"])
            handled.append({**row, "source": "v2", "done": True})
    except Exception:
        logger.warning("boot 扫描 v2 孤儿面失败(当没有孤儿,下次启动再扫)",
                       exc_info=True)
    return handled


def _settle_crash(manager, task_id: str, exc: BaseException,
                  round_type: str = "health") -> None:
    """C1 兑底收口(#196):轮次线程链上未捕获异常(磁盘满 OSError 等)→
    任务落 failed 终态 + 释放串行车道,源 worker 车道不停摆至容器重启。
    失败原因照实三面留痕(task error/task_log/台账 best-effort——注入面自身
    在炸时台账可能再败,不赌),不吞异常信息;兑底自身再炸只记日志,
    绝不二次撕链(finish 最后走,车道必放)。"""
    reason = f"轮次线程异常兑底: {exc!r}"
    try:
        manager.ops_log(task_id, reason)
    except Exception:
        logger.exception("C1 兑底 ops_log 失败(task %s,原因已保 task error 面)", task_id)
    try:
        _ops_store.append_ledger(round_type, "—", "—",
                                 f"spawn error_code=infra; {reason}")
    except Exception:
        logger.exception("C1 兑底台账留痕失败(task %s;磁盘满等注入面未恢复时预期)", task_id)
    try:
        manager.finish_ops_round(task_id, "failed", reason, "infra")
    except Exception:
        # #411:本档降级为保险丝后手——ops_lane_guard 的 finally 保险丝会在
        # 本档失败后接手放道(预期不可达);若连保险丝也断,才是真正的
        # 「需人工介入」。
        logger.exception("C1 兑底 finish_ops_round 失败(task %s)——车道释放链断,ops_lane_guard 保险丝接手;若仍断需人工介入", task_id)


# ── #139 挂账①:轮次内存峰值采集(cgroup 读数,桥侧;agent 冻结面零触碰)──
# 冷启动验收 #5 需要轮次内存峰值,此前以 docker stats 人工替代(runbook §7);
# 挂账原判「agent 冻结面不可动」已过时(hotfix #196/C2 均动过本文件),改在
# 桥侧读容器自身 cgroup。cgroup v2 容器内 /sys/fs/cgroup/memory.peak 即容器
# 自创建累计高水位(单调不回落);cgroup v1 无此文件,回退
# memory/memory.max_usage_in_bytes(语义同为累计高水位)。两者皆不可读
# (开发机裸机无 cgroup 或无权限)→ None 不抛:缺读数≠零用量,绝不虚构
# (测量建言/宁少算)。路径钉模块常量:测试/P5 特殊拓扑 monkeypatch 此面。
_CGROUP_V2_PEAK = Path("/sys/fs/cgroup/memory.peak")
_CGROUP_V1_PEAK = Path("/sys/fs/cgroup/memory/memory.max_usage_in_bytes")


def read_memory_peak() -> int | None:
    """cgroup 内存峰值高水位读数(v2 → v1 回退;皆不可读 → None,不抛)。

    #139 挂账①(冷启动验收 #5;原 docker stats 人工替代口径见 runbook §7)。
    """
    for path in (_CGROUP_V2_PEAK, _CGROUP_V1_PEAK):
        try:
            return int(path.read_text(encoding="ascii").strip())
        except (OSError, ValueError):  # 缺文件/无权限/非整数(含解码错):回退下一面
            continue
    return None


def _record_memory_peak(round_type: str, base: int | None) -> None:
    """轮次收口面:内存峰值独立行入台账(#139 挂账①;best-effort 不抛)。

    行形状决定:独立行(append_ledger 既有 5 列)而非加列——台账表头 T4 冻结
    (node 侧 lib.sh ledger_append 首建同串),加列=改冻结契约;老行/agent 侧行
    无此列,前向兼容=缺行即缺省,不虚构。「成功面桥零追加」口径限 usage 双记
    =回声;内存峰值 agent 侧无采集(#139 立项缺口),本行是唯一记录,非回声。
    cgroup 峰值为累计高水位:终值>基线 → 轮内破高,终值即轮内峰值;相等 →
    轮内未破,终值是容器历史峰值上界,行内标注(不把上界虚构或轮内峰值)。
    写盘失败只记日志:收口链(finish/兑底)已走完,不得反向撕线程(C1 同判例)。
    """
    peak = read_memory_peak()
    if peak is None:
        return  # 缺读数不虚构:两代 cgroup 皆不可读(裸机开发机)→ 零行
    note = f"memory_peak_bytes={peak}"
    if base is not None and peak == base:
        note += f"(=轮始基线 {base},容器累计高水位,轮内未破)"
    try:
        _ops_store.append_ledger(round_type, "—", "—", note)
    except Exception:
        logger.warning("#139 内存峰值台账行写入失败(轮 %s,峰值 %d)",
                       round_type, peak, exc_info=True)


# ── #411 车道结构化收口:轮体退出未收口时,车道由 guard 兑底释放 ──────────────


@contextlib.contextmanager
def ops_lane_guard(manager, task, round_type: str, label: str = "ops 轮线程"):
    """轮体任意退出路径(正常 return/异常/BaseException)下车道必释的结构保证。

    #411 前:「占道后每条出口都要记得调 finish_ops_round」靠 6 处调用点的
    人肉约定维系,漏调即车道泄漏(源 worker 永久停摆,只剩 C1 人工兑底)。
    #411 后:轮体在 guard 内运行,收口变成结构保证——
    - 轮体已收口(任一路径调过 finish)→ guard 退出零追加(不改终态、
      不二次 finish、不多发事件);
    - 轮体抛 Exception → guard 就地走 C1(_settle_crash:failed/infra +
      三面留痕)并吞掉(线程入口语义,#196 原判例);BaseException 同样
      收口后再抛(VM 级退出不静默);
    - 退出时车道仍被本 task 持有(= 无任何出口调过 finish,或 C1 兑底链
      自身也断)→ 保险丝兜底 finish(failed/infra):C1 的「车道释放链
      断,需人工介入」档降级为预期不可达。

    测试替身(无 ops_lane_owner 面的 manager)按「无从判定」处理,不触发
    保险丝——替身无车道真身,其收口由 finished 记录断言。隐式契约(评审
    P3-2):未来替身若建模车道占用却不暴露 ops_lane_owner,保险丝会被静默
    跳过——建模车道的新替身必须暴露该面,勿依赖 getattr 容忍。"""
    try:
        yield
    except Exception as e:
        logger.exception("%s未捕获异常(task %s, round_type=%s)",
                         label, task.id, round_type)
        _settle_crash(manager, task.id, e, round_type)
    except BaseException as e:
        _settle_crash(manager, task.id, e, round_type)
        raise
    finally:
        lane_owner = getattr(manager, "ops_lane_owner", None)
        if lane_owner is not None and lane_owner() == task.id:
            reason = "结构性车道收口:轮体退出未收口(C1 兑底链全断,保险丝)"
            try:
                manager.ops_log(task.id, reason)
            except Exception:
                logger.exception("车道保险丝 ops_log 失败(task %s)", task.id)
            try:
                _ops_store.append_ledger(round_type, "—", "—",
                                         f"spawn error_code=infra; {reason}")
            except Exception:
                logger.exception("车道保险丝台账留痕失败(task %s)", task.id)
            try:
                manager.finish_ops_round(task.id, "failed", reason, "infra")
            except Exception:
                logger.exception(
                    "车道保险丝 finish_ops_round 失败(task %s)——车道释放链"
                    "断,需人工介入", task.id)


def run_round(manager, task, round_type: str, input_text: str) -> None:
    """ops 轮线程入口(路由侧 threading.Thread 拉起):spawn → 收口。

    ops 树形状初始化在 spawn_round 内(单一拼写,幂等)。任务态收口走
    manager.finish_ops_round(done/failed/cancelled;error_code =
    信封 error.code 九词闭集透传);stderr 行经 manager.ops_log 进任务链 SSE。
    #411:收口结构化——轮体在 ops_lane_guard 内运行,任何退出路径(含
    异常/漏调 finish)车道必释;C1 兑底保留为 guard 内的保险丝面(预期
    不可达,#196 原人肉兜底降级)。
    #139 挂账①:轮始记 cgroup 峰值基线,收口面 finally(一切含兑底/保险丝
    路径)写终值入台账(_record_memory_peak;冷启动验收 #5 的机读替代)。"""
    def on_log(line: str) -> None:
        manager.ops_log(task.id, line)

    peak_base = read_memory_peak()  # 轮始基线(容器累计高水位现值)
    try:
        with ops_lane_guard(manager, task, round_type):
            result = spawn_round(round_type, input_text, on_log=on_log,
                                 cancel_token=task.token)
            if result.get("cancelled"):
                manager.finish_ops_round(task.id, "cancelled")
                return
            if result.get("ok") is True:
                # 通知链挂点(#741):done → ITEMIZE manifest 喂状态机
                # (deduped 第 2 见推 / reopened 直接推 / 缺席键推恢复);
                # round_ok → 该轮型失败键推恢复。编排面吞异常。
                from . import _ops_notify
                rid = (result.get("pipeline") or {}).get("round_id")
                if rid:
                    _ops_notify.after_round(rid, round_type)
                _ops_notify.round_ok(round_type)
                manager.finish_ops_round(task.id, "done")
                return
            err = result.get("error") or {}
            from . import _ops_notify   # #741:失败 → 即时轮次失败通知
            _ops_notify.round_failed(round_type,
                                     err.get("code") if isinstance(err.get("code"), str) else "infra")
            manager.finish_ops_round(
                task.id, "failed",
                err.get("message") or json.dumps(result, ensure_ascii=False),
                err.get("code") if isinstance(err.get("code"), str) else "infra")
    finally:
        # #139 挂账①:一切收口路径(成功/失败/取消/兑底/保险丝)同写终值
        _record_memory_peak(round_type, peak_base)
