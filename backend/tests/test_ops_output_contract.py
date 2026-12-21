"""ops 跨目录产出契约对拍门(票 #413;架构评审候选⑤——ADR 0008 四层漏的那一层,不动金标层)。

契约:轮 CLOSE 后,UI 读面必有本轮报告件。#403(2026-10-24→11-22 静默断供)证明金标
只护 `rounds/<id>/` 轮目录树;「轮关必产出 UI 可读包」是**跨目录**契约——轮侧经后端桥
(`_ops_rounds._round_env` 注入 `DOCS_ROOT = ops_root().parent`)写
`<DOCS_ROOT>/ops/packages/`,UI 侧读 `ops_root()/packages/*.md`(`_ops_read.list_packages`,
即 GET /api/ops/packages 的函数体)。桥挪走,两侧各自全绿;引擎 CLOSE 漏写,只有 node 侧 selftest 在它自选的 opsRoot 下
会红——后端/UI 读面都无感(既有测试:
桥单测只断言 env 键值;selftest / agent-v2 测试断言的是测试**自己指定**的 opsRoot 下
有件),用户点开却看不到报告。

本门两条硬律(缺一即退化为又一侧的自证):
1. **真走桥**:经产品 `spawn_round` 拉起真 node 子进程——argv / cwd / env 全出自产品
   代码(`_agent_argv` / `_REPO_ROOT` / `_spawn_env` = 白名单 ∘ `_round_env`)。子进程的
   DOCS_ROOT 族只许来自桥:ambient 三名被指到诱饵目录(见 bridge_sandbox),测试里没有
   任何一处把 DOCS_ROOT 指向 `$IP_RADAR_DATA_DIR`。
2. **用 UI 读面函数断言**:`list_packages()` 出现按报告件命名契约(`reportNameOf`:
   `<date>-<type>-<HHMM>.md`)由本轮 round_id 推出的件,`read_package()` 读得到且正文含
   本轮 round_id。

引擎与模型面(#558 切桥):被测宿主两个缺省命令——#583 薄壳链 `lock-proxy.mjs →
flock → run-health.mjs` 与 `lock-proxy.mjs → run-discover.mjs`(与生产 cron exec 行
同一条路,deploy/ops-cron-v2*.sh)。两宿主 CLI 都有显式 `--fixtures DIR` 旗标(faux
模型面:零网络零花费,秒级;canned 回合目录 = 仓内 `fixtures/pipeline`,两型共用)。相对
缺省 argv 的唯一偏离 = 经 `IP_RADAR_OPS_AGENT_CMD` 测试缝多带 `--fixtures`;不带即真
provider(花钱、要凭证)——不是本门的被测面,真模型 E2E 另有 test_ops_rounds_e2e.py。
轮号由桥生成(<UTC 分钟戳>-<轮型>),shim 只接轮号一位;input 位已退役(#558)。

沙箱世界(全在 tmp_path):curl 替身(`feed_freshness` 走 PATH;冻结三锚点 = 仓内
`fixtures/pipeline/README.md` 配对契约)+ 判例与抑制规则两件夹具(同 README:SYNTH
canned 报告引用 `2026-06-01-golden-aggregator.md`,CLOSE 的 verify_cited_precedents
必须找得到它;R1 抑制规则配对 canned 假设数)。求值 CLI 不打桩:桥注入
`OPS_EVAL_PY = 本解释器`、`OPS_DATA_DIR = 空数据目录` → 矩阵真跑(空库)、锚巡检因库
未加载而降级旁路(ANCHOR_SWEEP degraded,轮仍成功;本门守的是 CLOSE 后的产出面,
不是巡检读数)。

本门的已知红因(诊断随断言输出):①引擎 CLOSE 漏写报告件;②桥断——DOCS_ROOT 不再
= `ops_root().parent`,报告件落到别处;③运营树 backend/ 或 frontend/ 轮内新增未提交改动(#1783 起
= 相对轮始基线的新增/变化;轮前已有脏不再算轮的账)→ 轮内 `sandbox_assert` 红线判轮失败
(sandbox_violation;引擎按设计)。

未覆盖(如实):resume 路径(与首轮同一 CLOSE 调用点;v2 侧由既有 node 测试盖
agent-v2/tests/discover-round.test.mjs、health-e2e.test.mjs)。
"""

import json
import os
import re
import shlex
import shutil
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent

# ── 冻结件期望值(独立真源,逐字;不从被测模块导入,防套套逻辑)──
# spawn 契约 argv(#558 切桥;test_ops_rounds.py 同源抄录):缺省 = #583 薄壳链
# (lock-proxy → flock → v2 引擎,与生产 cron exec 行同路)。本门经
# IP_RADAR_OPS_AGENT_CMD 测试缝换上的 shim = 同一命令体 + --fixtures(v2 两宿主的
# faux 模型面只认这个旗标,无 env 开关;canned 回合目录两型共用 = 仓内
# fixtures/pipeline:health canned 全相位、discover 只读 shortlist.json turns)。
HEALTH_CMD_BODY = ("node --max-old-space-size=256 ops/agent-v2/lock-proxy.mjs "
                   "ops/agent-v2/run-health.mjs")
DISCOVER_CMD_BODY = ("node --max-old-space-size=256 ops/agent-v2/lock-proxy.mjs "
                     "ops/agent-v2/run-discover.mjs")
PIPELINE_FIXTURES = "ops/pipeline-core/fixtures/pipeline"
# 报告件命名契约(ops/pipeline-core/pipeline/round-report.mjs reportNameOf;#741 起
# 包名统一轮号):<date>-<HHMM>-health → <date>-<HHMM>-health.md(轮 id 原样即件名)
_ROUND_ID_RE = re.compile(r"(\d{4}-\d{2}-\d{2})-(\d{4})-health")

# shim(#558 修约):桥追加参数 = 轮号一位($1;<UTC 分钟戳>-<轮型>),按轮号后缀分发
# 两宿主(相对 cwd = 仓根,桥的 Popen cwd;env 覆盖分支下桥不再追加 --model,shim 收到的
# 就是裸轮号)。IP_RADAR_OPS_AGENT_CMD 是单槽,两轮型共用一个 shim,分发分支各自对齐自家
# 缺省命令体(两个 *_CMD_BODY 诚实性断言在各用例里)。
FAUX_SHIM = f"""#!/usr/bin/env bash
case "$1" in
  *-discover) exec {DISCOVER_CMD_BODY} "$1" --fixtures {PIPELINE_FIXTURES} ;;
  *)          exec {HEALTH_CMD_BODY} "$1" --fixtures {PIPELINE_FIXTURES} ;;
esac
"""

# curl 替身(golden stubCurl / selftest 同型):三冻结锚点 + 其余新鲜,零网络。时间确定性 =
# UTC 日界截断(#163 位等价判例):同 UTC 日内 Last-Modified 恒定且 age_days 恒 = d。
_CURL_STUB = r"""#!/usr/bin/env bash
url="${@: -1}"
d=30
case "$url" in
  *cinsscore*) d=220 ;;
  *binarydefense*) d=210 ;;
  *dshield*) d=200 ;;
esac
printf 'HTTP/1.1 200 OK\r\nLast-Modified: %s\r\nContent-Length: 4\r\n\r\n' "$(date -u -d "@$(( $(date +%s) / 86400 * 86400 - d * 86400 ))" '+%a, %d %b %Y %H:%M:%S GMT')"
exit 0
"""

# 判例夹具(fixtures/pipeline/README「判例树 fixture」:SYNTH canned 报告引用它,CLOSE 的
# verify_cited_precedents 找不到即门红)
_PRECEDENT_NAME = "2026-06-01-golden-aggregator.md"
_PRECEDENT_FIXTURE = """---
id: 2026-06-01-golden-aggregator
date: 2026-06-01
subject: fixture — 聚合器候选必须实测排他率
context: >
  聚合器形状候选,上游映射推断重叠不可信。
human_ruling: >
  实测排他率 50.0%,推翻 REJECT,立项。
reward:
  hard_gates:
    exclusive_rate: "50.0%"
  ruling_agreement: overruled
---

正文检索词:聚合器 排他率 回声 冻结 违例。
"""

# 抑制规则夹具(README「抑制规则 fixture」:R1 压掉 dshield 冻结读数 → 幸存 2 = canned 假设数)
_SUPPRESSIONS_FIXTURE = {
    "version": 1,
    "rules": [{
        "id": "R1", "adopted": "2026-10-24", "adopted_via": "item-fixture",
        "match": {"bucket": "frozen", "url_shape": "*dshield.org*"},
        "action": "suppress", "note": "fixture:dshield 冻结读数为已知探测伪迹",
        "review_at": "2027-01-24",
    }],
}

# 供给面(可跳过)vs 仓内受控文件(路径漂移要当场红,不许静默跳过——#412 终审 P1 判例):
# node/bash/git/rg/flock = 引擎 CLI 与其 shell 步的外部供给;ops/node_modules =
# gitignored 安装件(CI 的 backend job 不装,缺则跳过——GITHUB_ACTIONS 下缺位 =
# fail,#771;frontend job 有,由那里持门跑——ci.yml「Ops output-contract gate」步)。
# 本测试不走 env_dep:faux 面零网络零凭证零花费,不符合 pytest.ini 对 env_dep 的定义。


def _supply_missing(repo_root: Path = REPO_ROOT) -> list[str]:
    """供给面缺失清单(空 = 齐备)。repo_root 参数供测试注入假根模拟缺目录(#771)。"""
    missing = [t for t in ("node", "bash", "git", "rg", "flock") if shutil.which(t) is None]
    if not (repo_root / "ops" / "node_modules").is_dir():
        missing.append("ops/node_modules")
    return missing


def _supply_gate_outcome(repo_root: Path = REPO_ROOT) -> str | None:
    """门供给判定:None = 放行;返回字符串 = skip 理由。

    #771:CI 里 ops/node_modules 由本 job 的 npm ci 步沉淀(frontend job 的「ops deps」
    步 / backend_toplevel 的裸 npm ci);那类步被删/改名时,旧 skipif 会让本门静默
    skip、CI 照绿(票面引用 #559 票 C 评审 S-9 与实现者变异测试②)。故 GITHUB_ACTIONS
    下缺这一项不再返回 skip 理由,而是当场 pytest.fail(收集期抛出 = collection error,
    CI 红);skip 只留给本机缺外部工具的正常情形。
    """
    missing = _supply_missing(repo_root)
    if not missing:
        return None
    reason = ("供给面缺位: " + ", ".join(missing)
              + "(worktree 用 scripts/worktree-prep.sh 拷齐;CI 各 job 由本 job 的 "
                "npm ci 步沉淀(frontend「ops deps」/ backend_toplevel),缺位 = 该步被删或改名)")
    if os.environ.get("GITHUB_ACTIONS") == "true" and "ops/node_modules" in missing:
        pytest.fail(reason + ";CI(GITHUB_ACTIONS)下 ops/node_modules 缺位按 fail 处理,"
                              "不许静默 skip(#771)")
    return reason


_SUPPLY_GATE_REASON = _supply_gate_outcome()
pytestmark = pytest.mark.skipif(
    _SUPPLY_GATE_REASON is not None,
    reason=_SUPPLY_GATE_REASON or "供给面齐备",
)


@pytest.fixture
def rounds():
    """被测模块(轮侧:spawn_round = 后端桥)。"""
    import ipdb._ops_rounds as ops_rounds
    return ops_rounds


@pytest.fixture
def reader():
    """UI 读面模块(GET /api/ops/packages 与 /api/ops/packages/{name} 的函数体)。"""
    import ipdb._ops_read as ops_read
    return ops_read


def _seed_ops_tree(ops_dir):
    """往一棵 ops 树播种判例 + 抑制规则两件夹具(README 配对契约;树目录一并建齐)。"""
    for sub in ("precedents", "rules", "packages"):
        (ops_dir / sub).mkdir(parents=True, exist_ok=True)
    (ops_dir / "precedents" / _PRECEDENT_NAME).write_text(_PRECEDENT_FIXTURE, encoding="utf-8")
    (ops_dir / "rules" / "suppressions.json").write_text(
        json.dumps(_SUPPRESSIONS_FIXTURE, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


@pytest.fixture
def bridge_sandbox(tmp_path, tmp_path_factory, monkeypatch):
    """隔离 ops 树 + 零网络/零外发世界 + faux 面 shim;返回 stderr 行收集器(list)。"""
    import ipdb._ops_store as ops_store

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))   # UI 读根 = <tmp>/ops
    # 运营者 shell 的 OPS_*/PI_*/模型 key/出口凭证一律不进沙箱(spawn 白名单会透传它们)
    for name in list(os.environ):
        if name.startswith(("OPS_", "PI_")) or name in (
                "ZAI_CODING_CN_API_KEY", "JINA_API_KEY", "GH_TOKEN", "IP_RADAR_ALERT_URLS"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("OPS_SWEEP_DRY_RUN", "1")             # finding 出口恒 dry-run(零外发)
    # 诱饵:ambient DOCS_ROOT 族三名指向一棵**不是 UI 读根、也不在 $IP_RADAR_DATA_DIR 之下**
    # 的树。桥在工作 → 三名全被 _round_env 覆盖,诱饵不生效;桥断(不注入 / 注错目录)→
    # 轮写进诱饵树,UI 读面空 → 本门红,且断供现场不落进仓内 docs/(主检出 docs/ 是嵌套
    # 判例真源仓)。诱饵树同样播种两件夹具:让「桥断」呈现为 #403 式静默断供(轮全绿
    # 收口、件落别处、UI 读面空),而不是轮在 TRIAGE 早死——本门要抓的正是前者。
    decoy = tmp_path_factory.mktemp("ambient-decoy")
    monkeypatch.setenv("DOCS_ROOT", str(decoy))
    monkeypatch.setenv("PRECEDENTS_DIR", str(decoy / "ops" / "precedents"))
    monkeypatch.setenv("LEDGER_FILE", str(decoy / "ops" / "ledger.md"))

    stubs = tmp_path / "stubs"
    stubs.mkdir()
    curl = stubs / "curl"
    curl.write_text(_CURL_STUB, encoding="utf-8")
    curl.chmod(0o755)
    monkeypatch.setenv("PATH", f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}")

    _seed_ops_tree(ops_store.ops_root())
    _seed_ops_tree(decoy / "ops")

    shim = tmp_path / "faux-agent.sh"
    shim.write_text(FAUX_SHIM, encoding="utf-8")
    monkeypatch.setenv("IP_RADAR_OPS_AGENT_CMD", f"bash {shlex.quote(str(shim))}")
    return []


def _diagnose(head, result, logs, reader, rounds):
    """红面诊断(只在失败路径调用):信封 + 桥注入值对拍 UI 读根 + 读面/诱饵清单 + stderr 尾。"""
    import ipdb._ops_store as ops_store

    lines = [head, f"轮次信封: {json.dumps(result, ensure_ascii=False)[:1200]}"]
    err = result.get("error")
    if isinstance(err, dict) and err.get("code") == "sandbox_violation":
        lines.append("提示: 运营树 backend/ 或 frontend/ 有轮内新增未提交改动(#1783 起 = "
                     "相对轮始基线的新增/变化)—— 轮内 sandbox_assert 红线按设计判轮失败(非产出契约缺陷)。")
    try:
        bridge_docs_root = rounds._spawn_env().get("DOCS_ROOT")
    except Exception as e:  # 诊断面尽力而为(如 agent 配置坏文件)
        bridge_docs_root = f"(读取失败: {e!r})"
    ui_root = ops_store.ops_root()
    lines.append(f"桥注入子进程 DOCS_ROOT = {bridge_docs_root!r};UI 读面根 ops_root() = "
                 f"{str(ui_root)!r}(契约: DOCS_ROOT == ops_root().parent)")
    lines.append(f"UI 读面 list_packages() = {[p['name'] for p in reader.list_packages()]}")
    decoy_packages = Path(os.environ.get("DOCS_ROOT", "")) / "ops" / "packages"
    decoy_names = sorted(p.name for p in decoy_packages.glob("*.md")) if decoy_packages.is_dir() else []
    lines.append(f"诱饵 ambient DOCS_ROOT 下 packages = {decoy_names}(非空 = 桥断,报告件落错树)")
    lines.append("stderr 尾: " + " | ".join(logs[-12:]))
    return "\n".join(lines)


def test_health_round_close_publishes_report_to_ui_read_face(bridge_sandbox, rounds, reader):
    """UI 健康轮经后端桥真跑到 CLOSE → UI 读面 list_packages/read_package 必有本轮报告件。"""
    logs = bridge_sandbox
    # shim 诚实性:它只许比产品缺省命令体多一个 --fixtures——缺省 argv 改版而 shim 没跟,
    # 本门测的就不再是 UI 健康轮的真宿主命令(当场红,不许静默漂移)。
    assert " ".join(rounds._DEFAULT_HEALTH_CMD) == HEALTH_CMD_BODY, (
        "spawn 契约 health 缺省命令已改版,shim(HEALTH_CMD_BODY)须同步:"
        f"{rounds._DEFAULT_HEALTH_CMD!r}")
    assert reader.list_packages() == [], "沙箱起点必须零报告件(否则在场断言空洞)"

    result = rounds.spawn_round("health", "", on_log=logs.append)  # input 位已退役(#558)

    stages = (result.get("pipeline") or {}).get("stages") or []
    closed = bool(stages) and stages[-1]["name"] == "CLOSE" and stages[-1]["status"] == "done"
    if result.get("ok") is not True or not closed:
        pytest.fail(_diagnose("轮未走到 CLOSE 成功(门的前提不成立;非产出契约本身的红)",
                              result, logs, reader, rounds))
    round_id = result["pipeline"]["round_id"]
    m = _ROUND_ID_RE.fullmatch(round_id)
    if m is None:
        pytest.fail(f"round_id 形状非 <date>-<HHMM>-health: {round_id!r}")
    expected = f"{m[1]}-{m[2]}-health.md"   # reportNameOf 命名契约(独立真源抄录;#741 起轮号原样)
    published = [p["name"] for p in reader.list_packages()]
    if expected not in published:
        pytest.fail(_diagnose(f"轮已 CLOSE 成功,但 UI 读面缺本轮报告件(期望 {expected})",
                              result, logs, reader, rounds))
    body = reader.read_package(expected)
    assert round_id in body, (
        f"UI 读面读到的 {expected} 不含本轮 round_id {round_id!r}(件与本轮不同源)")


def test_discover_round_close_publishes_report_to_ui_read_face(bridge_sandbox, rounds, reader):
    """UI 发现轮缺省宿主(#558 起 = 薄壳链 run-discover.mjs)经后端桥真跑到 CLOSE →
    UI 读面必有本轮报告件(#434 判例沿用:v2 引擎 CLOSE 同点调 writeRoundReport,
    单源 round-report.mjs)。罐装回合零工具调用,不盖发现回路的质量。"""
    logs = bridge_sandbox
    # shim 诚实性:discover 分支只许比产品缺省命令体多一个 --fixtures(同健康用例判例)。
    assert " ".join(rounds._DEFAULT_DISCOVER_CMD) == DISCOVER_CMD_BODY, (
        "spawn 契约 discover 缺省命令已改版,shim(DISCOVER_CMD_BODY)须同步:"
        f"{rounds._DEFAULT_DISCOVER_CMD!r}")
    assert reader.list_packages() == [], "沙箱起点必须零报告件(否则在场断言空洞)"

    result = rounds.spawn_round("discover", "", on_log=logs.append)  # input 位已退役(#558)

    if result.get("ok") is not True:
        pytest.fail(_diagnose("轮未成功(门的前提不成立;非产出契约本身的红)",
                              result, logs, reader, rounds))
    # 报告件命名契约(#558;#741 起包名统一轮号):v2 信封 pkg 位恒 null
    # (discover-round.mjs 不设 ctx.pkg),件名由本轮 round_id 经
    # round-report.mjs reportNameOf 换算——<date>-<HHMM>-discover →
    # <date>-<HHMM>-discover.md(独立真源抄录,不导入被测模块)。
    round_id = (result.get("pipeline") or {}).get("round_id") or ""
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2})-(\d{4})-discover", round_id)
    if m is None:
        pytest.fail(f"round_id 形状非 <date>-<HHMM>-discover: {round_id!r}")
    pkg_name = f"{m[1]}-{m[2]}-discover.md"
    published = [p["name"] for p in reader.list_packages()]
    if pkg_name not in published:
        pytest.fail(_diagnose(f"轮已成功,但 UI 读面缺本轮报告件(期望 {pkg_name})",
                              result, logs, reader, rounds))
    body = reader.read_package(pkg_name)
    # 同源标记:正文含本轮 round_id(#741 标题改「健康轮 MM-DD HH:MM — 结论」,
    # round_id 移概览「轮次」行;起点已断言零报告件,无陈旧件干扰)。
    assert round_id in body, (
        f"UI 读面读到的 {pkg_name} 不含本轮 round_id {round_id!r}(件与本轮不同源;标题格式改版须同步本断言)")


def test_github_actions_missing_node_modules_fails_not_skips(monkeypatch, tmp_path):
    """#771 红线用例:GITHUB_ACTIONS=true + ops/node_modules 缺位 → 供给判定必须 fail
    (pytest.fail 抛出),而非返回 skip 理由;非 CI 环境保持 skip(返回理由字符串)。"""
    fake_root = tmp_path / "repo"
    fake_root.mkdir()

    # 对照:非 CI 环境 → 返回 skip 理由字符串(旧行为保留)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    reason = _supply_gate_outcome(fake_root)
    assert reason is not None and "ops/node_modules" in reason

    # CI 环境 + 缺目录 → 当场 fail(不许静默 skip)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(pytest.fail.Exception, match="ops/node_modules"):
        _supply_gate_outcome(fake_root)

    # 补全目录(并替which补齐工具,免依赖宿主机装没装齐)→ 放行(None)
    (fake_root / "ops" / "node_modules").mkdir(parents=True)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/fake-" + name)
    assert _supply_gate_outcome(fake_root) is None
