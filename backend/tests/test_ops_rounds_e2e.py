"""P2 e2e:健康轮真跑(node + 真模型 flash,成本 ~$0.001;票 #134 验收
「本地 e2e:健康轮真跑(flash),包+台账落本地 ops 树」;#558 切桥改走新缺省命令)。

skip 门(不满足即 SKIP,绝不 mock 冒充真跑——任务书纪律):
- node 在 PATH(P5 镜像形态;后端 CI runner 无 node);
- zai 凭证可得:ZAI_CODING_CN_API_KEY env 或 agent 侧 models.mjs 三层 upsert
  的 stored credential(~/.pi/agent/auth.json,仓库现有配置惯例);
- `IP_RADAR_E2E_NETWORK=1`(#693 network 门:本用例真探测全部源 URL,缺省跳过)。

真跑链路(#558 切桥)= UI 桥缺省命令整链:lock-proxy.mjs → flock → run-health.mjs
(v2 引擎 real 面;与生产 cron exec 行同一条路——deploy/ops-cron-v2.sh:74)。模型 =
OPS_MODEL_HEALTH env 钉 glm-5.3-flash(OPS_* 白名单透传;run-health real 面缺省
resolve 读它)。argv 形状由 test_ops_rounds 单测钉;faux 面由
test_ops_output_contract.py 集成门钉(零网络零花费)。
注意:引擎 sandbox_assert(worktree 根 backend/frontend 零改动红线)要求
worktree 干净——与本仓未提交改动同批跑会 sandbox_violation,这是红线在工作,
非测试缺陷(先提交再跑)。
断言面(桥可见的独立真源,不解析信封内部再自证):
- 轮次信封 ok=true(stdout 单行 JSON,成功面);
- 报告件落 <ops_root>/packages/(裁④;v2 信封 pkg 位恒 null,件名由 round_id 经
  reportNameOf 换算;#741 起包名统一轮号:<date>-<HHMM>-health → <date>-<HHMM>-health.md);
- 台账行落 <ops_root>/ledger.md(v2 RETRO 步经 lib.sh ledger_append 记账:
  model 列=pipeline-real,usage 含 cost=——九裁决 9 每轮记账)。
"""

import json
import os
import re
import shutil
import time
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent


def _zai_available() -> bool:
    if os.environ.get("ZAI_CODING_CN_API_KEY", "").strip():
        return True
    auth = Path.home() / ".pi" / "agent" / "auth.json"
    if not auth.exists():
        return False
    try:
        return "zai-coding-cn" in json.loads(auth.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False


pytestmark = [
    # env_dep(retro P1-5 首例,2026-11-03):四重环境依赖——真花钱模型
    # (glm-5.3-flash ~$0.001/发)+ zai 凭证 + node + 干净 worktree
    # sandbox 红线(未提交改动同批跑 = sandbox_violation 红,见模块
    # docstring)。无环境必跳、脏 worktree 必红,均与代码回归无关;
    # scripts/pytest_ipradar.sh --no-env-dep 可整体退场。
    pytest.mark.env_dep,
    # network(#693,2026-12-01):健康轮真跑真探测全部源 URL(2026-11-30 夜
    # 三工作树各红一次、红位随网络漂移的元凶);缺省 skip,设
    # IP_RADAR_E2E_NETWORK=1(本地手跑/CI)显式打开。
    pytest.mark.network,
    pytest.mark.skipif(shutil.which("node") is None,
                       reason="node 不在 PATH(后端 CI runner 无 node;P5 镜像形态才有)"),
    pytest.mark.skipif(shutil.which("flock") is None,
                       reason="flock 不在 PATH(#558 切桥链 lock-proxy→flock→run-health;"
                              "util-linux 不在的机器跑不了整链,记一笔 20)"),
    pytest.mark.skipif(not _zai_available(),
                       reason="zai 凭证不可得(env ZAI_CODING_CN_API_KEY 或 ~/.pi/agent/auth.json)"
                              "——任务书:不可得即停,不许 mock 冒充真跑"),
]


@pytest.fixture
def rounds():
    import ipdb._ops_rounds as ops_rounds
    return ops_rounds


def test_health_round_real_run(rounds, tmp_path, monkeypatch):
    """真跑一发健康轮(flash,#558 起走桥缺省 v2 链);报告件+台账落 tmp ops 树。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    # 模型钉 flash(v2 real 面经 OPS_MODEL_HEALTH resolve;OPS_* 白名单透传进引擎)
    monkeypatch.setenv("OPS_MODEL_HEALTH", "zai-coding-cn/glm-5.3-flash")
    logs: list[str] = []
    # input 位已退役(#558):桥忽略 input,轮号由桥生成
    result = rounds.spawn_round("health", "", on_log=logs.append)
    # 轮次信封(成功面;失败面让断言输出完整信封便于诊断)
    assert result.get("ok") is True, {"_hint": "若 error.code=sandbox_violation 且 worktree 有未提交改动:这是红线按设计(要求 backend/frontend 零未提交改动),先提交再跑,见模块 docstring", **(result if isinstance(result, dict) else {"result": result})}
    # 报告件:v2 信封 pkg 恒 null,件名由 round_id 经 reportNameOf 命名律换算
    round_id = result["pipeline"]["round_id"]
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2})-(\d{4})-health", round_id)
    assert m is not None, round_id
    pkg = tmp_path / "ops" / "packages" / f"{m[1]}-{m[2]}-health.md"
    assert pkg.is_file(), f"报告件未落盘: {pkg}"
    assert round_id in pkg.read_text(encoding="utf-8"), "报告件不含本轮 round_id(件与本轮不同源)"
    # 台账:引擎 RETRO 步经 lib.sh ledger_append 已记(桥成功路径零追加,恰一行;
    # model 列=pipeline-real,usage 含 cost=)
    ledger = (tmp_path / "ops" / "ledger.md").read_text(encoding="utf-8")
    rows = [ln for ln in ledger.splitlines() if ln.startswith("| 2")]
    assert len(rows) == 1, ledger
    assert "pipeline-real" in rows[0]
    assert "cost=" in rows[0]
    assert f"pipeline:{round_id}" in rows[0]   # 幂等标签 LEDGER_TAGS.health+轮号(#207)
    # stderr 进度行透传(契约面:v2 引擎 [v2-health] 行)
    assert any("[v2-health]" in ln for ln in logs), logs
    # usage 面(信封;provider 实报)
    assert result["usage"]["totalTokens"] > 0, result["usage"]
