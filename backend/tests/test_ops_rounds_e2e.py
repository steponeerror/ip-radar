"""P2 e2e:健康轮真跑(node + 真模型 flash,成本 ~$0.001;票 #134 验收
「本地 e2e:健康轮真跑(flash),包+台账落本地 ops 树」)。

skip 门(不满足即 SKIP,绝不 mock 冒充真跑——任务书纪律):
- node 在 PATH(P5 镜像形态;后端 CI runner 无 node);
- zai 凭证可得:ZAI_CODING_CN_API_KEY env 或 agent 侧 models.mjs 三层 upsert
  的 stored credential(~/.pi/agent/auth.json,仓库现有配置惯例)。

真跑链路 = 会话式 legacy 面(显式 IP_RADAR_OPS_AGENT_CMD 覆盖为 agent.mjs):ops 树落
tmp、真 node 拉 ops/pipeline-core/agent.mjs、真 glm-5.3-flash、包/台账经 lib.sh 落 ops 树。
#558 切桥后 UI 桥缺省 = #583 薄壳链 lock-proxy → run-health.mjs(v2;生产 cron 同路)——
该缺省路径无真模型 e2e:argv 形状由 test_ops_rounds 单测钉、faux 面由
test_ops_output_contract.py 集成门钉(桥→v2 faux→CLOSE→UI 读面,零网络零花费)。
本 e2e 专测会话式 legacy 引擎面(消费 typed input→[turn] 进度行;env 覆盖缝保留,
该面仍为金轨迹例载体,#559 退役票再删)。
注意:agent 侧 sandbox_assert(worktree 根 backend/frontend 零改动红线)要求
worktree 干净——与本仓未提交改动同批跑会 sandbox_violation,这是红线在工作,
非测试缺陷(先提交再跑)。
断言面(桥可见的独立真源,不解析信封内部再自证):
- 轮次信封 ok=true(stdout 单行 JSON,成功面);
- 包文件落 <ops_root>/packages/(裁④);
- 台账行落 <ops_root>/ledger.md(agent 侧 lib.sh 记账:model=glm-5.3-flash,
  usage 含 cost>0——九裁决 9 每轮记账)。
"""

import json
import os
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
    pytest.mark.skipif(shutil.which("node") is None,
                       reason="node 不在 PATH(后端 CI runner 无 node;P5 镜像形态才有)"),
    pytest.mark.skipif(not _zai_available(),
                       reason="zai 凭证不可得(env ZAI_CODING_CN_API_KEY 或 ~/.pi/agent/auth.json)"
                              "——任务书:不可得即停,不许 mock 冒充真跑"),
]


@pytest.fixture
def rounds():
    import ipdb._ops_rounds as ops_rounds
    return ops_rounds


def test_health_round_real_run(rounds, tmp_path, monkeypatch):
    """真跑一发健康轮(flash);包+台账落 tmp ops 树。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    # #412:显式覆盖回会话式 agent.mjs(生产健康缺省已直连 pipeline.mjs;见文件头注)
    monkeypatch.setenv("IP_RADAR_OPS_AGENT_CMD", "node --max-old-space-size=256 ops/pipeline-core/agent.mjs")
    logs: list[str] = []
    result = rounds.spawn_round("health", "对全部离线源做一次健康体检,给出冻结/死键/不可达快照",
                                on_log=logs.append)
    # 轮次信封(成功面;失败面让断言输出完整信封便于诊断)
    assert result.get("ok") is True, {"_hint": "若 error.code=sandbox_violation 且 worktree 有未提交改动:这是红线按设计(要求 backend/frontend 零未提交改动),先提交再跑,见模块 docstring", **(result if isinstance(result, dict) else {"result": result})}
    pkg = Path(result["pkg"])
    assert pkg.is_file(), f"裁决包未落盘: {pkg}"
    assert pkg.parent == (tmp_path / "ops" / "packages").resolve() or \
        str(tmp_path) in str(pkg), f"包不在 ops 树: {pkg}"
    # 台账:agent 侧 lib.sh 已记(桥成功路径零追加,恰一行)
    ledger = (tmp_path / "ops" / "ledger.md").read_text(encoding="utf-8")
    rows = [ln for ln in ledger.splitlines() if ln.startswith("| 2")]
    assert len(rows) == 1, ledger
    assert "glm-5.3-flash" in rows[0]
    assert "cost=" in rows[0]
    # stderr 进度行透传(契约面:[turn]/[tool] 行)
    assert any(ln.startswith("[turn") for ln in logs), logs
    # usage 面(信封;provider 实报)
    assert result["usage"]["totalTokens"] > 0, result["usage"]
