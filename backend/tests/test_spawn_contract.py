"""spawn 契约白名单 × spawn-contract.mjs 跨语言对拍(#559 待定项③)。

契约详述点自 #607 票 A 起是 ops/pipeline-core/spawn-contract.mjs 的
SPAWN_CONTRACT_ENV 表(票 C 删 agent.mjs 后的唯一详述点);Python 桥的放行面
是 backend/ipdb/_ops_rounds._SPAWN_ENV_EXACT(精确名)+ OPS_*/PI_ 前缀。
本文件钉「桥放行面 = JS 契约表」:非前缀精确名两边差集(豁免运行必需面后)
都必须为空,漂移即红(哲学③:对拍是双向的,单边静默加键不许)。

变异靶:①临时往 _SPAWN_ENV_EXACT 加一个假键 → test_bridge_exact_names_agree_with_contract_table
红;②契约表里把某个非前缀名(如 IP_RADAR_ALERT_URLS)改名 → 同一用例红。
"""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACT_MJS = REPO_ROOT / "ops" / "pipeline-core" / "spawn-contract.mjs"

# 运行必需非密钥面(_ops_rounds 注释同口径):桥放行但不是契约行,JS 表无此四行
# (PATH/HOME= node/gh CLI 找位、TMPDIR=os.tmpdir、IP_RADAR_DATA_DIR=数据面单根)。
RUNTIME_NECESSITIES = frozenset({"PATH", "HOME", "TMPDIR", "IP_RADAR_DATA_DIR"})

# 独立真源硬编码(不从被测模块导入——防套套逻辑;与 _ops_rounds 同步纪律见
# 其头注)。前缀面 OPS_*/PI_ 与 _ops_rounds._SPAWN_ENV_PREFIXES 同拼写。
PREFIXES = ("OPS_", "PI_")


def _table_exact_names() -> set:
    """从 spawn-contract.mjs 抽 SPAWN_CONTRACT_ENV 表的 name 集(逐行 { name: "X" })。"""
    text = CONTRACT_MJS.read_text(encoding="utf-8")
    names = set(re.findall(r'\{\s*name:\s*"([^"]+)"', text))
    assert names, "spawn-contract.mjs 抽不到任何 name 行(表搬家或行格式变了)"
    return names


def _bridge_exact_names() -> set:
    """独立真源:_SPAWN_ENV_EXACT 现值(2026-12-02 核;漂移先核再改)。"""
    return {
        "PATH", "HOME", "TMPDIR",
        "GH_TOKEN", "IP_RADAR_DATA_DIR", "IP_RADAR_ALERT_URLS",
        "ZAI_CODING_CN_API_KEY", "JINA_API_KEY",
        "DOCS_ROOT", "PRECEDENTS_DIR", "LEDGER_FILE",
        "IP_RADAR_SAME_START_AUDIT",
    }


def test_bridge_exact_names_agree_with_contract_table():
    from ipdb import _ops_rounds  # 实现面(套套逻辑防线在上面的独立字面)

    # 独立字面与实现一致(实现漂了这里先红,给准确诊断)
    assert _ops_rounds._SPAWN_ENV_EXACT == _bridge_exact_names()
    assert _ops_rounds._SPAWN_ENV_PREFIXES == PREFIXES

    table = _table_exact_names()
    from_table = {n for n in table if not n.startswith(PREFIXES)}
    exact = _bridge_exact_names()

    # ① 契约表非前缀名 ⊆ 桥放行面:表里声明了 consumer 而桥不放行 = 契约谎报
    # (历史判例:IP_RADAR_SAME_START_AUDIT 曾只入表不入桥,manual 轮吃不到
    # #479 乙审计开关;#559 票 B 主会话裁甲补齐)
    missing = from_table - exact
    assert missing == set(), f"契约表精确名桥不放行: {sorted(missing)}"
    # ② 桥放行面 ⊆ 契约表 ∪ 运行必需:桥悄悄加键(least-privilege 面扩大)即红
    extra = exact - from_table - RUNTIME_NECESSITIES
    assert extra == set(), f"桥放行精确名不在契约表(运行必需豁免外): {sorted(extra)}"
