"""#2027:human_label.yml 在 pull_request_target 事件上 startup_failure。

仓库设置 can_approve_pull_request_reviews=false 时,工作流不许给自己要
`pull-requests: write`,启动阶段即被拒(2026-12-25 run 51793800399 /
51795785501 两次 startup_failure,零 job 起跑)。打标签走 issues 接口
(PR 在该接口上就是 issue),只要 `issues: write`。本测试钉死该工作流
permissions 键集合 ⊆ {contents, issues}。做法同 test_compose_logging.py。
"""
from pathlib import Path

import yaml

# backend/tests/core/ → 仓根在 parents[3]。
_HUMAN_LABEL = Path(__file__).resolve().parents[3] / ".github/workflows/human_label.yml"

# 允许申请的权限键集合。要扩集合前先确认仓库设置里对应开关已开。
_ALLOWED_KEYS = {"contents", "issues"}


def test_human_label_permissions_are_allowed_subset():
    spec = yaml.safe_load(_HUMAN_LABEL.read_text(encoding="utf-8"))
    keys = set(spec["permissions"])
    assert keys <= _ALLOWED_KEYS, (
        f"human_label.yml 申请了不在允许集合里的权限键: {keys - _ALLOWED_KEYS};"
        "仓库设置 can_approve_pull_request_reviews=false 时要 pull-requests: write"
        "会让 pull_request_target 事件 startup_failure(#2027)"
    )
