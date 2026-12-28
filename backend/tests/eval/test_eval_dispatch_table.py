"""#2144: 分发表两张网——旗标全覆盖 + 不建注册表的命令真的不建。

不打任何私有名补丁:check2 用显式 registry=哨兵(任何属性访问都炸)证明
needs_registry=False 的行根本不碰注册表;REPORT_DIR 是 __main__ 的公开
re-export(#726 第③笔),patch 它是既有缝(tests/eval/test_eval_temporal 同款)。
"""
from __future__ import annotations

import argparse
import pytest

from ipdb._eval import __main__ as M
from ipdb._eval.cli_config import build_parser


# 非命令开关(action="store_true" 但不是一条命令):来自 cli_config.build_parser
# 的全局开关(--json 输出形态、--include-self 采样开关、--allow-empty 语料开关、
# -h 帮助),#2144 check1 明写死在这里。
NON_COMMAND_SWITCHES = {"json", "include_self", "allow_empty", "help"}


class _Boom:
    """任何属性访问 / 调用都 raise AssertionError —— 证明没人碰注册表。"""

    def __getattr__(self, name):
        raise AssertionError(f"不该建注册表:属性访问 {name!r}")

    def __call__(self, *a, **kw):
        raise AssertionError("不该建注册表:被调用")

    def __setattr__(self, name, value):
        raise AssertionError(f"不该建注册表:属性赋值 {name!r}")

    def __iter__(self):
        raise AssertionError("不该建注册表:被迭代")

    def __contains__(self, item):
        raise AssertionError("不该建注册表:被成员测试")


def test_every_command_flag_has_a_row():
    parser = build_parser()
    store_true = {
        a.dest for a in parser._actions
        if isinstance(a, argparse._StoreTrueAction)
    }
    flags = {r.flag for r in M.COMMANDS}
    missing = store_true - NON_COMMAND_SWITCHES - flags
    assert not missing, f"旗标没有 COMMANDS 行: {sorted(missing)}"
    none_rows = [r for r in M.COMMANDS if r.flag is None]
    assert len(none_rows) == 1, "flag=None 的缺省行必须恰有一行"
    assert M.COMMANDS[-1].flag is None, "缺省行必须在表尾"


@pytest.mark.parametrize("argv", [
    ["--temporal"],
    ["--consensus-share"],
])
def test_no_registry_rows_do_not_build_one(argv, monkeypatch, tmp_path):
    # keyset_errors 域名的 tmp_path 即 REPORT_DIR(tmp_path/eval_env 子树由
    # cli_config 组);patch 公开缝 M.REPORT_DIR 与 test_eval_temporal 同款。
    monkeypatch.setattr(M, "REPORT_DIR", tmp_path)
    with pytest.raises((SystemExit, AssertionError)) as ei:
        M.main(list(argv), registry=_Boom())
    # 不该建注册表 = 只许正常退出 / SystemExit,不许 _Boom 的 AssertionError
    if isinstance(ei.value, AssertionError):
        pytest.fail(f"needs_registry=False 的行碰了注册表: {ei.value}")
