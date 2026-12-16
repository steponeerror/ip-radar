"""scripts/psl_update_check.py 单测(#994:公共后缀表更新途径)。

跑法(工作树 backend/ 目录,主检出 venv 解释器):
    cd backend && ../backend/.venv/bin/python -m pytest -q ../scripts/test_psl_update_check.py

钉什么:
- 解析函数对固定夹具数出与 backend/tests/core/test_psl.py 同数法的
  段规则数(段标记之间的非注释非空行,取行首 token),版本行原样取出;
- 差值计算:夹具的新旧文件给出 added / removed 规则集合与计数差;
- 仓内真文件解析出 (ICANN 6953, PRIVATE 3615, 总 10568)、版本
  2026-12-07_19-49-44_UTC(与 test_psl.py 钉子一致——脚本与钉子数法
  不同会在此红);
- 下载侧不进测试(需外网;网络测试默认跳,#693 纪律)。
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from psl_update_check import parse_psl, diff_psl  # noqa: E402

_REPO_PSL = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "backend", "ipdb", "_data", "public_suffix_list.dat",
)

OLD_FIXTURE = """\
// This is a fixture.
// VERSION: 2026-01-01_00-00-00_UTC
// BEGIN ICANN DOMAINS
com
// net : comment line stays uncounted
net

// END ICANN DOMAINS
// BEGIN PRIVATE DOMAINS
github.io
*.blogspot.com
// END PRIVATE DOMAINS
"""

NEW_FIXTURE = """\
// VERSION: 2026-02-02_00-00-00_UTC
// BEGIN ICANN DOMAINS
com
net
dev
// END ICANN DOMAINS
// BEGIN PRIVATE DOMAINS
github.io
// END PRIVATE DOMAINS
"""


def test_parse_fixture_counts():
    parsed = parse_psl(OLD_FIXTURE.splitlines())
    assert parsed.version == "2026-01-01_00-00-00_UTC"
    assert parsed.counts == {"ICANN": 2, "PRIVATE": 2}
    assert parsed.rules["ICANN"] == {"com", "net"}
    assert parsed.rules["PRIVATE"] == {"github.io", "*.blogspot.com"}


def test_parse_new_fixture_counts():
    parsed = parse_psl(NEW_FIXTURE.splitlines())
    assert parsed.version == "2026-02-02_00-00-00_UTC"
    assert parsed.counts == {"ICANN": 3, "PRIVATE": 1}


def test_diff_fixture():
    old = parse_psl(OLD_FIXTURE.splitlines())
    new = parse_psl(NEW_FIXTURE.splitlines())
    d = diff_psl(old, new)
    assert d.added["ICANN"] == {"dev"}
    assert d.removed["ICANN"] == set()
    assert d.added["PRIVATE"] == set()
    assert d.removed["PRIVATE"] == {"*.blogspot.com"}
    assert d.delta == {"ICANN": 1, "PRIVATE": -1}


def test_repo_file_matches_pinned_counts():
    with open(_REPO_PSL, encoding="utf-8") as fh:
        parsed = parse_psl(fh)
    assert parsed.version == "2026-12-07_19-49-44_UTC"
    assert parsed.counts == {"ICANN": 6953, "PRIVATE": 3615}
    assert parsed.counts["ICANN"] + parsed.counts["PRIVATE"] == 10568


def test_diff_against_self_is_zero():
    with open(_REPO_PSL, encoding="utf-8") as fh:
        a = parse_psl(fh)
    with open(_REPO_PSL, encoding="utf-8") as fh:
        b = parse_psl(fh)
    d = diff_psl(a, b)
    assert d.delta == {"ICANN": 0, "PRIVATE": 0}
    assert d.added == {"ICANN": set(), "PRIVATE": set()}
    assert d.removed == {"ICANN": set(), "PRIVATE": set()}


def test_script_file_exists():
    assert os.path.exists(os.path.join(os.path.dirname(__file__), "psl_update_check.py"))


@pytest.mark.parametrize("section", ["ICANN", "PRIVATE"])
def test_parse_returns_both_sections(section):
    parsed = parse_psl(OLD_FIXTURE.splitlines())
    assert section in parsed.rules
