"""scripts/psl_update_check.py 单测(#994:公共后缀表更新途径)。

跑法(工作树 backend/ 目录,主检出 venv 解释器):
    cd backend && ../backend/.venv/bin/python -m pytest -q ../scripts/test_psl_update_check.py

钉什么:
- 解析函数对固定夹具数出与 backend/tests/core/test_psl.py 同数法的
  段规则数(段标记之间的非注释非空行,取行首 token),版本行原样取出;
- 差值计算:夹具的新旧文件给出 added / removed 规则集合与计数差;
- 下载侧:file:// 真 curl 走一次,钉临时目录用完即删(#1193 终审 P2);
  联网下载不进测试(网络测试默认跳,#693 纪律)。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from psl_update_check import parse_psl, diff_psl, print_report  # noqa: E402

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


def test_download_cleans_tmp_dir(capsys):
    # #1193 终审 P2:download 注释写「用完即删」,但 mkdtemp 的目录没人删,
    # 跑一次留一个 psl-update-* 在系统临时目录。file:// 走真 curl(离线)钉清理行为;
    # 清理责任在 main(读完后 finally 删),所以走 main 全链钉。
    import glob
    import os
    import tempfile
    from psl_update_check import main
    # glob 模式跟 mkdtemp(prefix="psl-update-") 同源,不写死 /tmp(#1193 修批 P2-2)
    pattern = os.path.join(tempfile.gettempdir(), "psl-update-*")
    before = set(glob.glob(pattern))
    rc = main(["--url", "file://" + _REPO_PSL, "--old", _REPO_PSL])
    capsys.readouterr()
    assert rc == 0
    after = set(glob.glob(pattern))
    assert after - before == set(), f"main 留下临时目录:{after - before}"


def test_download_failure_leaves_no_tmp_dir(capsys):
    # #1198 B:curl 失败时 download 先删临时目录再抛(main 拿不到 tmp_dir)。
    # 用不存在的 file:// 地址钉这条失败路径;注释掉 download 里的 rmtree 会红。
    import glob
    import os
    import tempfile
    from psl_update_check import main
    pattern = os.path.join(tempfile.gettempdir(), "psl-update-*")
    before = set(glob.glob(pattern))
    rc = main(["--url", "file:///nonexistent/psl.dat", "--old", _REPO_PSL])
    capsys.readouterr()
    assert rc != 0
    after = set(glob.glob(pattern))
    assert after - before == set(), f"失败路径留下临时目录:{after - before}"


def test_print_report_note_names_pins_not_line_numbers(capsys):
    # #1193 终审 P2:NOTE 不写死 test_psl.py 行号(文件一改就漂),只写钉子名。
    old = parse_psl(OLD_FIXTURE.splitlines())
    d = diff_psl(old, parse_psl(NEW_FIXTURE.splitlines()))
    print_report(d)
    out = capsys.readouterr().out
    assert "_EXPECTED_VERSION" in out and "test_rule_counts_pinned" in out
    assert ":21" not in out and ":57" not in out


# #1193 终审 P2:原 test_repo_file_matches_pinned_counts 把 6953/3615/10568
# 又抄了一份(换 PSL 文件要改三处),按工单「或删掉」删了:规则数钉子的唯一
# 出处是 backend/tests/core/test_psl.py 的 test_rule_counts_pinned(仓内文件
# 是否仍匹配钉子由那条测试钉);本文件保留夹具数法钉 + 自比零差两条。


def test_diff_against_self_is_zero():
    with open(_REPO_PSL, encoding="utf-8") as fh:
        a = parse_psl(fh)
    with open(_REPO_PSL, encoding="utf-8") as fh:
        b = parse_psl(fh)
    d = diff_psl(a, b)
    assert d.delta == {"ICANN": 0, "PRIVATE": 0}
    assert d.added == {"ICANN": set(), "PRIVATE": set()}
    assert d.removed == {"ICANN": set(), "PRIVATE": set()}

# #1193 终审 P2:原 test_script_file_exists(只断言被测文件存在,上面几条
# 已 import 它)与 test_parse_returns_both_sections(Parsed.rules 两键由
# default_factory 恒建,一条规则不收也绿)什么都没测,已删。
