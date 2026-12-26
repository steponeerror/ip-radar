"""feeds_manifest 的单测。

先红后绿(U1,T-2024):先有本文件,后有 scripts/feeds_manifest.py。
冻结快照的留档基线 = master 8fbdcf63(179 数据行;设计稿 d8cb1bf0/178 是
#1811 validin_phish_feed 合入前的读数,已按派发方裁定重打)。
期望 sha256:
  urls = 09bd44613263e0f0b95b53133276b1828ad7034834656833bc7f6901fcda114b
  tsv  = 2b40e15351c189c03187a6ad232e460d8120082fc46154b283dd05683d5a6bba
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import feeds_manifest as fm  # noqa: E402

FIXTURE_DIR = SCRIPTS / "fixtures" / "feeds_manifest"
SNAPSHOT = FIXTURE_DIR / "feeds-2026-12-25-8fbdcf63.txt"
EXPECTED_URLS = FIXTURE_DIR / "expected_urls.txt"
EXPECTED_TSV = FIXTURE_DIR / "expected_tsv.txt"

EXPECTED_URLS_SHA = "09bd44613263e0f0b95b53133276b1828ad7034834656833bc7f6901fcda114b"
EXPECTED_TSV_SHA = "2b40e15351c189c03187a6ad232e460d8120082fc46154b283dd05683d5a6bba"

# 附录 A.1:刁钻行(原样从同步门 test_python_parser_matches_libsh_aw 搬来)
TRICKY_LINES = [
    "# 注释行 https://a/comment # ghost",
    "https://a/x # name",
    "https://a/y #\tname",
    "https://a/z",
    "https://a/w # Cloud_Ranges",
    "  https://a/v # ok   ",
    "https://a/u # name extra words",
    "https://a/t # " + "a" * 40,
    "https://a/s # " + "b" * 32,
    "",
    "https://a/d # name",
]
TRICKY_EXPECTED = [
    ("https://a/x", "name"),
    ("https://a/y", "-"),
    ("https://a/z", "-"),
    ("https://a/w", "-"),
    ("https://a/v", "ok"),
    ("https://a/u", "name"),
    ("https://a/t", "-"),
    ("https://a/s", "b" * 32),
    ("https://a/d", "name"),
]

# 附录 A.2:names / declared
PLUS_LINES = [
    ("https://a/1 # cloud_ranges + cdn_edges(AWS,双源共用)", "cloud_ranges", ("cloud_ranges", "cdn_edges"), None),
    ("https://a/2 # az0_vpn_ip @http://a/2.txt(源 attr 走 http://)", "az0_vpn_ip", ("az0_vpn_ip",), "http://a/2.txt"),
    ("https://a/3 # name +other", "name", ("name", "other"), None),
    ("https://a/4 # name + Bad_Name", "name", ("name",), None),
    ("https://a/5 # name(prose with + sign and @word)", "name", ("name",), None),
    ("https://a/6 # Cloud_X + cdn_edges", "-", ("cdn_edges",), None),
    ("https://a/7 # name extra words", "name", ("name",), None),
]


def test_snapshot_hashes_frozen():
    """留档期望文件没被人悄悄改过。"""
    import hashlib

    assert hashlib.sha256(EXPECTED_URLS.read_bytes()).hexdigest() == EXPECTED_URLS_SHA
    assert hashlib.sha256(EXPECTED_TSV.read_bytes()).hexdigest() == EXPECTED_TSV_SHA


def test_tricky_lines():
    rows = fm.parse("\n".join(TRICKY_LINES))
    got = [(r.url, r.name) for r in rows]
    assert got == TRICKY_EXPECTED


def test_tricky_lines_tsv_dedups_and_sorts():
    rows = fm.parse("\n".join(TRICKY_LINES))
    out = fm.tsv(rows)
    assert len(out) == 9
    assert out == sorted(out)
    assert len(set(out)) == 9


def test_frozen_urls_bytes():
    rows = fm.parse(SNAPSHOT.read_text(encoding="utf-8"))
    got = "".join(line + "\n" for line in fm.urls(rows))
    assert got.encode("utf-8") == EXPECTED_URLS.read_bytes()


def test_frozen_tsv_bytes():
    rows = fm.parse(SNAPSHOT.read_text(encoding="utf-8"))
    got = "".join(line + "\n" for line in fm.tsv(rows))
    assert got.encode("utf-8") == EXPECTED_TSV.read_bytes()


def test_frozen_count():
    rows = fm.parse(SNAPSHOT.read_text(encoding="utf-8"))
    assert fm.count(rows) == 179


def test_plus_names_and_declared_marker():
    for line, name, names, declared in PLUS_LINES:
        rows = fm.parse(line)
        assert len(rows) == 1, line
        row = rows[0]
        assert row.name == name, line
        assert row.names == names, line
        assert row.declared == declared, line


def _cli(args, env=None):
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "feeds_manifest.py"), *args],
        capture_output=True,
        timeout=120,
        env=env,
    )


def test_cli_three_modes_on_snapshot():
    r = _cli(["urls", "--manifest", str(SNAPSHOT)])
    assert r.returncode == 0
    assert r.stdout == EXPECTED_URLS.read_bytes()
    r = _cli(["tsv", "--manifest", str(SNAPSHOT)])
    assert r.returncode == 0
    assert r.stdout == EXPECTED_TSV.read_bytes()
    r = _cli(["count", "--manifest", str(SNAPSHOT)])
    assert r.returncode == 0
    assert r.stdout == b"179\n"


def test_cli_default_manifest_is_the_repo_feeds():
    r = _cli(["urls"])
    assert r.returncode == 0
    want = "".join(line + "\n" for line in fm.urls(fm.parse(fm.DEFAULT_MANIFEST.read_text(encoding="utf-8"))))
    assert r.stdout == want.encode("utf-8")


def test_cli_locale_independent():
    """回归钉:两个 locale 下 CLI 输出逐字节相同。

    注(评审 P3-3):模块不读 locale,排序是 Python 字符串排序,这条按构造
    不会红;设计要钉的「排序不随 locale」在旧 lib.sh 面由冻结快照承载。
    留着当包装层的回归钉,不当 locale 证据。
    """
    import os

    outs = []
    for lc in ("C", "C.UTF-8"):
        env = dict(os.environ)
        env["LC_ALL"] = lc
        r = _cli(["tsv", "--manifest", str(SNAPSHOT)], env=env)
        assert r.returncode == 0
        outs.append(r.stdout)
    assert outs[0] == outs[1]


def test_cli_missing_manifest_exit_2():
    r = _cli(["urls", "--manifest", str(FIXTURE_DIR / "no-such-file.txt")])
    assert r.returncode == 2
    assert "清单读不到" in r.stderr.decode("utf-8")


def test_cli_rejects_manifest_before_subcommand():
    """argparse 契约(#2025 评审 P1-1):--manifest 只许在子命令之后。

    先红后绿:旧手写循环接受「--manifest <路径> urls」(返回 0),argparse
    版直接报用法退 2;三个真实调用方都在子命令之后放 --manifest,行为面不受影响。
    """
    r = _cli(["--manifest", str(SNAPSHOT), "urls"])
    assert r.returncode == 2
    assert r.stderr != b""


def test_cli_rejects_unknown_mode_and_missing_value():
    """argparse 用法错都是退 2 + stderr(契约不变,原手写循环同口径)。"""
    r = _cli(["bogus"])
    assert r.returncode == 2
    assert r.stderr != b""
    r = _cli(["urls", "--manifest"])
    assert r.returncode == 2
    assert r.stderr != b""


@pytest.mark.skipif(shutil.which("bash") is None, reason="需要 bash")
class TestLibshPackaging:
    """lib.sh extract_feed_urls 包装测试:lib.sh 只做包装,解析归 feeds_manifest。"""

    def _run_efu(self, mode_flag, manifest):
        lib = SCRIPTS.parent / "ops" / "pipeline-core" / "lib.sh"
        return subprocess.run(
            [
                "bash",
                "-c",
                '. "$1"; AGENT_DIR="$(dirname "$1")"; extract_feed_urls ' + mode_flag + ' "$2"',
                "parity",
                str(lib),
                str(manifest),
            ],
            capture_output=True,
            check=True,
            timeout=120,
        )

    def test_libsh_urls_matches_frozen_expected(self):
        assert self._run_efu("", SNAPSHOT).stdout == EXPECTED_URLS.read_bytes()

    def test_libsh_tsv_matches_frozen_expected(self):
        assert self._run_efu("-t", SNAPSHOT).stdout == EXPECTED_TSV.read_bytes()

    def test_libsh_tsv_equals_module_on_real_manifest(self):
        real = SCRIPTS.parent / "ops" / "pipeline-core" / "feeds.txt"
        via_libsh = self._run_efu("-t", real).stdout
        via_module = _cli(["tsv", "--manifest", str(real)]).stdout
        assert via_libsh == via_module


# ---------------------------------------------------------------------------
# 校验规则(load_declared / problems,卡 3 U3,#2059;先红后绿:本节先于实现)
# ---------------------------------------------------------------------------

def _write_decl(tmp_path, filename, content):
    p = tmp_path / filename
    p.write_text(content, encoding="utf-8")
    return p


def test_load_declared_reads_yaml_and_skips_bad_url(tmp_path):
    """load_declared:只收带非空 url 的声明;坏 url 跳过;空目录 / 不存在目录 = []。"""
    _write_decl(tmp_path, "a.yaml", "name: src_a\nurl: https://a\n")
    _write_decl(tmp_path, "b.yaml", "name: src_b\n")            # 没有 url
    _write_decl(tmp_path, "c.yaml", "name: src_c\nurl: 3\n")    # url 不是字符串
    got = fm.load_declared(tmp_path)
    assert [(d.name, d.url) for d in got] == [("src_a", "https://a")]
    assert got[0].path == str(tmp_path / "a.yaml")
    assert fm.load_declared(tmp_path / "empty-void") == []
    (tmp_path / "empty-void2").mkdir()
    assert fm.load_declared(tmp_path / "empty-void2") == []


def test_load_declared_rejects_broken_yaml(tmp_path):
    """YAML 语法错、顶层不是映射、缺 name → ValueError,消息带文件名。"""
    bads = {
        "bad1.yaml": ": : :\n",
        "bad2.yaml": "- a\n- b\n",
        "bad3.yaml": "url: https://x\n",
    }
    for fn, content in bads.items():
        d = tmp_path / fn.split(".")[0]
        d.mkdir()
        _write_decl(d, fn, content)
        with pytest.raises(ValueError, match=fn):
            fm.load_declared(d)


def test_problems_shape_name():
    text = "https://h/y #\nhttps://h/z\n"
    found = fm.problems(text)
    assert [p.kind for p in found] == ["shape-name", "shape-name"]
    assert [p.lineno for p in found] == [1, 2]
    assert repr("https://h/y #") in found[0].message
    assert "补法:在行内 # 后写源名" in found[0].message


def test_problems_shape_blank():
    text = "https://h/x # a\n   \n\t\nhttps://h/y # b\n"
    found = [p for p in fm.problems(text) if p.kind == "shape-blank"]
    assert [p.lineno for p in found] == [2, 3]


def test_problems_unlisted():
    found = fm.problems("https://h/x # a\n", registered={"a", "b"})
    assert len(found) == 1
    assert found[0].kind == "unlisted"
    assert found[0].lineno is None
    assert "登记源 b 不在探测清单" in found[0].message
    assert fm.problems("https://h/x # a\n", registered={"a", "b"},
                       exempt=("b",)) == []


def test_problems_exempt_unknown():
    found = fm.problems("https://h/x # a\n", registered={"a"},
                        exempt={"ghost", "a"})
    assert len(found) == 1
    assert found[0].kind == "exempt-unknown"
    assert "ghost" in found[0].message


def test_problems_exempt_unknown_without_registered_does_not_crash():
    # 只给 exempt 不给 registered:规则跳过,不抛 TypeError(评审 P2,#2061)
    assert fm.problems("https://h/x # a\n", exempt={"ghost"}) == []
    assert fm.problems("https://h/x # a\n", exempt={"a"}) == []


def test_problems_unregistered():
    found = fm.problems("https://h/x # a + ghost\n", registered={"a"})
    assert len(found) == 1
    assert found[0].kind == "unregistered"
    assert found[0].lineno == 1
    assert "ghost" in found[0].message
    assert repr("https://h/x # a + ghost") in found[0].message


def test_problems_declared_missing():
    d = fm.Declared("d", "https://d", "d.yaml")
    found = fm.problems("https://h/x # a\n", declared=[d])
    assert len(found) == 1
    assert found[0].kind == "declared-missing"
    assert found[0].message == (
        "缺行:d(声明文件 d.yaml);在清单加这一行:\nhttps://d # d")


def test_problems_declared_url_mismatch():
    d = fm.Declared("d", "http://d", "d.yaml")
    # ① 清单地址 ≠ 声明地址,没有 @ 段 → 1 条
    found = fm.problems("https://h/x # d\n", declared=[d])
    assert len(found) == 1
    assert found[0].kind == "declared-url-mismatch"
    assert found[0].lineno == 1
    assert "http://d" in found[0].message
    assert "https://h/x" in found[0].message
    assert "https://h/x # d @http://d" in found[0].message
    # ② 有 @ 段且等于声明地址 → 无问题
    assert fm.problems("https://h/x # d @http://d(说明)\n",
                       declared=[d]) == []
    # ③ 清单地址就是声明地址 → 无问题
    assert fm.problems("https://h/x # d\n",
                       declared=[fm.Declared("d", "https://h/x", "d.yaml")]) == []


def test_problems_empty_tables_are_vacuous():
    assert fm.problems("https://h/x # a\n") == []
    assert fm.problems("") == []


def test_problems_unregistered_sees_plus_names():
    text = "https://h/x # a + cdn_edges\n"
    # cdn_edges 是登记源,所以不报 unregistered;但它只在 + 里出现,D1:
    # 探不到,门要报 → unlisted(和 test_problems_plus_name_does_not_count_as_listed
    # 同一口径,只是它额外带声明)。
    found = fm.problems(text, registered={"a", "cdn_edges"})
    assert [p.kind for p in found] == ["unlisted"]
    found = fm.problems(text, registered={"a"})
    # registered 只有 a:unlisted 不看 a 以外的名字,这里只剩 unregistered。
    assert [p.kind for p in found] == ["unregistered"]
    assert "cdn_edges" in found[0].message


def test_problems_plus_name_does_not_count_as_listed():
    """「在清单里」只看首源名(D1):只出现在 + 里的源不算在清单。"""
    d = fm.Declared("b", "https://b", "b.yaml")
    found = fm.problems("https://h/x # a + b\n",
                        registered={"a", "b"}, declared=[d])
    assert {p.kind for p in found} == {"unlisted", "declared-missing"}
    assert len(found) == 2
    assert all("b" in p.message for p in found)


def test_problems_no_double_report_when_declared_missing():
    """已被 declared-missing 报的源名不再报 unlisted(D2)。"""
    d = fm.Declared("d", "https://d", "d.yaml")
    # registered 要含首源名 a(a 是登记源),否则 unregistered 会多报一条,
    # 和本测试钉的 declared-missing 混在一起。
    found = fm.problems("https://h/x # a\n",
                        registered={"a", "d"}, declared=[d])
    assert len(found) == 1
    assert found[0].kind == "declared-missing"


def test_problems_exempt_suppresses_declared_missing():
    """豁免表对声明源同样生效(D3)。"""
    d = fm.Declared("d", "https://d", "d.yaml")
    found = fm.problems("https://h/x # a\n",
                        registered={"a", "d"}, declared=[d], exempt=("d",))
    assert found == []


def test_problems_order_is_kind_then_lineno():
    """问题按 KIND_ORDER 排,同 kind 按行号(D2/排序口径)。"""
    text = (
        "https://h/x # a + ghost\n"   # 1: unregistered
        "   \n"                        # 2: shape-blank
        "https://h/y #\n"              # 3: shape-name
        "https://h/z # a\n"
    )
    found = fm.problems(text, registered={"a"})
    assert [p.kind for p in found] == ["shape-name", "shape-blank", "unregistered"]


def test_module_top_level_imports_are_stdlib():
    """模块顶层只依赖标准库(yaml 在 load_declared 函数体内,D4)。"""
    import ast
    src = (SCRIPTS / "feeds_manifest.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    tops = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            tops.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            tops.add(node.module.split(".")[0])
    tops.discard("__future__")
    assert tops, "没收集到任何顶层 import,守卫失效"
    assert tops <= set(sys.stdlib_module_names), tops - set(sys.stdlib_module_names)
