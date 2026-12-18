"""test_check_lineno_refs.py — 行号引用门单测(#correct 第三刀 + T2 #1287)。

覆盖:新增坏引用红(越界/空行)、新增一律红带豁免(合规绿/缺字段红/过期红/
无标记红)、裸行号(反引号 `:NNN-:NNN`、无反引号 `:NNN/:NNN`)、js/ts 只扫
注释、基线第二版(按文件嵌套 + scope)、--base-ref 端到端(tmp_path 建真仓)。
全程用 tmp_path 夹具,不碰真仓基线。
"""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parent / "check_lineno_refs.py"
_spec = importlib.util.spec_from_file_location("check_lineno_refs", _SCRIPT)
mod = importlib.util.module_from_spec(_spec)
sys.modules["check_lineno_refs"] = mod
_spec.loader.exec_module(mod)


@pytest.fixture()
def gate(tmp_path, monkeypatch):
    """把 REPO 指到临时目录,返回 (baseline_path, run) 助手。"""
    repo = tmp_path / "repo"
    (repo / "doc").mkdir(parents=True)
    (repo / "backend" / "ipdb").mkdir(parents=True)
    (repo / "backend" / "ipdb" / "_target.py").write_text(
        "def real():\n    return 1\n\n\ndef other():\n    return 2\n", encoding="utf-8")
    (repo / "scripts").mkdir()
    script = repo / "scripts" / "check_lineno_refs.py"
    script.write_text(_SCRIPT.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(mod, "REPO", repo)
    monkeypatch.setattr(mod, "BASELINE", repo / "scripts" / "baseline.json")
    baseline = mod.BASELINE

    def run(*args):
        return mod.main(list(args))

    return baseline, run


def _write_doc(repo: Path, text: str) -> None:
    (repo / "doc" / "GUIDE.md").write_text(text, encoding="utf-8")


def test_new_bad_ref_out_of_range_is_red(gate):
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "见 backend/ipdb/_target.py:99999 的说明。\n")
    assert run("--update-baseline") == 0
    # 再造一条基线外坏引用(不存在的行)
    _write_doc(repo, "见 backend/ipdb/_target.py:99999 的说明。\n"
                     "另见 backend/ipdb/_target.py:99998。\n")
    assert run() == 1


def test_new_ref_to_blank_line_is_red(gate):
    baseline, run = gate
    repo = mod.REPO
    (repo / "backend" / "ipdb" / "_target.py").write_text(
        "def real():\n    return 1\n\n\ndef other():\n    return 2\n", encoding="utf-8")
    _write_doc(repo, "见 backend/ipdb/_target.py:3(空行)。\n")
    assert run("--update-baseline") == 0
    _write_doc(repo, "见 backend/ipdb/_target.py:3(空行)。\n"
                     "另见 backend/ipdb/_target.py:4。\n")
    assert run() == 1


def test_existing_refs_stay_green(gate):
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "存量引用 backend/ipdb/_target.py:1 指向 def real。\n")
    assert run("--update-baseline") == 0
    # 同一批引用重复跑,基线内不红;引用条数减少(删一行)也不红
    assert run() == 0
    _write_doc(repo, "存量引用删掉一半,只剩 backend/ipdb/_target.py:1。\n")
    assert run() == 0


def test_baseline_update_picks_up_new_refs_nested(gate):
    """基线第二版:refs 按引用所在文件嵌套,键是仓内相对路径。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "见 backend/ipdb/_target.py:1。\n")
    run("--update-baseline")
    saved = json.loads(baseline.read_text(encoding="utf-8"))
    assert saved["scope"] == mod.BASELINE_SCOPE
    assert saved["files"]["doc/GUIDE.md"]["backend/ipdb/_target.py:1"] == 1
    _write_doc(repo, "见 backend/ipdb/_target.py:1。\n另见 backend/ipdb/_target.py:3。\n")
    run("--update-baseline")
    saved = json.loads(baseline.read_text(encoding="utf-8"))
    assert saved["files"]["doc/GUIDE.md"]["backend/ipdb/_target.py:3"] == 1


def test_python_comment_ref_scanned_docstring_only(gate):
    """py 文件里只有注释与 docstring 行算引用面;字符串字面量不扫(宁少算)。"""
    baseline, run = gate
    repo = mod.REPO
    (repo / "backend" / "ipdb" / "_probe.py").write_text(
        'def f():\n'
        '    """见 _target.py:1 docstring 引用。"""\n'
        '    msg = "见 _target.py:99999 字符串里,不扫"\n'
        '    # 见 _target.py:1 注释引用\n'
        '    return msg\n',
        encoding="utf-8")
    assert run("--update-baseline") == 0
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["files"]
    # docstring 与注释里的好引用进了基线;字符串里的坏引用没进
    assert "_target.py:1" in saved["backend/ipdb/_probe.py"]
    assert not any("99999" in r for refs in saved.values() for r in refs)


def test_js_comment_channel_red_and_string_not_scanned(gate):
    """js/ts 只取注释(整行 //、行尾 //、块注释):注释里的新引用红,
    字符串里的引用根本不进收集(T2 第 2 步)。"""
    baseline, run = gate
    repo = mod.REPO
    (repo / "frontend" / "src").mkdir(parents=True)
    (repo / "frontend" / "src" / "probe.ts").write_text(
        'const url = "https://x/y";\n'
        'const bad = "backend/ipdb/_target.py:99999 字符串里不扫";\n'
        '// 见 backend/ipdb/_target.py:1 注释引用\n'
        '/* 块注释 backend/ipdb/_target.py:1 */\n'
        'const s = `模板串 backend/ipdb/_target.py:88888 不扫`;\n',
        encoding="utf-8")
    assert run("--update-baseline") == 0
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["files"]
    probe = saved.get("frontend/src/probe.ts", {})
    assert probe.get("backend/ipdb/_target.py:1") == 2  # 门自身测试夹具的样例写法;本测试文件已在 _scan_targets 自扫排除(#1287 评审 P2-4)
    assert not any("99999" in r or "88888" in r for r in probe)
    # 新增整行注释引用(指向空行)→ 红,且红行点名出现处
    p = repo / "frontend" / "src" / "probe.ts"
    p.write_text(p.read_text(encoding="utf-8") +
                 '// 新增见 backend/ipdb/_target.py:3(空行)。\n', encoding="utf-8")
    assert run() == 1


def test_bare_backtick_double_colon_range_red(gate):
    """裸行号:118f65c3e 案底写法(反引号里双冒号区间 `:NNN-:NNN`)要收。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "判据见 `:69`,skip 见 `:106-:109`。\n")
    assert run("--update-baseline") == 0
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["files"]
    assert saved["doc/GUIDE.md"][":106-:109"] == 1
    _write_doc(repo, "判据见 `:69`,skip 见 `:105-108`。\n")  # 换成错的区间验红;本测试文件已自扫排除,不需要豁免标记(#1287 评审 P2-4)
    assert run() == 1


def test_bare_plain_slash_form_red(gate):
    """裸行号:f37aaede0 案底写法(斜杠双行号 :NNN/:NNN,无反引号、无文件名)要收,
    py 注释通道就能红(T2 第 3 步)。"""
    baseline, run = gate
    repo = mod.REPO
    (repo / "backend" / "ipdb" / "_stream.py").write_text(
        "def f():\n    # 退路比 IP 行批 :248/:290 的旧写法更宽\n    return 1\n",
        encoding="utf-8")
    assert run("--update-baseline") == 0
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["files"]
    assert saved["backend/ipdb/_stream.py"][":248/:290"] == 1
    # 新写一条同形态(基线外)→ 红,红行消息点名出现处
    (repo / "backend" / "ipdb" / "_stream.py").write_text(
        "def f():\n    # 退路比 IP 行批 :248/:290 的旧写法更宽\n"
        "    # 又见 :248/:290\n    return 1\n", encoding="utf-8")
    assert run() == 1


def test_lnnn_and_hang_forms_not_collected(gate):
    """`L9`、`行 843` 不收(盘点 141 处抽样误报率 ~100%,facts 包 §2)。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "至多 200 键,行 843h 前失效,见 `L9` 标记。\n")
    run("--update-baseline")
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["files"]
    assert saved.get("doc/GUIDE.md", {}) == {}


def test_new_valid_ref_still_red_without_marker(gate):
    """T2 语义:新增引用即使目标存在且非空行,没有豁免标记也红。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "存量 backend/ipdb/_target.py:1。\n")
    run("--update-baseline")
    _write_doc(repo, "存量 backend/ipdb/_target.py:1。\n"
                     "新增 backend/ipdb/_target.py:2(非空行)。\n")
    assert run() == 1


def test_exemption_marker_cases(gate):
    """豁免标记四种情况:合规绿、缺字段红、过期红、不带标记红。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "见 backend/ipdb/_target.py:1。\n")
    run("--update-baseline")
    stock = "存量 backend/ipdb/_target.py:1。\n"
    good = stock + "新增 backend/ipdb/_target.py:1 <!-- 行号引用豁免: 案底 #1223 待复核 · 到期 2999-01-01 · 批准 steponeerror -->\n"
    _write_doc(repo, good)
    assert run() == 0  # 合规绿(第二次出现落在带标记行)
    _write_doc(repo, stock + "新增 backend/ipdb/_target.py:1 <!-- 行号引用豁免: 少了到期和批准 -->\n")
    assert run() == 1  # 缺字段红
    _write_doc(repo, stock + "新增 backend/ipdb/_target.py:1 <!-- 行号引用豁免: a · 到期 1999-01-01 · 批准 b -->\n")
    assert run() == 1  # 过期红
    _write_doc(repo, stock + "新增 backend/ipdb/_target.py:1(无标记)。\n")
    assert run() == 1  # 不带标记红


def test_exemption_marker_in_py_comment(gate):
    """py 通道的豁免标记(# 前缀)同样生效。"""
    baseline, run = gate
    repo = mod.REPO
    (repo / "backend" / "ipdb" / "_probe.py").write_text(
        "# 见 backend/ipdb/_target.py:1\n", encoding="utf-8")
    run("--update-baseline")
    (repo / "backend" / "ipdb" / "_probe.py").write_text(
        "# 见 backend/ipdb/_target.py:1\n"
        "# 见 backend/ipdb/_target.py:5 # 行号引用豁免: 会漂但暂留 · 到期 2999-01-01 · 批准 steponeerror\n",
        encoding="utf-8")
    assert run() == 0


def test_md_target_not_blank_by_hash(gate):
    """T2 第 6 步:md 目标不按 # 判空(# 是 md 正文)。指向 md 的 # 标题行不红
    (有豁免才绿——新增一律红的语义仍在);指向空行仍红。"""
    baseline, run = gate
    repo = mod.REPO
    (repo / "doc" / "TARGET.md").write_text(
        "# 标题\n\n正文。\n", encoding="utf-8")
    _write_doc(repo, "见 doc/TARGET.md:1。\n")
    run("--update-baseline")
    # 同引用不新增 → 不校验不红;新增一条指向标题行的引用 → 新增红(豁免可救)
    _write_doc(repo, "见 doc/TARGET.md:1。\n"
                     "另见 doc/TARGET.md:1(标题行)。\n"
                     "<!-- 行号引用豁免: 标题锚点 · 到期 2999-01-01 · 批准 steponeerror -->\n"
                     "再 doc/TARGET.md:2(空行)。\n")
    assert run() == 1
    # 红行文本要带细节:空行那条带「指向空行」;标题那条不得带「指向注释行」
    # (md 例外;评审 P1-2:临时删掉 md 例外本用例必红)
    import contextlib, io
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        run()
    text = err.getvalue()
    assert "doc/TARGET.md:2(指向空行)" in text
    assert "doc/TARGET.md:1(指向注释行)" not in text


def test_top_dir_prefix_missing_file_red(gate):
    """T2 第 6 步:路径以仓内顶级目录名开头而文件不存在 → 红(笔误路径)。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "存量 backend/ipdb/_target.py:1。\n")
    run("--update-baseline")
    _write_doc(repo, "存量 backend/ipdb/_target.py:1。\n"
                     "笔误 backend/ipdb/_taget.py:1。\n")
    import contextlib, io
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        assert run() == 1
    # 评审 P2-6:红行要点名「目标路径不存在」(BadRefPath 分支删掉靠一律红也
    # 过不了本断言)
    assert "目标路径不存在" in err.getvalue()


def test_bare_filename_multi_match_skipped(gate):
    """T2 第 6 步:裸文件名在仓内命中多个同名文件 → 跳过校验(宁少算)。"""
    baseline, run = gate
    repo = mod.REPO
    (repo / "a").mkdir()
    (repo / "b").mkdir()
    for d in ("a", "b"):
        (repo / d / "same.md").write_text("第一行\n\n", encoding="utf-8")
    _write_doc(repo, "见 a/same.md:1 与 b/same.md:1。\n")
    run("--update-baseline")
    # 新增一条裸文件名引用(两个同名目标,判不了)→ 豁免可救;没有豁免 → 新增红
    _write_doc(repo, "见 a/same.md:1 与 b/same.md:1。\n"
                     "新增 same.md:2 <!-- 行号引用豁免: 同名多文件 · 到期 2999-01-01 · 批准 steponeerror -->\n")
    assert run() == 0


def test_missing_target_new_still_red_unless_exempt(gate):
    """T2 语义:目标验不了(不带顶级目录前缀)的新增引用也一律红,
    豁免标记可救;目标路径笔误(顶级目录开头)另有专门红行。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "见 gone/nowhere.py:3 的说明。\n")
    assert run("--update-baseline") == 0
    _write_doc(repo, "见 gone/nowhere.py:3 的说明。\n另见 gone/nowhere.py:4。\n")
    assert run() == 1  # 新增一律红,目标验不了不豁免于语义
    _write_doc(repo, "见 gone/nowhere.py:3 的说明。\n"
                     "另见 gone/nowhere.py:4 <!-- 行号引用豁免: 外部仓路径 · 到期 2999-01-01 · 批准 steponeerror -->\n")
    assert run() == 0


def test_red_message_names_occurrence(gate):
    """红行消息要点名新的出现处(文件:行)。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "见 backend/ipdb/_target.py:1。\n")
    run("--update-baseline")
    _write_doc(repo, "见 backend/ipdb/_target.py:1。\n"
                     "第 2 行新增 backend/ipdb/_target.py:2。\n"
                     "第 3 行又见 backend/ipdb/_target.py:2。\n")
    import contextlib, io
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        assert run() == 1
    text = err.getvalue()
    assert "doc/GUIDE.md:2" in text and "doc/GUIDE.md:3" in text


def test_range_form_ref(gate):
    """区间形态 path:NNN-NNN 收。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "见 backend/ipdb/_target.py:1-2 区间。\n")
    run("--update-baseline")
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["files"]
    assert "backend/ipdb/_target.py:1-2" in saved["doc/GUIDE.md"]


def test_numeric_extension_not_matched(gate):
    """盘点 §1b:4.5:1、127.0.0.1:8000 这类数字/非白名单扩展名不收。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "对比度 4.5:1,服务 127.0.0.1:8000,记录 ext:.txt,时间 12:30。\n")
    assert run("--update-baseline") == 0
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["files"]
    assert saved.get("doc/GUIDE.md", {}) == {}


def test_moved_ref_to_other_file_is_new(gate):
    """引用挪到另一个文件也算新增(基线按文件嵌套,新文件里就是新键)。"""
    baseline, run = gate
    repo = mod.REPO
    (repo / "frontend" / "src").mkdir(parents=True)
    _write_doc(repo, "见 backend/ipdb/_target.py:1。\n")
    run("--update-baseline")
    _write_doc(repo, "存量删了。\n")
    (repo / "frontend" / "src" / "moved.ts").write_text(
        "// 见 backend/ipdb/_target.py:1\n", encoding="utf-8")
    # 旧文件里的键消失(只减,不红);frontend 新文件里同引用串 = 新键 → 红
    assert run() == 1


def test_scope_mismatch_skips_base_ref_leg():
    """T2 第 5 步:第一版(scope 1)归一进 "" 桶,与第二版 scope 不同。"""
    assert mod._norm_baseline({"refs": {"a.py:1": 1}}) == {"": {"a.py:1": 1}}
    assert mod._norm_baseline({"scope": 2, "files": {"d.md": {"a.py:1": 1}}}) == {"d.md": {"a.py:1": 1}}
    # scope 不同跳过比对的主流程用例在 test_base_ref_end_to_end 的 v1 场景
    # (评审 P1-2:临时删掉那个分支本用例必红)。


def test_base_ref_baseline_growth_is_red():
    """P1-1:头上基线比 --base-ref 的基线多引用 → 红(--update-baseline 洗白在此拦)。"""
    current = {"f.py": {"backend/x.py:1": 1, "backend/x.py:5": 2}}
    base = {"f.py": {"backend/x.py:1": 1}}
    assert mod.check_base_subset(current, "r", current) == []
    assert mod.check_base_subset(current, "r", base) != []
    assert mod.check_base_subset(current, "r", None) == []


def test_baseline_reduction_stays_green_with_base_ref():
    """基线删掉几条(改小)→ --base-ref 腿不红(只减不增,减是允许的)。"""
    current = {"f.py": {"a.py:1": 1}}
    base = {"f.py": {"a.py:1": 1, "a.py:2": 1, "a.py:3": 1}}
    assert mod.check_base_subset(current, "r", base) == []


def test_base_ref_count_inflation_is_red():
    """修批评审 P1:已有引用的出现次数被调大 → --base-ref 腿红。"""
    current = {"f.py": {"backend/main.py:227-228": 3, "backend/x.py:1": 1}}
    base = {"f.py": {"backend/main.py:227-228": 2, "backend/x.py:1": 1}}
    problems = mod.check_base_subset(current, "r", base)
    assert problems and "被调大" in "".join(problems)
    assert "f.py: backend/main.py:227-228" in "".join(problems)


def test_base_ref_end_to_end(tmp_path, monkeypatch, capsys):
    """main(["--base-ref", …]) 端到端:tmp_path 建真 git 仓,
    基线改大红、只减绿、scope 不同打说明跳过。"""
    repo = tmp_path / "repo"
    (repo / "doc").mkdir(parents=True)
    (repo / "scripts").mkdir()
    (repo / "backend" / "ipdb").mkdir(parents=True)
    (repo / "backend" / "ipdb" / "_target.py").write_text(
        "def real():\n    return 1\n\n\ndef other():\n    return 2\n", encoding="utf-8")
    script = repo / "scripts" / "check_lineno_refs.py"
    script.write_text(_SCRIPT.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(mod, "REPO", repo)
    monkeypatch.setattr(mod, "BASELINE", repo / "scripts" / "baseline.json")
    git = lambda *a: subprocess.run(  # noqa: E731
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *a],
        capture_output=True, text=True, check=True)
    git("init", "-q")
    (repo / "doc" / "G.md").write_text("见 backend/ipdb/_target.py:1。\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "base")
    assert mod.main(["--update-baseline"]) == 0
    git("add", "-A")
    git("commit", "-qm", "baseline")
    assert mod.main(["--base-ref", "HEAD"]) == 0  # 与远端基线一致 → 绿
    # scope 不同 → 打说明跳过比对(评审 P1-2:临时删掉 check_lineno_refs.py
    # 里那个分支,本段必红):先提交一份第一版基线,再换回第二版
    bl_v2 = json.loads(mod.BASELINE.read_text(encoding="utf-8"))
    v1 = {"scope": 1, "refs": {r: n for per in bl_v2["files"].values() for r, n in per.items()}}
    mod.BASELINE.write_text(json.dumps(v1, ensure_ascii=False), encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "v1 baseline")
    mod.BASELINE.write_text(json.dumps(bl_v2, ensure_ascii=False), encoding="utf-8")
    assert mod.main(["--base-ref", "HEAD"]) == 0
    assert "跳过" in capsys.readouterr().out
    git("add", "-A")
    git("commit", "-qm", "v2 baseline")
    assert mod.main(["--base-ref", "HEAD"]) == 0
    # 基线加一条(洗白)→ --base-ref 红
    bl = json.loads(mod.BASELINE.read_text(encoding="utf-8"))
    bl["files"]["doc/G.md"]["backend/ipdb/_target.py:2"] = 1
    mod.BASELINE.write_text(json.dumps(bl, ensure_ascii=False), encoding="utf-8")
    assert mod.main(["--base-ref", "HEAD"]) == 1


def test_exempt_judged_per_occurrence(gate):
    """评审 P1-1:豁免逐处判——存量一处,新增两处(带标记的新增加在存量上方、
    不带标记的新增在下方)→ 只红不带标记的那一行,不点错到存量行。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "存量 backend/ipdb/_target.py:1。\n")
    run("--update-baseline")
    _write_doc(repo,
               "新增 backend/ipdb/_target.py:1 <!-- 行号引用豁免: 逐处判 · 到期 2999-01-01 · 批准 steponeerror -->\n"
               "存量 backend/ipdb/_target.py:1。\n"
               "新增 backend/ipdb/_target.py:1(不带标记)。\n")
    import contextlib, io
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        assert run() == 1
    text = err.getvalue()
    assert "doc/GUIDE.md:3" in text
    assert "doc/GUIDE.md:1" not in text
    assert "doc/GUIDE.md:2" not in text


def test_ipv6_literal_not_bare_ref(gate):
    """评审 P2-1:裸行号前看表含 : 和 ],2001:db8::1、a[1]:2 不被当行号引用收。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "示例地址 2001:db8::1,列表 a[1]:2 无关。\n")
    assert run("--update-baseline") == 0
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["files"]
    assert saved.get("doc/GUIDE.md", {}) == {}


def test_json_example_not_bare_ref(gate):
    """#1371:冒号前是 JSON 字符串收尾引号的不算行号引用(修门本身,示例照写)。

    案底 = PR #1375:手册 done 事件示例
    `{"type":"done","invalid_lines":0,"recognized":1,"key_type_disabled":2}`
    被读成四个裸行号全红;JSON 键值对的冒号不是行号。同时钉真阳性仍收。"""
    old = re.compile(r"(?<![\w./:\]\-]):\d+(?:-(?:\d+|:\d+))?(?:/:\d+(?:-\d+)?)?")
    example = '#   {"type":"done","invalid_lines":0,"recognized":1,"key_type_disabled":2}'
    assert old.search(example) is not None   # 旧正则确实误收(红证据钉住,防静默回退)
    assert mod.BARE_RE.search(example) is None
    # 真阳性仍收:冒号前是引号但引号前是文件名形态①之外的裸写法不在此例;
    # 普通裸行号与数组下标写法之外的 `):12` 照收。
    assert mod.BARE_RE.search("见上文):12") is not None
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, example + "\n")
    assert run("--update-baseline") == 0
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["files"]
    assert saved.get("doc/GUIDE.md", {}) == {}


def test_bare_iso_date_not_lineno_ref(gate):
    """#1336:冒号后紧跟完整 ISO 日期不算行号引用。

    案底 = PR #1332 返工:`裁定):2026-12-17 1930 UTC 健康轮是首次开启后的读数`
    与 `验见 **:2026-12-17` 被旧正则读成裸行号,实现者被迫改措辞 / 误加豁免
    标记。修门本身,日期照写;同时钉真阳性形态仍收。"""
    old = re.compile(r"(?<![\w./:\]\-]):\d+(?:-(?:\d+|:\d+))?(?:/:\d+(?:-\d+)?)?")
    sentence = "裁定):2026-12-17 1930 UTC 健康轮是首次开启后的读数"
    assert old.search(sentence) is not None   # 旧正则确实误收(红证据钉住,防静默回退)
    assert old.search("验见 **:2026-12-17") is not None
    assert mod.BARE_RE.search(sentence) is None
    assert mod.BARE_RE.search("验见 **:2026-12-17") is None
    # 真阳性仍收(裸形态三样 + 文件引用归形态①不受影响)
    assert mod.BARE_RE.search("见 :123") is not None
    assert mod.BARE_RE.search("区间 :12-15 一样") is not None
    assert mod.BARE_RE.search("斜杠 :12-:15 也收") is not None
    assert mod.REF_RE.search("见 foo.py:123") is not None


def test_bare_iso_date_not_collected_end_to_end(gate):
    """#1336 端到端:过去真实错句原文进基线收集后应零条;真阳性形态照收。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "裁定):2026-12-17 1930 UTC 健康轮是首次开启后的读数。\n"
                     "验见 **:2026-12-17,同日读数对齐。\n")
    assert run("--update-baseline") == 0
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["files"]
    assert saved.get("doc/GUIDE.md", {}) == {}
    _write_doc(repo, "见 :123,区间 :12-15,斜杠 :12-:15。\n")
    assert run("--update-baseline") == 0
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["files"]
    guide = saved["doc/GUIDE.md"]
    assert ":123" in guide and ":12-15" in guide and ":12-:15" in guide


def test_exempt_with_bad_target_goes_to_notes(gate, capsys):
    """评审 P2-5:带合规豁免但目标可疑(越界)→ 绿但打说明行。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "见 backend/ipdb/_target.py:1。\n")
    run("--update-baseline")
    _write_doc(repo, "见 backend/ipdb/_target.py:1。\n"
                     "再 backend/ipdb/_target.py:99999 <!-- 行号引用豁免: 待复核 · 到期 2999-01-01 · 批准 steponeerror -->\n")
    assert run() == 0
    assert "99999" in capsys.readouterr().out


def test_exempt_blank_reason_is_missing_field(gate):
    """评审 P2-2:理由字段去空白为空 = 缺字段红。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "见 backend/ipdb/_target.py:1。\n")
    run("--update-baseline")
    _write_doc(repo, "见 backend/ipdb/_target.py:1。\n"
                     "再 backend/ipdb/_target.py:1 <!-- 行号引用豁免:  · 到期 2999-01-01 · 批准 x -->\n")
    assert run() == 1


def test_exempt_marker_in_js_block_comment_end(gate):
    """评审 P2-3:块注释以 */ 结尾的豁免标记也认。"""
    baseline, run = gate
    repo = mod.REPO
    (repo / "frontend" / "src").mkdir(parents=True)
    (repo / "frontend" / "src" / "p.js").write_text(
        "// 见 backend/ipdb/_target.py:1\n", encoding="utf-8")
    run("--update-baseline")
    (repo / "frontend" / "src" / "p.js").write_text(
        "// 见 backend/ipdb/_target.py:1\n"
        "/* 再见 backend/ipdb/_target.py:1 // 行号引用豁免: 块注释结尾 · 到期 2999-01-01 · 批准 steponeerror */\n",
        encoding="utf-8")
    assert run() == 0


def test_resolve_target_multi_match_returns_none(gate):
    """评审 P2-6:裸文件名多同名时 _resolve_target 直接返回 None(跳过校验)。"""
    repo = mod.REPO
    (repo / "a").mkdir()
    (repo / "b").mkdir()
    for d in ("a", "b"):
        (repo / d / "same.md").write_text("第一行\n\n", encoding="utf-8")
    assert mod._resolve_target("same.md", repo / "doc" / "G.md") is None


def test_py_scan_syntaxerror_is_swallowed(gate, monkeypatch):
    """评审 P2-6:tokenize 抛 SyntaxError 兜底放过,不炸门。"""
    import tokenize
    baseline, run = gate
    repo = mod.REPO

    def boom(*a, **k):
        raise SyntaxError("残缺")

    monkeypatch.setattr(tokenize, "generate_tokens", boom)
    (repo / "backend" / "ipdb" / "_broken.py").write_text(
        "# 见 _target.py:1\n", encoding="utf-8")
    assert run("--update-baseline") == 0
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["files"]
    assert "backend/ipdb/_broken.py" not in saved


def test_baseline_exempt_occurrences_do_not_inflate_allowance(gate):
    """#1297 用例①:基线含带合规标记的出现处 + 新增不带标记 → 必红。
    修前:基线计数含标记出现处,名额虚高,新增漏红。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo,
               "存量 backend/ipdb/_target.py:1 <!-- 行号引用豁免: 案底 · 到期 2999-01-01 · 批准 steponeerror -->\n"
               "存量 backend/ipdb/_target.py:1。\n")
    assert run("--update-baseline") == 0
    saved = json.loads(baseline.read_text(encoding="utf-8"))
    assert saved["files"]["doc/GUIDE.md"]["backend/ipdb/_target.py:1"] == 2
    assert saved["exempt"]["doc/GUIDE.md"]["backend/ipdb/_target.py:1"] == 1
    # 新增一条不带标记 → 可红名额(2−1=1)已用完,必红
    _write_doc(repo,
               "存量 backend/ipdb/_target.py:1 <!-- 行号引用豁免: 案底 · 到期 2999-01-01 · 批准 steponeerror -->\n"
               "存量 backend/ipdb/_target.py:1。\n"
               "新增 backend/ipdb/_target.py:1(不带标记)。\n")
    assert run() == 1


def test_expired_marker_in_baseline_is_red(gate):
    """#1297 用例②:基线内的出现处标记过期 → 必红(修前被名额切片吞掉不报)。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo,
               "见 backend/ipdb/_target.py:1 <!-- 行号引用豁免: 旧案底 · 到期 1999-01-01 · 批准 steponeerror -->\n")
    assert run("--update-baseline") == 0
    assert run() == 1


def test_missing_field_marker_in_baseline_is_red(gate):
    """#1297 用例③:基线内的出现处标记缺字段 → 必红(修前被名额切片吞掉不报)。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo,
               "见 backend/ipdb/_target.py:1 <!-- 行号引用豁免: 少了到期和批准 -->\n")
    assert run("--update-baseline") == 0
    assert run() == 1


def test_old_baseline_without_exempt_field_still_works(gate):
    """老基线(无 exempt 字段)照读,缺省按 0,行为与以前一致。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "存量 backend/ipdb/_target.py:1。\n")
    run("--update-baseline")
    saved = json.loads(baseline.read_text(encoding="utf-8"))
    assert "exempt" not in saved  # 无标记基线不写 exempt,字节不变
    assert run() == 0
