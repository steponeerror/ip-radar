#!/usr/bin/env python3
"""check_conflict_markers.py — 全仓冲突标记闸(只读,issue #1494,2026-12-20)。

起因(2026-12-19 #1431 整合波复盘):子代理解冲突时把带 `<<<<<<< HEAD` /
`=======` / `>>>>>>> origin/master` 的手册原样提交,随 squash 合入 master
约 30 分钟;当时所有必需检查全绿——copy-sync 的 literal 恰好命中、结构闸
只看 CHANGELOG、源数字闸只数数字,没有任何一道门看「别的文件带没带标记」。

规则(退出码 0 = 绿,1 = 红,红时逐条 `file:line` 点名):
- 行首 `<<<<<<< `、`>>>>>>> `、`||||||| `(diff3 冲突段)直接算命中;
- 孤行 `=======`(恰好七个等号独占一行)**只在同一文件里已有 `<<<<<<< `
  时才算命中**——markdown 的 setext 标题(下一行一串等号)和 `====` 分隔线
  合法且常见,没有开标记就不该红(宁少算)。

扫描面:`git ls-files` 的跟踪文件,排除测试夹具目录(路径里带 `fixtures`
段——merge_pr 等单测的夹具合法放着带标记的样例)、`*.jsonl` 与 `*.lmdb*`
(数据面)、以及含 NUL 字节的二进制文件。落不到 git 的 untracked 文件天然
不进门(本闸管的是「进 master 的东西」,与 CI 的 checkout 视角一致)。

跑法:`python3 scripts/check_conflict_markers.py [仓库根]`(缺省取本脚本
所在仓的根)。通电三处:① `repo_gates` job「Conflict marker gate (#1494)」
步;② `scripts/merge_pr.py` 合并收尾(_merged_pull)在结构闸之后补查;
③ 子代理整合任务书要求提交前 `git grep -n -E '^(<<<<<<< |>>>>>>> )'`
必须为空(见 docs/agents/dispatch.md,人守)。单测
`scripts/test_check_conflict_markers.py` 随 `repo_gates` job 的
「scripts unit tests (pytest ../scripts)」步。
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# fixtures 只在「测试路径下」才豁免(#1494 一审 P2-C:旧写法任一段命中就
# 排除,把 scripts/fixtures/ 的源数据面和 ops/pipeline-core/fixtures/
# precedents/ 的活判例文档整段放过——后者正是会被多张 PR 轮改的
# #1431 同形态)。判法:fixtures/__fixtures__ 段之前存在含 test 的段
# (tests/test/__tests__),或段名本身是 __fixtures__,或文件名含 .fixture.。
EXCLUDE_SEG_FIXTURES = {"fixtures", "__fixtures__"}
# 文件名排除:`*.jsonl` 与 `*.lmdb*`(数据面,不是给人读的文本)
EXCLUDE_NAME_MARKS = (".jsonl", ".lmdb")

OPEN_MARKS = ("<<<<<<< ", ">>>>>>> ", "||||||| ")
SEP_MARK = "======="


def _is_test_fixture(name: str) -> bool:
    """fixtures 只在测试路径下豁免(P2-C);非测试路径下叫 fixtures 的目录照扫。"""
    parts = Path(name).parts
    if ".fixture." in parts[-1]:
        return True
    for i, seg in enumerate(parts[:-1]):
        if seg in EXCLUDE_SEG_FIXTURES:
            if seg == "__fixtures__" or any("test" in p.lower() for p in parts[:i]):
                return True
    return False


def collect_files(repo: Path) -> list[Path]:
    """仓库根 → 跟踪文件清单(git ls-files;git 退非零时回退 os.walk——
    git 二进制本身缺失是抛 FileNotFoundError 不回退;同一套排除规则,
    测试里的临时目录不是 git 仓,走回退腿)。"""
    r = subprocess.run(["git", "ls-files", "-z"], cwd=repo,
                       capture_output=True)
    if r.returncode == 0:
        names = [n for n in r.stdout.decode("utf-8", "replace").split("\0") if n]
    else:
        names = sorted(
            str(p.relative_to(repo))
            for p in repo.rglob("*") if p.is_file()
        )
    files = []
    for name in names:
        if _is_test_fixture(name):
            continue
        if any(mark in Path(name).name for mark in EXCLUDE_NAME_MARKS):
            continue
        files.append(repo / name)
    return files


def scan_text(text: str) -> list[tuple[int, str]]:
    """一行一个 (行号, 标记文本);孤行 ======= 无开标记时不计。"""
    has_open = any(line.startswith(m) for m in OPEN_MARKS
                   for line in text.splitlines())
    hits: list[tuple[int, str]] = []
    for i, line in enumerate(text.splitlines(), start=1):
        if line.startswith(OPEN_MARKS):
            hits.append((i, line[:12]))
        elif line.rstrip("\r") == SEP_MARK and has_open:
            hits.append((i, SEP_MARK))
    return hits


def main(argv: list[str] | None = None) -> int:
    repo = Path(argv[0]).resolve() if argv else REPO
    bad: list[str] = []
    scanned = 0
    for path in collect_files(repo):
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"\0" in data:  # 二进制(NUL 探测),不按文本扫
            continue
        scanned += 1
        for lineno, mark in scan_text(data.decode("utf-8", "replace")):
            bad.append(f"{path}: {lineno}: {mark}")
    if bad:
        print(f"冲突标记闸红:共 {len(bad)} 处(file:line: 标记)")
        for line in bad:
            print(f"  {line}")
        return 1
    print(f"冲突标记闸绿:扫描 {scanned} 个文本文件,无冲突标记。")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
