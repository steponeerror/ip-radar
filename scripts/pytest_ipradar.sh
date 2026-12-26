#!/usr/bin/env bash
# pytest_ipradar.sh — 本地 pytest 包装器,免疫 _editable_impl_sopagent.pth 污染(retro P1-4 固化)。
#
# 污染机制(2026-11-03 实测,证据链):
#   - 另一项目 sopagent 以 pip editable 装进系统 python(PATH 上的 python3 =
#     miniforge3/3.13),留下 site-packages/_editable_impl_sopagent.pth,内容一行:
#     /home/huxiao/dev/sopagent
#   - 该目录带 tests/__init__.py(正则包);本仓 backend/tests 无 __init__.py
#     (namespace 包,靠 cwd 进 sys.path 导入)。Python 导入规则:路径上任何
#     位置的「正则包」无条件压过 namespace portions → `from tests.conftest
#     import KEY_JWT_SECRET`(tests/auth/test_security_matrix.py:29、
#     tests/lookup/test_benign_assertion.py:14 的 from tests.lookup.
#     test_lookup_pipeline import …)被劫到
#     /home/huxiao/dev/sopagent/tests/conftest.py,报
#     "ImportError: cannot import name 'KEY_JWT_SECRET' from 'tests.conftest'"
#   - 后果:--collect-only 全量 = 2418 collected + 2 errors;干净环境
#     (backend/.venv,3.12,无 pth)= 2456 collected + 0 errors;差 38 恰好
#     等于两个报错文件自身的用例数。若 sopagent 的 conftest 恰有同名符号,
#     则更糟:静默导入错误代码(假绿/漏收集)。
#
# 机制:启动后先扫 site-packages 的 *.pth,取其注入且带 tests/__init__.py 的
# 目录(即会遮蔽本仓 tests 命名空间的外来根),从 sys.path 剥离,再进
# pytest.main()。判据:pth 在场时 wrapper 收集数 == 干净环境收集数(验收时
# 实测 2458 == 2458,0 errors,2026-11-03 集成分支复验)。参数原样透传 pytest。
#
# 解释器选择:backend/.venv 优先(README「Tests」正路);没有 venv 时退回
# PATH 上的 python3(须自带依赖;本机 miniforge 恰有全套后端依赖)。退回是
# 刻意的,但要出声:回退发生时往 stderr 打一行,点名实际用的解释器(#511,
# 2026-11-27——静默回退曾让 worktree 调用者不知道自己没走 venv)。两条路
# 都过同一套 sys.path 清洗(venv 本就干净,清洗为 no-op)。
#
# 便捷开关 --no-env-dep := 追加 -m 'not env_dep'(环境依赖用例退场;
# marker 定义见 backend/pytest.ini)。与显式 -m 同用会静默互相覆盖 → 直接报错。
#
# network 尾行提示(#693,2026-12-01):跑完后若有用例被 network 门跳过
# (缺 IP_RADAR_E2E_NETWORK=1,conftest 钩子打 skip),往 stderr 打一行
# 计数,不让跳过藏在汇总数里。
# real_mirror 同口径(#2055):读本机 untracked 生产数据副本的用例缺省
# skip;设 IP_RADAR_TEST_REAL_MIRROR=1 显式打开。
set -euo pipefail

usage() {
  cat <<'EOF'
用法: scripts/pytest_ipradar.sh [PYTEST_ARGS...] [--no-env-dep]
  本仓 pytest 包装器:剥离 .pth 注入的外来 tests 正则包路径后跑 pytest,
  参数原样透传(在 backend/ 目录下调用,同 README 用法)。
  --no-env-dep  追加 -m 'not env_dep',跳过环境依赖用例(见 backend/pytest.ini);
                与显式 -m 同给会报错(两道 -m 互相覆盖,不猜用户意图)
  -h/--help     本说明(要 pytest 自身 --help:scripts/pytest_ipradar.sh -- --help)
EOF
}

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if [ -x "$REPO_ROOT/backend/.venv/bin/python" ]; then
  PY="$REPO_ROOT/backend/.venv/bin/python"
else
  PY=python3
  # 回退出声(#511,2026-11-27):行为保留(见文件头「解释器选择」),但静默
  # 退回没人知道——裸建的工作树最容易踩(跑过 scripts/worktree_init.sh 的才有
  # 自己的 .venv)。
  echo "pytest_ipradar: backend/.venv 缺失,回退 PATH 上的 python3(工作树里请用主检出 venv 的绝对路径): 解释器 = $(command -v -- "$PY")" >&2
fi

ARGS=()
NO_ENV_DEP=0
for a in "$@"; do
  case "$a" in
    --no-env-dep) NO_ENV_DEP=1 ;;
    -h|--help)    if [ "${#ARGS[@]}" -eq 0 ]; then usage; exit 0; else ARGS+=("$a"); fi ;;
    *)            ARGS+=("$a") ;;
  esac
done
# 剥首个裸 `--`(评审 P2-2:让 `-- --help` 等隔商语法真正透传给 pytest 本身)
if [ "${ARGS[0]-}" = "--" ]; then ARGS=("${ARGS[@]:1}"); fi
if [ "$NO_ENV_DEP" -eq 1 ]; then
  for a in "${ARGS[@]+"${ARGS[@]}"}"; do
    case "$a" in
      -m|-m*) echo "pytest_ipradar:--no-env-dep 与显式 -m 同给会互相覆盖,拒绝执行(把 --no-env-dep 去掉,自己写完整 -m 表达式)" >&2; exit 2 ;;
    esac
  done
  ARGS+=(-m "not env_dep")
fi

exec "$PY" -c '
import glob, os, site, sys

# --- 剥离 .pth 注入且会遮蔽本仓 tests 命名空间的外来根(机制见文件头)---
injected = set()
for sd in list(site.getsitepackages()) + [site.getusersitepackages()]:
    for pth in glob.glob(os.path.join(sd, "*.pth")):
        try:
            with open(pth, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        for ln in lines:
            ln = ln.strip()
            if not ln or ln.startswith("#") or ln.startswith("import ") or ln.startswith("import\t"):
                continue  # .pth 只可能两种行:路径 或 import 语句;只关心路径行
            injected.add(os.path.realpath(ln))

shadowing = {p for p in injected if os.path.isfile(os.path.join(p, "tests", "__init__.py"))}
if shadowing:
    sys.path[:] = [
        q for q in sys.path if os.path.realpath(q) not in shadowing
    ]
    print("pytest_ipradar: 已剥离外来 tests 正则包路径: %s" % ", ".join(sorted(shadowing)), file=sys.stderr)

import pytest


class _NetworkSkipCounter:
    """数 setup 阶段因 network 门被跳的用例(#693;理由串含 network: 前缀)。"""

    def __init__(self):
        self.n = 0

    def pytest_runtest_logreport(self, report):
        if report.when == "setup" and report.skipped and "network:" in str(report.longrepr):
            self.n += 1


counter = _NetworkSkipCounter()
rc = int(pytest.main(sys.argv[1:], plugins=[counter]))
if counter.n:
    sys.stdout.flush()  # 管道下 stdout 块缓冲,先清干再打尾行,保证它落在最后一行
    print(
        f"pytest_ipradar: network 门跳过 {counter.n} 条"
        f"(设 IP_RADAR_E2E_NETWORK=1 真跑;#693)",
        file=sys.stderr,
    )
sys.exit(rc)
' "${ARGS[@]+"${ARGS[@]}"}"
