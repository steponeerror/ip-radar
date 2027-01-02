"""monthly_eval.sh 逐腿峰值 RSS 读数钉(#2369 T5,review-2375-r2 P2-B)。

r1 实测:变异 int($NF/1024) → $NF 后级联整跑仍 78 passed——读数与尾行
拼写此前全仓无钉。本文件就是那颗钉,每条想清楚在什么变异下会红:
- test_run_step_tail_line_carries_peak_rss:假 python3 桩走 run_step,
  尾行必须出现 peak-rss=[0-9]+MB(删掉读数拼接或改键名的变异在此红);
- test_peak_rss_mb_sample_report_is_exact_mb:样例 time -v 报告 3652 kB
  必须出精确整数 3(取整变异 int($NF/1024) → $NF 出 3652,在此红)。

跑法(仓根,backend venv 解释器): pytest scripts/test_monthly_eval_rss.py -q
harness 抽 scripts/monthly_eval.sh 的 _peak_rss_mb / run_step 两个函数
(sed 按函数定义行到列 0 的 "}" 切),不整跑脚本(顶层有 origin/master
基线守卫,单测跑不了也不该跑)。
"""
import re
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "monthly_eval.sh"
REPO = SCRIPT.parents[1]


def _bash(harness: str) -> str:
    proc = subprocess.run(["bash", "-c", harness], capture_output=True,
                          text=True, timeout=120)
    return proc.stdout


def _source_funcs(*names: str) -> str:
    """从 monthly_eval.sh 抽指定函数(sed 定义行 → 列 0 "}" 区间)供 source。"""
    args = " ".join(f"-e '/^{name}()/,/^}}/p'" for name in names)
    return f"source <(sed -n {args} '{SCRIPT}')"


def test_run_step_tail_line_carries_peak_rss(tmp_path):
    stub = tmp_path / "stubs" / "python3"
    stub.parent.mkdir()
    stub.write_text("#!/usr/bin/env bash\nprintf 'stub-out\\nstub-err\\n'\nexit 0\n")
    stub.chmod(0o755)
    harness = f"""
set -u
REPO='{REPO}'
ROUND_TS=testpin DRY_RUN=0
LOG_DIR=$(mktemp -d); DATA_DIR=$(mktemp -d)
PATH="{stub.parent}:$PATH"
{_source_funcs("_peak_rss_mb", "run_step")}
run_step pin
"""
    out = _bash(harness)
    assert re.search(r"-- \[pin 尾行\].*peak-rss=[0-9]+MB", out), out


def test_peak_rss_mb_sample_report_is_exact_mb(tmp_path):
    report = tmp_path / "time-v.txt"
    report.write_text(
        "\tCommand being timed: \"python3 -m ipdb._eval\"\n"
        "\tMaximum resident set size (kbytes): 3652\n"
        "\tAverage resident set size (kbytes): 0\n"
        "\tExit status: 0\n")
    harness = f"""
{_source_funcs("_peak_rss_mb")}
_peak_rss_mb '{report}'
"""
    out = _bash(harness).strip()
    # 精确值钉(不是「是整数」):取整变异 int($NF/1024) → $NF 出 3652,此断言红
    assert out == "3", out
