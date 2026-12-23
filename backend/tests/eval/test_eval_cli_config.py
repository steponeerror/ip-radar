"""#726 评测 CLI 旗标面合同测试:两层等价证明。

被钉对象 = `ipdb._eval.cli_config.build_parser()` + `EvalConfig` +
`load_config`(cli_config.py 与 __main__.py 共用同一构建点,两条路不可
能漂)。两层:
- 第一层「映射不漏」:asdict(load_config(argv)) == vars(parse_args(argv))
  —— EvalConfig 少字段/多字段/改名字段当场 TypeError 红。
- 第二层「缺省不漂」:asdict(load_config(argv)) == 快照 —— 改旗标缺省、
  `type=`、`dest` 名当场红。快照 = 第①笔「纯移动」后的 parser 输出。

夹具 30 条 argv 全部取自仓内真实调用形态(P2-5:四条 keyed 用例加入后 25→29;#1416 E3 加 --readout --not-before 后 29→30)(月轮 LEG_ORDER 14 腿 / gate
族 / materialize_source.sh / 排他率探针 / ops measurement.mjs /
_eval_manager.py / 契约 runner 覆盖)。

快照再生:只在「有意改旗标面」的工单里做(勿手改 json),命令见文件尾
「快照再生指南」块。
"""
import dataclasses
import json
import os
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest

from ipdb._eval import exclusive
from ipdb._eval.cli_config import EvalConfig, build_parser, load_config

_SNAPSHOT_PATH = Path(__file__).parent / "eval_cli_config.snapshot.json"
_SNAPSHOT = json.loads(_SNAPSHOT_PATH.read_text(encoding="utf-8"))

BACKEND = Path(__file__).resolve().parents[2]          # backend/ (test_eval_cli_json.py 同款)

# 每条 = (case_id, argv)。路径一律 /tmp/x/... 占位(load_config 只解析,
# 不检查文件存在;第②笔同款面)。case_id 进快照键,改名 = 快照 diff。
_ARGV_CASES: list[tuple[str, list[str]]] = [
    # 纯缺省表(最重要的一条:全部缺省值一次钉死)
    ("defaults", []),
    # ── 月轮 LEG_ORDER 14 腿(monthly_eval.sh LEG_ORDER / run_step 原形)──
    ("monthly-model", ["--model"]),
    ("monthly-all", ["--all"]),
    ("monthly-anchors", ["--anchors"]),
    ("monthly-dsem", ["--dsem"]),
    ("monthly-agg-share", ["--agg-share"]),
    ("monthly-sinkhole-probe", ["--sinkhole-probe"]),
    ("monthly-anchor-readouts", ["--anchor-readouts"]),
    ("monthly-truth-v2", ["--truth-v2",
                          "--truth-v2-component",
                          "smallbox=/tmp/x/truth-v2-capture/snapshots",
                          "--truth-v2-component", "honyport=/tmp/x/hp",
                          "--ops-allowlist",
                          "/tmp/x/truth-v2-capture/ops_allowlist.txt"]),
    ("monthly-truth-v2-readout", ["--truth-v2-readout"]),
    ("monthly-audit", ["--audit"]),
    ("monthly-temporal", ["--temporal"]),
    ("monthly-consensus-share", ["--consensus-share"]),
    ("monthly-quality-contract", ["--quality-contract"]),
    ("monthly-readout", ["--readout"]),
    # #1416 E3:月轮壳 readout 腿真实调用形态(--not-before 传本轮起点)
    ("monthly-readout-not-before", ["--readout", "--not-before", "1767225600"]),
    # ── gate 族 ──
    ("gate-cand", ["--gate", "cand"]),
    ("canary", ["--canary"]),
    ("gate-cand-run-seed-assets", ["--gate", "cand", "--run-seed", "7",
                                   "--assets-dir", "/tmp/x/assets"]),
    # materialize_source.sh(哨兵腿)
    ("sentinel-cand", ["--sentinel", "cand"]),
    # 候选 feed 排他率探针(enqueue-issues / quality_contract.json 覆盖面)
    ("exclusive-feed", ["--exclusive", "/tmp/x/feed.txt"]),
    ("exclusive-feed-sample-n-zero", ["--exclusive", "/tmp/x/feed.txt",
                                      "--sample-n", "0"]),   # #1905 P1-1
    ("exclusive-feed-seed-json", ["--exclusive", "/tmp/x/feed.txt",
                                  "--seed", "7", "--json"]),
    # 条目重合探针 / 域名 / 网址 / 文件哈希的证据记分卡(#1012 E0/E1)
    ("keyed-overlap-feed", ["--keyed-overlap", "/tmp/x/feed.txt"]),
    ("keyed-overlap-feed-seed-json", ["--keyed-overlap", "/tmp/x/feed.txt",
                                      "--seed", "7", "--json"]),
    # #1539:候选自身排除的关闭开关
    ("keyed-overlap-include-self", ["--keyed-overlap", "/tmp/x/feed.txt",
                                    "--include-self"]),
    # #1539 评审:派生面文件显式点名排除(可重复)
    ("keyed-overlap-self-source", ["--keyed-overlap", "/tmp/x/feed.txt",
                                   "--self-source", "feed"]),
    ("keyed-scorecard", ["--keyed-scorecard"]),
    ("keyed-scorecard-asof-json", ["--keyed-scorecard", "--asof",
                                   "1767225600", "--json"]),
    # ops measurement.mjs(矩阵扫描 / 锚巡检,均带 --json)
    ("matrix-scan-json-assets", ["--matrix-scan", "--json",
                                 "--assets-dir", "/tmp/x/data/eval/assets"]),
    ("anchor-sweep-json", ["--anchor-sweep", "--json"]),
    # _eval_manager.py(页面上手动跑的单源评估)
    ("source-json", ["cand", "--json"]),
    # 契约 runner 覆盖(contract-path + 可重复 contract-param)
    ("quality-contract-params", ["--quality-contract",
                                 "--contract-path", "/tmp/x/c.json",
                                 "--contract-param", "FEED_FILE=/tmp/x/feed.txt",
                                 "--contract-param", "DATA_DIR=/tmp/x/data"]),
]


@pytest.mark.parametrize("case_id,argv", _ARGV_CASES,
                         ids=[c[0] for c in _ARGV_CASES])
def test_parse_matches_snapshot(case_id, argv):
    """第一层「映射不漏」+ 第二层「缺省不漂」(值含类型:int≠str)。"""
    cfg = load_config(argv)
    assert asdict(cfg) == vars(build_parser().parse_args(argv))
    assert asdict(cfg) == _SNAPSHOT[case_id]


def test_seed_default_is_exclusive_contract():
    """--seed 缺省 = exclusive.DEFAULT_SEED(import 的常量,不是抄的数字)。"""
    assert load_config([]).seed == exclusive.DEFAULT_SEED == 20261018


def test_load_config_defaults_to_sys_argv(monkeypatch):
    """argv=None 时读 sys.argv[1:](与 main() 缺省同式)。"""
    monkeypatch.setattr(sys, "argv", ["prog", "--canary"])
    assert load_config().canary is True
    assert load_config(None).canary is True


def test_eval_config_is_frozen():
    """frozen:handler 里顺手改配置 = 报错(设计稿 §1.2 裁决)。"""
    cfg = load_config([])
    with pytest.raises(dataclasses.FrozenInstanceError):
        cfg.canary = True


def test_eval_config_has_exactly_parser_fields():
    """字段集合 = 解析结果键集合(不多不少,名字逐字 = dest)。"""
    ns = vars(build_parser().parse_args([]))
    assert set(EvalConfig.__dataclass_fields__) == set(ns)


def test_cli_help_exits_zero_and_keeps_percent_literal():
    """#789:`python -m ipdb._eval --help` 必须退 0。argparse 对 help 文案
    做 %-格式化, 文案里的裸 % 是格式符(--positive-recall 的「95% 精确界」
    曾炸 ValueError: unsupported format character '?')。源写 %% 渲染回
    单个 %(证据不丢:原文仍是 95%), 输出含 usage: 与 --anchor-sweep。"""
    p = subprocess.run(
        [sys.executable, "-m", "ipdb._eval", "--help"],
        cwd=str(BACKEND), env={**os.environ},
        capture_output=True, text=True, timeout=120)
    assert p.returncode == 0
    assert "usage:" in p.stdout
    assert "--anchor-sweep" in p.stdout
    assert "95%" in p.stdout


def test_cli_mirror_sync_help_exits_zero():
    """#789 同型面:mirror-sync 子 parser(--face/--dst 等)help 文案退 0。"""
    p = subprocess.run(
        [sys.executable, "-m", "ipdb._eval", "mirror-sync", "--help"],
        cwd=str(BACKEND), env={**os.environ},
        capture_output=True, text=True, timeout=120)
    assert p.returncode == 0
    assert "usage:" in p.stdout


def test_snapshot_covers_all_cases():
    """快照键集合与夹具一一对应:多键少键都红(防再生时漏跑/多跑夹具)。"""
    assert set(_SNAPSHOT) == {cid for cid, _ in _ARGV_CASES}


# ── 快照再生指南(先例:tests/core/test_source_declared_maps.py 尾块)────
# 只在「有意改旗标面(缺省/type/dest)」的工单里再生本快照(不是 git 冲突
# 解法);再生后 PR 描述必须逐条列出变更与裁决依据。勿手改 json:
#   cd backend && python -c "
#     import json
#     from ipdb._eval.__main__ import build_parser
#     from tests.eval.test_eval_cli_config import _ARGV_CASES
#     snap = {cid: vars(build_parser().parse_args(argv)) for cid, argv in _ARGV_CASES}
#     open('tests/eval/eval_cli_config.snapshot.json', 'w', encoding='utf-8').write(
#         json.dumps(snap, ensure_ascii=False, indent=1, sort_keys=True) + '\n')"
