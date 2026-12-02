"""#726 评测 CLI 旗标面合同测试:argv → 解析结果快照(缺省不漂)。

被钉对象 = `ipdb._eval.__main__.build_parser()`(第②笔起 = cli_config 的
同一构建点)。两层等价证明里的第二层「缺省不漂」:任何人改旗标缺省、
`type=`、`dest` 名,本测试当场红。夹具 25 条 argv 全部取自仓内真实调用
形态(月轮 LEG_ORDER 14 腿 / gate 族 / materialize_source.sh / 排他率
探针 / ops measurement.mjs / _eval_manager.py / 契约 runner 覆盖)。

快照再生:只在「有意改旗标面」的工单里做(勿手改 json),命令见文件尾
「快照再生指南」块。
"""
import json
from pathlib import Path

import pytest

from ipdb._eval.__main__ import build_parser

_SNAPSHOT_PATH = Path(__file__).parent / "eval_cli_config.snapshot.json"
_SNAPSHOT = json.loads(_SNAPSHOT_PATH.read_text(encoding="utf-8"))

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
    # ── gate 族 ──
    ("gate-cand", ["--gate", "cand"]),
    ("canary", ["--canary"]),
    ("gate-cand-run-seed-assets", ["--gate", "cand", "--run-seed", "7",
                                   "--assets-dir", "/tmp/x/assets"]),
    # materialize_source.sh(哨兵腿)
    ("sentinel-cand", ["--sentinel", "cand"]),
    # 候选 feed 排他率探针(enqueue-issues / quality_contract.json 覆盖面)
    ("exclusive-feed", ["--exclusive", "/tmp/x/feed.txt"]),
    ("exclusive-feed-seed-json", ["--exclusive", "/tmp/x/feed.txt",
                                  "--seed", "7", "--json"]),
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
    """第二层「缺省不漂」:解析结果与快照逐键相等(值含类型:int≠str)。"""
    assert vars(build_parser().parse_args(argv)) == _SNAPSHOT[case_id]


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
