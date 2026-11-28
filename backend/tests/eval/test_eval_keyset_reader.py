# backend/tests/eval/test_eval_keyset_reader.py
"""keyset_reader(全量键集快照读取函数,#569 PR-1 交付)的合同钉。

快照由 keyset_snapshot.py 落(行 = <单元>|<分类类型>,排序,gzip
mtime=0);这里用合成快照钉读取合同,不碰库、不开扫描器。

变异敏感性:
- load_keyset 按 ctype 过滤的分支拆掉(全类型混回)→ 前两条用例红;
- 缺文件返回空集的分支拆掉(炸出)→ 第三条用例红;
- unit_class 的 v6 判据换成「带 / 才是 v6」类错判 → v6 用例红。
"""
import gzip
import json
import sys
from pathlib import Path

# backend/scripts 不在 pytest 的 sys.path(fusion_replay_gate 导入先例,
# tests/core/test_fusion_replay_gate_import.py 同款路径注入)
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

from keyset_reader import (iter_shared_units, list_sources, load_keyset,  # noqa: E402
                           load_keyset_pairs, load_meta, merge_keysets,
                           pair_prefilter_ok, unit_class)


def _make_run(tmp_path):
    """合成一轮快照:两源,含 v4 单地址/网段、v6 单地址、双类型同单元。"""
    run_dir = tmp_path / "20260101T000000Z"
    run_dir.mkdir(parents=True)
    files = {
        "spamhaus": [
            "1.0.0.1|blacklist",
            "1.0.0.2|blacklist",
            "10.0.0.0/8|blacklist",
            "2606:4700::1|blacklist",
        ],
        "danmeuk_tor": [
            "9.9.9.9|tor",          # 同单元双类型(审计按 (单元,类型) 对算)
            "9.9.9.9|blacklist",
        ],
    }
    for src, lines in files.items():
        with gzip.open(run_dir / f"{src}.txt.gz", "wb") as gz:
            gz.write(("\n".join(lines) + "\n").encode("utf-8"))
    meta = {"run_id": run_dir.name, "asof": 1_765_000_000.0,
            "epochs": {"spamhaus": [1, None]},
            "units_total": 6, "units_by_class": {"v4_single": 3},
            "n_sources": 2, "counts": {s: len(v) for s, v in files.items()},
            "stats": {"skipped_anomalies": 0, "anomalous_records": 0}}
    (run_dir / "meta.json").write_text(
        json.dumps(meta, indent=2, sort_keys=True), encoding="utf-8")
    return run_dir


def test_unit_class_four_columns():
    """四栏判据:v4/v6 × 单地址/网段(#524 分栏,网段与单地址不互比)。"""
    assert unit_class("1.0.0.1") == "v4_single"
    assert unit_class("10.0.0.0/8") == "v4_cidr"
    assert unit_class("2606:4700::1") == "v6_single"
    assert unit_class("2a00:1450:4001::/48") == "v6_cidr"


def test_load_keyset_filters_by_ctype(tmp_path):
    run = _make_run(tmp_path)
    assert load_keyset(run, "spamhaus", "blacklist") == {
        "1.0.0.1", "1.0.0.2", "10.0.0.0/8", "2606:4700::1"}
    assert load_keyset(run, "spamhaus", "tor") == set()
    assert load_keyset(run, "danmeuk_tor", None) == {"9.9.9.9"}
    assert load_keyset(run, "danmeuk_tor", "tor") == {"9.9.9.9"}
    assert load_keyset(run, "danmeuk_tor", "blacklist") == {"9.9.9.9"}


def test_load_keyset_missing_file_is_empty(tmp_path):
    run = _make_run(tmp_path)
    assert load_keyset(run, "absent", "blacklist") == set()
    assert load_keyset_pairs(run, "absent") == set()


def test_load_keyset_pairs_shape(tmp_path):
    """(单元,分类类型)对集 = pairwise.source_pair_sets 同形状(PR-2
    喂法);同单元双类型各成一队。"""
    run = _make_run(tmp_path)
    assert load_keyset_pairs(run, "danmeuk_tor") == {
        ("9.9.9.9", "tor"), ("9.9.9.9", "blacklist")}


def test_meta_and_sources_roundtrip(tmp_path):
    run = _make_run(tmp_path)
    meta = load_meta(run)
    assert meta["run_id"] == "20260101T000000Z"
    assert meta["epochs"] == {"spamhaus": [1, None]}
    assert list_sources(run) == ["danmeuk_tor", "spamhaus"]


# ── PR-2 新函数:逐对流式归并与预筛(#569 设计稿 §3.2)──────────

def _write_source(run_dir, src, lines):
    with __import__("gzip").open(run_dir / f"{src}.txt.gz", "wb") as gz:
        gz.write("\n".join(sorted(lines)).encode("utf-8") + b"\n")


def test_merge_keysets_matches_bruteforce(tmp_path):
    """oracle:归并结果 == 暴力集合求交(load_keyset / load_keyset_pairs)。
    含多类型同单元(按单元数只计一次)、v4/v6、网段混排、仅一侧有的
    单元;shared_by_class 四栏合计 == shared。"""
    run = tmp_path / "20260201T000000Z"
    run.mkdir(parents=True)
    a_lines = [f"10.0.{i}.1|blacklist" for i in range(60)]
    a_lines += [f"10.1.{i}.0/24|blacklist" for i in range(20)]
    a_lines += [f"2001:db8::{i}|proxy" for i in range(15)]
    a_lines += ["10.9.9.9|tor", "10.9.9.9|blacklist"]     # 双类型同单元
    b_lines = [f"10.0.{i}.1|blacklist" for i in range(30, 90)]   # 交 30
    b_lines += [f"10.0.{i}.1|proxy" for i in range(30, 60)]      # 同单元异类型
    b_lines += [f"192.168.{i}.1|blacklist" for i in range(25)]   # 仅 b
    _write_source(run, "sa", a_lines)
    _write_source(run, "sb", b_lines)
    m = merge_keysets(run, "sa", "sb")
    ua, ub = load_keyset(run, "sa"), load_keyset(run, "sb")
    pa, pb = load_keyset_pairs(run, "sa"), load_keyset_pairs(run, "sb")
    assert m["shared"] == len(ua & ub)
    assert m["only_a"] == len(ua - ub)
    assert m["only_b"] == len(ub - ua)
    assert m["shared_pairs"] == len(pa & pb)
    assert sum(m["shared_by_class"].values()) == m["shared"]
    # 同场单元必有一个 v4_single(10.0.x.x 交)与一个 v6 栏外的双类型单元
    assert set(iter_shared_units(run, "sa", "sb")) == {u.encode() for u in (ua & ub)}


def test_merge_keysets_missing_file_all_only(tmp_path):
    run = tmp_path / "20260201T000001Z"
    run.mkdir(parents=True)
    _write_source(run, "only", [f"10.0.0.{i}|blacklist" for i in range(5)])
    m = merge_keysets(run, "only", "absent")
    assert m == {"shared": 0, "shared_pairs": 0,
                 "shared_by_class": {"v4_single": 0, "v4_cidr": 0,
                                     "v6_single": 0, "v6_cidr": 0},
                 "only_a": 5, "only_b": 0}


def test_merge_prefix_units_distinct(tmp_path):
    """「1.2.3.4」和「1.2.3.40」互为前缀、两边都在:归并键带「|」才
    不把同场少数成一边-only(评审建议改 3:确定性例子,不靠随机数
    碰巧撞到)。"""
    run = tmp_path / "20260201T000002Z"
    run.mkdir(parents=True)
    for src in ("pa", "pb"):
        _write_source(run, src, ["1.2.3.4|blacklist", "1.2.3.40|blacklist"])
    m = merge_keysets(run, "pa", "pb")
    assert m["shared"] == 2 and m["only_a"] == 0 and m["only_b"] == 0
    assert sorted(iter_shared_units(run, "pa", "pb")) == \
        [b"1.2.3.4", b"1.2.3.40"]


def test_pair_prefilter_ok_uses_counts(tmp_path):
    # counts 是「单元|类型」行数;缺源 = 0 行 → 恒不过筛
    counts = {"big": 500, "small": 3, "absent": 0}
    assert pair_prefilter_ok(counts, "big", "small", 100) is False
    assert pair_prefilter_ok(counts, "big", "absent", 100) is False
    assert pair_prefilter_ok(counts, "big", "big2", 100) is False  # big2 缺
    assert pair_prefilter_ok({**counts, "big2": 100}, "big", "big2", 100) is True
