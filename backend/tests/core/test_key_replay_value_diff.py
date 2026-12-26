"""#1971:key_replay 判据改成「共同键 value_diff = 0」。

钉什么:
- 两侧样本键集不同、共同键 value 全同 → 只印 only_A / only_B 与归因
  提示行,不判 DATA DRIFT,verdict 过(退 0);逐源键数差点名源名;
- 共同键有 1 条 value 不同 → verdict 不过(退 1)并点名该键;
- 快照独有键(only_A > 0)被跳过、不重放(review-1980 P1-1:旧代码把
  快照独有键照旧重放,必得未命中载荷而假红判据 2)→ 退 0 且
  `common keys` 行照印;
- 旧快照(无 "pair" 项,review-1980 P2-3)退回现状配对键并打说明行;
- only_A / only_B 计数行只在非零那一侧打(review-1980 P3-1:零侧提示是噪声);
  「键集差 = …」提示行两侧任一有差只打一遍。

样本语义注意:STRIDE=200 只取每源排序后第一个键,假键集少于 200 个时
样本差只落在「排序第一键」上;MISSING 哨兵键恒在两侧样本里。

背景(#1866 R-E2 ③,所有者 2026-12-24 裁):E-1 演练里 smet_nrd
only_A=780,133、共同键 value_diff=0,是镜像数据被本地重建造成的时间差,
不是代码读写差异;旧判据把它误报成 DATA DRIFT。

注入办法照 test_key_replay_switch.py(main 的 sources / epochs / keysets /
replay 关键字参数缝,#557 私名补丁闸);脚本加载先 setenv PYTHONHASHSEED=0
(脚本顶层 execv 守卫)。
"""
import importlib.util
import json
import os
from pathlib import Path

import pytest

_SCRIPT = (Path(__file__).resolve().parents[2] / "scripts" / "key_replay.py")
_LOADED: dict = {}


def _load_key_replay():
    if not _LOADED:
        spec = importlib.util.spec_from_file_location("key_replay", _SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _LOADED["mod"] = mod
    return _LOADED["mod"]


class _FakeSrc:
    def __init__(self, name):
        self.name = name
        self.has_keys = True


def _payload(k, *, asof=None, marker="same"):
    return {"k": k, "asof": asof, "marker": marker}, None, None


def _replay_same(k, *, asof=None, enforce_key_types=False):
    return _payload(k, asof=asof)


def _replay_one_diff(k, *, asof=None, enforce_key_types=False):
    marker = "moved" if k == "k0.example" else "same"
    return _payload(k, asof=asof, marker=marker)


def _replay_miss_if_gone(current_keyset):
    """快照里有、现在键库没了的键 → 回未命中形状(真实重放行为);
    还在库里的键 → 正常载荷。旧代码(P1-1 修前)会把消失键照旧重放、
    拿未命中载荷对快照命中载荷,红在判据 2。"""
    def replay(k, *, asof=None, enforce_key_types=False):
        if k not in current_keyset:
            return None, None, None
        return _payload(k, asof=asof)
    return replay


@pytest.fixture()
def key_replay(monkeypatch):
    monkeypatch.setenv("PYTHONHASHSEED", "0")
    return _load_key_replay()


def _snapshot(tmp_path, key_replay):
    out = tmp_path / "base.json"
    rc = key_replay.main(
        ["--snapshot", str(out)],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 1},
        keysets={"s1": {f"k{i}.example" for i in range(5)}},
        replay=_replay_same)
    assert rc == 0
    return out


_HINT = "键集差 = 两侧数据时间不同,不是读者差异"


def test_keyset_diff_common_values_equal_passes(key_replay, tmp_path, capsys):
    """样本键集不同(两侧各差一键)、共同键 value 全同 → 过;only_A /
    only_B 与归因提示行照印,不再 DATA DRIFT;逐源键数差点名源名。"""
    base = _snapshot(tmp_path, key_replay)
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 2},
        keysets={"s1": {f"k{i}.example" for i in range(5)}
                 | {"extra1.example", "extra2.example", "extra3.example"}},
        replay=_replay_same)
    out = capsys.readouterr().out
    assert rc == 0
    assert "DATA DRIFT" not in out
    # 排序第一键换位:快照样本独有 k0、现在样本独有 extra1
    assert "only_A=1" in out
    assert "only_B=1" in out
    # 提示行只打一遍(#1998,review-1980 二审 P3-5):两侧都有键集差
    # 也只解释一次,不随 only_A / only_B 各打一遍。
    assert out.count(_HINT) == 1
    # 逐源键数差点名(快照 5 键 → 现在 8 键)
    assert "s1: snapshot=5 current=8 (+3)" in out
    # common 行与 judged= 写明关系(#1998,review-1980 二审 P3-4):
    # common 含被归因跳过的键,judged = common − attributed。
    assert ("common keys: 10 (snapshot-only skipped: 1; "
            "judged = common - attributed)") in out


def test_common_key_value_diff_fails_and_names(key_replay, tmp_path, capsys):
    """共同键 1 条 value 不同 → 退 1,点名该键。"""
    base = _snapshot(tmp_path, key_replay)
    rc = key_replay.main(
        ["--compare", str(base)],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 1},
        keysets={"s1": {f"k{i}.example" for i in range(5)}},
        replay=_replay_one_diff)
    out = capsys.readouterr().out
    assert rc == 1
    assert "k0.example" in out


def test_snapshot_only_keys_skipped_not_replayed(key_replay, tmp_path, capsys):
    """only_A > 0(快照样本独有 k0)、消失键重放得未命中载荷 → 跳过不判,
    退 0 且 `common keys` 行照印(review-1980 P1-1)。旧代码把
    消失键照旧重放、红在判据 2 退 1。"""
    base = _snapshot(tmp_path, key_replay)
    now = set(key_replay.MISSING)  # 现在键库只剩哨兵键,样本 = 哨兵键
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 2},
        keysets={"s1": now},
        replay=_replay_miss_if_gone(now))
    out = capsys.readouterr().out
    assert rc == 0
    assert "DATA DRIFT" not in out
    assert "only_A=1" in out
    assert ("common keys: 10 (snapshot-only skipped: 1; "
            "judged = common - attributed)") in out


def test_legacy_snapshot_without_pair_falls_back(key_replay, tmp_path, capsys):
    """旧快照(无 "pair" 项,review-1980 P2-3)退回现状配对键并打一行
    说明,不炸、verdict 照判。"""
    base = _snapshot(tmp_path, key_replay)
    snap = json.loads(base.read_bytes())
    snap.pop("pair")
    base.write_bytes(json.dumps(snap).encode())
    rc = key_replay.main(
        ["--compare", str(base)],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 1},
        keysets={"s1": {f"k{i}.example" for i in range(5)}},
        replay=_replay_same)
    out = capsys.readouterr().out
    assert rc == 0
    assert "snapshot has no stored pair" in out


def test_attribution_hint_only_on_nonzero_side(key_replay, tmp_path, capsys):
    """计数行只在非零那一侧打(review-1980 P3-1):only_A 侧带计数行,
    only_B 为零侧不打印计数行;「键集差 = …」提示行只打一遍。"""
    base = _snapshot(tmp_path, key_replay)
    now = set(key_replay.MISSING)  # 样本差只在 only_A 侧
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 2},
        keysets={"s1": now},
        replay=_replay_same)
    out = capsys.readouterr().out
    assert rc == 0
    assert "only_A=1" in out
    assert "only_B=" not in out
    assert out.count(_HINT) == 1


def _payload_cov(k, sources, *, asof=None):
    return ({"k": k, "asof": asof,
             "classifications": {"blacklist": {"details": [
                 {"source": s} for s in sources]}},
             "attributes": {}}, None, None)


def _replay_cov(cover_keys):
    """cover_keys 里的键带 sa 覆盖源,其余不带。"""
    def replay(k, *, asof=None, enforce_key_types=False):
        return _payload_cov(k, ["sa"] if k in cover_keys else (), asof=asof)
    return replay


def test_coverage_change_attributed_not_judged(key_replay, tmp_path, capsys):
    """覆盖源三分类(review-1980-r2 P1-1 收紧后的合法归因):S_snap !=
    S_now 且覆盖源换过纪元、键已离开其现键库 → 按源归因不判——快照侧
    有 sa 覆盖、现载侧丢失属数据时间差 → 退 0、`sa: -1 keys lost
    coverage` 与 attributed 行照印。"""
    base = tmp_path / "base.json"
    keysets = {"s1": {f"k{i}.example" for i in range(5)}}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 1},
        keysets=keysets,
        replay=_replay_cov({f"k{i}.example" for i in range(5)})) == 0
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 2},
        keysets=keysets,
        replay=_replay_cov(set()))
    out = capsys.readouterr().out
    # k0.example(样本 stride 命中):快照 sa → 现载无 → 归因;
    # 哨兵键两侧同空覆盖,照判。
    assert "attributed=1 judged=10" in out
    assert "sa: -1 keys lost coverage" in out
    assert rc == 0


def test_same_coverage_real_diff_still_red(key_replay, tmp_path, capsys):
    """同覆盖源集合、无纪元变化、字节不同 → 仍然红(归因不是万能放行,
    主会话代裁 2026-12-25 (b))。"""
    base = tmp_path / "base.json"
    keysets = {"s1": {f"k{i}.example" for i in range(5)}}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1},
        keysets=keysets, replay=_replay_cov(set())) == 0
    def replay2(k, *, asof=None, enforce_key_types=False):
        p, _i, _g = _payload_cov(k, (), asof=asof)
        if k == "k0.example":
            p["raw"] = "changed-value"
        return p, None, None
    rc = key_replay.main(
        ["--compare", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1},
        keysets=keysets, replay=replay2)
    out = capsys.readouterr().out
    assert rc == 1
    assert "k0.example" in out


def test_attribution_dominant_exits_2(key_replay, tmp_path, capsys):
    """归因占共同键多数 → 打 ATTRIBUTION-DOMINANT 并退 2(不是 0),
    主会话代裁 2026-12-25 (a):这种面不适合做读者等价验证。
    (review-1980-r2 P1-1 后归因要覆盖源换纪元才成立,故 sa 带纪元差
    并放行;红键优先级见 P2-2,这里 ok=True 只走退 2。)"""
    base = tmp_path / "base.json"
    keysets = {"s1": {f"k{i}.example" for i in range(5)}}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 1},
        keysets=keysets,
        replay=_replay_cov(keysets["s1"] | set(key_replay.MISSING))) == 0
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 2},
        keysets=keysets, replay=_replay_cov(set()))
    out = capsys.readouterr().out
    # 整句断言(review-1996-u4 P2-2):这行 G3 自比打不出来,只断子串
    # 等于逐字性没有自动化证据。
    assert ("ATTRIBUTION-DOMINANT: attributed keys are the majority of common keys "
            "— this face is not suitable for reader-equivalence validation") in out
    assert rc == 2


def test_same_epoch_coverage_loss_judged_not_attributed(key_replay, tmp_path,
                                                        capsys):
    """同纪元、同键集、重放少一个覆盖源(review-1980-r2 P1-1 反例):
    不是数据时间差,是读者丢了证据 → 不归因、照判据 2 → 退 1 点名。
    修前(归因不问纪元)这条退 0。"""
    base = tmp_path / "base.json"
    keysets = {"s1": {f"k{i}.example" for i in range(5)}}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1},
        keysets=keysets,
        replay=_replay_cov({f"k{i}.example" for i in range(5)})) == 0
    rc = key_replay.main(
        ["--compare", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1},
        keysets=keysets,
        replay=_replay_cov(set()))
    out = capsys.readouterr().out
    assert rc == 1
    assert "attributed=0 judged=11" in out
    assert "sa: -1 keys lost coverage" not in out
    assert "k0.example" in out
    # E-1 比例(only_A 1/11 ≈ 8.6%)不触发样本护栏
    assert "SAMPLE-TURNOVER-DOMINANT" not in out


def test_same_epoch_unreadable_payload_judged_not_attributed(key_replay,
                                                             tmp_path,
                                                             capsys):
    """同纪元、键还在现键库里但重放回 None(证据读不出,ADR 0031 回滚
    坑「旧代码读新库不报错、只是查不到」)→ 覆盖集合变空不算丢覆盖
    (review-1980-r2 P1-1)→ 不归因、照判据 2 → 退 1 点名。"""
    base = tmp_path / "base.json"
    keysets = {"s1": {f"k{i}.example" for i in range(5)}}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1},
        keysets=keysets,
        replay=_replay_cov({f"k{i}.example" for i in range(5)})) == 0

    def replay(k, *, asof=None, enforce_key_types=False):
        # 夹具对称(review-1980-r3 P3):哨兵键两侧同覆盖,唯一差异
        # 是 k0 回 None——修前哨兵键在现载侧多出 sa,红的原因是哨兵键
        # 连带 dominant(退 2),不是 k0 本身。
        if k == "k0.example":
            return None, None, None
        return _payload_cov(k, ["sa"] if k in keysets["s1"] else (),
                            asof=asof)

    rc = key_replay.main(
        ["--compare", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1},
        keysets=keysets, replay=replay)
    out = capsys.readouterr().out
    assert rc == 1
    assert "attributed=0 judged=11" in out
    assert "k0.example" in out


def test_sample_turnover_dominant_exits_2(key_replay, tmp_path, capsys):
    """快照样本大部分已成 only_A、共同键只剩十几条 → 打
    SAMPLE-TURNOVER-DOMINANT 退 2(review-1980-r2 P1-2,主会话点头):
    判力撑不起读者等价验证。修前这条退 0。"""
    base = tmp_path / "base.json"
    m = {f"m{i}.example" for i in range(20)}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1"), _FakeSrc("s2")],
        epochs={"s1": 1, "s2": 1},
        keysets={"s1": m, "s2": set(m)},
        replay=_replay_same) == 0
    rc = key_replay.main(
        ["--compare", str(base)],
        sources=[_FakeSrc("s1"), _FakeSrc("s2")],
        epochs={"s1": 1, "s2": 1},
        keysets={"s1": set(m),
                 "s2": {f"n{i}.example" for i in range(20)}},
        replay=_replay_same)
    out = capsys.readouterr().out
    assert "SAMPLE-TURNOVER-DOMINANT" in out
    assert rc == 2


def _replay_j4(k, *, asof=None, enforce_key_types=False):
    return _payload_j4(k, asof=asof)


def _payload_j4(k, *, asof=None, confidence=3, verdict="malicious"):
    return ({"k": k, "asof": asof,
             "classifications": {"blacklist": {
                 "details": [{"source": "sa", "verdict": verdict}],
                 "confidence": confidence}}},
            None, None)


def test_judge4_confidence_only_moves_passes(key_replay, tmp_path, capsys):
    """判据 4 分支(review-1980-r2 P1-3):覆盖源纪元变、只有组级
    confidence 动 → 剥字段后相等 → 退 0,判据 4 行 N/N 含该键、
    判据 2 行不含。"""
    base = tmp_path / "base.json"
    keysets = {"s1": {f"k{i}.example" for i in range(5)}}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 1},
        keysets=keysets, replay=_replay_j4) == 0
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 2},
        keysets=keysets,
        replay=lambda k, *, asof=None, enforce_key_types=False:
            _payload_j4(k, asof=asof, confidence=7))
    out = capsys.readouterr().out
    assert rc == 0
    assert "attributed=0 judged=11" in out
    assert "2. byte-identical (same coverage, epochs stable): 0/0" in out
    assert "4. stripped byte-identical (same coverage, epochs moved): 11/11" \
        in out


def test_judge4_verdict_move_still_red(key_replay, tmp_path, capsys):
    """判据 4 分支:覆盖源纪元变、details 的 verdict(证据字段,不剥)
    动 → 剥字段后仍不等 → 退 1 点名。"""
    base = tmp_path / "base.json"
    keysets = {"s1": {f"k{i}.example" for i in range(5)}}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 1},
        keysets=keysets, replay=_replay_j4) == 0
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 2},
        keysets=keysets,
        replay=lambda k, *, asof=None, enforce_key_types=False:
            _payload_j4(k, asof=asof,
                        verdict="benign" if k == "k0.example"
                        else "malicious"))
    out = capsys.readouterr().out
    assert rc == 1
    assert "4. stripped byte-identical (same coverage, epochs moved): " \
        "10/11" in out
    assert "k0.example" in out


def test_judge4_requires_intersecting_epoch_change(key_replay, tmp_path,
                                                   capsys):
    """判据 4 分支钉住「相交」(review-1980-r2 P1-3):覆盖源 sa 纪元没变、
    另一个源 sb 纪元变 → 与覆盖集合不相交 → 落判据 2 逐字节(值同 →
    退 0),不落判据 4(判据 4 行 0/0)。若实现错写成「任一源换纪元」,
    判据 4 分母会变 11。"""
    base = tmp_path / "base.json"
    keysets = {"s1": {f"k{i}.example" for i in range(5)}}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 1, "sb": 1},
        keysets=keysets, replay=_replay_j4) == 0
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 1, "sb": 2},
        keysets=keysets, replay=_replay_j4)
    out = capsys.readouterr().out
    assert rc == 0
    assert "2. byte-identical (same coverage, epochs stable): 11/11" in out
    assert "4. stripped byte-identical (same coverage, epochs moved): 0/0" \
        in out


def _payload_cov_v(k, sources, *, verdict="malicious", asof=None):
    """_payload_cov 的 verdict 版:P2-a 要动 details 里的证据字段。"""
    return ({"k": k, "asof": asof,
             "classifications": {"blacklist": {"details": [
                 {"source": s, "verdict": verdict} for s in sources]}},
             "attributes": {}}, None, None)


def test_red_key_exit_1_beats_attribution_dominant(key_replay, tmp_path,
                                                   capsys):
    """红键退 1 优先于退 2(review-1980-r3 P2-a,代裁 04:10 补条
    「同时有红键时退码 1 优先」):归因占多数(6/11)与红键并存 →
    退 1 不是 2,输出同时有 ATTRIBUTION-DOMINANT 行与 first bad 点名。
    修前(红键让路)这条退 2。"""
    base = tmp_path / "base.json"
    keysets = {"s1": {f"k{i}.example" for i in range(5)}}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 1},
        keysets=keysets,
        replay=lambda k, *, asof=None, enforce_key_types=False:
            _payload_cov_v(k, ["sa"], asof=asof)) == 0
    # 6/11 个键丢 sa 覆盖(归因过半),其余 5 个保留 sa 但 verdict 改
    # benign(判据 4 红键)。
    lost = {"k0.example"} | {f"m1-replay-missing-{i}.example"
                             for i in range(5)}

    def replay(k, *, asof=None, enforce_key_types=False):
        if k in lost:
            return _payload_cov_v(k, (), asof=asof)
        return _payload_cov_v(k, ["sa"], verdict="benign", asof=asof)

    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 2},
        keysets=keysets, replay=replay)
    out = capsys.readouterr().out
    assert rc == 1
    assert "ATTRIBUTION-DOMINANT" in out
    assert "first bad" in out


def test_red_key_exit_1_beats_sample_turnover(key_replay, tmp_path, capsys):
    """样本护栏同理(review-1980-r3 P2-a):样本更替占多数与红键并存 →
    退 1 不是 2。修前(红键让路)这条退 2。"""
    base = tmp_path / "base.json"
    m = {f"m{i}.example" for i in range(20)}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1"), _FakeSrc("s2")],
        epochs={"s1": 1, "s2": 1},
        keysets={"s1": m, "s2": set(m)},
        replay=_replay_same) == 0

    def replay(k, *, asof=None, enforce_key_types=False):
        p, _i, _g = _payload(k, asof=asof)
        if k == "m0.example":
            p["raw"] = "changed-value"
        return p, None, None

    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1"), _FakeSrc("s2")],
        epochs={"s1": 1, "s2": 1},
        keysets={"s1": set(m),
                 "s2": {f"n{i}.example" for i in range(20)}},
        replay=replay)
    out = capsys.readouterr().out
    assert rc == 1
    assert "first bad" in out


def test_attrib_precondition_key_still_in_store_not_attributed(
        key_replay, tmp_path, capsys):
    """归因前提第二条件(键已不在该源现键库)为假时必须照判
    (review-1980-r3 P2-b):sa 换了纪元但 k0 还在 sa 的键库里 →
    丢 sa 覆盖不是数据时间差,是读者丢了证据 → 不归因、判据 2 红、
    退 1,不打 keys lost coverage 行。修前(第二条件不存在/恒真)
    这条退 0。"""
    base = tmp_path / "base.json"
    keysets = {"s1": {f"k{i}.example" for i in range(5)},
               "sa": {"k0.example"}}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 1},
        keysets=keysets,
        replay=lambda k, *, asof=None, enforce_key_types=False:
            _payload_cov(k, ["sa"] if k in keysets["s1"] else (),
                         asof=asof)) == 0
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 2},
        keysets=keysets,
        replay=lambda k, *, asof=None, enforce_key_types=False:
            _payload_cov(k, (), asof=asof))
    out = capsys.readouterr().out
    assert rc == 1
    assert "attributed=0 judged=11" in out
    assert "keys lost coverage" not in out


def test_mixed_loss_attributed_with_unmet_source_line(key_replay, tmp_path,
                                                      capsys):
    """混着的键(review-1980-r3 Finding 3,主会话代裁松写法):键被
    sa、sb 同时覆盖,重放两个源的覆盖都丢了;sa 满足归因前提
    (换纪元 + 键已走)、sb 不满足(纪元没动、键还在 sb 键库里,
    读者丢的是 sb 的证据)→ 键照旧归因退 0,sa 打 lost coverage 行,
    sb 另打 WITHOUT data movement 行,让被带走的那一半看得见。"""
    base = tmp_path / "base.json"
    keysets = {"s1": {f"k{i}.example" for i in range(5)},
               "sa": {"k0.example"},
               "sb": {"k0.example"}}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 1, "sb": 1},
        keysets=keysets,
        replay=lambda k, *, asof=None, enforce_key_types=False:
            _payload_cov(k, ["sa", "sb"] if k == "k0.example" else (),
                         asof=asof)) == 0
    # sa 的键库滚掉(k0 换成 other),sb 的键库没动;重放两个源的覆盖
    # 都丢(读者丢 sb 的证据),但只有 sa 满足归因前提。
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sa": 2, "sb": 1},
        keysets={"s1": keysets["s1"],
                 "sa": {"other.example"},
                 "sb": {"k0.example"}},
        replay=lambda k, *, asof=None, enforce_key_types=False:
            _payload_cov(k, (), asof=asof))
    out = capsys.readouterr().out
    assert rc == 0
    assert "attributed=1 judged=10" in out
    assert "  sa: -1 keys lost coverage" in out
    assert "  sb: -1 keys lost coverage WITHOUT data movement " \
        "(key attributed via another source)" in out


def test_gained_coverage_attributed_exit_0(key_replay, tmp_path, capsys):
    """「新覆盖」归因分支(review-1980-r3 P3-a):sb 换纪元后给 k0
    新增覆盖 → 按源归因、打 gained coverage 行、退 0。修前该分支
    从未被任何测试走到。"""
    base = tmp_path / "base.json"
    keysets = {"s1": {f"k{i}.example" for i in range(5)}}
    assert key_replay.main(
        ["--snapshot", str(base)],
        sources=[_FakeSrc("s1")], epochs={"s1": 1},
        keysets=keysets,
        replay=lambda k, *, asof=None, enforce_key_types=False:
            _payload_cov(k, (), asof=asof)) == 0
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")], epochs={"s1": 1, "sb": 2},
        keysets=keysets | {"sb": {"k0.example"}},
        replay=lambda k, *, asof=None, enforce_key_types=False:
            _payload_cov(k, ["sb"] if k == "k0.example" else (),
                         asof=asof))
    out = capsys.readouterr().out
    assert rc == 0
    assert "attributed=1 judged=10" in out
    assert "  sb: +1 keys gained coverage" in out
