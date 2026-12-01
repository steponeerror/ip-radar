# backend/tests/core/test_fusion_replay_gate_rc.py
"""fusion_replay_gate rc 机检化守卫(#193 C5,评审D P1-1:回放门=死门)。

契约(TDD 先行):main() 退出码按判据聚合——
  rc 0 = 全 PASS 且语料充分;
  rc 1 = 任一腿真 FAIL(C2/C3/C4);真 FAIL 优先于语料不足(带病≠没测);
  rc 2 = 无真 FAIL 但语料不足/空语料(vacuous PASS 不得冒充绿,空语料
         下限护栏;与真 FAIL 区分——消费者可分「红」与「没测成」)。

seam 两层:gate_rc 纯函数 = rc 聚合单源(判据输入→rc);空目录端到端
subprocess = main() 接线 seam(真实形状:0 指控源 → n_probe=0 → C2 空
vacuous PASS / C3、C4 pass=None → rc 2;修复前恒 0 = 死门本证)。
全仓复核(#193):无既有 rc 消费方依赖恒 0(仅 import smoke 测试与
GLOSSARY 锚),rc 语义变更安全。
"""
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import fusion_replay_gate  # noqa: E402


def test_gate_rc_all_pass_with_sufficient_corpus_is_zero():
    rc, fails, insuff = fusion_replay_gate.gate_rc(
        c2_pass=True, c2_strict_n=2361, c2_loose_n=2500,
        c3_pass=True, c4_pass=True, c5_pass=True, c5_n=2361)
    assert rc == 0
    assert fails == [] and insuff == []


def test_gate_rc_any_leg_fail_returns_one():
    # 真 FAIL 优先:即使语料同时不足,带病不折衷成「没测成」
    for kw in ({"c2_pass": False}, {"c3_pass": False},
               {"c4_pass": False}, {"c5_pass": False}):
        args = dict(c2_pass=True, c2_strict_n=100, c2_loose_n=100,
                    c3_pass=True, c4_pass=True, c5_pass=True, c5_n=100)
        args.update(kw)
        rc, fails, _ = fusion_replay_gate.gate_rc(**args)
        assert rc == 1, f"{kw} 应 rc=1(真 FAIL 优先于语料不足)"
        assert fails, f"{kw} 应点名 FAIL 腿"


def test_gate_rc_empty_corpus_returns_two_not_zero():
    # 空语料护栏:0 探测 IP 时 C2 的 PASS 是 vacuous —— 不得冒充绿
    rc, fails, insuff = fusion_replay_gate.gate_rc(
        c2_pass=True, c2_strict_n=0, c2_loose_n=0,
        c3_pass=True, c4_pass=True, c5_pass=True, c5_n=2361)
    assert rc == 2
    assert "C2" in insuff


def test_gate_rc_partial_c2_corpus_counts_as_insufficient():
    # 严格口径语料在而宽口径空(或反之)= 判据半 vacuous,仍 rc 2
    rc, _, insuff = fusion_replay_gate.gate_rc(
        c2_pass=True, c2_strict_n=50, c2_loose_n=0,
        c3_pass=True, c4_pass=True, c5_pass=True, c5_n=2361)
    assert rc == 2 and "C2" in insuff


def test_gate_rc_na_legs_are_insufficient_not_fail():
    # C3 benign 语料空 / C4 ρ NaN / C5 池空 → pass=None = 「没测成」,rc 2 非 1
    rc, fails, insuff = fusion_replay_gate.gate_rc(
        c2_pass=True, c2_strict_n=100, c2_loose_n=100,
        c3_pass=None, c4_pass=None, c5_pass=None, c5_n=0)
    assert rc == 2
    assert fails == [] and set(insuff) == {"C3", "C4", "C5"}


def test_gate_rc_c5_empty_pool_insufficient_even_when_pass_true():
    # C5 池空(c5_n<1)= 判据 vacuous:即使 pass=True 也不冒充绿(#543 票 B)
    rc, fails, insuff = fusion_replay_gate.gate_rc(
        c2_pass=True, c2_strict_n=100, c2_loose_n=100,
        c3_pass=True, c4_pass=True, c5_pass=True, c5_n=0)
    assert rc == 2 and fails == [] and "C5" in insuff


def test_gate_rc_c5_insufficient_not_duplicated():
    # 池空时 pass=None 与 c5_n<1 都命中 C5,名单里只出现一次(评审返工建议 5)
    _, _, insuff = fusion_replay_gate.gate_rc(
        c2_pass=True, c2_strict_n=100, c2_loose_n=100,
        c3_pass=True, c4_pass=True, c5_pass=None, c5_n=0)
    assert insuff.count("C5") == 1


def test_gate_rc_c5_real_fail_wins_over_insufficient_c3():
    # 真 FAIL 优先(必改 2 同款语义在 rc 面):c5_pass=False + c3 没测成 → rc 1
    rc, fails, _ = fusion_replay_gate.gate_rc(
        c2_pass=True, c2_strict_n=100, c2_loose_n=100,
        c3_pass=None, c4_pass=True, c5_pass=False, c5_n=100)
    assert rc == 1 and fails == ["C5"]


def test_main_empty_data_dir_end_to_end_returns_two(tmp_path):
    """接线 seam:空数据目录跑真 main()(7s 级)——0 指控源/0 探测 IP,
    今日(修复前)恒 return 0 = 死门;契约后 rc 2(语料不足≠绿)。"""
    data = tmp_path / "empty-data"
    data.mkdir()
    r = subprocess.run(
        [sys.executable, str(SCRIPTS / "fusion_replay_gate.py"),
         "--data", str(data), "--report", str(tmp_path / "r.md")],
        capture_output=True, text=True, timeout=180)
    assert r.returncode == 2, (
        f"空语料须 rc=2(语料不足,与真 FAIL 区分),实得 {r.returncode}\n"
        f"stderr 尾: {r.stderr[-400:]}")


def test_iter_source_starts_strips_plen_tail_byte(tmp_path):
    """#575 步 2 评审建议改 3:5 字节键库(起点+plen 尾字节)上,
    iter_source_starts 吐出的起点不含尾字节;同起点异长两条吐两次同一
    起点,merged_union 归并去重后只收一次(语料不重复)。"""
    import lmdb as _lmdb
    from types import SimpleNamespace

    from ipdb._sources._lmdb import encode_value

    env = _lmdb.open(str(tmp_path / "g5.lmdb"), map_size=1 << 20)
    with env.begin(write=True) as txn:
        txn.put(b"\x0a\x00\x00\x00\x10", encode_value(0x0A00FFFF, {"v": 1}))
        txn.put(b"\x0a\x00\x00\x00\x18", encode_value(0x0A0000FF, {"v": 2}))
        txn.put(b"\x14\x00\x00\x00\x18", encode_value(0x140000FF, {"v": 3}))
    src = SimpleNamespace(_reader=env)
    starts = list(fusion_replay_gate.iter_source_starts(src))
    assert starts == [0x0A000000, 0x0A000000, 0x14000000]   # 无尾字节
    assert list(fusion_replay_gate.merged_union([iter(starts)])) \
        == [0x0A000000, 0x14000000]                          # 去重
    env.close()


# ── C5 半衰期表位移腿(#543 票 B)机械级测试 ──
# 表桩用 SimpleNamespace,不碰 ipdb._logodds 模块属性(评审返工必改 4:
# 暗依赖生产表为空的用例,票 C 一填 scanner 就假红像 shift_pools 坏了)。


def test_shift_pools_empty_table_bit_identical_and_restored():
    """腿本身验证(#543 §3.4 判据①「空表下自动成立」):空表桩下两遍逐位
    相同;表切换原位恢复(内容与容器对象都不换)。"""
    import ipdb._logodds as lo
    from types import SimpleNamespace
    now = datetime(2026, 11, 25, tzinfo=timezone.utc)
    entries = [("blocklist_netua", 0.70, "2026-01-01T00:00:00+00:00",
                "scanner", None),
               ("spamhaus", 0.90, None, "blacklist", None)]
    lo_stub = SimpleNamespace(DECAY_OVERRIDES={})
    empty, cur = fusion_replay_gate.shift_pools(entries, lo.accuser_pool,
                                                lo_stub, now)
    assert empty == cur                     # 表空 → 位等价
    assert lo_stub.DECAY_OVERRIDES == {}    # 内容复原(原位 update)


def test_shift_pools_nonempty_table_moves_timed_only(monkeypatch):
    """变异预演(函数级):真模块表注入 {"scanner": 30.0}(monkeypatch
    公开名,#615 基线不计入)后——
    · 带时间的 scanner 证据(龄 300d)当前表系数 < 空表系数(确实在压);
    · 无带时间证据的池两表逐位相同(影响面钉子——系数不随表变)。
    注意本条必须换真模块表:shift_pools 原位切换的是传入对象上的表,
    而 half_life_for 按模块属性读 ipdb._logodds.DECAY_OVERRIDES——
    SimpleNamespace 桩上的表不影响系数,只有空表位等价那条能用桩
    (必改 4 只针对空表用例的前提钉死)。"""
    import ipdb._logodds as lo
    now = datetime(2026, 11, 25, tzinfo=timezone.utc)
    timed = [("blocklist_netua", 0.70, "2026-01-29T00:00:00+00:00",
              "scanner", None)]               # 龄 300d
    untimed = [("spamhaus", 0.90, None, "blacklist", None)]
    monkeypatch.setattr("ipdb._logodds.DECAY_OVERRIDES", {"scanner": 30.0})
    e_empty, e_cur = fusion_replay_gate.shift_pools(
        timed, lo.accuser_pool, lo, now)
    assert e_cur[0][1] < e_empty[0][1]      # 缩短半衰期 → 老证据系数更低
    u_empty, u_cur = fusion_replay_gate.shift_pools(
        untimed, lo.accuser_pool, lo, now)
    assert u_cur == u_empty                 # 无带时间证据 → 位等价


def test_shift_pools_restores_table_when_accuser_pool_raises():
    """异常路径(评审返工建议 10):池化函数中途炸,finally 仍把表原位
    复原——Q1 的核心是「炸了也不能把表留在半切除态」。"""
    from types import SimpleNamespace
    now = datetime(2026, 11, 25, tzinfo=timezone.utc)

    def _boom(entries, now=None):
        raise RuntimeError("boom")

    lo_stub = SimpleNamespace(DECAY_OVERRIDES={"scanner": 30.0})
    try:
        fusion_replay_gate.shift_pools(
            [("s", 0.7, None, "scanner", None)], _boom, lo_stub, now)
    except RuntimeError:
        pass
    else:
        raise AssertionError("桩必须炸出来,否则测的是假路径")
    assert lo_stub.DECAY_OVERRIDES == {"scanner": 30.0}   # 表原位复原


def test_c5_leg_pass_three_way_composition():
    """腿级合成(评审返工必改 2):任一 False → False(真 FAIL 优先于
    语料不足);判据①② 任一 None → None;判据③ None = 放宽时不适用,
    不拉低。"""
    c5lp = fusion_replay_gate.c5_leg_pass
    assert c5lp(False, None, True) is False   # 良性语料空 + 判据①违例 → 仍真 FAIL
    assert c5lp(True, True, None) is True     # 放宽表:③不适用,①②绿 → 绿
    assert c5lp(True, None, True) is None     # 判据②没测成
    assert c5lp(True, True, False) is False   # 只缩短但升>0
    assert c5lp(True, True, True) is True


def test_gate_rc_c5_relaxed_table_with_green_one_two_is_zero():
    # 放宽表 + ①② PASS(c5_pass=True)→ rc 0:判据③不适用不降级成「没测成」
    rc, fails, insuff = fusion_replay_gate.gate_rc(
        c2_pass=True, c2_strict_n=100, c2_loose_n=100,
        c3_pass=True, c4_pass=True, c5_pass=True, c5_n=100)
    assert rc == 0 and fails == [] and insuff == []
