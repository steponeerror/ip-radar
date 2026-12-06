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


# ── #804 C2 分账(带时间证据只报不判,ADR 0022 第 8 条 / ADR 0023
# ── 决策 4):表落地后带时间地址的分数位移是预期行为,C2 只有在
# ── 「没有带时间证据」的地址新旧不等时才计 bad。判式抽成纯函数,
# ── C5 钉子(main 内联)与 C2 共用 has_time_evidence,免两处漂移。


def test_has_time_evidence_matches_c5_nail_judgement():
    """判式单源(#804 设计 §3.1):has_time_evidence 抽自 C5 判据① 钉子
    的内联 any(_lo._age_days(e[2], now, e[4]) is not None ...),五元组
    同 pool_entries 形制;首见/最近见到任一可解析 → True,全缺/全不可
    解析 → False(#523「最近见到」钟口径)。模块级 stdlib-only 红线
    (test_fusion_replay_gate_import)→ _lo 在函数内延迟导入。
    变异记录(#896 评审 S10 变异④):函数体改恒 `return False` → 本用例
    带时间两断言红、C5 钉子对拍同源失真,还原复绿(实测 2026-12-05 修批)。"""
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert fusion_replay_gate.has_time_evidence(
        [("s", 0.7, "2026-01-01T00:00:00+00:00", "scanner", None)], now)
    assert fusion_replay_gate.has_time_evidence(
        [("s", 0.7, None, "scanner", "2026-11-01T00:00:00+00:00")], now)
    assert fusion_replay_gate.has_time_evidence(
        [("s", 0.7, None, "scanner", None)], now) is False
    assert fusion_replay_gate.has_time_evidence(
        [("s", 0.7, "junk", "scanner", "also-junk")], now) is False
    assert fusion_replay_gate.has_time_evidence([], now) is False


def test_c2_ledger_routes_timed_to_report_only():
    """分账纯函数(#804):新旧分数不等时记哪本账——带时间证据且表非空
    (放宽生效,ADR 0022 第 8 条字面「填表那次放宽」)→ "timed"(只报
    不判);无时间证据或表空(严格口径)→ "bad"(计判据);相等 → None
    (不计,两本账都不进)。"""
    led = fusion_replay_gate.c2_ledger
    assert led(True, 70, 80, True) == "timed"
    assert led(False, 70, 80, True) == "bad"
    assert led(False, 70, 80, False) == "bad"
    assert led(False, 70, 70, True) is None
    assert led(True, 70, 70, True) is None


def test_c2_ledger_empty_table_keeps_strict_accounting():
    """表空时 C2 放宽不生效(#896 评审 P2-1):带时间证据的地址新旧
    不等仍计 bad——严格口径照旧,覆盖面免费。"""
    assert fusion_replay_gate.c2_ledger(True, 70, 80, False) == "bad"


def test_c2_ledger_empty_table_condition_reversed_is_red():
    """变异钉子(#896 评审 P2-1):「表非空才放宽」条件写反(表空也
    放宽)→ 本用例红。"""
    assert fusion_replay_gate.c2_ledger(True, 70, 80, False) != "timed"


def test_c2_ledger_mutation_counting_timed_as_bad_is_red():
    """变异钉子(#804 设计「方案甲的门」变异②):分账把带时间的也计
    bad → 本用例红。"""
    assert fusion_replay_gate.c2_ledger(True, 70, 80, True) != "bad"


# ── #903 C3「已知预存红」豁免(ADR 0025 定稿;票 #903)──
# 背景:C3 判据(良性误报不升高)与融合跨组池化设计目标方向相反,
# 自门诞生首跑起恒红、全量差值稳定 0.14–0.17pp;豁免是条件的——
# 下行穿越 > 0 / 差值连续两轮 > 0.5pp / 抽样只报不判,判定全在
# c3_exempt_state / c3_exempt_triggers / gate_rc_c3_exempt 三个纯函数。


def test_gate_rc_c3_only_red_exempted_is_zero():
    """只有 C3 一条腿红 + 全量语料 + 无失效触发 → rc 0 + 尾行豁免
    (ADR 0025 决策 1/3)。合成输入,不跑全量门。"""
    rc, fails, insuff, tail = fusion_replay_gate.gate_rc_c3_exempt(
        c2_pass=True, c2_strict_n=100, c2_loose_n=100,
        c3_pass=False, c4_pass=True, c5_pass=True, c5_n=100,
        c3_benign_n=829102, c3_delta_pp=0.15,
        c3_down_crossings=0, c3_prev_delta_pps=[0.14])
    assert rc == 0 and fails == [] and insuff == []
    assert "豁免(ADR 0025)" in tail


def test_gate_rc_c3_exempt_keeps_insufficient_rc_two():
    """C3 豁免 + 另一腿语料不足(如 C5 语料空 → pass None)→ rc 仍是 2:
    豁免只抹 C3 这一条红,不把「没测成」洗成绿(gate_rc 原律)。
    变异钉子:豁免分支写回 `rc = 0` → 本用例红。"""
    rc, fails, insuff, tail = fusion_replay_gate.gate_rc_c3_exempt(
        c2_pass=True, c2_strict_n=100, c2_loose_n=100,
        c3_pass=False, c4_pass=True, c5_pass=None, c5_n=0,
        c3_benign_n=829102, c3_delta_pp=0.15,
        c3_down_crossings=0, c3_prev_delta_pps=[0.14])
    assert rc == 2 and fails == [] and insuff == ["C5"]
    assert "豁免(ADR 0025)" in tail


def test_gate_rc_c3_red_with_down_crossings_is_real_red():
    """C3 红 + 下行穿越 1 → 豁免失效,rc 非 0,尾行点名「下行穿越」
    (ADR 0025 决策 5 可机检触发之一)。"""
    rc, fails, _, tail = fusion_replay_gate.gate_rc_c3_exempt(
        c2_pass=True, c2_strict_n=100, c2_loose_n=100,
        c3_pass=False, c4_pass=True, c5_pass=True, c5_n=100,
        c3_benign_n=829102, c3_delta_pp=0.15,
        c3_down_crossings=1, c3_prev_delta_pps=[0.14])
    assert rc != 0 and fails == ["C3"]
    assert "下行穿越" in tail


def test_gate_rc_c3_delta_two_rounds_needs_history():
    """差值触发要「连续两轮」:本轮 0.6pp 但历史末轮未越线(此处历史
    一轮 0.15pp)→ 不触发,rc 0;边车里上一轮也 0.6pp → 触发,rc 非 0
    (无历史时单轮越线同样不触发,由下一用例覆盖)。"""
    kw = dict(c2_pass=True, c2_strict_n=100, c2_loose_n=100,
              c3_pass=False, c4_pass=True, c5_pass=True, c5_n=100,
              c3_benign_n=829102, c3_delta_pp=0.6, c3_down_crossings=0)
    rc, fails, _, _ = fusion_replay_gate.gate_rc_c3_exempt(
        **kw, c3_prev_delta_pps=[0.15])
    assert rc == 0 and fails == []
    rc, fails, _, tail = fusion_replay_gate.gate_rc_c3_exempt(
        **kw, c3_prev_delta_pps=[0.6])
    assert rc != 0 and fails == ["C3"] and "连续两轮" in tail


def test_gate_rc_c3_delta_first_breach_without_history_not_triggered():
    """无历史(边车不存在/首轮)时只按本轮判,单轮 0.6pp 不触发
    (ADR 0025 决策 5 原文口径)。"""
    rc, fails, _, _ = fusion_replay_gate.gate_rc_c3_exempt(
        c2_pass=True, c2_strict_n=100, c2_loose_n=100,
        c3_pass=False, c4_pass=True, c5_pass=True, c5_n=100,
        c3_benign_n=829102, c3_delta_pp=0.6,
        c3_down_crossings=0, c3_prev_delta_pps=[])
    assert rc == 0 and fails == []


def test_gate_rc_c3_sampled_red_reported_not_judged():
    """抽样(n=1,349 < 10,000)C3 红 → 不算红也不算绿:rc 0,尾行与
    门裁决 C3 行都写「抽样读数,不判定」(ADR 0025 决策 4:单 IP 粒度
    0.074pp < 系统差 0.15pp,判值掷硬币)。"""
    rc, fails, insuff, tail = fusion_replay_gate.gate_rc_c3_exempt(
        c2_pass=True, c2_strict_n=100, c2_loose_n=100,
        c3_pass=False, c4_pass=True, c5_pass=True, c5_n=100,
        c3_benign_n=1349, c3_delta_pp=0.074,
        c3_down_crossings=0, c3_prev_delta_pps=[])
    assert rc == 0 and fails == [] and insuff == []
    assert "抽样读数,不判定" in tail
    state = fusion_replay_gate.c3_exempt_state(1349, False, 0.074, 0, [])
    assert state["sampling"] and not state["judged"] and not state["exempted"]
    line = fusion_replay_gate.c3_verdict_line(state, 1349)
    assert "抽样读数,不判定" in line


def test_gate_rc_c3_green_other_leg_red_unchanged():
    """C3 绿 + 别的腿红 → rc 照旧非 0(现行行为不变,豁免不外溢)。"""
    rc, fails, _, tail = fusion_replay_gate.gate_rc_c3_exempt(
        c2_pass=False, c2_strict_n=100, c2_loose_n=100,
        c3_pass=True, c4_pass=True, c5_pass=True, c5_n=100,
        c3_benign_n=829102, c3_delta_pp=-0.1,
        c3_down_crossings=0, c3_prev_delta_pps=[0.14])
    assert rc == 1 and fails == ["C2"] and tail == ""


def test_gate_rc_c3_down_crossings_alarms_even_when_rate_green():
    """下行穿越即使占比判值仍绿也回真红:豁免前提 = 2026-10-04 画像
    (下行穿越 0),画像破了豁免即失效,占位数字(0.14pp 历史)不救
    (ADR 0025 决策 5)。"""
    rc, fails, _, tail = fusion_replay_gate.gate_rc_c3_exempt(
        c2_pass=True, c2_strict_n=100, c2_loose_n=100,
        c3_pass=True, c4_pass=True, c5_pass=True, c5_n=100,
        c3_benign_n=829102, c3_delta_pp=0.1,
        c3_down_crossings=2, c3_prev_delta_pps=[0.14])
    assert rc == 1 and fails == ["C3"] and "下行穿越" in tail


def test_c3_verdict_line_marks_known_pre_existing_red():
    """门报告渲染:只有 C3 红且无触发时,门裁决 C3 行带机读标记
    `known_pre_existing_red` 与「ADR 0025」(ADR 0025 决策 3)。"""
    state = fusion_replay_gate.c3_exempt_state(
        829102, False, 0.15, 0, [0.14])
    line = fusion_replay_gate.c3_verdict_line(state, 829102)
    assert "known_pre_existing_red" in line and "ADR 0025" in line


def test_c3_verdict_line_full_corpus_green_is_empty():
    """全量且 C3 绿(无触发)不在豁免语义覆盖内,门裁决不添 C3 行。"""
    state = fusion_replay_gate.c3_exempt_state(829102, True, -0.1, 0, [0.14])
    assert fusion_replay_gate.c3_verdict_line(state, 829102) == ""
