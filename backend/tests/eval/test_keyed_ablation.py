# backend/tests/eval/test_keyed_ablation.py
"""--keyed-ablation 去掉某来源后的条目对比测试(#1401/E2;验收门 ④⑥⑦ + 确定性)。

夹具三键(#1030 §1.3 门 4):只有 threatfox 点名 / threatfox+urlhaus /
threatfox+tweetfeed,假源走真注册表 install_sources + stage_keys 真落库
(test_keyed_cli.py 先例),查询走真 Registry.lookup_key_with_input。
零真数据目录。"""

import gc
import json
import weakref

import pytest

import ipdb._registry as reg
from ipdb._eval import keyed_ablation as ka
from ipdb._eval import keyed_evidence as ke
from ipdb._eval.__main__ import main
from ipdb._eval.cli_config import load_config
from ipdb._strkeys import stage_keys
from tests.core.test_strkeys import _FakeSrc

NOW = 1767225600          # 2026-01-01 00:00:00 UTC(epoch 秒,同记分卡样本)

K1 = "only-tf.example"            # 只有 threatfox 点名
K2 = "tf-uh.example"              # threatfox + urlhaus(同发布者 abuse.ch)
K3 = "tf-tw.example"              # threatfox + tweetfeed(r=0.50 零权)
K4 = "md5:0123456789abcdef0123456789abcdef"   # 只有 urlhaus 点名(哈希型,
                                              # P2-2 钉「先切单类型」)
K5 = "tf-benign.example"         # threatfox 点名但 verdict benign(非指控,
                                 # P3-1 钉 source_cell_keys - source_accused_keys)
CTYPE = "c2-server"


def _ev(source_default_rel=0.9):
    return {"classification_type": CTYPE, "verdict": "malicious",
            "reliability": source_default_rel}


def _make_src(dir_path, name, rows):
    """带键的假源:证据索引真落库(collect_pool 面)+ query_key 回同一
    批内存行(Registry.lookup_key 面,_FakeSrc 不是 SourceBase 没有那段)。"""
    from pathlib import Path
    dir_path = Path(dir_path)
    dir_path.mkdir(parents=True, exist_ok=True)
    src = _FakeSrc(dir_path, rows=rows)
    src.name = name
    src.filename = f"{name}.csv"
    from ipdb import _strkeys
    src.keys_base = _strkeys.keys_base(src)
    staged = stage_keys(src)
    assert staged is not None
    staged.commit()
    rows_by_key: dict = {}
    for k, ev in rows:
        rows_by_key.setdefault(k, []).append(dict(ev))
    src.query_key = lambda key, _r=rows_by_key: [dict(e) for e in _r.get(key, [])]
    return src


@pytest.fixture()
def trio_plane():
    """threatfox / urlhaus / tweetfeed 三假源装进真注册表;seed 清零。"""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        tf = _make_src(f"{tmp}/tf", "threatfox",
                       [(K1, _ev()), (K2, _ev()), (K3, _ev()),
                        (K5, {**_ev(), "verdict": "benign"})])
        uh = _make_src(f"{tmp}/uh", "urlhaus", [(K2, _ev()), (K4, _ev())])
        tw = _make_src(f"{tmp}/tw", "tweetfeed", [(K3, _ev(0.5))])
        reg.install_sources([tf, uh, tw])
        old = reg.disabled_names()
        yield
        reg.install_sources([])
        reg.set_disabled(old)


def _run(**kw):
    return ka.run_keyed_ablation(
        reg, asof=NOW,
        lookup_key_with_input=lambda key: reg.lookup_key_with_input(
            key, asof=NOW, enforce_key_types=False)[0],
        toggle=lambda name, enabled: ka.in_memory_toggle(reg, name, enabled),
        **kw)


def _cell(res, source, kind="domain"):
    return next(c for c in res["candidates"]
                if c["source"] == source)["kinds"][kind]


# ── 门 ④:夹具三键(#1030 §1.3 门 4)──────────────────────────


def test_fixture_three_keys(trio_plane):
    res = _run()
    assert res["schema"] == "keyed-ablation/1"
    # 全开:threatfox+urlhaus 同发布者(abuse.ch)算一票,印证旗假
    full = reg.lookup_key_with_input(K2, asof=NOW, enforce_key_types=False)[0]
    assert full["classifications"][CTYPE]["corroborated"] is False
    # 印证增益列对 urlhaus 那一对为 0(全开假、关 threatfox 仍假)
    assert _cell(res, "urlhaus")["corroboration_gain"] == 0
    # 关掉 threatfox:只有它点名的 K1 没有任何指控源
    off = _cell(res, "threatfox")
    assert off["only_key_named"] == 1
    assert off["n_keys"] == 3
    # K2 关掉 threatfox 后 urlhaus 仍指控:不进 only_key_named(=1 只数 K1)
    # tweetfeed r=0.50 零权:K3 的印证增益对 threatfox 候选同样为 0
    assert _cell(res, "tweetfeed")["corroboration_gain"] == 0


# ── 先切单类型(#1421 评审 P2-2):分子跨类型、分母单类型 ──────────


def test_cell_readings_slice_by_kind(trio_plane):
    """K4 文件哈希条目只被 urlhaus 点名:关 urlhaus 后 domain 格 accusation_lost
    必须为 0(threatfox 仍指控 K2),md5 格必须 > 0(K4 无第二源)。若
    _cell_readings 改回拿整份快照算比率,md5 的损失会渗进 domain 行,
    两条断言任一被破坏即红。accusation_lost 用 metrics.pairs,数的是
    全部 classification 对(不只指控对,与 IP 侧 MC 同口径,#1030)。"""
    res = _run()
    assert _cell(res, "urlhaus", "domain")["accusation_lost"] == 0
    assert _cell(res, "urlhaus", "md5")["accusation_lost"] > 0
    # P3-1(#1421 复审):K5 只被 threatfox 存了非指控 verdict,进格不进
    # 语料 → 两字段差恰为 1(对调两赋值此处即红)。
    tf_cell = _cell(res, "threatfox")
    assert tf_cell["source_cell_keys"] - tf_cell["source_accused_keys"] == 1
    # 绝对值钉(review-2370-r1 P2:states→compact 改读数来源,若把
    # compact 的 len(agg) 写成只数指控对,上面的差值钉抓不住;值按
    # 夹具:threatfox domain = K1/K2/K3/K5 四条、K5 benign 不算指控;
    # urlhaus md5 = K4;tweetfeed domain = K3)。
    assert (tf_cell["source_cell_keys"], tf_cell["source_accused_keys"]) == (4, 3)
    assert (_cell(res, "urlhaus", "md5")["source_cell_keys"],
            _cell(res, "urlhaus", "md5")["source_accused_keys"]) == (1, 1)
    assert (_cell(res, "tweetfeed")["source_cell_keys"],
            _cell(res, "tweetfeed")["source_accused_keys"]) == (1, 1)


# ── 池吃禁用态(#1421 评审 P1-2:CLI 传 registry 模块,不传 namespace)──


def test_disabled_source_excluded_from_pool_and_candidates(trio_plane, capsys):
    # 走 main()(P2-A:#1421 复审——CLI 才是 P1-2 出 bug 的那一行,
    # 直调 run_keyed_ablation 测不到;断言改正面等值,池/候选全空也绿
    # 的纯否定断言抓不住回归)。
    reg.set_disabled(reg.disabled_names() | {"tweetfeed"})
    main(["--keyed-ablation", "--json", "--asof", str(NOW)])
    res = json.loads(capsys.readouterr().out)
    assert res["pool"] == ["threatfox", "urlhaus"]
    assert {c["source"] for c in res["candidates"]} == {"threatfox", "urlhaus"}
    # 消融 finally 只复开被消融的候选;tweetfeed 不是候选,必须仍在禁用集
    assert "tweetfeed" in reg.disabled_names()


# ── 门 ⑦:整表替换 vs 原地改(P2-1 防呆)──────────────────────


def test_inplace_toggle_gives_zero_replace_gives_real(trio_plane):
    """原地改禁用集(同一集合对象重赋值,_disabled 身份不变,身份键控
    缓存不失效)→ 两份快照恒同、读数静默全零;整表替换(in_memory_toggle)
    → threatfox 关掉后 K1 指控消失。两条路结果必须不同,钉住用整表替换。"""
    replaced = _run()
    holder = set(reg.disabled_names())          # 可变集合,原地改
    baseline_disabled = frozenset(holder)

    def inplace_toggle(name, enabled):
        if enabled:
            holder.discard(name)
        else:
            holder.add(name)
        # 同一对象重赋值:身份不变 → enabled_sources 缓存不失效(#555 病灶)
        reg.default._disabled = holder

    inplace = ka.run_keyed_ablation(
        reg, asof=NOW,
        lookup_key_with_input=lambda key: reg.lookup_key_with_input(
            key, asof=NOW, enforce_key_types=False)[0],
        toggle=inplace_toggle)
    reg.default._disabled = baseline_disabled   # 还原
    lost_replace = _cell(replaced, "threatfox")["accusation_lost"]
    lost_inplace = _cell(inplace, "threatfox")["accusation_lost"]
    assert lost_replace > 0
    assert lost_inplace == 0
    assert lost_replace != lost_inplace


# ── 门 ⑥:对账在前 + incomplete 标记 ─────────────────────────


def test_per_cell_within_scorecard_keys(trio_plane):
    states = ke.collect_pool(ke.pool_sources(reg), recount_raw=False)
    res = _run()
    score = ke.build_scorecard(states, now=NOW)
    skeys = {(r["source"], r["kind"]): r["keys"] for r in score["rows"]}
    for name, cells in res["corpus"]["per_cell"].items():
        for kind, n in cells.items():
            assert n <= skeys[(name, kind)]


def test_incomplete_cell_flagged(trio_plane, monkeypatch):
    # 包 ke 的公共函数上打补丁(#557 基线只能降:不 patch 私有名
    # ka._collect;包装真函数,只改 threatfox 的对账状态)。
    real = ke.collect_pool

    def _incomplete(sources, **kw):
        states = real(sources, **kw)
        for s in states:
            if s["source"] == "threatfox":
                s["reconcile"] = "incomplete"
                s["reconcile_note"] = "forced by test"
        return states

    monkeypatch.setattr(ke, "collect_pool", _incomplete)
    res = _run()
    assert _cell(res, "threatfox")["incomplete"] is True
    assert _cell(res, "urlhaus").get("incomplete") is None


def test_no_keystore_raises():
    # 走注入不 patch(#557 基线只能降):空池注册表桩 → 没有任何
    # 可读证据索引 → NoKeyStore。
    from types import SimpleNamespace
    with pytest.raises(ke.NoKeyStore):
        ka.run_keyed_ablation(SimpleNamespace(enabled_sources=list),
                              asof=NOW)


# ── 确定性:同 asof 两遍逐字节相同(门 ② 的单元级腿)──────────


def test_same_asof_byte_identical(trio_plane):
    a = json.dumps(_run(), ensure_ascii=False, indent=1, sort_keys=False)
    b = json.dumps(_run(), ensure_ascii=False, indent=1, sort_keys=False)
    assert a == b


# ── #2339 T2:建完语料即释放 states、逐候选松手快照 ─────────────


class _BoobyDict(dict):
    """哨兵 dict(weakref-able,借 dict 子类拿 __dict__):任何访问都炸。

    语料建完后 states 里的聚合表被整个换成它——循环体若还去摸整表
    (旧实现的 state_by_name 取格),第一下就炸出来。"""

    def _boom(self, *a, **k):
        raise AssertionError("states 整表在语料建完后被访问(#2339 T2)")

    __getitem__ = get = values = items = keys = __iter__ = __len__ = _boom
    __contains__ = _boom


class _WeakDict(dict):
    """plain dict 子类,唯一目的是 weakref-able(裸 dict 不行),
    用来窥探快照对何时被释放。"""


def test_states_and_snaps_released(trio_plane, monkeypatch):
    """#2339 T2(C3):语料建完即释放 states 整表、逐候选松手快照对。

    三道断言:
    ① build_corpus 一返回,states 里的聚合表全部换成武装哨兵——循环体
       照跑不碰它(旧实现 state_by_name 在循环里取整格,必炸);
    ② 第二个候选起跑的 toggle 时点,哨兵 weakref 已死(del states 生效;
       变异去掉 del states → 挂);
    ③ 同一时点,第一个候选的两份快照 weakref 已死(del snap_off, snap_all
       生效;变异去掉本 del → 挂)。
    时点取第 4 次 toggle:run_ablation 每候选 toggle 三次(关、开、finally
    复开),第 4 次 = 第二个候选的 baseline 起跑,此时第一个候选的循环体
    已走完、del 已执行。"""
    sentinel_refs: list = []
    snap_refs: list = []
    real_corpus = ka.build_corpus
    real_run_ablation = ka.run_ablation

    def _arm_after_corpus(states, **kw):
        corpus = real_corpus(states, **kw)
        for s in states:
            for kind, agg in s["kinds"].items():
                b = _BoobyDict(agg)
                s["kinds"][kind] = b
                sentinel_refs.append(weakref.ref(b))
        return corpus

    monkeypatch.setattr(ka, "build_corpus", _arm_after_corpus)

    def _wrap_run_ablation(lookup_fn, toggle_fn, candidate, corpus):
        off, all_ = real_run_ablation(lookup_fn, toggle_fn, candidate, corpus)
        off_w, all_w = _WeakDict(off), _WeakDict(all_)
        snap_refs.extend([weakref.ref(off_w), weakref.ref(all_w)])
        return off_w, all_w

    monkeypatch.setattr(ka, "run_ablation", _wrap_run_ablation)

    toggles: list = []

    def _toggle(name, enabled):
        toggles.append((name, enabled))
        ka.in_memory_toggle(reg, name, enabled)
        if len(toggles) == 4:                       # 第二候选 baseline 起跑
            gc.collect()
            assert all(w() is None for w in sentinel_refs), \
                "states 整表未在语料建完后释放(#2339 T2)"
            assert snap_refs and all(w() is None for w in snap_refs), \
                "上一候选的快照未在下一候选起跑前释放(#2339 T2)"

    res = ka.run_keyed_ablation(
        reg, asof=NOW,
        lookup_key_with_input=lambda key: reg.lookup_key_with_input(
            key, asof=NOW, enforce_key_types=False)[0],
        toggle=_toggle)
    # 循环体照跑:三个候选全出、池列全(collateral 断言,主断言在上面两处
    # weakref 与哨兵武装面)。
    assert res["pool"] == ["threatfox", "tweetfeed", "urlhaus"]
    assert {c["source"] for c in res["candidates"]} == \
        {"threatfox", "tweetfeed", "urlhaus"}


# ── caveats 四条(P1-2:tweetfeed 脚注只域名、网址)──────────


def test_caveats_four_entries(trio_plane):
    res = _run()
    assert set(res["caveats"]) == {"no_truth", "same_operator",
                                   "uncalibrated", "tweetfeed_zero_weight"}
    assert "仅域名、网址" in res["caveats"]["tweetfeed_zero_weight"]
    assert "未校准" in res["caveats"]["uncalibrated"]


# ── CLI 接线 ─────────────────────────────────────────────────


def test_cli_flag_parses():
    assert load_config(["--keyed-ablation"]).keyed_ablation is True
    assert load_config([]).keyed_ablation is False


# ── CLI 错误出口:no_key_store 提示与退出码(#1425,#1412 r2 P3)────


def test_cli_no_key_store_scorecard(monkeypatch, capsys):
    # 空池(monkeypatch 公名 collect_pool,#557 基线不增)→ NoKeyStore;
    # --json 走 stdout 信封 rc=2,提示是证据索引/数据目录口径,不是
    # _JSON_HINT 的「DB 已 load / corpus 存在」。
    monkeypatch.setattr(ke, "collect_pool", lambda *a, **k: [])
    with pytest.raises(SystemExit) as ei:
        main(["--keyed-scorecard", "--json"])
    assert ei.value.code == 2
    err = json.loads(capsys.readouterr().out)["error"]
    assert err["code"] == "no_key_store"
    assert err["hint"].startswith("确认带证据索引的源已建成证据索引")
    assert "corpus" not in err["hint"]


def test_cli_no_key_store_ablation(monkeypatch, capsys):
    monkeypatch.setattr(ke, "collect_pool", lambda *a, **k: [])
    with pytest.raises(SystemExit) as ei:
        main(["--keyed-ablation", "--json", "--asof", str(NOW)])
    assert ei.value.code == 2
    err = json.loads(capsys.readouterr().out)["error"]
    assert err["code"] == "no_key_store"
    assert err["hint"].startswith("确认带证据索引的源已建成证据索引")


def test_cli_json_smoke(trio_plane, capsys):
    main(["--keyed-ablation", "--json", "--asof", str(NOW)])
    res = json.loads(capsys.readouterr().out)
    assert res["schema"] == "keyed-ablation/1"
    assert res["asof"] == NOW
    assert res["pool"] == ["threatfox", "tweetfeed", "urlhaus"]
    assert set(res["corpus"]) == {"per_source_n", "n_keys", "n_by_kind",
                                  "per_cell", "members_sha256", "members"}
