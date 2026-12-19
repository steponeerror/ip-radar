# backend/tests/eval/test_gen_keyed_control.py
"""keyed_control.json 生成器测试(#1504;原 dev/e0e1/gen_control.py
未入仓已丢,生成器收编为 ipdb._eval.gen_keyed_control)。

手算样本走真实 stage_keys 落库(零真数据目录),钉:源内 (first_seen,
key) 升序、无首见排最后、轮询每源各 1 条、跨源重复跳过、满 20 止、
耗尽止、非指控不入候选;CLI 的 --check 退出码(一致 0 / 不一致 1 /
无证据索引 2)、未知类型警告与 --out 落盘、生成路径内建校验退非零。
"""

import json
from pathlib import Path

import pytest

from ipdb._eval.gen_keyed_control import (
    CONTROL_N, DEFAULT_MIRROR, _round_robin, build_control, diff_control,
    main)
from ipdb._strkeys import stage_keys
from tests.core.test_strkeys import _FakeSrc


def _ev(verdict="malicious", first_seen=None):
    d = {"classification_type": "c2-server", "verdict": verdict,
         "reliability": 0.5}
    if first_seen is not None:
        d["first_seen"] = first_seen
    return d


def _make_src(dir_path, name, rows):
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
    return src


class _Reg:
    def __init__(self, sources):
        self._s = sources

    def enabled_sources(self):
        return self._s


# ── 轮询内核 ────────────────────────────────────────────────────

def test_round_robin_skips_cross_source_duplicates():
    # 轮 1 按源序各取 1 条:A 取 a、B 取 b;轮 2:A 取 c(B 的 b 撞
    # 重,顺位前移取 d);跨源重复只算一次,不占轮
    # 期望顺序 a,b,c,d:若改成「撞重本轮跳过该源」,会得 a,b,d,c
    assert _round_robin([["a", "b", "c"], ["b", "d"]]) == \
        ["a", "b", "c", "d"]


def test_round_robin_stops_at_limit_20():
    # 不传 limit:钉住缺省 = CONTROL_N(控制件 20 条/类型),
    # 显式传参会绕开缺省口径
    pool = [str(i) for i in range(30)]
    out = _round_robin([pool])
    assert len(out) == CONTROL_N
    assert out == pool[:CONTROL_N]


def test_round_robin_stops_on_exhaustion():
    assert _round_robin([["x"], ["y"]]) == ["x", "y"]
    assert _round_robin([]) == []


# ── 手算样本(真 stage_keys 落库)────────────────────────────────

def _two_source_fixture(tmp_path):
    """A:k1(最早)、k2、k3(无首见);B:k2(更早)、k4。"""
    a = _make_src(tmp_path / "a", "A", [
        ("k2.example", _ev(first_seen="2026-01-03T00:00:00Z")),
        ("k1.example", _ev(first_seen="2026-01-01T00:00:00Z")),
        ("k3.example", _ev()),                       # 无首见 → 排最后
    ])
    b = _make_src(tmp_path / "b", "B", [
        ("k2.example", _ev(first_seen="2026-01-02T00:00:00Z")),
        ("k4.example", _ev(first_seen="2026-01-02T00:00:00Z")),
    ])
    return a, b


def test_build_control_source_order_first_seen_and_dedup(tmp_path):
    from ipdb._eval.keyed_evidence import collect_pool
    a, b = _two_source_fixture(tmp_path)
    states = collect_pool([a, b], recount_raw=False)
    out = build_control(states, about="测试")
    # 轮 1:A 的 k1(2026-01-01)、B 的 k2(2026-01-02);轮 2:A 的队首
    # k2 已被 B 选过,撞跨源重跳过取 k3、B 取 k4;k2 归 B 是因为 A 第
    # 一轮取的是 k1(B 排在 A 之后,跨源不比首见,轮到时 k2 还没被选)
    assert out["domain"] == ["k1.example", "k2.example",
                             "k3.example", "k4.example"]


def test_build_control_excludes_non_accusation_entries(tmp_path):
    from ipdb._eval.keyed_evidence import collect_pool
    clean = _make_src(tmp_path / "c", "C", [
        ("ok.example", _ev(verdict="clean")),
    ])
    a, b = _two_source_fixture(tmp_path)
    states = collect_pool([clean, a, b], recount_raw=False)
    out = build_control(states, about="测试")
    assert "ok.example" not in out["domain"]


def test_build_control_kinds_always_present_and_about_first(tmp_path):
    from ipdb._eval.keyed_evidence import KIND_ORDER, collect_pool
    a, b = _two_source_fixture(tmp_path)
    states = collect_pool([a, b], recount_raw=False)
    out = build_control(states, about="测试")
    assert list(out) == ["_about", *KIND_ORDER]
    for kind in KIND_ORDER:
        assert isinstance(out[kind], list)


def test_build_control_no_readable_index_raises(tmp_path):
    from ipdb._eval.keyed_evidence import NoKeyStore
    with pytest.raises(NoKeyStore):
        build_control([], about="测试")
    with pytest.raises(NoKeyStore):
        build_control([{"source": "x", "reconcile": "no_index",
                        "kinds": {}}], about="测试")


def test_build_control_caps_at_control_n_with_25_candidates(tmp_path):
    # 满 20 止钉缺省 CONTROL_N:单源 25 个候选,输出长度必须是 20
    from ipdb._eval.exclusive import CONTROL_N
    from ipdb._eval.keyed_evidence import collect_pool
    rows = [(f"k{i:02d}.example",
             _ev(first_seen=f"2026-01-{i + 1:02d}T00:00:00Z"))
            for i in range(25)]
    src = _make_src(tmp_path / "big", "Big", rows)
    states = collect_pool([src], recount_raw=False)
    out = build_control(states, about="测试")
    assert len(out["domain"]) == CONTROL_N == 20
    assert out["domain"] == [f"k{i:02d}.example" for i in range(20)]


# ── CLI:--check 两种退出码、--out 落盘 ──────────────────────────

def _write_control(path, kinds):
    path.write_text(json.dumps({"_about": "仓里版本", **kinds},
                               ensure_ascii=False, indent=1),
                    encoding="utf-8")


def test_cli_check_exit_zero_on_match(tmp_path):
    a, b = _two_source_fixture(tmp_path)
    reg = _Reg([a, b])
    kinds = {"domain": ["k1.example", "k2.example", "k3.example",
                        "k4.example"]}
    for kind in ("url", "md5", "sha1", "sha256", "sha512"):
        kinds[kind] = []
    against = tmp_path / "control.json"
    _write_control(against, kinds)
    rc = main(["--check", "--against", str(against),
               "--mirror", str(tmp_path)], registry=reg)
    assert rc == 0


def test_cli_check_exit_one_lists_diffs(tmp_path):
    a, b = _two_source_fixture(tmp_path)
    reg = _Reg([a, b])
    kinds = {"domain": ["k1.example", "k2.example", "stale.example"]}
    for kind in ("url", "md5", "sha1", "sha256", "sha512"):
        kinds[kind] = []
    against = tmp_path / "control.json"
    _write_control(against, kinds)
    rc = main(["--check", "--against", str(against),
               "--mirror", str(tmp_path)], registry=reg)
    assert rc == 1


def test_cli_no_key_store_exits_two(tmp_path, capsys):
    # 全池没有任何可读证据索引:stderr 一行退 2(与 _eval 其他
    # 子命令的 no_key_store 口径一致,不与「不一致」的 1 混用)
    rc = main(["--check", "--mirror", str(tmp_path)], registry=_Reg([]))
    assert rc == 2
    assert "no_key_store" in capsys.readouterr().err


def test_cli_check_warns_on_unknown_against_kind(tmp_path, capsys):
    # --against 里有 KIND_ORDER 之外的类型:打一行警告,不静默忽略
    a, b = _two_source_fixture(tmp_path)
    reg = _Reg([a, b])
    kinds = {"domain": ["k1.example", "k2.example", "k3.example",
                        "k4.example"], "ip": ["1.2.3.4"]}
    for kind in ("url", "md5", "sha1", "sha256", "sha512"):
        kinds[kind] = []
    against = tmp_path / "control.json"
    _write_control(against, kinds)
    rc = main(["--check", "--against", str(against),
               "--mirror", str(tmp_path)], registry=reg)
    assert rc == 0
    assert "ip" in capsys.readouterr().err


def test_cli_out_writes_json_with_about_metadata(tmp_path, monkeypatch):
    # 单源(3 条候选):多源类型不满 CONTROL_N 的内建校验只在多源时
    # 报错,这里单源让生成路径走通,专注 _out 落盘与 _about 元数据
    a, _b = _two_source_fixture(tmp_path)
    reg = _Reg([a])
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "generated.json"
    rc = main(["--out", str(out), "--mirror", str(tmp_path)],
              registry=reg)
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["domain"] == ["k1.example", "k2.example", "k3.example"]
    # 元数据:算法、镜像、池子源数、生成时间、生成命令都在 _about 里
    about = data["_about"]
    for frag in ("轮流", "镜像", "1 源", "生成时间", "生成命令",
                 str(tmp_path)):
        assert frag in about, frag
    assert "ipdb._eval.gen_keyed_control" in about


def test_cli_generate_bad_entry_exits_nonzero(tmp_path, capsys, monkeypatch):
    # 内建校验(原脚本行为):坏条目(recognize 不认 / 类型不归属)
    # → 退非零,不写输出
    import ipdb._eval.gen_keyed_control as mod
    a, b = _two_source_fixture(tmp_path)
    reg = _Reg([a, b])
    bad = {"_about": "坏样本", "domain": ["not a domain at all!!"],
           "url": [], "md5": [], "sha1": [], "sha256": [], "sha512": []}
    monkeypatch.setattr(mod, "build_control", lambda *a, **k: bad)
    out = tmp_path / "generated.json"
    rc = main(["--out", str(out), "--mirror", str(tmp_path)],
              registry=reg)
    assert rc == 1
    assert not out.exists()
    assert "recognize/kind 不匹配" in capsys.readouterr().err


def test_default_mirror_is_main_checkout_gate_mirror():
    assert DEFAULT_MIRROR.name == ".eval-gate-mirror"


def test_diff_control_reports_added_and_removed():
    gen = {"domain": ["a.example", "b.example"], "md5": []}
    old = {"domain": ["b.example", "gone.example"], "md5": ["md5:x"]}
    lines = "\n".join(diff_control(gen, old))
    assert "+ domain: a.example" in lines
    assert "- domain: gone.example" in lines
    assert "- md5: md5:x" in lines
