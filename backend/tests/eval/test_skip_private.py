"""评估基准剥私源/数据目录源(#1835,rulings Q27)。

_real_registry 在 eval_excluded 同一choke point 把私源(env
IP_RADAR_PRIVATE_SOURCES ∪ 数据目录声明源,注册表 private_source_names
现成属性)从 sources 面剥离,经 eval_skipped_private 透出;单源/--gate/
--sentinel 点名私源照 eval_excluded 同口径 fail-loud 拒跑;--all 出
{"source":..., "private": true} 行不评估;月报记分卡单列「私源跳过」行 +
导语注脚。fixtures 全 fake(零 DB),真注册表直测段靠
registry_snapshot_restore 夹具恢复。
"""
import json
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest

import ipdb._eval.__main__ as M
from ipdb._eval.monthly import compose_monthly_md, render_scorecard


class _FakeSource:
    def __init__(self, name, declared_in=None, tier="B"):
        self.name = name
        if declared_in is not None:
            self.declared_in = declared_in
        self.provenance_tier = tier


class _FakeRegistry:
    """toggle 记录调用(消融同语义);其余面按需挂。"""

    def __init__(self, sources, eval_skipped_private=()):
        self.sources = sources
        self.eval_skipped_private = list(eval_skipped_private)
        self.disabled = set()
        self.toggled = []

    def load_db(self):
        pass

    def lookup(self, ip):
        return {"ip": ip, "classifications": {}}

    def toggle(self, name, enabled):
        self.toggled.append((name, enabled))
        self.disabled = (self.disabled - {name}) if enabled \
            else (self.disabled | {name})


def _patch(monkeypatch, reg):
    monkeypatch.setattr(M, "_real_registry", lambda: reg)


# ── faces 三拆:私源跳过面与禁用面互斥、可评估面排除两者 ──────────


def test_faces_private_skipped_face_excluded_from_evaluable():
    reg = _FakeRegistry(
        [_FakeSource("turris_greylist"), _FakeSource("aliyun_decl",
                                                     declared_in="data")],
        eval_skipped_private=[_FakeSource("aliyun_decl",
                                          declared_in="data")])
    evaluable, excluded, skipped = M._eval_source_faces(reg)
    assert [s.name for s in evaluable] == ["turris_greylist"]
    assert excluded == []
    assert [s.name for s in skipped] == ["aliyun_decl"]


def test_faces_env_private_without_attr_flag():
    """env 私源无 declared_in 标记,照样经跳过面归一。"""
    reg = _FakeRegistry(
        [_FakeSource("secret_feed")],
        eval_skipped_private=[_FakeSource("secret_feed")])
    evaluable, _, skipped = M._eval_source_faces(reg)
    assert [s.name for s in evaluable] == []
    assert [s.name for s in skipped] == ["secret_feed"]


# ── force_eval_excluded:跳过面同通道 in-memory 禁用 ───────────────


def test_force_eval_excluded_toggles_private_face_too():
    reg = _FakeRegistry(
        [_FakeSource("aliyun_decl", declared_in="data")],
        eval_skipped_private=[_FakeSource("aliyun_decl",
                                          declared_in="data")])
    excluded = M.force_eval_excluded(reg)
    assert excluded == set()                 # 私源不算 eval_excluded
    assert reg.toggled == [("aliyun_decl", False)]
    assert "aliyun_decl" in reg.disabled


# ── CLI:--source / --gate / --sentinel 点名私源拒跑 ───────────────


def test_cli_single_private_source_refused_json(tmp_path, monkeypatch,
                                                capsys):
    _patch(monkeypatch, _FakeRegistry(
        [], eval_skipped_private=[_FakeSource("aliyun_decl",
                                              declared_in="data")]))
    with pytest.raises(SystemExit) as ei:
        M.main(["aliyun_decl", "--json"])
    assert ei.value.code == 1
    out = json.loads(capsys.readouterr().out)
    assert out["error"]["code"] == "private_source"
    assert "aliyun_decl" in out["error"]["message"]


def test_cli_single_private_source_refused_text(tmp_path, monkeypatch,
                                                capsys):
    _patch(monkeypatch, _FakeRegistry(
        [], eval_skipped_private=[_FakeSource("secret_feed")]))
    with pytest.raises(SystemExit) as ei:
        M.main(["secret_feed"])
    assert ei.value.code == 1
    assert "拒绝" in capsys.readouterr().err


def test_cli_gate_refused_for_private(tmp_path, monkeypatch, capsys):
    import ipdb._eval.gate_mirror as gm

    def _no_mirror(*a, **kw):
        raise AssertionError("ensure_gate_mirror must not run")

    monkeypatch.setattr(gm, "ensure_gate_mirror", _no_mirror)
    _patch(monkeypatch, _FakeRegistry(
        [], eval_skipped_private=[_FakeSource("aliyun_decl")]))
    with pytest.raises(SystemExit) as ei:
        M.main(["--gate", "aliyun_decl"])
    assert ei.value.code == 1
    assert "private" in capsys.readouterr().err


def test_cli_sentinel_refused_for_private(tmp_path, monkeypatch, capsys):
    _patch(monkeypatch, _FakeRegistry(
        [], eval_skipped_private=[_FakeSource("secret_feed")]))
    with pytest.raises(SystemExit) as ei:
        M.main(["--sentinel", "secret_feed"])
    assert ei.value.code == 1
    assert "private" in capsys.readouterr().err


# ── CLI:--all 出私源跳过行,不评估 ─────────────────────────────


def test_cli_all_prints_private_row_no_eval(tmp_path, monkeypatch, capsys):
    _patch(monkeypatch, _FakeRegistry(
        [_FakeSource("turris_greylist")],
        eval_skipped_private=[_FakeSource("aliyun_decl",
                                          declared_in="data")]))
    calls = []

    def _stub_run(name, registry=None, **kw):
        calls.append(name)
        return (Path("/dev/null"), Path("/dev/null"),
                SimpleNamespace(state="PASS"))

    monkeypatch.setattr(M, "run_for_source", _stub_run)
    M.main(["--all", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert calls == ["turris_greylist"]      # 私源不进评估
    assert {"source": "aliyun_decl", "private": True} in out

    M.main(["--all"])
    text = capsys.readouterr().out
    assert "aliyun_decl" in text and "private" in text


# ── 月报记分卡(S28)单列行 + 导语注脚 ──────────────────────────


def _model_report(gen, scores, movers):
    return {"kind": "model", "generated_at": gen,
            "scores": [{"source": n, "theta": t} for n, t in scores],
            "movers": movers}


def test_scorecard_private_source_single_skipped_row():
    hist = [_model_report("2026-10-01", [("turris_greylist", 0.5)],
                          ["turris_greylist"])]
    rows = render_scorecard(
        hist, [_FakeSource("turris_greylist"),
               _FakeSource("aliyun_decl", declared_in="data", tier="A")],
        oc_latest={"aliyun_decl": 0.9},
        today=date(2026, 10, 14),
        skip_private_names=["aliyun_decl"])
    by = {r[0]: r for r in rows}
    assert by["私源跳过: aliyun_decl"] == ("私源跳过: aliyun_decl",
                                            "—", "—", "—", "—", "A")
    assert "aliyun_decl" not in by           # 无普通 θ 行
    assert by["turris_greylist"][1] != "—"


def test_md_intro_footnote_lists_private_sources():
    md = compose_monthly_md(
        {"layers": {}}, [], [], [], [], {"eval_env": "monthly"},
        skip_private_names=["aliyun_decl"])
    assert "评估基准不含私源/数据目录源" in md
    assert "aliyun_decl" in md


def test_md_no_private_footnote_when_none():
    md = compose_monthly_md({"layers": {}}, [], [], [], [],
                            {"eval_env": "monthly"})
    assert "评估基准不含私源/数据目录源" not in md


# ── 真注册表直测(替身测不到 _real_registry 的剥离缝)──────────────


def test_real_registry_strips_private_and_data_sources():
    """真注册表:_real_registry 把 env 私源与数据目录声明源剥出 sources,
    透出到 eval_skipped_private;公开源不受影响;三面互斥不重不漏。"""
    import ipdb._registry as reg_mod
    from ipdb._eval.__main__ import _real_registry

    public_names = [s.name for s in reg_mod.sources()
                    if s.name not in reg_mod.private_source_names()
                    and not getattr(s, "eval_excluded", False)]
    assert len(public_names) >= 2, "真注册表应有两个以上公开源"
    public_name, other_public = public_names[0], public_names[1]
    # env 私源:把一个真实公开源点名成私源(正门 set_private_names,
    # registry_snapshot_restore 夹具恢复)
    reg_mod.set_private_names(frozenset({public_name}))
    # 数据目录声明源:替身带 declared_in="data"(install_sources 正门换表)
    stub = _FakeSource("datadecl_stub", declared_in="data")
    reg_mod.install_sources(list(reg_mod.sources()) + [stub])

    ns = _real_registry()
    names = [s.name for s in ns.sources]
    skipped_names = {s.name for s in ns.eval_skipped_private}
    assert public_name not in names
    assert public_name in skipped_names
    assert "datadecl_stub" not in names
    assert "datadecl_stub" in skipped_names
    # 公开源不受影响
    assert other_public in names and other_public not in skipped_names
    # 三面互斥
    assert not (set(names) & skipped_names)
    assert not (set(names)
                & {s.name for s in ns.eval_excluded_sources})
    assert not (skipped_names
                & {s.name for s in ns.eval_excluded_sources})
