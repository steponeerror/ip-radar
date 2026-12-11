# backend/tests/eval/test_keyed_cli.py
"""--keyed-scorecard / --keyed-overlap 命令行接线测试(#1012)。

环境照 tests/eval/test_exclusive.py 的 _install_plane 先例:真注册表
install_sources 换假源,strkeys 库建在临时目录,零真数据目录;两个子
命令不调 load_db(),不碰数据面(T24 钉)。"""

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from ipdb._eval import keyed_evidence as ke
from ipdb._eval.__main__ import main
from ipdb._eval.cli_config import load_config
from ipdb._strkeys import stage_keys
from tests.core.test_strkeys import _FakeSrc


def _ev():
    return {"classification_type": "c2-server", "verdict": "malicious",
            "reliability": 0.5}


def _make_src(dir_path, name, rows):
    dir_path = Path(dir_path)
    dir_path.mkdir(parents=True, exist_ok=True)
    src = _FakeSrc(dir_path, rows=rows)
    src.name = name
    src.filename = f"{name}.csv"
    from ipdb import _strkeys
    src.keys_base = _strkeys.keys_base(src)   # _FakeSrc 不是 SourceBase,补属性
    staged = stage_keys(src)
    assert staged is not None
    staged.commit()
    return src


@pytest.fixture()
def keyed_plane(tmp_path):
    """两个假带键源装进真注册表;返回 (数据目录, 池内键 20 个)。"""
    import ipdb._registry as reg
    pool_keys = [f"cli{i}.example" for i in range(20)]
    src = _make_src(tmp_path / "data" / "cli", "CLIKEY",
                    [(k, _ev()) for k in pool_keys]
                    + [("http://clihost.example/p", _ev())])
    other = _make_src(tmp_path / "data" / "other", "CLIOTH",
                      [("cli0.example", _ev()),
                       ("shared.example", _ev())])
    reg.install_sources([src, other])
    return tmp_path / "data", pool_keys


def test_cli_scorecard_json_smoke(keyed_plane, capsys):
    main(["--keyed-scorecard", "--json"])
    out = capsys.readouterr().out
    res = json.loads(out)                    # 恰好一个 JSON 对象
    assert res["schema"] == "keyed-scorecard/1"
    assert res["pool"] == ["CLIKEY", "CLIOTH"]
    assert res["caveats"]["no_truth"] and res["caveats"]["gate_note"]
    kinds = sorted((r["source"], r["kind"]) for r in res["rows"])
    assert ("CLIKEY", "domain") in kinds and ("CLIKEY", "url") in kinds
    assert res["sources"][0]["reconcile"] == "complete"


def test_cli_scorecard_text_table(keyed_plane, capsys):
    main(["--keyed-scorecard"])
    out = capsys.readouterr().out
    assert "源 | 键型" in out
    assert "脚注①" in out and "脚注②" in out and "脚注③" in out
    assert "键重合只报数" in out              # gate_note 原样一行
    with pytest.raises(ValueError):
        json.loads(out)                      # 非json 模式不打 JSON


def test_cli_scorecard_no_store_exit2(keyed_plane, capsys, monkeypatch):
    import ipdb._registry as reg
    reg.install_sources([SimpleNamespace(name="nokeys", has_keys=False)])
    with pytest.raises(SystemExit) as ei:
        main(["--keyed-scorecard", "--json"])
    assert ei.value.code == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == \
        "no_key_store"


def test_cli_scorecard_no_store_stderr(keyed_plane, capsys, monkeypatch):
    import ipdb._registry as reg
    reg.install_sources([SimpleNamespace(name="nokeys", has_keys=False)])
    with pytest.raises(SystemExit) as ei:
        main(["--keyed-scorecard"])
    assert ei.value.code == 2
    assert "证据索引" in capsys.readouterr().err


def test_cli_overlap_json_smoke(keyed_plane, tmp_path, capsys, monkeypatch):
    _data, pool_keys = keyed_plane
    monkeypatch.setattr(ke, "load_keyed_control",
                        lambda: {"domain": list(pool_keys)})
    feed = tmp_path / "feed.txt"
    feed.write_text("cli0.example\nmade-up.example\n", encoding="utf-8")
    main(["--keyed-overlap", str(feed), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert res["schema"] == "keyed-overlap/1"
    d = res["kinds"]["domain"]
    assert d["feed_keys"] == 2 and d["sampled"] == 2
    assert d["exclusive"] == 1 and d["coverage_sources"] == \
        {"CLIKEY": 1, "CLIOTH": 1}
    assert res["caveats"]["gate_note"]


def test_cli_overlap_zero_keys_exit2(keyed_plane, tmp_path, capsys):
    feed = tmp_path / "empty.txt"
    feed.write_text("# only a comment\n", encoding="utf-8")
    with pytest.raises(SystemExit) as ei:
        main(["--keyed-overlap", str(feed), "--json"])
    assert ei.value.code == 2
    err = json.loads(capsys.readouterr().out)["error"]
    assert err["code"] == "bad_feed" and "零个候选键" in err["message"]


def test_cli_overlap_control_abort(keyed_plane, tmp_path, capsys, monkeypatch):
    _data, pool_keys = keyed_plane
    monkeypatch.setattr(ke, "load_keyed_control",
                        lambda: {"domain": pool_keys[:17]
                                 + ["absent0.example", "absent1.example",
                                    "absent2.example"]})   # 20 个只命中 17
    feed = tmp_path / "feed.txt"
    feed.write_text("cli0.example\n", encoding="utf-8")
    with pytest.raises(SystemExit) as ei:
        main(["--keyed-overlap", str(feed), "--json"])
    assert ei.value.code == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == \
        "control_failed"
    # 非 json:stderr 一行,不裸栈(T23)
    with pytest.raises(SystemExit) as ei:
        main(["--keyed-overlap", str(feed)])
    assert ei.value.code == 2
    err = capsys.readouterr().err
    assert "ABORT" in err


def test_t24_commands_do_not_touch_data_dir(keyed_plane, tmp_path, capsys,
                                            monkeypatch):
    data, pool_keys = keyed_plane
    marker = data / ".marker"
    marker.write_text("x", encoding="utf-8")
    mtime = marker.stat().st_mtime + 1        # 只抓标记之后动过的
    monkeypatch.setattr(ke, "load_keyed_control",
                        lambda: {"domain": list(pool_keys)})
    feed = tmp_path / "feed.txt"
    feed.write_text("cli0.example\n", encoding="utf-8")
    main(["--keyed-scorecard", "--json"])
    main(["--keyed-overlap", str(feed), "--json"])
    touched = []
    for root, _dirs, files in os.walk(data):
        for f in files:
            p = Path(root) / f
            if p != marker and p.stat().st_mtime >= mtime:
                touched.append(str(p))
    assert touched == []


def test_t25_defaults_flags():
    cfg = load_config([])
    assert cfg.keyed_overlap is None
    assert cfg.keyed_scorecard is False
    assert cfg.asof is None
