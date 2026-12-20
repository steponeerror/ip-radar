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
    """两个假带域名 / 网址 / 哈希的源装进真注册表;返回 (数据目录, 池内键 20 个)。"""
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
    assert "源 | 条目类型" in out
    assert "脚注①" in out and "脚注②" in out and "脚注③" in out
    assert "条目重合只报数" in out              # gate_note 原样一行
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


def _fake_default_loader():
    """假缺省良性清单加载器(T24 提速:不构造真 1M 条 Tranco 集合;
    版本号任意固定,缺省清单进 missing,读数不受影响)。"""
    pkg = ke.BENIGN_LIST_PACKAGE_NAMES["tranco"]
    return {pkg: SimpleNamespace(list=["example.com"], version=7)}


def _snapshot(root):
    """递归快照:(相对路径, is_dir, mtime_ns, size) 全集 —— 能同时
    抓住新建、改写、删除与毫秒级修改(P1-6:不再有 1 秒盲窗)。"""
    root = Path(root)
    out = set()
    for r, dirs, files in os.walk(root):
        for d in dirs:
            p = Path(r) / d
            st = p.stat()
            out.add((str(p.relative_to(root)), True,
                     st.st_mtime_ns, st.st_size))
        for f in files:
            p = Path(r) / f
            st = p.stat()
            out.add((str(p.relative_to(root)), False,
                     st.st_mtime_ns, st.st_size))
    return out


def test_t24_commands_do_not_touch_data_dir(keyed_plane, tmp_path, capsys,
                                            monkeypatch):
    data, pool_keys = keyed_plane
    monkeypatch.setattr(ke, "load_keyed_control",
                        lambda: {"domain": list(pool_keys)})
    monkeypatch.setattr(ke, "default_benign_loader", _fake_default_loader)
    feed = tmp_path / "feed.txt"
    feed.write_text("cli0.example\n", encoding="utf-8")
    before = _snapshot(data)
    main(["--keyed-scorecard", "--json"])
    main(["--keyed-overlap", str(feed), "--json"])
    assert _snapshot(data) == before       # 跑后集合与跑前完全相等


def test_cli_overlap_text_smoke(keyed_plane, tmp_path, capsys, monkeypatch):
    """T23 补(P1-6):--keyed-overlap 非 --json 成功输出自足——逐类型
    [control] 行、含「独占」不含「排他」、脚注②带具体版本号(不再
    指 caveats.list_versions)、含 gate_note。"""
    _data, pool_keys = keyed_plane
    monkeypatch.setattr(ke, "load_keyed_control",
                        lambda: {"domain": list(pool_keys),
                                 "url": ["http://clihost.example/p"]})
    monkeypatch.setattr(ke, "default_benign_loader", _fake_default_loader)
    feed = tmp_path / "feed.txt"
    feed.write_text("cli0.example\nhttp://clihost.example/p\n",
                    encoding="utf-8")
    main(["--keyed-overlap", str(feed)])
    out = capsys.readouterr().out
    assert "[control] domain 对照 20/20 池命中" in out
    assert "[control] url 对照 1/1 池命中" in out
    assert "独占" in out and "排他" not in out
    assert "脚注②:良性清单版本" in out and "tranco=7" in out
    assert "caveats.list_versions" not in out
    assert "gate:" in out


def test_cli_overlap_exclude_self_wiring(tmp_path, capsys,
                                         monkeypatch):
    """评审 P2-1(#1539 回修):--include-self 的命令行接线必须有测试 ——
    池里放与 feed 同名的源:缺省跑出 excluded_self == ["feed.txt"];
    带 --include-self 跑出 [] 且 coverage_sources 含自身。走 main() 入口,
    删掉 __main__.py 的 exclude_self 实参会红。(自建三源一次整表安装:
    install_sources 是整表替换,不能在 keyed_plane 上追加。)"""
    import ipdb._registry as reg
    pool_keys = [f"cli{i}.example" for i in range(20)]
    feed_keys = [f"selfkey{i}.example" for i in range(10)]
    src = _make_src(tmp_path / "data" / "cli", "CLIKEY",
                    [(k, _ev()) for k in pool_keys])
    self_src = _make_src(tmp_path / "data" / "self", "feed.txt",
                         [(k, _ev()) for k in feed_keys])
    reg.install_sources([src, self_src])
    monkeypatch.setattr(ke, "load_keyed_control",
                        lambda: {"domain": list(pool_keys)})
    feed = tmp_path / "feed.txt"
    feed.write_text("\n".join(feed_keys + ["made-up.example"]) + "\n",
                    encoding="utf-8")
    # 缺省:自身被排除,重合读数归 CLIKEY,feed.txt 不出现在的归因里
    main(["--keyed-overlap", str(feed), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert res["excluded_self"] == ["feed.txt"]
    assert "feed.txt" not in res["kinds"]["domain"]["coverage_sources"]
    # --include-self:旧行为,自身算覆盖方
    main(["--keyed-overlap", str(feed), "--include-self", "--json"])
    old = json.loads(capsys.readouterr().out)
    assert old["excluded_self"] == []
    assert "feed.txt" in old["kinds"]["domain"]["coverage_sources"]
    # 非 json 输出:排除行 / 闸口径括号(评审 P3-3)都看得见
    main(["--keyed-overlap", str(feed)])
    out = capsys.readouterr().out
    assert "[self] 已排除自身: feed.txt(对照闸仍按全池)" in out


def test_cli_overlap_self_source_wiring(tmp_path, capsys, monkeypatch):
    """评审 P2-a(#1551 r2):--self-source 必须走 main() 入口接线 ——
    池里源名 feed、候选文件叫 feed-domains.txt(词干≠源名):不带
    --self-source → excluded_self == [] 且出提示行;带 --self-source
    feed → excluded_self == ["feed"]。删掉 __main__.py 的 self_sources
    实参 → 红。"""
    import ipdb._registry as reg
    pool_keys = [f"ss{i}.example" for i in range(20)]
    feed_keys = [f"feedkey{i}.example" for i in range(10)]
    src = _make_src(tmp_path / "data" / "ss_cli", "CLIKEY",
                    [(k, _ev()) for k in pool_keys])
    feed_src = _make_src(tmp_path / "data" / "ss_feed", "feed",
                         [(k, _ev()) for k in feed_keys])
    reg.install_sources([src, feed_src])
    monkeypatch.setattr(ke, "load_keyed_control",
                        lambda: {"domain": list(pool_keys)})
    feed = tmp_path / "feed-domains.txt"
    feed.write_text("\n".join(feed_keys) + "\n", encoding="utf-8")
    # 不点名:词干 feed-domains ≠ 源名 feed,漏认,提示行出声
    main(["--keyed-overlap", str(feed), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert res["excluded_self"] == []
    # 点名 feed:排除生效
    main(["--keyed-overlap", str(feed), "--self-source", "feed",
          "--json"])
    named = json.loads(capsys.readouterr().out)
    assert named["excluded_self"] == ["feed"]
    # 非 json:提示行可见
    main(["--keyed-overlap", str(feed)])
    out = capsys.readouterr().out
    assert "池内无与候选文件同名的源(feed-domains)" in out


def test_cli_overlap_missing_file_exit2(keyed_plane, tmp_path, capsys):
    """T23 补(P1-3):候选文件不存在 → rc 2 bad_feed,不再先扫池。"""
    _data, _pk = keyed_plane
    missing = tmp_path / "nope.txt"
    with pytest.raises(SystemExit) as ei:
        main(["--keyed-overlap", str(missing), "--json"])
    assert ei.value.code == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == \
        "bad_feed"
    with pytest.raises(SystemExit) as ei:
        main(["--keyed-overlap", str(missing)])
    assert ei.value.code == 2
    err = capsys.readouterr().err
    assert err.strip()                      # 非 json:stderr 一行,不裸栈
    assert "nope.txt" in err


def test_cli_overlap_pool_warning_line(keyed_plane, tmp_path, capsys,
                                       monkeypatch):
    """P1-3:池里有非 readable 源时,人读输出打醒目提醒行。"""
    _data, pool_keys = keyed_plane
    import ipdb._registry as reg
    ghost = SimpleNamespace(
        name="ghost", has_keys=True,
        keys_base=Path("/nonexistent-e0e1/ghost.csv.strkeys.lmdb"))
    # install_sources 整表替换:把现有带域名 / 网址 / 哈希的源连同 ghost 一起装回去
    keyed = [s for s in reg.enabled_sources()
             if getattr(s, "has_keys", False)]
    reg.install_sources(keyed + [ghost])
    monkeypatch.setattr(ke, "load_keyed_control",
                        lambda: {"domain": list(pool_keys)})
    monkeypatch.setattr(ke, "default_benign_loader", _fake_default_loader)
    feed = tmp_path / "feed.txt"
    feed.write_text("cli0.example\n", encoding="utf-8")
    main(["--keyed-overlap", str(feed), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert {st["source"]: st["status"] for st in res["pool_status"]} == \
        {"CLIKEY": "readable", "CLIOTH": "readable", "ghost": "no_index"}
    out_lines = ke.overlap_text(res)
    assert "[pool] 注意: ghost(no_index)未参与本次池子比对" in out_lines


def test_cli_worklist_json_smoke(keyed_plane, tmp_path, capsys, monkeypatch):
    """评审 P2-6:--keyed-verdict-worklist 经 main() 的接线冒烟(假源免
    真索引;main 内部 `import key_verdict_worklist as _kvw` 与这里是同一
    模块对象,monkeypatch 生效)。"""
    import ipdb._registry as reg
    import ipdb._eval.key_verdict_worklist as kvw
    cli_raw = tmp_path / "clikey.csv"       # 存在性守卫要 _path 在盘上
    cli_raw.write_text("x", encoding="utf-8")
    fake = SimpleNamespace(
        name="CLIKEY",
        has_keys=True,
        _path=cli_raw,
        query_key=lambda k: [{"source": "CLIKEY", "key": k}],
        harvest_keys=lambda: iter(()))
    reg.install_sources([fake])
    state = {"source": "CLIKEY", "epoch": 3,
             "kinds": {"domain": {f"cli{i}.example": {"accused": True}
                                  for i in range(3)}},
             "reconcile": "complete", "reconcile_note": ""}
    monkeypatch.setattr(kvw, "collect_pool", lambda sources: [state])
    monkeypatch.setitem(kvw.REFERENCE_EXTRA_FIELDS, "CLIKEY", "urlhaus_link")
    out_dir = tmp_path / "wl"
    main(["--keyed-verdict-worklist", "--batch", "2026-01", "--json",
          "--order", "CLIKEY:domain", "--out", str(out_dir)])
    res = json.loads(capsys.readouterr().out)
    assert res["source"] == "CLIKEY" and res["kind"] == "domain"
    wl = json.loads(
        (out_dir / kvw.worklist_filename("2026-01", "CLIKEY",
                                         "domain")).read_text(
            encoding="utf-8"))
    assert wl["batch"] == "2026-01--CLIKEY--domain"
    assert wl["index_epoch"] == 3 and wl["sampled"] == 3


def test_t25_defaults_flags():
    cfg = load_config([])
    assert cfg.keyed_overlap is None
    assert cfg.keyed_scorecard is False
    assert cfg.asof is None
