# backend/tests/eval/test_key_verdicts.py
"""E4a 人工核对:裁决文件只追加 / 校验拒非法 / 读数可复算(#1030 / #1403)。

验收门(任务书 brief-e4a.md):
1. 只追加(旧行一字不变、read_latest 取新);
2. 非法输入被拒且文件不变(清单外键 / 非法 verdict / 无原因的存疑 /
   空 judge;另钉「只有判恶意才能填 ctype_ok」);
3. 固定夹具读数逐字节等于手算;27/30 区间 = 90.0%, 73.5%–97.9%;
   0/30 双侧上界 11.6%;
4. 试运行批不进主读数;
5. 模块无网络调用(socket 换会炸的假件照常绿)。
"""

import json
import socket
from pathlib import Path

import pytest

from ipdb._eval import key_verdicts as kv
from ipdb._eval.__main__ import main


def _entry(key, verdict, **extra):
    e = {"key": key, "kind": "domain", "source": "threatfox",
         "batch": "2026-12|threatfox|domain", "frame": "index-accused",
         "pilot": False, "verdict": verdict, "ctype_ok": None,
         "human_ctype": "", "undetermined_reason": None, "basis": None,
         "references": [], "reference_opened": False}
    e.update(extra)
    return e


def _write_batch(tmp_path, entries):
    p = tmp_path / f"batch-{len(list(tmp_path.glob('batch-*')))}.json"
    p.write_text(json.dumps(entries, ensure_ascii=False))
    return p


# ── 门 1:只追加 ──────────────────────────────────────────────

def test_append_only_old_lines_untouched_read_latest_takes_new(tmp_path):
    out = tmp_path / "kv.jsonl"
    b1 = _write_batch(tmp_path, [_entry("a.example", "malicious",
                                        ctype_ok=True)])
    rows = kv.append(b1, judge="owner", delegated=False,
                     mandate="ADR 0017 修订 1", out_path=out)
    assert len(rows) == 1
    first = out.read_text()
    assert rows[0]["schema"] == kv.SCHEMA
    assert rows[0]["supersedes"] is None

    # 改判:同键追加 benign,旧行一字不变
    b2 = _write_batch(tmp_path, [_entry("a.example", "benign")])
    kv.append(b2, judge="owner", out_path=out)
    lines = out.read_text().splitlines()
    assert len(lines) == 2
    assert lines[0] == first.rstrip("\n")
    assert json.loads(lines[0])["verdict"] == "malicious"
    latest = kv.read_latest(out)
    assert latest["a.example"]["verdict"] == "benign"
    assert latest["a.example"]["supersedes"] == rows[0]["judged_at"]


# ── 门 2:四种非法输入被拒且文件不变 ──────────────────────────

def test_invalid_inputs_rejected_file_unchanged(tmp_path):
    out = tmp_path / "kv.jsonl"
    good = _write_batch(tmp_path, [_entry("a.example", "malicious",
                                          ctype_ok=True)])
    kv.append(good, judge="owner", out_path=out)
    before = out.read_text()

    cases = [
        (_write_batch(tmp_path, {"entries": [{"key": "a.example"}],
                                 "verdicts": [_entry("outsider.example",
                                                     "malicious")]}),
         "这条不在批次清单里"),
        (_write_batch(tmp_path, [_entry("a.example", "maybe-malicious")]),
         "verdict 必须是"),
        (_write_batch(tmp_path, [_entry("a.example", "undetermined")]),
         "存疑必须给 undetermined_reason"),
        (_write_batch(tmp_path, [_entry("a.example", "benign",
                                        ctype_ok=False)]),
         "只有判恶意才能填 ctype_ok"),
        (_write_batch(tmp_path, [_entry("a.example", "undetermined",
                                        undetermined_reason="whatever")]),
         "undetermined_reason"),
    ]
    for batch, msg in cases:
        with pytest.raises(kv.VerdictError, match=msg):
            kv.append(batch, judge="owner", out_path=out)
    # 空 judge 同样被拒,文件不变
    with pytest.raises(kv.VerdictError, match="judge 不能空"):
        kv.append(good, judge="   ", out_path=out)
    assert out.read_text() == before


def test_non_malicious_forces_null_reason_and_new_reason_value(tmp_path):
    out = tmp_path / "kv.jsonl"
    # reference_irrelevant(P2-8 订正的新值)合法
    b = _write_batch(tmp_path, [_entry("a.example", "undetermined",
                                       undetermined_reason="reference_irrelevant")])
    kv.append(b, judge="owner", out_path=out)
    row = kv.read_latest(out)["a.example"]
    assert row["undetermined_reason"] == "reference_irrelevant"
    # 判了恶意/良性后 reason 必须 null(append 缺省就是 None)
    b = _write_batch(tmp_path, [_entry("b.example", "benign",
                                       undetermined_reason=None)])
    kv.append(b, judge="owner", out_path=out)


# ── 门 3:读数逐字节等于手算 + 区间数字 ──────────────────────

def test_readout_matches_hand_computation(tmp_path):
    rows = [
        # threatfox×domain:5 条 = 3 恶意(分类对/错/没填各一)、
        # 1 良性、1 存疑(无出处)
        dict(_entry("k1.example", "malicious", ctype_ok=True),
             judged_at="2026-12-19T00:00:00+00:00"),
        dict(_entry("k2.example", "malicious", ctype_ok=False,
                    human_ctype="phishing"),
             judged_at="2026-12-19T00:00:01+00:00"),
        dict(_entry("k3.example", "malicious", ctype_ok=None),
             judged_at="2026-12-19T00:00:02+00:00"),
        dict(_entry("k4.example", "benign"),
             judged_at="2026-12-19T00:00:03+00:00"),
        dict(_entry("k5.example", "undetermined",
                    undetermined_reason="no_reference"),
             judged_at="2026-12-19T00:00:04+00:00"),
    ]
    f = tmp_path / "fixture.jsonl"
    with open(f, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(
                {"schema": kv.SCHEMA, "delegated": False, "mandate": None,
                 "judge": "owner", "supersedes": None, **r},
                ensure_ascii=False, sort_keys=True) + "\n")
    res = kv.readout(f)
    # 手算:malicious_rate_sampled.value = 3/5;已判 = 3/4 分母 <10 → 样本太少;
    # 良性 1/5;可核率 = (5-1)/5;分类对 1/2;区间 = probes/cp.py 复核到
    # 4 位小数的字面量(评审 P2-2:不再调同一函数,期望不循环)
    cell = res["cells"]["threatfox×domain"]
    assert cell == {
        "n": 5, "malicious": 3, "benign": 1, "undetermined": 1,
        "undetermined_no_reference": 1,
        "undetermined_by_reason": {
            "no_reference": 1, "link_dead": 0, "not_sure": 0,
            "unsafe_to_open": 0, "reference_irrelevant": 0},
        "malicious_rate_sampled": {
            "value": 0.6,
            "cp95": {"level": 0.95,
                     "lo": pytest.approx(0.1466, abs=5e-5),
                     "hi": pytest.approx(0.9473, abs=5e-5)},
            "note": "下界(存疑不计入恶意)",
        },
        "malicious_rate_judged": "样本太少",
        "benign_rate": {
            "value": 0.2,
            "cp95": {"level": 0.95,
                     "lo": pytest.approx(0.0051, abs=5e-5),
                     "hi": pytest.approx(0.7164, abs=5e-5)},
        },
        "verifiable_rate": 0.8,
        "ctype": {"ok": 1, "judged": 2},
    }
    assert res["pilot_cells"] == {}
    assert res["awaiting"] is None


def test_cp_reference_numbers_27_of_30_and_zero_event_0_of_30():
    # 设计稿 §1.5:27/30 = 90.0%,区间 73.5%–97.9%;0/30 双侧上界 11.6%
    value, (lo, hi) = 27 / 30, kv.clopper_pearson(27, 30)
    assert round(value * 100, 1) == 90.0
    assert round(lo * 100, 1) == 73.5
    assert round(hi * 100, 1) == 97.9
    upper = kv._zero_event_upper(0, 30)
    assert round(upper * 100, 1) == 11.6
    # 零事件上界与 clopper_pearson(0, n) 的上界同值(任务书;只印这一个;
    # 两条路径浮点尾数不同,按门精度 0.001 比对)
    assert upper == pytest.approx(kv.clopper_pearson(0, 30)[1], abs=1e-3)


def test_zero_benign_cell_prints_only_zero_event_upper(tmp_path):
    rows = [dict(_entry(f"k{i}.example", "malicious", ctype_ok=True),
                 judged_at=f"2026-12-19T00:00:{i:02d}+00:00")
            for i in range(30)]
    f = tmp_path / "z.jsonl"
    with open(f, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(
                {"schema": kv.SCHEMA, "delegated": False, "mandate": None,
                 "judge": "owner", "supersedes": None, **r},
                ensure_ascii=False, sort_keys=True) + "\n")
    cell = kv.readout(f)["cells"]["threatfox×domain"]
    assert cell["benign_rate"]["value"] == 0.0
    # 零事件双侧上界手算字面量(评审 P2-2;cp.py/二分法复核 = 0.1157)
    assert cell["benign_rate"]["zero_event_upper_95"] == pytest.approx(
        0.1157, abs=5e-5)
    assert "cp95" not in cell["benign_rate"]
    # 30/30:区间下界 88.4%(设计稿 §1.5)
    lo30 = cell["malicious_rate_sampled"]["cp95"]["lo"]
    assert round(lo30 * 100, 1) == 88.4


# ── 门 4:试运行批不进主读数 ────────────────────────────────────

def test_pilot_rows_separated_from_main_readout(tmp_path):
    entries = [
        _entry("a.example", "malicious", ctype_ok=True),
        dict(_entry("p.example", "undetermined",
                    undetermined_reason="not_sure"),
             batch="e0-pilot-20261218",
             frame="threatfox.csv 域名行里带 http(s) 参考链接的行", pilot=True),
    ]
    out = tmp_path / "kv.jsonl"
    kv.append(_write_batch(tmp_path, entries), judge="owner", out_path=out)
    res = kv.readout(out)
    # 主格只收主样本(评审 P2-1:主读数一侧也要钉——主格 n=1、不含试核行)
    assert res["cells"]["threatfox×domain"]["n"] == 1
    assert res["cells"]["threatfox×domain"]["undetermined"] == 0
    assert list(res["cells"]) == ["threatfox×domain"]
    assert list(res["pilot_cells"]) == ["threatfox×domain"]
    assert res["pilot_cells"]["threatfox×domain"]["n"] == 1
    assert res["pilot_note"] == "试运行批(不入主读数)"


def test_verdicts_cannot_override_sampling_fields(tmp_path):
    """形状 2:verdicts 里改 pilot 被清单值盖回(评审 P2-3b);空清单传
    空集,清单外键仍拒(评审 P2-3a)。"""
    out = tmp_path / "kv.jsonl"
    entry = dict(_entry("p.example", "benign"), pilot=True)
    verdict = {"key": "p.example", "verdict": "benign", "pilot": False}
    batch = tmp_path / "batch-shape2.json"
    batch.write_text(json.dumps({"entries": [entry], "verdicts": [verdict]},
                                ensure_ascii=False))
    rows = kv.append(batch, judge="owner", out_path=out)
    assert rows[0]["pilot"] is True
    # 空清单 + verdicts:空集 = 任何键都拒
    batch2 = tmp_path / "batch-empty.json"
    batch2.write_text(json.dumps({"entries": [], "verdicts": [verdict]}))
    with pytest.raises(kv.VerdictError, match="这条不在批次清单里"):
        kv.append(batch2, judge="owner", out_path=out)
    assert out.read_text().count("\n") == 1


def test_ctype_ok_must_be_bool_and_delegated_needs_mandate(tmp_path):
    out = tmp_path / "kv.jsonl"
    batch = tmp_path / "b1.json"
    batch.write_text(json.dumps([_entry("a.example", "malicious",
                                        ctype_ok="yes")]))
    with pytest.raises(kv.VerdictError, match="ctype_ok 必须是"):
        kv.append(batch, judge="owner", out_path=out)
    batch2 = tmp_path / "b2.json"
    batch2.write_text(json.dumps([_entry("a.example", "benign")]))
    with pytest.raises(kv.VerdictError, match="mandate"):
        kv.append(batch2, judge="owner", delegated=True, out_path=out)
    assert not out.exists()


def test_cli_corrupt_file_json_envelope(tmp_path, capsys):
    """裁决文件损坏 → --json 出信封不裸栈(评审 P3-6)。"""
    f = tmp_path / "bad.jsonl"
    f.write_text("{not json\n")
    with pytest.raises(SystemExit) as ei:
        main(["--keyed-verdict-readout", "--json",
              "--keyed-verdict-file", str(f)])
    assert ei.value.code == 2
    res = json.loads(capsys.readouterr().out)
    assert res["error"]["code"] == "bad_verdict_file"


# ── 门 5:文件缺/空 → 等人工核对 ──────────────────────────────

def test_missing_or_empty_file_all_cells_awaiting(tmp_path):
    # nope.jsonl 保持真缺失(文件缺一腿由 test_cli_missing_file_reports_awaiting
    # 与本条的缺失腿共同覆盖;评审 P3-4:不再先写成空文件)
    (tmp_path / "empty.jsonl").write_text("")
    for path in (tmp_path / "nope.jsonl", tmp_path / "empty.jsonl"):
        res = kv.readout(path)
        assert res["cells"] == {}
        assert res["awaiting"] == ["等人工核对"]
        # 评审 P3-5:全库等样时,全部网格格都在 awaiting_cells 里(E3 渲染要用)
        assert res["awaiting_cells"] == sorted(
            f"{s}\u00d7{k}" for s, k in kv.READOUT_GRID)


def test_real_file_pilot_cell_still_awaiting():
    # #1425 P3-5:仓里真实裁决件只有 threatfox×domain 的试运行批 10 行
    # (pilot=true,主格零样本)——该格必须在 awaiting_cells 名单里,
    # 不被同名试核格占名(旧算法 grid − cells − pilot_cells 会漏它)。
    res = kv.readout(kv.VERDICTS_FILE)
    assert res["pilot_cells"]["threatfox×domain"]["n"] == 10
    assert res["cells"].get("threatfox×domain", {"n": 0})["n"] == 0
    assert "threatfox×domain" in res["awaiting_cells"]
    # 主格有了人工核对的样本、或试运行批行数变了,本条按设计变红:改钉当时的
    # 行数,并删掉 in awaiting_cells 断言(评审 P2-1)。


def test_awaiting_cells_synthetic_pilot_not_occupying_name(tmp_path):
    """评审 P2-2:不依赖入仓件的合成回归钉——试核格不占名。

    threatfox×domain 只有试运行批行(主格零样本)→ 必须在名单;
    tweetfeed×url 有一条主样本 → 不在名单。
    """
    out = tmp_path / "kv.jsonl"
    out.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in [
        _entry("pilot.example", "malicious", pilot=True),
        _entry("main.example", "benign", source="tweetfeed", kind="url"),
    ]))
    res = kv.readout(out)
    grid = sorted(f"{s}×{k}" for s, k in kv.READOUT_GRID)
    assert res["awaiting_cells"] == sorted(set(grid) - {"tweetfeed×url"})
    assert res["cells"]["tweetfeed×url"]["n"] == 1
    assert "threatfox×domain" not in res["cells"]
    assert res["pilot_cells"]["threatfox×domain"]["n"] == 1


def test_grid_has_24_cells():
    # #1556 第二波哈希源开格:17 格 + loldrivers×3 + aprensec_malware×3
    # + certsi_hashes×1 = 24 格(键型以各源 key_types 数据形状为准)
    assert len(kv.READOUT_GRID) == 24
    for cell in (("loldrivers", "sha256"), ("loldrivers", "md5"),
                 ("loldrivers", "sha1"),
                 ("aprensec_malware", "sha256"), ("aprensec_malware", "md5"),
                 ("aprensec_malware", "sha1"),
                 ("certsi_hashes", "sha256")):
        assert cell in kv.READOUT_GRID


def test_new_hash_sources_validate_and_reject_unopened_kinds(tmp_path):
    """#1556:三张新哈希源按已开格的键型能过 _validate/append,
    未开格的键型仍 VerdictError(封闭集不放宽)。"""
    out = tmp_path / "kv.jsonl"
    for source, kind in (("loldrivers", "sha256"),
                         ("aprensec_malware", "md5"),
                         ("certsi_hashes", "sha256")):
        batch = _write_batch(tmp_path, [
            _entry(f"{source}-{kind}-a", "undetermined",
                   undetermined_reason="no_reference",
                   source=source, kind=kind)])
        rows = kv.append(batch, judge="owner", out_path=out)
        assert rows[0]["source"] == source and rows[0]["kind"] == kind
    # 未开格(成对封闭):certsi_hashes 的 md5(源只产 sha256)必须拒;
    # 旧 17 格内的跨格组合同样拒(review-1559 P2:urlhaus 只开 url,md5 不在格内)
    # 两格各成一批:append 逐条校验、首条不合法即抛,同批会让第二条从没被校验到
    # (review-1559-r2 P2)
    for cell_src, cell_kind, cell_id in (
            ("certsi_hashes", "md5", "certsi-md5-a"),
            ("urlhaus", "md5", "urlhaus-md5-a")):
        bad = _write_batch(tmp_path, [
            _entry(cell_id, "undetermined",
                   undetermined_reason="no_reference",
                   source=cell_src, kind=cell_kind)])
        with pytest.raises(kv.VerdictError, match="不在 READOUT_GRID 网格里"):
            kv.append(bad, judge="owner", out_path=out)


def test_key_verdict_source_and_kind_closed_sets(tmp_path):
    """评审 P3-5:source / kind 封闭集——取网格外的值被拒且文件不落盘。"""
    out = tmp_path / "kv.jsonl"
    batch = tmp_path / "b.json"
    batch.write_text(json.dumps(
        [_entry("a.example", "malicious", ctype_ok=True, source="nope_src")]))
    with pytest.raises(kv.VerdictError, match="source 必须取"):
        kv.append(batch, judge="owner", out_path=out)
    batch.write_text(json.dumps(
        [_entry("a.example", "malicious", ctype_ok=True, kind="nope_kind")]))
    with pytest.raises(kv.VerdictError, match="kind 必须取"):
        kv.append(batch, judge="owner", out_path=out)
    assert not out.exists()


# ── 门 6:无网络调用 ─────────────────────────────────────────

def test_module_makes_no_network_calls(tmp_path, monkeypatch):
    def _boom(*a, **k):  # 任何 socket 使用当场炸
        raise AssertionError("key_verdicts 不许有网络调用")
    monkeypatch.setattr(socket, "socket", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)
    out = tmp_path / "kv.jsonl"
    b = _write_batch(tmp_path, [
        _entry("a.example", "malicious", ctype_ok=True),
        _entry("b.example", "undetermined",
               undetermined_reason="link_dead", basis=["publisher_link"],
               references=["https://pub.example/t/1"], reference_opened=True),
    ])
    kv.append(b, judge="owner", out_path=out)
    res = kv.readout(out)
    assert res["cells"]["threatfox×domain"]["n"] == 2


# ── 命令行接线 ───────────────────────────────────────────────

def test_cli_keyed_verdict_readout_json(tmp_path, capsys):
    out = tmp_path / "kv.jsonl"
    b = _write_batch(tmp_path, [_entry("a.example", "malicious",
                                       ctype_ok=True)])
    kv.append(b, judge="owner", out_path=out)
    main(["--keyed-verdict-readout", "--json",
          "--keyed-verdict-file", str(out)])
    res = json.loads(capsys.readouterr().out)
    assert res["schema"] == "keyed-verdict/1"
    assert res["cells"]["threatfox×domain"]["n"] == 1


def test_cli_missing_file_reports_awaiting(tmp_path, capsys):
    main(["--keyed-verdict-readout", "--json",
          "--keyed-verdict-file", str(tmp_path / "nope.jsonl")])
    res = json.loads(capsys.readouterr().out)
    assert res["awaiting"] == ["等人工核对"]


# ── #1440:清单键名 items / index_reconcile / 不完整批单列 ──

def test_load_batch_accepts_items_key(tmp_path):
    """E4b 清单条目列表叫 items(build_worklist),追加入口两个键名
    都认(#1440),核对人拿命令产出的清单不用手工改键名。"""
    entries = [_entry("a.example", "malicious", ctype_ok=True)]
    p = tmp_path / "worklist.json"
    p.write_text(json.dumps({"schema": "key-verdict-worklist/1",
                             "reconcile": "complete",
                             "items": entries}, ensure_ascii=False))
    out = tmp_path / "kv.jsonl"
    rows = kv.append(p, judge="owner", out_path=out)
    assert rows[0]["key"] == "a.example"
    assert rows[0]["index_reconcile"] == "complete"


def test_load_batch_both_keys_rejected(tmp_path):
    entries = [_entry("a.example", "malicious", ctype_ok=True)]
    p = tmp_path / "both.json"
    p.write_text(json.dumps({"entries": entries, "items": entries},
                            ensure_ascii=False))
    out = tmp_path / "kv.jsonl"
    with pytest.raises(kv.VerdictError):
        kv.append(p, judge="owner", out_path=out)
    # append 本来就不写批次文件,空转断言改钉裁决文件没落地(#1442 回修 P3-2)
    assert not out.exists()


def test_index_reconcile_from_worklist_header_and_none_for_array(tmp_path):
    """头部 reconcile 以 index_reconcile 落进裁决行;形状 1 纯数组
    (E0 试运行批这类不来自清单的批次)没有头部,写 None(#1440)。"""
    out = tmp_path / "kv.jsonl"
    inc = [_entry("i.example", "benign")]
    p = tmp_path / "inc.json"
    p.write_text(json.dumps({"reconcile": "incomplete",
                             "items": inc}, ensure_ascii=False))
    rows = kv.append(p, judge="owner", out_path=out)
    assert rows[0]["index_reconcile"] == "incomplete"
    # 形状 1:纯数组 → None
    b1 = _write_batch(tmp_path, [_entry("a.example", "malicious",
                                        ctype_ok=True)])
    rows1 = kv.append(b1, judge="owner", out_path=out)
    assert rows1[0]["index_reconcile"] is None


def test_verdicts_index_reconcile_cannot_override_header(tmp_path):
    """#1442 回修 P2-2:头部有 reconcile 时无条件以头部为准,verdicts
    自带的 index_reconcile 不许压过(头部 incomplete、verdicts 写
    complete → 落行 incomplete)。"""
    out = tmp_path / "kv.jsonl"
    e = _entry("i.example", "benign")
    e["index_reconcile"] = "complete"      # verdicts 侧硬塞,必须被盖回
    p = tmp_path / "inc.json"
    p.write_text(json.dumps({"reconcile": "incomplete",
                             "items": [e]}, ensure_ascii=False))
    rows = kv.append(p, judge="owner", out_path=out)
    assert rows[0]["index_reconcile"] == "incomplete"


def test_readout_default_complete_rows_counted(tmp_path):
    """#1442 回修 P2-3:index_reconcile 为 None 的非试核行(形状 1
    纯数组)按完整计,但读数件给顶层计数、人读输出印一句,不无声混入。"""
    out = tmp_path / "kv.jsonl"
    kv.append(_write_batch(tmp_path, [
        _entry("a.example", "malicious", ctype_ok=True)]),
        judge="owner", out_path=out)
    res = kv.readout(out)
    assert res["default_complete_rows"] == 1
    assert "其中 1 行无对账状态,按完整计" in kv.readout_text(res)


def test_readout_splits_incomplete_batch_out_of_cells(tmp_path):
    """对账不完整批次的样本单列 incomplete_cells、不进主格
    (设计稿 §3.1:照常出数但不进任何对照表,#1440);证据不灭失。"""
    out = tmp_path / "kv.jsonl"
    p = tmp_path / "inc.json"
    p.write_text(json.dumps(
        {"reconcile": "incomplete",
         "items": [_entry("i1.example", "malicious", ctype_ok=True),
                   _entry("i2.example", "benign")]}, ensure_ascii=False))
    kv.append(p, judge="owner", out_path=out)
    kv.append(_write_batch(tmp_path, [
        _entry("a.example", "malicious", ctype_ok=True)]),
        judge="owner", out_path=out)
    res = kv.readout(out)
    assert res["cells"]["threatfox×domain"]["n"] == 1
    inc_cell = res["incomplete_cells"]["threatfox×domain"]
    assert inc_cell["n"] == 2
    assert res["incomplete_note"] == ("对账不完整批次的样本"
                                      "(设计稿 §3.1:不进对照表)")
    # 只剩不完整批样本的格不算「等人工核对」(样本在,只是不进对照表)
    assert "threatfox×domain" not in res["awaiting_cells"]
    # 人读输出也单列
    text = kv.readout_text(res)
    assert "[对账不完整批(不进对照表)] threatfox×domain: n=2" in text
