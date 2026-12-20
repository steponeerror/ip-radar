# backend/tests/eval/test_e0_key_verdicts_conversion.py
"""E0 试运行批 10 条的样本件→key-verdict/1 转换与入仓(#1423)。

夹具 `fixtures/e0_sample_key_verdicts.jsonl` 与文档仓原始裁决件
`docs/reports/2026-12-18-678-eval-e0/key_verdicts.e0-sample.jsonl`
md5 一致(537010b5a130f4ad4b88d5c9248a7ea7,逐字节拷贝);表驱动的
期望映射逐行核对(同表贴在文档仓工作日志 work-log-e0-rows.md)。

验收:
- 转换脚本 map_row 对样本件 10 行的映射逐字段等于表;
- append 后 read_latest 10 条,读数归试核格、主读数格为空;
- 入仓文件 backend/ipdb/_eval/key_verdicts.jsonl #1531 起为 30 行(E0 10 + #1531 批 20)、全 pilot(E0 逐字段比对只对 E0 十键);
- 对不上枚举的行(map_row)报错退出,不硬塞。
"""

import hashlib
import json
import sys
from pathlib import Path

import pytest

from ipdb._eval import key_verdicts as kv

# backend/scripts 不在 pytest 的 sys.path(test_eval_keyset_reader.py 先例)
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from convert_e0_key_verdicts import map_row  # noqa: E402

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "e0_sample_key_verdicts.jsonl"

# 逐行期望映射(原字段 → 新字段;来源 = 样本件原文,人工核对)
EXPECTED = {
    # key: (中文 verdict, verdict 枚举, undetermined_reason, references 条数, reference_opened)
    "mobileokgroup.site": ("存疑", "undetermined", "link_dead", 1, False),
    "fr249dkbg170425xdi.cfd": ("存疑", "undetermined", "link_dead", 1, False),
    "data.cakhiaap.cc": ("恶意", "malicious", None, 1, True),
    "eset.cn.com": ("恶意", "malicious", None, 1, True),
    "88i.jp.net": ("存疑", "undetermined", "link_dead", 1, False),
    "77bet.africa": ("存疑", "undetermined", "link_dead", 1, False),  # 「同上」承上一行
    "datapass8636.top": ("存疑", "undetermined", "link_dead", 1, False),  # 「同上」
    "fundingfactors.com": ("恶意", "malicious", None, 1, True),
    "meet-google776846673678.pages.dev": ("恶意", "malicious", None, 1, False),
    "api.videodriverzone.cloud": ("存疑", "undetermined", "reference_irrelevant", 1, True),
}

# basis 期望(评审 #1424 P2-2,主会话按 Q18/Q33 裁):第 9 行依据是
# own lookup(urlscan 搜索 API),原件参考链接无证据;其余行依据就是
# 出处链接本身(只是打不开),basis 保持 None。
EXPECTED_BASIS = dict.fromkeys(EXPECTED, None)
EXPECTED_BASIS["meet-google776846673678.pages.dev"] = ["own_lookup"]


def _raw_rows():
    return [json.loads(l) for l in FIXTURE.read_text(encoding="utf-8").splitlines()
            if l.strip()]


def test_sample_fixture_ten_rows_md5_documented():
    assert len(_raw_rows()) == 10
    # 逐字节拷贝的直证(评审 #1424 P3-2):与文档仓原始裁决件同 md5
    assert hashlib.md5(FIXTURE.read_bytes()).hexdigest() == \
        "537010b5a130f4ad4b88d5c9248a7ea7"


def test_map_row_matches_table_row_by_row():
    raws = _raw_rows()
    prev = None
    for raw in raws:
        row = map_row(raw, prev=prev)
        zh, verdict, reason, n_ref, opened = EXPECTED[raw["key"]]
        assert row["verdict"] == verdict, raw["key"]
        assert row["kind"] == raw["key_type"] == "domain"
        assert row["source"] == raw["source"] == "threatfox"
        assert row["batch"] == raw["sampling_batch"] == "e0-20261218-seed20261218"
        assert row["frame"] is None          # 样本件没有 frame,不编
        assert row["pilot"] is True
        assert row["ctype_ok"] is None                       # 不编
        assert row["basis"] == EXPECTED_BASIS[raw["key"]]
        assert row["undetermined_reason"] == reason, raw["key"]
        assert row["verdict"] != "malicious" or row["undetermined_reason"] is None
        assert row["references"] == [raw["evidence_link"]]
        assert len(row["references"]) == n_ref
        assert row["reference_opened"] is opened
        prev = row


def _convert_rows(pilot=True):
    rows = []
    for raw in _raw_rows():
        rows.append(map_row(raw, pilot=pilot, prev=rows[-1] if rows else None))
    return rows


def test_map_row_same_as_prev_inherits_reason():
    # 「同上」行继承上一行归类;上一行没归类则拒
    base = {"key": "a.example", "key_type": "domain", "source": "threatfox",
            "verdict": "存疑", "verdict_reason": "平台反爬打不开",
            "sampling_batch": "b", "evidence_link": "https://e/x",
            "reference_link_opened": False}
    same = {"key": "b.example", "key_type": "domain", "source": "threatfox",
            "verdict": "存疑", "verdict_reason": "同上"}
    row = map_row(same, prev=map_row(base))
    assert row["undetermined_reason"] == "link_dead"
    with pytest.raises(ValueError, match="对不上"):
        map_row(same, prev=None)


def test_map_row_refuses_unmappable():
    with pytest.raises(ValueError, match="无法映射"):
        map_row({"key": "k", "key_type": "domain", "source": "threatfox",
                 "verdict": "查无实据"})
    with pytest.raises(ValueError, match="不硬塞"):
        map_row({"key": "k", "key_type": "domain", "source": "threatfox",
                 "verdict": "存疑", "verdict_reason": "核对人出门钓鱼了"})
    with pytest.raises(ValueError, match="封闭集"):
        map_row({"key": "k", "key_type": "ip", "source": "threatfox",
                 "verdict": "存疑", "verdict_reason": "打不开"})


def test_map_row_non_http_link_yields_empty_references():
    row = map_row({"key": "k", "key_type": "domain", "source": "threatfox",
                   "verdict": "恶意", "evidence_link": "ftp://nope",
                   "reference_link_opened": True})
    assert row["references"] == []
    assert row["reference_opened"] is True


def test_append_pilot_batch_readout_separated(tmp_path):
    batch = tmp_path / "e0.json"
    batch.write_text(json.dumps(_convert_rows(), ensure_ascii=False))
    out = tmp_path / "kv.jsonl"
    rows = kv.append(batch, judge="代理 arch-explorer", delegated=True,
                     mandate="E0 试运行批(#1423)", out_path=out)
    assert len(rows) == 10
    latest = kv.read_latest(out)
    assert len(latest) == 10
    assert all(r["pilot"] is True and r["schema"] == kv.SCHEMA for r in latest.values())
    res = kv.readout(out)
    assert res["cells"] == {}                      # 主读数格不变
    assert list(res["pilot_cells"]) == ["threatfox×domain"]
    cell = res["pilot_cells"]["threatfox×domain"]
    assert cell["n"] == 10
    assert cell["malicious"] == 4 and cell["undetermined"] == 6
    assert cell["undetermined_by_reason"]["link_dead"] == 5
    assert cell["undetermined_by_reason"]["reference_irrelevant"] == 1
    assert res["pilot_note"] == "试运行批(不入主读数)"


def test_committed_verdicts_file_has_exactly_the_ten_e0_rows():
    rows = [json.loads(l) for l in
            kv.VERDICTS_FILE.read_text(encoding="utf-8").splitlines() if l.strip()]
    # #1531 起新哈希源试运行批入仓(批号 1531-backfill-20261220,20 行);
    # 本钉保住的是 E0 批不被后续批次污染:10 行 E0 + 20 行 #1531,总数 30。
    assert len(rows) == 30
    e0 = [r for r in rows if r["batch"] == "e0-20261218-seed20261218"]
    assert len(e0) == 10
    assert len([r for r in rows if r["batch"] == "1531-backfill-20261220"]) == 20
    latest = kv.read_latest()
    assert set(latest) == set(EXPECTED) | {
        r["key"] for r in rows if r["batch"] == "1531-backfill-20261220"}
    res = kv.readout()
    assert res["cells"] == {}
    assert res["pilot_cells"]["threatfox×domain"]["n"] == 10
    # #1531:新哈希源两格也只在试运行批面出现
    assert res["pilot_cells"]["aprensec_malware×sha256"]["n"] == 10
    assert res["pilot_cells"]["loldrivers×sha256"]["n"] == 10
    for r in e0:
        assert r["schema"] == kv.SCHEMA
        assert r["pilot"] is True
        assert r["supersedes"] is None
        assert r["delegated"] is True
        assert r["judge"] == "代理 arch-explorer"
    for r in rows:
        if r["batch"] != "e0-20261218-seed20261218":
            assert r["schema"] == kv.SCHEMA
            assert r["pilot"] is True
            assert r["supersedes"] is None
            assert r["delegated"] is True
            assert r["judge"] == "代理 impl"
            assert r["mandate"] == "#1531"
    # 入仓行与转换结果逐字段比对(评审 #1424 P2-1):按 schema 的人填/
    # 抽样字段全集,read_latest() 每行 == _convert_rows() 同键行
    converted = {r["key"]: r for r in _convert_rows()}
    for key in EXPECTED:  # #1531 起:逐字段比对只对 E0 批的 10 键
        row = latest[key]
        for f in (*kv._SAMPLING_FIELDS, *kv._HUMAN_FIELDS):
            assert row.get(f) == converted[key].get(f), (key, f)
