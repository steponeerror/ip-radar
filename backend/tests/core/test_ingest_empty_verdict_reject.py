# backend/tests/core/test_ingest_empty_verdict_reject.py
"""#515:观测入口拒绝「带 classification_type + 空裁决」的记录。

弃权拼写 verdict=""(R17A-1)今天只出现在不带分类类型的源上
(rir_delegated / cloud_ranges / infra_services 家族),永不进观测;若
将来有源「带类型 + 空裁决」,组判定会落到 _merge._assess_classification
的 sorted()[0] 兜底(集合序歧义,顶层判定可能是空串)。_registry.ingest
在观测入口拒收这种记录并记 WARNING(每源每进程一次,照 _scan 旁表
plens 的「查集合再副作用」去重写法);本文件钉:不进组、不参与判定、
告警只一条。拆掉入口拒收(改回无条件 append)即红。
"""
import logging
from pathlib import Path

import pytest

from ipdb._sources._base import CsvSource


class _TypeButNoVerdict(CsvSource):
    """带 classification_type、逐行 verdict=""(弃权拼写)的假源。"""
    name = "typebutnoverdict"
    filename = "typebutnoverdict.csv"
    fields = ("marker",)
    classification_type = "c2-server"
    verdict = "malicious"          # 类属性兑底;逐行覆盖才造得出空裁决
    stale_days = 1
    reliability = 0.7

    def parse_row(self, row):
        return {"_ip": row[0], "classification_type": "c2-server",
                "verdict": "",         # 带类型 + 空裁决 = #515 拒收形状
                "reliability": 0.7}


class _Healthy(CsvSource):
    """同地址正常指控的对照源(判定结果必须与只有它时一致)。"""
    name = "healthyverdict"
    filename = "healthyverdict.csv"
    fields = ("marker",)
    classification_type = "c2-server"
    verdict = "malicious"
    stale_days = 1
    reliability = 0.7

    def parse_row(self, row):
        return {"_ip": row[0], "classification_type": "c2-server",
                "verdict": "malicious", "reliability": 0.7}


# 告警去重旁表是模块级(每源每进程一次):逐用例换空,判数才独立
@pytest.fixture(autouse=True)
def _fresh_verdictless_warned(monkeypatch):
    import ipdb._registry as R
    monkeypatch.setattr(R, "_verdictless_warned", set())


# 6.6.6.6 = 非 curated 公网地址(#531 载入期 infra 过滤不挡;同
# test_lossless_roundtrip 判例,不用保留地址——lookup 会短路)
def _install(tmp_path: Path, source_cls, rows: str):
    f = tmp_path / source_cls.filename
    f.write_text(rows)
    s = source_cls(data_dir=tmp_path)
    s.rebuild()
    import ipdb._registry as R
    R.install_sources([s])
    R.set_disabled(set())
    return R


def test_typed_empty_verdict_record_never_enters_group(tmp_path, caplog):
    """两条「带类型 + 空裁决」记录都不进组;WARNING 每源每进程恰好一条。"""
    R = _install(tmp_path, _TypeButNoVerdict, "6.6.6.6,x\n6.6.6.6,y\n")
    with caplog.at_level(logging.WARNING, logger="ipdb._registry"):
        lr = R.lookup("6.6.6.6")
    assert lr.classifications == {}, (
        "带类型 + 空裁决的记录进了分类组(#515 观测入口拒收被拆?)")
    warns = [r for r in caplog.records
             if r.levelno == logging.WARNING and "empty verdict" in r.getMessage()]
    assert len(warns) == 1, (
        f"期望每源每进程一条 WARNING,实得 {len(warns)}(去重旁表失效?)")


def test_typed_empty_verdict_record_does_not_participate(tmp_path):
    """同地址上有健康指控源时,判定与只有健康源时逐值一致;空裁决记录
    不出现在组 sources / details 里(不参与判定,#515)。"""
    R = _install(tmp_path, _TypeButNoVerdict, "6.6.6.6,x\n")
    f = tmp_path / _Healthy.filename
    f.write_text("6.6.6.6,x\n")
    healthy = _Healthy(data_dir=tmp_path)
    healthy.rebuild()
    R.install_sources([healthy])

    lr = R.lookup("6.6.6.6")
    ca = lr.classifications.get("c2-server")
    assert ca is not None, "健康源指控丢了(与 #515 无关的回归)"
    assert ca.verdict == "malicious"
    assert ca.confidence == 70          # 单源 r=0.70,与 _assess 单源判例同式
    assert [a.source for a in ca.sources] == ["healthyverdict"]
    assert all(d["source"] != "typebutnoverdict" for d in ca.details), (
        "空裁决记录出现在组明细里(入口拒收只挡了观测,没挡明细?)")
