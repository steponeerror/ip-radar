import logging
import os
import time
from pathlib import Path

from ipdb._sources.ciarm import CiarmSource

ENV_SWITCH = "IP_RADAR_INFRA_NOISE_FILTER"



def test_ciarm_record_is_evidence_shaped(tmp_path: Path):
    f = tmp_path / "ciarm_badguys.txt"
    f.write_text("# header comment\n5.6.7.8\n1.2.3.4\n\n")
    s = CiarmSource(data_dir=tmp_path)
    s.rebuild()
    rec = s.query("5.6.7.8")[0]
    assert rec["classification_type"] == "blacklist"
    assert rec["verdict"] == "malicious"
    assert "native_type" not in (rec.get("extra") or {})
    assert s.query("9.9.9.9") == {}   # miss → empty dict


def test_infra_rows_excluded_at_load_and_restore(tmp_path, caplog, monkeypatch):
    """#641(2026-11-29):infra_noise_filter 翻开后,curated 单址
    (114.114.114.114,ADR 0008 形)在载入面被排并留痕;环路非 curated
    单址照常保留(宁少算:只排对 curated 单址的精确指控);关开关重建
    即原样回算复原。写法照 test_honeypot_fyi.py 同名用例。"""
    f = tmp_path / "ciarm_badguys.txt"
    f.write_text("5.6.7.8\n1.2.3.4\n114.114.114.114\n127.0.0.1\n")
    s = CiarmSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._infra_filter"):
        assert s.rebuild() == 3              # 114.114.114.114 被排
    assert not s.query("114.114.114.114")
    assert s.query("127.0.0.1")              # 环路非 curated → 保留
    log = [r for r in caplog.records
           if "infra noise filter" in r.getMessage()]
    assert len(log) == 1
    msg = log[0].getMessage()
    assert "ciarm" in msg and "excluded 1" in msg
    assert "114.114.114.114/32" in msg       # 被排条目明文留痕
    # 关开关重建 = 原样回算复原(mtime 后移防族级增量跳过,同款判例)
    monkeypatch.setenv(ENV_SWITCH, "0")
    fut = time.time() + 10
    os.utime(f, (fut, fut))
    assert s.rebuild() == 4
    assert s.query("114.114.114.114")


def test_source_declarations_pinned():
    """#641 档案面钉在真源类上(provenance_tier 显式写出基类默认值;
    infra_noise_filter 2026-11-29 翻开;非聚合器:无 derived、无 republishes)。"""
    assert CiarmSource.name == "ciarm"
    assert CiarmSource.category == "threat"
    assert CiarmSource.classification_type == "blacklist"
    assert CiarmSource.verdict == "malicious"
    assert CiarmSource.reliability == 0.60
    assert CiarmSource.provenance_tier == "B"   # 社区传感器名单
    assert CiarmSource.infra_noise_filter is True
    assert CiarmSource.stale_days == 1
    assert CiarmSource.url == "https://cinsscore.com/list/ci-badguys.txt"
    assert not getattr(CiarmSource, "derived", False)
    assert CiarmSource.republishes == ()
