"""Source.member_networks() harvest 车道接线钉子(#1671,#1506 T3,
design-1506.md §5.2)。

口径:``Source.rebuild`` 的 ``_harvest_checked()`` 结果同时供
``member_networks()`` 使用(同一生成器,不抄第二份)——成员序列(去重、
首现序)必须与 rebuild 实际提交的 records 键逐条相等;harvest 车道的
摘要日志在采样/eval 面(quiet_harvest_logs 激活)静音,#1671。
"""

import logging
from collections import Counter
from pathlib import Path

import pytest

from ipdb._classification import unmapped_summary
from ipdb._evidence import Evidence
from ipdb._source_base import Source
from ipdb._sources import _lmdb as _lmdb_mod


class _HarvestSrc(Source):
    name = "mn-harvest-fixture"
    fields = ("is_malicious",)
    stale_days = 7
    reliability = 0.6

    def harvest(self):
        ev = {"classification_type": "blacklist", "verdict": "malicious"}
        yield "10.0.0.0/24", Evidence(**ev)
        yield "10.0.0.0/24", Evidence(**ev, first_seen="2026-09-01T00:00:00")
        yield "203.0.113.9", Evidence(**ev)          # /32 单址
        yield "198.51.100.0/24", Evidence(**ev)
        yield "223.5.5.5", Evidence(**ev)            # curated 噪声闸命中(#1670 勘误同款)


class _HarvestSingleSrc(_HarvestSrc):
    name = "mn-harvest-single-fixture"
    single_evidence = True


def _spy_commit(monkeypatch) -> list:
    """拦截 commit_dual_family,截获 records 流(test_member_networks.py
    #1670 同款 spy;不建 staging、不写盘)。"""
    captured: list = []

    def _spy(source, records, cov4=0, cov6=0, progress=None, raw_sig0=None,
             **_kw):
        # harvest 车道传 factory callable(非序列),先调再截(#1671)
        stream = records() if callable(records) else records
        captured.extend((net, list(ev)) for net, ev in stream)
        return len(captured)

    monkeypatch.setattr(_lmdb_mod, "commit_dual_family", _spy)
    return captured


def _make(src_cls, tmp_path: Path):
    path = tmp_path / f"{src_cls.name}.dat"
    path.write_text("placeholder\n")
    src = src_cls(data_dir=tmp_path)
    src._path = path
    return src


@pytest.mark.parametrize("src_cls", [_HarvestSrc, _HarvestSingleSrc])
def test_harvest_member_networks_matches_rebuild_records(
        tmp_path: Path, monkeypatch, src_cls):
    captured = _spy_commit(monkeypatch)
    src = _make(src_cls, tmp_path)
    src.rebuild()
    committed = [net for net, _ev in captured]
    # 成员集合 == 提交键集合(噪声闸命中的 223.5.5.5 两侧都不在);
    # 序列等价只对 acc 车道成立(single_evidence 车道逐条流式、重复
    # CIDR 幂等覆写,提交序列天然含重复,见 insert_network 契约注释)
    assert sorted(set(src.member_networks())) == sorted(set(committed))
    if not src.single_evidence:
        assert list(src.member_networks()) == committed


def test_harvest_member_networks_dedupes_multi_evidence(tmp_path: Path,
                                                        monkeypatch):
    _spy_commit(monkeypatch)
    src = _make(_HarvestSrc, tmp_path)
    src.rebuild()
    members = list(src.member_networks())
    # 同 CIDR 多证据只算一个成员(与 acc 键口径一致)
    assert members.count("10.0.0.0/24") == 1
    assert "223.5.5.5" not in members


def test_quiet_harvest_logs_flag_scopes(tmp_path: Path):
    from ipdb._source_base import harvest_quiet, quiet_harvest_logs
    assert harvest_quiet() is False
    with quiet_harvest_logs():
        assert harvest_quiet() is True
    assert harvest_quiet() is False


def test_quiet_harvest_logs_mutes_unmapped_summary(caplog):
    logger = logging.getLogger("ipdb.tests.mn-harvest-quiet")
    unknown = Counter({"#junk": 3})
    with caplog.at_level(logging.INFO, logger="ipdb.tests.mn-harvest-quiet"):
        unmapped_summary(unknown, logger=logger, label="mn",
                         hits="tag", item="hashtag")
        assert any(r.levelno == logging.WARNING for r in caplog.records)
        caplog.clear()
        from ipdb._source_base import quiet_harvest_logs
        with quiet_harvest_logs():
            unmapped_summary(unknown, logger=logger, label="mn",
                             hits="tag", item="hashtag")
        assert not any(r.levelno >= logging.INFO for r in caplog.records)


def test_harvest_member_networks_missing_data_file_raises_os_error(
        tmp_path: Path, monkeypatch):
    """缺数据文件:rebuild 返 0(rebuild 缺数据护栏 self._path.exists(),
    #1671 门实发:镜像缺 netapi / offensive_agency 数据文件);
    member_networks() 按统一缺件契约抛 FileNotFoundError(review-1758
    P2-4:#1674 T6 PR-B 抛 OSError 收窄为 FileNotFoundError 子类 ——
    「缺原始件」与「目录源未接解析器(IsADirectoryError)」靠类型分得开;
    pytest.raises(OSError) 仍成立)。"""
    captured = _spy_commit(monkeypatch)
    src = _make(_HarvestSrc, tmp_path)
    src._path.unlink()   # 数据文件缺席
    assert src.rebuild() == 0
    assert captured == []
    with pytest.raises(FileNotFoundError):
        list(src.member_networks())


def test_real_source_trailing_info_muted_by_quiet_gate(tmp_path: Path, caplog):
    """真源尾部 INFO 走静音闸:voipbl(真源类,#1671 接线的 9 源同形)
    文件里混一行非全球单播网段 → harvest 尾部发「dropped N non-global」
    INFO;闸关(重建现状)发一条,闸开(采样面)零条。"""
    import ipdb._sources.voipbl as voipbl_mod
    from ipdb._source_base import quiet_harvest_logs

    src = voipbl_mod.VoipblSource(data_dir=tmp_path)
    src._path = tmp_path / "voipbl.txt"
    src._path.write_text("1.2.3.0/24\n100.64.1.0/24\n", encoding="utf-8")
    with caplog.at_level(logging.INFO, logger=voipbl_mod.logger.name):
        assert len(list(src.member_networks())) == 1
        assert any("dropped 1 non-global" in r.getMessage()
                   for r in caplog.records)
        caplog.clear()
        with quiet_harvest_logs():
            assert len(list(src.member_networks())) == 1
        assert not any(r.levelno >= logging.INFO for r in caplog.records)


def test_infra_noise_flush_muted_on_sampling_face(tmp_path, monkeypatch,
                                                  caplog):
    """gate.flush() 的「infra noise filter … excluded」INFO 在静音上下文
    跳过(记账不动);闸关照发(#1671 review-1723 采样面逐遍刷屏)。"""
    from ipdb._classification import quiet_harvest_logs
    from ipdb._sources._rebuild_tail import InfraNoiseGate

    gate = InfraNoiseGate("mn-fixture", True)
    net = __import__("ipaddress").ip_network("223.5.5.5/32")
    assert gate.blocks(net) is True
    logger = logging.getLogger("ipdb._sources._infra_filter")
    with caplog.at_level(logging.INFO, logger=logger.name):
        gate.flush()
        assert any("infra noise filter" in r.getMessage()
                   for r in caplog.records)
        caplog.clear()
        with quiet_harvest_logs():
            gate2 = InfraNoiseGate("mn-fixture", True)
            gate2.blocks(net)
            gate2.flush()   # 记账仍在(excluded 列表),只静音日志
        assert gate2.excluded == [str(net)]
        assert not any("infra noise filter" in r.getMessage()
                       for r in caplog.records)
