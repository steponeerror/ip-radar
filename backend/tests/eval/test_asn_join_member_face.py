"""ASN join 源的成员面 = 具名空面(#1974,#1674 T6 翻缺省挡路项)。

caida_asorg / insightflare_asn_blocklist / vps_providers 是「无 IP 成员面
的 ASN join 源」(#1672 审计「未对齐」三例;audit-1674-flip §S1:持久层
分别是内存 dict / 内存 set / 代码内表,无 LMDB 无成员网段,只经查询期
join 钩子供数)——rebuild 没有任何入库网段可枚举,接 member_networks()
无从谈起,判「具名空面」。基类 Source.member_networks 走 harvest 车道,
而这三源的 harvest 未覆写 → 原始件在场时抛 NotImplementedError(vps_
providers 表即代码、文件永不在场时是 FileNotFoundError,同收)。

消费方防护(sample_source_ips / keysets._source_ips 把 NotImplementedError
与 AttributeError 收进具名空面)是本票主修;本文件钉三件事:
- 两个消费方:源抛 NotImplementedError / AttributeError → 空面 + 带源名
  的日志行,不崩(修前证红:异常穿透到调用方);
- 三源真类各一条:原始件在场也只得具名空面(空 + 日志),不崩;
- 名册级:覆写 rebuild 的自写子类全集里,「member_networks 与 harvest
  双双沿用基类」的类闭集恰为这三个,没有第四个漏网的。
"""
import logging
from pathlib import Path

import pytest

from ipdb._eval.corpus import (
    member_probe_ips,
    sample_source_ips,
    sample_source_ips_with_stats,
)
from ipdb._eval.keysets import _source_ips
from ipdb._sources.caida_asorg import CaidaAsorgSource
from ipdb._sources.insightflare_asn_blocklist import (
    InsightflareAsnBlocklistSource,
)
from ipdb._sources.vps_providers import VpsProvidersSource


class _RaiseNotImpl:
    name = "raise-notimpl"
    _path = None

    def member_networks(self):
        raise NotImplementedError(
            "raise-notimpl: no IP member face (ASN join source)")


class _RaiseAttr:
    name = "raise-attr"
    _path = None

    def member_networks(self):
        raise AttributeError("raise-attr: bare stub without member_networks")


def test_sample_source_ips_named_empty_on_notimplemented(caplog):
    """消费方 1(sample_source_ips,#1974):源抛 NotImplementedError /
    AttributeError → 具名空面 + 带源名日志,不崩。修前证红:异常
    穿透(只捕 OSError 的旧捕获面)。"""
    with caplog.at_level(logging.WARNING, logger="ipdb._eval.corpus"):
        assert sample_source_ips(_RaiseNotImpl(), n=10) == []
        with pytest.raises(NotImplementedError):
            member_probe_ips(_RaiseNotImpl())   # 探测口契约仍抛,消费方接
    assert any("raise-notimpl" in r.message for r in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="ipdb._eval.corpus"):
        ips, stats = sample_source_ips_with_stats(_RaiseAttr(), n=10)
    assert ips == []
    assert stats["face_error"] == 1                      # 与 OSError 同口径留痕
    assert any("raise-attr" in r.message for r in caplog.records)


def test_keysets_source_ips_named_empty_on_notimplemented(caplog):
    """消费方 2(keysets._source_ips,#1974):同款收进具名空面,错误经
    errors 列表带出去(keyset_errors / gate 拒跑可见),不崩。修前证红:
    NotImplementedError 穿透。"""
    with caplog.at_level(logging.WARNING, logger="ipdb._eval.keysets"):
        assert _source_ips(_RaiseNotImpl()) == []
        errs: list[str] = []
        assert _source_ips(_RaiseAttr(), errors=errs) == []
    assert any("raise-notimpl" in r.message for r in caplog.records)
    assert errs and "AttributeError" in errs[0] and "raise-attr" in errs[0]


# ── 三源真类各一条:原始件在场 = NotImplementedError 路径(表即代码的
#    vps_providers 造一个占位文件;基类 _path.exists() 过了才走到
#    未覆写的 harvest,这正是翻缺省后哨兵/键集腿会撞的形状)──

def _make_raw(tmp_path: Path, cls):
    p = tmp_path / cls.filename
    p.write_text("x\n", encoding="utf-8")   # 内容不经解析:harvest 未覆写
    return cls(tmp_path)


@pytest.mark.parametrize("cls", [CaidaAsorgSource,
                                 InsightflareAsnBlocklistSource,
                                 VpsProvidersSource])
def test_asn_join_sources_named_empty_face(tmp_path, caplog, cls):
    """三源(#1974):无 IP 成员面 → 具名空面,消费方不崩;探测口契约
    仍抛 NotImplementedError(face-compare SKIP 口径不变)。"""
    src = _make_raw(tmp_path, cls)
    assert src._path.exists()
    with caplog.at_level(logging.WARNING, logger="ipdb._eval.corpus"):
        assert sample_source_ips(src, n=10) == []
    assert any(src.name in r.message for r in caplog.records)
    with pytest.raises(NotImplementedError):
        member_probe_ips(src)
    errs: list[str] = []
    assert _source_ips(src, errors=errs) == []
    assert errs and "NotImplementedError" in errs[0]
