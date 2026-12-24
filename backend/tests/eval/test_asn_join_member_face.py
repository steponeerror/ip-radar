"""ASN join 源的成员面 = 具名空面(#1974 补修:缺省自 #1674 T6 最后
一步(2026-12-21 已合入)起已是解析器面,两个消费方对这三源今天就会崩)。

caida_asorg / insightflare_asn_blocklist / vps_providers 是「无 IP 成员面
的 ASN join 源」(#1672 审计「未对齐」三例;audit-1674-flip §S1:持久层
分别是内存 dict / 内存 set / 代码内表,无 LMDB 无成员网段,只经查询期
join 钩子供数)——rebuild 没有任何入库网段可枚举,接 member_networks()
无从谈起,判「具名空面」。基类 Source.member_networks 走 harvest 车道,
而这三源的 harvest 未覆写 → 原始件在场时抛 NotImplementedError(vps_
providers 表即代码、文件永不在场时是 FileNotFoundError,同收)。

消费方防护(sample_source_ips / keysets._source_ips 把 NotImplementedError
与 OSError 同收具名空面;裸桩无 member_networks 方法由前置 callable 判
拦下,真 member_networks 内部的 AttributeError 是 bug 透传)是本票主修;
本文件钉四件事:
- 两个消费方:源抛 NotImplementedError → 空面 + 带源名的日志行,不崩
  (修前证红:异常穿透到调用方);裸桩 → 空面留痕;
- 三源真类各一条:原始件在场也只得具名空面(空 + 日志),不崩;
- 名册级:覆写 rebuild 的自写子类全集里,「member_networks 与 harvest
  双双沿用基类」的类闭集恰为这三个,没有第四个漏网的;
- 捕获集常量:corpus / keysets / face_compare / sampling_compare 引用
  同一 FACE_UNAVAILABLE_EXC 对象,不再各抄字面量漂移(#1974 review
  P2-3)。

本文件全部用例走缺省解析器面;autouse fixture 显式 delenv,不依赖
环境缺省(#1974 review P3-3,同目录 test_eval_sentinel / test_eval_monthly
同款)。
"""
import logging
from pathlib import Path

import pytest

from ipdb._eval.corpus import (
    FACE_UNAVAILABLE_EXC,
    PARSER_FACE_ENV,
    member_probe_ips,
    sample_source_ips,
    sample_source_ips_with_stats,
)
from ipdb._eval import corpus as _corpus_mod
from ipdb._eval import face_compare as _face_compare_mod
from ipdb._eval import keysets as _keysets_mod
from ipdb._eval import sampling_compare as _sampling_compare_mod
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
        raise AttributeError("raise-attr: bug inside a real member_networks")


class _BareStub:
    name = "bare-stub"
    _path = None
    # 无 member_networks 方法:消费方前置 callable 判拦下的形状


@pytest.fixture(autouse=True)
def _default_parser_face(monkeypatch):
    # P3-3:不依赖环境缺省,显式 delenv 钉解析器面。
    monkeypatch.delenv(PARSER_FACE_ENV, raising=False)

def test_sample_source_ips_named_empty_on_notimplemented(caplog):
    """消费方 1(sample_source_ips,#1974):源抛 NotImplementedError →
    具名空面 + 带源名日志,不崩;裸桩 → 空面留痕;真 member_networks
    内部的 AttributeError 是 bug,透传(review-1758 P2-3 同律)。修前
    证红:异常穿透(只捕 OSError 的旧捕获面)。"""
    with caplog.at_level(logging.WARNING, logger="ipdb._eval.corpus"):
        assert sample_source_ips(_RaiseNotImpl(), n=10) == []
        with pytest.raises(NotImplementedError):
            member_probe_ips(_RaiseNotImpl())   # 探测口契约仍抛,消费方接
    assert any("raise-notimpl" in r.message for r in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="ipdb._eval.corpus"):
        ips, stats = sample_source_ips_with_stats(_BareStub(), n=10)
    assert ips == []
    assert stats["face_error"] == 1                      # 与 OSError 同口径留痕
    assert any("bare-stub" in r.message and "bare stub" in r.message
               for r in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="ipdb._eval.corpus"):
        with pytest.raises(AttributeError):
            sample_source_ips_with_stats(_RaiseAttr(), n=10)
    assert not any("raise-attr" in r.message for r in caplog.records)


def test_keysets_source_ips_named_empty_on_notimplemented(caplog):
    """消费方 2(keysets._source_ips,#1974):NotImplementedError 同款收进
    具名空面,错误经 errors 列表带出去(keyset_errors / gate 拒跑可见),
    不崩。裸桩走前置拦截留痕(no member_networks() (bare stub),与
    test_parser_face_bare_stub_keyset_empty_with_error_trace 同款,此处
    再钉 errors 文本);真 member_networks 内部的 AttributeError 透传
    (review-1758 P2-3)。修前证红:NotImplementedError 穿透。"""
    with caplog.at_level(logging.WARNING, logger="ipdb._eval.keysets"):
        assert _source_ips(_RaiseNotImpl()) == []
        stub_errs: list[str] = []
        assert _source_ips(_BareStub(), errors=stub_errs) == []
    assert any("raise-notimpl" in r.message for r in caplog.records)
    assert stub_errs and "no member_networks() (bare stub)" in stub_errs[0]

    with pytest.raises(AttributeError):
        _source_ips(_RaiseAttr())


def test_face_unavailable_exc_is_shared_object():
    """捕获集常量(#1974 review P2-3):四处消费方引用同一
    FACE_UNAVAILABLE_EXC 对象,不再各抄字面量漂移。"""
    assert FACE_UNAVAILABLE_EXC == (OSError, NotImplementedError)
    assert (_corpus_mod.FACE_UNAVAILABLE_EXC
            is _keysets_mod.FACE_UNAVAILABLE_EXC
            is _face_compare_mod.FACE_UNAVAILABLE_EXC
            is _sampling_compare_mod.FACE_UNAVAILABLE_EXC)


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
