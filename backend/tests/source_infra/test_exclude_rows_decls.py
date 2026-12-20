# backend/tests/source_infra/test_exclude_rows_decls.py
"""exclude_rows 源级声明契约(#1536):形状 = 列名 → 非空字符串集合;
声明面只许「harvest 刻意不收」的行,采样面同口径。守卫在
__init_subclass__(fail-loud,同 key_types / indicator_columns),本件钉
声明面与守卫证红。"""
import pytest

from ipdb import _registry
from ipdb._sources._base import SourceBase


def test_only_artex_declares_exclude_rows():
    """首发只有 artex_ioc_feed 声明(#1536);新增声明源 = 有意变更,
    在这里补行(变异证红锚)。"""
    declared = {s.name: s.exclude_rows
                for s in _registry.default.sources()
                if getattr(s, "exclude_rows", None)}
    assert declared == {
        "artex_ioc_feed": {
            "tier": frozenset({"compromised"}),
            "category": frozenset({"cloud-shared", "shared-egress",
                                   "isp-dynamic", "vpn-exit", "historical",
                                   "llm-reseller"}),
        }}


@pytest.mark.parametrize("decl", [
    {"": frozenset({"x"})},                      # 空列名
    {"tier": frozenset()},                       # 空值集
    {"tier": {"compromised"}},                   # 非 frozenset
    {"tier": frozenset({""})},                   # 空串值
    {"tier": frozenset({3})},                    # 非字符串值
])
def test_bad_exclude_rows_shape_fails_loud(decl):
    """带病声明类创建处即炸(空列名 / 空集 = 永不命中的摆设过滤)。"""
    with pytest.raises(TypeError, match="exclude_rows"):
        class _Bad(SourceBase):
            filename = "bad.csv"
            exclude_rows = decl


def test_non_dict_exclude_rows_fails_loud():
    """评审 P2-5:非 dict 声明(如 list)同样在守卫处 TypeError,
    不让它漏到 .items() 上抛 AttributeError。"""
    with pytest.raises(TypeError, match="exclude_rows"):
        class _Bad(SourceBase):
            filename = "bad.csv"
            exclude_rows = [("tier", frozenset({"compromised"}))]
