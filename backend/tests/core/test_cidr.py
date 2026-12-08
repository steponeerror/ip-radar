"""Tests for CIDR expansion utility."""
import ipaddress
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from ipdb._cidr import expand_inputs


def test_bare_ip_passes_through():
    e = expand_inputs(["8.8.8.8"])
    assert e.total == 1
    assert e.invalid == 0
    assert e.ipv6 == 0
    assert list(e) == [(0, "8.8.8.8")]


def test_cidr_includes_network_and_broadcast():
    """C1 fix: must iterate ALL num_addresses (for ip in network), not .hosts()."""
    e = expand_inputs(["1.2.3.0/30"])  # /30 = 4 addresses: .0 .1 .2 .3
    ips = [ip for _, ip in list(e)]
    assert ips == ["1.2.3.0", "1.2.3.1", "1.2.3.2", "1.2.3.3"]
    assert e.total == 4


def test_mixed_lines_idx_is_contiguous_global():
    e = expand_inputs(["8.8.8.8", "1.2.3.0/30", "9.9.9.9"])
    pairs = list(e)
    idxs = [i for i, _ in pairs]
    assert idxs == [0, 1, 2, 3, 4, 5]  # 1 bare + 4 cidr + 1 bare, contiguous
    assert pairs[0][1] == "8.8.8.8"
    assert pairs[5][1] == "9.9.9.9"


def test_invalid_line_counted_not_raised():
    e = expand_inputs(["not-an-ip", "1.2.3.0/33", "8.8.8.8"])
    assert e.invalid == 2
    assert e.total == 1
    assert list(e) == [(0, "8.8.8.8")]


def test_ipv6_lines_now_expand():
    """v6 支持后:':' 行进展开计划而非跳过桶(ipv6 恒 0,Q4 兼容字段)。"""
    e = expand_inputs(["2001:db8::1", "::1", "8.8.8.8"])
    assert e.ipv6 == 0
    assert e.total == 3
    assert e.invalid == 0


def test_ipv6_cidr_counts_addresses():
    e = expand_inputs(["2001:db8::/120"])           # 256 地址
    assert e.total == 256
    assert list(iter(expand_inputs(["2001:db8::/126"]))) == [
        (0, "2001:db8::"), (1, "2001:db8::1"),
        (2, "2001:db8::2"), (3, "2001:db8::3")]


def test_malformed_v6_is_invalid():
    e = expand_inputs(["2001:db8::zz", "1.2.3.999"])
    assert e.invalid == 2 and e.total == 0


def test_huge_v6_cidr_total_only_never_materializes():
    e = expand_inputs(["2001:db8::/64"])            # 2^64 — 只计数不迭代
    assert e.total == 2 ** 64


def test_strict_false_normalizes_host_bits():
    """1.2.3.5/24 → 1.2.3.0/24 (strict=False)."""
    e = expand_inputs(["1.2.3.5/30"])
    ips = [ip for _, ip in list(e)]
    assert ips == ["1.2.3.4", "1.2.3.5", "1.2.3.6", "1.2.3.7"]


def test_total_from_prefix_sum_no_materialization():
    """C2 fix: total computed by summing num_addresses, not len(list(gen)).
    A /16 would be 65536 entries; assert total without exhausting generator."""
    e = expand_inputs(["10.0.0.0/16"])
    assert e.total == 65536  # known without iterating
    # Confirm generator still works and matches
    count = sum(1 for _ in e)
    assert count == 65536


def test_blank_and_whitespace_lines_skipped():
    e = expand_inputs(["  8.8.8.8  ", "", "   ", "1.1.1.1"])
    assert e.total == 2
    assert list(e) == [(0, "8.8.8.8"), (1, "1.1.1.1")]

# ── #678 B3:非 IP 行识别(#983 任务书 §1)─────────────────────────

def test_mixed_input_plan_ip_items_unchanged_and_key_items():
    """混合输入:IP 行计划项与改前逐项相等,键行项计数,键行不产出
    (IP 行 idx 仍是输入行号)。"""
    e = expand_inputs(["8.8.8.8", "evil.example", "1.2.3.0/30",
                       "https://phish.example/a#x", "9.9.9.9",
                       "d41d8cd98f00b204e9800998ecf8427e"])
    ip_items = [(k, v) for k, v in e._plan if k != "key"]
    # IP 计划项与改前逐项相等(设计稿 A.5 字节不变门;修批 P2-1:
    # CIDR 项比真网络对象,不再自己比自己)
    assert ip_items == [
        ("ip", "8.8.8.8"), ("cidr", ipaddress.IPv4Network("1.2.3.0/30")),
        ("ip", "9.9.9.9")]
    keys = [v for k, v in e._plan if k == "key"]
    assert [k.type for k in keys] == ["domain", "url", "hash"]
    assert e.recognized == 3
    assert e.invalid == 0
    assert e.total == 9  # 2 IP + 4 CIDR 地址 + 3 键行
    # __iter__ 只产出 IP 行,键行占号不产出
    pairs = list(e)
    assert [i for i, _ in pairs] == [0, 2, 3, 4, 5, 7]
    assert pairs[0] == (0, "8.8.8.8")
    assert pairs[4] == (5, "1.2.3.3")
    assert pairs[5] == (7, "9.9.9.9")


def test_malformed_ip_and_lone_word_stay_invalid():
    """写坏的 IP 与孤词不变成空的域名行,仍进 invalid(宁少算,
    #983 任务书 §1;拒绝规则在 _keys.normalize_domain,本处钉端到端)。"""
    e = expand_inputs(["999.1.1.1", "10.0.0.256", "999", "1.2.3.4.5",
                       "localhost", "8.8.8.8"])
    assert e.invalid == 5
    assert e.recognized == 0
    assert e.total == 1
    assert list(e) == [(0, "8.8.8.8")]


def test_iter_keys_yields_input_line_numbers():
    """iter_keys 产 (输入序号, 键);序号口径与 __iter__ 一致(CIDR
    按地址数展开占号)。"""
    e = expand_inputs(["8.8.8.8", "a.example", "1.2.3.0/30", "b.example",
                       "9.9.9.9"])
    got = list(e.iter_keys())
    assert [(i, k.value) for i, k in got] == [
        (1, "a.example"), (6, "b.example")]
    # 两个视图互不干扰:IP 行序号照旧(/30 占 2-5 号)
    assert [i for i, _ in e] == [0, 2, 3, 4, 5, 7]


def test_recognized_zero_for_pure_ip_batch():
    e = expand_inputs(["8.8.8.8", "1.1.1.1"])
    assert e.recognized == 0
