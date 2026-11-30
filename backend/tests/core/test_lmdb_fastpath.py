import pytest
from ipdb._sources._lmdb import (
    rebuild_lmdb, lookup, detect_disjoint, read_ptr, open_env_read)

NESTED = [("10.0.0.0/8", {"v": "parent"}),
          ("10.1.0.0/16", {"v": "mid"}),
          ("10.1.2.0/24", {"v": "leaf"}),
          ("20.0.0.0/16", {"v": "other"})]
DISJOINT = [("10.0.0.0/24", {"v": "a"}), ("10.1.0.0/24", {"v": "b"}),
            ("20.0.0.0/16", {"v": "c"})]

def _env(tmp_path, records, name):
    base = tmp_path / f"{name}.lmdb"
    rebuild_lmdb(iter(records), base, on_commit=lambda e, d: None)
    return open_env_read(base.parent / f"{base.name}.{read_ptr(base)}")

@pytest.mark.parametrize("records,name", [(DISJOINT, "d"), (NESTED, "n")])
def test_disjoint_flag_equals_full_backscan_on_entire_space(tmp_path, records, name):
    """等价性直接验证:disjoint=True 的快路径与 disjoint=False 的 16 步回扫,
    在覆盖整个 [0, max_end] 整数空间上逐点一致(仅对 disjoint 判定为 True 的库)。"""
    env = _env(tmp_path, records, name)
    if not detect_disjoint(env):
        pytest.skip("nested 库不走快路径,等价性由 test_nested_lookup_unchanged 覆盖")
    for ip_int in range(0, 21 * 256**3, 4093):     # 大步长扫全空间(覆盖 10.x/20.x fixture 段)
        fast = lookup(env, ip_int, disjoint=True)
        slow = lookup(env, ip_int)
        # #575 步 2:慢路径回记录载荷列表(单键=[载荷]),快路径回载荷本体
        assert fast == (slow[0] if isinstance(slow, list) else slow)

def test_nested_lookup_unchanged_by_flag_default(tmp_path):
    env = _env(tmp_path, NESTED, "n")
    # 嵌套库默认路径(disjoint=False)行为不变:遮蔽父段命中 + 后段命中 + 真 miss
    # #575 步 2:默认路径回记录载荷列表,证据 dict 在 [0]
    assert lookup(env, int.from_bytes(b"\x0a\x01\x02\x09", "big"))[0]["v"] == "leaf"
    assert lookup(env, int.from_bytes(b"\x0a\x01\xff\x09", "big"))[0]["v"] == "mid"
    assert lookup(env, int.from_bytes(b"\x0a\xff\x00\x09", "big"))[0]["v"] == "parent"
    assert lookup(env, int.from_bytes(b"\x0b\x00\x00\x01", "big")) is None
    # 尾段命中:ip 落在最后一个 range 内(set_range False → prev 分支)
    assert lookup(env, int.from_bytes(b"\x14\x00\xff\xff", "big"))[0]["v"] == "other"

def test_read_ptr_returns_none_on_read_race(monkeypatch, tmp_path):
    """exists()→read_text() 竞态(Windows AV/TOCTOU): FileNotFoundError/
    PermissionError 返回 None 不抛 —— 一次竞态不再炸掉整批流(_epoch_fingerprint)。"""
    from pathlib import Path
    monkeypatch.setattr(Path, "exists", lambda self: True)

    def _raise_fnoe(self):
        raise FileNotFoundError(str(self))

    monkeypatch.setattr(Path, "read_text", _raise_fnoe)
    assert read_ptr(tmp_path / "race.lmdb") is None


class TestV6FastpathEquivalence:
    """v4 fastpath 五情形平移到 16 字节 key:证明 lookup() 零改动覆盖 v6。

    lookup 的 v6 调用契约(自 Task 1 fix 后):显式传 ip_version=6,
    大整数不传会 OverflowError、小整数会误路由 4 字节 key(F1)。"""

    def _build(self, tmp_path):
        from ipdb._sources._lmdb import rebuild_lmdb
        envs = []
        # 嵌套区间: /32 包 /48(检测 disjoint=False 回退) + 前后独立段
        rebuild_lmdb([
            ("2001:db8::/32", [{"v": "parent"}]),
            ("2001:db8:1::/48", [{"v": "nested"}]),     # 嵌套 → disjoint=False
            ("2600:1f18::/32", [{"v": "aws"}]),
            ("2a00:1450:4001::/48", [{"v": "ggl"}]),
        ], tmp_path / "f.v6.lmdb", lambda e, d: envs.append(e), ip_version=6)
        return envs[0]

    def test_exact_start_hit(self, tmp_path):
        from ipdb._sources._lmdb import lookup, ip_to_int6
        env = self._build(tmp_path)
        assert lookup(env, ip_to_int6("2001:db8::"), ip_version=6)[0][0]["v"] == "parent"  # #575 步 2:[[载荷]][0][证据]
        env.close()

    def test_interior_falls_back_to_prev(self, tmp_path):
        from ipdb._sources._lmdb import lookup, ip_to_int6
        env = self._build(tmp_path)
        # 非精确起点: greatest start ≤ ip 回退
        assert lookup(env, ip_to_int6("2001:db8::beef"), disjoint=False,
                      ip_version=6)[0][0]["v"] == "parent"
        env.close()

    def test_ip_below_all_ranges_misses(self, tmp_path):
        from ipdb._sources._lmdb import lookup, ip_to_int6
        env = self._build(tmp_path)
        assert lookup(env, ip_to_int6("2001:db7::1"), disjoint=False,
                      ip_version=6) is None
        env.close()

    def test_ip_inside_last_range(self, tmp_path):
        """bench bug 平移:最后一个区间内无 key ≥ ip,必须 prev。"""
        from ipdb._sources._lmdb import lookup, ip_to_int6
        env = self._build(tmp_path)
        assert lookup(env, ip_to_int6("2a00:1450:4001:dead::1"), disjoint=False,
                      ip_version=6)[0][0]["v"] == "ggl"
        env.close()

    def test_nested_backscan_finds_parent(self, tmp_path):
        """嵌套数据 disjoint=False:回退 backscan 找到覆盖父段。"""
        from ipdb._sources._lmdb import lookup, ip_to_int6
        env = self._build(tmp_path)
        # 2001:db8:2:: 在 /48(nested) 之后、不在 /48 内 → backscan 到 parent
        assert lookup(env, ip_to_int6("2001:db8:2::1"), disjoint=False,
                      ip_version=6)[0][0]["v"] == "parent"
        env.close()
