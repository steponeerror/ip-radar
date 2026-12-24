"""rir_abuse 写法钉子(#1978 一审 P2-4):机制在场,不只产物相同。

test_batched_write_mode_guard.test_legacy_synced_matches_legacy_bytes 与
test_write_mode_seam.test_legacy_synced_same_contract 比的都是收尾后的
纪元——收尾走 _seal_sorted_rewrite,最终文件由另开的 .cmp 环境写出,
对任何 LegacyWriteMode 子类都绿,钉不住「每批提交落盘」机制本身与
「缺省 flags 逐位不变」。这里包公开名 lmdb.open 记 kwargs(与
test_rir_abuse.py 包 gzip.open 同一做法,不添 setattr 私名面,
patch 基线不涨),把打开参数逐个钉平。
"""
import lmdb

from ipdb._registry import enabled_sources
from ipdb._sources._lmdb import LegacyWriteMode, SyncedLegacyWriteMode


_COMMON = dict(writemap=True, subdir=True, max_dbs=3)
_LEGACY_SWITCHES = dict(sync=False, metasync=False, map_async=True)
_SYNCED_SWITCHES = dict(sync=True, metasync=True, map_async=False)


class _StubEnv:
    """open 只把 env 塞回实例,intern_payloads=False 下不 open_db——
    记录完 kwargs 即可,不开真文件。"""

    def sync(self, flag):
        pass


def _record_open_kwargs(monkeypatch, tmp_path):
    recorded = []

    def recording_open(path, **kwargs):
        recorded.append(kwargs)
        return _StubEnv()

    monkeypatch.setattr(lmdb, "open", recording_open)
    return recorded


def test_legacy_write_mode_open_kwargs_unchanged(monkeypatch, tmp_path):
    """缺省逐位不变钉(#1978 一审 P2-4):_OPEN_FLAGS 提取后 Legacy 的
    打开参数与提取前内联字面量完全一致——有人改缺省(如翻 sync=True)
    CI 直接红。"""
    recorded = _record_open_kwargs(monkeypatch, tmp_path)
    LegacyWriteMode().open(tmp_path, 1 << 20, intern_payloads=False)
    assert recorded[0].pop("map_size") == 1 << 20
    assert recorded == [dict(_COMMON, **_LEGACY_SWITCHES)]


def test_synced_write_mode_open_kwargs_only_three_switches(monkeypatch, tmp_path):
    """synced 三开关钉(#1978 一审 P2-4):每批提交落盘机制 = 打开时
    sync=True / metasync=True / map_async=False,其余参数与缺省逐位相同。"""
    recorded = _record_open_kwargs(monkeypatch, tmp_path)
    SyncedLegacyWriteMode().open(tmp_path, 1 << 20, intern_payloads=False)
    assert recorded[0].pop("map_size") == 1 << 20
    assert recorded == [dict(_COMMON, **_SYNCED_SWITCHES)]


def test_legacy_synced_roster_only_rir_abuse():
    """名册钉(#1978 一审 P2-4 可选件):现役源里声明 legacy_synced 的
    只有 rir_abuse——新源要翻写法必须带着 K3′ 小票来,翻完这里改名册。"""
    assert {s.name for s in enabled_sources()
            if getattr(s, "rebuild_write_mode", "legacy") == "legacy_synced"} \
        == {"rir_abuse"}
