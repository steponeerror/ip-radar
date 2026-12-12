"""_layout:键/值编解码、时间解析、sources.json(H1 用例 1、8、10;任务书 §9;
修批 1 用例 38–39、原子写断言升级)。"""
import json
import os
import struct
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from ipdb._hashretention._layout import (
    UNKNOWN_DAY,
    RetentionError,
    StatsValue,
    decode_hash_key,
    decode_stats,
    encode_stats,
    first_last_days,
    hash_key,
    hash_prefix,
    parse_hash_key,
    raw_path,
    read_sources,
    source_id_for,
    write_sources,
)


def test_case1_key_roundtrip_and_prefix():
    k = "sha256:" + "ab" * 32
    num, digest = parse_hash_key(k)
    assert num == 3 and digest == b"\xab" * 32
    key = hash_key(k, 7)
    assert len(key) == 1 + 32 + 2          # 算法 1 字节 + 摘要 + 源编号 2 字节
    k2, sid = decode_hash_key(key)
    assert k2 == k and sid == 7
    # 同一哈希的所有源共享前缀(前缀扫描一次取全,设计稿 §2.2)
    assert hash_key(k, 1)[:33] == hash_key(k, 2)[:33] == hash_prefix(k)


def test_case1_stats_value_is_17_bytes_roundtrip():
    sv = StatsValue(100, 200, 123_456_789, 42, 5, 300, 17)
    buf = encode_stats(sv)
    assert len(buf) == 17
    assert decode_stats(buf) == sv


def test_case1_unknown_day_none_roundtrip():
    sv = StatsValue(None, None, 0, 1, 0, 0, 0)
    buf = encode_stats(sv)
    assert struct.unpack(">H", buf[0:2])[0] == UNKNOWN_DAY      # 0xFFFF
    assert struct.unpack(">H", buf[2:4])[0] == UNKNOWN_DAY
    back = decode_stats(buf)
    assert back.first_seen_day is None and back.last_seen_day is None


def test_case1_caps():
    back = decode_stats(encode_stats(StatsValue(0, 0, 0, 70_000, 300, 0, 0)))
    assert back.rounds == 65_535       # 轮数封顶 65,535
    assert back.row_count == 255       # 行数封顶 255(255 = 255 或更多)


def test_case8_first_seen_formats_map_to_same_day():
    # 两种写法(空格分隔 / T 分隔)都解出各自日期的同一个天数;Z 后缀同
    fs, _ = first_last_days([("k", {"first_seen": "2026-10-01 17:39:09"})])
    assert fs == (date(2026, 10, 1) - date(2020, 1, 1)).days
    fs, _ = first_last_days([("k", {"first_seen": "2026-11-19T03:54:13"})])
    assert fs == (date(2026, 11, 19) - date(2020, 1, 1)).days
    fs, _ = first_last_days([("k", {"first_seen": "2026-11-19T03:54:13Z"})])
    assert fs == (date(2026, 11, 19) - date(2020, 1, 1)).days


def test_case8_missing_or_unparsable_time_is_unknown():
    assert first_last_days([("k", {})]) == (None, None)
    assert first_last_days([("k", {"first_seen": "not-a-date"})]) == (None, None)
    # 末见取最晚、首见取最早;未知让位给已知
    fs, ls = first_last_days([("k", {"first_seen": "2026-10-02 00:00:00"}),
                              ("k2", {"first_seen": "2026-10-01 00:00:00",
                                      "last_seen": "2026-12-01 00:00:00"})])
    assert fs == (date(2026, 10, 1) - date(2020, 1, 1)).days
    assert ls == (date(2026, 12, 1) - date(2020, 1, 1)).days


def test_case10_source_ids_stable_not_reused(tmp_path, monkeypatch):
    s = read_sources(tmp_path)
    assert source_id_for(s, "threatfox") == (1, True)
    assert source_id_for(s, "tweetfeed") == (2, True)
    assert source_id_for(s, "threatfox") == (1, False)   # 已有 → 不再分配
    write_sources(tmp_path, s)
    assert read_sources(tmp_path)["ids"] == {"threatfox": 1, "tweetfeed": 2}
    # 删掉一个源的名字再跑:编号不重用,新源拿下一个号(next_id 只增)
    s2 = read_sources(tmp_path)
    del s2["ids"]["threatfox"]
    write_sources(tmp_path, s2)
    # 修批 P2-8:原子写断言升级——包住 os.replace 证明走过它,且替换前目标
    # 文件始终可读(内容是旧的或新的),写完没有半截临时文件残留(旧断言
    # glob == [] 分不出原子写和直接写)
    import ipdb._hashretention._layout as layout_mod
    real_replace = os.replace
    calls = []

    def spy(src, dst, *a, **kw):
        dst = Path(str(dst))
        if dst.name == "sources.json" and dst.exists():
            json.loads(dst.read_text(encoding="utf-8"))   # 旧内容可读
        calls.append(dst.name)
        return real_replace(src, dst, *a, **kw)

    monkeypatch.setattr(os, "replace", spy)
    s3 = read_sources(tmp_path)
    source_id_for(s3, "urlhaus")
    write_sources(tmp_path, s3)
    monkeypatch.undo()
    assert calls == ["sources.json"]
    assert list(tmp_path.glob("sources.json.new.*")) == []
    s4 = read_sources(tmp_path)
    assert source_id_for(s4, "urlhaus") == (3, False)
    assert source_id_for(s4, "threatfox") == (4, True)   # 旧名字回来也是新号


def test_case38_source_name_is_path_component_guard(tmp_path):
    """P2-9:源名当路径分量校验——空名会把原始文件写到 raw/ 根下(verify
    和 rebuild 都不认),含 / 或 NUL 会逃出 raw/<源名>/ → RetentionError。"""
    for bad in ["", ".", "..", "a/b", "a\x00b"]:
        with pytest.raises(RetentionError):
            raw_path(tmp_path, bad, date(2026, 12, 11))
    from ipdb._hashretention._store import RetentionStore
    with pytest.raises(RetentionError):
        RetentionStore(tmp_path / "hr").apply_round(
            "", datetime(2026, 12, 11, 4, 10, tzinfo=timezone.utc), [])


def test_case39_source_id_cap_65535(tmp_path):
    """P2-9:键里源编号只有 2 字节——到顶在分配前拒绝(编号先落盘、轮里
    深处才 OverflowError 的旧行为 → 红)。"""
    s = {"format": 1, "next_id": 65536, "ids": {}}
    with pytest.raises(RetentionError):
        source_id_for(s, "toomuch")
    assert s["next_id"] == 65536 and "toomuch" not in s["ids"]   # 没有半分配态


def test_p2_4_read_sources_rejects_bad_shapes(tmp_path):
    """P2-4:read_sources 对「非对象 / ids 非字典 / 编号越界或非整数 /
    format 不认 / 解不出」全部回 RetentionUnavailable(旧写法裸冒
    AttributeError / TypeError / OverflowError / ValueError → M 还原任一
    分支 → 红);format 缺省仍容忍(向后兼容)。"""
    from ipdb._hashretention._layout import RetentionUnavailable
    p = tmp_path / "sources.json"
    bad = [
        "[1, 2]",
        "not json at all",
        '{"format": 1, "next_id": 1, "ids": [1, 2]}',
        '{"format": 1, "next_id": 1, "ids": {"s": 70000}}',
        '{"format": 1, "next_id": 1, "ids": {"s": "x"}}',
        '{"format": 99, "next_id": 1, "ids": {}}',
        '{"format": 1, "next_id": "x", "ids": {}}',
    ]
    for text in bad:
        p.write_text(text, encoding="utf-8")
        with pytest.raises(RetentionUnavailable):
            read_sources(tmp_path)
    p.write_text('{"next_id": 1, "ids": {}}', encoding="utf-8")
    assert read_sources(tmp_path)["format"] == 1   # 缺 format 给缺省
