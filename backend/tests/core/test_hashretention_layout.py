"""_layout:键/值编解码、时间解析、sources.json(H1 用例 1、8、10;任务书 §9)。"""
import struct
from datetime import date

from ipdb._hashretention._layout import (
    UNKNOWN_DAY,
    StatsValue,
    decode_hash_key,
    decode_stats,
    encode_stats,
    first_last_days,
    hash_key,
    hash_prefix,
    parse_hash_key,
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


def test_case10_source_ids_stable_not_reused(tmp_path):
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
    s3 = read_sources(tmp_path)
    assert source_id_for(s3, "urlhaus") == (3, True)
    assert source_id_for(s3, "threatfox") == (4, True)   # 旧名字回来也是新号
    # 原子写:没有半截临时文件残留
    assert list(tmp_path.glob("sources.json.new.*")) == []
