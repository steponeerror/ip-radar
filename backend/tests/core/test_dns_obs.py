"""#1048 D2:_dns_obs 行格式/落盘/回收/索引单测(任务书 §4.1)。

硬规则:本文件绝不对任何带下划线开头的名字做 monkeypatch.setattr /
patch(patch 基线锁 191);时钟、数据目录、环境变量一律经构造参数或
monkeypatch.setenv 注入。零外网。
"""
import gzip
import json
import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ipdb import _dns_obs as obs


def make_row(ts, name, rtype="A", value="1.2.3.4", ttl=300, rcode=0,
             resolver="unbound"):
    return {"ts": ts, "name": name, "rtype": rtype, "value": value,
            "ttl": ttl, "rcode": rcode, "resolver": resolver}


def utc(*args):
    return datetime(*args, tzinfo=timezone.utc)


def _wait_ready(idx, timeout_s: float = 5.0) -> None:
    """轮询折盘就绪(上限 5 秒、每 20 毫秒);评审 P2-1:不要在 stop()
    原来是旧测试名,U4 改正式名——折完盘线程睡 3600 秒,次次白等超时。"""
    deadline = time.monotonic() + timeout_s
    while idx.stats()["state"] != "ready":
        assert time.monotonic() < deadline, \
            f"index not ready within {timeout_s}s: {idx.stats()}"
        time.sleep(0.02)


def write_rows(root: Path, day_ymd: str, round_id: str, rows) -> Path:
    w = obs.RoundRowWriter(root, day_ymd, round_id)
    for r in rows:
        w.write_row(r)
    return w.commit()[0]


def read_gzip_lines(path: Path) -> list[dict]:
    return [json.loads(ln) for ln in gzip.open(path, "rb").read()
            .decode("utf-8").splitlines() if ln.strip()]


# ── 1. 行格式校验与序列化 ─────────────────────────────────────


def test_row_roundtrip_five_kinds():
    rows = [
        make_row("2026-12-10T10:00:00Z", "a.example"),
        make_row("2026-12-10T10:00:01Z", "a6.example", rtype="AAAA",
                 value="2001:db8::1"),
        make_row("2026-12-10T10:00:02Z", "cdn.example", rtype="CNAME",
                 value="CDN.Example.NET."),
        make_row("2026-12-10T10:00:03Z", "nodata.example", value=None,
                 ttl=None),
        make_row("2026-12-10T10:00:04Z", "gone.example", value=None,
                 ttl=None, rcode=3),
    ]
    expected = [
        rows[0],
        dict(rows[1], value="2001:db8::1"),
        dict(rows[2], value="cdn.example.net"),
        rows[3],
        rows[4],
    ]
    for r, exp in zip(rows, expected):
        line = obs.serialize_row(r)
        assert line.endswith(b"}")
        assert b"\n" not in line
        # 落盘字节的键序钉死(修批 2 顺手):parse 回来的 dict 比较不
        # 看序,只有这里能挡住序列化键序漂移
        assert list(json.loads(line).keys()) == list(obs.ROW_KEY_ORDER)
        back = obs.parse_row_line(line)
        assert back == exp
        assert list(back.keys()) == list(obs.ROW_KEY_ORDER)
    # 规范化落盘:AAAA 压缩形、CNAME 小写去尾点
    assert obs.parse_row_line(obs.serialize_row(rows[1]))["value"] == "2001:db8::1"
    assert obs.parse_row_line(obs.serialize_row(rows[2]))["value"] == "cdn.example.net"


def test_row_rejects_bad_shapes():
    good = make_row("2026-12-10T10:00:00Z", "a.example")
    # 多出 trigger 或任何额外键
    extra = dict(good, trigger="ops-round")
    with pytest.raises(ValueError):
        obs.validate_row(extra)
    with pytest.raises(ValueError):
        obs.serialize_row(extra)
    # 少字段
    with pytest.raises(ValueError):
        obs.validate_row({k: v for k, v in good.items() if k != "ttl"})
    # 非法 rtype / rcode
    with pytest.raises(ValueError):
        obs.validate_row(dict(good, rtype="MX", value="mail.example"))
    with pytest.raises(ValueError):
        obs.validate_row(dict(good, rcode=2))  # SERVFAIL 绝不写行
    with pytest.raises(ValueError):
        obs.validate_row(dict(good, rcode=True, value=None, ttl=None))
    # NXDOMAIN 必须无 value 无 ttl
    with pytest.raises(ValueError):
        obs.validate_row(dict(good, rcode=3))
    with pytest.raises(ValueError):
        obs.validate_row(dict(good, rcode=3, value=None, ttl=300))
    # NODATA 必须无 ttl
    with pytest.raises(ValueError):
        obs.validate_row(dict(good, value=None, ttl=300))
    # 未规范化域名
    for bad_name in ("A.EXAMPLE", "a.example.", "a", "1.2.3.4", "bad_ex.example"):
        with pytest.raises(ValueError):
            obs.validate_row(dict(good, name=bad_name))
    # 非法 IP / 非法域名答案
    with pytest.raises(ValueError):
        obs.validate_row(dict(good, value="999.1.1.1"))
    with pytest.raises(ValueError):
        obs.validate_row(dict(good, rtype="AAAA", value="2001:db8::zz"))
    with pytest.raises(ValueError):
        obs.validate_row(dict(good, rtype="CNAME", value="bad_"))
    with pytest.raises(ValueError):
        obs.validate_row(dict(good, value=42))
    # ttl:负数 / 布尔 / 越界
    for bad_ttl in (-1, True, 0xFFFFFFFF, "300"):
        with pytest.raises(ValueError):
            obs.validate_row(dict(good, ttl=bad_ttl))
    # ttl 边界合法值
    assert obs.validate_row(dict(good, ttl=0xFFFFFFFE))["ttl"] == 0xFFFFFFFE
    # 时间戳:非法格式 / 非法日期 / 早于等于基准
    for bad_ts in ("2026-12-10 10:00:00Z", "2026-12-10T10:00:00",
                   "2026-02-30T10:00:00Z", "2020-01-01T00:00:00Z",
                   "2019-12-31T23:59:59Z", 1234567890):
        with pytest.raises(ValueError):
            obs.validate_row(dict(good, ts=bad_ts))
    # resolver:空 / 换行
    with pytest.raises(ValueError):
        obs.validate_row(dict(good, resolver="   "))
    with pytest.raises(ValueError):
        obs.validate_row(dict(good, resolver="unbound\n8.8.8.8"))


def test_parse_utc_ts_and_format_roundtrip():
    assert obs.parse_utc_ts("2020-01-01T00:00:01Z") == 1
    expected_off = int(datetime(2026, 12, 11, tzinfo=timezone.utc)
                       .timestamp()) - obs.OBS_EPOCH_BASE
    assert obs.parse_utc_ts("2026-12-11T00:00:00Z") == expected_off
    ts = "2026-12-10T07:15:30Z"
    assert obs.format_utc_ts(obs.parse_utc_ts(ts)) == ts
    with pytest.raises(ValueError):
        obs.format_utc_ts(0)
    with pytest.raises(ValueError):
        obs.format_utc_ts(-5)


# ── 2. 打包整数编解码与饱和 ───────────────────────────────────


def test_pack_unpack_roundtrip_precision():
    cases = [
        (1, 1, 0, 1, None),
        (5, 600, 2157189000, 65535, 0),
        (5, 600, 2157189000, 3, 300),
        (7, 9, 2140000000, 2, 0xFFFFFFFE),
    ]
    for first, last, rk, n, ttl in cases:
        packed = obs.pack_entry(first, last, rk, n, ttl)
        assert obs.unpack_entry(packed) == (first, last, rk, n, ttl)
        assert packed < (1 << 144)


def test_entry_key_with_ipv6_and_empty_values():
    assert obs.parse_entry_key("AAAA:0:2001:db8::1") == ("AAAA", 0, "2001:db8::1")
    assert obs.parse_entry_key("A:3:") == ("A", 3, None)
    assert obs.parse_entry_key("A:0:") == ("A", 0, None)
    assert obs.make_entry_key("A", 3, None) == "A:3:"


def test_observations_saturate_at_65535():
    packed = obs.pack_entry(10, 10, 0, 1, None)
    for _ in range(70000):
        packed = obs.merge_packed_entry(packed, 10, None, 0)
    assert obs.unpack_entry(packed)[3] == 65535


def test_merge_semantics():
    old = obs.pack_entry(first_ts=100, last_ts=200, done_round_key=50,
                         observations=2, ttl=300)
    # 新观测更晚:推进 last/ttl,first 保持,done 取 max
    m = obs.merge_packed_entry(old, 300, 60, 70)
    assert obs.unpack_entry(m) == (100, 300, 70, 3, 60)
    # 新观测更早(乱序):last/ttl 保持,first 提前
    m = obs.merge_packed_entry(old, 50, 99, 0)
    assert obs.unpack_entry(m) == (50, 200, 50, 3, 300)
    # 半截轮 done_rk=0 不降级完成轮标记
    m = obs.merge_packed_entry(old, 300, 60, 0)
    assert obs.unpack_entry(m)[2] == 50


# ── 3. 多段 gzip 写入、崩溃回收与窗口 ─────────────────────────


def test_round_writer_two_members_same_day(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    day = write_rows(root, "20261210", "20261210-071000",
                     [make_row("2026-12-10T07:15:00Z", "a.example"),
                      make_row("2026-12-10T07:16:00Z", "b.example",
                               value="5.6.7.8")])
    write_rows(root, "20261210", "20261210-073000",
               [make_row("2026-12-10T07:35:00Z", "a.example")])
    # 标准库 gzip.open 能完整读出两段成员
    lines = read_gzip_lines(day)
    assert len(lines) == 3
    assert {ln["name"] for ln in lines} == {"a.example", "b.example"}
    # 0 行 commit:删临时文件、不追加成员
    w0 = obs.RoundRowWriter(root, "20261210", "20261210-090000")
    path, n = w0.commit()
    assert n == 0 and not w0.tmp_path.exists()
    assert len(read_gzip_lines(path)) == 3
    # 幂等防二次 commit
    w1 = obs.RoundRowWriter(root, "20261210", "20261210-091000")
    w1.write_row(make_row("2026-12-10T09:10:00Z", "x.example"))
    w1.commit()
    with pytest.raises(RuntimeError):
        w1.commit()


def test_round_writer_autoflush(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    w = obs.RoundRowWriter(root, "20261210", "20261210-071000", flush_every=2)
    w.write_row(make_row("2026-12-10T07:15:00Z", "a.example"))
    # 未满 flush_every:句柄已开(文件存在)但尚未 flush 落盘
    assert w.tmp_path.exists()
    assert w.tmp_path.stat().st_size == 0
    w.write_row(make_row("2026-12-10T07:15:01Z", "b.example"))
    assert w.tmp_path.exists()  # 满 2 行自动 flush 落盘
    with open(w.tmp_path, "rb") as fh:
        assert fh.read().count(b"\n") == 2
    w.write_row(make_row("2026-12-10T07:15:02Z", "c.example"))
    w.flush()
    with open(w.tmp_path, "rb") as fh:
        assert fh.read().count(b"\n") == 3
    assert w.row_count == 3
    w.commit()


def test_recover_orphan_tmp(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    daily = write_rows(root, "20261210", "20261210-071000",
                       [make_row("2026-12-10T07:15:00Z", "a.example")])
    # 模拟进程被杀:2 行完整 + 尾部半行无换行留在 .tmp
    tmp_file = root / "dns-20261210.ndjson.20261210-080000.tmp"
    full1 = obs.serialize_row(make_row("2026-12-10T08:05:00Z", "crash1.example")) + b"\n"
    full2 = obs.serialize_row(make_row("2026-12-10T08:06:00Z", "crash2.example")) + b"\n"
    half = obs.serialize_row(make_row("2026-12-10T08:07:00Z", "half.example"))[:20]
    tmp_file.write_bytes(full1 + full2 + half)
    rec = obs.recover_orphan_tmps(root)
    assert len(rec) == 1
    r = rec[0]
    assert r.tmp_name == tmp_file.name
    assert r.day_ymd == "20261210" and r.round_id == "20261210-080000"
    assert r.rows == 2
    assert r.dropped_tail_bytes == len(half)
    assert r.gzip_bytes > 0
    assert not tmp_file.exists()  # 临时文件已删
    lines = read_gzip_lines(daily)
    assert len(lines) == 3
    assert {ln["name"] for ln in lines} == {"a.example", "crash1.example",
                                            "crash2.example"}
    # 连一行都没写完的孤儿:整文件皆残段,直接删,不碰按天文件
    tmp2 = root / "dns-20261210.ndjson.20261210-090000.tmp"
    tmp2.write_bytes(b'{"ts":"2026-12-10T09')
    rec2 = obs.recover_orphan_tmps(root)
    assert len(rec2) == 1 and rec2[0].rows == 0
    assert rec2[0].dropped_tail_bytes == len(b'{"ts":"2026-12-10T09')
    assert rec2[0].gzip_bytes == 0
    assert not tmp2.exists()
    assert len(read_gzip_lines(daily)) == 3
    # 新日期的 0 完整行孤儿:不凭空建出空按天文件(评审 P1-2)
    tmp4 = root / "dns-20261215.ndjson.20261215-080000.tmp"
    tmp4.write_bytes(obs.serialize_row(
        make_row("2026-12-15T08:05:00Z", "never.example"))[:25])
    rec4 = obs.recover_orphan_tmps(root)
    entries4 = [r for r in rec4 if r.tmp_name == tmp4.name]
    assert len(entries4) == 1
    assert entries4[0].rows == 0 and entries4[0].gzip_bytes == 0
    assert not tmp4.exists()
    assert not (root / "dns-20261215.ndjson.gz").exists()
    # 目录不存在:返回 [],不主动建目录
    missing = tmp_path / "nope"
    assert obs.recover_orphan_tmps(missing) == []
    assert not missing.exists()
    # 启动折盘链路(M7 变异钉):load_window 第 1 步自动回收孤儿临时文件
    tmp3 = root / "dns-20261211.ndjson.20261211-080000.tmp"
    tmp3.write_bytes(obs.serialize_row(
        make_row("2026-12-11T08:05:00Z", "via-load.example")) + b"\n")
    idx3 = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                           now_fn=lambda: utc(2026, 12, 12))
    idx3.load_window()
    assert not tmp3.exists()  # 折盘启动时已回收
    via = idx3.query_name("via-load.example")
    assert via["state"] == "history" and len(via["records"]) == 1
    assert via["records"][0]["last_seen"] == "2026-12-11T08:05:00Z"


def test_iter_daily_gzip_lines_skips_incomplete_member(tmp_path):
    """残缺末尾成员一行都不许吐(评审 P1-4):1 行完好成员 + 200 行
    拦腰截断(无 CRC32/ISIZE)的成员 → 只产出完好成员的 1 行。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    import io
    daily = write_rows(root, "20261210", "20261210-071000",
                       [make_row("2026-12-10T07:15:00Z", "good.example")])
    payload = b"".join(
        obs.serialize_row(make_row(
            f"2026-12-10T08:{i // 60:02d}:{i % 60:02d}Z",
            f"torn{i:03d}.example")) + b"\n"
        for i in range(200))
    torn = io.BytesIO()
    with gzip.GzipFile(fileobj=torn, mode="wb") as gz:
        gz.write(payload)
    with open(daily, "ab") as fh:
        fh.write(torn.getvalue()[:-20])   # 拦腰截断掉尾部 20 字节
    lines = list(obs.iter_daily_gzip_lines(daily))
    assert len(lines) == 1
    assert json.loads(lines[0])["name"] == "good.example"
    # 0 字节文件:0 行、无异常(修前误抛 _CorruptGzipTail(0))
    zero = root / "dns-20261209.ndjson.gz"
    zero.write_bytes(b"")
    assert list(obs.iter_daily_gzip_lines(zero)) == []
    # 截掉残缺尾后文件回到只剩完好成员,再追加新段可读
    assert obs.truncate_corrupt_gzip_tail(daily) > 0
    write_rows(root, "20261210", "20261210-090000",
               [make_row("2026-12-10T09:05:00Z", "after.example")])
    names = [json.loads(ln)["name"]
             for ln in obs.iter_daily_gzip_lines(daily)]
    assert names == ["good.example", "after.example"]


def test_iter_daily_gzip_lines_50k_lines_under_2s(tmp_path):
    """拆行耗时护栏(修批 2 P1-1):5 万行单成员文件完整产出 5 万行
    且耗时 < 2.0 秒。线性拆行实测 ~0.02 秒(帽的 1/100);修前逐行
    bytes 切片是平方级,评审实测 6 万行 18.25 秒,防止回退。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    lines = [obs.serialize_row(
        make_row("2026-12-10T07:15:00Z", f"bulk{i:05d}.example"))
        for i in range(50_000)]
    daily = root / "dns-20261210.ndjson.gz"
    daily.write_bytes(gzip.compress(b"".join(ln + b"\n" for ln in lines)))
    t0 = time.monotonic()
    out = list(obs.iter_daily_gzip_lines(daily))
    elapsed = time.monotonic() - t0
    assert len(out) == 50_000
    assert out[0] == lines[0] and out[-1] == lines[-1]
    assert elapsed < 2.0, f"50k lines took {elapsed:.2f}s (quadratic split?)"


def test_iter_daily_gzip_lines_boundary_semantics(tmp_path):
    """拆行边界语义钉死(修批 2 复审 P2-2,任务书 P1-1 第 2 点补留):
    末行无换行符不产、跨成员(跨块同理)拼完整行、空行照产 b""、
    空成员不产行。期望值按原拆行语义推定后写死。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    cases = [
        # 无尾换行 + 中间空行:split 出 b"b" 无换行留回 buf,不产
        (gzip.compress(b"a\n\nb"), [b"a", b""]),
        # 两个独立成员首尾相接,前员末行无换行 → 跨成员拼成一行
        (gzip.compress(b"part1") + gzip.compress(b"part2\n"),
         [b"part1part2"]),
        # 纯换行成员:产一个空行
        (gzip.compress(b"\n"), [b""]),
        # 空成员(合法 gzip,明文 0 字节):不产行
        (gzip.compress(b""), []),
    ]
    for i, (blob, expected) in enumerate(cases):
        daily = root / f"dns-2026121{i}.ndjson.gz"
        daily.write_bytes(blob)
        got = list(obs.iter_daily_gzip_lines(daily))
        assert got == expected, f"case {i} {blob!r}: got {got!r}"


def test_truncate_corrupt_gzip_tail(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    daily = write_rows(root, "20261210", "20261210-071000",
                       [make_row("2026-12-10T07:15:00Z", "a.example")])
    good_size = daily.stat().st_size
    # 末尾追加半截损坏 gzip 字节
    with open(daily, "ab") as fh:
        fh.write(b"\x1f\x8b\x08\x00truncated-garbage")
    dropped = obs.truncate_corrupt_gzip_tail(daily)
    assert dropped > 0
    assert daily.stat().st_size == good_size
    # 截掉坏尾后再追加新段,旧好段与新段全部可读
    write_rows(root, "20261210", "20261210-080000",
               [make_row("2026-12-10T08:05:00Z", "b.example")])
    lines = read_gzip_lines(daily)
    assert [ln["name"] for ln in lines] == ["a.example", "b.example"]
    # 完整无损 / 不存在的文件返回 0
    assert obs.truncate_corrupt_gzip_tail(daily) == 0
    assert obs.truncate_corrupt_gzip_tail(root / "missing.gz") == 0


def test_truncate_tail_with_silent_partial_header(tmp_path):
    """主会话补钉(评审后):完整成员后面拖着几个字节的新成员头
    (zlib 既不报错也不出明文)也算残缺尾。不判的话垃圾会留在文件
    里,下一轮追加在垃圾后面,再读时 zlib 把「垃圾 + 新成员」当成
    一个坏成员,截尾会把刚写进去的完好成员一起截掉。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    daily = write_rows(root, "20261210", "20261210-071000",
                       [make_row("2026-12-10T07:15:00Z", "a.example")])
    good_size = daily.stat().st_size
    with open(daily, "ab") as fh:
        fh.write(b"\x1f\x8b\x08\x00\x00")   # 5 字节:新成员的头没写完
    assert obs.truncate_corrupt_gzip_tail(daily) == 5
    assert daily.stat().st_size == good_size
    # 另一种:头写完了、压缩数据一个字节都没有
    with open(daily, "ab") as fh:
        fh.write(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03")
    assert obs.truncate_corrupt_gzip_tail(daily) == 10
    assert daily.stat().st_size == good_size
    write_rows(root, "20261210", "20261210-080000",
               [make_row("2026-12-10T08:05:00Z", "b.example")])
    lines = read_gzip_lines(daily)
    assert [ln["name"] for ln in lines] == ["a.example", "b.example"]


def test_window_filter_skips_out_of_window_files(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    now = utc(2026, 12, 11, 12, 0, 0)
    # 窗口内三天
    write_rows(root, "20261209", "20261209-071000",
               [make_row("2026-12-09T07:15:00Z", "d3.example")])
    write_rows(root, "20261210", "20261210-071000",
               [make_row("2026-12-10T07:15:00Z", "d2.example")])
    write_rows(root, "20261211", "20261211-071000",
               [make_row("2026-12-11T07:15:00Z", "d1.example")])
    # 窗口外更早的一天:塞一个明显名字;再把它改成不可读,若实现
    # 误开它会炸出 error 态(load_window 把严重 IO 异常记为 error)
    old_daily = write_rows(root, "20261001", "20261001-071000",
                           [make_row("2026-10-01T07:15:00Z", "ancient.example")])
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: now)
    idx.load_window()
    st = idx.stats()
    assert st["state"] == "ready"
    # 三个域名确实在索引里(修前只断言 name 回显,对不在索引的域名
    # 也恒真——评审 P2-2):无完成轮记账 → 各自 history 且恰 1 条
    for n in ("d1.example", "d2.example", "d3.example"):
        q = idx.query_name(n)
        assert q["state"] == "history" and q["total"] == 1, n
    assert idx.query_name("ancient.example")["state"] == "not_in_scope"
    assert st["names"] == 3 and st["entries"] == 3
    # 首见/末见秒戳精确到秒
    rec = idx.query_name("d2.example")["records"][0]
    assert rec["first_seen"] == rec["last_seen"] == "2026-12-10T07:15:00Z"
    # 窗口外文件根本不被打开:改成不可读后再折一遍,仍 ready
    old_daily.chmod(0o000)
    try:
        idx2 = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                               now_fn=lambda: now)
        idx2.load_window()
        assert idx2.stats()["state"] == "ready"
        assert idx2.query_name("ancient.example")["state"] == "not_in_scope"
    finally:
        old_daily.chmod(0o644)


def test_bad_rows_skipped_with_warning(tmp_path, caplog):
    root = tmp_path / "dns-obs"
    root.mkdir()
    daily = write_rows(root, "20261210", "20261210-071000",
                       [make_row("2026-12-10T07:15:00Z", "a.example")])
    obs.append_round_record(root, obs.make_round_record(
        round_id="20261210-070000", started_at="2026-12-10T07:00:00Z",
        finished_at="2026-12-10T09:00:00Z", state="done", duration_s=7200,
        rows=1))
    with open(daily, "ab") as fh:
        with gzip.GzipFile(fileobj=fh, mode="wb") as gz:
            gz.write(b"not-json\n" + b'{"ts": "2026-12-10T08:00:00Z"}\n'
                     + obs.serialize_row(make_row("2026-12-10T08:05:00Z",
                                                  "good.example")) + b"\n")
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11))
    idx.load_window()
    assert idx.stats()["state"] == "ready"
    assert idx.query_name("a.example")["state"] == "current"
    assert idx.query_name("good.example")["state"] == "current"
    assert any("bad row" in rec.message.lower() for rec in caplog.records)


# ── 4. 「当前」语义与半截轮规则 ───────────────────────────────


def _build_half_round_fixture(tmp_path):
    """R1 done / R2 partial / R3 cancelled / R4 failed 的合成盘面。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    rows_by_round = {
        "20261210-071000": ("20261210", "2026-12-10T07:10:00Z",
                            "2026-12-10T07:20:00Z", "done",
                            [make_row("2026-12-10T07:15:00Z", "a.example"),
                             make_row("2026-12-10T07:16:00Z", "b.example",
                                      value="5.6.7.8")]),
        "20261210-073000": ("20261210", "2026-12-10T07:30:00Z",
                            "2026-12-10T07:40:00Z", "partial",
                            [make_row("2026-12-10T07:35:00Z", "a.example"),
                             make_row("2026-12-10T07:36:00Z", "a.example",
                                      value="1.2.3.5")]),
        "20261210-083000": ("20261210", "2026-12-10T08:30:00Z",
                            "2026-12-10T08:40:00Z", "cancelled",
                            [make_row("2026-12-10T08:35:00Z", "a.example")]),
        "20261210-093000": ("20261210", "2026-12-10T09:30:00Z",
                            "2026-12-10T09:40:00Z", "failed",
                            [make_row("2026-12-10T09:35:00Z", "a.example",
                                      value="9.9.9.9")]),
    }
    for round_id, (day, started, finished, state, rows) in rows_by_round.items():
        write_rows(root, day, round_id, rows)
        obs.append_round_record(root, obs.make_round_record(
            round_id=round_id, started_at=started, finished_at=finished,
            state=state, duration_s=600, rows=len(rows)))
    return root, rows_by_round


def _snapshot(idx):
    """把 a/b 两个名字的全部条目投影成可比较的结构。"""
    out = {}
    for name in ("a.example", "b.example"):
        cur, hist = idx.records_for_name(name)
        out[name] = {
            "state": idx.query_name(name)["state"],
            "current": sorted((r["value"], r["observations"], r["last_seen"])
                              for r in cur),
            "history": sorted((r["value"], r["observations"], r["last_seen"])
                              for r in hist),
        }
    return out


def test_half_round_never_hijacks_current(tmp_path):
    root, _ = _build_half_round_fixture(tmp_path)
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11))
    idx.load_window()
    snap = _snapshot(idx)
    # a:1.2.3.4 经 R1(完成)与 cancelled 轮重复见 → 仍 current,
    # observations=3、last_seen 推进到 cancelled 轮时刻
    a_cur = dict((v, (o, ls)) for v, o, ls in snap["a.example"]["current"])
    assert "1.2.3.4" in a_cur
    assert a_cur["1.2.3.4"] == (3, "2026-12-10T08:35:00Z")
    # a:1.2.3.5 来自 partial(完成轮)→ current
    assert "1.2.3.5" in a_cur
    # a:9.9.9.9 来自 failed 半截轮 → 进索引但绝不冒充当前
    a_hist = dict((v, (o, ls)) for v, o, ls in snap["a.example"]["history"])
    assert a_hist.get("9.9.9.9") == (1, "2026-12-10T09:35:00Z")
    assert snap["a.example"]["state"] == "current"
    # b:只在 R1(旧完成轮)见过 → history
    assert snap["b.example"]["state"] == "history"
    assert snap["b.example"]["history"] == [("5.6.7.8", 1, "2026-12-10T07:16:00Z")]
    assert snap["b.example"]["current"] == []
    assert idx.stats()["state"] == "ready"


def test_cold_refold_matches_online_commit(tmp_path):
    """冷启动从盘重折一遍与在线 commit_round 逐条一致。"""
    root, rows_by_round = _build_half_round_fixture(tmp_path)
    now = utc(2026, 12, 11)
    cold = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                           now_fn=lambda: now)
    cold.load_window()
    online = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                             now_fn=lambda: now)
    for round_id, (day, started, finished, state, rows) in rows_by_round.items():
        record = obs.make_round_record(
            round_id=round_id, started_at=started, finished_at=finished,
            state=state, duration_s=600, rows=len(rows))
        online.commit_round(rows, round_record=record, now_utc=now)
    assert _snapshot(cold) == _snapshot(online)
    assert cold.stats() == online.stats()
    assert cold.last_round_summary() == online.last_round_summary()


# ── 5. 六态完整覆盖 ───────────────────────────────────────────


def test_six_states(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    now = utc(2026, 12, 11)
    # R1 done:cur.example A + nx.example NXDOMAIN;old.example(下轮不见)
    write_rows(root, "20261210", "20261210-071000",
               [make_row("2026-12-10T07:15:00Z", "cur.example"),
                make_row("2026-12-10T07:15:01Z", "nx.example", value=None,
                         ttl=None, rcode=3),
                make_row("2026-12-10T07:15:02Z", "old.example",
                         value="6.6.6.6")])
    obs.append_round_record(root, obs.make_round_record(
        round_id="20261210-071000", started_at="2026-12-10T07:10:00Z",
        finished_at="2026-12-10T07:20:00Z", state="done", duration_s=600,
        rows=3))
    # R2 done:cur.example 换地址(旧答案退历史),nx.example 仍 NXDOMAIN,
    # old.example 不再出现
    write_rows(root, "20261211", "20261211-071000",
               [make_row("2026-12-11T07:15:00Z", "cur.example",
                         value="7.7.7.7"),
                make_row("2026-12-11T07:15:01Z", "nx.example", value=None,
                         ttl=None, rcode=3)])
    obs.append_round_record(root, obs.make_round_record(
        round_id="20261211-071000", started_at="2026-12-11T07:10:00Z",
        finished_at="2026-12-11T07:20:00Z", state="done", duration_s=600,
        rows=2))
    obs.write_names_file(root, "20261211-071000",
                         ["pending.example", "cur.example"])
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30, now_fn=lambda: now)
    idx.load_window()
    # current(含最近一轮是 NXDOMAIN 的也算 current)
    nx = idx.query_name("nx.example")
    assert nx["state"] == "current"
    assert nx["records"][0]["rcode"] == 3 and nx["records"][0]["value"] is None
    assert nx["records"][0]["current"] is True
    # history:有记录但不在最近完成轮
    old = idx.query_name("old.example")
    assert old["state"] == "history"
    assert old["records"][0]["current"] is False
    # cur.example:7.7.7.7 current,6.6.6.6 退 history
    cur = idx.query_name("cur.example")
    assert cur["state"] == "current" and cur["total"] == 2
    assert [r["current"] for r in cur["records"]] == [True, False]
    # pending:在最新名单文件里但无记录
    assert idx.query_name("pending.example")["state"] == "pending"
    # not_in_scope:无记录且不在名单也不在证据索引
    assert idx.query_name("nowhere.example")["state"] == "not_in_scope"
    # in_evidence_store=True → pending
    assert idx.query_name("nowhere.example",
                          in_evidence_store=True)["state"] == "pending"
    # last_round_at = 最近完成轮 finished_at
    assert idx.query_name("cur.example")["last_round_at"] == \
        "2026-12-11T07:20:00Z"


def test_loading_and_not_applicable_states(tmp_path):
    release = threading.Event()
    entered = threading.Event()

    def hook():
        entered.set()
        release.wait(5.0)

    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11),
                          on_load_hook=hook)
    idx.start_background()
    try:
        assert entered.wait(5.0)
        # 线程被 hook 稳稳挡在折盘前:loading 态
        assert idx.stats()["state"] == "loading"
        q = idx.query_name("a.example")
        assert q["state"] == "loading" and q["records"] == []
        # not_applicable 优先于 loading
        na = idx.query_name("a.example", not_applicable=True)
        assert na["state"] == "not_applicable"
    finally:
        release.set()
        idx.stop()
        idx.join(5.0)
    assert idx.stats()["state"] == "ready"
    assert idx.query_name("a.example")["state"] == "not_in_scope"


def test_cutoff_clamped_to_epoch_base_for_max_window(tmp_path):
    """window_days=3650(合法上限)时窗口起点早于打包基准:钳到基准日,
    不抛 ValueError、load_window 正常 ready(评审 P1-3)。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    write_rows(root, "20261210", "20261210-071000",
               [make_row("2026-12-10T07:15:00Z", "a.example")])
    obs.append_round_record(root, obs.make_round_record(
        round_id="20261210-071000", started_at="2026-12-10T07:10:00Z",
        finished_at="2026-12-10T07:20:00Z", state="done", duration_s=600,
        rows=1))
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=3650,
                          now_fn=lambda: utc(2026, 12, 11))
    idx.load_window()
    assert idx.stats()["state"] == "ready"
    assert idx.query_name("a.example")["state"] == "current"


# ── 6. 条数上限 50 与排序 ─────────────────────────────────────


def test_history_limit_50_and_ordering(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    now = utc(2026, 12, 11)
    # 旧完成轮:65 条历史(末见时间错开)
    hist_rows = [
        make_row(f"2026-12-10T07:00:{s:02d}Z" if s < 60 else
                 f"2026-12-10T07:{s // 60:02d}:{s % 60:02d}Z",
                 "big.example", value=f"10.0.0.{s}")
        for s in range(1, 66)
    ]
    write_rows(root, "20261210", "20261210-071000", hist_rows)
    obs.append_round_record(root, obs.make_round_record(
        round_id="20261210-071000", started_at="2026-12-10T07:10:00Z",
        finished_at="2026-12-10T07:20:00Z", state="done", duration_s=600,
        rows=65))
    # 最近完成轮:3 条当前(1 CNAME + 2 A)
    write_rows(root, "20261211", "20261211-071000",
               [make_row("2026-12-11T07:15:00Z", "big.example", rtype="CNAME",
                         value="alias.example"),
                make_row("2026-12-11T07:15:01Z", "big.example",
                         value="10.9.9.2"),
                make_row("2026-12-11T07:15:02Z", "big.example",
                         value="10.9.9.1")])
    obs.append_round_record(root, obs.make_round_record(
        round_id="20261211-071000", started_at="2026-12-11T07:10:00Z",
        finished_at="2026-12-11T07:20:00Z", state="done", duration_s=600,
        rows=3))
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30, now_fn=lambda: now)
    idx.load_window()
    q = idx.query_name("big.example")
    assert q["state"] == "current"
    assert q["total"] == 68 and q["history_total"] == 65
    assert len(q["records"]) == 53  # 当前 3 全给 + 历史 50
    # 当前在前,且 CNAME 在 A 前(CNAME=0 < A=1),A 按值升序
    head = q["records"][:3]
    assert [r["rtype"] for r in head] == ["CNAME", "A", "A"]
    assert [r["value"] for r in head[1:]] == ["10.9.9.1", "10.9.9.2"]
    assert all(r["current"] for r in head)
    # 历史按 last_seen 从近到远,只取最近 50 条
    tail = q["records"][3:]
    assert len(tail) == 50
    last_seens = [obs.parse_utc_ts(r["last_seen"]) for r in tail]
    assert last_seens == sorted(last_seens, reverse=True)
    assert tail[0]["last_seen"] == "2026-12-10T07:01:05Z"  # 第 65 条(最新)
    assert all(not r["current"] for r in tail)
    # records_for_name 不截历史(供未来 D5 用;history_limit=None 也
    # 是同一条通路,评审 P2-7)
    cur, hist = idx.records_for_name("big.example")
    assert len(cur) == 3 and len(hist) == 65
    full = idx.query_name("big.example", history_limit=None)
    assert len(full["records"]) == 68 and full["history_total"] == 65


# ── 7. 窗口滚动驱逐与名单/记账文件 ────────────────────────────


def test_rounds_ledger_and_summary(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    recs = []
    for state, rid, hh in [
            ("done", "20261210-071000", "07"), ("partial", "20261210-083000", "08"),
            ("cancelled", "20261210-093000", "09"), ("failed", "20261210-103000", "10"),
            ("skipped", "20261210-113000", "11")]:
        rec = obs.make_round_record(
            round_id=rid, started_at=f"2026-12-10T{hh}:10:00Z",
            finished_at=f"2026-12-10T{hh}:20:00Z", state=state,
            duration_s=600,
            skip_reason="no resolver configured" if state == "skipped" else None,
            names_total=100, names_reached=90, names_unreached=10,
            answered=80, nxdomain=5, nodata=3, servfail=0, timeout=2,
            rows=88, file="dns-20261210.ndjson.gz", file_bytes=1234)
        obs.append_round_record(root, rec)
        recs.append(rec)
    back, corrupt = obs.read_rounds(root)
    assert corrupt == 0 and back == recs
    summary = obs.round_to_status_summary(back[-1])
    assert set(summary) == {
        "round_id", "state", "finished_at", "names_total", "names_reached",
        "answered", "nxdomain", "nodata", "servfail", "timeout", "rows",
        "duration_s"} and len(summary) == 12
    # 坏行跳过并计数
    with open(root / "rounds.ndjson", "ab") as fh:
        fh.write(b"{corrupt line\n")
        fh.write(b'{"round_id": "nope"}\n')
    back2, corrupt2 = obs.read_rounds(root)
    assert corrupt2 == 2 and len(back2) == 5
    # make_round_record 校验面
    with pytest.raises(ValueError):
        obs.make_round_record(round_id="bad", started_at="2026-12-10T07:10:00Z",
                              finished_at="2026-12-10T07:20:00Z", state="done",
                              duration_s=1)
    with pytest.raises(ValueError):
        obs.make_round_record(round_id="20261210-071000",
                              started_at="2026-12-10T07:10:00Z",
                              finished_at="2026-12-10T07:20:00Z",
                              state="unknown", duration_s=1)
    with pytest.raises(ValueError):
        obs.make_round_record(round_id="20261210-071000",
                              started_at="2026-12-10T07:10:00Z",
                              finished_at="2026-12-10T07:20:00Z",
                              state="skipped", duration_s=1)  # 缺 skip_reason
    with pytest.raises(ValueError):
        obs.make_round_record(round_id="20261210-071000",
                              started_at="2026-12-10T07:10:00Z",
                              finished_at="2026-12-10T07:20:00Z",
                              state="done", duration_s=-1)


def test_names_file_roundtrip(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    p1 = obs.write_names_file(root, "20261210-071000",
                              ["b.example", "a.example", "A.EXAMPLE.",
                               "a.example", "bad_"])
    assert obs.read_names_file(p1) == ["a.example", "b.example"]
    p2 = obs.write_names_file(root, "20261211-071000", ["c.example"])
    latest = obs.latest_names_file(root)
    assert latest == p2 and latest is not None
    assert obs.read_names_file(latest) == ["c.example"]
    assert obs.latest_names_file(tmp_path / "nope") is None


def test_window_eviction(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    now = utc(2026, 12, 11)
    write_rows(root, "20261210", "20261210-071000",
               [make_row("2026-12-10T07:15:00Z", "a.example"),
                make_row("2026-12-10T07:15:01Z", "b.example",
                         value="5.6.7.8")])
    obs.append_round_record(root, obs.make_round_record(
        round_id="20261210-071000", started_at="2026-12-10T07:10:00Z",
        finished_at="2026-12-10T07:20:00Z", state="done", duration_s=600,
        rows=2))
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30, now_fn=lambda: now)
    idx.load_window()
    assert idx.stats() == {"state": "ready", "window_days": 30,
                           "names": 2, "entries": 2}
    # 时钟跨过窗口边界(30 天后):条目全滑出
    evicted = idx.evict_older_than(now_utc=now + timedelta(days=40))
    assert evicted == 2
    assert idx.stats() == {"state": "ready", "window_days": 30,
                           "names": 0, "entries": 0}
    assert idx.query_name("a.example")["state"] == "not_in_scope"
    # 部分驱逐:两个名字一新一旧
    idx2 = obs.DnsObsIndex(data_dir=tmp_path, window_days=30, now_fn=lambda: now)
    idx2.load_window()
    old_ts = "2026-11-15T07:15:00Z"
    idx2.commit_round(
        [make_row(old_ts, "old.example")],
        round_record=obs.make_round_record(
            round_id="20261115-071000", started_at="2026-11-15T07:10:00Z",
            finished_at="2026-11-15T07:20:00Z", state="cancelled",
            duration_s=600),
        now_utc=now)
    assert idx2.stats()["entries"] == 3
    # 时钟 +8 天:cutoff = 11-20,old.example(11-15)滑出,a/b(12-10)保留
    evicted2 = idx2.evict_older_than(now_utc=now + timedelta(days=8))
    assert evicted2 == 1
    assert idx2.query_name("a.example")["state"] == "current"  # R1 done 仍当前
    assert idx2.query_name("old.example")["state"] == "not_in_scope"


# ── 8. 并发读安全 ─────────────────────────────────────────────


def test_concurrent_reads_during_fold(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    for day, rid, names in (
            ("20261209", "20261209-071000", ["c1.example", "c2.example"]),
            ("20261210", "20261210-071000", ["c3.example"]),
            ("20261211", "20261211-071000", ["c4.example", "c5.example"])):
        day_ymd = day
        write_rows(root, day_ymd, rid,
                   [make_row(f"{day[:4]}-{day[4:6]}-{day[6:]}T07:15:00Z", n)
                    for n in names])
    release = threading.Event()
    entered = threading.Event()

    def hook():
        entered.set()
        release.wait(30.0)

    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11),
                          on_load_hook=hook)
    idx.start_background()
    errors = []

    def reader():
        try:
            # 折盘切换期间持续读,读到 ready 才停(评审 P2-1:修前所有
            # 读线程在放行前就跑完,只测过静态 loading 态)
            # 读线程每圈让出一次(2026-12-12 #1093 的 CI 红在本文:两个核的
            # CI 机器上四个读线程紧挨着转,把折盘线程挤到读线程自己的
            # 5 秒期限之后,三个读线程报 reader never saw ready)。期限
            # 只是防死锁的保险,放宽到 30 秒;真卡死仍然会红。
            deadline = time.monotonic() + 30.0
            while idx.stats()["state"] != "ready":
                for name in ("c1.example", "c4.example", "zz.example"):
                    idx.query_name(name)
                    idx.stats()
                    idx.last_round_summary()
                time.sleep(0.001)
                if time.monotonic() > deadline:
                    errors.append(RuntimeError("reader never saw ready"))
                    return
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    try:
        assert entered.wait(30.0)
        threads = [threading.Thread(target=reader) for _ in range(4)]
        for t in threads:
            t.start()
        release.set()
        for t in threads:
            t.join(35.0)
        assert not any(t.is_alive() for t in threads), "读线程没退出"
        assert errors == []
    finally:
        idx.stop()
        idx.join(5.0)
    assert idx.stats()["names"] == 5
    assert idx.stats()["state"] == "ready"


# ── 环境旋钮 ──────────────────────────────────────────────────


def test_window_days_from_env(monkeypatch):
    monkeypatch.setenv("IP_RADAR_RESOLVE_WINDOW_DAYS", "7")
    assert obs.window_days_from_env() == 7
    monkeypatch.setenv("IP_RADAR_RESOLVE_WINDOW_DAYS", "")
    assert obs.window_days_from_env() == 30
    monkeypatch.setenv("IP_RADAR_RESOLVE_WINDOW_DAYS", "0")
    assert obs.window_days_from_env() == 30
    monkeypatch.setenv("IP_RADAR_RESOLVE_WINDOW_DAYS", "3651")
    assert obs.window_days_from_env() == 30
    monkeypatch.setenv("IP_RADAR_RESOLVE_WINDOW_DAYS", "abc")
    assert obs.window_days_from_env() == 30
    monkeypatch.delenv("IP_RADAR_RESOLVE_WINDOW_DAYS")
    assert obs.window_days_from_env() == 30
    assert obs.window_days_from_env({"IP_RADAR_RESOLVE_WINDOW_DAYS": "90"}) == 90


def test_default_singleton_lifecycle(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    try:
        idx = obs.start_background()
        assert obs.get_default_index() is idx
        _wait_ready(idx)  # 空目录折盘很快;不在 stop 前 join(评审 P2-1)
        # 再起:旧实例停,换新实例
        idx2 = obs.start_background()
        assert idx2 is not idx
        assert obs.get_default_index() is idx2
        _wait_ready(idx2)
        obs.reset_default()
        # reset 后新建的实例不是旧实例
        assert obs.get_default_index() is not idx2
    finally:
        obs.reset_default()


# ── 9. 修批补用例(评审 P1-3/P1-4/P2-3/P2-5/P2-6/P2-9)────────


def test_query_name_reports_error_state(tmp_path):
    """折盘失败的 error 态如实暴露,不冒充 not_in_scope / pending
    (评审 P2-3;第七种状态,给 D4 界面承接)。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    # 名单文件写成非 gzip 垃圾字节:第 4 步读名单必抛 BadGzipFile,
    # load_window 兜成 error 态——确定性触发,不依赖 chmod 权限语义
    (root / "names-20261211-071000.txt.gz").write_bytes(b"\x1f\x8bnot-gzip")
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11))
    idx.load_window()
    assert idx.stats()["state"] == "error"
    q = idx.query_name("a.example")
    assert q["state"] == "error"
    assert q["records"] == [] and q["total"] == 0
    cur, hist = idx.records_for_name("a.example")
    assert cur == [] and hist == []


def test_commit_round_skips_invalid_and_out_of_window_rows(tmp_path):
    """commit_round 逐行过 validate_row、窗口外跳过,names_in_round 过
    域名规范化(评审 P2-9①②③)。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    now = utc(2026, 12, 11)
    write_rows(root, "20261211", "20261211-071000",
               [make_row("2026-12-11T07:15:00Z", "base.example")])
    obs.append_round_record(root, obs.make_round_record(
        round_id="20261211-071000", started_at="2026-12-11T07:10:00Z",
        finished_at="2026-12-11T07:20:00Z", state="done", duration_s=600,
        rows=1))
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30, now_fn=lambda: now)
    idx.load_window()
    record = obs.make_round_record(
        round_id="20261211-080000", started_at="2026-12-11T08:00:00Z",
        finished_at="2026-12-11T08:10:00Z", state="done", duration_s=600)
    idx.commit_round(
        [make_row("2026-12-11T08:05:00Z", "NEW.EXAMPLE"),   # 未规范化 → 跳过
         make_row("2026-11-01T08:05:00Z", "old.example"),   # 窗口外 → 跳过
         make_row("2026-12-11T08:05:00Z", "old.example"),   # 窗口内,与上行同键
         make_row("2026-12-11T08:05:00Z", "new.example")],  # 合法 → 入表
        round_record=record,
        names_in_round=["new.example", "PENDING.EXAMPLE", "bad_"])
    st = idx.stats()
    assert st["names"] == 3 and st["entries"] == 3
    assert idx.query_name("new.example")["state"] == "current"
    assert idx.query_name("new.example")["last_round_at"] == \
        "2026-12-11T08:10:00Z"
    assert idx.query_name("base.example")["state"] == "history"
    # 窗口外同行必须被滤掉,不能并进同键条目拉低 first_seen、虚增
    # observations(commit_round 尾部的驱逐会把纯窗口外条目删掉,
    # 钉这条得靠同键合并被污染才红)
    q_old = idx.query_name("old.example")
    assert q_old["state"] == "current"
    assert q_old["records"][0]["observations"] == 1
    assert q_old["records"][0]["first_seen"] == \
        q_old["records"][0]["last_seen"] == "2026-12-11T08:05:00Z"
    # 名单规范化后进集合(查得到 = 存的是规范形)
    assert idx.in_last_round_names("pending.example") is True


def test_commit_round_validates_before_taking_read_lock(tmp_path):
    """校验在拿读锁 self._lock 之前(修批 2 P2-1):另一线程持 _lock
    不放,commit_round 批次最后一行是毒行(迭代到它才抛 ValueError)
    ——异常必须在校验阶段(拿锁前)2 秒内抛出,不等读锁。坏行本身
    仍是 skip 不抛(上一轮 P2-9 语义不变),毒行只是为在校验阶段
    制造一个异常来量「校验要不要等读锁」:修前校验在锁内,要先等
    持锁线程放行(~5 秒)才抛,超 2 秒帽变红(变异③)。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    now = utc(2026, 12, 11)
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: now)
    idx.load_window()
    st0 = idx.stats()
    record = obs.make_round_record(
        round_id="20261211-080000", started_at="2026-12-11T08:00:00Z",
        finished_at="2026-12-11T08:10:00Z", state="done", duration_s=600)

    def poison_rows():
        yield make_row("2026-12-11T08:05:00Z", "poison-bait.example")
        raise ValueError("poison row (validation timing probe)")

    lock_held = threading.Event()
    release_lock = threading.Event()

    def hold_lock():
        with idx._lock:
            lock_held.set()
            release_lock.wait(5.0)

    holder = threading.Thread(target=hold_lock)
    holder.start()
    try:
        assert lock_held.wait(5.0)
        t0 = time.monotonic()
        with pytest.raises(ValueError, match="poison row"):
            idx.commit_round(poison_rows(), round_record=record)
        elapsed = time.monotonic() - t0
        assert elapsed < 2.0, (
            f"validation waited on the read lock: raised after "
            f"{elapsed:.2f}s")
        # 抛出后持锁线程还占着锁(证明校验根本没碰 _lock;别的线程
        # 持有时 RLock 的非阻塞 acquire 必失败),索引态未被改动
        assert idx._lock.acquire(blocking=False) is False
        assert idx._entry_count == st0["entries"]
        assert idx._index_state == st0["state"]
    finally:
        release_lock.set()
        holder.join(5.0)
    assert not holder.is_alive()
    # 毒行异常没把 _fold_lock / _lock 漏掉不释放:持锁线程放行后,
    # 一批合法行提交必须成功
    idx.commit_round(
        [make_row("2026-12-11T08:06:00Z", "after.example")],
        round_record=record)
    st = idx.stats()
    assert st["state"] == "ready"
    assert idx.query_name("after.example")["state"] == "current"


class _PauseOnFoldFailure(logging.Handler):
    """捕获到折盘失败日志时阻塞放行线程,制造「except 块正在跑」的
    可观测窗口(修批 2 复审 P2-1 钉变异④)。只用 logging 公开接口,
    不碰任何私有名(补丁基线锁 191)。"""

    def __init__(self, release: threading.Event):
        super().__init__(level=logging.ERROR)
        self.hit = threading.Event()
        self._release = release

    def emit(self, record: logging.LogRecord) -> None:
        if "failed to load window" in record.getMessage():
            self.hit.set()
            self._release.wait(5.0)


def test_commit_during_failed_fold_cannot_resurrect_ready(tmp_path):
    """折盘异常切 "error" 与并发提交(修批 2 P2-2):折盘失败后完成
    的提交不许把 "error" 翻回 "ready"(commit_round 只把 "loading"
    翻 "ready"),最终态必须是 "error" 且提交的行已折进索引。
    修批 2 复审 P2-1 补变异④区分:折盘失败日志("failed to load
    window")处用 logging.Handler 阻塞 0.5 秒——except 块在互斥锁内
    (现行实现)时 commit_round 被 _fold_lock 挡住,阻塞窗口内提交
    线程完不成、中途状态是 "loading";变异④(try/except 挪回锁外)
    时提交线程在窗口内冲进临界区完成提交,中途状态是瞬态假
    "ready"。终态碰巧同是 "error",所以只断终态的旧写法钉不住。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    entered = threading.Event()
    fail_now = threading.Event()
    release = threading.Event()
    pauser = _PauseOnFoldFailure(release)

    def hook():
        # 等测试线程放行后才抛,不靠定时器竞速。原写法是两个 5 秒定时器
        # 赛跑(这里的等待与下面 pauser.hit.wait 各 5 秒,几乎同时起跑),
        # 机器一载、折盘线程晚醒几毫秒就红(CI 两连红,本地负载下六跑四红)。
        entered.set()
        fail_now.wait(15.0)
        raise RuntimeError("fold probe failure")

    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11),
                          on_load_hook=hook)
    record = obs.make_round_record(
        round_id="20261211-080000", started_at="2026-12-11T08:00:00Z",
        finished_at="2026-12-11T08:10:00Z", state="done", duration_s=600)
    fold_logger = logging.getLogger("ipdb._dns_obs")
    fold_logger.addHandler(pauser)
    idx.start_background()
    try:
        assert entered.wait(5.0)
        committer = threading.Thread(target=lambda: idx.commit_round(
            [make_row("2026-12-11T08:05:00Z", "during.example")],
            round_record=record))
        committer.start()
        fail_now.set()                # 提交线程已在路上,这时才让折盘失败
        assert pauser.hit.wait(5.0)   # except 块已进入日志处理器(阻塞中)
        # 阻塞窗口(上限 0.5 秒)内给提交线程机会:互斥锁还被折盘线程
        # 持有,正常实现下它完不成;变异④下它直接完成
        deadline = time.monotonic() + 0.5
        while committer.is_alive() and time.monotonic() < deadline:
            time.sleep(0.02)
        sneaked_in = not committer.is_alive()
        mid_state = idx.stats()["state"]
        release.set()
        committer.join(5.0)
        assert not committer.is_alive()
    finally:
        fold_logger.removeHandler(pauser)
        release.set()
        idx.stop()
        idx.join(5.0)
    assert not sneaked_in, ("commit_round 在折盘失败日志阻塞窗口内就完成"
                            "了提交(try/except 挪回互斥锁外的变异④);"
                            f"中途状态={mid_state!r}")
    assert mid_state != "ready", "阻塞窗口内出现瞬态假 ready(变异④)"
    st = idx.stats()
    assert st["state"] == "error"
    assert st["entries"] == 1   # 提交的行照常折进索引,没被丢


def test_commit_round_survives_concurrent_fold(tmp_path):
    """折盘期间提交的一轮在折盘结束后仍在(评审 P2-9④ 折盘/提交互斥)。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    write_rows(root, "20261210", "20261210-071000",
               [make_row("2026-12-10T07:15:00Z", "disk.example")])
    obs.append_round_record(root, obs.make_round_record(
        round_id="20261210-071000", started_at="2026-12-10T07:10:00Z",
        finished_at="2026-12-10T07:20:00Z", state="done", duration_s=600,
        rows=1))
    release = threading.Event()
    entered = threading.Event()

    def hook():
        entered.set()
        release.wait(5.0)

    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11),
                          on_load_hook=hook)
    idx.start_background()
    record = obs.make_round_record(
        round_id="20261211-080000", started_at="2026-12-11T08:00:00Z",
        finished_at="2026-12-11T08:10:00Z", state="done", duration_s=600)
    try:
        assert entered.wait(5.0)
        committer = threading.Thread(target=lambda: idx.commit_round(
            [make_row("2026-12-11T08:05:00Z", "online.example")],
            round_record=record))
        committer.start()
        # 负向断言:提交线程必须还卡在互斥锁上(折盘未放行)。没有「已卡上
        # 锁」的可见信号,只能等一段墙钟再验证它没跑完;秒数取折盘钩子
        # 5s 持锁窗的零头,远小于 release.wait 的时限,任何提前完成都是真红。
        _MUTEX_BLOCK_PROBE_S = 0.1
        time.sleep(_MUTEX_BLOCK_PROBE_S)
        # 折盘未放行,提交在互斥锁上等(不被折盘末尾换引用冲掉的机制)
        assert committer.is_alive()
        release.set()
        committer.join(5.0)
        assert not committer.is_alive()
    finally:
        idx.stop()
        idx.join(5.0)
    assert idx.stats()["state"] == "ready"
    assert idx.query_name("online.example")["state"] == "current"
    assert idx.query_name("disk.example")["state"] == "history"


def test_last_round_at_matches_sorted_last_done_interval(tmp_path):
    """乱序写入的记账行:current_rk 与 last_round_at 同取排序后末项
    (评审 P2-5;修前 last_round_at 按文件读取顺序,会错配成 R1)。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    # R1(12-10)只见 old.example;R2(12-11)只见 new.example
    write_rows(root, "20261210", "20261210-071000",
               [make_row("2026-12-10T07:15:00Z", "old.example",
                         value="6.6.6.6")])
    write_rows(root, "20261211", "20261211-071000",
               [make_row("2026-12-11T07:15:00Z", "new.example")])
    # 记账乱序追加:先写 R2 再写 R1
    obs.append_round_record(root, obs.make_round_record(
        round_id="20261211-071000", started_at="2026-12-11T07:10:00Z",
        finished_at="2026-12-11T07:20:00Z", state="done", duration_s=600,
        rows=1))
    obs.append_round_record(root, obs.make_round_record(
        round_id="20261210-071000", started_at="2026-12-10T07:10:00Z",
        finished_at="2026-12-10T07:20:00Z", state="done", duration_s=600,
        rows=1))
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 12))
    idx.load_window()
    q = idx.query_name("new.example")
    assert q["state"] == "current"
    # current 来自 R2,last_round_at 必须同为 R2 的 finished_at
    assert q["last_round_at"] == "2026-12-11T07:20:00Z"
    assert idx.query_name("old.example")["state"] == "history"


def test_input_validation_caps_and_types(tmp_path):
    """三处输入校验缺口(评审 P2-6):32 位偏移上限、duration_s 类型、
    write_names_file 的 round_id 格式。"""
    # parse_utc_ts:2156 年后拒绝(修前静默回绕成过去时刻)
    with pytest.raises(ValueError):
        obs.parse_utc_ts("2200-01-01T00:00:00Z")
    top = datetime.fromtimestamp(
        obs.OBS_EPOCH_BASE + 0xFFFFFFFF, tz=timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert obs.parse_utc_ts(top) == 0xFFFFFFFF
    good = dict(
        round_id="20261210-071000", started_at="2026-12-10T07:10:00Z",
        finished_at="2026-12-10T07:20:00Z", state="done")
    for bad in (True, float("nan"), float("inf"), "600"):
        with pytest.raises(ValueError):
            obs.make_round_record(**good, duration_s=bad)
    # append_round_record 同样拒(bad_rec 绕开构造口的防线后,
    # make_round_record 复检 + json.dumps allow_nan=False 双保险)
    bad_rec = obs.make_round_record(**good, duration_s=1)
    bad_rec["duration_s"] = float("nan")
    with pytest.raises(ValueError):
        obs.append_round_record(tmp_path, bad_rec)
    with pytest.raises(ValueError):
        obs.write_names_file(tmp_path, "bad-id", ["a.example"])
