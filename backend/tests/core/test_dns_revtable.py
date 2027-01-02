"""#678 R1b:「地址 → 名字」反向表与别名反向表(design.md §2.2 / §7.2
用例 3、4、12;任务书 §5 用例表 T1–T10)。

硬规则:本文件绝不对任何带下划线开头的名字做 monkeypatch.setattr /
patch;时钟、数据目录、门槛字节数一律经构造参数注入,零私名 patch
(补丁基线锁 191)。测试全部走公开口(names_for_address /
aliases_for_name / reverse_stats / query_name / stats)。零外网。
"""
import ast
import inspect
import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ipdb import _dns as obs
from tests._wait import wait_until


def make_row(ts, name, rtype="A", value="1.2.3.4", ttl=300, rcode=0,
             resolver="unbound"):
    return {"ts": ts, "name": name, "rtype": rtype, "value": value,
            "ttl": ttl, "rcode": rcode, "resolver": resolver}


def utc(*args):
    return datetime(*args, tzinfo=timezone.utc)


def write_rows(root: Path, day_ymd: str, round_id: str, rows) -> Path:
    w = obs.RoundRowWriter(root, day_ymd, round_id)
    for r in rows:
        w.write_row(r)
    return w.commit()[0]


def read_gzip_lines(path: Path) -> list[dict]:
    import gzip
    import json
    return [json.loads(ln) for ln in gzip.open(path, "rb").read()
            .decode("utf-8").splitlines() if ln.strip()]


def done_record(round_id: str, started: str, finished: str, rows: int):
    return obs.make_round_record(
        round_id=round_id, started_at=started, finished_at=finished,
        state="done", duration_s=600, rows=rows)


def count_pairs(idx, names):
    """经公开口数「(名字, 地址)」与「(名字, CNAME 目标)」对:正向每条
    rcode==0 且 value 非空的 A/AAAA/CNAME 记录恰对应反向表一对
    (双射)。"""
    addr = alias = 0
    for n in names:
        cur, hist = idx.records_for_name(n)
        for r in cur + hist:
            if r["rcode"] == 0 and r["value"]:
                if r["rtype"] in ("A", "AAAA"):
                    addr += 1
                elif r["rtype"] == "CNAME":
                    alias += 1
    return addr, alias


# ── T1:三种 rtype 往返 + 冷折与在线提交一致 ───────────────────


def test_t1_roundtrip_three_rtypes_cold_fold_matches_commit(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    rows = [
        make_row("2026-12-10T08:05:00Z", "a.example"),
        make_row("2026-12-10T08:06:00Z", "a.example"),
        make_row("2026-12-10T08:05:01Z", "a6.example", rtype="AAAA",
                 value="2001:db8::1"),
        make_row("2026-12-10T08:05:02Z", "cdn.example", rtype="CNAME",
                 value="Target.Example.NET."),
        make_row("2026-12-10T08:05:03Z", "b.example", value="5.6.7.8"),
        # 共享地址多元素桶(P1-2):完整摆法 bisect_left 命中旧项后
        # 原地覆写打包整数的那条路径,靠中间和末位名字的二轮再观测钉住
        make_row("2026-12-10T08:05:04Z", "c1.example", value="9.9.8.7"),
        make_row("2026-12-10T08:05:05Z", "c2.example", value="9.9.8.7"),
        make_row("2026-12-10T08:05:06Z", "c3.example", value="9.9.8.7"),
        make_row("2026-12-10T08:05:07Z", "c6a.example", rtype="AAAA",
                 value="2001:db8::9:9"),
        make_row("2026-12-10T08:05:08Z", "c6b.example", rtype="AAAA",
                 value="2001:db8::9:9"),
        make_row("2026-12-10T08:05:09Z", "c6c.example", rtype="AAAA",
                 value="2001:db8::9:9"),
    ]
    write_rows(root, "20261210", "20261210-080000", rows)
    rec = done_record("20261210-080000", "2026-12-10T08:00:00Z",
                      "2026-12-10T08:10:00Z", rows=len(rows))
    obs.append_round_record(root, rec)
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11))
    idx.load_window()

    st, total, items = idx.names_for_address("1.2.3.4")
    assert (st, total) == ("ok", 1)
    it = items[0]
    assert it["name"] == "a.example"
    # 同 (名字, 地址) 两次观测不产生重复项,次数累加
    assert it["observations"] == 2 and it["current"] is True
    # 与正向表 query_name 逐字段一致
    arec = [r for r in idx.query_name("a.example")["records"]
            if r["rtype"] == "A"][0]
    for k in ("first_seen", "last_seen", "observations", "ttl", "current"):
        assert it[k] == arec[k], k

    st6, total6, items6 = idx.names_for_address("2001:db8::1")
    assert (st6, total6) == ("ok", 1) and items6[0]["name"] == "a6.example"
    stc, totalc, itemsc = idx.aliases_for_name("target.example.net")
    assert (stc, totalc) == ("ok", 1) and itemsc[0]["name"] == "cdn.example"
    # 别名条与正向 CNAME 条一致
    crec = [r for r in idx.query_name("cdn.example")["records"]
            if r["rtype"] == "CNAME"][0]
    for k in ("first_seen", "last_seen", "observations", "ttl", "current"):
        assert itemsc[0][k] == crec[k], k

    # 在线提交路径与冷折逐字段一致
    live_root = tmp_path / "live" / "dns-obs"
    live_root.mkdir(parents=True)
    idx2 = obs.DnsObsIndex(data_dir=tmp_path / "live", window_days=30,
                           now_fn=lambda: utc(2026, 12, 11))
    idx2.commit_round(rows, round_record=rec, now_utc=utc(2026, 12, 11))
    for addr in ("1.2.3.4", "5.6.7.8", "2001:db8::1"):
        assert idx2.names_for_address(addr) == idx.names_for_address(addr)
    assert idx2.aliases_for_name("target.example.net") == \
        idx.aliases_for_name("target.example.net")
    assert idx2.reverse_stats()["addr_pairs"] == \
        idx.reverse_stats()["addr_pairs"]

    # 二轮再观测共享桶里排中间与末尾的域名(不同时间戳、不同 TTL;
    # P1-2):冷折(load_window 重折)与在线提交(commit_round)两条
    # 路都走,断言反向条原地覆写刷新且与正向逐字段一致
    round2_rows = [
        make_row("2026-12-10T09:05:00Z", "c2.example", value="9.9.8.7",
                 ttl=77),
        make_row("2026-12-10T09:06:00Z", "c3.example", value="9.9.8.7",
                 ttl=88),
        make_row("2026-12-10T09:07:00Z", "c6b.example", rtype="AAAA",
                 value="2001:db8::9:9", ttl=177),
        make_row("2026-12-10T09:08:00Z", "c6c.example", rtype="AAAA",
                 value="2001:db8::9:9", ttl=188),
    ]
    write_rows(root, "20261210", "20261210-090000", round2_rows)
    rec2 = done_record("20261210-090000", "2026-12-10T09:00:00Z",
                       "2026-12-10T09:10:00Z", rows=len(round2_rows))
    obs.append_round_record(root, rec2)
    idx.load_window()   # 冷折重折,两轮都进表
    idx2.commit_round(round2_rows, round_record=rec2,
                      now_utc=utc(2026, 12, 11))
    expectations = {
        "9.9.8.7": {"c2.example": (77, "2026-12-10T09:05:00Z"),
                    "c3.example": (88, "2026-12-10T09:06:00Z")},
        "2001:db8::9:9": {"c6b.example": (177, "2026-12-10T09:07:00Z"),
                          "c6c.example": (188, "2026-12-10T09:08:00Z")},
    }
    for addr, exp in expectations.items():
        st, total, items = idx.names_for_address(addr)
        assert (st, total) == ("ok", 3)
        names = [it["name"] for it in items]
        assert names == sorted(names)   # 存活列表仍按名字升序
        by = {it["name"]: it for it in items}
        for n, (ttl, last_seen) in exp.items():
            it = by[n]
            assert it["observations"] == 2 and it["ttl"] == ttl, n
            assert it["last_seen"] == last_seen and it["current"] is True, n
            arec = [r for r in idx.query_name(n)["records"]
                    if r["value"] == addr][0]
            for k in ("first_seen", "last_seen", "observations", "ttl",
                      "current"):
                assert it[k] == arec[k], (n, k)
        # 未再观测的首位名字保持第一轮原值;总对数没涨重复项
        first = by[names[0]]
        assert first["observations"] == 1 and first["current"] is False
    for addr in expectations:
        assert idx2.names_for_address(addr) == idx.names_for_address(addr)


# ── T2:NXDOMAIN 与 nodata 过滤 ────────────────────────────────


def test_t2_nxdomain_and_nodata_never_enter_reverse(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    rows = [
        make_row("2026-12-10T08:05:00Z", "gone.example", value=None,
                 ttl=None, rcode=3),
        make_row("2026-12-10T08:05:01Z", "nodata.example", value=None,
                 ttl=None),
    ]
    write_rows(root, "20261210", "20261210-080000", rows)
    obs.append_round_record(root, done_record(
        "20261210-080000", "2026-12-10T08:00:00Z",
        "2026-12-10T08:10:00Z", rows=len(rows)))
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11))
    idx.load_window()
    # 两者都在正向表里可见(rcode 3 与 nodata 各一条)
    gone = idx.query_name("gone.example")
    assert gone["state"] == "current"
    assert any(r["rcode"] == 3 for r in gone["records"])
    nodata = idx.query_name("nodata.example")
    assert any(r["rcode"] == 0 and r["value"] is None
               for r in nodata["records"])
    # 反向表零污染
    rs = idx.reverse_stats()
    assert rs["addr_pairs"] == 0 and rs["alias_pairs"] == 0
    assert rs["ipv4_keys"] == 0 and rs["ipv6_keys"] == 0
    assert rs["alias_keys"] == 0
    assert idx.names_for_address("9.9.9.9") == ("ok", 0, [])
    assert idx.aliases_for_name("target.example") == ("ok", 0, [])


# ── T3:地址规范化、IPv4/IPv6 分离与入参校验 ───────────────────


def test_t3_normalization_family_separation_and_validation(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    rows = [
        # 未压缩 AAAA 写法,落盘规范化成压缩形
        make_row("2026-12-10T08:05:00Z", "a6.example", rtype="AAAA",
                 value="2001:0DB8:0000:0000:0000:0000:0000:0001"),
        # v4 映射的 AAAA:压缩形 ::ffff:102:304,归 IPv6 表
        make_row("2026-12-10T08:05:01Z", "mapped.example", rtype="AAAA",
                 value="::ffff:1.2.3.4"),
        # 普通 A
        make_row("2026-12-10T08:05:02Z", "a.example", value="1.2.3.4"),
        # CNAME 目标大写带尾点
        make_row("2026-12-10T08:05:03Z", "cn.example", rtype="CNAME",
                 value="CDN.Example.NET."),
    ]
    write_rows(root, "20261210", "20261210-080000", rows)
    obs.append_round_record(root, done_record(
        "20261210-080000", "2026-12-10T08:00:00Z",
        "2026-12-10T08:10:00Z", rows=len(rows)))
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11))
    idx.load_window()
    # 大写 / 展开形查询都归到压缩小写键
    for q in ("2001:DB8::1", "2001:db8:0:0:0:0:0:1", "2001:db8::1"):
        st, total, items = idx.names_for_address(q)
        assert (st, total) == ("ok", 1) and items[0]["name"] == "a6.example", q
    # ::ffff:1.2.3.4(AAAA)与 1.2.3.4(A)互不串表
    st, total, items = idx.names_for_address("::ffff:1.2.3.4")
    assert (st, total) == ("ok", 1) and items[0]["name"] == "mapped.example"
    st, total, items = idx.names_for_address("1.2.3.4")
    assert (st, total) == ("ok", 1) and items[0]["name"] == "a.example"
    rs = idx.reverse_stats()
    assert rs["ipv4_keys"] == 1 and rs["ipv6_keys"] == 2
    # CNAME 目标大写带尾点可命中
    st, total, items = idx.aliases_for_name("CDN.Example.NET.")
    assert (st, total) == ("ok", 1) and items[0]["name"] == "cn.example"
    # 入参校验:非法 IP / scope_id / int 地址 / bool / 非法域名 / 分页参数
    with pytest.raises(ValueError):
        idx.names_for_address(123)
    with pytest.raises(ValueError):
        idx.names_for_address("not-an-ip")
    with pytest.raises(ValueError):
        idx.names_for_address("fe80::1%eth0")
    with pytest.raises(ValueError):
        idx.names_for_address("1.2.3.4", offset=-1)
    with pytest.raises(ValueError):
        idx.names_for_address("1.2.3.4", limit=0)
    with pytest.raises(ValueError):
        idx.names_for_address("1.2.3.4", offset=True)
    with pytest.raises(ValueError):
        idx.names_for_address("1.2.3.4", limit=True)
    with pytest.raises(ValueError):
        idx.aliases_for_name("bad_")
    with pytest.raises(ValueError):
        idx.aliases_for_name(123)
    with pytest.raises(ValueError):
        idx.aliases_for_name("x.example", offset=-1)
    with pytest.raises(ValueError):
        idx.aliases_for_name("x.example", limit=0)


# ── T4:当前与历史(design.md §7.2 用例 4)──────────────────────


def test_t4_current_vs_history_and_half_round(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    r1_rows = [make_row("2026-12-10T08:05:00Z", "a.example"),
               make_row("2026-12-10T08:05:01Z", "c.example",
                        value="9.9.9.9")]
    write_rows(root, "20261210", "20261210-080000", r1_rows)
    obs.append_round_record(root, done_record(
        "20261210-080000", "2026-12-10T08:00:00Z",
        "2026-12-10T08:10:00Z", rows=len(r1_rows)))
    r2_rows = [make_row("2026-12-10T09:05:00Z", "b.example",
                        value="5.6.7.8"),
               make_row("2026-12-10T09:05:01Z", "c.example",
                        value="9.9.9.9")]
    write_rows(root, "20261210", "20261210-090000", r2_rows)
    obs.append_round_record(root, done_record(
        "20261210-090000", "2026-12-10T09:00:00Z",
        "2026-12-10T09:10:00Z", rows=len(r2_rows)))
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11))
    idx.load_window()
    # a 上一轮(08 时)之后再没见过:退回 current=False
    assert idx.names_for_address("1.2.3.4")[2][0]["current"] is False
    # c 最近一轮(09 时)还见到:current=True
    assert idx.names_for_address("9.9.9.9")[2][0]["current"] is True
    assert idx.names_for_address("5.6.7.8")[2][0]["current"] is True
    # 半截轮(cancelled)进反向表、current=False 且不覆盖旧当前
    half_rows = [make_row("2026-12-10T09:35:00Z", "a.example"),
                 make_row("2026-12-10T09:35:01Z", "half.example",
                          value="6.6.6.6")]
    write_rows(root, "20261210", "20261210-093000", half_rows)
    obs.append_round_record(root, obs.make_round_record(
        round_id="20261210-093000", started_at="2026-12-10T09:30:00Z",
        finished_at="2026-12-10T09:40:00Z", state="cancelled",
        duration_s=600, rows=len(half_rows)))
    idx2 = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                           now_fn=lambda: utc(2026, 12, 11))
    idx2.load_window()
    st, total, items = idx2.names_for_address("6.6.6.6")
    assert (st, total) == ("ok", 1)
    assert items[0]["name"] == "half.example" and items[0]["current"] is False
    # a 被 cancelled 轮覆盖:current 仍 False(done_rk=0 不换当前)
    assert idx2.names_for_address("1.2.3.4")[2][0]["current"] is False
    # c 未被半截轮碰:current 仍 True(不覆盖旧当前)
    c_it = idx2.names_for_address("9.9.9.9")[2][0]
    assert c_it["current"] is True and c_it["observations"] == 2


# ── T5:窗口滚动三表一致(design.md §7.2 用例 12)───────────────


def test_t5_window_roll_evicts_all_three_tables(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    # 第一折时钟取 12-09:cutoff 日 = 11-10,第 1 天(11-10)的行在窗内;
    # 推进到 12-11 后 cutoff 日 = 11-12,第 1 天条目滑出
    now = utc(2026, 12, 9)
    day1_rows = [
        make_row("2026-11-10T08:05:00Z", "old.example", value="3.3.3.3"),
        make_row("2026-11-10T08:05:01Z", "duo.example", value="4.4.4.4"),
        make_row("2026-11-10T08:05:02Z", "alias.example", rtype="CNAME",
                 value="target.example"),
        # 共享桶(P1-1):驱逐的 dead_* 收集、一次过滤、部分驱逐、
        # 整桶清零与 IPv6 分支全靠这几组多元素桶跑到
        make_row("2026-11-10T08:05:03Z", "s1.example", value="8.8.4.4"),
        make_row("2026-11-10T08:05:04Z", "s2.example", value="8.8.4.4"),
        make_row("2026-11-10T08:05:05Z", "s3.example", value="8.8.4.4"),
        make_row("2026-11-10T08:05:06Z", "s6old.example", rtype="AAAA",
                 value="2001:db8::9:9"),
        make_row("2026-11-10T08:05:07Z", "s6new.example", rtype="AAAA",
                 value="2001:db8::9:9"),
        make_row("2026-11-10T08:05:08Z", "al1.example", rtype="CNAME",
                 value="shared-target.example"),
        make_row("2026-11-10T08:05:09Z", "al2.example", rtype="CNAME",
                 value="shared-target.example"),
        make_row("2026-11-10T08:05:10Z", "al3.example", rtype="CNAME",
                 value="shared-target.example"),
        # 全过期的双元素共享桶:驱逐后键整个删掉
        make_row("2026-11-10T08:05:11Z", "g1.example", value="9.9.9.9"),
        make_row("2026-11-10T08:05:12Z", "g2.example", value="9.9.9.9"),
    ]
    write_rows(root, "20261110", "20261110-080000", day1_rows)
    obs.append_round_record(root, done_record(
        "20261110-080000", "2026-11-10T08:00:00Z",
        "2026-11-10T08:10:00Z", rows=len(day1_rows)))
    fresh_rows = [
        make_row("2026-12-09T08:05:00Z", "duo.example", value="5.5.5.5"),
        # 存活成员续命(P1-1):共享桶里不续命的成员滑出窗口
        make_row("2026-12-09T08:05:01Z", "s2.example", value="8.8.4.4"),
        make_row("2026-12-09T08:05:02Z", "s3.example", value="8.8.4.4"),
        make_row("2026-12-09T08:05:03Z", "s6new.example", rtype="AAAA",
                 value="2001:db8::9:9"),
        make_row("2026-12-09T08:05:04Z", "al2.example", rtype="CNAME",
                 value="shared-target.example"),
        make_row("2026-12-09T08:05:05Z", "al3.example", rtype="CNAME",
                 value="shared-target.example"),
    ]
    write_rows(root, "20261209", "20261209-080000", fresh_rows)
    obs.append_round_record(root, done_record(
        "20261209-080000", "2026-12-09T08:00:00Z",
        "2026-12-09T08:10:00Z", rows=len(fresh_rows)))
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: now)
    idx.load_window()
    # 驱逐前:地址对 10(v4 8 + v6 2)、别名对 4,共享桶全员在册
    rs = idx.reverse_stats()
    assert rs["addr_pairs"] == 10 and rs["alias_pairs"] == 4
    st, total, items = idx.names_for_address("8.8.4.4")
    assert (st, total) == ("ok", 3)
    before_files = {p.name: read_gzip_lines(p)
                    for p in sorted(root.glob("dns-*.ndjson.gz"))}

    # 第 31 天推进:新日界文件 + 提交(commit_round 尾部自动驱逐)
    now2 = utc(2026, 12, 11)
    d31_rows = [make_row("2026-12-11T08:05:00Z", "fresh.example",
                         value="7.7.7.7")]
    write_rows(root, "20261211", "20261211-080000", d31_rows)
    obs.append_round_record(root, done_record(
        "20261211-080000", "2026-12-11T08:00:00Z",
        "2026-12-11T08:10:00Z", rows=len(d31_rows)))
    idx.commit_round(d31_rows, round_record=done_record(
        "20261211-080000", "2026-12-11T08:00:00Z",
        "2026-12-11T08:10:00Z", rows=len(d31_rows)), now_utc=now2)
    # 第 1 天(11-10)的条目从正向、地址反向、别名反向同时消失
    assert idx.query_name("old.example")["state"] == "not_in_scope"
    assert idx.names_for_address("3.3.3.3") == ("ok", 0, [])
    assert idx.names_for_address("4.4.4.4") == ("ok", 0, [])
    assert idx.aliases_for_name("target.example") == ("ok", 0, [])
    # 共享 IPv4 桶部分驱逐:只剩存活成员,且仍按名字升序(P1-1)
    st, total, items = idx.names_for_address("8.8.4.4")
    assert (st, total) == ("ok", 2)
    assert [it["name"] for it in items] == ["s2.example", "s3.example"]
    # 共享 IPv6 桶:过期成员删、存活成员留
    st, total, items = idx.names_for_address("2001:db8::9:9")
    assert (st, total) == ("ok", 1) and items[0]["name"] == "s6new.example"
    # 共享别名桶部分驱逐
    st, total, items = idx.aliases_for_name("shared-target.example")
    assert (st, total) == ("ok", 2)
    assert [it["name"] for it in items] == ["al2.example", "al3.example"]
    # 全过期的双元素共享桶:键整个删掉
    assert idx.names_for_address("9.9.9.9") == ("ok", 0, [])
    # 同域双地址只过期一个:活地址保留
    st, total, items = idx.names_for_address("5.5.5.5")
    assert (st, total) == ("ok", 1) and items[0]["name"] == "duo.example"
    duo = idx.query_name("duo.example")
    duo_vals = [r["value"] for r in duo["records"]]
    assert "5.5.5.5" in duo_vals and "4.4.4.4" not in duo_vals
    # 计数口径:正向 7 条(duo、fresh、s2、s3、s6new、al2、al3),
    # 反向 5 对、2 别名(P1-1)
    assert idx.stats() == {"state": "ready", "window_days": 30,
                           "names": 7, "entries": 7}
    rs = idx.reverse_stats()
    assert rs["addr_pairs"] == 5 and rs["alias_pairs"] == 2
    assert rs["ipv4_keys"] == 3 and rs["ipv6_keys"] == 1
    assert rs["alias_keys"] == 1
    # reverse_stats 计数与公开口逐地址/逐名字数出来的实数相等(P1-1)
    known = ["duo.example", "fresh.example", "s2.example", "s3.example",
             "s6new.example", "al2.example", "al3.example"]
    addr_n, alias_n = count_pairs(idx, known)
    assert rs["addr_pairs"] == addr_n and rs["alias_pairs"] == alias_n
    # 0 驱逐调用不报错
    assert idx.evict_older_than(now_utc=now2) == 0
    # 磁盘按天文件逐行未动(第 31 天文件是新写的,不在对拍面)
    for name, lines in before_files.items():
        assert read_gzip_lines(root / name) == lines, name


# ── T6:100 MB 门槛切换 ────────────────────────────────────────


@pytest.fixture()
def threshold_data(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    rows = [
        make_row("2026-12-10T08:05:00Z", "a.example"),
        make_row("2026-12-10T08:05:01Z", "b.example", value="5.6.7.8"),
        make_row("2026-12-10T08:05:02Z", "a6.example", rtype="AAAA",
                 value="2001:db8::1"),
        make_row("2026-12-10T08:05:03Z", "cn.example", rtype="CNAME",
                 value="target.example"),
    ]
    write_rows(root, "20261210", "20261210-080000", rows)
    obs.append_round_record(root, done_record(
        "20261210-080000", "2026-12-10T08:00:00Z",
        "2026-12-10T08:10:00Z", rows=len(rows)))
    # 共享地址三名字(P1-1 紧凑摆法部分驱逐):单独一天文件,11-15
    # 在 12-11 的窗口内(门槛日 11-12)会被折进表
    shared_rows = [
        make_row("2026-11-15T08:05:00Z", "sh1.example", value="8.8.4.4"),
        make_row("2026-11-15T08:05:01Z", "sh2.example", value="8.8.4.4"),
        make_row("2026-11-15T08:05:02Z", "sh3.example", value="8.8.4.4"),
    ]
    write_rows(root, "20261115", "20261115-080000", shared_rows)
    obs.append_round_record(root, done_record(
        "20261115-080000", "2026-11-15T08:00:00Z",
        "2026-11-15T08:10:00Z", rows=len(shared_rows)))
    return tmp_path


def test_t6_compact_threshold_switch(caplog, threshold_data):
    tmp_path = threshold_data
    idx_full = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                               now_fn=lambda: utc(2026, 12, 11))
    idx_full.load_window()
    assert idx_full.reverse_stats()["layout"] == "full"
    idx_c = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                            now_fn=lambda: utc(2026, 12, 11),
                            rev_compact_threshold_bytes=0)
    with caplog.at_level(logging.WARNING, logger="ipdb._dns"):
        idx_c.load_window()
    rs = idx_c.reverse_stats()
    assert rs["layout"] == "compact"
    assert rs["compact_threshold_bytes"] == 0
    assert any("switched to compact layout" in r.getMessage()
               for r in caplog.records)
    # 紧凑摆法读出的条目与完整摆法逐字段一致
    for addr in ("1.2.3.4", "5.6.7.8", "2001:db8::1", "9.9.9.9",
                 "8.8.4.4"):
        assert idx_c.names_for_address(addr) == \
            idx_full.names_for_address(addr)
    assert idx_c.aliases_for_name("target.example") == \
        idx_full.aliases_for_name("target.example")
    assert idx_c.reverse_stats()["addr_pairs"] == \
        idx_full.reverse_stats()["addr_pairs"]
    # 切后继续 commit_round:紧凑摆法有序去重插入、重复提交不重复
    with caplog.at_level(logging.WARNING, logger="ipdb._dns"):
        idx_c.commit_round(
            [make_row("2026-12-10T09:00:00Z", "new.example",
                      value="8.8.8.8")],
            round_record=done_record("20261210-090000",
                                     "2026-12-10T09:00:00Z",
                                     "2026-12-10T09:10:00Z", rows=1),
            now_utc=utc(2026, 12, 11))
        idx_c.commit_round(
            [make_row("2026-12-10T09:05:00Z", "new.example",
                      value="8.8.8.8")],
            round_record=done_record("20261210-090500",
                                     "2026-12-10T09:00:00Z",
                                     "2026-12-10T09:10:00Z", rows=1),
            now_utc=utc(2026, 12, 11))
        # 单次读请求绝不触发切换:读期间无新 WARNING
        st, total, items = idx_c.names_for_address("8.8.8.8")
    assert rs["layout"] == "compact"
    assert idx_c.reverse_stats()["layout"] == "compact"
    assert (st, total) == ("ok", 1) and items[0]["name"] == "new.example"
    assert items[0]["observations"] == 2
    # 整个测试只有折盘时那一次切换 WARNING,读与提交不触发切换
    assert len([r for r in caplog.records
                if "switched to compact" in r.getMessage()]) == 1
    # 紧凑摆法的共享地址多元素桶部分驱逐(P1-1):过期一个成员留两
    # 个,覆盖紧凑过滤分支
    st, total, items = idx_c.names_for_address("8.8.4.4")
    assert (st, total) == ("ok", 3)
    assert [it["name"] for it in items] == \
        ["sh1.example", "sh2.example", "sh3.example"]
    refresh_rows = [
        make_row("2026-12-18T09:00:00Z", "sh2.example", value="8.8.4.4"),
        make_row("2026-12-18T09:01:00Z", "sh3.example", value="8.8.4.4"),
    ]
    idx_c.commit_round(refresh_rows, round_record=done_record(
        "20261218-090000", "2026-12-18T09:00:00Z",
        "2026-12-18T09:10:00Z", rows=len(refresh_rows)),
        now_utc=utc(2026, 12, 19))
    # commit_round 尾部自带一次驱逐(驱逐线 = 11-20):sh1(末次
    # 11-15)在这里滑出,sh2/sh3(12-18)留;再显式驱逐一次应剩 0
    st, total, items = idx_c.names_for_address("8.8.4.4")
    assert (st, total) == ("ok", 2)
    assert [it["name"] for it in items] == ["sh2.example", "sh3.example"]
    assert idx_c.evict_older_than(now_utc=utc(2026, 12, 20)) == 0
    # 切后驱逐仍一致
    entries_before = idx_c.stats()["entries"]
    evicted = idx_c.evict_older_than(now_utc=utc(2027, 2, 1))
    assert evicted == entries_before
    assert idx_c.stats()["entries"] == 0
    assert idx_c.reverse_stats()["addr_pairs"] == 0
    assert idx_c.names_for_address("8.8.8.8") == ("ok", 0, [])
    # 别名对清零后 alias_pairs / alias_keys 都归零(P1-1)
    rs_end = idx_c.reverse_stats()
    assert rs_end["alias_pairs"] == 0 and rs_end["alias_keys"] == 0
    assert rs_end["ipv4_keys"] == 0 and rs_end["ipv6_keys"] == 0


# ── T7:稳定排序与翻页 ────────────────────────────────────────


_SCRAMBLED_55 = [
    f"n{i:02d}.example" for i in
    (17, 3, 41, 8, 50, 22, 0, 36, 14, 29, 47, 5, 33, 11, 54, 26, 44,
     19, 2, 31, 9, 48, 27, 40, 15, 53, 7, 21, 38, 1, 46, 12, 30, 24,
     51, 6, 35, 18, 43, 28, 10, 49, 4, 37, 23, 52, 16, 42, 20, 45,
     13, 34, 39, 25, 32)
]


def _read_all_pages(reader, key, limit):
    out, off, total_seen = [], 0, None
    while True:
        st, total, items = reader(key, offset=off, limit=limit)
        assert st == "ok"
        total_seen = total
        out.extend(it["name"] for it in items)
        off += limit
        if off >= total:
            break
    return out, total_seen


def test_t7_stable_sort_and_pagination(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    assert len(_SCRAMBLED_55) == 55 and len(set(_SCRAMBLED_55)) == 55
    rows = [make_row("2026-12-10T08:05:00Z", n, value="198.51.100.1")
            for n in _SCRAMBLED_55]
    write_rows(root, "20261210", "20261210-080000", rows)
    obs.append_round_record(root, done_record(
        "20261210-080000", "2026-12-10T08:00:00Z",
        "2026-12-10T08:10:00Z", rows=len(rows)))
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11))
    idx.load_window()
    expected = sorted(_SCRAMBLED_55)
    # 步长 10 与步长 7 翻页拼接后严格等于字典序全集、无重无漏
    for step in (10, 7):
        got, total = _read_all_pages(idx.names_for_address,
                                     "198.51.100.1", step)
        assert total == 55 and got == expected
    st, total, items = idx.names_for_address("198.51.100.1", offset=55,
                                             limit=10)
    assert (st, total, items) == ("ok", 55, [])
    st, total, items = idx.names_for_address("198.51.100.1", offset=100,
                                             limit=10)
    assert (st, total, items) == ("ok", 55, [])
    # 别名反向同测
    arows = [make_row("2026-12-10T08:06:00Z", n, rtype="CNAME",
                      value="big-target.example") for n in _SCRAMBLED_55]
    idx.commit_round(arows, round_record=done_record(
        "20261210-080600", "2026-12-10T08:00:00Z",
        "2026-12-10T08:10:00Z", rows=len(arows)), now_utc=utc(2026, 12, 11))
    for step in (10, 7):
        got, total = _read_all_pages(idx.aliases_for_name,
                                     "big-target.example", step)
        assert total == 55 and got == expected
    assert idx.aliases_for_name("big-target.example", offset=55)[1] == 55
    # 不设 5,000 条上限(轻测):5,001 条可正常翻到末页
    bulk = [make_row("2026-12-10T08:07:00Z", f"bulk{i:05d}.example",
                     value="203.0.113.1") for i in range(5001)]
    idx.commit_round(bulk, round_record=done_record(
        "20261210-080700", "2026-12-10T08:00:00Z",
        "2026-12-10T08:10:00Z", rows=len(bulk)), now_utc=utc(2026, 12, 11))
    st, total, items = idx.names_for_address("203.0.113.1", offset=5000,
                                             limit=10)
    assert st == "ok" and total == 5001 and len(items) == 1
    assert items[0]["name"] == "bulk05000.example"


# ── T8:装载中与折盘失败两态 ───────────────────────────────────


def test_t8_loading_and_not_built_states(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    rows = [make_row("2026-12-10T08:05:00Z", "a.example")]
    write_rows(root, "20261210", "20261210-080000", rows)
    obs.append_round_record(root, done_record(
        "20261210-080000", "2026-12-10T08:00:00Z",
        "2026-12-10T08:10:00Z", rows=len(rows)))
    # 未折盘 / 折盘被挡:loading
    release = threading.Event()
    entered = threading.Event()

    def hook():
        entered.set()
        release.wait(5.0)

    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11),
                          on_load_hook=hook)
    t = threading.Thread(target=idx.load_window, daemon=True)
    t.start()
    try:
        assert entered.wait(5.0)
        assert idx.names_for_address("1.2.3.4") == ("loading", 0, [])
        assert idx.aliases_for_name("x.example") == ("loading", 0, [])
        assert idx.reverse_stats()["state"] == "loading"
    finally:
        release.set()
        t.join(5.0)
    assert idx.names_for_address("1.2.3.4") == ("ok", 1, [
        dict(name="a.example", first_seen="2026-12-10T08:05:00Z",
             last_seen="2026-12-10T08:05:00Z", observations=1, ttl=300,
             current=True)])
    # 折盘失败:not_built;失败后再 commit_round 仍 not_built 不冒充就绪
    def boom():
        raise RuntimeError("fold probe failure")

    idx2 = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                           now_fn=lambda: utc(2026, 12, 11),
                           on_load_hook=boom)
    idx2.load_window()
    assert idx2.names_for_address("1.2.3.4") == ("not_built", 0, [])
    assert idx2.aliases_for_name("x.example") == ("not_built", 0, [])
    assert idx2.reverse_stats()["state"] == "error"
    idx2.commit_round([make_row("2026-12-10T08:06:00Z", "a.example")],
                      round_record=done_record(
                          "20261210-080600", "2026-12-10T08:00:00Z",
                          "2026-12-10T08:10:00Z", rows=1),
                      now_utc=utc(2026, 12, 11))
    assert idx2.names_for_address("1.2.3.4") == ("not_built", 0, [])
    assert idx2.reverse_stats()["state"] == "error"


# ── T9:并发读写与折盘同步 ────────────────────────────────────


def test_t9_concurrent_reads_and_writes(tmp_path):
    root = tmp_path / "dns-obs"
    root.mkdir()
    seed = [make_row("2026-12-10T08:05:00Z", "a.example"),
            make_row("2026-12-10T08:05:01Z", "alias.example",
                     rtype="CNAME", value="target.example")]
    write_rows(root, "20261210", "20261210-080000", seed)
    obs.append_round_record(root, done_record(
        "20261210-080000", "2026-12-10T08:00:00Z",
        "2026-12-10T08:10:00Z", rows=len(seed)))
    idx = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                          now_fn=lambda: utc(2026, 12, 11))
    idx.load_window()

    # ① 折盘被挡期间并发读只见 loading,放行后切到完整 ok
    release = threading.Event()
    entered = threading.Event()
    loading_samples: list[tuple] = []

    def hook():
        entered.set()
        release.wait(5.0)

    idx2 = obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                           now_fn=lambda: utc(2026, 12, 11),
                           on_load_hook=hook)
    t_fold = threading.Thread(target=idx2.load_window, daemon=True)
    t_fold.start()
    assert entered.wait(5.0)
    phase1_done = threading.Event()

    def sampler():
        while not phase1_done.is_set():
            loading_samples.append(idx2.names_for_address("1.2.3.4"))
            time.sleep(0.005)

    t_sample = threading.Thread(target=sampler, daemon=True)
    t_sample.start()
    # 卡 4 U7:等采样器攒够 3 个样本(替代固定 0.05s)——样本不来即红。
    wait_until(lambda: len(loading_samples) >= 3, timeout=5.0,
               msg="采样器 5s 内未攒到 3 个 loading 样本")
    phase1_done.set()
    t_sample.join(5.0)
    release.set()
    t_fold.join(5.0)
    assert loading_samples, "sampler produced no samples"
    assert all(s == ("loading", 0, []) for s in loading_samples), \
        loading_samples[-1]
    assert idx2.names_for_address("1.2.3.4")[0] == "ok"

    # ② 多线程读 + 写线程 commit_round + evict_older_than 反复
    errors: list[str] = []
    stop = threading.Event()
    small_now = utc(2026, 12, 11)
    big_now = utc(2027, 2, 1)

    def check(name, result):
        st, total, items = result
        if st != "ok":
            errors.append(f"{name}: unexpected status {st!r}")
            return
        names = [it["name"] for it in items]
        if names != sorted(names):
            errors.append(f"{name}: not sorted: {names[:5]}")
        if len(items) > total:
            errors.append(f"{name}: len(items) {len(items)} > total {total}")
        for it in items:
            if it["first_seen"] > it["last_seen"]:
                errors.append(f"{name}: first_seen > last_seen: {it}")

    def reader():
        while not stop.is_set():
            try:
                check("addr", idx.names_for_address("1.2.3.4"))
                check("alias", idx.aliases_for_name("target.example"))
                idx.reverse_stats()
            except Exception as exc:   # noqa: BLE001
                errors.append(f"reader exception: {exc!r}")
            # 让出 GIL/锁:纯紧旋会饿死写线程(实测 40 轮提交被拖到
            # 90 秒),并发语义不变,只是不把对方饿死
            time.sleep(0.001)

    def writer():
        try:
            for i in range(40):
                rows = [
                    make_row("2026-12-10T08:05:00Z", "a.example"),
                    make_row("2026-12-10T08:06:00Z", "alias.example",
                             rtype="CNAME", value="target.example"),
                    make_row("2026-12-10T08:07:00Z", f"w{i:02d}.example",
                             value=f"10.0.0.{i % 250 + 1}"),
                ]
                idx.commit_round(rows, round_record=done_record(
                    f"20261210-08{10 + i:02d}00",
                    "2026-12-10T08:00:00Z", "2026-12-10T08:10:00Z",
                    rows=len(rows)), now_utc=small_now)
                if i % 4 == 3:
                    idx.evict_older_than(now_utc=big_now)
                else:
                    idx.evict_older_than(now_utc=small_now)
        except Exception as exc:   # noqa: BLE001
            errors.append(f"writer exception: {exc!r}")

    readers = [threading.Thread(target=reader, daemon=True)
               for _ in range(3)]
    t_writer = threading.Thread(target=writer, daemon=True)
    for t in readers:
        t.start()
    t_writer.start()
    t_writer.join(60.0)
    stop.set()
    for t in readers:
        t.join(5.0)
    assert not t_writer.is_alive(), "deadlock suspected"
    assert not any(t.is_alive() for t in readers), "deadlock suspected"
    assert errors == []
    # 终态三表一致(公开口对拍):末轮写线程后可能刚被 big_now 清空,
    # 先补一次种子提交再对拍
    idx.commit_round(seed, round_record=done_record(
        "20261210-090000", "2026-12-10T09:00:00Z",
        "2026-12-10T09:10:00Z", rows=len(seed)), now_utc=small_now)
    known = ["a.example", "alias.example"] + \
        [f"w{i:02d}.example" for i in range(40)]
    addr, alias = count_pairs(idx, known)
    rs = idx.reverse_stats()
    assert rs["addr_pairs"] == addr and rs["alias_pairs"] == alias
    st, total, items = idx.names_for_address("1.2.3.4")
    assert st == "ok" and total >= 1


# ── T10:静态 AST 不变量 ──────────────────────────────────────


def test_t10_static_ast_invariants():
    src_path = Path(__file__).resolve().parents[3] / "backend/ipdb/_dns/__init__.py"
    tree = ast.parse(src_path.read_text(encoding="utf-8"))
    # 锁序:任何「with self._lock:」块内不得引用 _fold_lock,也不得调
    # load_window / commit_round(锁序铁律:_fold_lock → _lock)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.With, ast.AsyncWith)):
            continue
        for item in node.items:
            ctx = item.context_expr
            if isinstance(ctx, ast.Attribute) and ctx.attr == "_lock":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Attribute) \
                            and sub.attr == "_fold_lock":
                        pytest.fail(
                            f"line {sub.lineno}: _lock held while touching "
                            f"_fold_lock (lock-order violation)")
                    if isinstance(sub, ast.Call) \
                            and isinstance(sub.func, ast.Attribute) \
                            and sub.func.attr in ("load_window",
                                                  "commit_round"):
                        pytest.fail(
                            f"line {sub.lineno}: {sub.func.attr} called "
                            f"while holding _lock")
    # 不 import _merge、不 import dns/dnspython(包面尾部会带起 dnspython,
    # 本检查只对 __init__.py 这个文件成立)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                # 按点分段查(P1-3):防 import ipdb._merge 这类完整模
                # 块名写成 a.name == "_merge" 拦不住
                assert "_merge" not in a.name.split("."), a.name
                assert not a.name.split(".")[0].startswith("dns"), a.name
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            # from ipdb._merge import x 与 from ipdb import _merge
            # 两种写法都要拦(P1-3):后者 module 是 ipdb,看 alias 名
            assert "_merge" not in mod.split("."), mod
            assert not mod.split(".")[0].startswith("dns"), mod
            for a in node.names:
                assert a.name != "_merge", (mod, a.name)
    # 词汇守卫镜像:无 <obj>.state = ... 赋值
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) \
                else [node.target]
            for t in targets:
                if isinstance(t, ast.Attribute):
                    assert t.attr != "state", \
                        f"line {t.lineno}: direct .state write"


# ── 公开面:模块级薄转发签名存在 ───────────────────────────────


def test_module_level_forwarders_exist():
    for fn, first in ((obs.names_for_address, "addr"),
                      (obs.aliases_for_name, "name")):
        sig = inspect.signature(fn)
        assert list(sig.parameters) == [first, "offset", "limit"]
        assert sig.parameters["offset"].default == 0
        assert sig.parameters["limit"].default == obs.DEFAULT_REVERSE_LIMIT


# ── P2-5:边界用例与门槛恰好相等 ──────────────────────────────


def test_p2_5_argument_validation_and_module_forwarders(tmp_path):
    # 阈值参数:负数 / True / 字符串都抛 ValueError(校验在构造时)
    for bad in (-1, True, "100"):
        with pytest.raises(ValueError):
            obs.DnsObsIndex(data_dir=tmp_path,
                            rev_compact_threshold_bytes=bad)
    # aliases_for_name 分页参数 bool 拦截(校验在拿锁之前,免折盘)
    with pytest.raises(ValueError):
        obs.aliases_for_name("x.example", offset=True)
    with pytest.raises(ValueError):
        obs.aliases_for_name("x.example", limit=True)
    # 模块级薄转发真的各调一次(P2-5):地址 / 名字都不在表里,回 0 条、
    # 空列表。状态看默认单例当时折没折盘——全量下别的用例(起 lifespan
    # 的那些)可能已经把单例起起来并折完,那时回 ok;没起过回 loading。
    # 两种都说明问到了默认索引(#1098 CI 偶红,2026-12-12)。
    try:
        for got in (obs.names_for_address("1.2.3.4"),
                    obs.aliases_for_name("x.example")):
            assert got[1:] == (0, []), got
            assert got[0] in ("loading", "ok"), got
        with pytest.raises(ValueError):
            obs.names_for_address(123)
    finally:
        obs.reset_default()


def test_p2_5_threshold_exact_estimate_stays_full(threshold_data):
    # 估算恰好等于门槛:不切(只有超过才切);超 1 字节才切紧凑
    now = lambda: utc(2026, 12, 11)   # noqa: E731
    probe = obs.DnsObsIndex(data_dir=threshold_data, window_days=30,
                            now_fn=now)
    probe.load_window()
    est = probe.reverse_stats()["estimated_bytes"]
    assert est > 0
    idx_eq = obs.DnsObsIndex(data_dir=threshold_data, window_days=30,
                             now_fn=now,
                             rev_compact_threshold_bytes=est)
    idx_eq.load_window()
    assert idx_eq.reverse_stats()["layout"] == "full"
    idx_over = obs.DnsObsIndex(data_dir=threshold_data, window_days=30,
                               now_fn=now,
                               rev_compact_threshold_bytes=est - 1)
    idx_over.load_window()
    assert idx_over.reverse_stats()["layout"] == "compact"
