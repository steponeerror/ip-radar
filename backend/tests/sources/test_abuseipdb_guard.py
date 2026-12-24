"""#1950:abuseipdb 零词 / 非 dict 载荷的 200-OK 响应仍会顶掉好文件。

review-1944 P2-2:#1931 给 AbuseIPDBSource.download 加的守卫「取不出词
就跳过」,于是三种 200-OK 坏载荷都能过三道 JSON 形状闸、守卫取词为空
不抛,os.replace 把好文件顶掉:
- T1 {"data":"Too Many Requests"}(data 不是 list,守卫逐字符迭代全跳过)
- T2 {"data":[{"detail":"rate limited"}]}(行里没有 ipAddress)
- T3 {"data":[]}(零词;既有第三道形状闸已挡,本组钉住不回退)

修法(#1950 S2「宁少算」):取不出词 = 拒——非 dict 载荷 / 非 dict 行 /
行里取不出 ipAddress 的,把该项 repr 截断 48 字符当坏词交给
_reject_non_ip_tokens;零词(空列表)由既有第三道形状闸挡住,不需要
单独分支(review-1953 P3-5:原「no ipAddress entries」RuntimeError
不可达,已删)。成功路径落盘
字节不变(download 本就是 scratch 校验通过后 os.replace 原字节)。

打桩照 tests/source_infra/test_handwritten_ip_list_guard.py 的
feed_download:对 `ipdb._sources._download.download_file` 与 abuseipdb
模块顶层同名绑定同时打桩(abuseipdb 的 download 走 download_file,不
走 _http_get,故 http_get 参数缝在此不适用;均为公开模块函数,无私名
patch;与 feed_download 不共用是因为这里还要打 abuseipdb 模块顶层的
同名绑定,review-1953 P3-4 起两处都改 monkeypatch.setattr)。T5(混
入坏 ipAddress)沿用 #1944 既有 test_abuseipdb_bad_ip_address_in_data,
此处不重复。
"""

import json
from pathlib import Path

import pytest

ABUSEIPDB_SPEC = dict(mod="abuseipdb", cls="AbuseIPDBSource",
                      fname="abuseipdb.txt")


def feed(payload, work_dir, monkeypatch):
    """喂一次真 download():返回 (instance, error_or_None)。打桩方法照
    test_handwritten_ip_list_guard.feed_download 的 abuseipdb 分支。"""
    import importlib
    import ipdb._sources._download as _dl
    mod = importlib.import_module(
        f"ipdb._sources.{ABUSEIPDB_SPEC['mod']}")
    cls = getattr(mod, ABUSEIPDB_SPEC["cls"])

    def stub_dl(url, d, token=None, headers=None, **kw):
        Path(d).write_bytes(payload)

    # review-1953 P3-4:monkeypatch.setattr 取代手工赋值 + try/finally
    # (abuseipdb 模块顶层缺 download_file 绑定,raising=False 兜住)。
    monkeypatch.setattr(_dl, "download_file", stub_dl)
    monkeypatch.setattr(mod, "download_file", stub_dl, raising=False)
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "dummy-key-for-tests")
    inst = cls(data_dir=work_dir)
    err = None
    try:
        inst.download()
    except Exception as e:      # noqa: BLE001 — 失败契约本身就是被测对象
        err = e
    return inst, err


def seed_old_file(work_dir):
    """铺一份 10 条正常载荷的「旧好文件」,返回写入前的字节。"""
    good = json.dumps({"meta": {}, "data": [
        {"ipAddress": f"203.0.113.{n}", "abuseConfidenceScore": 100,
         "lastReportedAt": "2026-12-24T00:00:00+00:00"}
        for n in range(10)]}).encode()
    p = Path(work_dir) / ABUSEIPDB_SPEC["fname"]
    p.write_bytes(good)
    return good


# ── 三种坏载荷(review-1944 P2-2 / #1950 S1)────────────────────────

def _case_too_many_requests_data():
    return json.dumps({"data": "Too Many Requests"}).encode()


def _case_rows_without_ip_address():
    return json.dumps({"data": [{"detail": "rate limited"}]}).encode()


def _case_empty_data_list():
    return json.dumps({"data": []}).encode()


@pytest.mark.parametrize("payload, expect_msg", [
    (_case_too_many_requests_data(), "not IP/CIDR"),
    (_case_rows_without_ip_address(), "not IP/CIDR"),
    (_case_empty_data_list(), "empty or missing 'data'"),
], ids=["data_not_list", "rows_without_ipAddress", "empty_data"])
def test_bad_payload_keeps_old_file(payload, expect_msg, tmp_path, monkeypatch):
    """坏载荷 → RuntimeError,旧文件字节一字不动。T1/T2(#1950 新守卫
    路径)消息含 "not IP/CIDR"(review-1953 P3-3 钉住);T3 只钉既有
    第三道形状闸的文案、不测新代码——空列表在取词段之前就被形状闸挡。"""
    old = seed_old_file(tmp_path)
    inst, err = feed(payload, tmp_path, monkeypatch)
    assert isinstance(err, RuntimeError), err
    assert expect_msg in str(err), str(err)
    assert (Path(tmp_path) / ABUSEIPDB_SPEC["fname"]).read_bytes() == old


# ── T4 成功路径字节不变 ─────────────────────────────────────────────

def test_good_payload_bytes_unchanged(tmp_path, monkeypatch):
    """正常载荷(含一条 ipAddress 是 CIDR 的行,#1944 守卫既有口径:
    CIDR 词放行,重建读循环丢弃方向不对称已在 #1944 记录)→ 落盘成功,
    字节 = 喂入字节(scratch 校验通过后 os.replace 原字节)。"""
    raw = json.dumps({"meta": {}, "data": [
        {"ipAddress": f"198.51.100.{n}", "abuseConfidenceScore": 100}
        for n in range(5)] + [
        {"ipAddress": "203.0.113.0/24", "abuseConfidenceScore": 100},
    ]}).encode()
    inst, err = feed(raw, tmp_path, monkeypatch)
    assert err is None, err
    assert (Path(tmp_path) / ABUSEIPDB_SPEC["fname"]).read_bytes() == raw
