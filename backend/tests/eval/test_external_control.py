# backend/tests/eval/test_external_control.py
"""外部阳性对照 jacobyoby_honeypot_blocklist(#1357,2026-12-18)。

契约(#1357 任务书):
- 评估专用外部对照:评估探针时才下载,不进源池、不出现在 /api/sources、
  不进打分;查询路径绝不碰它(纯本地红线:下载一份到本地离线算);
- 解析:注释行跳过,坏行跳过并计数;
- 覆盖数:对照集逐点查池,报「任一源覆盖」与「malicious_ip 覆盖」两组;
- 下载失败且无缓存:报告写明「外部对照取不到」,不当成 0 条覆盖;
- 全部合成 IP(TEST-NET),零真实政府/军队 IP,零网络(monkeypatch 下载)。
"""
import hashlib
import json
import os
import http.client
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

import ipdb
from ipdb._eval import external_control as ext
from ipdb._eval.__main__ import main


def _payload(ip: str, sources: list[str]) -> dict:
    if not sources:
        return {"ip": ip, "classifications": {}}
    return {"ip": ip, "classifications": {"blacklist": {
        "type": "blacklist", "verdict": "malicious", "detected": True,
        "details": [{"source": s, "verdict": "malicious",
                     "reliability": 0.5} for s in sources]}}}


class _Result:
    def __init__(self, payload):
        self._p = payload
    def to_dict(self):
        return self._p


def _fake_lookup(ip):
    """dict 形状(evaluate 面口径 = _real_registry 的 to_dict 包装)。"""
    if ip == "203.0.113.1":
        return _payload(ip, ["malicious_ip", "cisa"])
    if ip == "203.0.113.2":
        return _payload(ip, ["cisa"])
    return _payload(ip, [])


def test_parse_good_and_bad_lines():
    text = ("# header comment\n"
            "203.0.113.1\n"
            "\n"
            "not-an-ip junk\n"
            "203.0.113.2\n"
            "203.0.113.1\n")          # 重复去重
    ips, bad = ext.parse(text)
    assert ips == ["203.0.113.1", "203.0.113.2"]
    assert bad == 1


def test_coverage_counts_any_and_malicious_ip():
    meta = {"ips": ["203.0.113.1", "203.0.113.2", "203.0.113.3"]}
    cov = ext.external_control_coverage(meta, _fake_lookup)
    assert cov["total"] == 3
    assert cov["covered"] == 2                  # 任一源
    assert cov["malicious_ip_covered"] == 1     # 仅 .1
    assert cov["covered_sources"] == {"malicious_ip": 1, "cisa": 2}


def test_fetch_success_writes_cache_and_meta(monkeypatch, tmp_path):
    monkeypatch.setattr(ext, "cache_path",
                        lambda: tmp_path / "ext" / "control.txt")
    text = ("# comment\n203.0.113.1\n203.0.113.2\nbogus\n")
    monkeypatch.setattr(ext, "download_bytes", lambda url: text.encode())
    meta = ext.fetch()
    assert meta is not None
    assert meta["count"] == 2 and meta["bad_lines"] == 1
    assert meta["license"] == "CC0-1.0"
    assert meta["upstream_url"] == ext.UPSTREAM_URL
    assert meta["fetched_at"]                  # ISO 时间串
    assert meta["fetched"] is True and meta["source"] == "download"
    assert meta["sha256"] == hashlib.sha256(text.encode()).hexdigest()
    cached = tmp_path / "ext" / "control.txt"
    # 评审 P3(#1357):缓存存原始 bytes,可原样回算
    assert cached.read_bytes() == text.encode()


def test_fetch_failure_no_cache_returns_none(monkeypatch, tmp_path):
    monkeypatch.setattr(ext, "cache_path",
                        lambda: tmp_path / "missing" / "control.txt")

    def boom(url):
        raise OSError("network down")

    monkeypatch.setattr(ext, "download_bytes", boom)
    assert ext.fetch() is None


def test_fetch_download_raises_non_os_error_falls_back_or_none(
        monkeypatch, tmp_path):
    """评审 P1-2(#1357):下载中途断流抛 IncompleteRead,不是 OSError,
    fetch 不得把它漏出去(有缓存用缓存,无缓存返回 None)。"""
    monkeypatch.setattr(ext, "cache_path",
                        lambda: tmp_path / "ext" / "control.txt")

    def boom(url):
        raise http.client.IncompleteRead(partial=b"203.0.113.1\n")

    monkeypatch.setattr(ext, "download_bytes", boom)
    assert ext.fetch() is None                 # 无缓存 → None,不裸栈
    (tmp_path / "ext").mkdir()
    (tmp_path / "ext" / "control.txt").write_bytes(b"203.0.113.9\n")
    meta = ext.fetch()
    assert meta is not None and meta["source"] == "cache"


def test_fetch_over_size_cap_raises_valueerror(monkeypatch):
    """评审 P3(#1357):下载超过 5 MB 上限拒绝(防重定向到大文件)。"""

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            return b"x" * n

    monkeypatch.setattr(ext.urllib.request, "urlopen",
                        lambda req, timeout: _FakeResp())
    with pytest.raises(ValueError):
        ext.download_bytes(ext.UPSTREAM_URL)


def test_fetch_failure_falls_back_to_cache(monkeypatch, tmp_path):
    cp = tmp_path / "control.txt"
    cp.write_bytes(b"203.0.113.9\n")
    # 钉旧 mtime(#1357 评审 P2-A):write_bytes 后 mtime 与 now 同秒,
    # 分不清 fetched_at 读的是文件时间还是当下;钉到 2020-09-13T12:26:40Z。
    os.utime(cp, (1_600_000_000, 1_600_000_000))
    monkeypatch.setattr(ext, "cache_path", lambda: cp)

    def boom(url):
        raise OSError("network down")

    monkeypatch.setattr(ext, "download_bytes", boom)
    meta = ext.fetch()
    assert meta is not None
    assert meta["count"] == 1
    assert "缓存" in meta["note"]
    # 评审 P1-1(#1357):回落时取回时间用缓存文件 mtime,不冒充刚取回
    assert meta["source"] == "cache"
    assert meta["fetched_at"] == "2020-09-13T12:26:40+00:00"
    assert meta["sha256"] == hashlib.sha256(b"203.0.113.9\n").hexdigest()


def test_fetch_empty_upstream_treated_as_unavailable(monkeypatch, tmp_path):
    """评审 P2-1(#1357):HTTP 200 但正文空/全注释 = 取不到,不当 0 条覆盖,
    也不覆盖已有缓存。"""
    cp = tmp_path / "control.txt"
    cp.write_bytes(b"203.0.113.9\n")
    monkeypatch.setattr(ext, "cache_path", lambda: cp)
    monkeypatch.setattr(ext, "download_bytes", lambda url: b"# all comments\n\n")
    meta = ext.fetch()
    assert meta is not None and meta["fetched"] is False
    assert "上游返回 0 条" in meta["note"]
    assert cp.read_bytes() == b"203.0.113.9\n"   # 缓存没被冲掉


@pytest.fixture
def _exclusive_plane(monkeypatch, tmp_path):
    """--exclusive 数据面三件(同 test_exclusive 装法):binarydefense
    对照 raw + load_db + lookup;外加外部对照下载面(monkeypatch 下载,
    零网络;conftest 缺省关外部对照,这里 setenv 开)。"""
    monkeypatch.setenv("IP_RADAR_EVAL_EXTERNAL_CONTROL", "1")
    import ipdb._registry as reg
    from ipdb._sources.infra_services import InfraServicesSource
    # 投影自愈 no-op 用直接赋值 + try/finally 还原(同 test_exclusive):
    # monkeypatch 私名会撞 patch 基线闸(#557 基线只降不升)。
    orig_sync = InfraServicesSource._sync_projection
    InfraServicesSource._sync_projection = lambda self: None
    ctrl = tmp_path / "binarydefense_banlist.txt"
    ctrl.write_text("# banlist header\n"
                    + "\n".join(f"192.0.2.{i}" for i in range(1, 21)) + "\n")
    feed = tmp_path / "feed.txt"
    feed.write_text("203.0.113.1\n203.0.113.2\n203.0.113.3\n")
    reg.install_sources([SimpleNamespace(name="binarydefense", _path=ctrl)])
    monkeypatch.setattr(reg, "load_db", lambda: None)
    monkeypatch.setattr(
        reg, "lookup",
        lambda ip, *a, **k: _Result(_payload(
            ip, ["binarydefense"] if ip.startswith("192.0.2.") else [])))
    monkeypatch.setattr(ext, "cache_path",
                        lambda: tmp_path / "ext" / "control.txt")
    try:
        yield feed
    finally:
        InfraServicesSource._sync_projection = orig_sync


def test_cli_exclusive_reports_external_control(monkeypatch, _exclusive_plane,
                                                capsys):
    feed = _exclusive_plane
    text = "# c\n203.0.113.1\n203.0.113.2\n203.0.113.9\n"
    monkeypatch.setattr(ext, "download_bytes", lambda url: text.encode())
    main(["--exclusive", str(feed), "--json"])
    res = json.loads(capsys.readouterr().out)
    ec = res["external_control"]
    assert ec["fetched"] is True
    assert ec["count"] == 3
    # fake lookup 全静默 → 外部覆盖 0 条是"真 0",有 fetched/total 撑腰
    assert ec["covered"] == 0 and ec["total"] == 3
    assert ec["license"] == "CC0-1.0"
    assert ec["upstream_url"] == ext.UPSTREAM_URL


def test_cli_exclusive_download_bytes_failure_says_unavailable(
        monkeypatch, _exclusive_plane, capsys):
    feed = _exclusive_plane

    def boom(url):
        raise OSError("network down")

    monkeypatch.setattr(ext, "download_bytes", boom)
    main(["--exclusive", str(feed), "--json"])     # 探针本身不因外部对照挂
    res = json.loads(capsys.readouterr().out)
    ec = res["external_control"]
    assert ec["fetched"] is False
    assert "取不到" in ec["note"]
    assert "covered" not in ec                     # 不冒充 0 条覆盖


def test_cli_exclusive_download_non_os_error_does_not_hang_probe(
        monkeypatch, _exclusive_plane, capsys):
    """评审 P1-2(#1357):下载抛非 OSError(如 IncompleteRead)探针照常出
    排他率数字,外部对照组记 fetched=False + 异常类名。"""
    feed = _exclusive_plane

    def boom(url):
        raise http.client.IncompleteRead(partial=b"x")

    monkeypatch.setattr(ext, "download_bytes", boom)
    main(["--exclusive", str(feed), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert res["sampled"] == 3                     # 探针主体没挂
    ec = res["external_control"]
    assert ec["fetched"] is False
    # 无缓存回落不到 → 按取不到记(探针照常出数,不因外部对照挂)
    assert "取不到" in ec["note"]
    assert "covered" not in ec


def test_cli_exclusive_fetch_escape_records_error_class(
        monkeypatch, _exclusive_plane, capsys):
    """评审 P1-2(#1357):fetch 本体漏出的异常(如写缓存失败)由探针侧
    兑底接住,记 fetched=False + 异常类名,排他率数字照出。"""
    feed = _exclusive_plane

    def boom():
        raise RuntimeError("disk full")

    monkeypatch.setattr(ext, "fetch", boom)
    main(["--exclusive", str(feed), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert res["sampled"] == 3
    ec = res["external_control"]
    assert ec["fetched"] is False
    assert "外部对照出错:RuntimeError" in ec["note"]


def test_cli_exclusive_cache_fallback_visible_in_text_and_json(
        monkeypatch, _exclusive_plane, capsys):
    """评审 P1-1(#1357):回落缓存时,人读输出也要露备注,取回时间用缓存
    mtime,JSON 带 source=cache。"""
    feed = _exclusive_plane
    text = "# c\n203.0.113.1\n"

    def boom(url):
        raise OSError("network down")

    # 先成功跑一遍让缓存落盘,再断网跑第二遍走回落
    monkeypatch.setattr(ext, "download_bytes", lambda url: text.encode())
    main(["--exclusive", str(feed), "--json"])
    res1 = json.loads(capsys.readouterr().out)
    assert res1["external_control"]["source"] == "download"
    cache_file = feed.parent / "ext" / "control.txt"   # fixture 里钉的缓存路径
    assert cache_file.is_file()
    # 钉旧 mtime(#1357 评审 P2-A):touch() 把 mtime 设成现在,与 now 同秒时
    # 分不清「读的是文件时间」还是「读的是当下」;钉到 2020-09-13T12:26:40Z
    # 才能证明回落时确实读的是文件 mtime。
    os.utime(cache_file, (1_600_000_000, 1_600_000_000))

    monkeypatch.setattr(ext, "download_bytes", boom)
    main(["--exclusive", str(feed)])                # 第二遍走人读输出
    out = capsys.readouterr().out
    ec_source_line = [ln for ln in out.splitlines() if "来源 cache" in ln]
    assert ec_source_line, out                      # JSON 之外人读输出也露回落事实
    assert "改用本地缓存" in out                    # 人读输出也露备注
    assert "2020-09-13T12:26:40+00:00" in out       # 取回时间 = 缓存文件 mtime


def test_cli_exclusive_switched_off_says_disabled(monkeypatch, _exclusive_plane,
                                                  capsys):
    """评审 P3(#1357):开关关掉时说「已关」,不说成「取不到」。"""
    feed = _exclusive_plane
    monkeypatch.setenv("IP_RADAR_EVAL_EXTERNAL_CONTROL", "0")
    main(["--exclusive", str(feed), "--json"])
    res = json.loads(capsys.readouterr().out)
    ec = res["external_control"]
    assert ec["fetched"] is False
    assert ec["note"] == "外部对照已关(设了 =0)"


def test_not_in_source_pool():
    """评估专用:源池自动发现只扫 _sources/*.py;本对照必须不落那里,
    也不登记任何 Source 类(不出现在 /api/sources、不进打分)。"""
    import tempfile

    from ipdb._registry import _discover_sources
    srcs_dir = Path(ipdb.__file__).parent / "_sources"
    assert not list(srcs_dir.glob("*jacobyoby*"))
    assert not list(srcs_dir.glob("*honeypot_blocklist*"))
    # 模块自身也不得携带 Source 契约所需的 name+fields 类属性对
    for attr in dir(ext):
        obj = getattr(ext, attr)
        if isinstance(obj, type):
            assert not (hasattr(obj, "name") and hasattr(obj, "fields")), attr
    # 评审 P3(#1357):按任务书断言源登记表——自动发现结果里没有本对照集
    with tempfile.TemporaryDirectory() as td:
        assert ext.NAME not in [s.name for s in _discover_sources(Path(td))]
