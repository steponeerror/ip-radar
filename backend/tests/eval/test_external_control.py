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
import json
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
    cached = tmp_path / "ext" / "control.txt"
    assert cached.is_file() and "203.0.113.1" in cached.read_text()


def test_fetch_failure_no_cache_returns_none(monkeypatch, tmp_path):
    monkeypatch.setattr(ext, "cache_path",
                        lambda: tmp_path / "missing" / "control.txt")

    def boom(url):
        raise OSError("network down")

    monkeypatch.setattr(ext, "download_bytes", boom)
    assert ext.fetch() is None


def test_fetch_failure_falls_back_to_cache(monkeypatch, tmp_path):
    cp = tmp_path / "control.txt"
    cp.write_text("203.0.113.9\n")
    monkeypatch.setattr(ext, "cache_path", lambda: cp)

    def boom(url):
        raise OSError("network down")

    monkeypatch.setattr(ext, "download_bytes", boom)
    meta = ext.fetch()
    assert meta is not None
    assert meta["count"] == 1
    assert "缓存" in meta["note"]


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


def test_cli_exclusivedownload_bytes_failure_says_unavailable(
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


def test_not_in_source_pool():
    """评估专用:源池自动发现只扫 _sources/*.py;本对照必须不落那里,
    也不登记任何 Source 类(不出现在 /api/sources、不进打分)。"""
    srcs_dir = Path(ipdb.__file__).parent / "_sources"
    assert not list(srcs_dir.glob("*jacobyoby*"))
    assert not list(srcs_dir.glob("*honeypot_blocklist*"))
    # 模块自身也不得携带 Source 契约所需的 name+fields 类属性对
    for attr in dir(ext):
        obj = getattr(ext, attr)
        if isinstance(obj, type):
            assert not (hasattr(obj, "name") and hasattr(obj, "fields")), attr
