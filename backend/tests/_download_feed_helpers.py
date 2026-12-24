"""下载期守卫测试的共享打桩与铺底助手(#1962,review-1958 P3-4)。

test_comment_only_guard.py 的 ``_feed`` / ``_seed_old_files`` 与
test_handwritten_ip_list_guard.py 的 ``feed_download`` / ``seed_old_files``
原本各持一份约 60 行的逐字近重复(#1956 时代为避开 #1957 在改的文件有意
如此;#1957 合入后收进本模块)。取法先例 = tests/_declared_helpers.py
(测试树内共享模块,经 ``from tests._download_feed_helpers import …``
导入,pytest rootdir = backend/ 使 ``tests`` 可作命名包导入)。

spec 字段约定(两个测试文件共用一个超集):
- ``mod`` / ``cls``:源模块名与类名;或 ``cls_obj``(动态编译的声明源,
  没有模块名/类名可查,mod 缺省 ``_base``)。
- ``fname``:落盘文件名(目录型源 = 目录名)。
- ``lists`` / ``tags`` / ``is_dir``:目录型源(任一出现即按目录铺底)。
- ``suffix``:目录型子文件后缀(缺省 firehol = ``.netset``、其余 ``.txt``)。
- ``http_get``:走 ``download(http_get=…)`` 参数缝(review-1944 P3-2;
  spamhaus / x4bnet_vpn)。
- abuseipdb:seed 时铺 ``GOOD_JSON``、feed 时需 monkeypatch 设
  ``ABUSEIPDB_API_KEY``(传 monkeypatch 即设)。
"""

import importlib
import json
from pathlib import Path

GOOD_LIST = "203.0.113.5\n203.0.113.0/24\n198.51.100.7\n"
GOOD_JSON = json.dumps({
    "meta": {"generatedAt": "2026-12-24T00:00:00+00:00"},
    "data": [{"ipAddress": "203.0.113.7", "countryCode": "HK",
              "abuseConfidenceScore": 100,
              "lastReportedAt": "2026-12-24T00:00:00+00:00"}]}).encode()


def feed_download(spec, work_dir, payload, monkeypatch=None):
    """喂一次真 download():payload 是 bytes 或 {子列表名: bytes}。
    返回 (instance, error_or_None)。打桩方法照 dev/1931/probe.py:
    对 ``ipdb._sources._download.download_file`` 与各源模块顶层的同名
    绑定同时打桩。"""
    import ipdb._sources._download as _dl
    if spec.get("cls_obj") is not None:
        # 动态编译的声明源(_compile 产物)没有模块名/类名可查。
        cls = spec["cls_obj"]
        mod = importlib.import_module(
            f"ipdb._sources.{spec.get('mod', '_base')}")
    else:
        mod = importlib.import_module(f"ipdb._sources.{spec['mod']}")
        cls = getattr(mod, spec["cls"])

    def payload_for(url):
        if isinstance(payload, dict):
            base = url.rstrip("/").rsplit("/", 1)[-1]
            for suffix in (".txt", ".netset"):
                if base.endswith(suffix):
                    base = base[: -len(suffix)]
            if base not in payload:
                raise AssertionError(f"stub got unexpected url {url}")
            return payload[base]
        return payload

    def stub_dl(url, d, token=None, headers=None, **kw):
        Path(d).write_bytes(payload_for(url))

    def stub_http(url, *, headers=None, timeout=120, retries=3, token=None):
        return payload_for(url)

    orig_dl = _dl.download_file
    orig_mod_dl = getattr(mod, "download_file", None)
    kwargs = {}
    if spec.get("lists"):
        kwargs["selected_lists"] = spec["lists"]
    if spec.get("tags"):
        kwargs["selected_tags"] = spec["tags"]
    try:
        _dl.download_file = stub_dl
        if orig_mod_dl is not None:
            mod.download_file = stub_dl
        if spec.get("mod") == "abuseipdb" and monkeypatch is not None:
            monkeypatch.setenv("ABUSEIPDB_API_KEY", "dummy-key-for-tests")
        inst = cls(data_dir=work_dir, **kwargs)
        err = None
        try:
            if spec.get("http_get"):
                # review-1944 P3-2:http_get 参数缝(缺省 None = 生产
                # 行为),不再直接赋值类的 _http_get 私名。
                inst.download(http_get=stub_http)
            else:
                inst.download()
        except Exception as e:      # noqa: BLE001 — 失败契约本身就是被测对象
            err = e
        return inst, err
    finally:
        _dl.download_file = orig_dl
        if orig_mod_dl is not None:
            mod.download_file = orig_mod_dl


def seed_old_files(spec, work_dir):
    """铺「旧好文件」,返回 {文件路径: 旧字节}。"""
    files = {}
    if spec.get("is_dir") or spec.get("lists") or spec.get("tags"):
        d = Path(work_dir) / spec["fname"]
        d.mkdir(parents=True, exist_ok=True)
        for name in spec.get("lists") or spec.get("tags"):
            suffix = spec.get(
                "suffix", ".netset" if spec["mod"] == "firehol" else ".txt")
            p = d / f"{name}{suffix}"
            p.write_text(GOOD_LIST)
            files[p] = p.read_bytes()
    else:
        p = Path(work_dir) / spec["fname"]
        if spec.get("mod") == "abuseipdb":
            p.write_bytes(GOOD_JSON)
        else:
            p.write_text(GOOD_LIST)
        files[p] = p.read_bytes()
    return files
