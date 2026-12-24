"""#1931 手写名单源下载期内容守卫。

三组测试(判据见工单 #1931 任务书 §3):
- T1 test_real_file_roundtrip:12 源 × 盘上真文件回喂,守卫不误拒,
  落盘字节与期望逐字节相同(真文件只读副本 dev/1931/real/,CI 无副本
  时 skip)。
- T2 test_garbage_keeps_old_file:12 源 × 6 种垃圾响应(design-1925
  附录 A.4 同款),全部被挡、旧文件一字不动。修前 9 源被顶(红先证)。
- T3 test_guard_matches_rebuild:逐源同判——守卫放行 ⇔ 重建读循环收下
  同一行;方向「读循环收、守卫拒」出现即红(偏离要停下回报,不单边
  放宽任一侧)。

打桩方法照 dev/1931/probe.py:对 `ipdb._sources._download.download_file`
与各源模块顶层的同名绑定同时打桩;spamhaus / x4bnet_vpn 打桩类上的
`_http_get`(直接赋值 + finally 还原,不经 monkeypatch.setattr——
私名 patch 计数门只许降)。
"""

import hashlib
import json
import os
from pathlib import Path

import pytest

# 6 种垃圾响应(design-1925 附录 A.4;与 dev/1931/probe.py 的 GARBAGE 同源)
GARBAGE = {
    "html_error_page": ("<html>\n<head><title>Error</title></head>\n"
                        "<body><p>1.2.3.4 blocked</p>\n<p>retry later</p></body>\n</html>"),
    "too_many_requests": "Too Many Requests",
    "json_error": '{"error":"rate limited","retry":3600}',
    "half_good_wait": "1.2.3.4\n5.6.7.8\n9.10.11.12\nPlease wait 30 minutes",
    "half_good_total": "1.2.3.4\n5.6.7.8\nTotal: 2",
    "bom_prefix": "﻿1.2.3.4\n5.6.7.8",
}

# 盘上真文件只读副本(untracked 本地件,来自生产数据快照
# .eval-prod-data.fresh-20261224;CI 无副本 → T1 skip)
REPO_ROOT = Path(__file__).resolve().parents[3]
# 真文件副本是 untracked 本地件,不在 git 里;工作树里没有,可用环境
# 变量指到主检出的副本(CI 两处都没有 → T1 整组 skip)。
REAL_DIR = Path(os.environ.get("IPRADAR_1931_REAL_DIR",
                               str(REPO_ROOT / "dev" / "1931" / "real")))

# 12 个手写 IpListSource 子类(事实包 §1)
SOURCES = [
    dict(mod="nerd_medconf", cls="NerdMedConfSource", fname="nerd_medconf.txt"),
    dict(mod="misakaio_chnroutes2", cls="MisakaioChnroutes2Source", fname="chnroutes.txt"),
    dict(mod="nordvpn", cls="NordVPNSource", fname="nordvpn.csv"),
    dict(mod="tor_exits", cls="TorExitSource", fname="tor-exit-addresses.txt"),
    dict(mod="myip_ms", cls="MyipMsSource", fname="myip_ms"),
    dict(mod="abuseipdb", cls="AbuseIPDBSource", fname="abuseipdb.txt"),
    dict(mod="danmeuk_tor", cls="DanMeUkTorSource", fname="danmeuk_tor.txt"),
    dict(mod="spamhaus", cls="SpamhausSource", fname="spamhaus_drop.txt", http_get=True),
    dict(mod="x4bnet_vpn", cls="X4BNetVPNSource", fname="x4bnet_vpn.txt", http_get=True),
    dict(mod="blocklist_de", cls="BlocklistDeSource", fname="blocklist_de", is_dir=True,
         lists=["ssh", "all"]),
    dict(mod="firehol", cls="FireholBlocklistSource", fname="firehol", is_dir=True,
         lists=["firehol_level1", "firehol_level2"]),
    dict(mod="echelon", cls="EchelonSource", fname="echelon", is_dir=True,
         tags=["admin-panel-hunt", "cgi-script-hunt"]),
]

GOOD_LIST = "203.0.113.5\n203.0.113.0/24\n198.51.100.7\n"
GOOD_JSON = json.dumps({
    "meta": {"generatedAt": "2026-12-24T00:00:00+00:00"},
    "data": [{"ipAddress": "203.0.113.7", "countryCode": "HK",
              "abuseConfidenceScore": 100,
              "lastReportedAt": "2026-12-24T00:00:00+00:00"}]}).encode()


# ── 打桩 ────────────────────────────────────────────────────────────

def feed_download(spec, work_dir, payload, monkeypatch=None):
    """喂一次真 download():payload 是 bytes 或 {子列表名: bytes}。
    返回 (instance, error_or_None)。打桩方法照 dev/1931/probe.py。"""
    import importlib
    import ipdb._sources._download as _dl
    mod = importlib.import_module(f"ipdb._sources.{spec['mod']}")
    cls = getattr(mod, spec["cls"])

    def stub_dl(url, d, token=None, headers=None, **kw):
        Path(d).write_bytes(payload_for(url))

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

    def stub_http(url, *, headers=None, timeout=120, retries=3, token=None):
        return payload_for(url)

    orig_dl = _dl.download_file
    orig_mod_dl = getattr(mod, "download_file", None)
    had_http = "_http_get" in cls.__dict__
    orig_http = cls.__dict__.get("_http_get")
    kwargs = {}
    if spec.get("lists"):
        kwargs["selected_lists"] = spec["lists"]
    if spec.get("tags"):
        kwargs["selected_tags"] = spec["tags"]
    try:
        _dl.download_file = stub_dl
        if orig_mod_dl is not None:
            mod.download_file = stub_dl
        if spec.get("http_get"):
            cls._http_get = staticmethod(stub_http)
        if spec["mod"] == "abuseipdb" and monkeypatch is not None:
            monkeypatch.setenv("ABUSEIPDB_API_KEY", "dummy-key-for-tests")
        inst = cls(data_dir=work_dir, **kwargs)
        err = None
        try:
            inst.download()
        except Exception as e:      # noqa: BLE001 — 失败契约本身就是被测对象
            err = e
        return inst, err
    finally:
        _dl.download_file = orig_dl
        if orig_mod_dl is not None:
            mod.download_file = orig_mod_dl
        if spec.get("http_get"):
            if had_http:
                cls._http_get = orig_http
            else:
                del cls._http_get


def seed_old_files(spec, work_dir):
    """铺「旧好文件」,返回 {文件路径: 旧字节}。"""
    files = {}
    if spec.get("is_dir"):
        d = Path(work_dir) / spec["fname"]
        d.mkdir(parents=True, exist_ok=True)
        for name in spec.get("lists") or spec.get("tags"):
            suffix = ".txt" if spec["mod"] != "firehol" else ".netset"
            p = d / f"{name}{suffix}"
            p.write_text(GOOD_LIST)
            files[p] = p.read_bytes()
    else:
        p = Path(work_dir) / spec["fname"]
        if spec["mod"] == "abuseipdb":
            p.write_bytes(GOOD_JSON)
        else:
            p.write_text(GOOD_LIST)
        files[p] = p.read_bytes()
    return files


def data_paths(spec, work_dir):
    if spec.get("is_dir"):
        d = Path(work_dir) / spec["fname"]
        suffix = ".txt" if spec["mod"] != "firehol" else ".netset"
        return [d / f"{name}{suffix}" for name in spec.get("lists") or spec.get("tags")]
    return [Path(work_dir) / spec["fname"]]


# ── T1 真文件不误拒 ─────────────────────────────────────────────────

def _real_bytes(spec, name):
    return (REAL_DIR / name).read_bytes()


def _upstream_feed(spec):
    """(喂入字节, 期望落盘字节)。盘上是 parse 后规范化件的源
    (tor_exits / myip_ms)按事实包 §2.5 还原上游格式。"""
    mod = spec["mod"]
    if mod == "tor_exits":
        lines = _real_bytes(spec, spec["fname"]).decode().splitlines()
        up = []
        for ln in lines:
            ip, _, ts = ln.partition(",")
            up.append(f"ExitAddress {ip} {ts.replace('T', ' ')}"
                      if ts else f"ExitAddress {ip}")
        raw = ("\n".join(up) + "\n").encode()
    elif mod == "myip_ms":
        ips = _real_bytes(spec, spec["fname"]).decode().split()
        raw = ("\n".join(f"deny from {ip}" for ip in ips) + "\n").encode()
    else:
        raw = _real_bytes(spec, spec["fname"])
    return raw


def _expected_written(spec, raw, payload_map=None):
    """期望落盘字节:基类路径 = "\\n".join(parse_raw)+"\\n";整份落盘
    的源 = 喂入字节;目录型源 = 每子文件喂入字节。"""
    import importlib
    mod = importlib.import_module(f"ipdb._sources.{spec['mod']}")
    cls = getattr(mod, spec["cls"])
    if spec.get("is_dir"):
        return payload_map
    if spec["mod"] == "abuseipdb":
        return raw
    if spec["mod"] in ("spamhaus", "x4bnet_vpn"):
        lines = raw.splitlines(keepends=True)
        half = (len(lines) + 1) // 2
        v4, v6 = b"".join(lines[:half]), b"".join(lines[half:])
        if v4 and not v4.endswith(b"\n"):
            v4 += b"\n"
        return v4 + v6
    inst = cls(data_dir=Path("/tmp/ipradar-t1931-nonexistent"))
    return ("\n".join(inst.parse_raw(raw)) + "\n").encode("utf-8")


@pytest.mark.parametrize("spec", SOURCES, ids=lambda s: s["mod"])
def test_real_file_roundtrip(spec, tmp_path, monkeypatch):
    """T1/F1:真文件回喂不误拒,落盘字节与期望逐字节相同。"""
    if not REAL_DIR.exists():
        pytest.skip("dev/1931/real 真文件副本不在本机(untracked)")
    payload_map = None
    raw = None
    if spec.get("is_dir"):
        suffix = ".txt" if spec["mod"] != "firehol" else ".netset"
        payload_map = {}
        for name in spec.get("lists") or spec.get("tags"):
            payload_map[name] = _real_bytes(spec, f"{spec['fname']}/{name}{suffix}")
        expected = payload_map
    else:
        raw = _upstream_feed(spec)
        expected = _expected_written(spec, raw, None)
        if spec["mod"] in ("spamhaus", "x4bnet_vpn"):
            lines = raw.splitlines(keepends=True)
            half = (len(lines) + 1) // 2
            v4, v6 = b"".join(lines[:half]), b"".join(lines[half:])
            if v4 and not v4.endswith(b"\n"):
                v4 += b"\n"
            expected = v4 + v6
            if spec["mod"] == "spamhaus":
                payload_map = {"drop": v4, "dropv6": v6}
            else:
                payload_map = {"ipv4": v4, "ipv6": v6}
    inst, err = feed_download(spec, tmp_path, payload_map or raw, monkeypatch)
    assert err is None, f"{spec['mod']} real-file feed failed: {err}"
    if spec.get("is_dir"):
        suffix = ".txt" if spec["mod"] != "firehol" else ".netset"
        for name in spec.get("lists") or spec.get("tags"):
            p = tmp_path / spec["fname"] / f"{name}{suffix}"
            assert p.read_bytes() == expected[name], spec["mod"]
    else:
        assert (tmp_path / spec["fname"]).read_bytes() == expected, spec["mod"]


# ── T2 垃圾全挡 ─────────────────────────────────────────────────────

def _sha(b):
    return hashlib.sha256(b).hexdigest()


@pytest.mark.parametrize("garbage_name", list(GARBAGE))
@pytest.mark.parametrize("spec", SOURCES, ids=lambda s: s["mod"])
def test_garbage_keeps_old_file(spec, garbage_name, tmp_path, monkeypatch):
    """T2/F2:6 种垃圾响应全部被挡,旧文件一字不动,失败留痕。"""
    old = seed_old_files(spec, tmp_path)
    inst, err = feed_download(spec, tmp_path, GARBAGE[garbage_name].encode(),
                              monkeypatch)
    # 单文件源抛 RuntimeError;目录型源全挂才 raise(本格所有子文件都
    # 是垃圾 → 两类都应 raise)
    assert err is not None, \
        f"{spec['mod']}/{garbage_name}: garbage response did not fail download"
    assert isinstance(err, RuntimeError), \
        f"{spec['mod']}/{garbage_name}: {type(err).__name__}: {err}"
    for p, old_bytes in old.items():
        assert p.exists(), f"{spec['mod']}: old file {p.name} removed"
        assert _sha(p.read_bytes()) == _sha(old_bytes), \
            f"{spec['mod']}/{garbage_name}: old file {p.name} was replaced"
    if spec.get("is_dir"):
        failed = list(inst.last_partial_failure)
        for name in spec.get("lists") or spec.get("tags"):
            assert name in failed, \
                f"{spec['mod']}/{garbage_name}: {name} not in last_partial_failure"


# ── T3 逐源同判 ─────────────────────────────────────────────────────

# 核心边角行(全部源上断言守卫与读循环同判)
CORE_LINES = [
    "203.0.113.5",             # 裸 IP
    "203.0.113.0/24",          # 网段
    "203.0.113.1/32",          # 带 / 的主机位
    "# pure comment",          # 纯 # 行
    "",                        # 空行
    "   ",                     # 空白行
    "Too Many Requests",
    "Total: 2",
    "﻿203.0.113.9",        # BOM + IP
    "2001:db8::1",             # IPv6
    "2001:db8::/48",           # IPv6 网段
    "171.25.193.25,2026-12-23T18:32:43",   # ip,ts(tor_exits 数据行形)
]
# 行内注释行:守卫剥行内注释(#1925 同一把尺),部分自写读循环(spamhaus
# 只剥 ;)不剥 —— 放行方向的差异允许(守卫放行、重建丢弃 = 文件里多一行
# 死行,与修前行为一致);「读循环收、守卫拒」方向仍然必判。
INLINE_COMMENT_LINES = [
    "198.51.100.7 ; inline-semi",
    "198.51.100.8 # inline-hash",
]


# 已知放行方向不对称(守卫放行、重建丢弃;不违反「读循环收 ⇒ 守卫
# 放行」的必判方向,记录见工作日志与 PR 待人裁):abuseipdb 的
# ipAddress 是裸 IP,重建读循环一律补 /32|/128,天生装不下 CIDR 行;
# 守卫与 #1925 共用一把尺,CIDR 词放行。
KNOWN_PERMISSIVE = {
    ("abuseipdb", "203.0.113.0/24"),
    ("abuseipdb", "203.0.113.1/32"),
    ("abuseipdb", "2001:db8::/48"),
}


def _upstream_line(spec, line):
    """把核心边角行翻译成各源的上游行形态。"""
    mod = spec["mod"]
    if mod == "nordvpn":
        return f"{line},servername,comment"
    if mod == "myip_ms":
        return f"deny from {line}"
    if mod == "tor_exits":
        ip, _, ts = line.partition(",")
        if ts and ip.count(".") == 3:
            return f"ExitAddress {ip} {ts.replace('T', ' ')}"
        return f"ExitAddress {line}"
    return line


def _guard_pass(spec, upstream_line):
    """守卫这一侧(整份文本原样落盘的源):同一把尺,镜像各源
    download 里的判定。"""
    from ipdb._declarations import _reject_non_ip_tokens
    from ipdb._sources._base import _ip_list_tokens
    import importlib
    mod = importlib.import_module(f"ipdb._sources.{spec['mod']}")
    cls = getattr(mod, spec["cls"])
    try:
        _reject_non_ip_tokens(cls.name, _ip_list_tokens(upstream_line))
    except RuntimeError:
        return False
    return True


def _guard_verdict(spec, data_line):
    """守卫这一侧,逐行谓词(同 #1925 T4 口径):这一行经守卫取词后
    是不是 IP/网段。整份文本落盘的源 = _list_line_is_ip(原行);
    abuseipdb = _list_line_is_ip(ipAddress);基类路径 = _list_line_is_ip
    (守卫取词后的词,tor_exits 换算网段串)。"""
    from ipdb._declarations import _list_line_is_ip
    import importlib
    mod = importlib.import_module(f"ipdb._sources.{spec['mod']}")
    cls = getattr(mod, spec["cls"])
    if spec["mod"] == "abuseipdb":
        return _list_line_is_ip(data_line)
    if spec["mod"] in ("spamhaus", "x4bnet_vpn", "blocklist_de",
                       "firehol", "echelon"):
        return _list_line_is_ip(data_line)
    probe = cls(data_dir=tmp_read_dir(spec))
    token = data_line
    if hasattr(probe, "_guard_token"):
        token = probe._guard_token(data_line)
    return _list_line_is_ip(token)


def _rebuild_accepts(spec, data_line):
    """重建这一侧:把「写进数据文件的词」写进临时数据文件,看读循环
    (member_networks)收不收。"""
    import importlib
    mod = importlib.import_module(f"ipdb._sources.{spec['mod']}")
    cls = getattr(mod, spec["cls"])
    kwargs = {}
    if spec.get("lists"):
        kwargs["selected_lists"] = spec["lists"]
    if spec.get("tags"):
        kwargs["selected_tags"] = spec["tags"]
    inst = cls(data_dir=tmp_read_dir(spec), **kwargs)
    if spec.get("is_dir"):
        suffix = ".txt" if spec["mod"] != "firehol" else ".netset"
        names = spec.get("lists") or spec.get("tags")
        inst._path.mkdir(parents=True, exist_ok=True)
        for i, name in enumerate(names):
            body = data_line if i == 0 else ""
            (inst._path / f"{name}{suffix}").write_text(body)
    elif spec["mod"] == "abuseipdb":
        payload = {"data": [{"ipAddress": data_line}]} if data_line.strip() else {"data": []}
        inst._path.write_text(json.dumps(payload))
    else:
        inst._path.write_text(data_line)
    return any(True for _ in inst.member_networks())


_TMP_READ_DIRS = {}


def tmp_read_dir(spec):
    """T3 读侧用的每源临时目录(测试结束后统一清理)。"""
    import tempfile
    d = _TMP_READ_DIRS.setdefault(spec["mod"], tempfile.mkdtemp(prefix="t1931-read-"))
    return Path(d)


@pytest.mark.parametrize("spec", SOURCES, ids=lambda s: s["mod"])
@pytest.mark.parametrize("line", CORE_LINES + INLINE_COMMENT_LINES)
def test_guard_matches_rebuild(spec, line, monkeypatch):
    """T3/F3:逐源同判。核心边角行断言相等;行内注释行只判「读循环收
    ⇒ 守卫放行」(放行方向的 asymmetry 见模块 docstring 与工作日志)。"""
    upstream = _upstream_line(spec, line)
    import importlib
    mod = importlib.import_module(f"ipdb._sources.{spec['mod']}")
    cls = getattr(mod, spec["cls"])
    written = None
    if spec["mod"] == "abuseipdb":
        written = upstream.strip()   # ipAddress 原样进 JSON
    elif spec["mod"] in ("spamhaus", "x4bnet_vpn", "blocklist_de",
                         "firehol", "echelon"):
        written = upstream           # 整份文本原样落盘
    else:
        probe = cls(data_dir=tmp_read_dir(spec))
        raw_entries = probe.parse_raw(upstream.encode())
        if raw_entries:
            written = raw_entries[0]   # 落盘的是 parse_raw 产出,不是守卫词
    if written is None:
        # 读循环永远见不到这行(parse 丢弃 / 零条目):守卫谓词也必须拒
        assert not _guard_verdict(spec, upstream.strip() or upstream), spec["mod"]
        return
    guard_ok = _guard_verdict(spec, written)
    rebuild_ok = _rebuild_accepts(spec, written)
    if rebuild_ok:
        # 方向「读循环收、守卫拒」= 偏离,必判(出现即停下回报)
        assert guard_ok, \
            f"{spec['mod']}: rebuild accepts but guard rejects: {line!r}"
    if line in CORE_LINES and (spec["mod"], line) not in KNOWN_PERMISSIVE:
        # 核心边角行:两侧必须同判
        assert guard_ok == rebuild_ok, \
            f"{spec['mod']}: guard={guard_ok} rebuild={rebuild_ok} for {line!r}"
