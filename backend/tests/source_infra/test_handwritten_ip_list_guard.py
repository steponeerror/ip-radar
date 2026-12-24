"""#1931 手写名单源下载期内容守卫。

五组测试(判据见工单 #1931 任务书 §3;review-1944-r2 P3-b 口径订正):
- T1 test_real_file_roundtrip:12 源 × 盘上真文件回喂,守卫不误拒,
  落盘字节与期望逐字节相同(真文件只读副本 dev/1931/real/,CI 无副本
  时 skip)。
- T2 test_garbage_keeps_old_file:12 源 × 6 种垃圾响应(design-1925
  附录 A.4 同款),全部被挡、旧文件一字不动。修前 9 源被顶(红先证)。
- T3 test_guard_matches_rebuild:逐源同判——守卫放行 ⇔ 重建读循环收下
  同一行;方向「读循环收、守卫拒」出现即红(偏离要停下回报,不单边
  放宽任一侧)。
- T5 test_base_download_roster_no_false_reject:全名册不误拒(见该测试
  docstring;需本机生产副本,CI 与缺省工作树 skip,review-1944-r2 N-3)。
- P0-1 三格:test_base_download_csv_clean_body / declared csv / 声明带键
  ip_list 落盘成功字节正确(entry 不是 IP 词的源声明不查)。

打桩方法照 dev/1931/probe.py:对 `ipdb._sources._download.download_file`
与各源模块顶层的同名绑定同时打桩;spamhaus / x4bnet_vpn 用
download 的 `http_get` 测试缝传桩(review-1944 P3-2;缺省 None =
生产行为,不再直接赋值类的 `_http_get` 私名)。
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
# T5 名册用的生产数据只读副本(不拷、只 read_bytes;untracked 本地件,
# CI 两处都没有 → 整组 skip)。
PROD_DIR = Path(os.environ.get(
    "IPRADAR_1931_PROD_DIR",
    str(REPO_ROOT / ".eval-prod-data.fresh-20261224")))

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

# review-1944 P0-1:走基类 download 的手写 CsvSource。修前被基类
# IP 守卫拒掉;#1954 起 CsvSource._guard_entries 缺省 = 抽样行级校验
# (HTML 页等 0 可解析行响应在下载期就拒,抽样桶测试见
# tests/source_infra/test_csv_guard.py 与本文件名册的抽样桶)。不进
# SOURCES——T2 的垃圾响应对 CSV 源是合法原始字节(parse_raw 整份
# 落盘)。
CSV_SPEC = dict(mod="proxyscrape", cls="ProxyScrapeSource",
                fname="proxyscrape.csv")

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
    if spec.get("cls_obj") is not None:
        # 动态编译的声明源(_compile 产物)没有模块名/类名可查。
        cls = spec["cls_obj"]
        mod = importlib.import_module(
            f"ipdb._sources.{spec.get('mod', '_base')}")
    else:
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
    kwargs = {}
    if spec.get("lists"):
        kwargs["selected_lists"] = spec["lists"]
    if spec.get("tags"):
        kwargs["selected_tags"] = spec["tags"]
    try:
        _dl.download_file = stub_dl
        if orig_mod_dl is not None:
            mod.download_file = stub_dl
        if spec["mod"] == "abuseipdb" and monkeypatch is not None:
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


# ── review-1944 P2-1:abuseipdb 的守卫必须有测试走到 ─────────────

def test_abuseipdb_bad_ip_address_in_data(tmp_path, monkeypatch):
    """data 列表里混进坏 ipAddress(T2 的 6 种垃圾都在 JSON 闸就被
    挡,修前这段守卫零测试走到):RuntimeError、旧文件一字不动。"""
    spec = next(s for s in SOURCES if s["mod"] == "abuseipdb")
    old = seed_old_files(spec, tmp_path)
    payload = json.dumps({"meta": {}, "data": [
        {"ipAddress": "203.0.113.7"},
        {"ipAddress": "Too Many Requests"}]}).encode()
    inst, err = feed_download(spec, tmp_path, payload, monkeypatch)
    assert isinstance(err, RuntimeError), err
    assert "not IP/CIDR" in str(err)
    for p, old_bytes in old.items():
        assert p.read_bytes() == old_bytes


# ── review-1944 P0-1:走基类 download 的 CsvSource / 声明源不误拒 ──

# 声明夹具照 test_declarations.VALID_CSV / test_declarations_keys_list.
# KEYED_LIST 的治理字段缩到最小(sample 对拍不走——这里直接 _compile)。
DECL_CSV_YAML = """\
name: decl_guard_csv
url: https://example.com/feed.csv
filename: decl_guard_csv.csv
stale_days: 2
category: threat
reliability: 0.60
provenance_tier: B
publisher: Example Feeds
attribution:
  name: Example Feeds
  url: https://example.com/feeds
data_license: MIT
fields: ["is_malicious"]
classification_type: blacklist
verdict: malicious
parser: csv
csv:
  header: true
  ip_column: ip
  columns:
    verdict:
      from: threat
      values: {malware: malicious}
  empty_values: ["", "N/A"]
  unmapped: keep
"""

DECL_KEYED_YAML = """\
name: decl_guard_keys
url: https://example.com/domains.txt
filename: decl_guard_keys.txt
stale_days: 1
category: threat
reliability: 0.55
provenance_tier: C
publisher: Example Lists
attribution:
  name: Example Lists
  url: https://example.com/about
data_license: CC-BY-4.0
fields: ["is_malicious"]
classification_type: blacklist
verdict: malicious
key_types: [domain]
parser: ip_list
ip_list:
  strip_inline_comment: ["#"]
"""


def _decl_cls(yaml_text, tmp_path):
    import yaml
    from ipdb import _declarations as decl
    p = tmp_path / "decl.yaml"
    p.write_text(yaml_text, encoding="utf-8")
    return decl._compile(yaml.safe_load(yaml_text), "repo", p)


def test_handwritten_csv_source_download_clean_body(tmp_path):
    """走基类 download 的手写 CsvSource(proxyscrape)喂干净 CSV:
    落盘成功、字节正确(修前被基类守卫拒,证红原文见工作日志)。"""
    body = b"protocol,ip,port\nhttp,203.0.113.7,8080\nhttp,203.0.113.8,8080\n"
    inst, err = feed_download(CSV_SPEC, tmp_path, body)
    assert err is None, err
    # 基类 download 写 "\n".join(entries) + "\n";CSV 的 entry 是整份文本
    # (自带尾换行),落盘比 body 多一个尾换行。
    assert (tmp_path / "proxyscrape.csv").read_bytes() == body + b"\n"


def test_declared_csv_download_clean_body(tmp_path):
    """声明式 csv(ipsum.yaml 同族)经基类 download:落盘成功、
    字节正确(修前被基类守卫拒)。"""
    cls = _decl_cls(DECL_CSV_YAML, tmp_path)
    body = b"ip,threat\n198.51.100.7,malware\n203.0.113.8,malware\n"
    inst, err = feed_download(dict(mod="_base", cls_obj=cls), tmp_path, body)
    assert err is None, err
    assert (tmp_path / "decl_guard_csv.csv").read_bytes() == body + b"\n"


def test_declared_keyed_ip_list_download_clean_body(tmp_path):
    """声明带键 ip_list(产出域名原词,不是 IP 词)不查 IP 守卫:
    落盘成功、字节正确(修前被基类守卫拒)。错误页由零键拒落盘拦。"""
    cls = _decl_cls(DECL_KEYED_YAML, tmp_path)
    body = b"# header\nevil.example.com\ntagged.example.com\n"
    inst, err = feed_download(dict(mod="_base", cls_obj=cls), tmp_path, body)
    assert err is None, err
    assert (tmp_path / "decl_guard_keys.txt").read_bytes() == \
        b"evil.example.com\ntagged.example.com\n"


# ── T5 名册不误拒(review-1944 P0-1)────────────────────────────

def _walk_subclasses(cls):
    for sub in cls.__subclasses__():
        yield sub
        yield from _walk_subclasses(sub)


def test_base_download_roster_no_false_reject(tmp_path):
    """走基类 download(没有覆写 download)的每个 IpListSource 子类,
    parse_raw 对盘上真文件(生产只读副本,只 read_bytes)的产出经
    真实守卫路径 inst._guard_entries(含 _guard_token 取词与
    _reject_non_ip_tokens 判词)必须放行;或者该类已声明 entry 不是
    IP 词(_guard_entries 覆写为不查:声明带键名单),或属 CsvSource
    抽样族(缺省走 #1954 抽样行级校验,真文件必须被守卫放行;真文件
    前 1000 行好行密度 99.9%–100%,不误拒)。
    tor_exits / myip_ms 盘上是解析后的规范化件,parse_raw 回喂产出空
    = 空转,不算证据——靠下面的存活断言兜。
    名册判定(review-1944-r2 N-3):先用 pkgutil 把 ipdb._sources 全部
    模块导入再 __subclasses__() 递归,不靠「先跑的测试恰好导入过谁」;
    类只认 __module__ 在 ipdb. 下的(tests / conftest / 就地定义的
    _IpsumLike 之类假类不进名册)。只在本机带生产副本目录时跑,
    CI 与缺省工作树 skip。"""
    if not PROD_DIR.exists():
        pytest.skip("生产数据只读副本不在本机(untracked)")
    import importlib
    import pkgutil
    import ipdb._sources as _pkg
    for _m in pkgutil.iter_modules(_pkg.__path__):
        importlib.import_module(f"{_pkg.__name__}.{_m.name}")
    from ipdb._sources._base import CsvSource, IpListSource
    all_names = set()
    roster = []
    for cls in _walk_subclasses(IpListSource):
        mod = cls.__module__
        if not mod.startswith("ipdb."):
            continue   # tests / conftest / 就地定义的假类
        all_names.add(cls.__name__)
        if "download" in cls.__dict__:
            continue   # 自写 download,守卫各自接在写盘之前
        roster.append(cls)
    # 名册规模钉子:已知类名必须在全名册里(防 __subclasses__ 只看见
    # 已导入模块导致的静默缩水,review-1944-r2 N-3)。
    for known in ("AbuseIPDBSource", "DanMeUkTorSource", "CsvSource",
                  "ProxyScrapeSource", "NerdMedConfSource", "TorExitSource",
                  "FireholBlocklistSource", "Declared_hookzof",
                  "TurrisGreylistSource", "DrbRaSource"):
        assert known in all_names, f"{known} missing from roster"
    # P3-7 钉子(review-1957):自写 download 的 CsvSource 子类集合是
    # 闭集——新成员必须显式归档到这条断言里,防止新子类静默绕开
    # #1954 缺省抽样(它的守卫接在自写 download 的写盘之前)。
    self_dl_csv = sorted(
        c.__name__ for c in _walk_subclasses(CsvSource)
        if c.__module__.startswith("ipdb.") and "download" in c.__dict__)
    assert self_dl_csv == ["HonyportSource", "ThreatClusterSource"], \
        f"self-download CsvSource roster changed: {self_dl_csv}"
    total = skipped_not_ip = empty = nonempty_ok = sampled_ok = 0
    names = []
    for cls in roster:
        if cls._guard_entries is CsvSource._guard_entries:
            # #1954 抽样行级校验族:真文件必须被守卫放行。
            fname = getattr(cls, "filename", None)
            p = PROD_DIR / fname if fname else None
            if not fname or not p.is_file():
                continue   # 无真文件,不产证据
            total += 1
            names.append(cls.__name__)
            inst = cls(data_dir=tmp_path / cls.__name__)
            entries = inst.parse_raw(p.read_bytes())
            assert entries, f"{cls.__name__}: parse_raw empty on real file"
            try:
                cls._guard_entries(inst, entries)
            except RuntimeError as e:
                raise AssertionError(
                    f"{cls.__name__}: sampling guard rejected its own real "
                    f"file: {e}") from e
            sampled_ok += 1
            continue
        if cls._guard_entries is not IpListSource._guard_entries:
            skipped_not_ip += 1   # 按类型声明 entry 不是 IP 词
            continue
        fname = getattr(cls, "filename", None)
        p = PROD_DIR / fname if fname else None
        if not fname or not p.is_file():
            continue   # 无真文件(目录型源 / 缺件),不产证据
        total += 1
        names.append(cls.__name__)
        inst = cls(data_dir=tmp_path / cls.__name__)
        entries = inst.parse_raw(p.read_bytes())
        if not entries:
            empty += 1   # 规范化件回喂空转(tor_exits / myip_ms 形)
            continue
        try:
            inst._guard_entries(entries)
        except RuntimeError as e:
            raise AssertionError(
                f"{cls.__name__}: guard rejected its own real file "
                f"({len(entries)} entries): {e}") from e
        nonempty_ok += 1
    # 存活断言:名册不能全空转——IP 词族至少一个类全过,抽样族至少
    # 一个类被守卫放行。
    assert nonempty_ok >= 1, (
        f"roster alive check failed: checked={total} empty={empty} "
        f"skipped_not_ip={skipped_not_ip} sampled_ok={sampled_ok} "
        f"names={names}")
    assert sampled_ok >= 1, (
        f"csv sampling roster empty: sampled_ok={sampled_ok} "
        f"skipped_not_ip={skipped_not_ip} names={names}")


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
    """守卫这一侧(整份文本原样落盘的源,review-1944 P3-1):与真实
    守卫同一口径——查 `_ip_list_tokens` 的产出,不是原行;产出为空
    (纯注释 / 空行)= 没有坏词可查,放行。"""
    from ipdb._declarations import _reject_non_ip_tokens
    from ipdb._sources._base import _ip_list_tokens
    import importlib
    mod = importlib.import_module(f"ipdb._sources.{spec['mod']}")
    cls = getattr(mod, spec['cls'])
    try:
        _reject_non_ip_tokens(cls.name, _ip_list_tokens(upstream_line))
    except RuntimeError:
        return False
    return True


WHOLE_TEXT_MODS = ("spamhaus", "x4bnet_vpn", "blocklist_de",
                   "firehol", "echelon")


def _has_data_line(text):
    """整份文本源侧:这段内容里有没有数据行(_ip_list_tokens 产出
    非空)。产出为空 = 守卫不查、读循环也不收。"""
    from ipdb._sources._base import _ip_list_tokens
    return any(True for _ in _ip_list_tokens(text))


def _guard_verdict(spec, data_line):
    """守卫这一侧,逐行谓词(同 #1925 T4 口径):这一行经守卫取词后
    是不是 IP/网段。abuseipdb = _list_line_is_ip(ipAddress);基类路径
    = _list_line_is_ip(守卫取词后的词,tor_exits 换算网段串)。整份
    文本落盘的源走 _guard_pass(review-1944 P3-1:查 _ip_list_tokens
    的产出),不在本函数。"""
    from ipdb._declarations import _list_line_is_ip
    import importlib
    mod = importlib.import_module(f"ipdb._sources.{spec['mod']}")
    cls = getattr(mod, spec["cls"])
    if spec["mod"] == "abuseipdb":
        return _list_line_is_ip(data_line)
    assert spec["mod"] not in WHOLE_TEXT_MODS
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
    """T3 读侧用的每源临时目录(session 级统一清理,review-1944 P3-2)。"""
    import tempfile
    d = _TMP_READ_DIRS.setdefault(spec["mod"], tempfile.mkdtemp(prefix="t1931-read-"))
    return Path(d)


@pytest.fixture(scope="session", autouse=True)
def _cleanup_tmp_read_dirs():
    """review-1944 P3-2:T3 读侧临时目录原来只建不删,每跑一次漏
    12 个;模块会话结束统一清理。"""
    yield
    import shutil
    for d in _TMP_READ_DIRS.values():
        shutil.rmtree(d, ignore_errors=True)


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
    elif spec["mod"] in WHOLE_TEXT_MODS:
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
    if spec["mod"] in WHOLE_TEXT_MODS and not _has_data_line(upstream):
        # review-1944 P3-1:纯注释行 / 空行不是数据行,真实守卫查
        # _ip_list_tokens 的产出,产出为空 = 没有坏词可查(不拒);
        # 读循环也不收——两边都没有词进库。
        assert not _rebuild_accepts(spec, written), spec["mod"]
        return
    guard_ok = (_guard_pass(spec, written)
                if spec["mod"] in WHOLE_TEXT_MODS
                else _guard_verdict(spec, written))
    rebuild_ok = _rebuild_accepts(spec, written)
    if line == CORE_LINES[0]:
        # 存活钉(review-1944 P3-1):裸 IP 行两侧都必须收,
        # 防守卫与读循环两边恒 False 时同判断言空转。
        assert guard_ok and rebuild_ok, spec["mod"]
    if rebuild_ok:
        # 方向「读循环收、守卫拒」= 偏离,必判(出现即停下回报)
        assert guard_ok, \
            f"{spec['mod']}: rebuild accepts but guard rejects: {line!r}"
    if line in CORE_LINES and (spec["mod"], line) not in KNOWN_PERMISSIVE:
        # 核心边角行:两侧必须同判
        assert guard_ok == rebuild_ok, \
            f"{spec['mod']}: guard={guard_ok} rebuild={rebuild_ok} for {line!r}"
