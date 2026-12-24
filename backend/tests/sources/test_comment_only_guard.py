"""#1956 自写 download 各源(spamhaus / x4bnet_vpn / blocklist_de /
firehol / echelon,共五家;用汉字数词,阿拉伯数字源数会撞
check_source_counts 的源数字面量通扫闸)对「只有注释行」的响应加
零条目门槛。

现象(#1956,来自 review-1955 P1-1 顺带盘点):spamhaus / x4bnet_vpn /
blocklist_de / firehol / echelon 自写 ``download``,守卫走
``_ip_list_tokens``(纯注释行不产出)→ ``_reject_non_ip_tokens`` 零词即
过 → 注释字节照常落盘顶掉好文件。基类 ``download`` 的零条目判断
(#1951 回修)已是「没有一个非纯注释条目」,本票把同一口径(同一把尺
``_pure_comment_line``)补进这 5 个自写 download。

测试组(工单 #1956 任务书 S3):
- T1 test_comment_only_join_sources_rejected:spamhaus / x4bnet_vpn
  双路都只有注释行 → RuntimeError,旧 join 文件一字不动。修前注释字节
  落盘(红先证,红输出见 work-log-1956.md)。
- T2 test_comment_only_dir_list_is_fetch_failure:目录型源单列表只有
  注释 = 这一份抓取失败(该列表不落、旧文件不动、记 failed),其余
  列表照常落。修前注释字节顶掉旧文件(红先证)。
- T3 既有垃圾矩阵 = tests/source_infra/test_handwritten_ip_list_guard.py
  (不在本文件重复;定向门里与 本文件 同跑,全绿 = 新门槛不改变既有
  垃圾判定,未加新垃圾格)。
- T4 test_real_files_roundtrip:5 源真文件回喂,改前改后落盘字节相同
  (真文件来自生产数据只读快照,CI 无副本 → 整组 skip)。

打桩方法照 tests/source_infra/test_handwritten_ip_list_guard.py 的
feed_download:对 ``ipdb._sources._download.download_file`` 与各源模块
顶层的同名绑定同时打桩;spamhaus / x4bnet_vpn 走 download 的
``http_get`` 测试缝(review-1944 P3-2)。
"""

import importlib
import os
from pathlib import Path

import pytest

GOOD_LIST = "203.0.113.5\n203.0.113.0/24\n198.51.100.7\n"
# 两种纯注释形态(#1951 逐形状对照表同款:; 与 # 都只剥注释)
COMMENT_ONLY_VARIANTS = [b"; header\n", b"# header\n"]

REPO_ROOT = Path(__file__).resolve().parents[3]
# 生产数据只读快照(untracked 本地件,CI 两处都没有 → T4 skip)。
PROD_DIR = Path(os.environ.get(
    "IPRADAR_1931_PROD_DIR",
    str(REPO_ROOT / ".eval-prod-data.fresh-20261224")))

# 5 个自写 download 的源(工单 #1956 票面)
JOIN_SPECS = [
    dict(mod="spamhaus", cls="SpamhausSource", fname="spamhaus_drop.txt",
         v4_key="drop", v6_key="dropv6"),
    dict(mod="x4bnet_vpn", cls="X4BNetVPNSource", fname="x4bnet_vpn.txt",
         v4_key="ipv4", v6_key="ipv6"),
]
DIR_SPECS = [
    dict(mod="firehol", cls="FireholBlocklistSource", fname="firehol",
         lists=["firehol_level1", "firehol_level2"], suffix=".netset"),
    dict(mod="blocklist_de", cls="BlocklistDeSource", fname="blocklist_de",
         lists=["ssh", "all"], suffix=".txt"),
    dict(mod="echelon", cls="EchelonSource", fname="echelon",
         tags=["admin-panel-hunt", "cgi-script-hunt"], suffix=".txt"),
]


# ── 打桩(照 test_handwritten_ip_list_guard.feed_download 同法) ────

def _feed(spec, work_dir, payload, monkeypatch=None):
    """喂一次真 download():payload 是 bytes 或 {子列表名: bytes}。
    返回 (instance, error_or_None)。"""
    import ipdb._sources._download as _dl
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
        inst = cls(data_dir=work_dir, **kwargs)
        err = None
        try:
            if spec["mod"] in ("spamhaus", "x4bnet_vpn"):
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


def _seed_old_files(spec, work_dir):
    """铺「旧好文件」,返回 {文件路径: 旧字节}。"""
    files = {}
    if spec.get("lists") or spec.get("tags"):
        d = Path(work_dir) / spec["fname"]
        d.mkdir(parents=True, exist_ok=True)
        for name in spec.get("lists") or spec.get("tags"):
            p = d / f"{name}{spec['suffix']}"
            p.write_text(GOOD_LIST)
            files[p] = p.read_bytes()
    else:
        p = Path(work_dir) / spec["fname"]
        p.write_text(GOOD_LIST)
        files[p] = p.read_bytes()
    return files


# ── T1 拼接型(spamhaus / x4bnet_vpn) ───────────────────────────────

@pytest.mark.parametrize("spec", JOIN_SPECS, ids=lambda s: s["mod"])
@pytest.mark.parametrize("comment", COMMENT_ONLY_VARIANTS,
                         ids=["semicolon", "hash"])
def test_comment_only_join_sources_rejected(spec, comment, tmp_path):
    """双路都只有注释行 → RuntimeError,旧 join 文件一字不动(#1956)。

    修前:_ip_list_tokens 不产出纯注释行,守卫零词即过,注释字节照常
    落盘顶掉好文件(红先证,work-log-1956.md)。"""
    old = _seed_old_files(spec, tmp_path)
    payload = {spec["v4_key"]: comment, spec["v6_key"]: comment}
    inst, err = _feed(spec, tmp_path, payload)
    assert isinstance(err, RuntimeError), f"{spec['mod']}: comment-only response must be rejected"
    assert "no entries" in str(err)
    (p, old_bytes), = old.items()
    assert p.read_bytes() == old_bytes   # 旧文件一字不动
    assert inst.last_partial_failure == []


# ── T2 目录型(firehol / blocklist_de / echelon) ─────────────────────

@pytest.mark.parametrize("spec", DIR_SPECS, ids=lambda s: s["mod"])
@pytest.mark.parametrize("comment", COMMENT_ONLY_VARIANTS,
                         ids=["semicolon", "hash"])
def test_comment_only_dir_list_is_fetch_failure(spec, comment, tmp_path):
    """单列表只有注释 = 这一份抓取失败(#1931 目录型口径):该列表不
    落、旧文件不动、记 last_partial_failure;其余列表照常落。

    修前:守卫对纯注释零词即过,注释字节顶掉该列表的旧文件(红先证)。"""
    files = _seed_old_files(spec, tmp_path)
    names = spec.get("lists") or spec.get("tags")
    bad_name, good_name = names
    payload = {}
    for n in names:
        payload[n] = comment if n == bad_name else GOOD_LIST.encode()
    inst, err = _feed(spec, tmp_path, payload)
    assert err is None, f"{spec['mod']}: single bad list must not fail the whole download"
    assert bad_name in inst.last_partial_failure
    for p, old_bytes in files.items():
        if bad_name in p.name:
            assert p.read_bytes() == old_bytes   # 坏列表旧文件一字不动
        else:
            assert p.read_bytes() == GOOD_LIST.encode()   # 好列表照常落


# ── T4 真文件回喂(只在本机;CI 无快照 → skip) ──────────────────────

_prod_snapshot = pytest.mark.skipif(
    not (PROD_DIR / "spamhaus_drop.txt").exists(),
    reason="生产数据只读快照不在本机(untracked 本地件;CI 与缺省工作树 skip)")


@_prod_snapshot
@pytest.mark.parametrize("spec", JOIN_SPECS, ids=lambda s: s["mod"])
def test_real_files_roundtrip_join(spec, tmp_path):
    """真文件回喂:守卫不误拒,落盘字节 = 喂入字节(spamhaus /
    x4bnet_vpn 按落盘格式 = v4+v6 拼接,真文件本身就是拼接件,对半拆开
    再喂,期望写出与原字节逐位相同)。"""
    raw = (PROD_DIR / spec["fname"]).read_bytes()
    assert raw.strip(), f"{spec['fname']} empty?"
    lines = raw.splitlines(keepends=True)
    half = (len(lines) + 1) // 2
    v4, v6 = b"".join(lines[:half]), b"".join(lines[half:])
    if v4 and not v4.endswith(b"\n"):
        v4 += b"\n"
    inst, err = _feed(spec, tmp_path, {spec["v4_key"]: v4, spec["v6_key"]: v6})
    assert err is None, f"{spec['mod']} real file must pass the guard: {err}"
    assert (tmp_path / spec["fname"]).read_bytes() == raw


@_prod_snapshot
@pytest.mark.parametrize("spec", DIR_SPECS, ids=lambda s: s["mod"])
def test_real_files_roundtrip_dir(spec, tmp_path):
    """真文件回喂:每个子文件喂盘上真字节,落盘字节逐位相同。"""
    names = spec.get("lists") or spec.get("tags")
    src_dir = PROD_DIR / spec["fname"]
    payload = {}
    expected = {}
    for n in names:
        raw = (src_dir / f"{n}{spec['suffix']}").read_bytes()
        payload[n] = raw
        expected[f"{n}{spec['suffix']}"] = raw
    inst, err = _feed(spec, tmp_path, payload)
    assert err is None, f"{spec['mod']} real files must pass the guard: {err}"
    out_dir = tmp_path / spec["fname"]
    for name, want in expected.items():
        assert (out_dir / name).read_bytes() == want
