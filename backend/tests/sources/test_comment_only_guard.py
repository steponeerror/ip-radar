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
- T5(工单 #1962,review-1958 P2-2):拼接型两源逐路判纯注释——
  v4 纯注释 + v6 正常、v4 正常 + v6 纯注释各两格;任一路纯注释 =
  这一路抓取失败,整次不写盘、旧文件一字不动(v4 路记 ["v4"] 并
  raise,v6 路照既有「v6 抓取失败 → 记 ["v6"]、return 不写盘」口径)。
- T6(工单 #1962,review-1958 P3-3):目录型「全部列表纯注释 → 走
  既有全挂判定」与「blocklist_de 锚 all 纯注释 → 零替换」;
  T2 补 .dl scratch 已清与 last_partial_errors 尾摘断言。
- T7(工单 #1962,review-1958 P2-1):自写 download 名册钉子——
  自写 download 且未覆写 _guard_entries 的 IpListSource 子类是
  闭集,新增第 8 个必须显式归档。

打桩用共享助手 tests/_download_feed_helpers.py(#1962,review-1958
P3-4,与 test_handwritten_ip_list_guard.py 的 feed_download /
seed_old_files 收成一份):对 ``ipdb._sources._download.download_file``
与各源模块顶层的同名绑定同时打桩;spamhaus / x4bnet_vpn 走 download
的 ``http_get`` 测试缝(review-1944 P3-2)。
"""

import os
from pathlib import Path

import pytest

from tests._download_feed_helpers import GOOD_LIST, feed_download, seed_old_files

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
         v4_key="drop", v6_key="dropv6", http_get=True),
    dict(mod="x4bnet_vpn", cls="X4BNetVPNSource", fname="x4bnet_vpn.txt",
         v4_key="ipv4", v6_key="ipv6", http_get=True),
]
DIR_SPECS = [
    dict(mod="firehol", cls="FireholBlocklistSource", fname="firehol",
         lists=["firehol_level1", "firehol_level2"], suffix=".netset"),
    dict(mod="blocklist_de", cls="BlocklistDeSource", fname="blocklist_de",
         lists=["ssh", "all"], suffix=".txt"),
    dict(mod="echelon", cls="EchelonSource", fname="echelon",
         tags=["admin-panel-hunt", "cgi-script-hunt"], suffix=".txt"),
]




# ── T1 拼接型(spamhaus / x4bnet_vpn) ───────────────────────────────

@pytest.mark.parametrize("spec", JOIN_SPECS, ids=lambda s: s["mod"])
@pytest.mark.parametrize("comment", COMMENT_ONLY_VARIANTS,
                         ids=["semicolon", "hash"])
def test_comment_only_join_sources_rejected(spec, comment, tmp_path):
    """双路都只有注释行 → RuntimeError,旧 join 文件一字不动(#1956)。

    修前:_ip_list_tokens 不产出纯注释行,守卫零词即过,注释字节照常
    落盘顶掉好文件(红先证,work-log-1956.md)。"""
    old = seed_old_files(spec, tmp_path)
    payload = {spec["v4_key"]: comment, spec["v6_key"]: comment}
    inst, err = feed_download(spec, tmp_path, payload)
    (p, old_bytes), = old.items()
    assert p.read_bytes() == old_bytes   # 旧文件一字不动(review-1958
    # P3-3:这条单独放第一句证红——修前它红(注释字节落盘),修后只
    # 有第一格证红能同时看到两态)
    assert isinstance(err, RuntimeError), f"{spec['mod']}: comment-only response must be rejected"
    assert "no entries" in str(err)
    # #1962 逐路判后双路全注释走 v4 路:记 ["v4"] 再 raise(同 v4
    # 抓取失败口径;修前拼接判 raise 不动 partial 记账)
    assert inst.last_partial_failure == ["v4"]


# ── T2 目录型(firehol / blocklist_de / echelon) ─────────────────────

@pytest.mark.parametrize("spec", DIR_SPECS, ids=lambda s: s["mod"])
@pytest.mark.parametrize("comment", COMMENT_ONLY_VARIANTS,
                         ids=["semicolon", "hash"])
def test_comment_only_dir_list_is_fetch_failure(spec, comment, tmp_path):
    """单列表只有注释 = 这一份抓取失败(#1931 目录型口径):该列表不
    落、旧文件不动、记 last_partial_failure;其余列表照常落。

    修前:守卫对纯注释零词即过,注释字节顶掉该列表的旧文件(红先证)。"""
    files = seed_old_files(spec, tmp_path)
    names = spec.get("lists") or spec.get("tags")
    bad_name, good_name = names
    payload = {}
    for n in names:
        payload[n] = comment if n == bad_name else GOOD_LIST.encode()
    inst, err = feed_download(spec, tmp_path, payload)
    assert err is None, f"{spec['mod']}: single bad list must not fail the whole download"
    assert bad_name in inst.last_partial_failure
    # review-1958 P3-3:失败列表的 .dl scratch 已清、错误尾摘有留痕。
    assert not list(Path(tmp_path).rglob("*.dl")), f"{spec['mod']}: .dl scratch must be cleaned"
    tail = inst.last_partial_errors.get(bad_name)
    assert tail, f"{spec['mod']}: error tail missing for {bad_name}"
    for p, old_bytes in files.items():
        if bad_name in p.name:
            assert p.read_bytes() == old_bytes   # 坏列表旧文件一字不动
        else:
            assert p.read_bytes() == GOOD_LIST.encode()   # 好列表照常落


# ── T5 逐路判(#1962,review-1958 P2-2;红先证) ─────────────────────

@pytest.mark.parametrize("spec", JOIN_SPECS, ids=lambda s: s["mod"])
@pytest.mark.parametrize("bad_leg", ["v4", "v6"], ids=["v4-only", "v6-only"])
def test_comment_only_single_leg_is_leg_failure(spec, bad_leg, tmp_path):
    """任一路纯注释 = 这一路抓取失败(#1962,review-1958 P2-2):整次
    不写盘、旧文件一字不动。修前只判拼接后,另一路正常时有数据词,
    门槛放行、该路条目全没还照常落盘且零失败信号(红先证,
    work-log-1962.md)。

    口径与两源既有的抓取失败分支一致(2026-12-24 代裁):v4 路纯注释
    → 记 ["v4"] 并 raise(同 v4 抓取失败);v6 路纯注释 → 记 ["v6"]、
    return 不写盘、任务面吃部分失败(同 v6 抓取失败 → return)。原始
    文件历史核过:两路均无「合法为空」的情形,取整次不写盘口径
    (依据见 PR 正文与 work-log-1962.md)。"""
    old = seed_old_files(spec, tmp_path)
    payload = {
        spec["v4_key"]: b"# header\n" if bad_leg == "v4" else GOOD_LIST.encode(),
        spec["v6_key"]: b"# header\n" if bad_leg == "v6" else GOOD_LIST.encode(),
    }
    inst, err = feed_download(spec, tmp_path, payload)
    (p, old_bytes), = old.items()
    assert p.read_bytes() == old_bytes, f"{spec['mod']}: old join file must stay byte-identical"
    if bad_leg == "v4":
        assert isinstance(err, RuntimeError), f"{spec['mod']}: v4 comment-only must raise"
        assert "no entries" in str(err)
        assert inst.last_partial_failure == ["v4"]
    else:
        assert err is None, f"{spec['mod']}: v6 comment-only mirrors v6 fetch failure (partial, return)"
        assert inst.last_partial_failure == ["v6"]
        assert inst.last_partial_errors.get("v6"), "error tail missing"


# ── T6 目录型全挂判定与锚门(#1962,review-1958 P3-3) ───────────────

@pytest.mark.parametrize("spec", DIR_SPECS, ids=lambda s: s["mod"])
def test_comment_only_all_lists_is_total_failure(spec, tmp_path):
    """全部列表纯注释 → 走既有全挂判定:firehol 全 failed 抛错 /
    blocklist_de 锚 all 挂抛错 / echelon landed 空抛错;零替换。
    PR 正文声明过这个行为,本格钉住。"""
    files = seed_old_files(spec, tmp_path)
    names = spec.get("lists") or spec.get("tags")
    payload = {n: b"# header\n" for n in names}
    inst, err = feed_download(spec, tmp_path, payload)
    # 全挂判定形态(firehol = 全 failed 抛错;echelon = landed 空抛错;
    # blocklist_de = 全 failed 抛错;锚门部分挂(其余正常)才走
    # fail-closed 零替换 + warning 不 raise,见上一格锚门测试)
    assert isinstance(err, RuntimeError), f"{spec['mod']}: all-comment must hit the existing all-fail verdict"
    for p, old_bytes in files.items():
        assert p.read_bytes() == old_bytes   # 零替换


def test_blocklist_de_anchor_all_comment_only_replaces_nothing(tmp_path):
    """blocklist_de 锚 all 纯注释(其余列表正常)→ 既有锚门 fail-closed
    零替换:"all" in failed,连正常的列表也不落、零替换 + warning
    (不 raise;PR 正文声明过这个行为,本格钉住)。"""
    spec = dict(mod="blocklist_de", cls="BlocklistDeSource",
                fname="blocklist_de", lists=["ssh", "all"], suffix=".txt")
    files = seed_old_files(spec, tmp_path)
    payload = {"ssh": GOOD_LIST.encode(), "all": b"# header\n"}
    inst, err = feed_download(spec, tmp_path, payload)
    # 既有锚门行为:fail-closed 零替换 + warning,不 raise(err None);
    # "all" 记进 last_partial_failure 供任务面留痕
    assert err is None, "anchor 'all' comment-only = fail-closed zero replacement, not raise"
    assert "all" in inst.last_partial_failure
    for p, old_bytes in files.items():
        assert p.read_bytes() == old_bytes   # 零替换(含正常列表)


# ── T7 自写 download 名册钉子(#1962,review-1958 P2-1) ────────────

def test_self_download_roster_closed_set():
    """自写 download 且未覆写 _guard_entries 的 IpListSource 子类是
    闭集:恰为已知 7 个(spamhaus / x4bnet_vpn / blocklist_de / firehol
    / echelon / danmeuk_tor / abuseipdb;后两个各有自己的零条目判)。
    名册判定照 test_handwritten_ip_list_guard 的写法:pkgutil 全导入
    再 __subclasses__() 递归,类只认 __module__ 在 ipdb. 下的。新写
    一个这样的源而没把它加进 SPECS / 本断言,这条就红(review-1944
    P0 教训同形:改基类口径要配「谁会走到这段代码」的名册测试)。"""
    import importlib
    import pkgutil
    import ipdb._sources as _pkg
    for _m in pkgutil.iter_modules(_pkg.__path__):
        importlib.import_module(f"{_pkg.__name__}.{_m.name}")
    from ipdb._sources._base import IpListSource

    def walk(cls):
        for sub in cls.__subclasses__():
            yield sub
            yield from walk(sub)

    roster = sorted(
        c.__name__ for c in walk(IpListSource)
        if c.__module__.startswith("ipdb.")
        and "download" in c.__dict__
        and c._guard_entries is IpListSource._guard_entries)
    assert roster == [
        "AbuseIPDBSource", "BlocklistDeSource", "DanMeUkTorSource",
        "EchelonSource", "FireholBlocklistSource", "SpamhausSource",
        "X4BNetVPNSource"], roster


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
    inst, err = feed_download(spec, tmp_path, {spec["v4_key"]: v4, spec["v6_key"]: v6})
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
    inst, err = feed_download(spec, tmp_path, payload)
    assert err is None, f"{spec['mod']} real files must pass the guard: {err}"
    out_dir = tmp_path / spec["fname"]
    for name, want in expected.items():
        assert (out_dir / name).read_bytes() == want
