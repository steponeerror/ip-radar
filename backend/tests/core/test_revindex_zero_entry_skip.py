"""A1′ / A5(#1865 第①步,设计稿 design-mem-budget-500.md §2.2、§6 第 1 步):

钉什么:
- 性质(随机行集,make_random_rows 池):生产收行路径记的三个来路布尔
  「全否 ⇒ build_entries 条目必为 0」且「条目 > 0 ⇒ 至少一个布尔真」
  ——布尔是保守超集,两方向合起来钉死「跳过只许发生在条目必为 0 时,
  不许丢条目」;
- 性质(受限生成器,键全部能出主域名 / 全是哈希键 + 有效家族名):
  全否 ⇔ items == 0 全双向(设计稿门的原句形状);
- A1′:纯哈希无 malware_name 的源(「loldrivers / certsi_hashes /
  codelake 替身」三种形状)stage_keys 不跑建索引(reverse_index None、
  revindex.json 不落盘、日志无 built 行),主库 data.mdb 与跳过关闭时
  逐字节相同;
- A1′ 不丢家族条目:纯哈希 + 每行 malware_name(aprensec_malware 形状,
  镜像实测 6942 条)仍逐行建满;
- 混型源(threatcluster 形状:domain + hash)布尔非全否,照旧建索引;
- A5:key_types 不含 hash 的源 archive_source_keys 直接返回,归档段
  不启动(store 的 apply_round 不被调,日志无 apply);含 hash 照常归档。

全部 fake/stub、零网络、零私名 patch(stage_keys 的跳过经显式关键字
参数缝 skip_zero_entry_revindex 关掉做旧新对拍,缺省 True = 生产行为)。
"""
import hashlib
import logging
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import ipdb._revindex as _revindex
from ipdb import _strkeys
from ipdb._hashretention import archive_source_keys
from tests.core.revindex_probe import make_random_rows
from tests.core.test_hashretention_hook import FIXED_NOW, _stats
from tests.core.test_strkeys import _Ev, _FakeSrc


def _flags_via_iter_rows(tmp_path, rows):
    """走生产收行路径(_strkeys._iter_rows)取三个布尔——性质测试判的
    是真实现,不在测试里另抄一份判法。"""
    src = _FakeSrc(tmp_path, [(_k, _Ev(_v)) for _k, _v in rows])
    flags = {"malware_name": False, "host_key": False, "url_key": False}
    counts = {"domain": 0, "url": 0, "hash": 0}
    for _ in _strkeys._iter_rows(src, counts, flags):
        pass
    return flags


def _sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _stage_commit(src, **kw):
    staged = _strkeys.stage_keys(src, **kw)
    assert staged is not None
    staged.commit()
    return staged


def _data_mdb(staged) -> Path:
    return staged.target / "data.mdb"


# ── 性质测试 ──────────────────────────────────────────────

@pytest.mark.parametrize("seed", [1, 20261210, 424242])
def test_property_flags_never_lose_entries(tmp_path, seed):
    """随机行集上:布尔全否 ⇒ items == 0;items > 0 ⇒ 至少一个布尔真。"""
    rows = make_random_rows(random.Random(seed), 600)
    flags = _flags_via_iter_rows(tmp_path, rows)
    entries, stats = _revindex.build_entries(_revindex.classify_rows(rows))
    all_false = not any(flags.values())
    if all_false:
        assert stats.items == 0
    if stats.items:
        assert not all_false


def _biconditional_rows(rng, n):
    """受限生成器:家族名只在 {None, 有效名} 里取(不出 unknown 一类
    「真名但不进」的值),键只出「能出主域名的域名/网址键」或哈希键
    ——这个池上三个布尔与「能不能出条目」精确等价,全双向 ⇔ 才有得钉
    (通用池上是保守超集,只钉安全方向,见上一条)。"""
    def hexkey(nb):
        return hashlib.sha256(str(rng.random()).encode()).hexdigest()[:nb * 2]

    out = []
    for _ in range(n):
        fm = None if rng.randrange(2) else "win.vidar"
        c = rng.randrange(5)
        if c == 0:
            key = f"{'abcde'[rng.randrange(5)]}.example.com"
        elif c == 1:
            key = f"https://svc.example.co.uk:8443/path?x={rng.randrange(9)}"
        elif c == 2:
            key = f"http://raw.githubusercontent.com/u{rng.randrange(9)}/r/f"
        elif c == 3:
            key = f"sha256:{hexkey(32)}"
        else:
            key = f"md5:{hexkey(16)}"
        out.append((key, {"malware_name": fm,
                          "last_seen": "2026-01-01T00:00:00Z"}))
    return out


@pytest.mark.parametrize("seed", [7, 99])
def test_property_biconditional_exact_on_restricted_pool(tmp_path, seed):
    """受限池上:三个布尔全否 ⇔ build_entries 的 items == 0(全双向)。"""
    rows = _biconditional_rows(random.Random(seed), 400)
    flags = _flags_via_iter_rows(tmp_path, rows)
    entries, stats = _revindex.build_entries(_revindex.classify_rows(rows))
    assert (not any(flags.values())) == (stats.items == 0)


# ── A1′:零条目源不建反查 ─────────────────────────────────

def _hash_rows(prefix, nbytes, n, *, with_name):
    out = []
    for i in range(n):
        h = prefix + hashlib.sha256(f"{prefix}{i}".encode()).hexdigest()[
            :nbytes * 2]
        ev = {"classification_type": "c2-server", "verdict": "malicious"}
        if with_name:
            ev["malware_name"] = f"win.fam{i % 7}"
        out.append((h, ev))
    return out


@pytest.mark.parametrize("shape", [
    ("loldrivers", "sha256:", 32),
    ("certsi_hashes", "md5:", 16),
    ("codelake_stand_in", "sha1:", 20),
])
def test_hash_only_no_family_skips_revindex(tmp_path, shape, caplog):
    """纯哈希、证据无 malware_name(loldrivers / certsi_hashes /
    codelake 替身三种形状):跳过建索引,data.mdb 与旧路径逐字节相同。"""
    _name, prefix, nbytes = shape
    rows = _hash_rows(prefix, nbytes, 50, with_name=False)
    (tmp_path / "new").mkdir()
    (tmp_path / "old").mkdir()
    src_new = _FakeSrc(tmp_path / "new", rows)
    src_old = _FakeSrc(tmp_path / "old", rows)
    with caplog.at_level(logging.INFO, logger="ipdb._strkeys"):
        st_new = _stage_commit(src_new)
    st_old = _stage_commit(src_old, skip_zero_entry_revindex=False)
    assert st_new.reverse_index is None
    assert st_old.reverse_index is not None
    assert st_old.reverse_index.items == 0
    assert not (st_new.target / "revindex.json").exists()
    assert (st_old.target / "revindex.json").exists()
    assert _sha256_of(_data_mdb(st_new)) == _sha256_of(_data_mdb(st_old))
    assert "reverse index built" not in caplog.text
    assert "no entry provenance" in caplog.text


def test_hash_with_family_still_builds_all_items(tmp_path, caplog):
    """aprensec_malware 形状(纯哈希 + 每行 malware_name,镜像实测
    6942 条):跳过判据不得触发,家族条目逐行建满。"""
    n = 300
    rows = _hash_rows("sha256:", 32, n, with_name=True)
    src = _FakeSrc(tmp_path, rows)
    with caplog.at_level(logging.INFO, logger="ipdb._strkeys"):
        staged = _stage_commit(src)
    assert staged.reverse_index is not None
    assert staged.reverse_index.items == n
    assert staged.reverse_index.family_items == n
    assert "no entry provenance" not in caplog.text


def test_mixed_domain_hash_still_builds(tmp_path):
    """threatcluster 形状(domain + hash 混型):布尔非全否,照旧建。"""
    rows = [("evil.example", {"classification_type": "c2",
                              "verdict": "malicious"}),
            ("md5:" + "a" * 32, {"classification_type": "c2",
                                 "verdict": "malicious"})]
    src = _FakeSrc(tmp_path, rows)
    staged = _stage_commit(src)
    assert staged.reverse_index is not None
    assert staged.reverse_index.items > 0


# ── A5:无哈希键型的源不跑归档 ────────────────────────────

class _NoHashSrc(_FakeSrc):
    key_types = ("domain", "url")


class _RefusingStore:
    """apply_round 一被调就炸——A5 门要求归档段整段不启动。"""

    def apply_round(self, *a, **k):     # noqa: ANN002/ANN003
        raise AssertionError("apply_round must not start")


def test_archive_skipped_without_hash_key_types(tmp_path, caplog):
    rows = [("evil.example", {"classification_type": "c2",
                              "verdict": "malicious"})]
    src = _NoHashSrc(tmp_path, rows)
    _stage_commit(src)
    root = tmp_path / "hash-retention"
    with caplog.at_level(logging.INFO):
        rep = archive_source_keys(src, root=root, round_at=FIXED_NOW,
                                  store=_RefusingStore())
    assert rep is None
    assert "skipping archive" in caplog.text
    assert "apply" not in caplog.text


def test_archive_still_runs_with_hash_key_types(tmp_path):
    rows = [("md5:" + "a" * 32, {"classification_type": "c2",
                                 "verdict": "malicious"})]
    src = _FakeSrc(tmp_path, rows)          # key_types 含 hash
    _stage_commit(src)
    root = tmp_path / "hash-retention"
    rep = archive_source_keys(src, root=root, round_at=FIXED_NOW)
    assert rep is not None
    _n, sv = _stats(root, "md5:" + "a" * 32)
    assert sv.rounds == 1
