"""B2(#981):每源非 IP 键小 LMDB(_strkeys)的存储与重建接线。

钉什么(表驱动,一个用例只钉一件事):
- 存储往返:同键多证据按写入顺序读回、键间不串、2048 字符 URL 键、
  摘要碰撞防御(row["k"] == key 核对,变异①:删核对 →
  test_digest_collision_other_key_not_returned 红);
- 提交协议:commit 换 ptr / .count=entries / prune 旧纪元(变异②:不写
  .count → test_commit_swaps_ptr_count_prunes 红)、abort 旧态原样;
- 守卫:暂存写完后原始文件被换 RuntimeError、零行返回 None + WARNING、
  MapFull 扩容重试;
- 接线协议(rebuild_with_keys,顺序是本票核心):两库都建、IP 重建抛错
  键库不提交、IP 提交后原始文件被换键库不提交(变异③:删第 4 步 →
  test_raw_swapped_after_ip_commit_keys_not_committed 红)、无键库源
  恰调一次 rebuild 且不产生键库目录。
"""
import lmdb
import pytest
from pathlib import Path

from ipdb import _strkeys
from ipdb._sources import _lmdb as _db


class _Ev:
    """Evidence 同构最小桩(to_dict 形状与源 IP 行一致)。"""

    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


class _FakeSrc:
    """最小源桩:stage_keys / rebuild_with_keys 用到的面齐了
    (_path / _data_files / filename / _data_dir / harvest_keys)。"""

    name = "fakekeys"
    filename = "fake.csv"
    has_keys = True

    def __init__(self, data_dir, rows=()):
        self._data_dir = Path(data_dir)
        self._path = self._data_dir / self.filename
        self._path.write_text("1.2.3.4\n")      # 原始文件(签名对象)
        self.rows = list(rows)
        self.rebuild_calls = 0

    def _data_files(self):
        return [self._path]

    def harvest_keys(self):
        yield from self.rows


class _RebuildingSrc(_FakeSrc):
    """rebuild 走真实提交路径(rebuild_lmdb:新纪元 + ptr swap + sidecars)
    的假源,验证 rebuild_with_keys 的接线协议。"""

    def rebuild(self, progress=None):
        from ipdb._sources._lmdb import rebuild_lmdb
        envs = []
        n = rebuild_lmdb(
            [("1.2.3.0/24", [{"classification_type": "c2-server",
                              "verdict": "malicious", "reliability": 0.7}])],
            self._data_dir / f"{self.filename}.lmdb",
            lambda e, d: envs.append(e))
        envs[0].close()
        self.rebuild_calls += 1
        return n


ROWS3 = [("evil.example", _Ev({"classification_type": "c2-server",
                               "verdict": "malicious", "reliability": 0.7})),
         ("evil.example", _Ev({"classification_type": "bot", "verdict": "malicious"})),
         ("evil.example", _Ev({"classification_type": "other"}))]


def _commit_store(src):
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    return staged


# ── 存储往返 ──────────────────────────────────────────────

def test_same_key_three_evidence_read_back_in_order(tmp_path):
    src = _FakeSrc(tmp_path, ROWS3)
    staged = _strkeys.stage_keys(src)
    assert (staged.n_keys, staged.n_rows) == (3, 3)   # 每行一条证据,同键多证据算多行
    staged.commit()
    rows = _strkeys.read_rows(_strkeys.keys_base(src), "evil.example")
    assert [r["classification_type"] for r in rows] == ["c2-server", "bot", "other"]


def test_two_keys_do_not_cross(tmp_path):
    src = _FakeSrc(tmp_path, [("a.example", _Ev({"marker": "A"})),
                              ("b.example", _Ev({"marker": "B"}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    assert _strkeys.read_rows(base, "a.example") == [{"marker": "A"}]
    assert _strkeys.read_rows(base, "b.example") == [{"marker": "B"}]
    assert _strkeys.read_rows(base, "c.example") == []


def test_2048_char_url_key_roundtrip(tmp_path):
    url = "http://evil.example/p?" + "a" * 2026      # 规范键 2048 字符
    assert len(url) == 2048
    src = _FakeSrc(tmp_path, [(url, _Ev({"marker": "U"}))])
    _commit_store(src)
    assert _strkeys.read_rows(_strkeys.keys_base(src), url) == [{"marker": "U"}]


@pytest.mark.parametrize("bad", ["", "a\x00b", "x" * 2049])
def test_invalid_canonical_key_raises(tmp_path, bad):
    src = _FakeSrc(tmp_path, [(bad, _Ev({}))])
    with pytest.raises(ValueError):
        _strkeys.stage_keys(src)


def test_digest_collision_other_key_not_returned(tmp_path):
    """变异①判别:同摘要(sha256 碰撞不可造,用「直接往库里写一行
    k=A 摘要下但 k 字段是 B 的行」模拟)另一键不得读回——读侧必须核
    row["k"] == key。"""
    src = _FakeSrc(tmp_path, [("real.example", _Ev({"marker": "R"}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    epoch = _db.read_ptr(base)
    env = lmdb.open(str(_db.env_dir(base, epoch)), subdir=True, max_dbs=1)
    with env.begin(write=True) as txn:
        txn.put(_strkeys._db_key("real.example", 99),
                _strkeys._db_value("forged.example", {"marker": "F"}))
    env.close()
    # 同摘要前缀(同键的下一序号)但 k ≠ 查询键:必须被核对拦下,宁少算
    assert _strkeys.read_rows(base, "real.example") == [{"marker": "R"}]


def test_read_rows_missing_ptr_empty(tmp_path):
    base = tmp_path / "nothing.strkeys.lmdb"
    assert _strkeys.read_rows(base, "a.example") == []


# ── 提交 / 弃提交协议 ──────────────────────────────────────

def test_commit_swaps_ptr_count_prunes(tmp_path):
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    (tmp_path / "fake.csv.strkeys.lmdb.0").mkdir()    # 旧纪元目录,commit 后必须被 prune
    (tmp_path / "fake.csv.strkeys.lmdb.0" / "data.mdb").write_bytes(b"x")
    staged = _strkeys.stage_keys(src)
    first = staged.epoch
    assert first == 1                                  # 首建 = 最大现存 + 1
    staged.commit()
    base = _strkeys.keys_base(src)
    assert _db.read_ptr(base) == first
    assert int(_db.count_path(base).read_text().strip()) == staged.n_keys == 1
    assert not (tmp_path / "fake.csv.strkeys.lmdb.0").exists()
    # 二轮:再 commit 一个新纪元,旧纪元(第一轮)被 prune
    src.rows = [("b.example", _Ev({}))]
    _commit_store(src)
    assert _db.read_ptr(base) == first + 1
    assert not (tmp_path / f"fake.csv.strkeys.lmdb.{first}").exists()


def test_abort_keeps_old_ptr_epoch_no_staging(tmp_path):
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    old_epoch = _db.read_ptr(base)
    src.rows = [("b.example", _Ev({}))]
    staged = _strkeys.stage_keys(src)
    staged.abort()
    assert _db.read_ptr(base) == old_epoch
    assert (_db.env_dir(base, old_epoch)).is_dir()
    assert not list(tmp_path.glob("*.strkeys.lmdb.*.new.*"))


def test_raw_swapped_after_staging_raises_ptr_unchanged(tmp_path):
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    old_epoch = _db.read_ptr(base)

    class _SwapMid(_FakeSrc):
        """harvest 中途改原始文件(size/mtime 变 → 签名变)。"""

        def harvest_keys(self):
            yield "b.example", _Ev({"marker": "1"})
            with open(self._path, "a") as f:
                f.write("5.6.7.8\n")
            yield "c.example", _Ev({"marker": "2"})

    src2 = _SwapMid(tmp_path, [])
    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        _strkeys.stage_keys(src2)
    assert _db.read_ptr(base) == old_epoch
    assert not list(tmp_path.glob("*.strkeys.lmdb.*.new.*"))


def test_zero_rows_returns_none_with_warning(tmp_path, caplog):
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    old_epoch = _db.read_ptr(base)
    src.rows = []
    with caplog.at_level("WARNING"):
        assert _strkeys.stage_keys(src) is None
    assert any("keeping old key store" in r.message for r in caplog.records)
    assert _db.read_ptr(base) == old_epoch          # ptr 不变


def test_zero_rows_no_history_returns_none_silent(tmp_path, caplog):
    src = _FakeSrc(tmp_path, [])
    with caplog.at_level("WARNING"):
        assert _strkeys.stage_keys(src) is None     # 无历史:静默零态
    assert not any("keeping old key store" in r.message for r in caplog.records)


def test_map_full_grows_and_retries(tmp_path, monkeypatch):
    """MapFullError 扩容路径:初始 map 压到很小触发翻倍重试,数据无损。"""
    monkeypatch.setattr(_strkeys, "MAP_SIZE_START", 64 * 1024)   # 远小于缺省 64 MiB
    rows = [(f"k{i}.example", _Ev({"i": i})) for i in range(600)]
    src = _FakeSrc(tmp_path, rows)
    _commit_store(src)
    base = _strkeys.keys_base(src)
    assert _db.read_ptr(base) is not None
    for i in range(600):
        assert _strkeys.read_rows(base, f"k{i}.example") == [{"i": i}]


def test_open_env_read_on_strkeys_env_ok(tmp_path):
    """读侧复用 _lmdb.open_env_read:它开完会预热 payloads 子库句柄,
    单库 env 应当只是缓存 None,不报错(#981 任务书 §1 要求测试证明)。"""
    from ipdb._sources import _lmdb
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    env = _lmdb.open_env_read(_db.env_dir(base, _db.read_ptr(base)))
    with env.begin() as txn:
        assert txn.stat()["entries"] == 1


# ── 重建接线 rebuild_with_keys ─────────────────────────────

def test_rebuild_with_keys_builds_both(tmp_path):
    src = _RebuildingSrc(tmp_path, [("evil.example", _Ev({"marker": "E"}))])
    n = _strkeys.rebuild_with_keys(src)
    assert n == 1 and src.rebuild_calls == 1
    ip_base = tmp_path / "fake.csv.lmdb"
    assert _db.read_ptr(ip_base) is not None
    assert int(_db.count_path(ip_base).read_text().strip()) == 1
    assert _strkeys.read_rows(_strkeys.keys_base(src), "evil.example") == [{"marker": "E"}]


def test_rebuild_error_aborts_keys(tmp_path):
    src = _RebuildingSrc(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    old_epoch = _db.read_ptr(base)
    src.rows = [("b.example", _Ev({}))]

    def _boom(progress=None):
        raise RuntimeError("rebuild exploded")

    src.rebuild = _boom
    with pytest.raises(RuntimeError, match="rebuild exploded"):
        _strkeys.rebuild_with_keys(src)
    assert _db.read_ptr(base) == old_epoch                       # 键库 ptr 不变
    assert not list(tmp_path.glob("*.strkeys.lmdb.*.new.*"))     # 无暂存
    assert src.rebuild_calls == 0


def test_raw_swapped_after_ip_commit_keys_not_committed(tmp_path):
    """变异③判别:IP 库提交完后原始文件被换 → 键库不提交并抛(第 4 步)。
    此时 IP 库已是新数据、键库还是旧版——唯一的两边不同版窗口,抛出去
    让任务按既有失败退避重试自愈。"""

    class _SwapAfterCommit(_RebuildingSrc):
        def rebuild(self, progress=None):
            n = super().rebuild(progress=progress)     # IP 库已提交(ptr 已换)
            with open(self._path, "a") as f:           # 然后原始文件被换
                f.write("9.9.9.9\n")
            return n

    src = _SwapAfterCommit(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    old_epoch = _db.read_ptr(base)
    src.rows = [("b.example", _Ev({}))]
    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        _strkeys.rebuild_with_keys(src)
    assert _db.read_ptr(base) == old_epoch             # 键库不提交
    assert not list(tmp_path.glob("*.strkeys.lmdb.*.new.*"))


class _NoKeys(_RebuildingSrc):
    has_keys = False


def test_no_keys_source_rebuild_once_no_key_dirs(tmp_path):
    src = _NoKeys(tmp_path, [("a.example", _Ev({}))])   # rows 应被完全无视
    n = _strkeys.rebuild_with_keys(src)
    assert n == 1
    assert src.rebuild_calls == 1                       # rebuild 恰好被调一次
    assert not list(tmp_path.rglob("*strkeys*"))        # 没有任何键库目录产生
