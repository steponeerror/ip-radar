"""#1865 第②步(D:先分桶落盘、再按序追加)的性质与守卫测试。

钉什么(一个用例只钉一件事):
- T2 性质:D 写出的主库与参照模型(现行「seqs 字典 + 普通 put」逻辑)
  逐键逐值字节相同,entries == 行数,且键序严格递增(任务书 §1 F2);
- T3 MapFull:估算被压到下限时走「写满 → _grow_map → 整桶从
  prev_committed 重写」路径,最终库 == 参照模型(F2 的重试变体);
- T4 乱序守卫:排序键被替换成恒空(buckets 按收割序)→ stage_keys 抛
  RuntimeError(文案带 record #),暂存目录无残留;
- T5 清理与截断:成功后 buckets/ 不存在、纪元目录无多余文件;失败路径
  暂存目录整个不存在;截断的桶记录 → RuntimeError。

参照模型 _reference_write 把改前的 _write_batches 逻辑原样搬进本文件
(seqs 字典 + 普通 txn.put,不走 MapFull):它是「旧写法在同数据上写出
什么」的独立答案,D 与它一致才算等价改写(裁决 Q3:逐键逐值一致)。
"""
import shutil

import lmdb
import pytest

from ipdb import _strkeys
from ipdb._sources import _lmdb as _db

import revindex_probe
from revindex_probe import dump_main


class _Ev:
    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


class _FakeSrc:
    name = "fakesorted"
    filename = "fake.csv"
    has_keys = True
    key_types = ("domain", "url", "hash")

    def __init__(self, data_dir, rows=()):
        self._data_dir = data_dir
        self._path = data_dir / self.filename
        self._path.write_text("1.2.3.4\n")
        self.rows = list(rows)

    def _data_files(self):
        return [self._path]

    def harvest_keys(self):
        yield from self.rows


def _reference_write(env, rows):
    """改前 _write_batches 的逻辑原样(seq 字典 + 普通 put);map 给足,
    不走 MapFull。返回主库 dict 形状交给 dump_main 比对。"""
    seqs = {}
    rows = iter(rows)
    while True:
        batch = list(itertools_islice(rows, 20_000))
        if not batch:
            break
        with env.begin(write=True) as txn:
            for canonical, ev in batch:
                seq = seqs.get(canonical, 0)
                txn.put(_strkeys._db_key(canonical, seq),
                        _strkeys._db_value(canonical, ev))
                seqs[canonical] = seq + 1
    return seqs


# itertools.islice 的引用(_reference_write 用;直接 import 免得每批取)。
from itertools import islice as itertools_islice  # noqa: E402


def _rows_for(seed):
    """make_random_rows 之外再加三类(任务书 T2 规格):同一规范键 3–5 次
    且证据各异;摘要首字节集中在少数桶;空证据 {}。"""
    import random
    rng = random.Random(seed)
    rows = list(revindex_probe.make_random_rows(rng, 2000))
    rows += [(f"repeat{seed}.example", {"n": i})
             for i in range(3 + seed % 3)]
    # 只留摘要首字节 < 4 的键:跨桶边界压到 00–03 四个桶,桶序与库键序
    # 的关系(桶号 = 首字节 = 库键前缀)被 200+ 行覆盖。
    concentrated = []
    i = 0
    while len(concentrated) < 200:
        k = f"c{i}.example"
        if _strkeys._digest(k)[0] < 4:
            concentrated.append((k, {"i": i}))
        i += 1
    rows += concentrated
    rows += [("empty.example", {})]
    return rows


def _write_reference(rows, path):
    env = lmdb.open(str(path), map_size=1 << 28, subdir=True,
                    writemap=False, sync=False, metasync=False, max_dbs=1)
    _reference_write(env, rows)
    return env


@pytest.mark.parametrize("seed", range(5))
def test_sorted_write_matches_reference(tmp_path, seed):
    rows = _rows_for(seed)
    buckets = tmp_path / "buckets"
    n_rows, sum_bytes, _stats = _strkeys._spill_buckets(iter(rows), buckets)
    assert n_rows == len(rows)
    d_env = lmdb.open(str(tmp_path / "d"), map_size=1 << 28, subdir=True,
                      writemap=False, sync=False, metasync=False, max_dbs=1)
    _strkeys._write_sorted_buckets(d_env, buckets)
    ref_env = _write_reference(rows, tmp_path / "ref")
    got = dump_main(d_env)
    want = dump_main(ref_env)
    assert got == want
    assert d_env.stat()["entries"] == len(rows)
    assert [k for k in got] == sorted(got)
    d_env.close()
    ref_env.close()


def test_map_full_grows_and_retries_whole_bucket(tmp_path, monkeypatch):
    monkeypatch.setattr(_strkeys, "MAP_SIZE_START", 64 * 1024)
    monkeypatch.setattr(_strkeys, "MAP_HEADROOM", 0.001)
    monkeypatch.setattr(_strkeys, "IDX_BYTES_PER_ROW", 0)
    grown = []
    real_open = lmdb.open

    class _SpyEnv:
        def __init__(self, env):
            self._env = env

        def set_mapsize(self, size):
            grown.append(size)
            return self._env.set_mapsize(size)

        set_map_size = set_mapsize

        def __getattr__(self, name):
            return getattr(self._env, name)

    def spy_open(*a, **kw):
        return _SpyEnv(real_open(*a, **kw))

    monkeypatch.setattr(_strkeys.lmdb, "open", spy_open)
    rows = _rows_for(11)
    buckets = tmp_path / "buckets"
    _strkeys._spill_buckets(iter(rows), buckets)
    d_env = _SpyEnv(real_open(str(tmp_path / "d"), map_size=64 * 1024,
                              subdir=True, writemap=False, sync=False,
                              metasync=False, max_dbs=1))
    _strkeys._write_sorted_buckets(d_env, buckets)
    ref_env = _write_reference(rows, tmp_path / "ref")
    assert dump_main(d_env) == dump_main(ref_env)
    assert len(grown) >= 2
    d_env.close()
    ref_env.close()


def test_out_of_order_guard_raises_and_drops_staging(tmp_path):
    # 乱序注入走 stage_keys / _write_sorted_buckets 的只给测试用的参数缝
    # sort_key(缺省 None = 生产行为),不走 setattr——私名补丁计数闸
    # (scripts/patch_baseline.json)只许降不许升。
    src = _FakeSrc(tmp_path, _rows_for(3))
    with pytest.raises(RuntimeError) as ei:
        _strkeys.stage_keys(src, sort_key=lambda record: b"")
    msg = str(ei.value)
    assert "record #" in msg
    assert "strictly increasing" in msg or "rejected append" in msg
    assert not list(tmp_path.glob("fake.csv.strkeys.lmdb.*.new.*"))


def test_buckets_cleaned_and_truncated_record(tmp_path):
    src = _FakeSrc(tmp_path, _rows_for(5))
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staging = staged.staging
    assert not (staging / "buckets").exists()
    # keys_meta.json 是 commit() 时才写进暂存的,stage_keys 之后还没有;
    # revindex.json 在建索引成功后即写(行里有 domain 键 → 索引建成)。
    expected = {"data.mdb", "lock.mdb"}
    if (staging / "revindex.json").exists():
        expected.add("revindex.json")
    assert {p.name for p in staging.iterdir()} == expected
    staged.commit()
    epoch_files = {
        p.name for p in staged.target.iterdir()}
    assert epoch_files == expected | {"keys_meta.json"}

    # 失败路径(截断的桶记录,直接调 _read_bucket)→ RuntimeError。
    buckets = tmp_path / "bt2"
    _strkeys._spill_buckets(iter(_rows_for(6)), buckets)
    raw = next(buckets.iterdir()).read_bytes()
    next(buckets.iterdir()).write_bytes(raw[:-3])
    with pytest.raises(RuntimeError, match="truncated bucket record"):
        _strkeys._read_bucket(next(buckets.iterdir()))
    shutil.rmtree(buckets)

    # _read_bucket_table(#1865 第③步第二个提交)同样的截断记录文案。
    buckets2 = tmp_path / "bt3"
    _strkeys._spill_buckets(iter(_rows_for(7)), buckets2)
    v2 = max(buckets2.iterdir(), key=lambda p: p.stat().st_size)
    v2.write_bytes(v2.read_bytes()[:-5])
    with pytest.raises(RuntimeError, match="truncated bucket record"):
        _strkeys._read_bucket_table(v2)
    shutil.rmtree(buckets2)

    # ValueError(非法键)路径:暂存目录整个不存在。
    (tmp_path / "bad").mkdir()
    bad = _FakeSrc(tmp_path / "bad", [("a\x00b", {})])
    with pytest.raises(ValueError):
        _strkeys.stage_keys(bad)
    assert not list((tmp_path / "bad").glob("fake.csv.strkeys.lmdb.*.new.*"))
