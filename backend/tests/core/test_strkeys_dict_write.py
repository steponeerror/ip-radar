"""K2 写侧(T1866-b,ADR 0031):用不用字典由写库规则自动判,不设名单。

钉什么(表驱动,一个用例只钉一件事):
- 证据全同的小源 → 落盘格式 2、templates 子库恰 1 条、keys_meta 的
  value_format == 2(T5);
- 证据全不同(threatfox 形状)→ 判回 JSON、没有 templates 子库(T6);
- 判定规则的边界:不同证据数 == 2^20 用字典、+1 判回;pred_dict 恰在
  0.9 × pred_json 用字典、略大判回(T7);
- 模板超 2^20 收顶:templates 表真的清空(T8);
- putmulti 返回值必须断言 (n, n),少一个就抛(T9);
- _e_segment 与 _db_value 的 "e" 段逐字节相同(T10);
- 代戳 .rev 在 .count 之后、.ptr 之前盖,内容是 KEYS_FORMAT_REV(T11);
- 第二遍 orjson 解析失败的证据 = 整源重建失败并报收割序号,不静默写
  格式 1、不跳行(#1883 评审 P2-5,与「模板缺号必炸」同口径);
  失败不落 `.rev` / `.count`,已落的旧纪元原样保留(#1883 二评 P2-3);
- 非有限浮点(NaN / ±Infinity)第一遍就地拒:格式 1 与格式 2 同一句
  报错,带收割序号与坏值种类(#1890,丙档代裁);格式 2 第二遍解析
  失败的报文附模板注脚;模板查号失败的报文不再误诊为 bug,带坏值
  描述(64 位外整数)。
"""
import json
import os
import struct
from pathlib import Path

import lmdb
import pytest

from ipdb import _strkeys
from ipdb._sources import _lmdb as _db


class _Ev:
    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


class _FakeSrc:
    name = "fakekeys"
    filename = "fake.csv"
    has_keys = True
    key_types = ("domain", "url", "hash")

    def __init__(self, data_dir, rows):
        self._data_dir = Path(data_dir)
        self._path = self._data_dir / self.filename
        self._path.write_text("1.2.3.4\n")
        self.rows = list(rows)

    def _data_files(self):
        return [self._path]

    def harvest_keys(self):
        yield from self.rows


def _stage_commit(tmp_path, rows):
    src = _FakeSrc(tmp_path, rows)
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    return staged


def _active_env(base: Path, max_dbs: int = 2) -> lmdb.Environment:
    return lmdb.open(str(_db.env_dir(base, _db.read_ptr(base))),
                     readonly=True, lock=False, readahead=False,
                     subdir=True, max_dbs=max_dbs)


def _main_rows(env) -> list[tuple[bytes, bytes]]:
    out = []
    with env.begin() as txn:
        for k, v in txn.cursor():
            if len(k) == 37 and k[32:33] == b"\x00":
                out.append((k, v))
    return out


# ── T5/T6:规则两端 ────────────────────────────────────────────

def test_uniform_evidence_uses_format2(tmp_path):
    """T5:证据全同 → 格式 2 + templates 恰 1 条 + 记录件记账。"""
    # 证据全同且行数×证据体积足够大,规则才会判字典(小源字典不划算,
    # 规则会判回 JSON——那不是本条的钉子)
    marker = "same-marker" * 24
    rows = [(f"k{i}.example",
             {"classification_type": "bot", "verdict": "malicious",
              "marker": marker}) for i in range(200)]
    staged = _stage_commit(tmp_path, rows)
    assert staged.value_format == 2 and staged.n_templates == 1
    meta = json.loads(
        (_db.env_dir(staged.base, staged.epoch)
         / _strkeys.KEYS_META_NAME).read_text(encoding="utf-8"))
    assert meta["value_format"] == 2 and meta["templates"] == 1
    assert meta["format"] == 1                      # 顶层版本不动
    env = _active_env(staged.base)
    try:
        rows_ = _main_rows(env)
        assert len(rows_) == 200
        assert all(v[:1] == b"\x01" for _k, v in rows_)
        tpl_db = env.open_db(_strkeys.TEMPLATES_DB_NAME, create=False)
        with env.begin(db=tpl_db) as txn:
            entries = list(txn.cursor())
        assert len(entries) == 1
        assert entries[0][0] == b"\x00\x00\x00\x00"
        assert entries[0][1] == _strkeys._e_segment(rows[0][1])
    finally:
        env.close()
    assert int(_db.count_path(staged.base).read_text().strip()) == 200


def test_all_distinct_evidence_falls_back_to_json(tmp_path):
    """T6:证据全不同(threatfox 形状)→ JSON、无 templates 子库。"""
    rows = [(f"k{i}.example",
             {"classification_type": "bot", "verdict": "malicious",
              "marker": f"unique-{i}", "payload": f"{i:016x}"})
            for i in range(20)]   # 定值不用 urandom:数据可复现(#1883 P2-7)
    staged = _stage_commit(tmp_path, rows)
    assert staged.value_format == 1 and staged.n_templates == 0
    meta = json.loads(
        (_db.env_dir(staged.base, staged.epoch)
         / _strkeys.KEYS_META_NAME).read_text(encoding="utf-8"))
    assert meta["value_format"] == 1 and meta["templates"] == 0
    env = _active_env(staged.base)
    try:
        rows_ = _main_rows(env)
        assert len(rows_) == 20
        assert all(v[:1] == b"{" for _k, v in rows_)
        with pytest.raises(lmdb.NotFoundError):
            env.open_db(_strkeys.TEMPLATES_DB_NAME, create=False)
    finally:
        env.close()


# ── T7:判定规则边界 ──────────────────────────────────────────

def _stats_with(n_templates: int) -> _strkeys._TemplateStats:
    s = _strkeys._TemplateStats()
    s.templates = {i.to_bytes(32, "big"): i for i in range(n_templates)}
    s.tpl_bytes = [b"x"] * n_templates
    s.sum_key_bytes = 0
    s.sum_tpl_bytes = 0
    return s


def test_decision_rule_boundaries(monkeypatch):
    """T7:T == 上限用字典;T = 上限 + 1 判回;pred_dict 恰等于
    0.9 × pred_json 用字典,略大判回。上限经 monkeypatch 压小(#1883
    评审 P2-7:不真构造 2^20 项的字典;_decide_value_format 读模块级
    常量,压小等价)。"""
    cap = 64
    monkeypatch.setattr(_strkeys, "MAX_TEMPLATES", cap)
    n = 1_000_000
    # T 上限:2^20 恰好用、2^20+1 判回(体积项给足,让 T 上限成为唯一
    # 不满足的腿)
    fmt, ids = _strkeys._decide_value_format(
        n, 50_000_000, _stats_with(cap))
    assert fmt == 2 and len(ids) == cap
    fmt, _ids = _strkeys._decide_value_format(
        n, 50_000_000, _stats_with(cap + 1))
    assert fmt == 1
    # 体积边界:固定 n、K、B,反解出 pred_dict == 0.9 × pred_json 的
    # sum_val_bytes,取略小/略大两档。
    stats = _stats_with(1)
    stats.sum_key_bytes = n * 2
    stats.sum_tpl_bytes = 0
    # pred_dict = n*(37+5+2+12) + 1*(4+0+26) = n*56 + 30
    pred_dict = n * (37 + 5 + 2 + _strkeys._ROW_OVERHEAD_DICT) + \
        (4 + 0 + _strkeys._TEMPLATE_OVERHEAD)
    need_json = pred_dict / _strkeys.DICT_WIN_RATIO
    v_at = need_json - n * (37 + _strkeys._ROW_OVERHEAD_JSON)
    fmt, _ids = _strkeys._decide_value_format(
        n, int(v_at) - 3000, stats)                 # 边界外侧(更小) → 判回
    assert fmt == 1
    fmt, _ids = _strkeys._decide_value_format(
        n, int(v_at) + 100, stats)                  # 边界内侧(更大) → 用字典
    assert fmt == 2


def test_template_cap_frees_table(monkeypatch):
    """T8:第上限 + 1 种不同证据到达 → capped 置真、templates 清空
    (表真的释放,不是只立标志;上限压小同 T7,#1883 评审 P2-7)。"""
    cap = 64
    monkeypatch.setattr(_strkeys, "MAX_TEMPLATES", cap)
    s = _strkeys._TemplateStats()
    s.templates = {i.to_bytes(32, "big"): i for i in range(cap)}
    s.tpl_bytes = [b"x"] * cap
    assert not s.capped
    s.note("k.example", {"fresh": 1})
    assert s.capped
    assert s.templates == {} and s.tpl_bytes == []
    # 封顶之后只数行数和键字节,不再攒模板
    s.note("k2.example", {"fresh": 2})
    assert s.templates == {} and s.n_rows == 2


# ── T9:putmulti 返回值断言 ───────────────────────────────────

class _CursorStub:
    def __init__(self, result):
        self._result = result

    def putmulti(self, items, **kwargs):
        return self._result


class _TxnStub:
    def __init__(self, result):
        self._result = result

    def cursor(self, db=None):
        return _CursorStub(self._result)


class _EnvStub:
    """_write_templates 用到的最小 env 面(不走 lmdb,避免 patch 不可变
    的 py-lmdb 类型;drop_reverse_index 的先例注释已记 Transaction 改不了)。"""

    def __init__(self, result):
        self._result = result
        self.path = "/fake/env"

    def open_db(self, name, create=True):
        return object()

    def begin(self, write=False, db=None):
        return _TxnCtx(_TxnStub(self._result))


class _TxnCtx:
    def __init__(self, txn):
        self._txn = txn

    def __enter__(self):
        return self._txn

    def __exit__(self, *exc):
        return False


def test_putmulti_return_asserted():
    """T9:putmulti 返回 (n, n-1) → _write_templates 抛(lmdb 3.0.0 乱序
    静默丢行,不断言 = 丢行变缺号)。"""
    with pytest.raises(RuntimeError, match="putmulti"):
        _strkeys._write_templates(_EnvStub((1, 0)), [b"tpl-a"])
    # (n, n) 正常返回
    _strkeys._write_templates(_EnvStub((1, 1)), [b"tpl-a"])


# ── T10/T11:字节等式与代戳顺序 ────────────────────────────────

def test_e_segment_matches_db_value():
    """T10:b'{"e":' + _e_segment(e) + b',"k":' + json.dumps(k) + b'}'
    == _db_value(k, e)(嵌套 dict / list / 大整数 / 非 ASCII 都钉)。"""
    evs = [
        {"classification_type": "bot", "verdict": "malicious"},
        {"a": [1, 2, {"b": 2 ** 60}], "z": "ünï", "nested": {"y": None}},
        {},
    ]
    keys = ["k.example", "ünïcode.example", "a" * 512]
    for k in keys:
        for ev in evs:
            assert (b'{"e":' + _strkeys._e_segment(ev)
                    + b',"k":'
                    + json.dumps(k, ensure_ascii=False).encode("utf-8")
                    + b"}") == _strkeys._db_value(k, ev)


def test_rev_stamped_between_count_and_ptr(tmp_path):
    """T11:拦下 .ptr 的 os.replace,那一刻 .count 与 .rev 已在、.rev 内容
    是 "2";放行后 .ptr 在(提交顺序 .count → .rev → .ptr)。"""
    rows = [(f"k{i}.example",
             {"classification_type": "bot", "verdict": "malicious",
              "marker": f"m{i}"}) for i in range(3)]
    src = _FakeSrc(tmp_path, rows)
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    seen: list[str] = []

    real_replace = os.replace

    def _spy_replace(a, b, **kwargs):
        seen.append(Path(b).name)
        if Path(b).name.endswith(".ptr"):
            count = _db.count_path(staged.base)
            rev = _strkeys.rev_path(staged.base)
            assert count.exists()
            assert rev.exists()
            assert rev.read_text().strip() == str(_strkeys.KEYS_FORMAT_REV)
        return real_replace(a, b, **kwargs)

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(os, "replace", _spy_replace)
    try:
        staged.commit()
    finally:
        monkeypatch.undo()
    assert [n for n in seen if n.endswith((".count", ".rev", ".ptr"))] == [
        f"{staged.base.name}.count", f"{staged.base.name}.rev",
        f"{staged.base.name}.ptr"]
    assert _db.ptr_path(staged.base).exists()


def test_template_missing_on_second_pass_fails_with_ordinal(tmp_path):
    """格式 2 第二遍模板缺号 = 两遍不一致(#1888 评审 P2-1):直调
    _write_sorted_buckets 走格式 2 路径、template_ids 里没有这份证据
    的模板号(等同第一遍后模板子库被篡改),必须抛带收割序号的
    RuntimeError,不静默写格式 1、不跳行;被拒行之前不落任何库键。"""
    marker = "same-marker" * 24
    rows = [(f"k{i}.example",
             {"classification_type": "bot", "verdict": "malicious",
              "marker": marker}) for i in range(3)]
    buckets = tmp_path / "buckets"
    _strkeys._spill_buckets(iter(rows), buckets)
    env = lmdb.open(str(tmp_path / "d"), map_size=1 << 28, subdir=True,
                    writemap=False, sync=False, metasync=False, max_dbs=1)
    try:
        with pytest.raises(
                RuntimeError,
                match=r"template lookup failed .*record #\d+ "
                      r"\(bucket [0-9a-f]{2}\)"):
            _strkeys._write_sorted_buckets(env, buckets, value_format=2,
                                           template_ids={})
        assert env.stat()["entries"] == 0
    finally:
        env.close()


def test_orjson_unparsable_evidence_fails_whole_source(tmp_path):
    """#1883 评审 P2-5:格式 2 下第二遍每行都要 orjson.loads;json.dumps
    能写出、orjson 拒收的证据(NaN/Infinity/64 位外整数)不能再像改前
    那样「坏行跳过」——钉死:第二遍解析失败 = 抛带收割序号的
    RuntimeError → stage_keys 弃暂存原样向上(整源重建失败),不静默写
    格式 1、不跳行;暂存残渣不剩、.ptr 不落。与「模板缺号必炸不降级」
    同一口径。"""
    shared = "same-marker" * 24   # 大头共享证据把规则推到格式 2(T5 同法)
    rows = [(f"k{i}.example",
             {"classification_type": "bot", "verdict": "malicious",
              "marker": shared}) for i in range(200)]
    rows[0] = ("k0.example",
               {"classification_type": "bot", "verdict": "malicious",
                "marker": shared, "score": float("nan")})  # json.dumps 写
                                                           # NaN,orjson 拒
    src = _FakeSrc(tmp_path, rows)
    with pytest.raises(RuntimeError,
                       match=r"non-finite float in evidence JSON .*"
                             r"record #0 .*NaN at evidence\.score"):
        _strkeys.stage_keys(src)
    assert [p.name for p in tmp_path.iterdir() if ".new." in p.name] == []
    assert not _db.ptr_path(_strkeys.keys_base(src)).exists()
    # .rev / .count 不落(#1883 二评 P2-3):提交只发生在 commit 里,
    # 失败路径到不了,代戳与行数文件都不该出现
    assert not _db.count_path(_strkeys.keys_base(src)).exists()
    assert not _strkeys.rev_path(_strkeys.keys_base(src)).exists()


def test_orjson_failure_preserves_old_epoch(tmp_path):
    """#1883 二评 P2-3:失败必须「旧库保留」——先落一版好纪元,第二版
    解析失败后 .ptr 仍指旧纪元、旧键库逐行可读(还是格式 2 行);
    .count / .rev 不被失败的那一遍改写,内容仍是旧纪元的值。"""
    shared = "same-marker" * 24
    good = [(f"k{i}.example",
             {"classification_type": "bot", "verdict": "malicious",
              "marker": shared}) for i in range(200)]
    staged = _stage_commit(tmp_path, good)
    base = staged.base
    old_epoch = _db.read_ptr(base)
    old_count = int(_db.count_path(base).read_text().strip())
    bad = list(good)
    bad[0] = ("k0.example",
              {"classification_type": "bot", "verdict": "malicious",
               "marker": shared, "score": float("nan")})
    src = _FakeSrc(tmp_path, bad)
    with pytest.raises(RuntimeError,
                       match=r"non-finite float in evidence JSON .*"
                             r"record #0 .*NaN"):
        _strkeys.stage_keys(src)
    assert _db.read_ptr(base) == old_epoch
    assert int(_db.count_path(base).read_text().strip()) == old_count
    assert (_strkeys.rev_path(base).read_text().strip()
            == str(_strkeys.KEYS_FORMAT_REV))
    env = _active_env(base)
    try:
        rows_ = _main_rows(env)
        assert len(rows_) == 200
        assert all(v[:1] == b"\x01" for _k, v in rows_)
    finally:
        env.close()


def test_format1_nonfinite_rejected_same_message(tmp_path):
    """#1890(丙档代裁,2026-12-23):格式 1 写入路径遇到非有限浮点同样
    拒——旧况是 json.dumps 把 NaN 静默存进键库还能读出。同一假源去掉
    坏值判回格式 1(先证 value_format == 1),加一行 NaN 后 stage_keys
    报错与格式 2 同一句:带收割序号与坏值种类;暂存无残渣、.ptr 不落。
    整源连同 IP 腿不重建(#1883 P2-5:不丢行、不清洗)。"""
    marker_base = "distinct"
    good = [(f"k{i}.example",
             {"classification_type": "bot", "verdict": "malicious",
              "marker": f"{marker_base}-{i}"}) for i in range(50)]
    src = _FakeSrc(tmp_path, good)
    staged = _strkeys.stage_keys(src)
    assert staged.value_format == 1
    _db.drop_staging(staged.base)

    bad = list(good)
    bad[3] = ("k3.example",
              {"classification_type": "bot", "verdict": "malicious",
               "marker": f"{marker_base}-3", "score": float("nan")})
    src = _FakeSrc(tmp_path, bad)
    with pytest.raises(RuntimeError,
                       match=r"non-finite float in evidence JSON .*"
                             r"record #3 .*NaN at evidence\.score"):
        _strkeys.stage_keys(src)
    assert [p.name for p in tmp_path.iterdir() if ".new." in p.name] == []
    assert not _db.ptr_path(_strkeys.keys_base(src)).exists()


@pytest.mark.parametrize("bad_value,kind", [
    (float("inf"), "Infinity"),
    (float("-inf"), "-Infinity"),
])
def test_format1_infinity_kinds_named(tmp_path, bad_value, kind):
    """#1890:±Infinity 同 NaN 一句报错,值种类写明(Infinity /
    -Infinity),字段路径带证据键名。"""
    good = [(f"k{i}.example",
             {"classification_type": "bot", "verdict": "malicious",
              "marker": f"d-{i}"}) for i in range(50)]
    bad = list(good)
    bad[7] = ("k7.example",
              {"classification_type": "bot", "verdict": "malicious",
               "marker": "d-7", "score": bad_value})
    src = _FakeSrc(tmp_path, bad)
    with pytest.raises(RuntimeError,
                       match=rf"record #7 .*{kind} at evidence\.score"):
        _strkeys.stage_keys(src)


def test_format2_second_pass_parse_failure_names_template(tmp_path):
    """#1890:格式 2 第二遍解析失败(防御兜底:生产在第一遍已拦,此
    分支用手工构造的桶记录触达)的报文 = 同一句 + 模板注脚,带收割
    序号、桶号与坏值种类。"""
    marker = "same-marker" * 24
    value = json.dumps(
        {"k": "k0.example",
         "e": {"classification_type": "bot", "verdict": "malicious",
               "marker": marker, "score": float("nan")}},
        sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")
    digest = _strkeys._digest("k0.example")
    buckets = tmp_path / "buckets"
    buckets.mkdir()
    for i in range(256):                  # 桶文件全集(_spill_buckets 同款)
        (buckets / f"{i:02x}").touch()
    with (buckets / f"{digest[0]:02x}").open("ab") as fh:
        fh.write(_strkeys._BUCKET_HEAD.pack(len(value), 0, digest) + value)
    env = lmdb.open(str(tmp_path / "d"), map_size=1 << 28, subdir=True,
                    writemap=False, sync=False, metasync=False, max_dbs=1)
    try:
        with pytest.raises(
                RuntimeError,
                match=r"non-finite float in evidence JSON .*record #0 .*"
                      r"NaN at evidence\.score .*template id unassigned"):
            _strkeys._write_sorted_buckets(env, buckets, value_format=2,
                                           template_ids={})
        assert env.stat()["entries"] == 0
    finally:
        env.close()


def test_template_missing_names_big_int_value(tmp_path):
    """#1890:64 位外整数 orjson 照收、不拒,但格式 2 模板查号会因
    重序列化分歧落空——报文不再误诊「bug」,带收割序号、桶号与坏值
    描述(integer out of 64-bit range)。"""
    marker = "same-marker" * 24
    value = json.dumps(
        {"k": "k0.example",
         "e": {"classification_type": "bot", "verdict": "malicious",
               "marker": marker, "score": 2 ** 70}},
        sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")
    digest = _strkeys._digest("k0.example")
    buckets = tmp_path / "buckets"
    buckets.mkdir()
    for i in range(256):                  # 桶文件全集(_spill_buckets 同款)
        (buckets / f"{i:02x}").touch()
    with (buckets / f"{digest[0]:02x}").open("ab") as fh:
        fh.write(_strkeys._BUCKET_HEAD.pack(len(value), 0, digest) + value)
    env = lmdb.open(str(tmp_path / "d"), map_size=1 << 28, subdir=True,
                    writemap=False, sync=False, metasync=False, max_dbs=1)
    try:
        with pytest.raises(
                RuntimeError,
                match=r"template lookup failed .*record #0 .*"
                      r"integer beyond 64-bit range .*at evidence\.score"):
            _strkeys._write_sorted_buckets(env, buckets, value_format=2,
                                           template_ids={})
    finally:
        env.close()
