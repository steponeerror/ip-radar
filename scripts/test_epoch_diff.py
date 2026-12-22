"""scripts/epoch_diff.py 单测(#682,#658 第三张的前置)。

跑法(工作树根,主检出 backend venv 解释器):
    cd .worktrees/arch4-682 && <venv-python> -m pytest -q scripts/test_epoch_diff.py

钉什么(每条想清楚在什么变异下会红,工单 #682 变异表 M1–M4 + 评审返工
追加 M5):
- M1「解引用改成直接比 ref_id」红在 test_interned_vs_interned_same:
  两份字典化库用不同插入顺序建,同批 payload 的 ref_id 编号必然不同,
  比证据不比编号才能 SAME;
- M2「值比较只比前 16 字节」红在 test_inline_value_diff_counts:
  差异放在第 20 字节之后(comment 字段在序列化尾部,夹具断言首差异
  字节 > 16,把这条变异关系显式钉住);
- M3「并走遇 only_A 直接 break」红在 test_extra_key_counts_only_a:
  only_A 键夹在中间(不是末键),break 后剩余键不再比对,
  json 计数(a_keys/b_keys)断言红;
- M4「布局探测改回 create=True 且只认 NotFoundError」红在
  test_layout_probe_real_libs:真内联库只读 env 上 create=True 的
  open_db(b"payloads") 抛 lmdb.ReadonlyError(py-lmdb 2.3.0 实测,
  mdb_dbi_open: Permission denied),只认 NotFoundError 探测直接炸
  (现行代码 create=False 只抛 NotFoundError;三元组 _NO_NAMED_DB 留
  旧版/平台差异的保险);
- M5(评审返工必改 2 的变异自证)「字典化分支改成只比 end 不比
  evidence(_resolve interned 分支 return int(end), None)」红在
  test_interned_value_diff_counts 与 test_mixed_layout_value_diff、
  test_mixed_layouts_same_both_directions;test_interned_vs_interned_same
  不红(两侧 end 相等即 SAME,与变异后的行为一致);
- 错误码:「目录不存在 / 两侧同目录」红在 test_error_exit_2
  (compare_family 未包 lmdb.Error/OSError 或缺 realpath 守卫时
  traceback / 退 0)。

库的建法照 backend/tests/sources/test_covered_ips.py 的 _make_tiny:
最小 Source 子类 + rebuild()(内经 commit_dual_family);类属性
intern_payloads=False = 内联,缺省 True = 字典化。纪元目录用公开接口
read_ptr/env_dir(ipdb._sources._lmdb)定位。
"""
import json
import struct
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "backend"))

import epoch_diff as ed  # noqa: E402

import lmdb  # noqa: E402
import orjson  # noqa: E402
from ipdb._evidence import Evidence  # noqa: E402
from ipdb._source_base import Source  # noqa: E402
from ipdb._sources._lmdb import env_dir, read_ptr  # noqa: E402

FILENAME = "epoch_diff_tiny.txt"

# 9.9.9.0/24 的主库键(encode_key:4 字节大端起点 + 1 字节前缀长,#575 步 2)。
KEY_9999 = struct.pack(">IB", 0x09090900, 24)


def _ev(comment: str) -> Evidence:
    return Evidence(classification_type="blacklist", verdict="malicious",
                    comment=comment)


# 网段 ≥3 且含一条 v6;5.6.7.8/32 同 payload 出现两次(字典化库内复用 ref)。
BASE_RECORDS = [
    ("1.2.3.0/24", _ev("first")),
    ("5.6.7.8/32", _ev("dup")),
    ("5.6.7.8/32", _ev("dup")),          # 同键同证据重复行:归一为一键
    ("9.9.9.0/24", _ev("third")),
    ("2001:db8::/48", _ev("six")),
]


def _epoch_dir(data_dir: Path) -> Path:
    base = data_dir / f"{FILENAME}.lmdb"
    return env_dir(base, read_ptr(base))


def _build(tmp_path: Path, tag: str, records, intern: bool) -> Path:
    """建一份纪元目录,返回 v4 腿路径。intern=False = 内联(#658 口径)。
    rebuild 后 close 两族 reader:同进程二次 lmdb.open 同一目录会炸
    (probe_check 2026-11-30 实测)。"""

    class OrderedTiny(Source):
        name = f"epoch_diff_{tag}"
        category = "block"
        filename = FILENAME
        url = ""
        single_evidence = False
        intern_payloads = intern

        def download(self, token=None):
            pass

        def harvest(self):
            yield from records

    d = tmp_path / tag
    d.mkdir()
    s = OrderedTiny(d)
    s._path.write_text("ignored\n")      # 存在性检查用,内容不走 harvest
    assert s.rebuild() > 0
    if s._reader is not None:
        s._reader.close()
    if s._reader6 is not None:
        s._reader6.close()
    return _epoch_dir(d)


def _run(tmp_path: Path, args: list[str]) -> tuple[int, dict | None]:
    """跑一次 main,返回 (退出码, --json 载荷或 None)。"""
    out = tmp_path / f"summary_{abs(hash(tuple(args)))}.json"
    argv = list(args)
    if "--json" in argv:
        argv[argv.index("--json") + 1] = str(out)
    rc = ed.main(argv)
    payload = json.loads(out.read_text(encoding="utf-8")) if out.exists() else None
    return rc, payload


# ── SAME 四式 ──────────────────────────────────────────────────────────


def test_inline_vs_inline_same(tmp_path):
    """内联对内联:原始字节全等 → SAME,退出码 0。"""
    a = _build(tmp_path, "a", BASE_RECORDS, intern=False)
    b = _build(tmp_path, "b", BASE_RECORDS, intern=False)
    rc, _ = _run(tmp_path, ["--v4", str(a), str(b)])
    assert rc == 0


def test_interned_vs_interned_same(tmp_path):
    """字典化对字典化:两份库不同插入顺序建(ref_id 编号不同)→ 比证据
    不比编号,SAME。变异 M1(解引用改直接比 ref_id)红在此。"""
    shuffled = [BASE_RECORDS[i] for i in (3, 1, 2, 4, 0)]
    a = _build(tmp_path, "a", BASE_RECORDS, intern=True)
    b = _build(tmp_path, "b", shuffled, intern=True)
    rc, _ = _run(tmp_path, ["--v4", str(a), str(b)])
    assert rc == 0


def test_mixed_layouts_same_both_directions(tmp_path):
    """字典化对内联 / 内联对字典化:解引用一侧后 (end, evidence) 全等 → SAME。"""
    a = _build(tmp_path, "a", BASE_RECORDS, intern=True)
    b = _build(tmp_path, "b", BASE_RECORDS, intern=False)
    assert _run(tmp_path, ["--v4", str(a), str(b)])[0] == 0
    assert _run(tmp_path, ["--v4", str(b), str(a)])[0] == 0


# ── DIFF 三式(计数要对,经 --json 断言)──────────────────────────────


def test_inline_value_diff_counts(tmp_path):
    """改一个值 → value_diff=1、退出码 1。变异 M2(只比前 16 字节)红在
    此:差异在序列化尾部 comment 字段,夹具断言首差异字节 > 16。"""
    changed = [("1.2.3.0/24", _ev("first")), ("5.6.7.8/32", _ev("dup")),
               ("5.6.7.8/32", _ev("dup")), ("9.9.9.0/24", _ev("CHANGED")),
               ("2001:db8::/48", _ev("six"))]
    a = _build(tmp_path, "a", BASE_RECORDS, intern=False)
    b = _build(tmp_path, "b", changed, intern=False)
    # 变异关系自证:该键两侧原始值的首差异字节必须落在第 16 字节之后
    ea = lmdb.open(str(a), readonly=True, lock=False, subdir=True)
    eb = lmdb.open(str(b), readonly=True, lock=False, subdir=True)
    try:
        ta, tb = ea.begin(), eb.begin()
        va = ta.get(KEY_9999)
        vb = tb.get(KEY_9999)
        assert va is not None and vb is not None and va != vb
        first_diff = next(i for i in range(len(va)) if va[i] != vb[i])
        assert first_diff > 16
        assert orjson.loads(va)[1][0]["comment"] == "third"
        assert orjson.loads(vb)[1][0]["comment"] == "CHANGED"
    finally:
        ea.close()
        eb.close()
    rc, payload = _run(tmp_path, ["--v4", str(a), str(b), "--json", ""])
    assert rc == 1
    assert payload["v4"]["value_diff"] == 1
    assert payload["v4"]["only_a"] == 0 and payload["v4"]["only_b"] == 0


def test_interned_value_diff_counts(tmp_path):
    """字典化对字典化、同插入顺序、改一个值 → value_diff=1、退出码 1。
    评审返工必改 2:字典化解引用后「不相等」这条路(epoch_diff.py 的
    _resolve 比对分支)此前没有测试走到。变异 M5(字典化分支改成
    return int(end), None)红在此。"""
    changed = [("1.2.3.0/24", _ev("first")), ("5.6.7.8/32", _ev("dup")),
               ("5.6.7.8/32", _ev("dup")), ("9.9.9.0/24", _ev("CHANGED")),
               ("2001:db8::/48", _ev("six"))]
    a = _build(tmp_path, "a", BASE_RECORDS, intern=True)
    b = _build(tmp_path, "b", changed, intern=True)
    rc, payload = _run(tmp_path, ["--v4", str(a), str(b), "--json", ""])
    assert rc == 1
    assert payload["v4"]["value_diff"] == 1
    assert payload["v4"]["only_a"] == 0 and payload["v4"]["only_b"] == 0
    assert payload["v4"]["layout_a"] == "interned"
    assert payload["v4"]["layout_b"] == "interned"


def test_mixed_layout_value_diff(tmp_path):
    """字典化对内联、值不同 → 解引用后 (end, evidence) 不等,
    value_diff=1、退出码 1(变异 M5 同样红在此)。"""
    changed = [("1.2.3.0/24", _ev("first")), ("5.6.7.8/32", _ev("dup")),
               ("5.6.7.8/32", _ev("dup")), ("9.9.9.0/24", _ev("CHANGED")),
               ("2001:db8::/48", _ev("six"))]
    a = _build(tmp_path, "a", BASE_RECORDS, intern=True)
    b = _build(tmp_path, "b", changed, intern=False)
    rc, payload = _run(tmp_path, ["--v4", str(a), str(b), "--json", ""])
    assert rc == 1
    assert payload["v4"]["value_diff"] == 1
    assert payload["v4"]["only_a"] == 0 and payload["v4"]["only_b"] == 0
    assert payload["v4"]["layout_a"] == "interned"
    assert payload["v4"]["layout_b"] == "inline"


def test_missing_key_counts_only_b(tmp_path):
    """A 少一个键 → only_B=1、退出码 1(缺席键夹在中间,不以末键收尾)。"""
    fewer = [r for r in BASE_RECORDS if r[0] != "5.6.7.8/32"]
    a = _build(tmp_path, "a", fewer, intern=False)
    b = _build(tmp_path, "b", BASE_RECORDS, intern=False)
    rc, payload = _run(tmp_path, ["--v4", str(a), str(b), "--json", ""])
    assert rc == 1
    assert payload["v4"]["only_b"] == 1
    assert payload["v4"]["a_keys"] == 2 and payload["v4"]["b_keys"] == 3
    assert payload["v4"]["only_a"] == 0 and payload["v4"]["value_diff"] == 0


def test_extra_key_counts_only_a(tmp_path):
    """A 多一个键 → only_A=1、退出码 1。变异 M3(并走遇 only_A 直接
    break)红在此:only_A 键夹在 5.6.7.8/32 之前,break 后剩余键不再
    比对,a_keys/b_keys 计数断言红。"""
    more = BASE_RECORDS + [("5.5.5.0/24", _ev("extra"))]
    a = _build(tmp_path, "a", more, intern=False)
    b = _build(tmp_path, "b", BASE_RECORDS, intern=False)
    rc, payload = _run(tmp_path, ["--v4", str(a), str(b), "--json", ""])
    assert rc == 1
    assert payload["v4"]["only_a"] == 1
    assert payload["v4"]["a_keys"] == 4 and payload["v4"]["b_keys"] == 3
    assert payload["v4"]["only_b"] == 0 and payload["v4"]["value_diff"] == 0


# ── 布局探测(变异 M4)────────────────────────────────────────────────


def test_layout_probe_real_libs(tmp_path):
    """真库探测:内联库(无 payloads 命名库)→ (inline, None),字典化库 →
    (interned, 句柄)。变异 M4(探测改回 create=True 且只认
    NotFoundError)红在此:py-lmdb 2.3.0 只读 env 上 create=True 抛
    lmdb.ReadonlyError,只认 NotFoundError 探测直接炸。"""
    inline = _build(tmp_path, "inl", BASE_RECORDS, intern=False)
    interned = _build(tmp_path, "int", BASE_RECORDS, intern=True)
    env = lmdb.open(str(inline), readonly=True, lock=False, subdir=True,
                    max_dbs=8)
    try:
        assert ed.detect_layout(env) == ("inline", None)
    finally:
        env.close()
    env = lmdb.open(str(interned), readonly=True, lock=False, subdir=True,
                    max_dbs=8)
    try:
        lay, pay = ed.detect_layout(env)
        assert lay == "interned" and pay is not None
    finally:
        env.close()


def test_error_exit_2(tmp_path):
    """错误码 2(评审返工建议改 1):目录不存在 → lmdb.Error/OSError 被包住
    退 2,不 traceback;两侧同一目录(realpath 相等)→ 拒绝假 SAME 退 2。"""
    a = _build(tmp_path, "a", BASE_RECORDS, intern=False)
    assert ed.main(["--v4", str(tmp_path / "nope"), str(a)]) == 2
    assert ed.main(["--v4", str(a), str(a)]) == 2


# ── --json 与端到端 ────────────────────────────────────────────────────


def _v6_dir(v4_dir: Path) -> Path:
    """同族 v6 腿 = <filename>.v6.lmdb.<epoch>(与 v4 同批提交,纪元号同)。"""
    epoch = v4_dir.name.rpartition(".")[-1]
    return v4_dir.parent / f"{FILENAME}.v6.lmdb.{epoch}"


def test_json_output_parseable_and_complete(tmp_path):
    """--json 落盘可 json.loads,两族字段齐全。"""
    a4 = _build(tmp_path, "a4", BASE_RECORDS, intern=False)
    b4 = _build(tmp_path, "b4", BASE_RECORDS, intern=False)
    a6 = _v6_dir(_build(tmp_path, "a6", BASE_RECORDS, intern=False))
    b6 = _v6_dir(_build(tmp_path, "b6", BASE_RECORDS, intern=False))
    out = tmp_path / "summary.json"
    assert ed.main(["--v4", str(a4), str(b4),
                    "--v6", str(a6), str(b6),
                    "--json", str(out)]) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["same"] is True
    for fam in ("v4", "v6"):
        for field in ("a_keys", "b_keys", "only_a", "only_b", "value_diff",
                      "layout_a", "layout_b", "same", "diffs",
                      "key_width_a", "key_width_b", "desc_a", "desc_b"):
            assert field in payload[fam], (fam, field)
        assert payload[fam]["same"] is True
        assert payload[fam]["layout_a"] == "inline"
        assert payload[fam]["key_width_a"] == payload[fam]["key_width_b"]
    assert (payload["v4"]["a_keys"], payload["v4"]["b_keys"]) == (3, 3)
    assert (payload["v6"]["a_keys"], payload["v6"]["b_keys"]) == (1, 1)


def test_subprocess_exit_codes(tmp_path):
    """端到端子进程:SAME 退出 0、DIFF 退出 1。"""
    a = _build(tmp_path, "a", BASE_RECORDS, intern=False)
    b = _build(tmp_path, "b", BASE_RECORDS, intern=False)
    script = REPO / "scripts" / "epoch_diff.py"
    r = subprocess.run([sys.executable, str(script), "--v4", str(a), str(b)],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0 and "SAME" in r.stdout
    fewer = [x for x in BASE_RECORDS if x[0] != "5.6.7.8/32"]
    c = _build(tmp_path, "c", fewer, intern=False)
    r = subprocess.run([sys.executable, str(script), "--v4", str(a), str(c)],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 1 and "DIFF" in r.stdout


# ── #1865 第②步:--strkeys(键库纪元目录逐键对拍)────────────────────
# 库的建法直接用 lmdb(照键库的真实形状:主库 37 字节证据行键 = 摘要
# 32B + NUL + >I 序号;反查索引在 revindex 子库)。变异关系:
# - 「值比较改成只比前 16 字节」红在 test_strkeys_value_diff(差异放在
#   值尾部);
# - 「子库登记项没过滤(37 字节宽度过滤删掉)」会让主库键数两边同时
#   多计/错位,M2 同族——SAME 用例里一侧建子库(登记项只在有子库的
#   库出现),过滤删掉时登记项进并走、计数与 only 断言红;
# - 「一侧缺子库也算 SAME」红在 test_strkeys_index_missing_one_side。

def _strkeys_row(base: bytes, seq: int, value: bytes) -> tuple[bytes, bytes]:
    import hashlib as _h
    digest = _h.sha256(base).digest()
    return digest + b"\x00" + struct.pack(">I", seq), value


def _make_strkeys_env(path, rows, with_index=False):
    env = lmdb.open(str(path), map_size=1 << 20, subdir=True,
                    max_dbs=2, sync=False, metasync=False)
    with env.begin(write=True) as txn:
        for k, v in rows:
            txn.put(k, v)
    if with_index:
        db = env.open_db(b"revindex", create=True)
        with env.begin(write=True, db=db) as txn:
            txn.put(b"idxkey-1", b"iv1")
            txn.put(b"idxkey-2", b"iv2")
    env.sync(True)
    env.close()


def test_strkeys_same_byte_equal(tmp_path):
    rows = [_strkeys_row(b"a.example", 0, b'{"k":"a.example","e":{}}'),
            _strkeys_row(b"a.example", 1, b'{"k":"a.example","e":{"n":2}}'),
            _strkeys_row(b"b.example", 0, b'{"k":"b.example","e":{}}')]
    _make_strkeys_env(tmp_path / "A", rows, with_index=True)
    _make_strkeys_env(tmp_path / "B", rows, with_index=True)
    s = ed.compare_strkeys(str(tmp_path / "A"), str(tmp_path / "B"), 20)
    assert s["same"] and s["a_keys"] == 3 and s["b_keys"] == 3
    assert s["index_a"] == 2 and s["index_b"] == 2 and s["index_diff"] == 0
    assert ed.main(["--strkeys", str(tmp_path / "A"), str(tmp_path / "B")]) == 0


def test_strkeys_value_diff(tmp_path):
    k0, v0 = _strkeys_row(b"a.example", 0, b'{"k":"a.example","e":{}}')
    k1, _ = _strkeys_row(b"a.example", 1, b'{"k":"a.example","e":{"n":2}}')
    _make_strkeys_env(tmp_path / "A", [(k0, v0), (k1, b'{"k":"a.example","e":{"n":2}}')])
    # 值差异放在 16 字节之后(变异自证:只比前 16 字节的变异会漏掉)
    _make_strkeys_env(tmp_path / "B", [(k0, v0), (k1, b'{"k":"a.example","e":{"n":3}}')])
    s = ed.compare_strkeys(str(tmp_path / "A"), str(tmp_path / "B"), 20)
    assert not s["same"] and s["value_diff"] == 1
    assert ed.main(["--strkeys", str(tmp_path / "A"), str(tmp_path / "B")]) == 1


def test_strkeys_index_missing_one_side(tmp_path):
    rows = [_strkeys_row(b"a.example", 0, b'{"k":"a.example","e":{}}')]
    _make_strkeys_env(tmp_path / "A", rows, with_index=True)
    _make_strkeys_env(tmp_path / "B", rows, with_index=False)
    s = ed.compare_strkeys(str(tmp_path / "A"), str(tmp_path / "B"), 20)
    assert not s["same"] and s["index_side_missing"] == "B"
    assert ed.main(["--strkeys", str(tmp_path / "A"), str(tmp_path / "B")]) == 1
