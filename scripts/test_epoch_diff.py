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
    此:差异在序列化尾部 comment 字段,夹具断言首差异字节 > 16。
    (#1866 PR-3:产物是二进制内联行,载荷在首字节+end+长度之后,comment
    仍在载荷尾部;替换值取等长 "seven",免得载荷长度前缀字节先差。"""
    from ipdb._sources._lmdb import decode_value
    changed = [("1.2.3.0/24", _ev("first")), ("5.6.7.8/32", _ev("dup")),
               ("5.6.7.8/32", _ev("dup")), ("9.9.9.0/24", _ev("seven")),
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
        # #1866 PR-3:行值是二进制内联行,按 interned=False 解码比逻辑值
        assert decode_value(va, interned=False)[1][0]["comment"] == "third"
        assert decode_value(vb, interned=False)[1][0]["comment"] == "seven"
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

# ── #1866 第二阶段 a:两种行值格式各自解码 ────────────────────────────
# 字节帮手(只活在测试里;产品侧 d 票才有编码器,这里手工拼设计稿
# §2.1 / §3.3 的字节)。变异关系:
# - 「解码器照抄产品 _resolve 首字节判断(只认 0x5B)」红在 fmt2 / bin
#   全部 SAME 用例(实现前是 DIFF + 退 1);
# - 「证据比较用 Python == 而不是 orjson.dumps 字节」红在
#   test_ip_evidence_key_order_is_compared(键序不同值相同会误判 SAME);
# - 「尾部非空而字段名未知时静默按无尾部解」红在
#   test_ip_tail_without_field_names_is_error(实现前是误判或未捕获异常)。

def _bin_inline(end, ip_version, payload_bytes, tail=b""):
    """二进制内联行值 = 首字节(0x01 v4 / 0x02 v6)+ end 大端 + 载荷长度
    u16 + 载荷(orjson 字节)+ 可选尾部(掩码 u16 + [长度 u8 + 原串])。"""
    first = 0x01 if ip_version == 4 else 0x02
    width = 4 if ip_version == 4 else 16
    return (bytes([first]) + end.to_bytes(width, "big")
            + struct.pack(">H", len(payload_bytes)) + payload_bytes + tail)


def _bin_ref(end, ip_version, ref, tail=b""):
    """二进制字典化行值 = 首字节 + end 大端 + 载荷引用号 u32(载荷子库
    8 字节大端键的低 4 字节)+ 可选尾部。"""
    first = 0x01 if ip_version == 4 else 0x02
    width = 4 if ip_version == 4 else 16
    return (bytes([first]) + end.to_bytes(width, "big")
            + struct.pack(">I", ref) + tail)


def _fmt2_row(tpl_id, canonical):
    """键库格式 2 行值 = 0x01 + 模板号 u32 大端 + 规范键 UTF-8。"""
    return b"\x01" + struct.pack(">I", tpl_id) + canonical.encode("utf-8")


def _raw_ip_env(path, rows, payloads=None):
    """手工建 IP 族纪元目录:主库放 rows;payloads 非 None 时另建
    payloads 子库放 (8 字节键, orjson 字节)。"""
    env = lmdb.open(str(path), map_size=1 << 20, subdir=True, max_dbs=2,
                    sync=False, metasync=False)
    pdb = env.open_db(b"payloads", create=True) if payloads is not None else None
    with env.begin(write=True) as txn:
        for k, v in rows:
            txn.put(k, v)
        if payloads:
            for pk, pv in payloads:
                txn.put(pk, pv, db=pdb)
    env.sync(True)
    env.close()


def _v4_key(net: str) -> bytes:
    netw = ipaddress.ip_network(net)
    return struct.pack(">IB", int(netw.network_address), netw.prefixlen)


def _v6_key(net: str) -> bytes:
    netw = ipaddress.ip_network(net)
    return (int(netw.network_address)).to_bytes(16, "big") + bytes([netw.prefixlen])


def _ev_json(comment: str) -> dict:
    return {"classification_type": "blacklist", "verdict": "malicious",
            "comment": comment}


import ipaddress  # noqa: E402  (T2 帮手用;放段首保持局部性)


# ── T1 键库侧(格式 1 对格式 2)────────────────────────────────────────

def _fmt1_row(k: str, seq: int, e) -> tuple[bytes, bytes]:
    value = json.dumps({"e": e, "k": k}, sort_keys=True,
                       ensure_ascii=False, separators=(",", ":")).encode()
    return _strkeys_row(k.encode("utf-8"), seq, value)


def test_strkeys_format2_equals_format1(tmp_path):
    """格式 2 库对格式 1 库:同批证据 → SAME,fmt_a=1 fmt_b=2,
    templates_b = 不同证据数。"""
    e0 = {"classification_type": "blacklist", "comment": "x"}
    e1 = {"verdict": "malicious", "nested": {"list": [1, 2, {"深": "値"}]},
          "unicode": "例え-than"}
    rows1 = [_fmt1_row("a.example", 0, e0), _fmt1_row("a.example", 1, e0),
             _fmt1_row("例え.example", 0, e1)]
    _make_strkeys_env(tmp_path / "A.lmdb.7", rows1)
    rows2 = [(_strkeys_row("a.example".encode(), 0, b"")[0], _fmt2_row(0, "a.example")),
             (_strkeys_row("a.example".encode(), 1, b"")[0], _fmt2_row(0, "a.example")),
             (_strkeys_row("例え.example".encode(), 0, b"")[0], _fmt2_row(1, "例え.example"))]
    env = lmdb.open(str(tmp_path / "B.lmdb.7"), map_size=1 << 20,
                    subdir=True, max_dbs=4, sync=False, metasync=False)
    tdb = env.open_db(b"templates", create=True)
    with env.begin(write=True, db=tdb) as txn:
        txn.put(struct.pack(">I", 0), json.dumps(
            e0, sort_keys=True, ensure_ascii=False,
            separators=(",", ":")).encode("utf-8"))
        txn.put(struct.pack(">I", 1), json.dumps(
            e1, sort_keys=True, ensure_ascii=False,
            separators=(",", ":")).encode("utf-8"))
    with env.begin(write=True) as txn:
        for k, v in rows2:
            txn.put(k, v)
    env.sync(True)
    env.close()
    rc, payload = _run(tmp_path, ["--strkeys", str(tmp_path / "A.lmdb.7"),
                                  str(tmp_path / "B.lmdb.7"), "--json", ""])
    assert rc == 0
    assert payload["strkeys"]["same"] is True
    assert payload["strkeys"]["fmt_a"] == 1
    assert payload["strkeys"]["fmt_b"] == 2
    assert payload["strkeys"]["templates_b"] == 2
    assert payload["strkeys"]["decode_errors_a"] == 0
    assert payload["strkeys"]["decode_errors_b"] == 0


def test_strkeys_format2_evidence_tamper_is_diff(tmp_path):
    """B 侧模板里改一个值 → 共用该模板的行全部 value_diff(=3)、退 1。
    规范键按各自键写(回修评审 P2:曾全写成同一规范键,证据比较被删也
    会因规范键不同而退 1,钉不住模板内容比较)。"""
    e0 = {"classification_type": "blacklist", "comment": "x"}
    names = [f"s{i}.example" for i in range(3)]
    rows1 = [_fmt1_row(n, 0, e0) for n in names]
    _make_strkeys_env(tmp_path / "A.lmdb.7", rows1)
    env = lmdb.open(str(tmp_path / "B.lmdb.7"), map_size=1 << 20,
                    subdir=True, max_dbs=4, sync=False, metasync=False)
    tdb = env.open_db(b"templates", create=True)
    with env.begin(write=True, db=tdb) as txn:
        txn.put(struct.pack(">I", 0), json.dumps(
            {"classification_type": "blacklist", "comment": "TAMPERED"},
            sort_keys=True, ensure_ascii=False,
            separators=(",", ":")).encode("utf-8"))
    with env.begin(write=True) as txn:
        for n, (k, _v) in zip(names, rows1):
            txn.put(k, _fmt2_row(0, n))
    env.sync(True)
    env.close()
    rc, payload = _run(tmp_path, ["--strkeys", str(tmp_path / "A.lmdb.7"),
                                  str(tmp_path / "B.lmdb.7"), "--json", ""])
    assert rc == 1
    assert payload["strkeys"]["value_diff"] == 3


def test_strkeys_format2_same_bytes_tampered_template_is_diff(tmp_path):
    """回修评审 P1-1:两侧都是格式 2、行字节完全相同、B 侧模板内容改一个
    值 → value_diff、退 1(字节捷径只留给格式 1;格式 2 必须解码比模板
    内容)。变异自证:捷径条件若放宽回「字节相等即过」,本用例红。"""
    e0 = {"classification_type": "blacklist", "comment": "x"}
    key, _v = _strkeys_row("d.example".encode("utf-8"), 0, b"")
    row = _fmt2_row(0, "d.example")     # 两侧行字节完全相同
    for tag, comment in (("A", "x"), ("B", "TAMPERED")):
        env = lmdb.open(str(tmp_path / f"{tag}.lmdb.7"), map_size=1 << 20,
                        subdir=True, max_dbs=4, sync=False, metasync=False)
        tdb = env.open_db(b"templates", create=True)
        with env.begin(write=True, db=tdb) as txn:
            txn.put(struct.pack(">I", 0), json.dumps(
                {"classification_type": "blacklist", "comment": comment},
                sort_keys=True, ensure_ascii=False,
                separators=(",", ":")).encode("utf-8"))
        with env.begin(write=True) as txn:
            txn.put(key, row)
        env.sync(True)
        env.close()
    rc, payload = _run(tmp_path, ["--strkeys", str(tmp_path / "A.lmdb.7"),
                                  str(tmp_path / "B.lmdb.7"), "--json", ""])
    assert rc == 1
    assert payload["strkeys"]["value_diff"] == 1
    assert payload["strkeys"]["decode_errors_a"] == 0
    assert payload["strkeys"]["decode_errors_b"] == 0


def test_strkeys_format2_template_missing_is_diff_not_crash(tmp_path):
    """B 侧模板子库缺一条 → 对应行 value_diff、退 1,不抛异常。"""
    e0 = {"classification_type": "blacklist", "comment": "x"}
    rows1 = [_fmt1_row("m.example", 0, e0)]
    _make_strkeys_env(tmp_path / "A.lmdb.7", rows1)
    env = lmdb.open(str(tmp_path / "B.lmdb.7"), map_size=1 << 20,
                    subdir=True, max_dbs=4, sync=False, metasync=False)
    env.open_db(b"templates", create=True)   # 子库存在但空
    with env.begin(write=True) as txn:
        for k, _v in rows1:
            txn.put(k, _fmt2_row(9, "m.example"))
    env.sync(True)
    env.close()
    rc, payload = _run(tmp_path, ["--strkeys", str(tmp_path / "A.lmdb.7"),
                                  str(tmp_path / "B.lmdb.7"), "--json", ""])
    assert rc == 1
    assert payload["strkeys"]["decode_errors_b"] == 1


def test_strkeys_sidecar_display_fields_not_judged(tmp_path):
    """旁表(真实布局:keys_meta.json / revindex.json 在纪元目录里面,
    回修评审 P1-2):built_at / raw_sig / value_format / templates 不同
    不判;.count 字节不同判 DIFF;判定字段不同判 DIFF;两侧都缺 →
    skipped 不判。"""
    e0 = {"classification_type": "blacklist", "comment": "x"}
    rows = [_fmt1_row("c.example", 0, e0)]
    for tag in ("A", "B"):
        d = tmp_path / f"{tag}.lmdb.7"
        _make_strkeys_env(d, rows)
        (tmp_path / f"{tag}.lmdb.count").write_text("1\n")
        (d / "keys_meta.json").write_text(json.dumps({
            "format": 1, "built_at": f"2026-{tag}" if tag == "A" else "2026-X",
            "raw_sig": tag, "value_format": 1 if tag == "A" else 2,
            "templates": 0 if tag == "A" else 3, "sources": ["c.example"]}))
        (d / "revindex.json").write_text(json.dumps(
            {"built_at": tag, "raw_sig": tag, "rows": 1}))
    rc, payload = _run(tmp_path, ["--strkeys", str(tmp_path / "A.lmdb.7"),
                                  str(tmp_path / "B.lmdb.7"), "--json", ""])
    assert rc == 0
    assert payload["strkeys"]["sidecars_same"] is True
    # 真实布局下的旁表不再 skipped(回修评审 P1-2 的证明)
    assert payload["strkeys"]["sidecars_skipped"] == []
    # .count 不同 → DIFF
    (tmp_path / "B.lmdb.count").write_text("2\n")
    rc, _ = _run(tmp_path, ["--strkeys", str(tmp_path / "A.lmdb.7"),
                            str(tmp_path / "B.lmdb.7"), "--json", ""])
    assert rc == 1
    # keys_meta.json 判定字段(counts)不同 → DIFF(展示字段不同不判,
    # 这条钉「判定字段」真的参与判定)
    (tmp_path / "B.lmdb.count").write_text("1\n")
    meta = json.loads((tmp_path / "B.lmdb.7" / "keys_meta.json").read_text())
    meta["total"] = 99
    (tmp_path / "B.lmdb.7" / "keys_meta.json").write_text(json.dumps(meta))
    rc, _ = _run(tmp_path, ["--strkeys", str(tmp_path / "A.lmdb.7"),
                            str(tmp_path / "B.lmdb.7"), "--json", ""])
    assert rc == 1
    # 两侧都缺旁表 → skipped,不判
    import os as _os
    for tag in ("A", "B"):
        _os.remove(tmp_path / f"{tag}.lmdb.count")
        _os.remove(tmp_path / f"{tag}.lmdb.7" / "keys_meta.json")
        _os.remove(tmp_path / f"{tag}.lmdb.7" / "revindex.json")
    rc, payload = _run(tmp_path, ["--strkeys", str(tmp_path / "A.lmdb.7"),
                                  str(tmp_path / "B.lmdb.7"), "--json", ""])
    assert rc == 0
    assert payload["strkeys"]["sidecars_skipped"]


def test_strkeys_sidecar_legacy_keys_meta_without_value_format(tmp_path):
    """旧纪元(b 之前)的 keys_meta 没有 value_format / templates 键:
    不炸(KeyError),缺 = 格式 1,只在展示字段里记不判(#1866 验收
    F4 实际撞到的坑:参照侧是起点提交现建,旁表无新键)。"""
    e0 = {"classification_type": "blacklist", "comment": "x"}
    rows = [_fmt1_row("c.example", 0, e0)]
    for tag in ("A", "B"):
        d = tmp_path / f"{tag}.lmdb.7"
        _make_strkeys_env(d, rows)
        (tmp_path / f"{tag}.lmdb.count").write_text("1\n")
        meta = {"format": 1, "built_at": f"2026-{tag}", "raw_sig": tag,
                "sources": ["c.example"]}
        if tag == "B":
            # 新侧带新键,旧侧不带 → 展示字段不同,不判
            meta["value_format"] = 2
            meta["templates"] = 1
        (d / "keys_meta.json").write_text(json.dumps(meta))
    rc, payload = _run(tmp_path, ["--strkeys", str(tmp_path / "A.lmdb.7"),
                                  str(tmp_path / "B.lmdb.7"), "--json", ""])
    assert rc == 0
    assert payload["strkeys"]["sidecars_same"] is True


def test_strkeys_sidecar_count_same_file_is_not_compared(tmp_path):
    """两个纪元同父目录同 base 时 .count 是同一份文件(每 base 一份,
    回修评审 P1-2 附带):打「同一份文件,未比」,不判 DIFF。"""
    e0 = {"classification_type": "blacklist", "comment": "x"}
    rows = [_fmt1_row("c.example", 0, e0)]
    _make_strkeys_env(tmp_path / "x.lmdb.1", rows)
    _make_strkeys_env(tmp_path / "x.lmdb.2", rows)
    (tmp_path / "x.lmdb.count").write_text("1\n")
    rc, payload = _run(tmp_path, ["--strkeys", str(tmp_path / "x.lmdb.1"),
                                  str(tmp_path / "x.lmdb.2"), "--json", ""])
    assert rc == 0
    assert payload["strkeys"]["sidecars_same"] is True


def test_strkeys_unreadable_is_not_same_as_empty(tmp_path, capsys):
    """空库与读不出来分得开(ADR 0031 回滚坑):A 空库 + B 三行 0x02 →
    UNREADABLE B=3 + EMPTY A + 退 1;两侧都空 → SAME 但 EMPTY 都打出来。
    另:两侧字节相同的未知首字节行 → 也退 1、UNREADABLE A=3/B=3
    (回修评审 P2:decode_errors 进 same 的条款要有隔离用例,不能只靠
    only_B 顺带红)。"""
    _make_strkeys_env(tmp_path / "A.lmdb.7", [], with_index=True)
    bad = [(struct.pack(">32sBI", b"x", 0, i), b"\x02unknown-format")
           for i in range(3)]
    _make_strkeys_env(tmp_path / "B.lmdb.7", bad)
    rc, payload = _run(tmp_path, ["--strkeys", str(tmp_path / "A.lmdb.7"),
                                  str(tmp_path / "B.lmdb.7"), "--json", ""])
    assert rc == 1
    out = capsys.readouterr().out
    assert "UNREADABLE A=0/B=3" in out
    assert "EMPTY A" in out
    assert payload["strkeys"]["decode_errors_b"] == 3
    # 两侧都空:照旧 SAME,但 EMPTY 必须打出来
    _make_strkeys_env(tmp_path / "C.lmdb.7", [], with_index=True)
    rc, _ = _run(tmp_path, ["--strkeys", str(tmp_path / "A.lmdb.7"),
                            str(tmp_path / "C.lmdb.7"), "--json", ""])
    out = capsys.readouterr().out
    assert rc == 0 and "EMPTY A" in out and "EMPTY B" in out
    # 两侧字节相同的未知首字节行:decode_errors 两侧各 3、退 1
    _make_strkeys_env(tmp_path / "D.lmdb.7", bad)
    _make_strkeys_env(tmp_path / "E.lmdb.7", bad)
    rc, payload = _run(tmp_path, ["--strkeys", str(tmp_path / "D.lmdb.7"),
                                  str(tmp_path / "E.lmdb.7"), "--json", ""])
    assert rc == 1
    out = capsys.readouterr().out
    assert "UNREADABLE A=3/B=3" in out
    assert payload["strkeys"]["decode_errors_a"] == 3
    assert payload["strkeys"]["decode_errors_b"] == 3


# ── T2 IP 侧(JSON 对二进制)──────────────────────────────────────────

def test_ip_binary_inline_v4_equals_json(tmp_path):
    """JSON 内联行对二进制内联行(同批记录)→ SAME;A、B 对调也 SAME。"""
    ev = _ev_json("first")
    end = 0x090909FF
    a_rows = [(_v4_key("9.9.9.0/24"), orjson.dumps([end, ev]))]
    b_rows = [(_v4_key("9.9.9.0/24"), _bin_inline(end, 4, orjson.dumps(ev)))]
    _raw_ip_env(tmp_path / "a", a_rows)
    _raw_ip_env(tmp_path / "b", b_rows)
    rc, payload = _run(tmp_path, ["--v4", str(tmp_path / "a"),
                                  str(tmp_path / "b"), "--json", ""])
    assert rc == 0
    assert payload["v4"]["fmt_a"] == "json"
    assert payload["v4"]["fmt_b"] == "bin4"
    rc, _ = _run(tmp_path, ["--v4", str(tmp_path / "b"), str(tmp_path / "a")])
    assert rc == 0


def test_ip_binary_inline_v6_end_over_64bit(tmp_path):
    """v6 end 超 2^64−1(JSON 侧落成带引号十进制串,产品口径)→ SAME,
    fmt_b == "bin6"。"""
    start = int(ipaddress.IPv6Address("2001:db8::"))
    end = start + (1 << 80)          # 远超 2^64−1
    ev = _ev_json("six")
    a_rows = [(_v6_key("2001:db8::/48"), orjson.dumps([str(end), ev]))]
    b_rows = [(_v6_key("2001:db8::/48"), _bin_inline(end, 6, orjson.dumps(ev)))]
    _raw_ip_env(tmp_path / "a", a_rows)
    _raw_ip_env(tmp_path / "b", b_rows)
    rc, payload = _run(tmp_path, ["--v6", str(tmp_path / "a"),
                                  str(tmp_path / "b"), "--json", ""])
    assert rc == 0
    assert payload["v6"]["fmt_a"] == "json"
    assert payload["v6"]["fmt_b"] == "bin6"


def test_ip_binary_ref_u32_equals_json_ref8(tmp_path):
    """两侧字典化:A [end, ref8]、B 0x01+end+u32,载荷子库都用 8 字节键
    → SAME(ref 编号不比,证据相同即同)。"""
    ev = _ev_json("dup")
    end = 0x090909FF
    pay_key = (5).to_bytes(8, "big")
    a_rows = [(_v4_key("9.9.9.0/24"), orjson.dumps([end, 5]))]
    b_rows = [(_v4_key("9.9.9.0/24"), _bin_ref(end, 4, 5))]
    payloads = [(pay_key, orjson.dumps(ev))]
    _raw_ip_env(tmp_path / "a", a_rows, payloads)
    _raw_ip_env(tmp_path / "b", b_rows, payloads)
    rc, payload = _run(tmp_path, ["--v4", str(tmp_path / "a"),
                                  str(tmp_path / "b"), "--json", ""])
    assert rc == 0
    assert payload["v4"]["layout_a"] == "interned"
    assert payload["v4"]["layout_b"] == "interned"


def test_ip_json_fallback_row_in_binary_epoch(tmp_path):
    """二进制纪元里混一行 JSON 行(超长载荷回落,设计稿 §3.3)→ SAME。
    回修评审 P2:此前 B 侧两行都是二进制,没走「同一纪元内混格式」
    这条路;现在 B 侧第二行保留 JSON(任务书 T2 #8)。"""
    ev = _ev_json("fallback")
    end = 0x090909FF
    # fmt 取各侧第一行的格式 → bin 行放最低键位,B 侧末键留 JSON 行
    a_rows = [(_v4_key("5.6.7.0/24"), orjson.dumps([0x050607FF, _ev_json("json")])),
              (_v4_key("9.9.9.0/24"), orjson.dumps([end, ev]))]
    b_rows = [(_v4_key("5.6.7.0/24"), _bin_inline(0x050607FF, 4, orjson.dumps(_ev_json("json")))),
              (_v4_key("9.9.9.0/24"), orjson.dumps([end, ev]))]
    _raw_ip_env(tmp_path / "a", a_rows)
    _raw_ip_env(tmp_path / "b", b_rows)
    rc, payload = _run(tmp_path, ["--v4", str(tmp_path / "a"),
                                  str(tmp_path / "b"), "--json", ""])
    assert rc == 0
    assert payload["v4"]["fmt_b"] == "bin4"


def test_ip_evidence_key_order_is_compared(tmp_path):
    """B 侧载荷字节里两个键对调(值相同)→ value_diff=1(键序在内,
    比 orjson.dumps 字节)。"""
    ev_a = {"classification_type": "blacklist", "verdict": "malicious"}
    ev_b = {"verdict": "malicious", "classification_type": "blacklist"}
    end = 0x090909FF
    a_rows = [(_v4_key("9.9.9.0/24"), orjson.dumps([end, ev_a]))]
    b_rows = [(_v4_key("9.9.9.0/24"), _bin_inline(end, 4, orjson.dumps(ev_b)))]
    _raw_ip_env(tmp_path / "a", a_rows)
    _raw_ip_env(tmp_path / "b", b_rows)
    rc, payload = _run(tmp_path, ["--v4", str(tmp_path / "a"),
                                  str(tmp_path / "b"), "--json", ""])
    assert rc == 1
    assert payload["v4"]["value_diff"] == 1


def test_ip_derivable_tail_restored(tmp_path):
    """尾部还原:一行 _net=None 不带尾部(按键填规范串)、一行置位带原串
    1.2.3.4(用原串)→ SAME;解出的证据键序与 A 侧相同(只赋值不重建)。"""
    derivable = ("_net",)
    end = 0x090909FF
    canonical = "9.9.9.0/24"
    ev_b1 = {"classification_type": "blacklist", "_net": None}
    ev_a1 = {"classification_type": "blacklist", "_net": canonical}
    ev_b2 = {"classification_type": "blacklist", "_net": None}
    tail = struct.pack(">H", 1) + bytes([7]) + b"1.2.3.4"
    ev_a2 = {"classification_type": "blacklist", "_net": "1.2.3.4"}
    key = _v4_key("9.9.9.0/24")
    a_rows = [(key, orjson.dumps([end, ev_a1])),
              (_v4_key("5.6.7.0/24"), orjson.dumps([0x050607FF, ev_a2]))]
    b_rows = [(key, _bin_inline(end, 4, orjson.dumps(ev_b1))),
              (_v4_key("5.6.7.0/24"),
               _bin_inline(0x050607FF, 4, orjson.dumps(ev_b2), tail=tail))]
    _raw_ip_env(tmp_path / "a", a_rows)
    _raw_ip_env(tmp_path / "b", b_rows)
    s = ed.compare_family(str(tmp_path / "a"), str(tmp_path / "b"), 20,
                          derivable=derivable)
    assert s["same"] and s["value_diff"] == 0
    # 键序:直接解码,断言与 A 侧 orjson.loads 的键序一致
    env = lmdb.open(str(tmp_path / "a"), readonly=True, lock=False, subdir=True)
    txn = env.begin()
    end_a, ev_restored = ed._decode_ip_row(
        txn, _bin_inline(end, 4, orjson.dumps(ev_b1)), False, None, key,
        derivable)
    env.close()
    assert end_a == end
    assert ev_restored["_net"] == canonical
    assert list(ev_restored.keys()) == list(orjson.loads(orjson.dumps(ev_a1)).keys())


def test_ip_none_field_of_ordinary_source_untouched(tmp_path):
    """derivable=()(普通源):证据里本来是 None 的字段解出来还是 None,
    不被键规范串填掉 → SAME。"""
    ev = {"classification_type": "blacklist", "reporter": None}
    end = 0x090909FF
    key = _v4_key("9.9.9.0/24")
    a_rows = [(key, orjson.dumps([end, ev]))]
    b_rows = [(key, _bin_inline(end, 4, orjson.dumps(ev)))]
    _raw_ip_env(tmp_path / "a", a_rows)
    _raw_ip_env(tmp_path / "b", b_rows)
    s = ed.compare_family(str(tmp_path / "a"), str(tmp_path / "b"), 20,
                          derivable=())
    assert s["same"]
    assert ed._decode_ip_row(None, b_rows[0][1], False, None, key, ())[1]["reporter"] is None


def test_ip_tail_without_field_names_is_error(tmp_path):
    """derivable=() 而行里带尾部 → 退 2,输出含 derivable tail(不静默
    按无尾部解)。"""
    ev = {"classification_type": "blacklist"}
    end = 0x090909FF
    key = _v4_key("9.9.9.0/24")
    tail = struct.pack(">H", 1) + bytes([7]) + b"1.2.3.4"
    a_rows = [(key, orjson.dumps([end, ev]))]
    b_rows = [(key, _bin_inline(end, 4, orjson.dumps(ev), tail=tail))]
    _raw_ip_env(tmp_path / "a", a_rows)
    _raw_ip_env(tmp_path / "b", b_rows)
    rc = ed.main(["--v4", str(tmp_path / "a"), str(tmp_path / "b")])
    assert rc == 2
