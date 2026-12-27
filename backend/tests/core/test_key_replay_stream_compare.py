"""#1996 U4:compare 流式读基线。分帧器只定界、值仍交 orjson 解析;经
main(...) 关键字接缝走一遍的三个是守护用例(改前改后都要绿)。不 patch 私名。"""
import json
import re

import orjson
import pytest

from tests.core.test_key_replay_value_diff import (
    _FakeSrc,
    _replay_same,
    key_replay,  # noqa: F401  fixture
)

KEYS = ["a.example", "b.example", "é.example", "中.example", "zz.example"]
S1_KEYS = {f"k{i}.example" for i in range(5)}   # 同 test_key_replay_value_diff.py 的夹具


def _payload(k):
    return {"k": k, "asof": 1767225600, "n": 1.5e-7, "big": 9223372036854775807,
            "s": "quote \" backslash \\ newline \n emoji \U0001f600",
            "nested": {"x": [1, {"y": None}, -0.0, 5e-324]}}


def _write_stdlib(path):
    """标准库 json 写一份合成快照:逗号冒号后带空格、非 ASCII 转成 \\uXXXX——和
    orjson 的写法不同。只给直接调分帧器的用例用(守护用例的基线见下一个函数)。"""
    obj = {"asof": 1767225600, "epochs": {"s1": 1}, "keyset_sizes": {"s1": len(KEYS)},
           "keys": list(KEYS), "pair": [], "results": {k: _payload(k) for k in KEYS}}
    path.write_text(json.dumps(obj, separators=(", ", ": ")), encoding="utf-8")
    return obj


def _snapshot_rewritten_by_stdlib(tmp_path, key_replay, *, drop_pair=False):
    """先用 --snapshot 生成基线(和真实流程同一个写法),再用标准库 json 读一遍、
    写回去(带空格、\\uXXXX 转义),可选删掉 pair 成员——模拟「不是 orjson 写的」
    快照和 #1980 之前的旧快照。返回 (路径, 重写后的对象)。"""
    raw = tmp_path / "raw.json"
    out = tmp_path / "base.json"
    rc = key_replay.main(["--snapshot", str(raw)], sources=[_FakeSrc("s1")],
                         epochs={"s1": 1}, keysets={"s1": set(S1_KEYS)},
                         replay=_replay_same)
    assert rc == 0
    snap = json.loads(raw.read_text(encoding="utf-8"))
    if drop_pair:
        del snap["pair"]
    out.write_text(json.dumps(snap, separators=(", ", ": ")), encoding="utf-8")
    return out, snap


# ---- 守护用例(改前改后都绿)----

def test_compare_accepts_stdlib_written_baseline(tmp_path, key_replay, capsys):
    base, snap = _snapshot_rewritten_by_stdlib(tmp_path, key_replay, drop_pair=True)
    rc = key_replay.main(["--compare", str(base)], sources=[_FakeSrc("s1")],
                         epochs={"s1": 1}, keysets={"s1": set(S1_KEYS)},
                         replay=_replay_same)
    out = capsys.readouterr().out
    assert rc == 0
    assert "(snapshot has no stored pair" in out
    n = len(snap["keys"])
    assert f"2. byte-identical (same coverage, epochs stable): {n}/{n}" in out


def test_compare_truncated_baseline_raises_json_error(tmp_path, key_replay):
    # 旧读取器抛 orjson.JSONDecodeError、新的抛 json.JSONDecodeError;前者是后者的
    # 子类(orjson 3.11.9 实测),断言写基类,改前改后都绿。
    base, _snap = _snapshot_rewritten_by_stdlib(tmp_path, key_replay)
    raw = base.read_bytes()
    base.write_bytes(raw[: len(raw) * 55 // 100])
    with pytest.raises(json.JSONDecodeError):
        key_replay.main(["--compare", str(base)], sources=[_FakeSrc("s1")],
                        epochs={"s1": 1}, keysets={"s1": set(S1_KEYS)},
                        replay=_replay_same)


def test_compare_trailing_garbage_raises_json_error(tmp_path, key_replay):
    base, _snap = _snapshot_rewritten_by_stdlib(tmp_path, key_replay)
    base.write_bytes(base.read_bytes() + b"\nzz")
    with pytest.raises(json.JSONDecodeError):
        key_replay.main(["--compare", str(base)], sources=[_FakeSrc("s1")],
                        epochs={"s1": 1}, keysets={"s1": set(S1_KEYS)},
                        replay=_replay_same)


# ---- 分帧器契约(先红)----

@pytest.mark.parametrize("chunk", [7, 64, 1 << 20])
def test_framer_reads_head_and_results_in_file_order(tmp_path, key_replay, chunk):
    path = tmp_path / "base.json"
    obj = _write_stdlib(path)
    fr = key_replay._Framer(path, chunk=chunk)
    try:
        head = key_replay._read_head(fr)
        got = list(key_replay._iter_results(fr))
    finally:
        fr.close()
    assert head == {k: v for k, v in obj.items() if k != "results"}
    assert [k for k, _v in got] == KEYS            # 文件里的顺序,原样
    assert dict(got) == obj["results"]


@pytest.mark.parametrize("chunk", range(1, 41))
def test_framer_survives_chunk_boundary_inside_number(tmp_path, key_replay, chunk):
    """穷举块边界(review-pr2 P1):标准库 raw_decode 遇到缓冲末尾的「0.」只
    匹配 0,span() 曾把劈在小数点 / 指数记号 / 指数符号后的数字前半段当完整
    值交出去,合法基线被误判成坏文件。chunk 1→40;chunk=1 逐字节走一遍,
    头里四个数字的每种劈法都经过;cap 写成大写 E+ 记法。每一档都要和整份 orjson.loads 相同。"""
    path = tmp_path / "base.json"
    obj = {"asof": 0.5, "scale": 1.5e-7, "neg": -0.25, "exp": 1e-07,
           "cap": 25000000000.0,
           "results": {k: _payload(k) for k in KEYS}}
    text = json.dumps(obj, separators=(",", ":")).replace(
        '"cap":25000000000.0', '"cap":2.5E+10')
    path.write_text(text, encoding="utf-8")
    fr = key_replay._Framer(path, chunk=chunk)
    try:
        head = key_replay._read_head(fr)
        got = list(key_replay._iter_results(fr))
    finally:
        fr.close()
    expected = orjson.loads(path.read_bytes())
    assert head == {k: v for k, v in expected.items() if k != "results"}
    assert dict(got) == expected["results"]


def test_framer_hands_out_value_bytes_verbatim(tmp_path, key_replay):
    path = tmp_path / "base.json"
    path.write_bytes(orjson.dumps({"asof": 1, "results": {k: _payload(k) for k in KEYS}}))
    fr = key_replay._Framer(path, chunk=1 << 20)
    try:
        assert key_replay._read_head(fr) == {"asof": 1}
        fr.expect("{")
        for i, k in enumerate(KEYS):
            assert fr.key() == k
            fr.expect(":")
            # 生产路径(_read_head / _iter_results)走的是 value(),断言它
            # 交出的原始字节没有被重新编码(review-1996-u4 P2-5)。
            assert fr.value() == orjson.dumps(_payload(k))
            if i < len(KEYS) - 1:
                fr.expect(",")
    finally:
        fr.close()


@pytest.mark.parametrize("mangle, exc, match", [
    (lambda b: b[: len(b) * 55 // 100], json.JSONDecodeError, None),      # 截断
    (lambda b: b + b"\nzz", json.JSONDecodeError, "Trailing data"),       # 顶层之后还有字节
    (lambda b: b[:-1] + b',"x":1}', json.JSONDecodeError, "Expecting '}'"),  # results 后还有成员
    (lambda b: orjson.dumps({"asof": 1, "keys": []}), ValueError, "no results member"),
    (lambda b: b"{}", ValueError, "no results member"),
])
def test_framer_names_what_is_wrong_with_the_file(tmp_path, key_replay, mangle, exc, match):
    path = tmp_path / "base.json"
    path.write_bytes(mangle(orjson.dumps({"asof": 1, "results": {k: _payload(k) for k in KEYS}})))
    fr = key_replay._Framer(path)
    try:
        with pytest.raises(exc, match=match):
            head = key_replay._read_head(fr)          # noqa: F841
            list(key_replay._iter_results(fr))
    finally:
        fr.close()


def test_framer_bad_member_fails_only_when_reached(tmp_path, key_replay):
    """惰性:前三个成员照常产出,坏的那个轮到才抛(旧读取器在 loads 时就整份抛)。"""
    path = tmp_path / "base.json"
    good = b",".join(orjson.dumps(k) + b":" + orjson.dumps(_payload(k)) for k in KEYS[:3])
    path.write_bytes(b'{"asof":1,"results":{' + good + b',"bad":{"a":NaN}}}')
    fr = key_replay._Framer(path)
    try:
        assert key_replay._read_head(fr) == {"asof": 1}
        got = key_replay._iter_results(fr)
        assert [next(got)[0] for _ in range(3)] == KEYS[:3]
        with pytest.raises(orjson.JSONDecodeError):
            next(got)
    finally:
        fr.close()


# ---- 快照 keys 与 results 不一致的守卫(经 main 接缝;review-1996-u4 P2-3)----

def _rewrite_results(tmp_path, key_replay, edit):
    """生成基线后改 results 成员,再用标准库 json 写回去;返回基线路径。"""
    base, snap = _snapshot_rewritten_by_stdlib(tmp_path, key_replay)
    edit(snap["results"])
    base.write_text(json.dumps(snap, separators=(", ", ": ")), encoding="utf-8")
    return base


def test_compare_results_missing_a_common_key_raises_keyerror(tmp_path, key_replay):
    """results 里缺一个共同键:跑完回放后 n_done < len(common) → KeyError
    (旧实现在回放循环里 KeyError,同为非零退出;守卫分支是 U4 新加的)。"""
    base = _rewrite_results(tmp_path, key_replay,
                            lambda r: r.pop("k0.example"))
    with pytest.raises(KeyError, match="snapshot results and keys disagree"):
        key_replay.main(["--compare", str(base)], sources=[_FakeSrc("s1")],
                        epochs={"s1": 1}, keysets={"s1": set(S1_KEYS)},
                        replay=_replay_same)


def test_compare_results_duplicate_key_raises_keyerror(tmp_path, key_replay):
    """results 里同一个键写两次:n_done 多 1 → KeyError(旧:字典静默留
    最后一个,正常出结果;review-1996-u4 P2-3 的设计件不同 ③)。"""
    base, snap = _snapshot_rewritten_by_stdlib(tmp_path, key_replay)
    payload = json.dumps(snap["results"]["k0.example"])
    # 在 results 收尾括号前再写一个 k0.example 成员(重复键),顶层收尾不动
    text = base.read_text(encoding="utf-8")
    base.write_text(text[:-2] + ',"k0.example":' + payload + "}}",
                    encoding="utf-8")
    with pytest.raises(KeyError, match="snapshot results and keys disagree"):
        key_replay.main(["--compare", str(base)], sources=[_FakeSrc("s1")],
                        epochs={"s1": 1}, keysets={"s1": set(S1_KEYS)},
                        replay=_replay_same)


# ---- R3 阶段读数行(#1996)----

_SEC = r"(?:n/a|\d+\.\d+s)"
_MB = r"(?:n/a|\d+)"


def _stage_line(out: str) -> str:
    """输出里唯一一行阶段读数;形状不对(缺 stages: / 分项数不对 / 值既不是
    n/a 也不是读数)在这里直接红。"""
    lines = [ln for ln in out.splitlines() if ln.startswith("(stages:")]
    assert len(lines) == 1, f"expected exactly one stage line, got {lines}"
    line = lines[0]
    m = re.match(
        rf"^\(stages: keyset ({_SEC}) sample ({_SEC}) replay ({_SEC}) "
        rf"\| python anon ≤ ({_MB}) MB \| sort child peak ({_MB}) MB "
        rf"\| mem available ≥ ({_MB}) MB\)$", line)
    assert m, f"bad stage-line shape: {line!r}"
    assert len(line.split(" | ")) == 4, f"bad section count: {line!r}"
    return line


def test_snapshot_branch_prints_stage_readings(tmp_path, key_replay, capsys):
    """--snapshot 末尾一行阶段读数:注入键集时键集段没跑 → n/a;
    匿名内存 / 可用内存 / 子进程峰在 Linux(/proc)上拿得到就是数字。"""
    out_path = tmp_path / "out.json"
    rc = key_replay.main(["--snapshot", str(out_path)],
                         sources=[_FakeSrc("s1")], epochs={"s1": 1},
                         keysets={"s1": set(S1_KEYS)}, replay=_replay_same)
    assert rc == 0
    line = _stage_line(capsys.readouterr().out)
    # 键集段:测试注入内存视图,磁盘键集没建 → 必是 n/a
    assert "keyset n/a" in line
    # 采样和回放都跑了,数字(非 n/a)
    assert "sample n/a" not in line
    assert "replay n/a" not in line


def test_compare_branch_prints_stage_readings(tmp_path, key_replay, capsys):
    base, _snap = _snapshot_rewritten_by_stdlib(tmp_path, key_replay)
    capsys.readouterr()   # 丢掉 snapshot 那一轮的输出
    rc = key_replay.main(["--compare", str(base)],
                         sources=[_FakeSrc("s1")], epochs={"s1": 1},
                         keysets={"s1": set(S1_KEYS)}, replay=_replay_same)
    out = capsys.readouterr().out
    assert rc == 0
    line = _stage_line(out)
    assert "keyset n/a" in line
