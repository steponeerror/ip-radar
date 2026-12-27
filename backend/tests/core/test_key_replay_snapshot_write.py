"""#1996 U3:快照逐键落盘。字节要和整块 orjson.dumps 相同;目标名只在最后
一步出现;写失败不留半截文件。经 main(...) 的关键字接缝注入,不 patch 私名。"""
import orjson
import pytest

from tests.core.test_key_replay_value_diff import (
    _FakeSrc,
    _replay_same,
    key_replay,  # noqa: F401  fixture
)

HEAD = {"asof": 1767225600, "epochs": {"s1": 1}, "keyset_sizes": {"s1": 3},
        "keys": ["a.example", "é.example", "中.example"], "pair": []}
ROWS = [
    ("a.example", {"k": "a.example", "n": 1.5e-7,
                   "big": 9223372036854775807, "nested": {"x": [1, {"y": None}]}}),
    ("é.example", {"k": "é.example",
                   "s": "quote \" backslash \\ newline \n tab \t emoji \U0001f600"}),
    ("中.example", {"k": "中.example", "neg": -0.0, "tiny": 5e-324}),
]


def test_write_snapshot_bytes_equal_monolithic_dumps(tmp_path, key_replay):
    out = tmp_path / "snap.json"
    key_replay._write_snapshot(out, HEAD, iter(ROWS))
    assert out.read_bytes() == orjson.dumps({**HEAD, "results": dict(ROWS)})


def test_write_snapshot_empty_results_and_missing_dir(tmp_path, key_replay):
    out = tmp_path / "snap.json"
    key_replay._write_snapshot(out, HEAD, iter(()))
    assert out.read_bytes() == orjson.dumps({**HEAD, "results": {}})
    with pytest.raises(FileNotFoundError):
        key_replay._write_snapshot(tmp_path / "nodir" / "snap.json", HEAD,
                                   iter(ROWS))


def test_write_snapshot_failure_keeps_old_file_and_cleans_tmp(tmp_path, key_replay):
    out = tmp_path / "snap.json"
    out.write_bytes(b"OLD")

    def rows():
        yield ROWS[0]
        raise RuntimeError("boom")  # noqa: TRY301

    with pytest.raises(RuntimeError, match="boom"):
        key_replay._write_snapshot(out, HEAD, rows())
    assert out.read_bytes() == b"OLD"
    assert [p.name for p in tmp_path.iterdir() if p.name != "data"] == ["snap.json"]  # 没留 .tmp("data"=每测数据目录夹具所建,card4 U1)


def test_snapshot_is_written_while_replaying_and_named_last(tmp_path, key_replay,
                                                            capsys):
    out = tmp_path / "snap.json"
    seen = []

    def replay(k, *, asof=None, enforce_key_types=False):
        seen.append(k)
        # 边回放边写:回放期间临时文件已在写,目标名要到最后一步才出现
        assert (tmp_path / "snap.json.tmp").exists() and not out.exists()
        return ({"k": k, "asof": asof, "marker": "same"}, None, None)

    rc = key_replay.main(["--snapshot", str(out)], sources=[_FakeSrc("s1")],
                         epochs={"s1": 1},
                         keysets={"s1": {"a.example", "b.example", "c.example"}},
                         replay=replay)
    assert rc == 0
    # 3 个键的库只落 STRIDE 第 0 槽(a.example),其余是补进去的 10 个缺省键
    assert seen == sorted({"a.example"} | set(key_replay.MISSING))
    assert out.exists() and not (tmp_path / "snap.json.tmp").exists()
    assert "lookup wall" in capsys.readouterr().out


def test_failed_replay_leaves_no_target(tmp_path, key_replay):
    out = tmp_path / "snap.json"
    calls = []

    def replay(k, *, asof=None, enforce_key_types=False):
        calls.append(k)
        if len(calls) == 2:
            raise RuntimeError("boom")  # noqa: TRY301 —— 第一个键已经写进 .tmp
        return ({"k": k, "asof": asof, "marker": "same"}, None, None)

    with pytest.raises(RuntimeError, match="boom"):
        key_replay.main(["--snapshot", str(out)], sources=[_FakeSrc("s1")],
                        epochs={"s1": 1},
                        keysets={"s1": {"a.example", "b.example"}},
                        replay=replay)
    assert [p.name for p in tmp_path.iterdir() if p.name != "data"] == []      # .tmp 和目标名都不留("data"=每测数据目录夹具所建,card4 U1)


def test_snapshot_bytes_match_the_format_pinned_here(tmp_path, key_replay):
    """钉住盘上格式本身:头五个成员的顺序、results 按键排序、非 ASCII 原样 UTF-8、
    分隔符不带空格——和旧实现写出来的一样。"""
    out = tmp_path / "snap.json"
    keys = {"é1.example", "中.example"}      # STRIDE 只取第 0 槽 = é1.example
    rc = key_replay.main(["--snapshot", str(out)], sources=[_FakeSrc("s1")],
                         epochs={"s1": 4}, keysets={"s1": keys},
                         replay=_replay_same)
    assert rc == 0
    sample = sorted({"é1.example"} | set(key_replay.MISSING))
    want = {"asof": key_replay.ASOF, "epochs": {"s1": 4}, "keyset_sizes": {"s1": 2},
            "keys": sample, "pair": [],
            "results": {k: _replay_same(k, asof=key_replay.ASOF)[0] for k in sample}}
    data = out.read_bytes()
    assert data == orjson.dumps(want)
    assert data.startswith(
        b'{"asof":1767225600,"epochs":{"s1":4},"keyset_sizes":{"s1":2},"keys":[')
    assert '"é1.example"'.encode() in data and b"\\u00e9" not in data
    assert b", " not in data and data.endswith(b"}}")
