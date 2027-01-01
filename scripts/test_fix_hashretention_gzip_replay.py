"""scripts/fix_hashretention_gzip_replay.py 单测(#2344)。

跑法(worktree,主检出 backend venv 解释器,cwd 任一处):
    cd .worktrees/2344-gzip-sigterm && <venv-python> -m pytest -q \
        scripts/test_fix_hashretention_gzip_replay.py

钉什么:
- 合成毒化(= #2344 现场:GzipFile._write_raw 的 compress 之后、crc/size
  更新之前被 SystemExit 打断,close() 重放挂起缓冲 B)修后与「同输入干净
  写」逐字节一致——修复不引入任何新字节;
- 已干净文件 exit 1、字节不动、不落 .before;
- trailer 的 crc 对不上任何前缀 → exit 2 拒绝;
- 非末尾成员坏 → exit 2 拒绝;
- 截断尾巴(deflate 不自终止/trailer 缺字)→ exit 3(那是
  truncate_partial_tail 的领域,本工具不越界);
- 真实现场 dev/2340-sigterm/bt/failed-r{17,19}/ 修后严格读通过、
  .before 与原字节一致、二次运行 exit 1(现场件缺失则 skip,untracked
  dev 件不入验收)。
"""
import gzip
import hashlib
import struct
import sys
import zlib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import fix_hashretention_gzip_replay as fx  # noqa: E402

FNAME = b"2027-01-01.jsonl"


def _header() -> bytes:
    # 与 RawWriter 同形:mtime=0、FNAME,无 FEXTRA/FCOMMENT/FHCRC
    return b"\x1f\x8b\x08\x08" + struct.pack("<I", 0) + b"\x00\x03" + FNAME + b"\x00"


def _deflate(raw: bytes) -> bytes:
    return fx._deflate(raw)


def _trailer(raw: bytes) -> bytes:
    return struct.pack("<II", zlib.crc32(raw), len(raw) % 2**32)


def _member(content: bytes) -> bytes:
    return _header() + _deflate(content) + _trailer(content)


def _poison(c: bytes, b: bytes) -> bytes:
    """#2344 毒化:deflate 流 = C+B,trailer 只记 C(带完整 trailer)。"""
    full = c + b
    return (_header() + _deflate(full)
            + struct.pack("<II", zlib.crc32(c), len(c) % 2**32))


def _lines(n: int, seed: int = 0) -> bytes:
    return b"".join(f"md5:{seed:02d}{i:030x}\tc2-server\n".encode()
                    for i in range(n))


def test_repair_synthetic_matches_clean_write(tmp_path):
    # 重放性质:B 是挂起缓冲原样重放,必是 C 的尾段(生产病理如此)
    b = _lines(7, seed=1)
    c = _lines(500) + b
    poison = tmp_path / "raw.jsonl.gz"
    poison.write_bytes(_poison(c, b))
    # 毒化件严格读必红(自证打的是这个病理)
    with pytest.raises(gzip.BadGzipFile):
        gzip.decompress(poison.read_bytes())
    code, summary = fx.repair_file(poison)
    assert code == 0
    assert summary["status"] == "repaired"
    # 与同输入干净写逐字节一致
    clean = tmp_path / "clean.jsonl.gz"
    clean.write_bytes(_member(c))
    assert poison.read_bytes() == clean.read_bytes()
    gzip.decompress(poison.read_bytes())  # 严格读通过
    assert Path(summary["before"]).read_bytes() == _poison(c, b)


def test_repair_multi_member_poisoned_tail(tmp_path):
    """OCR-2349-1:前置成员干净 + 末成员毒化(RawWriter 跨轮 "ab" 追加的
    常态)→ 只重建末成员,前置成员字节原样保留,整文件严格读通过。"""
    c1 = _lines(120)
    c2 = _lines(300) + _lines(7, seed=9)
    poison_tail = _member(c1) + _poison(c2, _lines(7, seed=9))
    p = tmp_path / "raw.jsonl.gz"
    p.write_bytes(poison_tail)
    code, summary = fx.repair_file(p)
    assert code == 0 and summary["members"] == 2
    clean = _member(c1) + _member(c2)
    assert p.read_bytes() == clean           # 与干净写逐字节一致
    gzip.decompress(p.read_bytes())          # 整文件严格读(两个成员)


def test_clean_file_nothing_to_do(tmp_path):
    p = tmp_path / "raw.jsonl.gz"
    p.write_bytes(_member(_lines(10)))
    code, summary = fx.repair_file(p)
    assert code == 1
    assert summary["status"] == "already-clean"
    assert not p.with_name(p.name + ".before").exists()
    assert p.read_bytes() == _member(_lines(10))


def test_unmatchable_crc_refuses(tmp_path):
    content = _lines(200)
    good = _member(content)
    bad_trailer = good[:-8] + struct.pack(
        "<II", zlib.crc32(content) ^ 0xFFFFFFFF, len(content))
    p = tmp_path / "raw.jsonl.gz"
    p.write_bytes(bad_trailer)
    # 自证:确实没有任何前缀能配上坏 trailer
    d = zlib.decompressobj(-zlib.MAX_WBITS)
    decoded = d.decompress(bad_trailer[len(_header()):])
    cands = [q for q in range(len(decoded) + 1)
             if zlib.crc32(decoded[:q]) == zlib.crc32(content) ^ 0xFFFFFFFF]
    assert cands == []
    code, summary = fx.repair_file(p)
    assert code == 2
    assert summary["status"] == "refused"
    assert p.read_bytes() == bad_trailer          # 一个字节不动
    assert not p.with_name(p.name + ".before").exists()


def test_non_tail_member_corruption_refuses(tmp_path):
    c1, c2 = _lines(100), _lines(100, seed=2)
    data = _member(c1) + _member(c2)
    # 把第一个成员的 trailer 改坏(毒化在中间,不是 #2344 的末尾重放形)
    head = len(_member(c1))
    broken = bytearray(data)
    broken[head - 8:head] = struct.pack(
        "<II", zlib.crc32(c1) ^ 0xFFFF, len(c1))
    p = tmp_path / "raw.jsonl.gz"
    p.write_bytes(bytes(broken))
    code, summary = fx.repair_file(p)
    assert code == 2
    assert p.read_bytes() == bytes(broken)


def test_truncated_tail_reports_parse_error(tmp_path):
    data = _member(_lines(50))
    p = tmp_path / "raw.jsonl.gz"
    p.write_bytes(data[:-4])           # trailer 缺 4 字节
    code, summary = fx.repair_file(p)
    assert code == 3
    assert summary["status"] == "parse-error"


def test_dry_run_writes_nothing(tmp_path):
    # 重放性质:B 是挂起缓冲原样重放,必是 C 的尾段
    b = _lines(3, seed=3)
    c = _lines(300) + b
    p = tmp_path / "raw.jsonl.gz"
    p.write_bytes(_poison(c, b))
    code, summary = fx.repair_file(p, dry_run=True)
    assert code == 0 and summary["dry_run"] is True
    assert p.read_bytes() == _poison(c, b)
    assert not p.with_name(p.name + ".before").exists()


def test_refuses_derived_files(tmp_path):
    for name in ("raw.jsonl.gz.before", "raw.jsonl.gz.fix-1.tmp"):
        p = tmp_path / name
        p.write_bytes(b"whatever")
        code, _ = fx.repair_file(p)
        assert code == 2


def _evidence_paths():
    # 现场件是主检出的 untracked dev 件:worktree 里跑时回退主检出路径
    roots = [REPO / "dev" / "2340-sigterm" / "bt",
             Path("/home/huxiao/dev/pi-ip-lookup-tool/dev/2340-sigterm/bt")]
    base = next((r for r in roots if r.is_dir()), None)
    return [None if base is None else
            base / f"failed-r{r}" / "test_c10_stop_seed_sigterm_wri0"
            / "hash-retention" / "raw" / "fakekeys" / "2027-01-01.jsonl.gz"
            for r in (17, 19)]


@pytest.mark.parametrize("idx", [0, 1])
def test_real_evidence_repaired_and_strict_readable(tmp_path, idx):
    src = _evidence_paths()[idx]
    if src is None or not src.is_file():
        pytest.skip(f"现场件缺失(untracked dev 件):{src}")
    orig = src.read_bytes()
    work = tmp_path / src.name
    work.write_bytes(orig)
    code, summary = fx.repair_file(work)
    assert code == 0
    assert summary["status"] == "repaired"
    # 修复前必毒化(自证);修复后严格读通过
    with pytest.raises(gzip.BadGzipFile):
        gzip.decompress(orig)
    content = gzip.decompress(work.read_bytes())
    assert len(content) == summary["prefix_bytes"]
    # .before 与原字节逐位一致;二次运行 = 已干净
    assert Path(summary["before"]).read_bytes() == orig
    assert hashlib.sha256(orig).hexdigest() == summary["sha256_before"]
    code2, summary2 = fx.repair_file(work)
    assert code2 == 1 and summary2["status"] == "already-clean"
