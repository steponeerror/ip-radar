"""scripts/fix_hashretention_gzip_replay.py 单测(#2344)。

跑法(worktree,主检出 backend venv 解释器,cwd 任一处):
    cd .worktrees/2344-gzip-sigterm && <venv-python> -m pytest -q \
        scripts/test_fix_hashretention_gzip_replay.py

钉什么:
- 合成毒化(= #2344 现场:GzipFile._write_raw 的 compress 之后、crc/size
  更新之前被 SystemExit 打断,close() 重放挂起缓冲 B)修后与「同输入干净
  写」逐字节一致——对照件用真 RawWriter(gzip.GzipFile "ab" mtime=0)写,
  不是 _deflate 自己造的(P3-2,review-2349:循环自证连级别改了都测不出);
- 已干净文件 exit 1、字节不动、不落 .before;
- trailer 的 crc 对不上任何前缀 → exit 2 拒绝;
- 非末尾成员坏 → exit 2 拒绝;
- 损坏 deflate(非截断)→ exit 3(P2-1:不许穿出去退 1 冒充「已干净」);
- 截断尾巴(deflate 不自终止/trailer 缺字)→ exit 3(那是
  truncate_partial_tail 的领域,本工具不越界);
- .before 已存在且内容不同 → 另存 .before-<sha256 前 8 位>,旧副本不动(P2-4);
- 输入超内存上限 → exit 2 拒绝(P3-4);
- 真实现场钉死 CHANGELOG 引的四个读数(前缀 196236/228942、重放块
  32706、修后 sha256 前 8 位 ca79bd22/86cfd4db)(P3-3);
- 真实现场 dev/2340-sigterm/bt/failed-r{17,19}/ 修后严格读通过、
  .before 与原字节一致、二次运行 exit 1(现场件缺失则 skip,untracked
  dev 件不入验收)。
"""
import gzip
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import fix_hashretention_gzip_replay as fx  # noqa: E402

# P3-2:对照件走真写侧(RawWriter = 生产 open_member 的 gzip.GzipFile
# "ab" mtime=0 + raw_line 行格式);从 backend 导入,门从 backend/ 跑或
# 直跑都成立
sys.path.insert(0, str(REPO / "backend"))
from ipdb._hashretention._raw import RawWriter, raw_line  # noqa: E402

FNAME = b"2027-01-01.jsonl"
ROUND_S = "2027-01-01T00:00:00Z"
_E = {"classification_type": "c2-server", "verdict": "malicious"}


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


def _raw_rows(n, seed=0) -> bytes:
    """真写侧行格式(canonical JSON + \n),内容与 _lines 同构。"""
    return b"".join(raw_line(f"md5:{seed:02d}{i:030x}", _E, ROUND_S)
                    for i in range(n))


def _real_clean_write(dir_path: Path, content: bytes) -> bytes:
    """真 RawWriter 写一个完整成员,返回文件字节(P3-2 对照件)。"""
    dir_path.mkdir(parents=True, exist_ok=True)
    p = dir_path / "raw.jsonl.gz"    # 与毒化件同名:gzip 头 FNAME 取基名,逐字节才可比
    w = RawWriter(p)
    for ln in content.splitlines(keepends=True):
        row = json.loads(ln)
        w.write(row["k"], row["e"], row["round"])
    w.close()
    return p.read_bytes()


def test_repair_synthetic_matches_clean_write(tmp_path):
    # 重放性质:B 是挂起缓冲原样重放,必是 C 的尾段(生产病理如此)
    b = _raw_rows(7, seed=1)
    c = _raw_rows(500) + b
    clean = _real_clean_write(tmp_path / "clean", c)
    # 毒化件与对照件同基名 → 同 gzip 头(FNAME),整文件才可比
    hdr_len = fx._header_len(clean, 0)
    poison = tmp_path / "poison" / "raw.jsonl.gz"
    poison.parent.mkdir(parents=True)
    poison.write_bytes(clean[:hdr_len] + fx._deflate(c + b)
                       + struct.pack("<II", zlib.crc32(c), len(c) % 2**32))
    # 毒化件严格读必红(自证打的是这个病理)
    with pytest.raises(gzip.BadGzipFile):
        gzip.decompress(poison.read_bytes())
    code, summary = fx.repair_file(poison)
    assert code == 0
    assert summary["status"] == "repaired"
    # 头 + deflate + trailer 逐字节同:重建段的 deflate 来自 fx._deflate,
    # 对照段的 deflate 来自真 gzip.GzipFile——_deflate 参数若改(如级别 6)
    # 这里必红,循环自证被真写侧关死(P3-2)
    got = poison.read_bytes()
    assert got[:hdr_len] == clean[:hdr_len]
    assert got[hdr_len:] == clean[hdr_len:]
    assert got == clean
    gzip.decompress(got)  # 严格读通过
    assert Path(summary["before"]).read_bytes() == clean[:hdr_len] + fx._deflate(c + b) + struct.pack("<II", zlib.crc32(c), len(c) % 2**32)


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


def test_corrupt_deflate_reports_parse_error(tmp_path):
    """P2-1(review-2349):损坏(非截断)deflate → exit 3「解析失败」,
    不许异常穿出去退 1 冒充「本来就干净」;原文件字节不动、不落 .before。"""
    data = _member(_lines(200))
    bad = bytearray(data)
    bad[len(_header()) + 1] ^= 0xFF   # deflate 段翻一字节(zlib.error 路径,已验)
    p = tmp_path / "raw.jsonl.gz"
    p.write_bytes(bytes(bad))
    code, summary = fx.repair_file(p)
    assert code == 3
    assert summary["status"] == "parse-error"
    assert p.read_bytes() == bytes(bad)
    assert not p.with_name(p.name + ".before").exists()


def test_second_repair_keeps_first_before_copy(tmp_path):
    """P2-4(review-2349):.before 已存在且内容不同 = 上一次修复的副本,
    另存 .before-<sha256 前 8 位>,旧副本一个字节不动(证据永不灭失)。"""
    b1, c1 = _lines(3, seed=1), _lines(300) + _lines(3, seed=1)
    b2, c2 = _lines(4, seed=2), _lines(400) + _lines(4, seed=2)
    p = tmp_path / "raw.jsonl.gz"
    poison1 = _poison(c1, b1)
    p.write_bytes(poison1)
    code, s1 = fx.repair_file(p)
    assert code == 0
    first_before = Path(s1["before"])
    assert first_before.name == "raw.jsonl.gz.before"
    assert first_before.read_bytes() == poison1
    # 同一文件再次毒化(不同内容)再修:旧 .before 不许被覆盖
    poison2 = _poison(c2, b2)
    p.write_bytes(poison2)
    code, s2 = fx.repair_file(p)
    assert code == 0
    second_before = Path(s2["before"])
    assert second_before.name == \
        f"raw.jsonl.gz.before-{hashlib.sha256(poison2).hexdigest()[:8]}"
    assert second_before.read_bytes() == poison2
    assert first_before.read_bytes() == poison1     # 旧副本原样
    assert p.read_bytes() == _member(c2)


def test_oversize_input_refuses(tmp_path, monkeypatch):
    """P3-4(review-2349):整文件进内存,超上限直接拒绝退 2,不赌 OOM。"""
    data = _member(_lines(10))
    p = tmp_path / "raw.jsonl.gz"
    p.write_bytes(data)
    monkeypatch.setattr(fx, "_MAX_INPUT_BYTES", 8)
    code, summary = fx.repair_file(p)
    assert code == 2
    assert summary["status"] == "refused"
    assert "cap" in summary["reason"]
    assert p.read_bytes() == data
    assert not p.with_name(p.name + ".before").exists()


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


# 现场读数钉子(P3-3):CHANGELOG 与 work-log 引的四个数,测试里要有
# (一切声明可证伪);r17 → idx 0,r19 → idx 1
_REAL_PINS = {
    0: {"prefix": 196236, "replay": 32706, "repaired_sha8": "ca79bd22"},
    1: {"prefix": 228942, "replay": 32706, "repaired_sha8": "86cfd4db"},
}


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
    # CHANGELOG 引的四个读数逐个钉死(P3-3;原先 sha256(orig)==summary
    # 那条恒真,换成语义钉子)
    pins = _REAL_PINS[idx]
    assert summary["prefix_bytes"] == pins["prefix"]
    assert summary["replay_bytes"] == pins["replay"]
    assert hashlib.sha256(work.read_bytes()).hexdigest()[:8] \
        == pins["repaired_sha8"]
    # .before 与原字节逐位一致;二次运行 = 已干净
    assert Path(summary["before"]).read_bytes() == orig
    code2, summary2 = fx.repair_file(work)
    assert code2 == 1 and summary2["status"] == "already-clean"
