"""Key-side same-data replay gate for #1059 (same-publisher dedup).

Snapshot/compare shape follows bench_lookup.py (exit 0 all pass, 1 diff
or data drift, 2 attribution / sample-turnover dominant or argument
error), but walks non-IP keys instead of IPs:

- read-only: never load_db(); key rows come straight from the per-source
  key stores via ipdb._strkeys (ptr + epoch dirs), the data directory is
  never written;
- clock pinned: every key is looked up with lookup_key_with_input(asof=ASOF)
  and the ASOF is stored in the snapshot, so decay cannot move between runs;
- epochs: per keyed-source key-store ptr, compared against the snapshot to
  reject data drift (same contract as bench_lookup._epochs, keyed sources
  only, no hard-coded source names).

Compare judges (2 and 4 must pass; 1 gates epochs; 3 informational;
one printed line each) — all judged per COMMON key only (#1971), and
common keys are classified by their EVIDENCE-COVERAGE sets before judging
(supervisor delegated ruling 2026-12-25, owner may veto; a refinement
of the 2026-12-24 ruling; source:
review-1980 P1-1 + the FACE B readout where 201 common keys lost their
smet_nrd attribute evidence to a day-file rollover):
  1. epochs equal (--allow-epoch-change, #1866 phase a: migration mode lets
     epoch differences through — the store is rewritten so epochs move —
     and prints `epochs changed (allowed)`; sample/replay judges still run,
     and a key store that went empty is still drift in either mode);
  2. common keys whose coverage set is IDENTICAL on both sides and none of
     the covering sources changed epoch must be byte-identical;
  3. informational only (#1971): how many sampled keys actually changed,
     printed as `changed=N expected=M` — NOT a failing judge any more:
     same-code replay of identical data yields changed=0 against M
     expected-paired keys (the old "changed==expected" rule was therefore
     unreachable on self-compare, #1866 R-E2 ③);
  4. common keys whose coverage set is IDENTICAL but where a covering
     source changed epoch are byte-identical AFTER stripping the fields
     allowed to move: per classification group `confidence` /
     `corroborated` / `publishers` / `publisher_total` / `same_publisher`,
     top-level `threat.confidence` / `threat.first_hand_source_count`.
  Coverage set of a result = classifications[*].details[*].source
  ∪ attributes[*].source (attribute sources count as coverage — otherwise
  a lost domain_reg_date attribute is not attributable). Common keys whose
  coverage sets DIFFER are NOT judged but attributed per source
  (`<src>: -N keys lost coverage` / `+N keys gained coverage`, summary
  `attributed=<a> judged=<j>`) ONLY when the data actually moved
  (review-1980-r2 P1-1): a lost-coverage source must have changed epoch
  AND the key must be gone from that source's current key store; a
  gained-coverage source must have changed epoch. When ONE key loses two
  sources' coverage but only one of them qualifies, the key is still
  attributed (its qualifying half did move) and each non-qualifying lost
  source gets its own line `<src>: -N keys lost coverage WITHOUT data
  movement (key attributed via another source)` so the carried-away half
  stays visible (review-1980-r3 Finding 3, supervisor delegated loose
  wording 2026-12-25, owner may veto); Otherwise the reader
  dropped (or cannot read) evidence while the data is unchanged — the
  key is judged normally (judges 2 / 4, red). Attribution is not a
  blanket pass: if attributed keys are the MAJORITY of common keys, the
  compare prints ATTRIBUTION-DOMINANT and exits 2; likewise if
  snapshot-only keys are the MAJORITY of the snapshot sample
  (SAMPLE-TURNOVER-DOMINANT, review-1980-r2 P1-2) — either way such a
  face is not suitable for reader-equivalence validation at all. Red
  keys win: any judge 2 / 4 failure exits 1 even when either dominates.

Verdict (#1971, owner ruling 2026-12-24, refined 2026-12-25): judges 2
and 4 are the failing comparisons, run ONLY over common keys (snapshot
sample ∩ current sample). Snapshot-only keys (only_A) are skipped and
attributed, not replayed — replaying them would be a guaranteed miss and
would re-introduce the key-set-difference-as-drift false alarm the ruling
removed. A key-set difference (only_A / only_B) is reported and
attributed — the two sides' data are from different times, e.g. a day
file rolled over — but is NOT data drift and does not fail the compare
(E-1 readout: smet_nrd only_A=780,133; only a key store going fully
empty is still drift, either mode).

value_diff precision: a common key with identical coverage and no covering-
source epoch change must be byte-identical; with a covering-source epoch
change it is judged equal after stripping the allowed-to-move fields
(#1059's pre-existing contract for paired keys, now applied to the
epoch-moved class). The snapshot stores that side's paired keys as `pair`
for the judge-3 informational denominator (union of snapshot and current
pair; legacy snapshots without the item fall back with one line).

Usage (from repo root, worktree or main):
  backend/.venv/bin/python backend/scripts/key_replay.py --snapshot OUT
  backend/.venv/bin/python backend/scripts/key_replay.py --compare BASE
"""
import argparse
import codecs
import heapq
import itertools
import json
import mmap
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable, Iterator
from pathlib import Path

# sources / details set iteration order varies per process (same contract
# as bench_lookup.py) — pin the hash seed before anything is imported.
if os.environ.get("PYTHONHASHSEED") != "0":
    os.environ["PYTHONHASHSEED"] = "0"
    os.execv(sys.executable, [sys.executable, *sys.argv])

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import orjson

from ipdb import _registry, _strkeys
from ipdb._sources import _lmdb

ASOF = 1767225600          # fixed clock anchor, stored in the snapshot
STRIDE = 200               # every 200th key per source (sorted by name)
MISSING = [f"m1-replay-missing-{i}.example" for i in range(10)]

# Fields allowed to differ on changed keys (judge 4): everything the
# same-publisher dedup is allowed to move. `sources` / `reporter_total` /
# details / CSV columns are evidence — they must never move.
_GROUP_ALLOWED = ("confidence", "corroborated",
                  "publishers", "publisher_total", "same_publisher")
_THREAT_ALLOWED = ("confidence", "first_hand_source_count")


def _keyed_sources() -> list:
    return [s for s in _registry.sources() if getattr(s, "has_keys", False)]


def _publisher_groups() -> tuple[tuple[str, ...], ...]:
    """同发布者组(#1059):实现在前 = keyed_evidence 的旧常量(评估侧
    单一出处,事实包 §5);实现后 = 同一模块读灌好的 publisher 表的
    same_operator_groups()。两条路径内容一致,本脚本在基线头与改后
    头都必须能跑出自比 expected=N。"""
    from ipdb._eval import keyed_evidence as _ke
    fn = getattr(_ke, "same_operator_groups", None)
    return fn() if fn is not None else _ke.SAME_OPERATOR_GROUPS


def _epochs(sources) -> dict:
    return {s.name: _lmdb.read_ptr(_strkeys.keys_base(s)) for s in sources}


# ---- 磁盘键集(#1996)----------------------------------------------------------
# 键集合不进内存:每个源一个「NUL 分隔、LC_ALL=C sort -z -u 排好去重」的文本文件,
# 内存里只留各源条数。采样要的三样(multi / pair / STRIDE 槽位)都能在归并流上算。
# 只在 Linux(容器 / 开发机)跑:依赖 GNU coreutils 的 sort,不降级到内存实现(设计件 §6 #7);mmap 二分本身跨平台。
SORT_BUF = "128M"                           # sort -S:子进程常驻上限(原型实测 RSS 133,704 KB)


def _iter_records(path: Path) -> Iterator[bytes]:
    """逐条产出 NUL 分隔文件里的记录(不含 NUL),1 MB 一块读。"""
    tail = b""
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            *parts, tail = (tail + chunk).split(b"\0")
            yield from parts
    if tail:
        raise ValueError(f"{path.name}: record without NUL terminator")


def _run_counts(stream: Iterator[bytes]) -> Iterator[tuple[bytes, int]]:
    """已归并的记录流按连续相同记录计数(每条流内部已去重,条数 = 含它的流数)。"""
    for rec, run in itertools.groupby(stream):
        yield rec, sum(1 for _ in run)


def _spill_keys(keys: Iterable[str], raw: Path) -> None:
    """把键逐个写成 NUL 分隔的原始文件(之后交给 sort -z -u)。"""
    with open(raw, "wb") as f:
        for key in keys:
            if "\x00" in key:
                # 写侧 _strkeys._iter_rows 早就拒收这种键;这里是不让它悄悄把一条记录劈成两条
                raise ValueError(f"{raw.name}: canonical key contains NUL: {key!r}")
            f.write(key.encode("utf-8") + b"\0")


class _DiskKeys:
    """磁盘上的键集视图。和测试用的 _SetKeys 接口相同,_sample 只写一遍。
    顺序:LC_ALL=C sort 按字节比,UTF-8 的字节序 = 码点序(全部合法单码点穷举 + 200 万条
    随机串核过,设计件 §3.2),所以和 sorted(set[str]) 同序,STRIDE 槽位不变。"""

    def __init__(self, work: Path, sizes: dict[str, int]):
        self._work = work
        self._sizes = sizes
        self._maps: dict[str, mmap.mmap] = {}

    @classmethod
    def build(cls, sources, work: Path) -> "_DiskKeys":
        sizes: dict[str, int] = {}
        for s in sources:
            raw, srt = work / f"{s.name}.raw", work / f"{s.name}.sorted"
            _spill_keys(_strkeys.iter_canonical_keys(_strkeys.keys_base(s)), raw)
            try:
                subprocess.run(
                    ["sort", "-z", "-u", "-S", SORT_BUF, "-T", str(work),
                     "-o", str(srt), str(raw)],
                    # LC_ALL=C:字节序 = UTF-8 码点序(见类注)。环境在调用时现取,
                    # 不在模块级冻成常量——那份快照会把 import 时的 PATH 等变量冻住
                    env={**os.environ, "LC_ALL": "C"}, check=True)
            except FileNotFoundError:
                raise SystemExit(
                    "key_replay: GNU sort (coreutils) not found on PATH — required "
                    "for the on-disk keyset (#1996)") from None
            finally:
                raw.unlink(missing_ok=True)
            sizes[s.name] = sum(1 for _ in _iter_records(srt))
        return cls(work, sizes)

    def _path(self, name: str) -> Path:
        return self._work / f"{name}.sorted"

    def _map(self, name: str) -> mmap.mmap:
        mm = self._maps.get(name)
        if mm is None:
            with open(self._path(name), "rb") as f:
                mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            self._maps[name] = mm
        return mm

    @staticmethod
    def _record(mm: mmap.mmap, pos: int) -> tuple[bytes, int]:
        """(起点 ≤ pos 的那一条记录, 它末尾 NUL 的下标)。文件以 NUL 结尾(建库时数过条数)。"""
        end = mm.find(b"\0", pos)
        return mm[mm.rfind(b"\0", 0, pos) + 1:end], end

    def names(self) -> list[str]:
        return sorted(self._sizes)

    def size(self, name: str) -> int:
        return self._sizes.get(name, 0)

    def keys(self, name: str) -> Iterator[str]:
        return (r.decode("utf-8") for r in _iter_records(self._path(name)))

    def stride(self, name: str) -> Iterator[str]:
        return (k for i, k in enumerate(self.keys(name)) if i % STRIDE == 0)

    def counts(self, names: list[str]) -> Iterator[tuple[str, int]]:
        merged = heapq.merge(*(_iter_records(self._path(n)) for n in names))
        return ((rec.decode("utf-8"), n) for rec, n in _run_counts(merged))

    def contains(self, name: str, key: str) -> bool:
        """排好序的文件上二分。只在纪元变了、要判「键还在不在这个源里」时才被问到
        (自比时 0 次;全量最坏 211,932 次,实测 11 µs 一次)。"""
        if not self._sizes.get(name):
            return False   # 没这个名字,或空库(文件 0 字节,mmap 不了)
        mm, target = self._map(name), key.encode("utf-8")
        lo, hi = 0, len(mm)
        while lo < hi:
            mid = (lo + hi) // 2
            rec, end = self._record(mm, mid)
            if rec >= target:
                hi = mid
            else:
                lo = end + 1
        return lo < len(mm) and self._record(mm, lo)[0] == target

    def close(self) -> None:
        for mm in self._maps.values():
            mm.close()
        self._maps.clear()


class _SetKeys:
    """内存里的键集合(测试经 keysets= 注入的 dict[str, set[str]]),接口同 _DiskKeys。"""

    def __init__(self, sets: dict[str, set[str]]):
        self._sets = sets

    def names(self) -> list[str]:
        return sorted(self._sets)

    def size(self, name: str) -> int:
        return len(self._sets.get(name, ()))

    def keys(self, name: str) -> list[str]:
        return sorted(self._sets[name])

    def stride(self, name: str) -> list[str]:
        return self.keys(name)[::STRIDE]

    def counts(self, names: list[str]) -> Iterator[tuple[str, int]]:
        seen: dict[str, int] = {}
        for n in names:
            for k in self._sets[n]:
                seen[k] = seen.get(k, 0) + 1
        return iter(seen.items())

    def contains(self, name: str, key: str) -> bool:
        return key in self._sets.get(name, ())

    def close(self) -> None:
        pass


def _proc_mb(path: str, field: str):
    """从 /proc 文件里读一个 kB 字段换算成 MB;读不到返回 None(阶段行打 n/a)。"""
    try:
        with open(path) as f:
            for line in f:
                if line.startswith(field):
                    return int(line.split()[1]) / 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


class _StageMeter:
    """末尾一行阶段读数(#1996 R3,2026-12-27 所有者裁「ok按推荐来」):
    mem_ticket 小票只给整进程的峰与总时长,不分阶段;生产第一次快照只有
    一次机会留下「键集 / 采样 / 回放各花多久」的数,事后补要再跑 12–18
    分钟。匿名内存(RssAnon)与可用内存(MemAvailable)在阶段边界取样,
    取样给峰的下界、谷的上界,行里只写量到的本身;sort 子进程峰取
    RUSAGE_CHILDREN 的 ru_maxrss(Linux 专用,取数处判 sys.platform;
    没起过子进程 = n/a);
    测试注入内存键集视图时键集段没跑,时长也是 n/a。行格式照设计件
    §7 的样例,现有输出没有别的代码解析(design §7 R3 事实段核过)。"""

    def __init__(self):
        self.keyset_s = None      # main 在建磁盘键集时填;注入键集时留 None
        self._anon_peak = None
        self._avail_min = None

    def mark(self):
        a = _proc_mb("/proc/self/status", "RssAnon:")
        if a is not None and (self._anon_peak is None or a > self._anon_peak):
            self._anon_peak = a
        v = _proc_mb("/proc/meminfo", "MemAvailable:")
        if v is not None and (self._avail_min is None or v < self._avail_min):
            self._avail_min = v

    def line(self, sample_s, replay_s) -> str:
        def sec(s):
            return "n/a" if s is None else f"{s:.1f}s"

        child_kb = 0
        if sys.platform == "linux":
            try:
                child_kb = resource.getrusage(
                    resource.RUSAGE_CHILDREN).ru_maxrss
            except (OSError, ValueError):
                child_kb = 0
        anon = "n/a" if self._anon_peak is None else f"{self._anon_peak:.0f}"
        avail = "n/a" if self._avail_min is None else f"{self._avail_min:.0f}"
        child = "n/a" if child_kb <= 0 else f"{child_kb / 1024:.0f}"
        return (f"(stages: keyset {sec(self.keyset_s)} sample {sec(sample_s)} "
                f"replay {sec(replay_s)} | python anon (boundary samples) "
                f"{anon} MB | sort child peak {child} MB | mem available "
                f"(boundary samples) {avail} MB)")


def _key_view(sources, keysets):
    """keysets 给了就是内存视图(测试注入);没给就扫库、逐源外排到临时目录。
    返回 (视图, 工作目录或 None——调用方 finally 里删)。"""
    if keysets is not None:
        return _SetKeys(keysets), None
    work = Path(tempfile.mkdtemp(prefix="keyreplay-"))
    try:
        return _DiskKeys.build(sources, work), work
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise


def _key_type(k: str) -> str:
    if k.startswith(("sha256:", "sha1:", "md5:")):
        return "hash"
    if "://" in k:
        return "url"
    return "domain"


def _sample(sources, keysets) -> tuple[list[str], set[str]]:
    """Returns (sorted sample, expected-changed keys).

    Expected-changed = keys named by two or more sources of the same
    publisher (key-store membership, independent of scoring). Everything
    else in the sample is expected-unchanged. `keys` = 键集视图
    (_DiskKeys 生产 / _SetKeys 测试注入):names / size / keys / stride /
    counts / contains(#1996,键集合不进内存)。
    """
    named = {s.name for s in sources}
    pair_keys: set[str] = set()
    for members in _publisher_groups():
        present = [n for n in sorted(members) if n in named]
        if len(present) >= 2:
            # 一条记录出现在组里全部成员的键集里 = 配对键(各流已去重,所以连续段数 == len(present))
            pair_keys |= {k for k, n in keysets.counts(present) if n == len(present)}
    multi = {k for k, n in keysets.counts(keysets.names()) if n >= 2}

    sample: set[str] = pair_keys | multi | set(MISSING)
    for name in keysets.names():
        sample |= set(keysets.stride(name))
    return sorted(sample), pair_keys


def _strip(payload: dict) -> dict:
    """Deep-copy the payload and drop the allowed-to-move fields (judge 4):
    absent new keys and moved confidence/corroborated values must not show
    up as diffs."""
    p = orjson.loads(orjson.dumps(payload))
    cls = p.get("classifications")
    groups = cls.values() if isinstance(cls, dict) else (cls or [])
    for g in groups:
        for f in _GROUP_ALLOWED:
            g.pop(f, None)
    threat = p.get("threat")
    if isinstance(threat, dict):
        for f in _THREAT_ALLOWED:
            threat.pop(f, None)
    return p


class _Framer:
    """只做分帧:在文件上定位下一个 JSON 值的 [start, end);值本身仍交给
    orjson 解析——和旧实现 orjson.loads 整文件是同一个解析器,解析语义不变
    (#1996;原型见设计件 docs/reports/2026-12-26-batch-night/
    design-1996-keyreplay-streaming.md,全量金样本分帧
    4.0 s / VmHWM 101,600 kB,2026-12-26 11:12 实测)。字节按 UTF-8 增量解码成
    str 交给标准库 raw_decode 定界,切出来的片段再编码回 UTF-8 交 orjson,
    往返无损(orjson 写出的就是合法 UTF-8)。"""

    WS = " \t\n\r"

    def __init__(self, path: Path, chunk: int = 1 << 22):
        self._f = open(path, "rb")
        self._dec = codecs.getincrementaldecoder("utf-8")()
        self._buf = ""
        self._pos = 0
        self._eof = False
        self._chunk = chunk
        self._raw = json.JSONDecoder().raw_decode

    def _fill(self) -> bool:
        # 只在真 EOF 时返回 False,且 EOF 路径不压缩缓冲(review-1996-u4
        # P2-6):span() 末尾分支拿到的 start/end 必须还是本次缓冲的下标,
        # 若 _fill 先压缩再撞 EOF,返回的偏移就是压缩前的过期下标。
        if self._eof:
            return False
        data = self._f.read(self._chunk)
        if not data:
            self._eof = True
            text = self._dec.decode(b"", True)
            if text:
                self._buf += text
            return False
        if self._pos > len(self._buf) // 2:
            self._buf = self._buf[self._pos:]
            self._pos = 0
        self._buf += self._dec.decode(data, False)
        return True

    def _ws(self) -> None:
        while True:
            buf, n, p = self._buf, len(self._buf), self._pos
            while p < n and buf[p] in self.WS:
                p += 1
            self._pos = p
            if p < n or self._eof:
                return
            if not self._fill():
                return

    def _next(self) -> str:
        self._ws()
        if self._pos >= len(self._buf):
            raise json.JSONDecodeError("Expecting value", self._buf, self._pos)
        c = self._buf[self._pos]
        self._pos += 1
        return c

    def expect(self, ch: str) -> None:
        c = self._next()
        if c != ch:
            raise json.JSONDecodeError(f"Expecting {ch!r}", self._buf, self._pos - 1)

    def peek(self) -> str | None:
        self._ws()
        return self._buf[self._pos] if self._pos < len(self._buf) else None

    def span(self) -> tuple[int, int]:
        """下一个完整 JSON 值在缓冲里的 [start, end)。数字可能被块边界截断,所以值后面必须已经
        看到一个非空白字符(或已到 EOF)才算数。"""
        self._ws()
        while True:
            start = self._pos
            try:
                _v, end = self._raw(self._buf, start)
            except json.JSONDecodeError:
                if self._fill():
                    continue
                raise
            j = end
            n = len(self._buf)
            while j < n and self._buf[j] in self.WS:
                j += 1
            if (not self._eof and j < n and self._buf[start] in "-0123456789"
                    and self._buf[j] in ".eE+-"):
                # 数字被块边界劈在小数点 / 指数记号 / 指数符号之后:raw_decode 把
                # 前半段当成完整数字(「0.」→ 0),要再读一块;EOF 时照旧交出
                # 前半段,由 end_of_member() 报错,坏文件仍是异常收场(review-pr2 P1)
                if self._fill():
                    continue
            if j < n or self._eof:
                self._pos = end
                return start, end
            if not self._fill():
                self._pos = end
                return start, end

    def key(self) -> str:
        """对象成员的键:span 完立刻切片交 orjson 解析(同一个解析器,不另写字符串解码)。"""
        ks, ke = self.span()
        return orjson.loads(self.text(ks, ke))

    def value(self) -> bytes:
        """成员的值:span 完立刻原样切片(调用方再交 orjson.loads)。"""
        vs, ve = self.span()
        return self.text(vs, ve)

    def text(self, a: int, b: int) -> bytes:
        return self._buf[a:b].encode("utf-8")

    def end_of_member(self) -> str:
        """成员之后只许 ',' 或 '}';读到哪个回哪个,其余报错
        (review-1996-u4 P3:_read_head 与 _iter_results 的相同尾段收拢到
        这里,调用方不再从类外读 _buf / _pos)。"""
        c = self._next()
        if c not in ",}":
            raise json.JSONDecodeError("Expecting ',' delimiter",
                                       self._buf, self._pos - 1)
        return c

    def finish_top(self) -> None:
        """results 之后只能是顶层对象的收尾 + EOF。"""
        self.expect("}")
        self._ws()
        if self._pos != len(self._buf) or not self._eof:
            raise json.JSONDecodeError("Trailing data", self._buf, self._pos)

    def close(self) -> None:
        self._f.close()


def _read_head(fr: _Framer) -> dict:
    """读顶层对象里 results 之前的成员,停下时游标停在 results 的值开头。
    results 必须是最后一个成员(读侧契约;写侧见本文件 _write_snapshot)。
    "results" 字面量现存两处:写侧字节片段 b',"results":{' 与读侧键名比较。
    两者形态不同(字节片段 vs 键字符串),抽同一常量要动写字节路径,
    不换收益;同文件相邻可查(review-1996-pr2-r2 P3 并 master 后改口径)。
    没有 results 成员、或它后面还有成员,都报错。"""
    fr.expect("{")
    if fr.peek() == "}":
        raise ValueError("snapshot has no results member")
    head: dict = {}
    while True:
        key = fr.key()
        fr.expect(":")
        if key == "results":
            return head
        head[key] = orjson.loads(fr.value())
        if fr.end_of_member() == "}":
            raise ValueError("snapshot has no results member")


def _iter_results(fr: _Framer) -> Iterator[tuple[str, object]]:
    """results 对象逐成员 yield (key, value),键和值都由 orjson 解析;读完顺手
    收顶层尾(之后只许 EOF)。"""
    fr.expect("{")
    if fr.peek() == "}":
        fr.expect("}")  # 空对象收尾括号,公开面(expect),不从类外碰 _next
    else:
        while True:
            k = fr.key()
            fr.expect(":")
            yield k, orjson.loads(fr.value())
            if fr.end_of_member() == "}":
                break
    fr.finish_top()


def _write_snapshot(path: Path, head: dict,
                    rows: Iterable[tuple[str, object]]) -> None:
    """快照 = 定长头 + 逐键结果,边回放边写,字节与整块 orjson.dumps 相同
    (#1996;佐证:facts-1996 探针 B、原型 P2 的 sha256、U3 的全量 cmp 门)。
    成员顺序 asof / epochs / keyset_sizes / keys / pair / results 是旧实现
    留下的盘上格式,历次提交未变(本头金样本 sha256=341963c7…3f518 与旧实现输出一致)。分隔符、非 ASCII 的转义、
    浮点表示全由 orjson 一处决定——标准库 json 会把 1.5e-7 写成 1.5e-07、
    NaN 写成 NaN,过不了字节门(2026-12-26 实测)。先写 <path>.tmp,
    写完 os.replace:目标名只在最后一步出现,半截文件不占它
    (os.replace 之前进程被杀则 <path>.tmp 留在盘上;U5 runbook 会写清处置,且落在 production 首跑之前)。"""
    tmp = path.with_name(path.name + ".tmp")
    try:
        with open(tmp, "wb") as fh:
            fh.write(orjson.dumps(head)[:-1] + b',"results":{')
            first = True
            for k, payload in rows:
                if not first:
                    fh.write(b",")
                first = False
                fh.write(orjson.dumps(k) + b":" + orjson.dumps(payload))
            fh.write(b"}}")
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _snapshot(args, sources, epochs, keysets, replay, meter) -> int:
    t0 = time.perf_counter()
    sample, pair = _sample(sources, keysets)
    sample_s = time.perf_counter() - t0
    meter.mark()               # 采样 → 回放的阶段边界(review-2104 F1)
    head = {
        "asof": ASOF,
        "epochs": dict(sorted(epochs.items())),
        "keyset_sizes": {name: keysets.size(name) for name in keysets.names()},
        "keys": sample,
        # 快照当时的配对键(review-1980 P2-3):键集差放行后,某键快照时
        # 配对、现在不再配对,若只看现在的 pair 会落进判据 2 按 raw 比
        # 而假红;compare 用 pair_snapshot | pair_now。旧快照无该项时
        # 退回现状并打一行说明。
        "pair": sorted(pair),
    }
    replay_s = 0.0

    def rows() -> Iterator[tuple[str, object]]:
        nonlocal replay_s
        for k in sample:
            # enforce_key_types=False(#1371):按类型开关只拦用户查询
            # (decisions.md D4/D8),回放量的是数据。
            t0 = time.perf_counter()
            payload, _inp, _groups = replay(
                k, asof=ASOF, enforce_key_types=False)
            replay_s += time.perf_counter() - t0
            yield k, payload

    _write_snapshot(Path(args.snapshot), head, rows())
    # lookup wall 的口径从「整个回放循环」收成「只累加 replay() 调用」:
    # 循环里剩下的只有一次 yield 和文件写,不计入;数值比旧口径略小。
    print(f"snapshot -> {args.snapshot} "
          f"({len(sample)} keys, lookup wall {replay_s:.1f}s)")
    meter.mark()
    print(meter.line(sample_s, replay_s))
    return 0


def _compare(args, sources, epochs, keysets, replay, meter) -> int:
    fr = _Framer(Path(args.compare))
    try:
        return _compare_open(args, sources, epochs, keysets, replay, fr, meter)
    finally:
        fr.close()


def _compare_open(args, sources, epochs, keysets, replay, fr, meter) -> int:
    base = _read_head(fr)
    ok = True
    # 「快照里有键、现在读出 0 个」= 漂移,迁移模式下也判(#1866 a):
    # 格式迁移不改键集合;回滚到旧镜像时旧代码读新库不报错、只是
    # 查不到(ADR 0031「上线与回滚」第 1 点),这条就是照它的量具。
    base_sizes = base.get("keyset_sizes")
    if base_sizes is None:
        print("(snapshot has no keyset_sizes: pre-#1866 snapshot, "
              "empty-key-store check skipped)")
    else:
        empty_now = [name for name, n in base_sizes.items()
                     if n >= 1 and keysets.size(name) == 0]
        if empty_now:
            for name in empty_now:
                print(f"DATA DRIFT: key store empty for {name} "
                      f"(epoch={epochs.get(name)}) — unreadable or "
                      f"rebuilt empty")
            return 1
    if epochs != base["epochs"]:
        if not args.allow_epoch_change:
            print("DATA DRIFT: key-store epochs differ from snapshot; "
                  "re-run --snapshot on the baseline commit")
            return 1
        n = sum(1 for k in set(epochs) | set(base["epochs"])
                if epochs.get(k) != base["epochs"].get(k))
        print(f"1. epochs changed (allowed): {n} keyed source(s) differ")
    else:
        print(f"1. epochs identical: {len(epochs)} keyed source(s)")

    keys: list[str] = base["keys"]
    t0 = time.perf_counter()
    _sample_now, pair = _sample(sources, keysets)
    sample_s = time.perf_counter() - t0
    meter.mark()               # 采样 → 回放的阶段边界(review-2104 F1)
    # #1971(E-1 读数:smet_nrd only_A=780,133、共同键 value_diff=0):
    # 键集差 = 两侧数据时间不同(如日文件滚动),不是读者差异;
    # 只记录并归因,不再判 DATA DRIFT。判据 2 / 4 只对共同键
    # (快照样本 ∩ 现在样本)跑——快照独有键(only_A)若照旧重放,
    # 必得未命中载荷、必假红,键集差「只记录不判」就不成立
    # (review-1980 P1-1)。快照独有键跳过属于少算,符合宁少算。
    snap_set, now_set = set(keys), set(_sample_now)
    only_a = sorted(snap_set - now_set)
    only_b = sorted(now_set - snap_set)
    if only_a or only_b:
        # only_A / only_B 计数行各自只在非零那一侧打(review-1980 P3-1:
        # 零侧提示是噪声);「键集差 = …」提示行两侧任一有差就打一遍
        # (#1998,review-1980 二审 P3-5):两侧都有差也只解释一次,
        # 不随计数行各打一遍。
        if only_a:
            print(f"keyset diff: only_A={len(only_a)} (snapshot-only "
                  f"sampled keys) e.g. {only_a[:5]}")
        if only_b:
            print(f"keyset diff: only_B={len(only_b)} (current-only "
                  f"sampled keys) e.g. {only_b[:5]}")
        print("  键集差 = 两侧数据时间不同,不是读者差异;"
              "判读者等价看共同键 value_diff")
        # 逐源键数差(快照只存了 keyset_sizes):把 smet_nrd 这类
        # 日文件滚动的源点名出来(keyset_diff.py 同款归因)。
        if base_sizes is not None:
            size_diffs = {
                name: (base_sizes.get(name, 0), keysets.size(name))
                for name in sorted(set(base_sizes)
                                   | {n for n in keysets.names()
                                      if keysets.size(n)})
                if base_sizes.get(name, 0) != keysets.size(name)}
            for name, (a, b) in size_diffs.items():
                print(f"  {name}: snapshot={a} current={b} "
                      f"({b - a:+d})")
    only_a_set = set(only_a)
    common = [k for k in keys if k not in only_a_set]
    # 行文写明与末行 judged= 的关系(#1998,review-1980 二审 P3-4):
    # common 含被归因跳过的键,judged = common − attributed,
    # 「common keys judged」原措辞会把两数误读成同义。
    print(f"common keys: {len(common)} "
          f"(snapshot-only skipped: {len(only_a)}; "
          f"judged = common - attributed)")
    # 样本更替护栏(review-1980-r2 P1-2,主会话点头 2026-12-25):
    # 快照样本大部分已成 only_A(回滚负例:E-1 演练实测旧代码读
    # format-2 键库仅千余键)时共同键太少,判力撑不起读者等价
    # 验证 → 打一行并退 2。E-1 面 only_A=18196/211932(≈8.6%)
    # 不触发。
    turnover = len(only_a) * 2 > len(keys)
    if turnover:
        print("SAMPLE-TURNOVER-DOMINANT: snapshot-only keys are the "
              "majority of the snapshot sample — this face is not "
              "suitable for reader-equivalence validation")
    # 快照当时的配对键照收(review-1980 P2-3):判据 3 的 expected
    # 分母用 pair_snapshot ∪ pair_now(键集差放行后某键快照时配对、
    # 现在不再配对,只看现状 pair 会少算)。旧快照无 "pair" 项时退回
    # 现状并打一行说明。配对键只进信息行,不决定判定——判定看下面的
    # 覆盖源三分类。
    if "pair" in base:
        pair_effective = pair | set(base["pair"])
    else:
        pair_effective = pair
        print("(snapshot has no stored pair: pre-fix snapshot, "
              "expected-changed uses current pair only)")
    expected_changed = {k for k in common if k in pair_effective}
    # 纪元变了的源集合(覆盖源三分类的「纪元变化」判据)
    changed_epoch_sources = {
        name for name in set(epochs) | set(base["epochs"])
        if epochs.get(name) != base["epochs"].get(name)}

    def _coverage(p) -> frozenset:
        """覆盖源集合:结果里 classifications[*].details[*].source
        ∪ attributes[*].source(主会话裁 2026-12-25:attributes 源
        算覆盖,否则 smet_nrd 的 domain_reg_date 丢失无法归因;
        review-1980 P1-1 后续读数:FACE B 201 条红全是这个形状)。"""
        if not isinstance(p, dict):
            return frozenset()
        cov: set = set()
        cls = p.get("classifications")
        groups = cls.values() if isinstance(cls, dict) else (cls or [])
        for g in groups:
            for d in g.get("details") or ():
                if isinstance(d, dict) and d.get("source"):
                    cov.add(d["source"])
        for atts in (p.get("attributes") or {}).values():
            if isinstance(atts, list):
                for d in atts:
                    if isinstance(d, dict) and d.get("source"):
                        cov.add(d["source"])
        return frozenset(cov)

    # ---- 回放 + 判定,单遍(#1996)----
    # 旧实现:先把 common 全量回放进 live(211,932 键约 815 MB),再分类、
    # 再判。现在基线文件逐成员读(results 是最后一个成员、按键排序),
    # 回放一个判一个,内存里只留名字和计数。输出全是聚合数,逐字不变;
    # 判据 2 的 first bad 仍按 common 顺序取前 5,判据 4 仍按键排序。
    common_set = set(common)
    del snap_set, now_set, _sample_now
    # 覆盖源三分类(主会话代裁 2026-12-25,Q4 口径的精确化;
    # 出处 review-1980 P1-1 + FACE B 读数 201 条 smet_nrd 丢覆盖;
    # 归因前提收紧见 review-1980-r2 P1-1)——口径和注释同旧实现。
    lost_by: dict[str, int] = {}
    # 混着的键(review-1980-r3 Finding 3,主会话代裁松写法 2026-12-25):
    # 一个键同时丢两个源覆盖、只有一个源满足归因前提时,键照旧归因,
    # 但没满足前提的那个源按源计数另打一行 WITHOUT data movement,
    # 让被带走的那一半读者差异看得见(不改归因判定与两张面读数)。
    lost_unmet_by: dict[str, int] = {}
    gained_by: dict[str, int] = {}
    attributed = 0
    kind: dict[str, str] = {}   # 判过的键 → "raw"(判据 2)/ "stripped"(判据 4);归因的不进
    diff: set[str] = set()      # 判过且字节不同的键
    changed = set()
    replay_s = 0.0
    n_done = 0
    for k, snap_payload in _iter_results(fr):
        if k not in common_set:
            continue
        t0 = time.perf_counter()
        payload, _inp, _g = replay(
            k, asof=base["asof"], enforce_key_types=False)
        replay_s += time.perf_counter() - t0
        n_done += 1
        # 基线值先 loads 再 dumps:和旧实现一样,比的是「解析后重新序列化」
        # 的字节,所以标准库 json 写的旧快照(带空格 / \uXXXX)照样能比。
        raw_snap = orjson.dumps(snap_payload)
        raw_now = orjson.dumps(payload)
        if k in expected_changed and raw_now != raw_snap:
            changed.add(k)
        s_snap = _coverage(snap_payload)
        s_now = _coverage(payload)
        if s_snap != s_now:
            # 归因前提(review-1980-r2 P1-1):覆盖集合不同还要数据
            # 真的动过才算归因——丢覆盖的源必须换过纪元、且该键已
            # 不在它的现键库;新覆盖的源必须换过纪元。否则是读者
            # (或配置)丢了证据,照判(判据 2/4,必红)。
            lost = {src for src in s_snap - s_now
                    if src in changed_epoch_sources
                    and not keysets.contains(src, k)}
            gained = {src for src in s_now - s_snap
                      if src in changed_epoch_sources}
            if lost or gained:
                attributed += 1
                for src in lost:
                    lost_by[src] = lost_by.get(src, 0) + 1
                for src in (s_snap - s_now) - lost:
                    lost_unmet_by[src] = lost_unmet_by.get(src, 0) + 1
                for src in gained:
                    gained_by[src] = gained_by.get(src, 0) + 1
                continue
        if s_now & changed_epoch_sources:
            kind[k] = "stripped"
            if orjson.dumps(_strip(payload)) != orjson.dumps(
                    _strip(snap_payload)):
                diff.add(k)
        else:
            kind[k] = "raw"
            if raw_now != raw_snap:
                diff.add(k)
    if n_done != len(common):
        # 旧实现在这里也是 KeyError(base["results"][k] 取不到)
        raise KeyError(f"snapshot results and keys disagree: "
                       f"{len(common)} common keys, {n_done} replayed")

    if attributed:
        for src in sorted(lost_by):
            print(f"  {src}: -{lost_by[src]} keys lost coverage")
        for src in sorted(lost_unmet_by):
            print(f"  {src}: -{lost_unmet_by[src]} keys lost coverage "
                  f"WITHOUT data movement (key attributed via another "
                  f"source)")
        for src in sorted(gained_by):
            print(f"  {src}: +{gained_by[src]} keys gained coverage")
    judged_n = len(common) - attributed
    print(f"attributed={attributed} judged={judged_n}")
    dominant = common and attributed * 2 > len(common)
    if dominant:
        print("ATTRIBUTION-DOMINANT: attributed keys are the majority "
              "of common keys — this face is not suitable for reader-"
              "equivalence validation")

    judged_raw = [k for k in common if kind.get(k) == "raw"]
    judged_stripped = [k for k in common if kind.get(k) == "stripped"]
    bad2 = [k for k in judged_raw if k in diff]
    if bad2:
        ok = False
    print(f"2. byte-identical (same coverage, epochs stable): "
          f"{len(judged_raw) - len(bad2)}/{len(judged_raw)}"
          + (f" first bad: {bad2[:5]}" if bad2 else ""))

    # #1971:changed==expected 不再判失败(同码重放同数据时
    # changed=0、expected=M,旧判据恒假红);missing-change 照印,
    # 证据字段被错动的键由判据 4 兜住。
    missing = sorted(expected_changed - changed)
    # changed 只在 expected_changed 里数,「意外变化的键」由判据 2 兜住
    # (评审 P2-7:这里曾有一段恒为空的 extra 计算,已删)。
    by_type: dict[str, int] = {}
    for k in sorted(changed):
        by_type[_key_type(k)] = by_type.get(_key_type(k), 0) + 1
    print(f"3. changed={len(changed)} expected={len(expected_changed)} "
          f"by-type={by_type}"
          + (f" missing-change: {missing[:5]}" if missing else "")
          + " (informational, not judged — #1971)")

    bad4 = [k for k in sorted(judged_stripped) if k in diff]
    if bad4:
        ok = False
    print(f"4. stripped byte-identical (same coverage, epochs moved): "
          f"{len(judged_stripped) - len(bad4)}/{len(judged_stripped)}"
          + (f" first bad: {bad4[:5]}" if bad4 else ""))
    # replay wall 的口径从「整个回放循环」收成「只累加 replay() 调用」
    # (与 --snapshot 行一致);循环里多出来的定界和分类不再计入。
    print(f"(replay wall {replay_s:.1f}s, {len(common)} keys, "
          f"epoch_change={'allowed' if args.allow_epoch_change else 'no'})")
    # R3 阶段读数:判完打一行(#1996),漂移早退的路径不留(没走完各阶段,数没意义;
    # review-2104 F3 主会话裁:留到生产首跑后再看)
    meter.mark()
    print(meter.line(sample_s, replay_s))
    # 退码优先级(review-1980-r2 P2-2):红键(读者差异)先报,退 1;
    # 归因 / 样本更替占多数(面不合适)退 2 在后。
    if not ok:
        return 1
    if dominant or turnover:
        return 2
    return 0


def main(argv: list[str] | None = None, *, sources=None, epochs=None,
         keysets=None, replay=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot", metavar="OUT")
    ap.add_argument("--compare", metavar="BASE")
    ap.add_argument("--allow-epoch-change", action="store_true",
                    help="let key-store epoch differences through and still "
                         "replay (#1866 phase a; the deploy gate runs this "
                         "routinely — epoch moves are normal on rebuild). "
                         "Exit codes: 0 pass, 1 diff or data drift, "
                         "2 attribution or sample-turnover dominant (NOT a "
                         "conclusion — the face is unsuitable for reader-"
                         "equivalence validation; or argument error)")
    args = ap.parse_args(argv)

    # Keyword-only seams (default None = production behavior; #557: tests
    # add no private-name patches, so the gate injects fakes here instead):
    sources = sources if sources is not None else _keyed_sources()
    epochs = epochs if epochs is not None else _epochs(sources)
    replay = replay if replay is not None else _registry.lookup_key_with_input
    if not args.snapshot and not args.compare:
        ap.error("one of --snapshot / --compare is required")

    # 键集视图:生产 = 磁盘上的排序文件(#1996);测试 = 注入的 dict。用完就关、临时目录就删。
    # 从这里起 keysets 是视图(_SetKeys / _DiskKeys),不再是测试接缝传进来的 dict
    meter = _StageMeter()
    t0 = time.perf_counter()
    keysets, work = _key_view(sources, keysets)
    if work is not None:
        meter.keyset_s = time.perf_counter() - t0
        meter.mark()
    try:
        if args.snapshot:
            return _snapshot(args, sources, epochs, keysets, replay, meter)
        return _compare(args, sources, epochs, keysets, replay, meter)
    finally:
        keysets.close()
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
