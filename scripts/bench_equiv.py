#!/usr/bin/env python3
"""固定样本逐字节一致门(#2196,父票 #2195「提速 100 倍」)。

同一批固定种子样本在改动前后的库上各 dump 一次,规范化后逐行比:
一致 = 改动没碰查询语义;不一致 = 逐键报到字段路径。查询路径与生产
相同:IP 走 `_registry.lookup(ip, allowed_sources, asof=asof).to_dict()`(批池
worker `_dedup_lookup` 的同一调用,加 asof 时钟锚;键走 `_stream.py`
键行执行器的 `lookup_key_with_input(key, asof=asof,
enforce_key_types=False)[0]` ——不许重写逻辑。

确定性口径(#2196 评审 P1-1):dump 用 `--asof <epoch 秒>` 锚住时钟,
asof 写进末行摘要;摘要同时记各源纪元指纹(epochs + md5)与
PYTHONHASHSEED;compare 发现 asof / 纪元 / 种子 / PYTHONHASHSEED 不同
退 2,(type, key) 序列不同也退 2。例外:哈希键的留档 now_ts 仍走
墙钟(_registry.lookup_key_with_input 的 H3 取留档路径不接 asof),
两份 dump 要在同一秒级窗口内跑,或容忍哈希键行的 now_ts 差异——
这是现存运行时行为,不在本脚本里改。

同类工具对照(任务书「现成实现」):backend/scripts/bench_lookup.py
用 `lookup(ip, asof=generated_at)` 锚时钟;backend/scripts/
scan_equiv_check.py 要求同一个 asof、同一个 PYTHONHASHSEED 分两步跑。
本脚本不复用它们:bench_lookup 只打 IP 不打键、scan_equiv_check 绑
扫描器快照格式;这里要固定种子样本 + IP/键混合 dump 的逐字节比对,
故另写,但确定性口径与两老同类一致。

规范化:json.dumps(sort_keys=True, ensure_ascii=False,
separators=(",", ":")),浮点走 repr(默认),按 (type, key) 排序;
末行摘要 {schema, kind, n, sha256, per_type, seed, git_head, asof,
epochs, epochs_md5, pythonhashseed};#2230 起多三个字段:`keys_n` =
请求的命中键样本上限(缺省 = n × 10%,实际数看 per_type),
`miss_keys` = 掺入的未收录键实际
总数(缺省 0;.invalid 保留顶级域,库里肯定没有),`only` = 样本面
("all" / "ip" / "keys")。

用法:
  python3 bench_equiv.py dump --data <数据目录> --n 100000 --seed 2196 \
      --asof 1798000000 --out a.jsonl
  python3 bench_equiv.py compare a.jsonl b.jsonl

哈希三层两臂比对(#2278,父票「1000 源扩容」,设计稿 D5/D6):键表
原型(H1,scripts/proto_keytable.py)与今天查询路径的等价门。样本三层:
① 留档统计表每第 40 个不同摘要、② 「留档有、现役键库没有」全量、
③ 库里肯定没有的规范哈希;两臂 = 留档开关关 / 开各查一遍,规范化后
逐键比字段路径。另带变异(删留档边车一条 → 差异恰好 1)与去源对比
(带 / 不带留档建的两张表,keys.bin 摘要集合差恰等于层 ②)。

量具就位,真跑等接缝(review-2281-r1 P1-1):真代码上 `_load_registry`
返回的是 `ipdb._registry` 模块(单例 `default` 的模块级转发),同进程
两次加载是同一个对象、分不了两臂;`hashret-equiv` 遇两臂同一对象
退 2。真跑读数等接缝票(T25 / T27)定两臂翻法(独立实例 / 子进程各
dump / 每查读开关)后在 B 步补。
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import random
import subprocess
import sys
from pathlib import Path

import numpy as np

_SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPTS))
_BACKEND = _SCRIPTS.parent / "backend"
sys.path.insert(0, str(_BACKEND))

import bench_query_speed as bqs  # noqa: E402  (复用抽样与 _is_public_v4)

SCHEMA = "bench-equiv-v1"

# 固定配比(任务书 #2196 第 4 步):v4 70% / v6 10% / 命中 10% / 键 10%
_PROPORTIONS = {"ipv4_random": 0.7, "ipv6_random": 0.1, "ip_hit": 0.1,
                "keys": 0.1}


def sample_random_v6(rng: random.Random, n: int) -> list[str]:
    """2000::/3 内随机公网 IPv6(全球单播;回环/链路本地不在段内,
    无需再滤)。"""
    out = []
    seen: set[str] = set()
    while len(out) < n:
        bits = rng.getrandbits(128)
        bits = (bits & ((1 << 125) - 1)) | (0b001 << 125)  # 首 3 位 = 001
        ip = str(ipaddress.IPv6Address(bits))
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def _canonical(obj) -> str:
    """规范化一行(#2196):键排序、无空白分隔、ensure_ascii=False;
    浮点走 repr(json.dumps 默认)。变异自检:去掉 sort_keys 测试必红。"""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def _sorted_records(records: list[dict]) -> list[dict]:
    return sorted(records, key=lambda r: (r["type"], r["key"]))


def _sha256_of_lines(lines: list[str]) -> str:
    return hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()


def _diff_paths(a, b, prefix: str = "$"):
    """递归找两个规范化对象的字段路径差异;路径 + 两边值。"""
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            yield from _diff_paths(a.get(k), b.get(k), f"{prefix}.{k}")
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            yield f"{prefix}: 列表长度 {len(a)} != {len(b)}"
        else:
            for i, (x, y) in enumerate(zip(a, b)):
                yield from _diff_paths(x, y, f"{prefix}[{i}]")
    elif a != b:
        yield f"{prefix}: {a!r} != {b!r}"


def _git_head() -> str | None:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=_BACKEND,
                              capture_output=True, text=True,
                              timeout=10).stdout.strip() or None
    except Exception:
        return None


def _epochs_fingerprint(registry) -> tuple[dict, str]:
    """各源 LMDB 纪元指纹(P1-1;R2-4/OCR-2197-1:双属性 _lmdb_base /
    _lmdb6_base 都取,同 bench_query_speed._active_data_mdb_paths 的取
    法,键写「源名:族」——只读 v4 会漏 v6 源的重建)。注意与
    bench_query_speed._data_section 不再同取法:_data_section 的
    epochs_md5 只读 v4 是 #2153 起的存量,不在本票改。这里不需要
    marker(那是「跑期间无写入」检查,dump 不做)。"""
    from ipdb._sources._lmdb import read_ptr
    epochs = {}
    for s in sorted(registry.enabled_sources(), key=lambda s: s.name):
        for fam, attr in (("v4", "_lmdb_base"), ("v6", "_lmdb6_base")):
            base = getattr(s, attr, None)
            epochs[f"{s.name}:{fam}"] = read_ptr(base) if base is not None else None
    md5 = hashlib.md5(json.dumps(epochs, sort_keys=True).encode()).hexdigest()
    return epochs, md5


def _load_registry(data_dir: Path):
    # 写法照 scripts/diag_cold_faults.py 的 _load_registry(#2230):
    # 设数据目录 → import → load_db,返回注册表。纯搬家,行为不变。
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    from ipdb import _registry as registry

    registry.load_db()
    return registry


def gen_miss_keys(rng: random.Random, n: int, key_type: str) -> list[str]:
    """n 个库里肯定没有、且是规范写法的键(#2230;.invalid 是保留顶级
    域,任何库都不会收)。逐个过 recognize 断言:规范写法一眼能认、型
    对得上,写错立刻炸而不是混进样本。"""
    from ipdb import _keys
    out: list[str] = []
    while len(out) < n:
        h = f"{rng.getrandbits(64):016x}"
        if key_type == "domain":
            k = f"{h}.invalid"
        elif key_type == "url":
            h2 = f"{rng.getrandbits(64):016x}"
            k = f"http://{h}.invalid/{h2}.html"
        elif key_type == "hash":
            h256 = f"{rng.getrandbits(256):064x}"
            k = f"sha256:{h256}"
        else:
            raise ValueError(f"未知键型 {key_type}")
        got = _keys.recognize(k)
        assert got is not None and got.type == key_type and got.value == k, k
        out.append(k)
    return out


def cmd_dump(data: Path, n: int, seed: int, out: Path,
             asof: float | None = None, keys_n: int | None = None,
             miss_keys: int = 0, only: str = "all") -> int:
    registry = _load_registry(data)
    rng = random.Random(seed)

    # 取数顺序缺省不变(#2230):v4 → v6 → 命中 IP → 键;--only keys
    # 时三类 IP 都是 0,--only ip 时完全不调 sample_key_type;未收录键
    # 放在键抽样之后,且只在 --miss-keys > 0 时取数。
    if only == "keys":
        n_v4 = n_v6 = n_hit = 0
    else:
        n_v4 = int(n * _PROPORTIONS["ipv4_random"])
        n_v6 = int(n * _PROPORTIONS["ipv6_random"])
        n_hit = int(n * _PROPORTIONS["ip_hit"])
    if keys_n is None:
        keys_n = int(n * _PROPORTIONS["keys"])
    per_type: dict[str, int] = {}

    records: list[dict] = []

    v4 = bqs.sample_random_ips(rng, n_v4)
    per_type["ipv4_random"] = len(v4)
    records += [{"type": "ipv4_random", "key": ip} for ip in v4]

    v6 = sample_random_v6(rng, n_v6)
    per_type["ipv6_random"] = len(v6)
    records += [{"type": "ipv6_random", "key": ip} for ip in v6]

    hit_ips, _sources, _fallback = (
        bqs.sample_hit_ips(registry, rng, total=n_hit) if n_hit
        else ([], [], False))  # total=0 仍会全库游标白扫(#2230)
    per_type["ip_hit"] = len(hit_ips)
    records += [{"type": "ip_hit", "key": ip} for ip in hit_ips]

    if only == "ip":
        for t in ("domain", "url", "hash"):
            per_type[t] = 0
    else:
        # 键:域名/网址/哈希按 sample_key_type 的取法(等距游标、扫键库),
        # 某种键没数据就记 0 并写明原因
        key_type = bqs.sample_key_type(registry, [], [], rng,
                                       per_type=max(1, keys_n // 3))
        for t in ("domain", "url", "hash"):
            raw = key_type.get(t)
            if raw is None:
                per_type[t] = 0
                reason = key_type.get(f"{t}_reason", "")
                print(f"equiv: 键型 {t} 没数据,记 0({reason})")
                continue
            keys = raw["keys"]
            per_type[t] = len(keys)
            records += [{"type": t, "key": k} for k in keys]
        if only == "keys" and all(per_type[t] == 0
                                  for t in ("domain", "url", "hash")):
            # --only keys 却一份键样本都没拿到:宁可红,不要一份
            # 「键侧没验到」的绿(#2230)
            print("equiv: --only keys 但三型键样本都是 0,退 2")
            return 2

    if miss_keys > 0 and only != "ip":  # only ip 不掺键(#2230)
        if miss_keys < 3:
            # 三型各 miss_keys // 3,1 或 2 时为 0,不掺任何未收录键(#2230);
            # 摘要与退码不动,只提一句免得看着像漏做
            print(f"equiv: --miss-keys {miss_keys} 三型各 "
                  f"{miss_keys // 3} = 0,不会掺任何未收录键",
                  file=sys.stderr)
        for t in ("domain", "url", "hash"):
            mk = gen_miss_keys(rng, miss_keys // 3, t)
            per_type[t] = per_type.get(t, 0) + len(mk)
            records += [{"type": t, "key": k} for k in mk]

    records = _sorted_records(records)
    lines = []
    for rec in records:
        if rec["type"] in ("domain", "url", "hash"):
            # 键走 _stream 键行执行器的同一函数(#2196;不许重写逻辑);
            # asof 锚时钟(P1-1),注意哈希键留档 now_ts 仍走墙钟(见模块头)
            result = registry.lookup_key_with_input(
                rec["key"], asof=asof, enforce_key_types=False)[0]
        else:
            # IP 走批池 worker _dedup_lookup 的同一调用
            result = registry.lookup(rec["key"], None,
                                     asof=asof).to_dict()
        lines.append(_canonical({"type": rec["type"], "key": rec["key"],
                                 "result": result}))
    epochs, epochs_md5 = _epochs_fingerprint(registry)
    summary = {"schema": SCHEMA, "kind": "equiv-dump-summary",
               "n": len(records), "sha256": _sha256_of_lines(lines),
               "per_type": per_type, "seed": seed,
               "git_head": _git_head(), "asof": asof,
               "epochs": epochs, "epochs_md5": epochs_md5,
               "pythonhashseed": os.environ.get("PYTHONHASHSEED"),
               "keys_n": keys_n if only != "ip" else 0,
               "miss_keys": 3 * (miss_keys // 3) if only != "ip" else 0,
               "only": only}
    out.write_text("\n".join(lines + [_canonical(summary)]) + "\n")
    print(f"equiv dump: {len(records)} 样本 → {out}")
    print(f"per_type: {per_type}")
    print(f"sha256: {summary['sha256']}")
    return 0


def cmd_compare(a_path: Path, b_path: Path) -> int:
    a_lines = a_path.read_text().splitlines()
    b_lines = b_path.read_text().splitlines()
    if not a_lines or not b_lines:
        print("空文件,没法比", file=sys.stderr)
        return 2
    a_sum = json.loads(a_lines[-1])
    b_sum = json.loads(b_lines[-1])
    a_rec, b_rec = a_lines[:-1], b_lines[:-1]
    # 环境锚不同 → 退 2(P1-1):asof / 种子 / 纪元指纹 / PYTHONHASHSEED
    # 任一不同,两份 dump 根本不在同一条件下,字节差没有语义。
    for field in ("asof", "seed", "epochs_md5", "pythonhashseed"):
        if a_sum.get(field) != b_sum.get(field):
            print(f"{field} 不同:{a_sum.get(field)!r} != "
                  f"{b_sum.get(field)!r};两份 dump 必须同一 --asof "
                  "--seed、同一数据纪元、同一 PYTHONHASHSEED",
                  file=sys.stderr)
            return 2
    # 双 None 不是「同条件」,是「都没钉」(R2-5/OCR-2197-3):asof 双缺
    # 省 = 两边都走墙钟,墙钟衰减差会被报成不一致,退 2 提示带 --asof;
    # PYTHONHASHSEED 双缺省只打警告不拦(键序不确定只影响键行规范化,
    # 实测两份都缺省时 IP 行仍可比)。
    if a_sum.get("asof") is None and b_sum.get("asof") is None:
        print("两份 dump 都没钉 asof(墙钟):两份都要带同一个 "
              "--asof <epoch 秒> 再比,否则墙钟衰减差会被报成不一致",
              file=sys.stderr)
        return 2
    if (a_sum.get("pythonhashseed") is None
            and b_sum.get("pythonhashseed") is None):
        print("警告:两份 dump 都没设 PYTHONHASHSEED,键序可能不确定;"
              "重跑时统一 export PYTHONHASHSEED=0", file=sys.stderr)
    # (type, key) 序列检查先于长度检查:序列不同 = 样本集合不同,
    # 按型计数与长度报告都失去意义 → 退 2(P1-1)。两侧长度可不同,
    # 共同前缀一致时继续走到按型计数,尾部未配对记录单独报。
    for i, (la, lb) in enumerate(zip(a_rec, b_rec)):
        ja, jb = json.loads(la), json.loads(lb)
        if (ja["type"], ja["key"]) != (jb["type"], jb["key"]):
            print(f"第 {i} 行样本不同:{ja['type']} {ja['key']} != "
                  f"{jb['type']} {jb['key']};两份 dump 的样本序列不一致",
                  file=sys.stderr)
            return 2
    diffs = []
    for i, (la, lb) in enumerate(zip(a_rec, b_rec)):
        if la == lb:
            continue
        ja, jb = json.loads(la), json.loads(lb)
        paths = list(_diff_paths(ja, jb)) or ["整行不同"]
        for p in paths[:3]:
            diffs.append(f"[{i}] {ja['type']} {ja['key']} → {p}")
        if len(diffs) >= 20:
            break
    # 键样本为 0 的警告(#2230)与按型计数(#2230)共用的常量与函数
    _KEY_TYPES = ("domain", "url", "hash")
    _ALL_TYPES = ("ipv4_random", "ipv6_random", "ip_hit") + _KEY_TYPES
    def _key_record_count(lines: list[str]) -> int:
        return sum(1 for l in lines
                   if json.loads(l)["type"] in _KEY_TYPES)
    # 按样本型的差异计数:全量数一遍,不受「前 20 条」限制,一眼看出
    # 差在 IP 侧还是键侧哪一型;放在「样本数不同」退 1 之前(评审
    # #2239 r1 P3:长度不同是最典型的「差在键侧哪一型」场景),尾部
    # 未配对记录按型计入
    by_type = {t: 0 for t in _ALL_TYPES}
    for i in range(max(len(a_rec), len(b_rec))):
        la = a_rec[i] if i < len(a_rec) else None
        lb = b_rec[i] if i < len(b_rec) else None
        if la is None or lb is None:
            by_type[json.loads(la or lb)["type"]] += 1
        elif la != lb:
            by_type[json.loads(la)["type"]] += 1
    if any(by_type.values()):
        print("equiv compare: diffs_by_type "
              + " ".join(f"{t}={by_type[t]}" for t in _ALL_TYPES))
    if len(a_rec) != len(b_rec):
        print(f"样本数不同:{len(a_rec)} vs {len(b_rec)}(n 变了或"
              f"键库缺数据;两份 dump 必须同一 --n --seed)")
        return 1
    # 键样本为 0 的警告(#2230):仅新格式(摘要带 only)且 only 不是
    # ip、两份的键记录数都是 0 才打;老格式快照行为一字不变。退码不变。
    if ("only" in a_sum and "only" in b_sum
            and a_sum.get("only") != "ip" and b_sum.get("only") != "ip"
            and _key_record_count(a_rec) == 0
            and _key_record_count(b_rec) == 0):
        print("警告:两份 dump 的键样本都是 0,键侧没有被验到",
              file=sys.stderr)
    if diffs:
        print(f"不一致:{len(diffs)}+ 条差异(前 20)")
        for d in diffs[:20]:
            print(d)
        if a_sum.get("sha256") != b_sum.get("sha256"):
            print(f"sha256: {a_sum.get('sha256')} != {b_sum.get('sha256')}")
        return 1
    print(f"一致:sha256 {a_sum.get('sha256')}(n={a_sum.get('n')})")
    return 0


# ── 哈希三层两臂比对(#2278,设计稿 D5 / D6)──────────────────────

# 键表读侧开关(设计稿 §13 排在 T25 / T27 的接缝票):master 今天没有
# 这个环境变量、Registry 也不读它;量具按「开关在加载时读一次」
# 的假说先写,两臂各加载一次注册表(§4.2);接缝票若定为每查读,这里
# 改成查中翻环境变量,行为契约(退码 / 尾行)不变。
_KEYTABLE_ENV = "IP_RADAR_KEYTABLE"
# 每第 40 个不同摘要抽 1 个(dev/facts-hashret-keytable/probe_server.py
# 的 SAMPLE_EVERY 同法,目标 ~10 万层 ① 样本)
_HASHRET_SAMPLE_EVERY = 40


def _retention_digest_u64(canonical: str) -> int:
    """规范哈希写法 → 留档边车同一摘要空间的 u64(H1 #2261:
    ``_strkeys._digest`` 前 8 字节大端)。"""
    from ipdb import _strkeys
    return int.from_bytes(_strkeys._digest(canonical)[:8], "big")


def _in_sorted(arr: np.ndarray, v: int) -> bool:
    i = int(np.searchsorted(arr, v))
    return i < len(arr) and int(arr[i]) == v


def _scan_retention_canonicals(retention_root: Path):
    """只读扫留档统计表,逐个不同摘要产出 ``(规范写法, u64)``。打开与
    解码同 proto_keytable.ensure_retention_sidecar 的扫描段(命名 stats
    表,NotFoundError 回落主库;只读 lock=False,不碰读者登记);去重按
    键去尾 2 字节源号(probe_server 的 prev_prefix 同法,LMDB 键序保证
    同前缀相邻);u64 走 _retention_digest_u64。测试打这条缝换假扫描。"""
    import lmdb
    from ipdb import _keys
    from ipdb._hashretention import _layout as _ret_layout
    from ipdb._sources import _lmdb
    base = Path(retention_root) / "index.lmdb"
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        raise RuntimeError(
            f"{retention_root}: 留档根没有 index.lmdb 现役指针")
    env = lmdb.open(str(_lmdb.env_dir(base, epoch)), subdir=True,
                    max_dbs=2, readonly=True, lock=False, readahead=False)
    try:
        with env.begin() as txn:
            try:
                sdb = env.open_db(b"stats", txn=txn, create=False)
            except lmdb.NotFoundError:
                sdb = None
            prev = None
            for key, _ in txn.cursor(db=sdb):
                prefix = key[:-2]
                if prefix == prev:
                    continue
                prev = prefix
                canonical = _keys.normalize_hash(
                    _ret_layout.decode_hash_key(key)[0])
                if canonical is None:
                    raise ValueError(
                        f"hashret-samples: key bytes not a canonical "
                        f"hash: {key!r}")
                yield canonical, _retention_digest_u64(canonical)
    finally:
        env.close()


def _file_sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def cmd_hashret_samples(retention_root: Path, sidecar_dir: Path, table: Path,
                        n_l1: int, n_l3: int, seed: int, out: Path,
                        summary_out: Path) -> int:
    """样本层(#2278 §4.2 第 1 条):层 ② = 留档小文件全部 u64 − 现役
    键库边车并集(任何现役源含有的摘要都不算「留档独有」,与 H1 归并
    的孤儿判定同口径);层 ① = 扫统计表每第 40 个不同摘要(与层 ② 不
    重叠,抽到层 ② 集合里的只归层 ②);层 ③ = gen_miss_keys 的规范
    哈希。样本文件从此只读,后面读样本的两步(hashret-equiv /
    hashret-desource)都校验 sha256。"""
    import proto_keytable as pkt
    retention_root, sidecar_dir, table = (Path(retention_root),
                                          Path(sidecar_dir), Path(table))
    # 留档小文件:按文件名找,只认恰好一份(H1 只删严格同名旧纪元,
    # 目录里多份 = 边车目录不对,宁可红;头锚新鲜度是 build 的事,
    # 样本层只读摘要集合,不做锚比对)
    ret_files = sorted(sidecar_dir.glob("hash-retention.*.retidx.u64"))
    if len(ret_files) != 1:
        print(f"hashret-samples: {sidecar_dir} 里留档小文件应有恰好一份,"
              f"实有 {len(ret_files)}", file=sys.stderr)
        return 2
    ret_arr = pkt.load_sidecar(ret_files[0])
    active_files = sorted((table / "negidx").glob(
        "*.strkeys.lmdb.negidx.*.u64"))
    if not active_files:
        print(f"hashret-samples: {table / 'negidx'} 里没有现役键库边车",
              file=sys.stderr)
        return 2
    # 现役键库边车 40 字节头(#2284),按类型选头长(#2309)
    active = np.unique(np.concatenate(
        [pkt.load_sidecar(p, pkt._sidecar_header_len(p))
         for p in active_files]))
    l2_digests = np.setdiff1d(ret_arr, active)
    l2_set = {int(x) for x in l2_digests}
    rows: list[dict] = []
    l1_rows = 0
    l2_seen: set[int] = set()
    idx = 0
    t0 = os.times()
    try:
        for canonical, u64 in _scan_retention_canonicals(retention_root):
            idx += 1
            if u64 in l2_set:
                rows.append({"layer": 2, "key": canonical, "digest": u64})
                l2_seen.add(u64)
            elif (idx % _HASHRET_SAMPLE_EVERY == 0 and l1_rows < n_l1):
                rows.append({"layer": 1, "key": canonical, "digest": u64})
                l1_rows += 1
    except (RuntimeError, ValueError) as e:
        # 留档根没有 index.lmdb 现役指针 / 键字节不是规范哈希:与其它
        # 前置不对同档退 2,不裸 traceback(review-2281-r1 P3-3)
        print(f"hashret-samples: 留档扫描前置不对,{e},退 2",
              file=sys.stderr)
        return 2
    # 层 ② 集合里有、统计表扫描没见到的:边车与统计表不同纪元,样本
    # 会静默缺一块 → 退 2 不落盘(宁少算,勿多算)
    if l2_seen != l2_set:
        print(f"hashret-samples: 层 ② 有 {len(l2_set - l2_seen)} 条统计表"
              "扫描没见到(边车与统计表可能不同纪元),退 2",
              file=sys.stderr)
        return 2
    if not l2_seen:
        print("hashret-samples: 层 ② 为 0(镜像或边车目录不对),退 2",
              file=sys.stderr)
        return 2
    for k in gen_miss_keys(random.Random(seed), n_l3, "hash"):
        u64 = _retention_digest_u64(k)
        # 层 ③ 的定义就是两边都没有:违反 = 随机撞上真实摘要,样本废
        assert not _in_sorted(ret_arr, u64) and not _in_sorted(active, u64), k
        rows.append({"layer": 3, "key": k, "digest": u64})
    rows.sort(key=lambda r: (r["layer"], r["key"]))
    out.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True)
                  for r in rows) + "\n")
    per_layer = {l: sum(1 for r in rows if r["layer"] == l)
                 for l in (1, 2, 3)}
    if per_layer[1] < n_l1:
        # 层 ① 静默变短 = 留档里非层 ② 的摘要不够抽:警告不退,实际数
        # 与请求数都进 summary 让调用方看见(review-2281-r1 P3-1)
        print(f"警告:hashret-samples 层 ① 只抽到 {per_layer[1]} 条"
              f"(请求 {n_l1})", file=sys.stderr)
    summary = {
        "schema": SCHEMA, "kind": "hashret-samples-summary",
        "per_layer": per_layer, "n_l1": n_l1,
        "sha256": _file_sha256(out), "git_head": _git_head(), "seed": seed,
        "inputs": {p.name: _file_sha256(p)
                   for p in [ret_files[0], *active_files]},
        "scan_cpu_seconds": round(os.times().user - t0.user, 3),
    }
    summary_out.write_text(json.dumps(summary, ensure_ascii=False,
                                      sort_keys=True, indent=2) + "\n")
    print(f"bench-equiv: hashret-samples l1={per_layer[1]} "
          f"l2={per_layer[2]} l3={per_layer[3]} "
          f"sha256={summary['sha256'][:12]}")
    return 0


class _OpenCounter:
    """留档开库计数仪表(#2278 §4.2 第 2 条):Registry 在
    lookup_key_with_input 里惰性 ``from . import _hashretention`` 后按
    属性取 lookup_all,包模块属性即可计数——这是仪表不是替身。
    pause 供 over_5y 毛刺重跑用,重跑的开库不进读数。"""

    def __init__(self):
        self.opens = {"old": [0, 0, 0, 0], "new": [0, 0, 0, 0]}
        self.arm = "old"
        self.layer = 1
        self.pause = False

    def wrap(self, orig):
        counter = self

        def counted(root, key, *a, **k):
            if not counter.pause:
                counter.opens[counter.arm][counter.layer] += 1
            return orig(root, key, *a, **k)

        return counted


def cmd_hashret_equiv(data: Path, samples: Path, samples_summary: Path,
                      table: Path, arm: str = "old-vs-new",
                      only_layer: int | None = None, limit: int | None = None,
                      ledger_out: Path | None = None) -> int:
    """两臂逐键比对(#2278 §4.2 第 2 条):旧臂(开关关)与新臂(开,
    表目录经 IP_RADAR_KEYTABLE 环境变量)各加载一次注册表,逐键
    lookup_key_with_input(...)[0] 规范化比对。退码:0 全同;1 有差异
    (over_5y 毛刺条数非 0 同样退 1,裁决 R4 甲);2 前置不对(样本
    sha 不符 / covered=false / 两臂纪元不同 / 两臂同一注册表对象 /
    样本空)。注意:真代码上两臂是同一个 `_registry` 单例,本命令会
    退 2;量具真跑等接缝票 T25 / T27 定两臂翻法(见模块 docstring)。"""
    data, samples, samples_summary, table = (Path(data), Path(samples),
                                             Path(samples_summary),
                                             Path(table))
    raw = samples.read_text()
    summary = json.loads(samples_summary.read_text())
    if summary.get("sha256") != _file_sha256(samples):
        print("hashret-equiv: 样本文件 sha256 与摘要不符", file=sys.stderr)
        return 2
    rows = [json.loads(l) for l in raw.splitlines() if l.strip()]
    if only_layer is not None:
        rows = [r for r in rows if r["layer"] == only_layer]
    if limit is not None:
        rows = rows[:limit]
    if not rows:
        print("hashret-equiv: 过滤后样本为 0,没验到任何键,退 2",
              file=sys.stderr)
        return 2
    if arm != "old-vs-old":
        meta = json.loads((table / "meta.json").read_text())
        if not meta.get("retention", {}).get("covered"):
            print(f"hashret-equiv: {table} meta.retention.covered=false,"
                  "两臂没法比,退 2", file=sys.stderr)
            return 2

    def _load(with_table: bool):
        if with_table:
            os.environ[_KEYTABLE_ENV] = str(table)
        else:
            os.environ.pop(_KEYTABLE_ENV, None)
        reg = _load_registry(data)
        return reg, _epochs_fingerprint(reg)[1]

    reg_old, md5_old = _load(False)
    reg_new, md5_new = _load(arm == "old-vs-new")
    if reg_old is reg_new:
        # 真代码上 _load_registry 返回 _registry 模块(单例 default 的
        # 模块级转发),两次加载同一实例、第二臂把旧臂也翻成新状态,
        # diff 与纪元 md5 恒等 → 假绿;宁可退 2 不出假等价
        # (review-2281-r1 P1-1 / OCR-2281-1)
        print("hashret-equiv: 两次加载返回同一个注册表对象"
              "(_registry 单例),同进程分不了两臂,退 2", file=sys.stderr)
        os.environ.pop(_KEYTABLE_ENV, None)  # 早退在 try/finally 前,顺手清
        return 2
    if md5_old != md5_new:
        print("hashret-equiv: 两臂注册表纪元指纹不同,不是同一份副本,"
              "退 2", file=sys.stderr)
        os.environ.pop(_KEYTABLE_ENV, None)  # 同上:早退在 try/finally 前
        return 2

    counter = _OpenCounter()
    from ipdb import _hashretention as hr
    orig_lookup_all = hr.lookup_all
    hr.lookup_all = counter.wrap(orig_lookup_all)
    ledger: list[dict] = []
    time_flakes = 0
    diff_keys: list[str] = []
    try:
        for row in rows:
            key, layer = row["key"], row["layer"]
            counter.arm, counter.layer = "old", layer
            so = _canonical(reg_old.lookup_key_with_input(
                key, enforce_key_types=False)[0])
            counter.arm = "new"
            sn = _canonical(reg_new.lookup_key_with_input(
                key, enforce_key_types=False)[0])
            if so == sn:
                ledger.append({"layer": layer, "key": key,
                               "sha_old": so, "sha_new": sn})
                continue
            paths = [p.split(":")[0] for p in _diff_paths(json.loads(so),
                                                          json.loads(sn))]
            # over_5y 按 time.time() 现算(_registry 留档段),两臂相隔
            # 微秒、只有正好卡五年线的哈希会翻:立刻两臂各重跑一次,
            # 重跑仍不同 = 真差异,重跑相同 = 时钟毛刺单列(R4 甲:
            # 毛刺条数非 0 判红,见函数尾返回行)
            if paths and all(p.endswith("over_5y") for p in paths):
                counter.pause = True
                so2 = _canonical(reg_old.lookup_key_with_input(
                    key, enforce_key_types=False)[0])
                sn2 = _canonical(reg_new.lookup_key_with_input(
                    key, enforce_key_types=False)[0])
                counter.pause = False
                if so2 != sn2:
                    diff_keys.append(key)
                else:
                    time_flakes += 1
            else:
                diff_keys.append(key)
            ledger.append({"layer": layer, "key": key,
                           "sha_old": so, "sha_new": sn})
    finally:
        hr.lookup_all = orig_lookup_all
        os.environ.pop(_KEYTABLE_ENV, None)
    if ledger_out is not None:
        Path(ledger_out).write_text(
            "\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True)
                      for r in ledger) + "\n")
    layer_of = {r["key"]: r["layer"] for r in rows}  # O(n) 一次建,
    # 免去逐差异键全量扫 rows 的 O(diff × n)(OCR-2281-2)
    per_layer_diff = {l: 0 for l in (1, 2, 3)}
    for k in diff_keys:
        per_layer_diff[layer_of[k]] += 1
    n_l3 = sum(1 for r in rows if r["layer"] == 3)
    tail = (f"bench-equiv: hashret-equiv arm={arm} n={len(rows)} "
            f"diff={len(diff_keys)} "
            f"opens_old={sum(counter.opens['old'])} "
            f"opens_new={sum(counter.opens['new'])}")
    if arm == "old-vs-new" and n_l3:
        tail += (f" fp_rate_l3={counter.opens['new'][3] / n_l3:.4f}")
    tail += f" time_flakes={time_flakes}"
    print(tail)
    print("diff_by_layer: " + " ".join(f"l{l}={per_layer_diff[l]}"
                                        for l in (1, 2, 3)))
    for k in diff_keys[:20]:
        print(f"  diff: {k}")
    if time_flakes:
        print(f"警告:over_5y 时钟毛刺 {time_flakes} 条(重跑后一致),"
              "判据要求 0,回报主会话", file=sys.stderr)
    # R4 甲(任务书 §8,主会话 2027-01-01 裁):宁多报红——毛刺条数
    # 非 0 与 diff 非 0 同样退 1,不自行放宽(修 review-2281-r1 P2-1)
    return 1 if (diff_keys or time_flakes) else 0


def cmd_hashret_mutate(sidecar: Path, digest: int, out: Path) -> int:
    """变异(#2278 §4.2 第 3 条,R3 甲:删哪条由调用方按层 ② 排序定,
    本命令只管删):复制留档小文件、只删那一条 8 字节,头 16 字节锚
    不动。红不了 = 比对方法是假的,变异表比对必须见差异恰好 1。"""
    sidecar, out = Path(sidecar), Path(out)
    raw = sidecar.read_bytes()
    if len(raw) < 16 or (len(raw) - 16) % 8 != 0:
        print(f"hashret-mutate: {sidecar.name} 长度不对 {len(raw)}",
              file=sys.stderr)
        return 2
    body = np.frombuffer(raw, dtype="<u8", offset=16)
    i = int(np.searchsorted(body, digest))
    if i >= len(body) or int(body[i]) != digest:
        print(f"hashret-mutate: digest {digest} 不在 {sidecar.name} 里",
              file=sys.stderr)
        return 2
    out.write_bytes(raw[:16] + body[:i].tobytes()
                    + body[i + 1:].tobytes())
    print(f"bench-equiv: hashret-mutate n={len(body)}->{len(body) - 1} "
          f"digest={digest} out={out}")
    return 0


def cmd_hashret_desource(table_with: Path, table_without: Path,
                         samples: Path,
                         samples_summary: Path | None = None) -> int:
    """去源对比(#2278 §4.2 第 4 条,R2:在表内容层做,不读侧绕守卫):
    带 / 不带留档建的两张表各读 keys.bin 摘要集合,only_with 必须恰好
    等于样本层 ② 集合(留档只贡献「留档有、现役键库没有」那部分),
    only_without 必须为 0。l2_match=false 或 only_without>0 → 退 1。
    给了 --samples-summary 就先校验样本 sha256,不符退 2(同
    hashret-equiv;review-2281-r1 P2-3)。"""
    import proto_keytable as pkt
    table_with, table_without, samples = (Path(table_with),
                                          Path(table_without), Path(samples))
    if samples_summary is not None and (
            json.loads(Path(samples_summary).read_text()).get("sha256")
            != _file_sha256(samples)):
        print("hashret-desource: 样本文件 sha256 与摘要不符,退 2",
              file=sys.stderr)
        return 2
    rows = [json.loads(l) for l in samples.read_text().splitlines()
            if l.strip()]
    l2_set = {r["digest"] for r in rows if r["layer"] == 2}
    if not l2_set:
        print("hashret-desource: 样本里层 ② 为 0,退 2", file=sys.stderr)
        return 2
    with_s = set(pkt._iter_record_digests(table_with / "keys.bin"))
    without_s = set(pkt._iter_record_digests(table_without / "keys.bin"))
    only_with = with_s - without_s
    only_without = without_s - with_s
    l2_match = only_with == l2_set
    print(f"bench-equiv: hashret-desource only_with={len(only_with)} "
          f"only_without={len(only_without)} "
          f"l2_match={str(l2_match).lower()}")
    return 0 if (len(only_without) == 0 and l2_match) else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("dump", help="固定种子样本 dump 一致性基准 JSONL")
    d.add_argument("--data", required=True, help="数据目录(只读)")
    d.add_argument("--n", type=int, default=100_000)
    d.add_argument("--seed", type=int, default=2196)
    d.add_argument("--asof", type=float, default=None,
                   help="时钟锚(epoch 秒);不锚 = 墙钟,两份 dump 要比"
                        "就必须都锚(P1-1)")
    d.add_argument("--out", required=True)
    d.add_argument("--keys-n", type=int, default=None,
                   help="命中键样本总数,三型各 1/3;不给 = n × 10%%"
                        "(#2230)")
    d.add_argument("--miss-keys", type=int, default=0,
                   help="掺入库中肯定没有的未收录键,三型各 1/3"
                        "(#2230)")
    d.add_argument("--only", choices=("all", "ip", "keys"), default="all",
                   help="样本面:ip = 只 IP,keys = 只键,all = 缺省"
                        ";--only ip 时 --keys-n / --miss-keys 不生效"
                        "(#2230)")
    c = sub.add_parser("compare", help="两份 dump JSONL 逐行对拍")
    c.add_argument("a")
    c.add_argument("b")
    hs = sub.add_parser(
        "hashret-samples",
        help="哈希三层样本(#2278):① 留档每第 40 个 / ② 留档独有全量 / "
             "③ 库里没有的规范哈希")
    hs.add_argument("--retention-root", required=True,
                    help="留档根目录(含 index.lmdb,只读扫描)")
    hs.add_argument("--sidecar-dir", required=True,
                    help="留档小文件所在目录(H1 建表写其下 negidx/)")
    hs.add_argument("--table", required=True,
                    help="H1 的表目录(negidx/ 下找现役键库边车)")
    hs.add_argument("--n-l1", type=int, default=50000)
    hs.add_argument("--n-l3", type=int, default=50000)
    hs.add_argument("--seed", type=int, default=2221)
    hs.add_argument("--out", required=True, help="样本 jsonl(此后只读)")
    hs.add_argument("--summary-out", required=True,
                    help="样本摘要 json(含 sha256,后面三步校验用)")
    he = sub.add_parser(
        "hashret-equiv",
        help="键表两臂逐键等价门(#2278):开关关 / 开各查一遍,"
             "规范化逐键比(量具就位;真代码上 registry 是单例、真跑等"
             "T25 / T27 接缝定两臂翻法,两臂同对象退 2)")
    he.add_argument("--data", required=True, help="镜像副本目录(只读)")
    he.add_argument("--samples", required=True,
                    help="hashret-samples 的样本 jsonl")
    he.add_argument("--samples-summary", required=True,
                    help="hashret-samples 的摘要 json(校验样本 sha256)")
    he.add_argument("--table", required=True, help="H1 的表目录")
    he.add_argument("--arm", choices=("old-vs-new", "old-vs-old"),
                    default="old-vs-new",
                    help="old-vs-old = 两臂都关,自检必须 diff=0")
    he.add_argument("--only-layer", type=int, choices=(1, 2, 3), default=None)
    he.add_argument("--limit", type=int, default=None,
                    help="只跑排序后前 K 条(每键耗时外推用;样本按键升"
                         "序,K 条偏向一类键,外推不是全程均值)")
    he.add_argument("--ledger-out", default=None,
                    help="逐键台账 jsonl(证据不灭失)")
    hm = sub.add_parser(
        "hashret-mutate",
        help="变异(#2278):复制留档小文件、只删一条 8 字节,头不动")
    hm.add_argument("--sidecar", required=True, help="留档小文件")
    hm.add_argument("--digest", type=int, required=True,
                    help="要删的摘要 u64")
    hm.add_argument("--out", required=True, help="变异后的新文件")
    hd = sub.add_parser(
        "hashret-desource",
        help="去源对比(#2278):带 / 不带留档两张表的 keys.bin 集合差 "
             "恰等于样本层 ②")
    hd.add_argument("--table-with", required=True, help="带留档建的表目录")
    hd.add_argument("--table-without", required=True,
                    help="不带留档建的表目录")
    hd.add_argument("--samples", required=True, help="样本 jsonl")
    hd.add_argument("--samples-summary", default=None,
                    help="样本摘要 json(可选;给了就校验样本 sha256)")
    a = ap.parse_args(argv)
    if a.cmd == "dump":
        if a.only == "keys" and a.keys_n is None:
            ap.error("--only keys 需要 --keys-n")
        return cmd_dump(Path(a.data), a.n, a.seed, Path(a.out),
                        asof=a.asof, keys_n=a.keys_n,
                        miss_keys=a.miss_keys, only=a.only)
    if a.cmd == "hashret-samples":
        return cmd_hashret_samples(Path(a.retention_root),
                                   Path(a.sidecar_dir), Path(a.table),
                                   a.n_l1, a.n_l3, a.seed, Path(a.out),
                                   Path(a.summary_out))
    if a.cmd == "hashret-equiv":
        return cmd_hashret_equiv(
            Path(a.data), Path(a.samples), Path(a.samples_summary),
            Path(a.table), arm=a.arm, only_layer=a.only_layer,
            limit=a.limit,
            ledger_out=Path(a.ledger_out) if a.ledger_out else None)
    if a.cmd == "hashret-mutate":
        return cmd_hashret_mutate(Path(a.sidecar), a.digest, Path(a.out))
    if a.cmd == "hashret-desource":
        return cmd_hashret_desource(Path(a.table_with),
                                    Path(a.table_without), Path(a.samples),
                                    samples_summary=(Path(a.samples_summary)
                                                     if a.samples_summary
                                                     else None))
    return cmd_compare(Path(a.a), Path(a.b))


if __name__ == "__main__":
    sys.exit(main())
