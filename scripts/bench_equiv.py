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
    a = ap.parse_args(argv)
    if a.cmd == "dump":
        if a.only == "keys" and a.keys_n is None:
            ap.error("--only keys 需要 --keys-n")
        return cmd_dump(Path(a.data), a.n, a.seed, Path(a.out),
                        asof=a.asof, keys_n=a.keys_n,
                        miss_keys=a.miss_keys, only=a.only)
    return cmd_compare(Path(a.a), Path(a.b))


if __name__ == "__main__":
    sys.exit(main())
