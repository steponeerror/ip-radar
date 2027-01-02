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
原型(H1)与今天查询路径的等价门。样本三层:① 留档统计表每第
40 个不同摘要、② 「留档有、现役键库没有」全量、③ 库里肯定没有
的规范哈希;两臂 = 子进程双 dump(#2282,修 review-2281-r1 P1-1
同进程单例病):父进程串行起两个 `hashret-arm` 子进程各查一遍、
整字典落 ndjson,父进程只读文件比行;臂只由子进程环境变量决定
(开臂 IP_RADAR_KEYTABLE=1 + IP_RADAR_KEYTABLE_DIR=表根,关臂显式
=0),父进程自己的 os.environ 一字不改。另带变异与去源对比(不变)。
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
import os
import random
import shutil
import subprocess
import sys
import tempfile
from datetime import date, timedelta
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
    seg_start = _segtable_readings()   # #2337 r2:降级计数起点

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
    seg_end = _segtable_readings()
    if seg_end and seg_end["fullskip_streak_max"]:
        print(f"equiv dump: segtable fullskip streak_max "
              f"{seg_end['fullskip_streak_max']}(#2337 r2:随机样本里的"
              f"合法无覆盖地址会累计全跳,探针无命中则行为不变)",
              file=sys.stderr)
    summary = {"schema": SCHEMA, "kind": "equiv-dump-summary",
               "n": len(records), "sha256": _sha256_of_lines(lines),
               "per_type": per_type, "seed": seed,
               "git_head": _git_head(), "asof": asof,
               "epochs": epochs, "epochs_md5": epochs_md5,
               "pythonhashseed": os.environ.get("PYTHONHASHSEED"),
               "keys_n": keys_n if only != "ip" else 0,
               "miss_keys": 3 * (miss_keys // 3) if only != "ip" else 0,
               "only": only,
               "segtable": {"start": seg_start, "end": seg_end}}
    out.write_text("\n".join(lines + [_canonical(summary)]) + "\n")
    print(f"equiv dump: {len(records)} 样本 → {out}")
    print(f"per_type: {per_type}")
    print(f"sha256: {summary['sha256']}")
    return 0


def _segtable_readings() -> "dict | None":
    """段表读数(#2337 r2):enabled(开关状态自描述,OCR-2336-1
    二跑——status() 在开关关/无表时不抛错,不带它则与「读到、零触发」
    在产物里无法区分)+ epochs(两族 ptr 纪元,无表为 None——OCR-2336-2
    五跑:enabled=True 但 ptr 缺时 enabled 分支兑不住,由 compare 侧
    验 epochs)+ fullskip_streak_max(本进程最大连续全跳)
    + degrade_count(降级计数),计数各只留非零族;读不到(读数异常)
    记 None——不与「读到、零触发」在产物里混淆(OCR-2336-3 一跑),
    stderr 一句留证据,等价门不因读数读不到而挂。"""
    try:
        from ipdb import _segtable
        s = _segtable.status()
        return {"enabled": bool(s["enabled"]),
                "epochs": dict(s["epochs"]),
                "fullskip_streak_max":
                {f: n for f, n in s["fullskip_streak_max"].items() if n},
                "degrade_count":
                {f: n for f, n in s["degrade_count"].items() if n}}
    except Exception as e:
        print(f"equiv dump: segtable 读数失败({e!r}),摘要记 None",
              file=sys.stderr)
        return None


def _segtable_degraded(seg) -> bool:
    """某臂摘要里 degrade_count 终值 > 起值 = 本次样本走过降级(段表被
    bypass,跳过门未被验到);seg 缺失或起止任一读数失败(None)→
    False:无法判定,交由 compare 侧警告(OCR-2336-3,警告不退)。"""
    if not seg:
        return False
    s, e = seg.get("start"), seg.get("end")
    if s is None or e is None:
        return False   # 起止任一读数失败:无法判定,不退(OCR-2336-1)
    start = s.get("degrade_count") or {}
    end = e.get("degrade_count") or {}
    return any(end.get(f, 0) > start.get(f, 0)
               for f in set(start) | set(end))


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
    # 段表读数(#2337 r2):任一臂 degrade_count 终值 > 起值 = 本次样本
    # 里走过降级(段表被 bypass)→ 等价没被纯跳过门验到 → 先打两臂 sha
    # 再退 1(P2);读数缺失(None)= 读数失败,警告不退(OCR-2336-3);
    # 老格式快照无 segtable 字段,照旧跳过检查。
    a_seg = a_sum.get("segtable")
    b_seg = b_sum.get("segtable")
    if a_seg is not None or b_seg is not None:
        for tag, seg in (("a", a_seg), ("b", b_seg)):
            if seg is None:
                print(f"警告:{tag} 臂是老格式快照(无 segtable 字段),"
                      "该臂不做段表降级检查", file=sys.stderr)
            elif seg.get("start") is None or seg.get("end") is None:
                print(f"警告:{tag} 臂段表读数缺失(None,读数失败),"
                      "降级检查可能未生效", file=sys.stderr)
            elif seg.get("start", {}).get("enabled") is False:
                # OCR-2336-1 二跑:开关关/无表的臂,跳过门根本没被验到,
                # 不许被当成「验过且零降级」;只警告不退(等价门口径同上)
                print(f"警告:{tag} 臂段表开关关或无表(enabled=False),"
                      "跳过门未被验到", file=sys.stderr)
            elif not any((seg.get("start", {}).get("epochs") or {}).values()):
                # OCR-2336-2 五跑:enabled 兑不住「开关开但 ptr 缺」——
                # get_view 对无表返 None 且不走 _note_degrade,该臂
                # enabled=True、degrade 全零,静默绿;epochs 全 None
                # = 表不存在,跳过门同样没被验到
                print(f"警告:{tag} 臂段表无表(ptr 缺,epochs 全 None),"
                      "跳过门未被验到", file=sys.stderr)
        if _segtable_degraded(a_seg) or _segtable_degraded(b_seg):
            print(f"a sha256={a_sum.get('sha256')}  "
                  f"b sha256={b_sum.get('sha256')}", file=sys.stderr)
            print("segtable degrade_count 终值 > 起值:本次样本走过降级,"
                  "段表跳过门未被验到 → 退 1(#2337)", file=sys.stderr)
            return 1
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

# 键表读侧开关(T27 已进 master):_keytable.keytable_enabled() 每查
# 现读 os.environ(== "1" 才算开),表根走 _KEYTABLE_DIR_ENV;量具自己
# 的 os.environ 一字不改,两臂的区别只经子进程环境变量传递(#2282,
# 修 review-2281-r1 P1-1 同进程单例病)
_KEYTABLE_ENV = "IP_RADAR_KEYTABLE"
_KEYTABLE_DIR_ENV = "IP_RADAR_KEYTABLE_DIR"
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
    重跑在另两个子进程里,父进程丢弃其摘要,计数不进读数(#2282)。"""

    def __init__(self):
        self.opens = {"old": [0, 0, 0, 0], "new": [0, 0, 0, 0]}
        self.arm = "old"
        self.layer = 1

    def wrap(self, orig):
        counter = self

        def counted(root, key, *a, **k):
            counter.opens[counter.arm][counter.layer] += 1
            return orig(root, key, *a, **k)

        return counted


_SPAWN_LOG_TAIL = 30


def _keytable_enabled_now() -> bool:
    """读侧开关现读(#2282):_keytable.keytable_enabled() 每查现读
    os.environ,子进程臂只看环境;薄包一层免得测试替身去摸两个模块。"""
    from ipdb import _keytable
    return _keytable.keytable_enabled()


def _read_dump(path: Path):
    """dump 文件 = 末行摘要 + 其余行,读成 (摘要 dict, 结果行 list);
    读不了(缺文件 / 空 / 坏 JSON)回 (None, []) 由调用方判前置。
    hashret-equiv 与 hashret-delta 两处共用(r1 P2-7 从嵌套函数提出)。"""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
        return json.loads(lines[-1]), [json.loads(l) for l in lines[:-1]]
    except (OSError, IndexError, ValueError):
        return None, []


def _spawn_arm(role: str, data: Path, keys: Path, out: Path,
               env: dict) -> int:
    """起一个 hashret-arm 子进程(#2282 唯一接缝,测试替身只换这里):
    stdout/stderr 都落 out 同目录的 <role>.stdout.log,不走管道
    (没有排空问题,也就没有管道满死锁);不设超时,卡住交给外部
    看门狗与人工,量具自己不定生死。"""
    data, keys, out = Path(data), Path(keys), Path(out)
    log = open(out.with_suffix(".stdout.log"), "w")
    try:
        return subprocess.run(
            [sys.executable, str(_SCRIPTS / "bench_equiv.py"), "hashret-arm",
             "--data", str(data), "--keys", str(keys), "--out", str(out)],
            env=env, stdout=log, stderr=subprocess.STDOUT).returncode
    finally:
        log.close()


def cmd_hashret_arm(data: Path, keys: Path, out: Path) -> int:
    """单臂子进程入口(#2282 §4.3,由 cmd_hashret_equiv 起进程):
    读 keys.jsonl(每行 {layer,key}),每键 lookup_key_with_input(...)[0]
    整字典落 out(结果行 + 摘要行);臂由环境变量决定——开臂
    IP_RADAR_KEYTABLE=1(+IP_RADAR_KEYTABLE_DIR 表根),关臂显式 =0,
    本命令自己不翻任何开关。摘要行 kind=hashret-arm-summary,带
    enabled / _keytable.status() / n / 按层开库计数 / keys 文件 sha256 /
    纪元指纹 / git 头 / PYTHONHASHSEED / 全文件 sha256(keys_sha256 由
    父进程两臂互比,全文件 sha256 供人工复核)。退码:0 正常;2 键清单
    为空。"""
    from ipdb import _keytable
    data, keys, out = Path(data), Path(keys), Path(out)
    rows = [json.loads(l) for l in keys.read_text().splitlines() if l.strip()]
    if not rows:
        print("hashret-arm: 键清单为空,退 2", file=sys.stderr)
        return 2
    reg = _load_registry(data)
    enabled = _keytable_enabled_now()
    counter = _OpenCounter()
    from ipdb import _hashretention as hr
    orig_lookup_all = hr.lookup_all
    hr.lookup_all = counter.wrap(orig_lookup_all)
    lines: list[str] = []
    try:
        for row in rows:
            counter.arm, counter.layer = ("new" if enabled else "old"), row["layer"]
            result = reg.lookup_key_with_input(row["key"],
                                               enforce_key_types=False)[0]
            lines.append(_canonical({"layer": row["layer"], "key": row["key"],
                                     "result": result}))
    finally:
        hr.lookup_all = orig_lookup_all
    epochs, epochs_md5 = _epochs_fingerprint(reg)
    summary = {"schema": SCHEMA, "kind": "hashret-arm-summary",
               "enabled": enabled, "status": _keytable.status(),
               "n": len(rows), "opens": counter.opens["new" if enabled else "old"],
               "keys_sha256": _file_sha256(keys),
               "epochs": epochs, "epochs_md5": epochs_md5,
               "git_head": _git_head(),
               "pythonhashseed": os.environ.get("PYTHONHASHSEED"),
               "sha256": _sha256_of_lines(lines)}
    out.write_text("\n".join(lines + [_canonical(summary)]) + "\n")
    print(f"hashret-arm: n={len(rows)} enabled={enabled} → {out}")
    return 0


def cmd_hashret_equiv(data: Path, samples: Path, samples_summary: Path,
                      table: Path, arm: str = "old-vs-new",
                      only_layer: int | None = None, limit: int | None = None,
                      ledger_out: Path | None = None,
                      dumps_dir: Path | None = None) -> int:
    """两臂逐键比对(#2282 子进程双 dump 版):父进程串行起两个
    hashret-arm 子进程各查一遍、各落一份 ndjson,父进程只读文件比行;
    两臂的区别只在子进程环境变量(开臂 =1 + 表根,关臂显式 =0),
    父进程自己的 os.environ 一字不改。退码:0 全同;1 有差异(over_5y
    毛刺批量重跑一致也单列,毛刺条数非 0 同样退 1,R4 甲);2 前置
    不对(样本 sha 不符 / 表目录认不出或平铺目录与 ptr 对不上 /
    covered=false / 样本空 /
    子进程退非零 / 两臂 (layer,key) 序列、键清单 sha、纪元指纹、git
    头、PYTHONHASHSEED 不同 / 开关没按吩咐开、键表没装上或降级 /
    旧臂层 ① 一条留档块都没有)。"""
    from ipdb._sources._lmdb import env_dir, ptr_path, read_ptr
    data, samples, samples_summary, table = (Path(data), Path(samples),
                                             Path(samples_summary),
                                             Path(table))
    summary = json.loads(samples_summary.read_text())
    if summary.get("sha256") != _file_sha256(samples):
        print("hashret-equiv: 样本文件 sha256 与摘要不符", file=sys.stderr)
        return 2
    rows = [json.loads(l) for l in samples.read_text().splitlines()
            if l.strip()]
    if only_layer is not None:
        rows = [r for r in rows if r["layer"] == only_layer]
    if limit is not None:
        rows = rows[:limit]
    if not rows:
        print("hashret-equiv: 过滤后样本为 0,没验到任何键,退 2",
              file=sys.stderr)
        return 2

    # 认表根(#2282):IP_RADAR_KEYTABLE_DIR 要表根不是纪元目录;命名
    # 走 _keytable.table_base / _lmdb.ptr_path 现成名字(r1 P3-7)。
    # 平铺纪元目录(自带 meta.json):根 = parent,纪元 = 目录名后缀,
    # 且 keytable.keys.ptr 必须在、指向本目录纪元(r1 P2-1,否则子进程
    # 加载的是另一张表,会静默比错表);old-vs-old 不用表,跳过
    root = epoch_dir = None
    if arm != "old-vs-old":
        from ipdb import _keytable
        if (table / "meta.json").is_file():
            base = _keytable.table_base(table.parent)
            root = table.parent
            suffix = table.name[len(base.name) + 1:]
            # isdecimal 非 isdigit:isdigit 对上标等 Unicode 数字为真而
            # int() 会抛(r2 P3-2),门要退 2 不是炸
            epoch = int(suffix) if suffix.isdecimal() else None
            ptr = ptr_path(base)
            if epoch is None or not ptr.is_file() or read_ptr(base) != epoch:
                print(f"hashret-equiv: 平铺纪元目录 {table.name} 与 "
                      f"{ptr.name} 对不上(ptr 缺失或指向别的纪元),退 2",
                      file=sys.stderr)
                return 2
            epoch_dir = table
        else:
            base = _keytable.table_base(table)
            ptr = ptr_path(base)
            if ptr.is_file():
                root = table
                epoch = read_ptr(base)
                # 现成名字 _lmdb.env_dir(r2 P3-3),不手拼
                epoch_dir = env_dir(base, epoch) if epoch is not None else None
        if root is None or epoch_dir is None or \
                not (epoch_dir / "meta.json").is_file():
            print("hashret-equiv: 表目录认不出:既不是 keytable.keys.<纪元>"
                  " 也不是带 ptr 的表根;平铺的表先包成表根(根下放 "
                  "keytable.keys.<纪元> 目录与 keytable.keys.ptr),退 2",
                  file=sys.stderr)
            return 2
        try:
            meta = json.loads((epoch_dir / "meta.json").read_text())
        except (OSError, ValueError):
            meta = {}
        if not meta.get("retention", {}).get("covered"):
            print(f"hashret-equiv: {epoch_dir} meta.retention.covered=false,"
                  "两臂没法比,退 2", file=sys.stderr)
            return 2

    dumps_dir = (Path(dumps_dir) if dumps_dir else
                 Path(tempfile.mkdtemp(prefix="hashret-equiv-")))
    dumps_dir.mkdir(parents=True, exist_ok=True)
    keys_path = dumps_dir / "keys.jsonl"
    keys_path.write_text("\n".join(_canonical({"layer": r["layer"],
                                               "key": r["key"]})
                                  for r in rows) + "\n")

    def _env_for(role: str) -> dict:
        env = dict(os.environ)
        on = role == "new" and arm == "old-vs-new"
        env[_KEYTABLE_ENV] = "1" if on else "0"  # 关臂显式 0,不吃宿主残留
        if on:
            env[_KEYTABLE_DIR_ENV] = str(root)
        else:
            env.pop(_KEYTABLE_DIR_ENV, None)
        return env

    def _run_pair(keys_file: Path, old_out: Path, new_out: Path) -> int:
        for role, out in (("old", old_out), ("new", new_out)):
            rc = _spawn_arm(role, data, keys_file, out, _env_for(role))
            if rc != 0:
                log = out.with_suffix(".stdout.log")
                if log.is_file():
                    print(f"hashret-equiv: 子进程 {role} 退 {rc},日志末 "
                          f"{_SPAWN_LOG_TAIL} 行:", file=sys.stderr)
                    for line in log.read_text().splitlines()[-_SPAWN_LOG_TAIL:]:
                        print(line, file=sys.stderr)
                else:
                    print(f"hashret-equiv: 子进程 {role} 退 {rc}(无日志)",
                          file=sys.stderr)
                return rc
        return 0

    rc = _run_pair(keys_path, dumps_dir / "old.ndjson",
                   dumps_dir / "new.ndjson")
    if rc != 0:
        return 2

    old_sum, old_recs = _read_dump(dumps_dir / "old.ndjson")
    new_sum, new_recs = _read_dump(dumps_dir / "new.ndjson")

    def _bad(msg: str) -> int:
        print(f"hashret-equiv: {msg},退 2", file=sys.stderr)
        return 2

    def _pair_error(old_sum, old_recs, new_sum, new_recs,
                    expect_rows) -> str | None:
        """一对臂 dump 的全套守卫(r1 P1-1 抽出,首轮与重跑共用):
        返回错误消息,None = 过。期望序列 = expect_rows 的 (layer,key)。"""
        for tag, arm_sum in (("旧臂", old_sum), ("新臂", new_sum)):
            if not isinstance(arm_sum, dict) or \
                    arm_sum.get("kind") != "hashret-arm-summary":
                return f"{tag} dump 末行不是 hashret-arm-summary"
        if old_sum["n"] != len(expect_rows) or new_sum["n"] != len(expect_rows):
            return "子进程键数与期望行数不符"
        seq_old = [(r["layer"], r["key"]) for r in old_recs]
        seq_new = [(r["layer"], r["key"]) for r in new_recs]
        if seq_old != seq_new or seq_old != [
                (r["layer"], r["key"]) for r in expect_rows]:
            return "两臂 (layer, key) 序列不同"
        if old_sum["keys_sha256"] != new_sum["keys_sha256"]:
            return "两臂键清单 sha256 不同"
        if old_sum["epochs_md5"] != new_sum["epochs_md5"]:
            return "两臂注册表纪元指纹不同,不是同一份副本"
        if old_sum["git_head"] != new_sum["git_head"]:
            return "两臂 git 头不同"
        if old_sum["pythonhashseed"] != new_sum["pythonhashseed"]:
            return "两臂 PYTHONHASHSEED 不同"
        # 双 None 不是「同条件」,是「都没钉」:键序不确定只影响键行规范
        # 化,与 cmd_compare 同口径只警告不拦(r1 P2-2,警告提到 != 外)
        if old_sum["pythonhashseed"] is None:
            print("警告:两臂都没设 PYTHONHASHSEED,键序可能不确定",
                  file=sys.stderr)
        if old_sum["enabled"] is not False:
            return "旧臂子进程报开关是开的"
        if new_sum["enabled"] != (arm == "old-vs-new"):
            return "新臂子进程报开关没按吩咐开"
        if arm == "old-vs-new":
            st = new_sum.get("status") or {}
            if st.get("epoch") is None or not st.get("retention_covered") \
                    or st.get("degraded"):
                return f"新臂键表状态不对:status={st}"
        return None

    err = _pair_error(old_sum, old_recs, new_sum, new_recs, rows)
    if err:
        return _bad(err)
    # 空留档守卫(R2 采纳):留档库没开成 = 比了等于没比。层 ① 结果
    # 真带留档时 result 顶层出 "retention" 键(_registry 只在确有留档
    # 行时出键);一条都没有就退 2,不出假等价
    l1_old = [r for r in old_recs if r["layer"] == 1]
    if l1_old and not any("retention" in r["result"] for r in l1_old):
        return _bad("旧臂层 ① 一条留档块都没有:留档库没开成,"
                    "比了等于没比")

    ledger: list[dict] = []
    time_flakes = 0
    diff_keys: list[str] = []
    flake_rows: list[dict] = []
    for ro, rn in zip(old_recs, new_recs):
        so, sn = _canonical(ro), _canonical(rn)
        if so == sn:
            ledger.append({"layer": ro["layer"], "key": ro["key"],
                           "sha_old": so, "sha_new": sn})
            continue
        paths = [p.split(":")[0] for p in _diff_paths(ro["result"],
                                                       rn["result"])]
        # over_5y 按 time.time() 现算(_registry 留档段),两臂相隔
        # 微秒、只有正好卡五年线的哈希会翻:批量重跑一次,重跑仍不同
        # = 真差异,重跑相同 = 时钟毛刺单列
        if paths and all(p.endswith("over_5y") for p in paths):
            flake_rows.append({"layer": ro["layer"], "key": ro["key"]})
        else:
            diff_keys.append(ro["key"])
        ledger.append({"layer": ro["layer"], "key": ro["key"],
                       "sha_old": so, "sha_new": sn})
    if flake_rows:
        # 批量重跑(#2282):候选合一份清单,两臂各再起一次子进程;
        # 重跑的开库计数不进读数
        rerun_keys = dumps_dir / "rerun.jsonl"
        rerun_keys.write_text("\n".join(_canonical(r) for r in flake_rows)
                              + "\n")
        rc2 = _run_pair(rerun_keys, dumps_dir / "rerun-old.ndjson",
                        dumps_dir / "rerun-new.ndjson")
        if rc2 != 0:
            return 2
        rerun_old_sum, rerun_old = _read_dump(dumps_dir / "rerun-old.ndjson")
        rerun_new_sum, rerun_new = _read_dump(dumps_dir / "rerun-new.ndjson")
        # 重跑那对 dump 同一套守卫,期望序列 = flake_rows(r1 P1-1:
        # 重跑解析失败或偏短时候选静默蒸发退 0 = 假等价)
        err = _pair_error(rerun_old_sum, rerun_old,
                          rerun_new_sum, rerun_new, flake_rows)
        if err:
            return _bad(f"重跑 {err}")
        by_key_new = {r["key"]: _canonical(r) for r in rerun_new}
        for r in rerun_old:
            sn2 = by_key_new.get(r["key"])
            if sn2 is None or _canonical(r) != sn2:
                diff_keys.append(r["key"])
            else:
                time_flakes += 1
    if ledger_out is not None:
        Path(ledger_out).write_text(
            "\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True)
                      for r in ledger) + "\n")

    def _arm_line(name: str, arm_sum: dict, path: Path) -> None:
        st = arm_sum.get("status") or {}
        opens = arm_sum.get("opens") or [0, 0, 0, 0]
        print(f"arm {name}: enabled={arm_sum['enabled']} "
              f"epoch={st.get('epoch')} n={arm_sum['n']} "
              f"opens=[{','.join(str(x) for x in opens)}] "
              f"dump={path} sha256={arm_sum['sha256'][:12]}")

    _arm_line("old", old_sum, dumps_dir / "old.ndjson")
    _arm_line("new", new_sum, dumps_dir / "new.ndjson")
    print(f"dumps: dir={dumps_dir}")
    layer_of = {r["key"]: r["layer"] for r in rows}  # O(n) 一次建,
    # 免去逐差异键全量扫 rows 的 O(diff × n)(OCR-2281-2)
    per_layer_diff = {l: 0 for l in (1, 2, 3)}
    for k in diff_keys:
        per_layer_diff[layer_of[k]] += 1
    n_l3 = sum(1 for r in rows if r["layer"] == 3)
    tail = (f"bench-equiv: hashret-equiv arm={arm} n={len(rows)} "
            f"diff={len(diff_keys)} "
            f"opens_old={sum(old_sum['opens'])} "
            f"opens_new={sum(new_sum['opens'])}")
    if arm == "old-vs-new" and n_l3:
        tail += f" fp_rate_l3={new_sum['opens'][3] / n_l3:.4f}"
    tail += f" time_flakes={time_flakes}"
    print(tail)
    print("diff_by_layer: " + " ".join(f"l{l}={per_layer_diff[l]}"
                                        for l in (1, 2, 3)))
    for k in diff_keys[:20]:
        print(f"  diff: {k}")
    if time_flakes:
        print(f"警告:over_5y 时钟毛刺 {time_flakes} 条(批量重跑后一致),"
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


# ── hashret-delta(#2363,S7a):真 raw 造纪元 + v1 臂 + 自检 ───────────

_DELTA_SOURCE = "codelake_hashes"
_DELTA_EPOCH_MAP_SIZE = 1 << 29


def _delta_sampled(k: str, fraction: float) -> bool:
    """键抽样:sha256(标准写法)摘要前 8 字节 / 2**64 < fraction(#2363 §1;无
    随机源,同键集同 fraction 恒同抽样)。"""
    h = int.from_bytes(hashlib.sha256(k.encode("utf-8")).digest()[:8], "big")
    return h / 2 ** 64 < fraction


def _delta_write_epoch(epoch_dir: Path, state: dict) -> None:
    """写一个证据索引纪元目录:行键 = sha256(标准写法) 32B + \\0 +
    4B 大端序号(37B,_strkeys._db_key_from_digest 形状,同键相邻递增),
    行值 = 格式 1 的 {"e": 证据行, "k": 标准写法}(_strkeys._db_value 同
    款,首字节 "{",无 templates 子库)。写完 sync(True) + close() 再
    归档——py-lmdb 同路径同进程只许一个句柄,不关写环境,iter_rows 借
    _lmdb.open_env_read 开只读句柄会撞 already open(设计稿附录 A 坑 ⑤)。"""
    import lmdb                      # 已装依赖(backend/requirements.txt)
    from ipdb import _strkeys
    if epoch_dir.exists():
        shutil.rmtree(epoch_dir)     # 上一次运行的同名纪元,本脚本自己建的
    env = lmdb.open(str(epoch_dir), subdir=True,
                    map_size=_DELTA_EPOCH_MAP_SIZE, sync=False,
                    metasync=False)
    try:
        with env.begin(write=True) as txn:
            for k in sorted(state, key=lambda k: hashlib.sha256(
                    k.encode("utf-8")).digest()):
                digest = hashlib.sha256(k.encode("utf-8")).digest()
                for seq, ev in enumerate(state[k][1]):
                    txn.put(_strkeys._db_key_from_digest(digest, seq),
                            _strkeys._db_value(k, ev))
        env.sync(True)
    finally:
        env.close()


def _delta_build_epochs(raw_dir: Path, keys_base: Path, *, fraction: float,
                        seed: int, drop_from: int, drop: float) -> dict:
    """逐日读 raw 日文件 → 抽样 + 合成消失集 → 每天写一个证据索引纪元
    目录 <base>.<D> 与 <base>.ptr(内容 D,_write_staged 落盘,#2363 §1)。
    返回 {days(ISO 日名,0 基序号即下标), keys(抽样并集,含消失键),
    gone, raw_lines_in(按状态计的喂入行数)}。

    每键截至第 D 天的组 = 该键在 ≤ D 日文件里 round 最晚那一轮的全部行;
    raw 只存新出现 / 内容变了的组,所以当天在 raw 里出现的键就是当天的
    new / changed 组,没出现的键原样继承前一天的组。消失集 = 第 drop_from
    天(1 基)收盘起按种子抽 drop 的当天在列键,抽中当天照喂、次日起不喂
    (摘出后重回的行不喂也不计,组冻结在摘出前);按 sorted 键序逐键
    rng.random() < drop,种子同则消失集同(逐日抽 = 第 drop_from 天起每天
    各抽一次,累计 ≈ drop × 可抽天数,设计稿 §8.2;所有者 2027-01-02 裁
    保持逐日)。raw_lines_in 不边读边加(r1 P2-1:同日两轮时旧轮组会被
    新轮替换、计了数却没喂),改按状态算:每天收摊后把「今天组有推进的
    键」收摊时的整组行数累加——同日两轮只数新轮整组,多天改组的键每天
    各数当天整组(旧轮行也喂过、也归档过,只数终组会漏),与逐日实际喂
    进纪元 / 归档进根 raw 的行恒等,A2 的 raw 行数对账才准。"""
    from ipdb._hashretention._raw import RawStream
    from ipdb._hashretention._store import _is_raw_name
    from ipdb._sources import _lmdb
    days = sorted(p for p in raw_dir.glob("*.jsonl.gz")
                  if _is_raw_name(p.name))  # 杂文件不算(r1 P2-6,复用后端)
    if not days:
        raise FileNotFoundError(f"no raw day files under {raw_dir}")
    state: dict = {}                 # 键 -> (round 字符串, [证据行, …])
    gone: set = set()
    rng = random.Random(f"hashret-delta-drop:{seed}")
    raw_lines_in = 0                 # 按状态算,每天收摊后累加(见 docstring)
    base = Path(keys_base)
    base.parent.mkdir(parents=True, exist_ok=True)
    for d, path in enumerate(days):
        touched: set = set()         # 今天组有推进的键(新轮 / 同轮续行)
        for row in RawStream(path).rows():
            k, e, r = row.get("k"), row.get("e"), row.get("round")
            if not isinstance(k, str) or not isinstance(e, dict) \
                    or not isinstance(r, str):
                continue             # 输入坏行不喂(证据留在源文件里,不灭失)
            if k in gone:
                continue             # 摘出后重回的行不喂也不计
            if not _delta_sampled(k, fraction):
                continue
            cur = state.get(k)
            if cur is None or r > cur[0]:
                state[k] = (r, [e])
                touched.add(k)
            elif r == cur[0]:
                cur[1].append(e)     # 同一轮的多行都是这一轮的组
                touched.add(k)
            # r < cur[0]:旧 round 的迟到行,组不进、不喂、不计
        # r1 P2-1:计数按状态算,数的是今天真喂进纪元的行
        raw_lines_in += sum(len(state[k][1]) for k in touched)
        _delta_write_epoch(_lmdb.env_dir(base, d), state)
        _lmdb._write_staged(_lmdb.ptr_path(base), str(d))
        if drop > 0.0 and d >= drop_from - 1 and d < len(days) - 1:
            for k in sorted(state):
                if rng.random() < drop:
                    state.pop(k, None)   # 抽中当天已喂,次日起不喂
                    gone.add(k)
    return {"days": [p.name.removesuffix(".jsonl.gz") for p in days],
            "keys": sorted(gone | set(state)),
            "gone": len(gone), "raw_lines_in": raw_lines_in}


class _DeltaBadRows(logging.Handler):
    """抓 iter_rows 的「bad row(s) skipped」WARNING(#2363 判据 A1):
    计数进臂摘要的 iter_bad_rows,门从读日志变成读数字。"""

    def __init__(self):
        super().__init__(level=logging.WARNING)
        self.count = 0

    def emit(self, record):
        if "bad row(s) skipped" in record.getMessage():
            self.count += 1


def cmd_hashret_delta_arm(base, root, keys, out, *, arm, seed, fraction,
                          gone, days, round_base, now) -> int:
    """hashret-delta 的子进程入口(#2363 §2,照 hashret-arm 的做法):
    逐日推进 ptr 归档一天,全部归档完用 RetentionReader.open 开一次、
    逐键 lookup 落 dump(勿每键 lookup_all,每查开关一次环境白花时间)。
    ret 用 _query.apply_retention(ev, sv, NOW) 算,NOW 两臂三种子同值,
    rounds_listed / over_5y 才可比。退 2 = 前置不对(键清单空 / 归档失败 /
    RoundReport.skipped 非 0,A1 的机器可查面)。"""
    from datetime import datetime, timedelta, timezone
    from ipdb._hashretention._hook import archive_keys_base
    from ipdb._hashretention._layout import StatsValue
    from ipdb._hashretention._query import apply_retention
    from ipdb._hashretention._raw import count_lines
    from ipdb._hashretention._store import RetentionReader
    from ipdb._sources import _lmdb

    keys_list = [l for l in keys.read_text(encoding="utf-8").splitlines() if l]
    if not keys_list:
        print("hashret-delta-arm: 键清单为空,退 2", file=sys.stderr)
        return 2
    cap = _DeltaBadRows()
    logging.getLogger("ipdb._strkeys").addHandler(cap)
    try:                         # 非 ISO 时间戳给退 2,不裸 traceback(r1 P2-6)
        base_dt = datetime.strptime(round_base, "%Y-%m-%dT%H:%M:%SZ") \
            .replace(tzinfo=timezone.utc)
        now_ts = datetime.strptime(now, "%Y-%m-%dT%H:%M:%SZ") \
            .replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        print(f"hashret-delta-arm: round-base / now 不是 "
              f"%Y-%m-%dT%H:%M:%SZ 形制,退 2", file=sys.stderr)
        return 2
    for d in range(days):
        # 纪元目录父进程已全部写好;这里按天推进 ptr 再归档,与 H2
        # 「新纪元就绪才推 ptr」同形(archive_keys_base 自己读 ptr 定纪元)
        _lmdb._write_staged(_lmdb.ptr_path(base), str(d))
        report = archive_keys_base(_DELTA_SOURCE, base, root=root,
                                   round_at=base_dt + timedelta(days=d))
        if report is None:
            print(f"hashret-delta-arm: day {d} 归档失败,退 2",
                  file=sys.stderr)
            return 2
        if report.skipped:
            print(f"hashret-delta-arm: day {d} skipped={report.skipped},"
                  "退 2", file=sys.stderr)
            return 2
        print(f"hashret-delta-arm: day {d} new={report.new} "
              f"changed={report.changed} unchanged={report.unchanged} "
              f"rows={report.rows} raw_lines={report.raw_lines}")
    raw_root = Path(root) / "raw" / _DELTA_SOURCE
    raw_lines = sum(count_lines(p)
                    for p in sorted(raw_root.glob("*.jsonl.gz")))
    out.parent.mkdir(parents=True, exist_ok=True)
    with RetentionReader.open(root) as reader, \
            out.open("w", encoding="utf-8") as fh:
        for k in keys_list:
            hits_out = []
            for name, sv, ev in reader.lookup(k):
                ret_rows = apply_retention(ev, sv, now_ts)
                hits_out.append({
                    "source": name,
                    "sv": dict(zip(StatsValue._fields, sv)),
                    "ev": ev,
                    "ret": ret_rows[0]["extra"]["retention"]
                    if ret_rows else None,
                })
            fh.write(_canonical({"k": k, "hits": hits_out}) + "\n")
        summary = {"schema": SCHEMA, "kind": "hashret-delta-summary",
                   "arm": arm, "seed": seed, "keys": len(keys_list),
                   "gone": gone, "raw_lines": raw_lines,
                   "fraction": fraction, "iter_bad_rows": cap.count,
                   "git_head": _git_head()}
        fh.write(_canonical(summary) + "\n")
    print(f"hashret-delta-arm: arm={arm} seed={seed} keys={len(keys_list)} "
          f"gone={gone} raw_lines={raw_lines} iter_bad_rows={cap.count}")
    return 0


def spawn_delta_arm(args: list, env: dict, out: Path) -> int:
    """子进程接缝(照 _spawn_arm,#2363 §2)。公开测试缝(r1 P2-8,照
    SPAWN_BUILD 判例:私名补丁基线闸禁 monkeypatch 私名,测试替身一律
    setattr 到这个公开名;生产路径只读)。"""
    log = open(out.with_suffix(".stdout.log"), "w")
    try:
        proc = subprocess.run(
            [sys.executable, str(_SCRIPTS / "bench_equiv.py"),
             "hashret-delta-arm", *args],
            env=env, stdout=log, stderr=subprocess.STDOUT)
    finally:
        log.close()
    return proc.returncode


def _delta_v1_checks(dump_path: Path, cmp_path: Path, seed: int,
                     info: dict) -> tuple:
    """单元 A 的 v1-only 校验(#2363 判据 A2 / A3):dump 可读、键数三方
    一致(dump 行数 == 抽样键数 == 摘要 keys)、输入行数 == v1 根 raw 总
    行数(raw 只存 new / changed,而输入里每行恰是某键当天的 new /
    changed 组,两口径应相等)、无键查空(这批键全都喂过,v1 里每个都
    该有 stats 行,no_hit 非 0 = A3 恒真式上补的真检查,r1 P2-3)。写
    delta-cmp-<seed>.json(§3 形状):arms 标 v1(单元 B 写 both,免得
    与 B1 通过件混淆,r1 P2-2),diff 与两臂逐键比对计数在 v1-only 无对
    臂,记 null / 0,单元 B 起填数。退 (2, None) = 前置不对,(1, cmp) =
    行数有差或查空,(0, cmp) = 全同。"""
    summary, rows = _read_dump(dump_path)

    def _bad(msg: str):
        print(f"hashret-delta: seed {seed} {msg},退 2", file=sys.stderr)
        return 2, None

    if not isinstance(summary, dict) \
            or summary.get("kind") != "hashret-delta-summary":
        return _bad("dump 末行不是 hashret-delta-summary")
    if summary.get("keys") != len(info["keys"]) \
            or len(rows) != len(info["keys"]):
        return _bad(f"dump 键数不符(dump 行 {len(rows)} / 摘要 "
                    f"{summary.get('keys')} / 抽样 {len(info['keys'])})")
    if summary.get("iter_bad_rows"):
        return _bad(f"iter_rows 读回坏行 {summary['iter_bad_rows']}")
    raw_cmp = "same" if summary.get("raw_lines") == info["raw_lines_in"] \
        else "diff"
    no_hit = sum(1 for r in rows if not r.get("hits"))
    cmp = {"kind": "hashret-delta-cmp", "seed": seed, "arms": "v1",
           "diff": None,             # v1-only 无对臂;单元 B 两臂起填数
           "raw_cmp": raw_cmp,
           "checks": {"ev": 0, "stats": 0, "ret": 0, "no_hit": no_hit},
           "raw_lines_in": info["raw_lines_in"]}
    cmp_path.write_text(_canonical(cmp) + "\n", encoding="utf-8")
    if raw_cmp == "diff":
        print(f"hashret-delta: seed {seed} raw 行数不符(输入 "
              f"{info['raw_lines_in']} / 根 {summary.get('raw_lines')})",
              file=sys.stderr)
        return 1, cmp
    if no_hit:
        print(f"hashret-delta: seed {seed} 查无命中键 {no_hit} 个,"
              "退 1", file=sys.stderr)
        return 1, cmp
    return 0, cmp


def cmd_hashret_delta(raw, out, *, fraction, seeds, drop_from,
                      drop) -> int:
    """hashret-delta(#2363):codelake 真 raw 造逐日纪元,v1 留档根归档
    + dump + 行数校验,每发(种子)一个子目录。单元 A 只有 v1 臂;v2 臂
    (带清单根)与两臂 §8.1 比对等 S3–S6 合入后由单元 B 补。退码照
    hashret-equiv:0 全同 / 1 有差异 / 2 前置不对。"""
    raw_dir, out_dir = Path(raw), Path(out)
    out_dir.mkdir(parents=True, exist_ok=True)
    worst = 0
    for seed in seeds:
        seed_dir = out_dir / f"seed-{seed}"
        root_v1 = seed_dir / "root-v1"
        if root_v1.exists():
            print(f"hashret-delta: seed {seed} 留档根 {root_v1} 已存在,"
                  "换 --out 或先移走,退 2", file=sys.stderr)
            return 2
        keys_base = seed_dir / "keys" / f"{_DELTA_SOURCE}.txt.strkeys.lmdb"
        try:
            info = _delta_build_epochs(raw_dir, keys_base, fraction=fraction,
                                       seed=seed, drop_from=drop_from,
                                       drop=drop)
        except (FileNotFoundError, ValueError) as exc:
            print(f"hashret-delta: seed {seed} raw 日文件认不出({exc}),"
                  "退 2", file=sys.stderr)
            return 2
        keys_file = seed_dir / "keys.txt"
        keys_file.write_text("\n".join(info["keys"]) + "\n",
                             encoding="utf-8")
        dump_path = seed_dir / "dumps" / f"delta-v1-{seed}.ndjson"
        dump_path.parent.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        # 两根都不碰真数据目录;sorted feed 不设 = 缺省开,与生产一致
        env["IP_RADAR_DATA_DIR"] = str(seed_dir / "data-v1")
        env.pop("IP_RADAR_RETENTION_SORTED_FEED", None)
        try:                     # 日名已过 _is_raw_name,这里只会是防御
            next_day = (date.fromisoformat(info["days"][-1])
                        + timedelta(days=1)).isoformat()
        except ValueError:
            print(f"hashret-delta: seed {seed} 日名不是 ISO "
                  f"({info['days'][-1]}),退 2", file=sys.stderr)
            return 2
        rc_arm = spawn_delta_arm(
            ["--base", str(keys_base), "--root", str(seed_dir / "root-v1"),
             "--keys", str(keys_file), "--out", str(dump_path),
             "--arm", "v1", "--seed", str(seed),
             "--fraction", str(fraction), "--gone", str(info["gone"]),
             "--days", str(len(info["days"])),
             "--round-base", f"{info['days'][0]}T12:00:00Z",
             "--now", f"{next_day}T12:00:00Z"],
            env, dump_path)
        # 两根的子进程都退了再删纪元目录,下一轮之前清,免得 dev/ 涨大
        # (#2363 §1;留档根与 dump 保留到票关满 24 小时)
        shutil.rmtree(seed_dir / "keys", ignore_errors=True)
        rc_seed, cmp = _delta_v1_checks(
            dump_path, seed_dir / f"delta-cmp-{seed}.json", seed, info)
        print(f"bench-equiv: hashret-delta seed={seed} arms=v1 "
              f"keys={len(info['keys'])} gone={info['gone']} "
              f"raw_cmp={cmp['raw_cmp'] if cmp else 'n/a'}")
        if rc_arm != 0:
            print(f"hashret-delta: seed {seed} v1 臂子进程退 {rc_arm},"
                  "退 2", file=sys.stderr)
            return 2
        worst = max(worst, rc_seed)
    return worst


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
        help="键表两臂逐键等价门(#2278):子进程双 dump(#2282),"
             "开关关 / 开各起一个子进程各查一遍、各落一份 dump,父进程"
             "比行;两臂区别只在子进程环境变量")
    he.add_argument("--data", required=True, help="镜像副本目录(只读)")
    he.add_argument("--samples", required=True,
                    help="hashret-samples 的样本 jsonl")
    he.add_argument("--samples-summary", required=True,
                    help="hashret-samples 的摘要 json(校验样本 sha256)")
    he.add_argument("--table", required=True,
                    help="H1 的表目录:表根(含 keytable.keys.ptr)或平铺的"
                         "纪元目录(自带 meta.json,父目录要能放 ptr)")
    he.add_argument("--arm", choices=("old-vs-new", "old-vs-old"),
                    default="old-vs-new",
                    help="old-vs-old = 两臂都关,自检必须 diff=0")
    he.add_argument("--only-layer", type=int, choices=(1, 2, 3), default=None)
    he.add_argument("--limit", type=int, default=None,
                    help="只跑排序后前 K 条(每键耗时外推用;样本按键升"
                         "序,K 条偏向一类键,外推不是全程均值)")
    he.add_argument("--ledger-out", default=None,
                    help="逐键台账 jsonl(证据不灭失)")
    he.add_argument("--dumps-dir", default=None,
                    help="两臂 dump 与子进程日志的落点(缺省临时目录)")
    ha = sub.add_parser(
        "hashret-arm",
        help="由 hashret-equiv 起的子进程入口(#2282):单臂查一遍落 dump;"
             "臂只看环境变量(IP_RADAR_KEYTABLE=1 开 / =0 关)")
    ha.add_argument("--data", required=True, help="镜像副本目录(只读)")
    ha.add_argument("--keys", required=True,
                    help="键清单 jsonl(每行 {layer,key})")
    ha.add_argument("--out", required=True,
                    help="dump 落点:结果行 + hashret-arm-summary 摘要行")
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
    hdl = sub.add_parser(
        "hashret-delta",
        help="哈希留档对拍(#2363):真 raw 日文件造逐日证据索引纪元,喂 "
             "v1 留档根归档 + dump + 行数校验;v2 臂(带清单根)与两臂比对 "
             "由单元 B(S3–S6 合入后)补")
    hdl.add_argument("--raw", required=True,
                     help="raw 日文件目录(<ISO日>.jsonl.gz,只读)")
    hdl.add_argument("--out", required=True,
                     help="工作目录:纪元、留档根、dump、比对输出都落这里")
    hdl.add_argument("--fraction", type=float, default=0.1,
                     help="键抽样率:sha256(标准写法)摘要前 8 字节 / 2^64 "
                          "< fraction")
    hdl.add_argument("--seeds", default="1",
                     help="逗号分隔的种子(如 1,2,3;每发一个子目录)")
    hdl.add_argument("--arms", default="v1", choices=("v1",),
                     help="单元 A 只有 v1;v2 / both 等 S3–S6 合入(单元 B)")
    hdl.add_argument("--drop-from", type=int, default=5,
                     help="消失集从第几天起(1 基,「第 N 天」)")
    hdl.add_argument("--drop", type=float, default=0.01,
                     help="消失集抽取率(按种子可重复)")
    hda = sub.add_parser(
        "hashret-delta-arm",
        help="由 hashret-delta 起的子进程入口(#2363):逐日推进 ptr 归档,"\
             "然后 RetentionReader 逐键 lookup 落 dump")
    hda.add_argument("--base", required=True,
                     help="证据索引 base(不带纪元后缀,旁边是 .ptr)")
    hda.add_argument("--root", required=True, help="留档根目录")
    hda.add_argument("--keys", required=True,
                     help="键清单(每行一个标准写法,按键排序)")
    hda.add_argument("--out", required=True,
                     help="dump 落点:结果行 + hashret-delta-summary 摘要行")
    hda.add_argument("--arm", required=True, help="臂名(v1;v2 单元 B)")
    hda.add_argument("--seed", type=int, required=True)
    hda.add_argument("--fraction", type=float, required=True)
    hda.add_argument("--gone", type=int, required=True,
                     help="消失键数(父进程造纪元时算好传入)")
    hda.add_argument("--days", type=int, required=True,
                     help="raw 日文件数(= 纪元数)")
    hda.add_argument("--round-base", required=True,
                     help="第 0 天的 round_at(ISO Z,第 D 天 = 加 D 天)")
    hda.add_argument("--now", required=True,
                     help="dump 的 ret 计算时钟(ISO Z,两臂同值)")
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
    if a.cmd == "hashret-arm":
        return cmd_hashret_arm(Path(a.data), Path(a.keys), Path(a.out))
    if a.cmd == "hashret-equiv":
        return cmd_hashret_equiv(
            Path(a.data), Path(a.samples), Path(a.samples_summary),
            Path(a.table), arm=a.arm, only_layer=a.only_layer,
            limit=a.limit,
            ledger_out=Path(a.ledger_out) if a.ledger_out else None,
            dumps_dir=Path(a.dumps_dir) if a.dumps_dir else None)
    if a.cmd == "hashret-delta":
        return cmd_hashret_delta(
            Path(a.raw), Path(a.out), fraction=a.fraction,
            seeds=[int(s) for s in a.seeds.split(",")],
            drop_from=a.drop_from, drop=a.drop)
    if a.cmd == "hashret-delta-arm":
        return cmd_hashret_delta_arm(
            Path(a.base), Path(a.root), Path(a.keys), Path(a.out),
            arm=a.arm, seed=a.seed, fraction=a.fraction, gone=a.gone,
            days=a.days, round_base=a.round_base, now=a.now)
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
