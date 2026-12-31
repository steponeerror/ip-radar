#!/usr/bin/env python3
"""五族基线量具(五族三格样本 + 三档计时,#2220,父票 #2195「提速 100 倍」)。

只读:数据目录零写入(writes_seen 自证,跑前后各记一遍每个文件的
(mtime_ns, size),不一致退 1)。`sample` 子命令给各族抽地址 / 键、
分类分格存 JSON;`run` 子命令按今天逐源查询路径对样本计时。

三档的含义(run --tiers,设计稿 §10):
  hot         热态——样本连查 3 轮,只留第 2、3 轮(第 1 轮只负责把页
              缓存焐热);
  cache       缓存层档——保温轮跑完再清页缓存,每个样本只查一次
              (服务器约 0.53 ms 一次缺页;开发机没有服务器的 SSD 缓存
              层,这一档在开发机的数只能当上界参考);PR-B。
  first-touch 首触——每个样本查之前把所有库的页缓存清光(服务器冷读,
              约 31.3 ms 一次缺页)。

三格规则(待裁点 R2 的(甲)口径,设计稿 §10 原文的「未命中 = 没有
任何源持有证据」在本地数据上分不开——随机公网 IPv4 个个命中 4–5 个富化
源,见任务书 §4.1):按非富化源命中数 n_sparse 分,0 → miss、1–2 → few、
≥3 → many。富化名单 = 设计稿 §3.1 的 8 个封闭名字(模块常数
DENSE_NAMES,裁决 R1)。每格上限 --n-hit:miss 由 --n-miss 定、全量保留,
few / many 每格截到 n_hit(cells_hist 仍全量计数,证据不丢);已入格的
样本同时存 n_all / n_dense / n_sparse,换分格规则不用重新分类。

输出 schema `bench-family-baseline-samples-v1`:{schema, seed, git_head,
epochs, epochs_md5, dense_names, cell_rule, families};每族 = miss / few /
many 三个样本列表 + classified(random / candidates / query_errors 计数)+
cells_hist(n_sparse 直方图 0..4、5+)+ short(few / many 凑够 null,
不够写明;miss 由 --n-miss 定、恒够,不设 short)。

确定性:同数据同种子 → 两份文件逐字节相同。随机数只用一个
random.Random(seed);源遍历一律按源名字母序;不依赖 PYTHONHASHSEED。

键三族(domain / url / hash):未命中键由 gen_miss_keys 造
(.invalid 保留顶级域,任何源都不会有),命中候选由
bench_query_speed.sample_key_type 从带键源抽真实键,按带键源命中数分格
(键没有富化源的概念,n_all = n_sparse = 带键源命中数,n_dense = 0,
待裁点 R2 对键族无分歧);run 对键族走 registry.lookup_key,缓存层档
(cache)在保温轮跑完后再清页缓存、每样本只查一次——开发机没有服务器的
SSD 缓存层,这一档在开发机的数只能当上界参考。

现成实现:抽样复用 bench_query_speed.sample_random_ips / _key_to_ip /
sample_hit_ips / sample_key_type 的游标读法与 bench_equiv.sample_random_v6 /
_epochs_fingerprint / _git_head、ipdb._warm.warm_files,只 import 不改;
新写的只有「分类 + 分格 + 落盘 + 三档循环 + 报表」(任务书 §3)。

用法:
  python3 bench_family_baseline.py sample --data <数据目录> \
      --families ipv4,ipv6 --n-miss 1000 --n-hit 60 --n-candidates 4000 \
      --seed 2220 --out samples.json
  python3 bench_family_baseline.py run --data <数据目录> \
      --samples samples.json --tiers hot,first-touch --limit 30 \
      --seed 2220 --out result.json
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
import time
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPTS))
_BACKEND = _SCRIPTS.parent / "backend"
sys.path.insert(0, str(_BACKEND))

import bench_query_speed as bqs  # noqa: E402  (复用抽样与 _key_to_ip)
import bench_equiv as be  # noqa: E402  (复用 v6 抽样与纪元指纹)

SCHEMA = "bench-family-baseline-samples-v1"
RUN_SCHEMA = "bench-family-baseline-v1"

# 计时入口做成模块级可替换,测试里 monkeypatch 成假时钟
_perf_ns = time.perf_counter_ns
_cpu_ns = time.process_time_ns

# 三档固定顺序(doc 与打印都用它; tiers 参数可只取子集)
TIER_ORDER = ("hot", "cache", "first-touch")
CELL_ORDER = ("miss", "few", "many")
IP_FAMILIES = ("ipv4", "ipv6")
KEY_FAMILIES = ("domain", "url", "hash")  # 五族的后三族(#2220)

# 富化源名单(设计稿 §3.1 封闭集合;裁决 R1。名单写进输出 dense_names)
DENSE_NAMES = frozenset({
    "dbip_city", "geolite_city", "ipinfo_lite", "sapics_origin_asn",
    "rir_delegated", "rir_org", "rir_abuse", "sapics_user_country"})

CELL_RULE = ("n_sparse 0→miss, 1-2→few, ≥3→many(按非富化源命中数分;"
             "富化名单见 dense_names,待裁点 R2 的(甲)口径)")

_HIST_KEYS = ("0", "1", "2", "3", "4", "5+")


def cell_of(n_sparse: int) -> str:
    """三格规则分格(R2 甲口径;常数只写在这一处)。"""
    if n_sparse <= 0:
        return "miss"
    if n_sparse <= 2:
        return "few"
    return "many"


def classify(registry, ip: str, query_errors: list | None = None) -> dict:
    """逐启用源 query,与 Registry.collect 的循环体同一口径(单源抛错 =
    该源缺席);返回命中计数与按源名排序的非富化命中名单。"""
    n_all = n_dense = 0
    sparse_hits: list[str] = []
    for source in sorted(registry.enabled_sources(), key=lambda s: s.name):
        try:
            raw = source.query(ip)
        except Exception:
            if query_errors is not None:
                query_errors.append(source.name)
            continue
        if not raw:
            continue
        n_all += 1
        if source.name in DENSE_NAMES:
            n_dense += 1
        else:
            sparse_hits.append(source.name)
    return {"key": ip, "n_all": n_all, "n_dense": n_dense,
            "n_sparse": n_all - n_dense, "sparse_hits": sorted(sparse_hits)}


def gen_miss_keys(rng: random.Random, n: int, key_type: str) -> list[str]:
    """键三族未命中键:.invalid 是保留顶级域,任何源都不会有;h / h2
    是 64 位的 16 位十六进制,h256 是 256 位的 64 位十六进制。每个键
    都过 _keys.recognize 自证规范写法(k.value == k)。

    ipdb 只许在这里延迟导入:ipdb/__init__ 一进来就 build_default_registry
    (_registry.py 的 default = build_default_registry()),数据目录在 import
    期从 IP_RADAR_DATA_DIR 定死;模块级导入会在 cmd_sample/cmd_run 还没
    设好 --data 对应的 env 之前把注册表绑到错误的目录上(2026-12-31
    键族冒烟全部 read_ptr=None 的根因)。"""
    from ipdb import _keys

    out: list[str] = []
    for _ in range(n):
        h = f"{rng.getrandbits(64):016x}"
        if key_type == "domain":
            k = f"{h}.invalid"
        elif key_type == "url":
            h2 = f"{rng.getrandbits(64):016x}"
            k = f"http://{h}.invalid/{h2}.html"
        elif key_type == "hash":
            k = f"sha256:{rng.getrandbits(256):064x}"
        else:
            raise SystemExit(f"unknown key_type {key_type!r}")
        rec = _keys.recognize(k)
        if rec is None or rec.value != k:
            raise SystemExit(f"gen_miss_keys produced non-canonical {k!r}")
        out.append(k)
    return out


def classify_key(registry, key: str, query_errors: list | None = None) -> dict:
    """键三族分类:对每个带键库(has_keys)的启用源 query_key,非空算
    命中。键没有富化源的概念,所以 n_all = n_sparse = 带键源命中数、
    n_dense = 0(待裁点 R2 对键族无分歧);shape 与 classify 对齐,
    sparse_hits 不留名单(键分格只需要计数)。query_key 抛错记进
    query_errors(OCR-2245-2:与 IP 族 classify 同律,坏源和未命中
    在样本里要分得开)。"""
    n = 0
    for source in sorted(registry.enabled_sources(), key=lambda s: s.name):
        if not getattr(source, "has_keys", False):
            continue
        try:
            rows = source.query_key(key)
        except Exception:
            if query_errors is not None:
                query_errors.append(source.name)
            continue
        if rows:
            n += 1
    return {"key": key, "n_all": n, "n_dense": 0, "n_sparse": n,
            "sparse_hits": []}


def _active_key_mdb_paths(registry) -> list:
    """带键库的启用源现役纪元的键库 data.mdb(缓存层档 / 首触也要清
    键库的页缓存)。取法同 _active_data_mdb_paths,属性换 keys_base。"""
    from ipdb._sources._lmdb import env_dir, read_ptr
    paths = []
    for s in sorted(registry.enabled_sources(), key=lambda s: s.name):
        if not getattr(s, "has_keys", False):
            continue
        base = Path(s.keys_base)
        epoch = read_ptr(base)
        if epoch is None:
            continue
        p = env_dir(base, epoch) / "data.mdb"
        if p.is_file():
            paths.append(p)
    return paths


def scan_candidate_ips(registry, family: str, per_source: int = 200,
                       cap_scan: int = 200_000) -> list[str]:
    """真实库里的命中候选:照 bench_query_speed.sample_hit_ips 的读法
    (read_ptr → env_dir → open_env_read → 游标等距取键 → _key_to_ip),
    区别:按 family 选 _lmdb_base / _lmdb6_base;取该族有纪元的全部启用
    源(按源名字母序),不限于威胁类;只抽不分类。"""
    from ipdb._sources._lmdb import read_ptr, env_dir, open_env_read

    attr = "_lmdb_base" if family == "ipv4" else "_lmdb6_base"

    def _readable(s) -> bool:
        base = getattr(s, attr, None)
        return base is not None and read_ptr(base) is not None

    chosen = sorted((s for s in registry.enabled_sources() if _readable(s)),
                    key=lambda s: s.name)
    ips: list[str] = []
    for s in chosen:
        base = getattr(s, attr)
        epoch = read_ptr(base)
        env = open_env_read(env_dir(base, epoch))
        entries = env.stat().get("entries", 0)
        per = min(per_source, max(1, entries))
        step = max(1, entries // per)
        got = scanned = 0
        with env.begin() as txn:
            cur = txn.cursor()
            if cur.first():
                while cur.next() and got < per and scanned < cap_scan:
                    scanned += 1
                    if scanned % step:
                        continue
                    ip = bqs._key_to_ip(cur.key())
                    if ip is not None:
                        ips.append(ip)
                        got += 1
        # 句柄留在 open_env_read 的复用表里(仓内「旧 env 不显式 close」约定)
    return ips


def _dir_fingerprint(data: Path) -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    # lock.mdb 豁免:LMDB 只读环境每次开/关都会碰 lock.mdb 的读者登记页
    # (hash-retention 查询侧是每查开/关,_query.py lookup_all 的既定设
    # 计),mtime 随查询跳;量具只看证据面(data.mdb / ptr / epoch 目录),
    # 读者登记不算写(2026-12-31 键族冒烟 writes_seen=1 的根因)。
    for p in sorted(data.rglob("*")):
        if p.is_file() and p.name != "lock.mdb":
            st = p.stat()
            out[str(p)] = (st.st_mtime_ns, st.st_size)
    return out


def _hist_bucket(n_sparse: int) -> str:
    return str(n_sparse) if n_sparse < 5 else "5+"


def _load_registry(data) -> object:
    """装真注册表的唯一入口(cmd_* 的 registry=None 缺省路径)。
    测试打这条缝换假注册表(同 bench_equiv._load_registry 的现成口径),
    不在测试里 setattr 注册表模块的受监护名(#555 正门审计口径:
    setattr(regmod, "enabled_sources", …) 会被
    test_registry_front_door 当「绕过正门直写」拦下)。"""
    os.environ["IP_RADAR_DATA_DIR"] = str(data)
    from ipdb import _registry as reg
    reg.load_db()
    return reg


def cmd_sample(data, families, *, n_miss: int, n_hit: int,
               n_candidates: int, seed: int, out,
               registry=None) -> int:
    if isinstance(families, str):
        families = [f.strip() for f in families.split(",") if f.strip()]
    data, out = Path(data), Path(out)
    if registry is None:
        registry = _load_registry(data)
    rng = random.Random(seed)
    before = _dir_fingerprint(data)

    # 键三族的命中候选:sample_key_type 一次扫出 domain/url/hash 三型,
    # 三个键族共用一次扫描(每族各扫一遍重复量大);用到才算(纯 IP
    # 样本不多花这次扫描)
    keytype_cands: dict | None = None

    def _keytype_cands() -> dict:
        nonlocal keytype_cands
        if keytype_cands is None:
            keytype_cands = bqs.sample_key_type(
                registry, [], [], rng, per_type=n_candidates)
        return keytype_cands

    fam_docs: dict[str, dict] = {}
    for fam in families:
        if fam == "ipv4":
            random_keys = bqs.sample_random_ips(rng, n_miss)
        elif fam == "ipv6":
            random_keys = be.sample_random_v6(rng, n_miss)
        elif fam in KEY_FAMILIES:
            random_keys = gen_miss_keys(rng, n_miss, fam)
        else:
            raise SystemExit(f"unknown family {fam!r} "
                             "(ipv4 / ipv6 / domain / url / hash)")
        cells: dict[str, list] = {"miss": [], "few": [], "many": []}
        hist = dict.fromkeys(_HIST_KEYS, 0)
        errors: list[str] = []

        # IP 族:富化源命中数分格;键族:带键源命中数分格(classify_key)
        if fam in KEY_FAMILIES:
            classify_one = (lambda key: classify_key(registry, key,
                                                     query_errors=errors))
        else:
            classify_one = lambda key: classify(registry, key, errors)  # noqa: E731

        def _record(sample: dict) -> None:
            cell = cell_of(sample["n_sparse"])
            hist[_hist_bucket(sample["n_sparse"])] += 1
            # 每格上限 n_hit:miss 由 n-miss 定全量保留,few/many 截断;
            # hist 不截,证据不丢(评审 P1)
            if cell == "miss" or len(cells[cell]) < n_hit:
                cells[cell].append(sample)

        for key in random_keys:
            _record(classify_one(key))
        n_random = len(random_keys)
        if fam in KEY_FAMILIES:
            kt = _keytype_cands()
            cand_block = kt.get(fam) or {}
            candidates = list(cand_block.get("keys") or [])
            # 候选不够时要把原因写进 short,坏源与没带键源分得开
            # (OCR-2245-r2-4/5)
            cand_reason = kt.get(f"{fam}_reason")
            kerr = kt.get("key_source_errors") or []
            if kerr:
                # 候选为空时 cand_reason 是 None,别拼出字面量 "None(...)"
                bad = f"坏源: {','.join(e['source'] for e in kerr)}"
                cand_reason = f"{cand_reason}({bad})" if cand_reason else bad
        else:
            cand_reason = None
            candidates = scan_candidate_ips(registry, fam)[:n_candidates]
        n_cand_classified = 0
        for key in candidates:
            if len(cells["few"]) >= n_hit and len(cells["many"]) >= n_hit:
                break
            n_cand_classified += 1
            _record(classify_one(key))
        short = {"miss": None, "few": None, "many": None}
        for cellname in ("few", "many"):
            got = len(cells[cellname])
            if got < n_hit:
                tail = f";{cand_reason}" if cand_reason else ""
                short[cellname] = (f"候选 {len(candidates)} 个用完,"
                                   f"只凑到 {got}/{n_hit}{tail}")
        fam_docs[fam] = {
            "miss": cells["miss"], "few": cells["few"], "many": cells["many"],
            "classified": {"random": n_random,
                           "candidates": n_cand_classified,
                           "query_errors": len(errors)},
            "cells_hist": hist, "short": short}
        extra = f" (classified random={n_random} candidates={n_cand_classified})"
        shorts = "".join(f" short={short[c]}" for c in ("few", "many")
                         if short[c])
        print(f"bench-family-baseline: sample {fam} "
              f"miss={len(cells['miss'])} few={len(cells['few'])} "
              f"many={len(cells['many'])}{extra}{shorts}")

    epochs, epochs_md5 = be._epochs_fingerprint(registry)
    doc = {"schema": SCHEMA, "seed": seed, "git_head": be._git_head(),
           "epochs": epochs, "epochs_md5": epochs_md5,
           "dense_names": sorted(DENSE_NAMES), "cell_rule": CELL_RULE,
           "families": fam_docs}
    # 先自证再落盘:不过就不写,免得脏样本留在 --out 上(T02/T03 拿去用
    # 不知道是脏的;评审 P2)。删除也要计(评审 OCR-4)
    after = _dir_fingerprint(data)
    writes_seen = (len(set(before) - set(after))
                   + sum(1 for k, v in after.items() if before.get(k) != v))
    print(f"bench-family-baseline: sample writes_seen={writes_seen}")
    if writes_seen:
        print("自证不过:数据目录有文件在跑期间被写入或删除,不许迁就",
              file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    os.replace(tmp, out)
    print(f"bench-family-baseline: sample done families={','.join(families)} "
          f"seed={seed} out={out}")
    return 0


# ── run:三档计时(T02)───────────────────────────────────────────


def _host_section() -> dict:
    import platform
    mem_avail = None
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    mem_avail = int(line.split()[1])
                    break
    except OSError:
        pass
    return {"nproc": os.cpu_count(), "mem_available_kb": mem_avail,
            "platform": platform.platform()}


# KEY 词根太宽:KEY_REVERSE_INDEX / KEY_ROWS_INLINE 这些是配置开关,
# 不是密钥,全剔会让 env 证据看不出键族是在哪种开关组合下量的
# (OCR-2245-r5-2)
_SECRET_RE = re.compile(r"SECRET|PASSWORD|TOKEN|(API|PRIVATE|ACCESS)_KEY|JWT",
                        re.I)


def _env_section() -> dict:
    # IP_RADAR_ 前缀下有 IP_RADAR_API_JWT_SECRET / IP_RADAR_ADMIN_PASSWORD
    # 等管理密钥(ops 链一律在拉起前 unset 的那类),结果文件会当证据
    # 流转,密钥类变量不许落盘(OCR-2245-1)。
    return {k: os.environ[k] for k in sorted(os.environ)
            if k.startswith("IP_RADAR_") and not _SECRET_RE.search(k)}


def _empty_stats() -> dict:
    """空格(样本 0 个)的占位行:不查、字段全 None,报表照列。"""
    return {"n": 0, "p50_ms": None, "p90_ms": None, "p99_ms": None,
            "max_ms": None, "mean_ms": None, "cpu_p50_ms": None,
            "majflt_mean": None, "read_kib_mean": None,
            "valid_ratio": None}


def _hot_tier(keys: list[str], seed: int, *, lookup) -> dict:
    """热态:连查 3 轮,每轮用 random.Random(seed) 打乱顺序;只留第 2、
    3 轮过 _stats_from_ns(第 1 轮只负责焐热),CPU 另记一个 p50。"""
    wall: list[int] = []
    cpu: list[int] = []
    for _round in range(3):
        order = list(keys)
        # 种子随轮次派生:同一个 seed 三轮同序的话,shuffle 等于没重排
        # (OCR-2240-r3-3);仍保持同种子逐字节确定
        random.Random(seed + _round).shuffle(order)
        for key in order:
            t0 = _perf_ns()
            c0 = _cpu_ns()
            lookup(key)
            c1 = _cpu_ns()
            t1 = _perf_ns()
            if _round >= 1:
                wall.append(t1 - t0)
                cpu.append(c1 - c0)
    st = _empty_stats()
    st.update(bqs._stats_from_ns(wall))
    st["cpu_p50_ms"] = bqs._stats_from_ns(cpu)["p50_ms"]
    return st


def _cold_tier(registry, keys: list[str], paths, *,
               warm_first: bool, lookup=None, refresh, release_flat) -> dict:
    """清缓存档的公共体(first-touch 与 cache 共用;cache 先保温再清,
    warm_first=True)。每个样本查之前 _drop_page_cache;lookup 缺省
    registry.lookup(键三族传 lookup_key,PR-B)。每 25 个样本抽 1 个
    在清完之后量一次常驻比例(≤0.5 才算有效,
    口径照 bench_query_speed._cold_round_checks);前后各取一次
    _io_snapshot,差值 = 这一查的主缺页和读字节。

    每次清页缓存前先 close_read_envs(OCR-2240-1,同
    bench_query_speed._run_cold_round 的冷态口径):load_db 挂着的只读
    LMDB env 一直 mmap 着,不先解映射 fadvise DONTNEED 逐不掉热页,
    first-touch 会量成「热页零缺页」;FlatReader 的 mmap 同理
    (release_flat,OCR-2245-r5-1),解映射后数据页缺页落在查里(冷读语义);
    env / FlatReader 句柄本身的重建在 io0 之前做完(见下段)。

    关掉之后不能让重开落在计时窗里(OCR-2240-r2-1):lookup 内部的
    open_env_read 复活路径会冷读全部现役库的 meta 页,每样本一次都算
    进 wall / majflt;生产语义是「env 常开、数据页冷」,所以每样本在
    io0 / t0 之前把现役 env 重开好(只碰 meta 页),与 _run_cold_round
    整批只付一次重开的口径对齐。"""
    from ipdb._sources import _lmdb as _l
    if warm_first:
        from ipdb import _warm
        _l.close_read_envs()
        release_flat()
        bqs._drop_page_cache(paths)
        _warm.warm_files(paths)
        _l.close_read_envs()
        release_flat()
        bqs._drop_page_cache(paths)
    wall: list[int] = []
    majflts: list[int] = []
    read_kib: list[float] = []
    ratios: list[float] = []
    for i, key in enumerate(keys):
        _l.close_read_envs()
        release_flat()
        bqs._drop_page_cache(paths)
        if i % 25 == 0:
            rs = bqs._resident_stats(paths)
            if rs.get("resident_ratio") is not None:
                ratios.append(rs["resident_ratio"])
        # env 重开与源槽刷新同在 refresh() 里做(OCR-2240-r3-2):
        # close_read_envs 不碰源对象,槽里 _reader4/_reader6 还指着已关
        # 的旧 env,不刷的话计时窗内 registry.lookup 会逐源抛 lmdb.Error
        # 走 _reopen_after_fault;r2-1 时代先于 refresh 的独立重开循环
        # 与 refresh() 打开的目录集合完全相同(open_env_read 按路径幂等),
        # 纯平行旧路径,已删
        refresh()

        io0 = bqs._io_snapshot()
        t0 = _perf_ns()
        (lookup or registry.lookup)(key)
        t1 = _perf_ns()
        io1 = bqs._io_snapshot()
        wall.append(t1 - t0)
        majflts.append(io1["majflt"] - io0["majflt"])
        rb0, rb1 = io0.get("read_bytes"), io1.get("read_bytes")
        if rb0 is not None and rb1 is not None:
            read_kib.append((rb1 - rb0) / 1024)
    st = _empty_stats()
    st.update(bqs._stats_from_ns(wall))
    st["majflt_mean"] = round(sum(majflts) / len(majflts), 4)
    st["read_kib_mean"] = (round(sum(read_kib) / len(read_kib), 4)
                           if read_kib else None)
    st["valid_ratio"] = (round(sum(1 for r in ratios if r <= 0.5)
                               / len(ratios), 4) if ratios else None)
    return st


def cmd_run(data, samples_path, *, tiers: str, families=None, limit=None,
            seed: int, out, arm: str = "today",
            allow_epoch_drift: bool = False, registry=None) -> int:
    data, samples_path, out = Path(data), Path(samples_path), Path(out)
    tier_list = [t.strip() for t in tiers.split(",") if t.strip()]
    unknown = [t for t in tier_list if t not in TIER_ORDER]
    # OCR-2240-r6-2:--tiers 传空串 / 只有逗号时 tier_list=[] 会静默落盘
    # 空 results 退 0;与 unknown 同一处拦下,stderr 一行 + 退 2。
    if not tier_list or unknown:
        print(f"bench-family-baseline: tiers={tiers!r} 为空或含未知档 "
              f"{unknown} (hot/cache/first-touch)", file=sys.stderr)
        return 2
    # 分母口径:--arm today 缺省在 import 注册表之前关掉 SEGTABLE
    # (设计稿 §10;--arm merged 原样不动,合并表臂以后用)
    if arm == "today":
        prev = os.environ.get("IP_RADAR_SEGTABLE")
        if prev != "0":
            print(f"bench-family-baseline: note IP_RADAR_SEGTABLE={prev!r} "
                  "已按分母口径关掉")
        os.environ["IP_RADAR_SEGTABLE"] = "0"
    if registry is None:
        registry = _load_registry(data)

    doc_in = json.loads(samples_path.read_text())
    # OCR-2240-2:run 自己的 result JSON(bench-family-baseline-v1)也带
    # epochs_md5,不校验 schema 指错文件会在 families 处炸裸 KeyError。
    if doc_in.get("schema") != SCHEMA:
        raise SystemExit(f"样本文件 schema={doc_in.get('schema')!r} 不是 "
                         f"{SCHEMA!r},先用 sample 子命令重抽")
    epochs, epochs_md5 = be._epochs_fingerprint(registry)
    epoch_drift = doc_in.get("epochs_md5") != epochs_md5
    if epoch_drift and not allow_epoch_drift:
        print("样本文件的纪元和数据现算的不一致,数据纪元变了,重新 sample"
              "(或带 --allow-epoch-drift)", file=sys.stderr)
        return 2

    fam_all = doc_in["families"]
    if isinstance(families, str):
        families = [f.strip() for f in families.split(",") if f.strip()]
    # OCR-2240-3:--families 只是过滤,拼错族名会被静默丢掉并落盘空
    # results 退 0;跟 cmd_sample 同款直接报错。
    if families:
        unknown_f = [f for f in families if f not in fam_all]
        if unknown_f:
            raise SystemExit(f"unknown family {unknown_f} "
                             f"(样本文件里有: {sorted(fam_all)})")
    fam_list = sorted(fam_all) if not families else \
        [f for f in sorted(fam_all) if f in families]

    before = _dir_fingerprint(data)
    # 键库的 data.mdb 也要进清页缓存清单(键族首触 / cache 不清键库等于
    # 没清;IP 族多清键库无害)
    # 扁平读派生件也吃页缓存(FlatReader 是 mmap);不并进清单,勾了
    # flat_array 的源在冷档量到的是热页,且 _resident_stats 看不见
    # (OCR-2245-r4-1,取法用现成的 _warm.flat_files)
    from ipdb import _warm
    paths = (bqs._active_data_mdb_paths(registry)
             + _active_key_mdb_paths(registry)
             + [str(p) for p in _warm.flat_files(registry.enabled_sources())])
    # 冷档每样本把源槽刷回新 env,重开开销留在计时窗外(OCR-2240-r3-2)
    from ipdb._sources import _flatarray as _farr
    from ipdb._sources import _lmdb as _l

    def refresh() -> None:
        # 镜像 SourceBase._load_body 槽段:先 ptr 判定 → disjoint 标志 →
        # open_env_read → 写槽(→ 扁平槽);改一处要改两处,守卫扫不到这里。
        # 只把源槽 _reader4/_reader6 刷回重开的 env,不走 load():load()
        # 开头的 cleanup_stale 是启动期清理(iterdir + rmtree),每个冷样本
        # ×每源跑一遍违背「数据目录零写入」契约,也白付目录扫描
        # (OCR-2240-r5-2);扁平槽照 load() 的口径重建(ptr 同纪元才有)
        for s in registry.enabled_sources():
            # ── v4 槽 ──
            base4 = getattr(s, "_lmdb_base", None)
            if base4 is not None:
                epoch = _l.read_ptr(base4)
                if epoch is None:
                    s._set_reader4(None, False)
                else:
                    disjoint = _l.read_disjoint_flag(base4, epoch)
                    env = _l.open_env_read(
                        base4.parent / f"{base4.name}.{epoch}")
                    s._set_reader4(env, disjoint)
                    s._flat4 = (_farr.open_reader(
                        base4, source_name=s.name)
                        if "v4" in getattr(s, "flat_array", ()) else None)
            # ── v6 槽(OCR-2240-r6-1 / OCR-2245-r6-1;v6 判定独立于
            # v4 分支,OCR-2240-r7-1:v4 ptr 缺失不 continue 跳过 v6——
            # load() 的契约是「v4 缺 ≠ v6 缺」,v4 缺时仍走 _load_v6_side)。
            # close_read_envs 把 load() 经 _load_v6_side 开的 v6 env 一并
            # 关了,不刷的话 ipv6 冷档每样本首查都走 _query6 → lmdb.Error
            # → _reopen_after_fault,重开开销落在计时窗内。不走
            # load_v6_side_state:它开头的 cleanup_stale 是目录扫描 +
            # rmtree,违背「数据目录零写入」契约(同上不走 load() 的
            # 缘由)。open_env_read 在计时窗外的重开循环里调,meta 页
            # 冷读不算进读数(OCR-2240-r2-1 同口径)。
            base6 = getattr(s, "_lmdb6_base", None)
            if base6 is not None:
                e6 = _l.read_ptr(base6)
                if e6 is None:
                    s._set_reader6(None, False)
                else:
                    # 先 read_disjoint_flag 后 open_env_read,与 v4 分支
                    # 及 load_v6_side_state 文档序一致
                    disjoint6 = _l.read_disjoint_flag(base6, e6)
                    s._set_reader6(
                        _l.open_env_read(
                            base6.parent / f"{base6.name}.{e6}"),
                        disjoint6)

    def release_flat():
        # FlatReader 是 mmap ACCESS_READ,不解映射 DONTNEED 逐不掉扁平页
        # (OCR-2245-r5-1);load() 会重建 _flat4
        for s in registry.enabled_sources():
            flat = getattr(s, "_flat4", None)
            if flat is not None:
                flat.close()
                s._flat4 = None
    results: dict[str, dict] = {}
    for fam in fam_list:
        cells_doc = fam_all[fam]
        # 键族走 registry.lookup_key(签名不同,不能直接给 registry.lookup)
        lookup = registry.lookup if fam in IP_FAMILIES else registry.lookup_key
        results[fam] = {}
        if cells_doc.get("short"):
            # short 抄进结果,report 才能在 n 后面标括号说明(PR-A 的旧
            # 结果没有这个键,report 容忍)
            results[fam]["sample_meta"] = {"short": cells_doc["short"]}
        for cell in CELL_ORDER:
            samples = cells_doc.get(cell) or []
            if limit is not None:
                samples = samples[:limit]
            keys = [s["key"] for s in samples]
            results[fam][cell] = {}
            for tier in TIER_ORDER:
                if tier not in tier_list:
                    continue
                if not keys:
                    st = _empty_stats()
                elif tier == "hot":
                    st = _hot_tier(keys, seed, lookup=lookup)
                elif tier == "cache":
                    st = _cold_tier(registry, keys, paths, warm_first=True,
                                    lookup=lookup, refresh=refresh,
                                    release_flat=release_flat)
                else:
                    st = _cold_tier(registry, keys, paths, warm_first=False,
                                    lookup=lookup, refresh=refresh,
                                    release_flat=release_flat)
                results[fam][cell][tier] = st
                print(f"bench-family-baseline: run {fam} {cell} {tier} "
                      f"n={st['n']} p50={st['p50_ms']}ms "
                      f"p90={st['p90_ms']}ms "
                      + (f"majflt={st['majflt_mean']} "
                         + (f"valid={st['valid_ratio']:.2f}"
                            if st["valid_ratio"] is not None
                            else "valid=None")
                         if st.get("majflt_mean") is not None else ""))

    # 口径同仓内判法("v4" in flat_array):flat_array 缺省是空元组不是
    # None,is not None 判法会恒真(OCR-2240-r3-1)
    flat_sources = sum(1 for s in registry.enabled_sources()
                       if getattr(s, "flat_array", ()))
    doc = {"schema": RUN_SCHEMA, "arm": arm, "tiers": tier_list,
           "seed": seed, "git_head": be._git_head(), "epochs": epochs,
           "epochs_md5": epochs_md5, "epoch_drift": epoch_drift,
           "env": _env_section(), "host": _host_section(),
           "flat_sources": flat_sources, "results": results}
    # 只读自证,同 sample:不过不落盘(T03 拿去用的结果不能是脏的)
    after = _dir_fingerprint(data)
    writes_seen = (len(set(before) - set(after))
                   + sum(1 for k, v in after.items() if before.get(k) != v))
    doc["writes_seen"] = writes_seen
    print(f"bench-family-baseline: run writes_seen={writes_seen}")
    if writes_seen:
        print("自证不过:数据目录有文件在跑期间被写入或删除,不许迁就",
              file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    os.replace(tmp, out)
    print(f"bench-family-baseline: run done arm={arm} "
          f"families={','.join(fam_list)} tiers={','.join(tier_list)} "
          f"writes_seen={writes_seen} out={out}")
    return 0


# ── report:三档结果对照验收线(T02)────────────────────────────

# 分母口径 = 设计稿 §10 今天的验收线(单查询预算);hash 暂定是因为键
# 库还在增长,基准先给个后算的读数。ipv6 没有分母(基线不存在)。
DEFAULT_DENOMINATORS = {"ipv4": 248, "domain": 232, "url": 217, "hash": 257}


def cmd_report(results_paths, *, md, denominators=None) -> int:
    """把一份或多份 run 结果拼成对照表:行 = 结果里出现过的每个
    「族 × 格 × 档」(档照 TIER_ORDER 列满三行,没跑的档值写 —);
    多份 --result 同族以后面的覆盖前面的(打一行 note,同族不同轮
    比较时不迁就旧读数)。分母列固定报分母本身与 /100、/30 两档预算。"""
    denom = dict(DEFAULT_DENOMINATORS)
    if denominators:
        denom.update(json.loads(Path(denominators).read_text()))
    merged: dict[str, dict] = {}
    meta: dict[str, dict] = {}
    for rp in results_paths:
        doc = json.loads(Path(rp).read_text())
        # 与 cmd_run 同款:这份表是当证据流转的,喂进别的 JSON 会静默
        # 出一张空表退 0(OCR-2245-r4-2)
        if doc.get("schema") != RUN_SCHEMA:
            raise SystemExit(f"{rp}: schema={doc.get('schema')!r} 不是 "
                             f"{RUN_SCHEMA!r},只收 run 子命令的结果文件")
        for fam, cells in doc.get("results", {}).items():
            if fam in merged:
                print(f"bench-family-baseline: note {fam} 在多份结果里"
                      f"都出现,用后面的({Path(rp).name})")
            merged[fam] = cells
        for fam, cells in doc.get("results", {}).items():
            # 与 merged 同步覆盖:后面的文件没带 short 就清空,不借前一份的
            # 说明(OCR-2245-r2-3;混用 PR-A 旧结果时不把旧 n 贴错 short)
            meta[fam] = cells.get("sample_meta") or {}
    lines = [
        "# 五族基线对照表(bench-family-baseline run 结果)", "",
        "| 族 | 格 | 档 | n | p50 ms | p90 ms | 主缺页/查 |"
        " 分母 ms | 分母/100 | 分母/30 |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    nrows = 0
    for fam in sorted(merged):
        d = denom.get(fam)
        if d is None:
            # 补齐三格:列数不齐的表在部分渲染器 / awk、pandas 读表时会错位
            # (OCR-2245-r2-2)
            denom_cell = "无基线|—|—"
        else:
            note = "(暂定)" if fam == "hash" else ""
            denom_cell = f"{d}{note}|{d / 100:.2f}|{d / 30:.2f}"
        short_map = (meta.get(fam) or {}).get("short") or {}
        cells = merged[fam]
        for cell in CELL_ORDER:
            tiers_doc = cells.get(cell) or {}
            for tier in TIER_ORDER:
                st = tiers_doc.get(tier)
                if st is None:
                    n_cell = p50 = p90 = maj = "—"
                else:
                    n_cell = str(st["n"])
                    sh = short_map.get(cell)
                    if sh:
                        n_cell = f"{n_cell}({sh})"
                    p50 = _fmt_ms(st["p50_ms"])
                    p90 = _fmt_ms(st["p90_ms"])
                    maj = (_fmt_ms(st["majflt_mean"])
                           if st.get("majflt_mean") is not None else "—")
                lines.append(
                    f"| {fam} | {cell} | {tier} | {n_cell} | {p50} | "
                    f"{p90} | {maj} | {denom_cell} |")
                nrows += 1
    md_path = Path(md)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text("\n".join(lines) + "\n")
    print(f"bench-family-baseline: report rows={nrows} md={md_path}")
    return 0


def _fmt_ms(v) -> str:
    return f"{v:.2f}" if v is not None else "—"
def _bounded_int(lo: int):
    """argparse type:拒绝小于 lo 的整数(下界由调用点给;T07 先例)。"""
    def _f(s: str) -> int:
        v = int(s)
        if v < lo:
            raise argparse.ArgumentTypeError(f"must be >= {lo}")
        return v
    return _f


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="五族基线量具(#2220;sample 三格样本 / run 三档计时 "
                    "/ report 对照验收线)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("sample", help="抽三格样本文件")
    sp.add_argument("--data", required=True, help="数据目录(只读)")
    sp.add_argument("--families", default="ipv4,ipv6",
                    help="逗号分隔,ipv4 / ipv6 / domain / url / hash")
    sp.add_argument("--n-miss", type=int, default=1000)
    sp.add_argument("--n-hit", type=int, default=60)
    sp.add_argument("--n-candidates", type=int, default=4000)
    sp.add_argument("--seed", type=int, default=2220)
    sp.add_argument("--out", required=True, help="输出 JSON 路径")
    rp = sub.add_parser("run", help="对样本文件按三档计时")
    rp.add_argument("--data", required=True, help="数据目录(只读)")
    rp.add_argument("--samples", required=True, help="sample 产出的样本文件")
    rp.add_argument("--tiers", default="hot,first-touch",
                    help="逗号分隔,hot / cache / first-touch")
    rp.add_argument("--families", default=None,
                    help="只跑样本文件里的这几族(缺省全跑)")
    rp.add_argument("--limit", type=_bounded_int(1), default=None,
                    help="每格最多取 N 个样本(冒烟用;0 或负数拒)")
    rp.add_argument("--seed", type=int, default=2220)
    rp.add_argument("--arm", choices=("today", "merged"), default="today",
                    help="分母口径;today 缺省把 SEGTABLE 关掉")
    rp.add_argument("--allow-epoch-drift", action="store_true",
                    help="样本纪元对不上也照跑(结果里记 epoch_drift)")
    rp.add_argument("--out", required=True, help="输出 JSON 路径")
    tp = sub.add_parser("report", help="把 run 结果拼成对照验收线的表")
    tp.add_argument("--result", action="append", required=True,
                    help="run 产出的结果 JSON;可重复,同族后覆盖先")
    tp.add_argument("--denominators", default=None,
                    help="分母 JSON 文件(缺省 {" +
                         ", ".join(f"{k}: {v}" for k, v in
                                   DEFAULT_DENOMINATORS.items()) + "})")
    tp.add_argument("--md", required=True, help="输出 Markdown 路径")
    args = ap.parse_args(argv)
    if args.cmd == "sample":
        fams = [f.strip() for f in args.families.split(",") if f.strip()]
        return cmd_sample(args.data, fams, n_miss=args.n_miss,
                          n_hit=args.n_hit, n_candidates=args.n_candidates,
                          seed=args.seed, out=args.out)
    if args.cmd == "report":
        return cmd_report(args.result, md=args.md,
                          denominators=args.denominators)
    return cmd_run(args.data, args.samples, tiers=args.tiers,
                   families=args.families, limit=args.limit, seed=args.seed,
                   out=args.out, arm=args.arm,
                   allow_epoch_drift=args.allow_epoch_drift)


if __name__ == "__main__":
    sys.exit(main())
