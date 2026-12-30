#!/usr/bin/env python3
"""五族基线量具第一步:IP 两族三格样本文件(#2220,父票 #2195「提速 100 倍」)。

只读:数据目录零写入(writes_seen 自证,跑前后各记一遍每个文件的
(mtime_ns, size),不一致退 1)。本票只做 `sample` 子命令——给 IPv4 /
IPv6 各抽地址、逐启用源 query 分类,按「非富化源命中数」分成三格存一个
JSON;计时(`run` 子命令)归 T02,T02 会往这个文件里加 `run`。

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

现成实现:抽样复用 bench_query_speed.sample_random_ips / _key_to_ip /
sample_hit_ips 的游标读法与 bench_equiv.sample_random_v6 /
_epochs_fingerprint / _git_head,只 import 不改;新写的只有「分类 + 分格
+ 落盘」(任务书 §3)。

用法:
  python3 bench_family_baseline.py sample --data <数据目录> \
      --families ipv4,ipv6 --n-miss 1000 --n-hit 60 --n-candidates 4000 \
      --seed 2220 --out samples.json
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPTS))
_BACKEND = _SCRIPTS.parent / "backend"
sys.path.insert(0, str(_BACKEND))

import bench_query_speed as bqs  # noqa: E402  (复用抽样与 _key_to_ip)
import bench_equiv as be  # noqa: E402  (复用 v6 抽样与纪元指纹)

SCHEMA = "bench-family-baseline-samples-v1"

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
    for p in sorted(data.rglob("*")):
        if p.is_file():
            st = p.stat()
            out[str(p)] = (st.st_mtime_ns, st.st_size)
    return out


def _hist_bucket(n_sparse: int) -> str:
    return str(n_sparse) if n_sparse < 5 else "5+"


def cmd_sample(data, families, *, n_miss: int, n_hit: int,
               n_candidates: int, seed: int, out,
               registry=None) -> int:
    if isinstance(families, str):
        families = [f.strip() for f in families.split(",") if f.strip()]
    data, out = Path(data), Path(out)
    if registry is None:
        os.environ["IP_RADAR_DATA_DIR"] = str(data)
        from ipdb import _registry as reg
        reg.load_db()
        registry = reg
    rng = random.Random(seed)
    before = _dir_fingerprint(data)

    fam_docs: dict[str, dict] = {}
    for fam in families:
        if fam == "ipv4":
            random_ips = bqs.sample_random_ips(rng, n_miss)
        elif fam == "ipv6":
            random_ips = be.sample_random_v6(rng, n_miss)
        else:
            raise SystemExit(f"unknown family {fam!r} (ipv4 / ipv6)")
        cells: dict[str, list] = {"miss": [], "few": [], "many": []}
        hist = dict.fromkeys(_HIST_KEYS, 0)
        errors: list[str] = []

        def _record(sample: dict) -> None:
            cell = cell_of(sample["n_sparse"])
            hist[_hist_bucket(sample["n_sparse"])] += 1
            # 每格上限 n_hit:miss 由 n-miss 定全量保留,few/many 截断;
            # hist 不截,证据不丢(评审 P1)
            if cell == "miss" or len(cells[cell]) < n_hit:
                cells[cell].append(sample)

        for ip in random_ips:
            _record(classify(registry, ip, errors))
        n_random = len(random_ips)
        candidates = scan_candidate_ips(registry, fam)[:n_candidates]
        n_cand_classified = 0
        for ip in candidates:
            if len(cells["few"]) >= n_hit and len(cells["many"]) >= n_hit:
                break
            n_cand_classified += 1
            _record(classify(registry, ip, errors))
        short = {"miss": None, "few": None, "many": None}
        for cellname in ("few", "many"):
            got = len(cells[cellname])
            if got < n_hit:
                short[cellname] = (f"候选 {len(candidates)} 个用完,"
                                   f"只凑到 {got}/{n_hit}")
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


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="五族基线量具(#2220;sample 抽三格样本,run 归 T02)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("sample", help="抽 IP 两族三格样本文件")
    sp.add_argument("--data", required=True, help="数据目录(只读)")
    sp.add_argument("--families", default="ipv4,ipv6",
                    help="逗号分隔,ipv4 / ipv6")
    sp.add_argument("--n-miss", type=int, default=1000)
    sp.add_argument("--n-hit", type=int, default=60)
    sp.add_argument("--n-candidates", type=int, default=4000)
    sp.add_argument("--seed", type=int, default=2220)
    sp.add_argument("--out", required=True, help="输出 JSON 路径")
    a = ap.parse_args(argv)
    fams = [f.strip() for f in a.families.split(",") if f.strip()]
    return cmd_sample(a.data, fams, n_miss=a.n_miss, n_hit=a.n_hit,
                      n_candidates=a.n_candidates, seed=a.seed, out=a.out)


if __name__ == "__main__":
    sys.exit(main())
