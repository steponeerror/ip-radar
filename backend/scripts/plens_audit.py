"""`.plens` 旁表离线审计(#629;#575 步 3 验收伴生件)。

新格式嵌套库的查询只探 `.plens` 旁表列出的前缀长(backend/ipdb/_sources/
_lmdb.py `_plens_probe_set`)。读侧防护(缺表/坏表/纪元戳失配 → 退全范围)
防不住「可解析但不全」:表里少一层 = 那一层上的网段静默查不到。本脚本
只读扫库,把库里真实出现过的前缀长(数据键尾字节)收出来和旁表比对。

用法(容器内,见 MANUAL「机械盘部署」节):
  docker compose exec -w /app/backend ipradar python scripts/plens_audit.py
开发机对镜像副本跑:
  backend/.venv/bin/python backend/scripts/plens_audit.py --data-dir <目录>

逐族输出:源名、纪元、库里前缀长集合、表里集合、缺的层(库里 有/表里
无 = 静默漏查,失败)、多的层(只是多探空,提示)、纪元戳是否等于目录
纪元。退出码:任一「缺层」或「戳失配」→ 1;否则 0。缺表/坏表读侧本就
退全范围(安全),如实报不计失败。--json 输出机器可读(含跳过族明细);
人类可读输出只打印被审计的族,跳过族按原因计数进末行摘要。

纯只读:不写任何 sidecar、不触发 load()(不碰 cleanup_stale),与
backfill_disjoint(_lmdb.py)的写侧补齐件分工互补。
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# 数据键外的两个描述符键(_lmdb.rebuild_lmdb 提交段:payloads 本体 +
# pidx 反查,收进主库;test_same_start_store_both._data_keys 同款过滤)
_DESCRRIPTOR_KEYS = (b"payloads", b"pidx")
# 键宽判格式(#575 步 1):新格式 = 起点 4/16B + 前缀长尾字节 = 5/17;
# 旧格式 = 4/16。按族 ip_version 对照。
_NEW_WIDTH = {4: 5, 6: 17}
_OLD_WIDTH = {4: 4, 6: 16}


def _audit_family(base: Path, ip_version: int) -> dict:
    """审计一个族(v4 或 v6):返回 status + 逐族事实字段。

    status: no-env(ptr 缺,库从未建)| disjoint(不相交族,查询走
    快路径永不消费旁表,跳过)| empty(库无数据键)| old-format(旧
    键宽,无旁表语义)| unknown-width(键宽不认识,如实报)| ok(新
    格式嵌套族,真正比对)。"""
    from ipdb._sources._lmdb import (
        env_dir, open_env_read, parse_disjoint_sidecar, plens_path, read_ptr)

    out: dict = {"base": base.name, "ip_version": ip_version}
    epoch = read_ptr(base)
    if epoch is None:
        out["status"] = "no-env"
        return out
    out["epoch"] = epoch
    if parse_disjoint_sidecar(base, epoch) is True:
        # 旁表只对嵌套族有意义(.disjoint 旗标 0);不相交族查询走
        # 回扫快路径,旁表读侧永不消费,缺层无害(农场 3 个 v6 族此态)。
        out["status"] = "disjoint"
        return out
    keys = 0
    db_plens: set[int] = set()
    key_width: int | None = None
    env = open_env_read(env_dir(base, epoch))
    try:
        with env.begin() as txn:
            for k, _ in txn.cursor():
                if k in _DESCRRIPTOR_KEYS:
                    continue
                keys += 1
                key_width = len(k)
                db_plens.add(k[-1])       # 新格式键尾字节 = 前缀长
    finally:
        env.close()
    out["keys"] = keys
    if keys == 0:
        out["status"] = "empty"
        return out
    if key_width == _NEW_WIDTH[ip_version]:
        out["status"] = "ok"
    elif key_width == _OLD_WIDTH[ip_version]:
        out["status"] = "old-format"
        return out
    else:
        out["status"] = "unknown-width"
        out["key_width"] = key_width
        return out

    pp = plens_path(base)
    table: list[int] | None = None
    stamp: int | None = None
    parse_error: str | None = None
    try:
        vals = [int(t) for t in pp.read_text().split()]
        if vals:
            stamp = vals[0]
            table = sorted(set(vals[1:]))
        else:
            parse_error = "空文件"
    except (OSError, ValueError) as e:
        parse_error = f"{type(e).__name__}: {e}"
    out["table"] = table
    if parse_error is not None:
        # 读侧对不可解析旁表退全范围探测(安全),如实报不计失败。
        out["parse_error"] = parse_error
    missing = sorted(db_plens - set(table)) if table is not None else None
    extra = sorted(set(table) - db_plens) if table is not None else None
    out["db_plens"] = sorted(db_plens)
    out["missing"] = missing
    out["extra"] = extra
    out["stamp_matches_dir_epoch"] = (stamp == epoch) if stamp is not None \
        else None
    out["fail"] = bool(missing) or out["stamp_matches_dir_epoch"] is False
    return out


def _line(f: dict) -> str:
    """人类可读逐族一行(只对 status=ok 的族调用)。"""
    stamp_s = {True: "同", False: "异", None: "不可比"}.get(
        f["stamp_matches_dir_epoch"], "?")
    if f.get("parse_error") is not None:
        verdict = f"表不可解析({f['parse_error']};读侧退全范围,安全)"
    elif f["fail"]:
        verdict = "失败"
    elif f["extra"]:
        verdict = "一致(表多探空层,提示)"
    else:
        verdict = "一致"
    return (f"{f['base']}: 纪元={f['epoch']} 键数={f['keys']} "
            f"库里前缀长={f['db_plens']} 表={f['table']} "
            f"缺={f['missing'] if f['missing'] else '-'} "
            f"多={f['extra'] if f['extra'] else '-'} "
            f"戳={stamp_s} → {verdict}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--json", action="store_true", help="输出机器可读 JSON")
    ap.add_argument("--data-dir", default=None,
                    help="数据目录(经 IP_RADAR_DATA_DIR 进引擎路径解析;"
                         "缺省 = 引擎缺省,方便对着镜像副本跑)")
    args = ap.parse_args(argv)
    if args.data_dir:
        os.environ["IP_RADAR_DATA_DIR"] = args.data_dir
    from ipdb import _registry

    results: list[dict] = []
    for s in _registry.sources():
        base = getattr(s, "_lmdb_base", None)
        if base is not None:
            results.append(_audit_family(Path(base), 4))
        base6 = getattr(s, "_lmdb6_base", None)
        if base6 is not None:
            results.append(_audit_family(Path(base6), 6))

    audited = [f for f in results if f["status"] == "ok"]
    failed = [f for f in audited if f.get("fail")]
    skipped: dict[str, int] = {}
    for f in results:
        if f["status"] != "ok":
            skipped[f["status"]] = skipped.get(f["status"], 0) + 1
    summary = {"audited": len(audited), "failed": len(failed),
               "skipped": skipped}

    if args.json:
        print(json.dumps({"families": results, "summary": summary},
                         ensure_ascii=False, indent=1))
    else:
        for f in sorted(audited, key=lambda f: f["base"]):
            print(_line(f))
        print(f"审计 {summary['audited']} 族: 一致 "
              f"{summary['audited'] - summary['failed']},失败 "
              f"{summary['failed']};跳过: "
              + ", ".join(f"{k} {v}" for k, v in sorted(skipped.items()))
              + ("" if skipped else " 无"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
