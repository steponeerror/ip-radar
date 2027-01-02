"""命令行:python -m ipdb._hashretention status|verify|rebuild --from raw|compact|archive(H1 §8;compact 为 #2016,archive 为 #2195 原型 P3)。

跑之前要设 IP_RADAR_DATA_DIR(容器恒有;本机不设就用 backend/data),或用
--root 直接指目录。退出码:status 0/1/2,verify 0/1/2,rebuild 0/1/2/3,compact
0/1/3/4(见 status()/verify()/rebuild_from_raw()/_compact_cli() 的 docstring;
用法错 = argparse 退出 2);archive 0/1/2 —— 0 = 成功(OK <json>)或跳过
(DONE none),1 = 异常(ERR <类型>: <消息>),2 = 键库还没有已提交纪元
(RetentionUnavailable 走 unavailable 退出路径)。archive 是归档子进程车道
的内部命令(供 _hook.archive_in_subprocess 派生,一般不手敲)。
status --json(#2000):任何结局 stdout 恰好一行 JSON,退出码不变;忙 /
不可用 / 出错三种异常也各打一行 JSON(rc 3 / 2 / 1)。
status --json(#2101) 多一个顶层 db_status 块:/api/db-status 那条路
(告警句原话 + 逐源行表)在同一进程、同一时刻的读数,出错写 unavailable
不拖垮 status 本身。
"""
import argparse
import contextlib
import io
import json
import os
import signal
import sys
import time

from ipdb._hashretention._layout import (MAP_SIZE_START, RetentionBusy,
                                         RetentionError, RetentionUnavailable,
                                         default_root, index_base, read_meta,
                                         round_owner_alive)
from ipdb._hashretention._index import compact as _compact_index
from ipdb._hashretention._index import (_data_mdb_size, _page_counts,
                                        needs_compaction, open_env_read)
from ipdb._hashretention._store import (
    rebuild_from_raw,
    request_stop,
    status,
    status_payload,
    status_report,
    verify,
)
from ipdb._sources import _lmdb


def _db_status_block() -> dict:
    """#2101:/api/db-status 那条路的读数,同一进程、同一时刻、不打 HTTP。
    调用形状照 _registry.get_status(启用的源对象、缺省留档目录);恒读缺省
    留档目录,不跟 --root。调会抛异常的 _lag_warning_line_impl 而不是
    lag_warning_line:后者出错回 None,和「没有告警」分不开,本票要把出错
    记下来。整块包 try/except:出错只写 unavailable,不许拖垮 status
    (出错路径的用例从公有名 lag_rows 注入异常,不 patch 私名,#557)。"""
    from datetime import datetime, timezone
    from . import _hook
    from ipdb import _registry as _reg
    blk = {"unavailable": None, "warnings": None, "rows": None}
    try:
        enabled = list(_reg.default.enabled_sources())
        root = _hook.default_root()
        now = datetime.now(timezone.utc)
        line = _hook._lag_warning_line_impl(enabled, root=root, now=now)
        blk["warnings"] = line if line is None else str(line)
        blk["rows"] = _hook.lag_rows(enabled, root=root, now=now)
    except Exception as exc:         # noqa: BLE001 — db-status 那条路坏了不拖垮 status
        blk["unavailable"] = f"{type(exc).__name__}: {exc}"[:500]
        blk["warnings"], blk["rows"] = None, None
    return blk


def _status_json(root) -> int:
    """status --json(#2000):stdout 恰好一行 JSON,退出码不变。库代码若有
    print 转写到 stderr;忙 / 不可用 / 出错三种异常也各一行 JSON
    (sources 空列表)。"""
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            rep = status_report(root)
    except RetentionBusy as exc:
        payload = {"schema": 1, "rc": 3, "unavailable": f"busy: {exc}",
                   "root": str(root), "ptr_epoch": None, "sources": [],
                   "lag_file": False, "stats_match": None}
    except RetentionUnavailable as exc:
        payload = {"schema": 1, "rc": 2, "unavailable": f"unavailable: {exc}",
                   "root": str(root), "ptr_epoch": None, "sources": [],
                   "lag_file": False, "stats_match": None}
    except RetentionError as exc:
        payload = {"schema": 1, "rc": 1, "unavailable": f"error: {exc}",
                   "root": str(root), "ptr_epoch": None, "sources": [],
                   "lag_file": False, "stats_match": None}
    else:
        if buf.getvalue():            # 库的杂音不进 stdout,转 stderr
            print(buf.getvalue(), file=sys.stderr, end="")
        payload = status_payload(rep, root)
        payload["db_status"] = _db_status_block()   # #2101:同进程顺带读 db-status 那条路
    print(json.dumps(payload, ensure_ascii=False))
    return payload["rc"]


def _wait_s(text: str) -> float:
    """#2042 评审 P3-2:--wait-s 只收 0 ≤ v ≤ 3600 的有限数;否则
    ArgumentTypeError → argparse 退 2(nan/inf 会让 exclusive 的
    deadline 判断永假,锁忙时无限轮询)。3600 以内行为不变。"""
    import math
    try:
        v = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"--wait-s 必须是数字,收到 {text!r}")
    if not math.isfinite(v) or v < 0 or v > 3600:
        raise argparse.ArgumentTypeError(
            "--wait-s 必须在 [0, 3600] 秒内(nan/inf/负数/超上限都拒绝)")
    return v


def _compact_cli(root, *, dry_run: bool, wait_s: float) -> int:
    """#2016 手工压实:锁同 apply_round(exclusive),在途判定同
    status()/播种的 round_owner_alive;调 _index.compact,成功/失败各打
    一行 JSON。非 --dry-run 无条件压实,不看 needs:needs 只表示自动触发
    会不会命中,与这条命令压不压无关(#2042 评审 P2-1)。dry-run 的
    needs 按自动触发的同一系数(_index.COMPACTION_FACTOR,与
    needs_compaction 的缺省同源)评,且只含比例半边;读盘半边要到轮尾
    才有数,输出 JSON 里带 note 一行(review-2350 P2-1/P2-2,
    review-2350-r2 P2-2:常量与缺省都落在 _index,不再有裸调缺省 2.0
    的坑)。

    退出码:0 成功(或 --dry-run 判定打完);1 失败(JSON ok:false,含
    RetentionUnavailable / 核对不过 / LMDB 错);3 锁等不到(RetentionBusy,
    与 rebuild 同口径);4 meta 里有活着的在途归档轮(拒绝,列源名)。
    不改保留期、不动 raw、不引入定时;apply_round 的自动触发一行不动。
    --dry-run 只开只读环境打 needs_compaction 判定与页数,不持锁不写;
    fill_ratio / est_after_bytes 是读数时刻的估数,期间有归档轮提交会
    略有出入。"""
    import lmdb as _lmdb_mod

    def _fail(exc: Exception) -> int:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1

    try:
        if dry_run:
            base = index_base(root)
            epoch = _lmdb.read_ptr(base)
            if epoch is None:
                raise RetentionUnavailable(f"no index to compact under {root}")
            env, sdb, ev = open_env_read(_lmdb.env_dir(base, epoch))
            try:
                file_pages, used = _page_counts(env, sdb, ev)
                # review-2350 P2-1:与轮尾自动触发同一系数(缺省即引
                # COMPACTION_FACTOR,不另传参,review-2350-r2 P2-2);
                # review-2350 P1-2:页数统计走 _page_counts,不再手抄一份。
                needs = needs_compaction(env, sdb, ev)
                size = _data_mdb_size(env)
                # #2042 评审 P2-1:派生字段只读不写;est_after_bytes 是
                # 压实后的估计字节数(已用页原样搬,不含空闲页),非精确值
                page_size = env.stat()["psize"]
                fill_ratio = round(used / file_pages, 4) if file_pages else 0.0
                est_after_bytes = used * page_size
            finally:
                env.close()
            print(json.dumps({"ok": True, "dry_run": True, "epoch": epoch,
                              "needs": needs, "file_pages": file_pages,
                              "used_pages": used, "file_bytes": size,
                              "page_size": page_size,
                              "fill_ratio": fill_ratio,
                              "est_after_bytes": est_after_bytes,
                              "note": "needs 只含比例半边,读盘半边要到轮尾才有数"}))
            return 0
        meta = read_meta(root)             # 版本不认 → RetentionUnavailable
        map_size = meta.get("map_size") or MAP_SIZE_START
        base = index_base(root)
        # #2042 评审 P3-3:no index 检查提到拿锁之前——路径写错时不建
        # 目录、不留锁文件;锁内的 _compact_index 自己还会再查一次
        if _lmdb.read_ptr(base) is None:
            raise RetentionUnavailable(f"no index to compact under {root}")
        # 锁同 apply_round(_store.py:exclusive),在途判定同
        # status()/播种的 round_owner_alive:活着的归档轮在途时不压实,
        # 避免同路径双写环境
        from ipdb._hashretention._index import exclusive
        with exclusive(root, wait_s=wait_s, owner="cli=compact"):
            meta = read_meta(root)
            journal = meta.get("in_progress")
            alive = []
            if isinstance(journal, dict):
                alive = sorted(name for name, rec in journal.items()
                               if round_owner_alive(rec) is True)
            if alive:
                # 拒绝信息走同一行 JSON(退 4 在 JSON 之外由退出码表达)
                print(json.dumps({"ok": False,
                                  "error": "in-flight archive rounds alive: "
                                           + ", ".join(alive)},
                                 ensure_ascii=False))
                return 4
            base = index_base(root)
            old_epoch = _lmdb.read_ptr(base)
            if old_epoch is None:
                raise RetentionUnavailable(
                    f"no index to compact under {root}")
            before = (_lmdb.env_dir(base, old_epoch)
                      / "data.mdb").stat().st_size
            t0 = time.monotonic()
            new_epoch = _compact_index(root, map_size=map_size)
            elapsed = time.monotonic() - t0
            after = (_lmdb.env_dir(base, new_epoch)
                     / "data.mdb").stat().st_size
        print(json.dumps({"ok": True, "old_epoch": old_epoch,
                          "new_epoch": new_epoch, "before_bytes": before,
                          "after_bytes": after,
                          "elapsed_s": round(elapsed, 3)}))
        return 0
    except RetentionBusy:
        raise                              # 外层统一 busy: … 退 3
    except (RetentionUnavailable, RetentionError, _lmdb_mod.Error, OSError) as exc:
        return _fail(exc)


def _child_sink(root):
    """archive 子进程的心跳出口(#2195 原型 P3,评审 R1-1):心跳除日志面
    (stderr,经 _seed_heartbeat_sink)外,同时落一行 stdout `STAGE <msg>`
    (照 _rebuild_child 的先例)——父进程静默线只认 stdout,长轮心跳只走
    stderr 会在 IP_RADAR_REBUILD_QUIET_MAX_MIN 后被误杀。"""
    from ipdb._hashretention import _hook

    def sink(msg: str) -> None:
        print(f"STAGE {msg}", flush=True)
        _hook._seed_heartbeat_sink(msg, root=root)

    return sink


def _signal_to_stop_flag(signum, frame):
    # #2344(取代 #2203 N3 的「SIG_IGN 再抛 SystemExit」闭包):只置停止
    # 旗标、不抛任何异常——旧做法 SystemExit 可以落在
    # GzipFile._write_raw 的 compress 之后、crc/size 更新之前,清理路径
    # writer.close() 把挂起缓冲重放进压缩器第二遍,写出「带完整 trailer
    # 的毒化文件」,该源永久 RetentionError corrupt gzip member(#2244 CI
    # 间歇红的根因)。置位后由 _store.apply_round 的归档循环在两次写入之
    # 间的安全点检查、从安全点抛 SystemExit 交既有清理路径(登记死哨兵,
    # 续做轮按跳过集接上)。置旗幂等,再收到一次信号再置一次无害,不再
    # 需要 SIG_IGN;宽限期后监督线程的 SIGKILL 兜底仍在,截断尾巴交
    # truncate_partial_tail。SIGTERM 与 SIGINT 同接(OCR-2349-3,
    # review-2349 P2-5):交互手跑时 Ctrl-C 与 kill 同一条干净退出路。
    request_stop()


def _archive_cli(root, source_name, keys_base, round_at=None) -> int:
    """archive 子命令(#2195 原型 P3):跑一轮并按行协议交账。stdout 恰好
    一行:OK <json>(成功)/ DONE none(跳过或键库没纪元)/ ERR <类型>:
    <消息>(异常,退 1);心跳期间另有 STAGE 行落 stdout(喂父进程静默线,
    见 _child_sink),日志与心跳日志面走 stderr(照 _rebuild_child._main)。
    """
    import logging
    from datetime import datetime as _dt
    from pathlib import Path as _Path

    # 键库还没提交过任何纪元(ptr 不在)= 用法错,提前退 2(main 的
    # unavailable 路),不等更深处的报错。keys_base 本身是带纪元后缀之前的
    # 基名,目录里只有 .ptr/.1 这类家族文件,判 ptr;root 不存在不是错:
    # 首轮由 apply_round 建目录(进程内路径同口径)。
    from ipdb._sources._lmdb import ptr_path as _ptr_path
    if not _ptr_path(_Path(keys_base)).exists():
        raise RetentionUnavailable(
            f"archive: keys base has no committed epoch: {keys_base}")
    logging.basicConfig(level=logging.INFO)
    from ipdb import _rebuild_child
    # 降 IO / CPU 优先级:与重建子进程同档(#657/#932),失败不挡。
    _rebuild_child._maybe_set_io_low_priority()
    _rebuild_child._maybe_set_cpu_low_priority()

    from ipdb._hashretention import _hook
    from ipdb._sources._lmdb import set_stage_sink
    sink = _child_sink(root)
    prev_sink = set_stage_sink(sink)

    signal.signal(signal.SIGTERM, _signal_to_stop_flag)
    signal.signal(signal.SIGINT, _signal_to_stop_flag)
    try:
        rep = _hook.archive_keys_base(
            source_name, keys_base, root=root,
            round_at=(_dt.fromisoformat(round_at.replace("Z", "+00:00"))
                      if round_at else None))
    except Exception as exc:         # noqa: BLE001 — 行协议收口,不外抛
        print(f"ERR {type(exc).__name__}: {exc}", flush=True)
        return 1
    finally:
        set_stage_sink(prev_sink)
    if rep is None:
        print("DONE none", flush=True)
        return 0
    payload = {
        "source": rep.source, "new": rep.new, "changed": rep.changed,
        "unchanged": rep.unchanged, "rows": rep.rows,
        "skipped": rep.skipped, "compacted": rep.compacted,
        "elapsed_s": round(rep.elapsed_s, 3),
        "yield_stopped": rep.yield_stopped,
        "skipped_same_epoch": rep.skipped_same_epoch,
    }
    print("OK " + json.dumps(payload, ensure_ascii=False), flush=True)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m ipdb._hashretention",
        description="哈希留存存储层运维命令(H1,#1042)")
    parser.add_argument("--root", default=None,
                        help="哈希留存根目录(缺省 $IP_RADAR_DATA_DIR/hash-retention)"
                             ";备注 1(修批 3):放在子命令前后都可以")

    def _add_root(p):
        # 备注 1(修批 3):--root 在每个子命令上也挂一份;default=SUPPRESS
        # 才不会把子命令之前给的值覆写回 None
        p.add_argument("--root", default=argparse.SUPPRESS,
                       help="哈希留存根目录(同全局 --root)")

    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("status", help="状态:格式版本、各源归档轮、条数核对、失败登记")
    s.add_argument("--json", action="store_true",
                   help="输出一行 JSON 给 ops 健康轮读(#2000);退出码不变")
    _add_root(s)
    v = sub.add_parser("verify", help="只读校验:原始文件逐行、索引出处、条数")
    _add_root(v)
    v.add_argument("--source", default=None, help="只校验这一个源")
    r = sub.add_parser("rebuild", help="从原始文件重建索引")
    _add_root(r)
    r.add_argument("--from", dest="from_", choices=["raw"], required=True)
    r.add_argument("--dry-run", action="store_true", help="重建+核对,不写不切指针")
    c = sub.add_parser("compact", help="#2016 手工压实索引(换新纪元,不碰 raw;自动触发条件不变)")
    _add_root(c)
    c.add_argument("--dry-run", action="store_true",
                   help="只打 needs_compaction 判定与页数,不持锁不写不换纪元"
                        ";非 dry-run 无条件压实不看 needs"
                        "(needs 只表示自动触发会不会命中)")
    c.add_argument("--wait-s", type=_wait_s, default=600.0,
                   help="文件锁等待秒数(缺省 600;0–3600;等不到退 3)")
    a = sub.add_parser(
        "archive", help="#2195 原型 P3 归档子进程车道内部命令(父进程派生,"
                        "一般不手敲);stdout 一行 OK/DONE/ERR 行协议")
    a.add_argument("--source", required=True,
                   help="源名(OK 载荷里有 source;日志面也带)")
    a.add_argument("--keys-base", required=True,
                   help="键库路径(<源>.strkeys.lmdb,不带纪元后缀)")
    a.add_argument("--round-at", default=None, help="轮时刻(ISO;缺省现在)")
    _add_root(a)
    args = parser.parse_args(argv)
    root = args.root if args.root is not None else default_root()
    try:
        if args.cmd == "status" and args.json:
            return _status_json(root)
        if args.cmd == "archive":
            return _archive_cli(root, args.source, args.keys_base,
                                round_at=args.round_at)
        if args.cmd == "status":
            code, lines = status(root)
        elif args.cmd == "verify":
            # R1(#2060):进度走 stderr,stdout 只有结果行
            code, lines = verify(
                root, args.source,
                progress=lambda msg: print(msg, file=sys.stderr, flush=True))
        elif args.cmd == "compact":
            return _compact_cli(root, dry_run=args.dry_run, wait_s=args.wait_s)
        else:
            try:
                # #2195 P2:心跳/进度走 stderr(命令行直读,不污染 stdout 口径)
                lines = rebuild_from_raw(root, dry_run=args.dry_run,
                                         progress=lambda msg: print(
                                             msg, file=sys.stderr, flush=True))
            except RetentionError as exc:
                # P2-2(修批 3):rebuild 遇真损坏/核对不过走 error: + 3;
                # Busy / Unavailable 是它的子类,仍由外层按 busy:/unavailable: 处理
                if isinstance(exc, (RetentionBusy, RetentionUnavailable)):
                    raise
                print(f"error: {exc}", file=sys.stderr)
                return 3
            # P2-2(修批 3):dry-run 遇真损坏不抛,列出 corrupt member 行回 1
            code = 1 if any("corrupt member" in ln for ln in lines) else 0
        for line in lines:
            print(line)
        return code
    except RetentionBusy as exc:
        print(f"busy: {exc}", file=sys.stderr)
        return 3
    except RetentionUnavailable as exc:
        print(f"unavailable: {exc}", file=sys.stderr)
        return 2
    except RetentionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
