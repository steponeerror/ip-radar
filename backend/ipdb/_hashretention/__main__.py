"""命令行:python -m ipdb._hashretention status|verify|rebuild --from raw(H1 §8)。

跑之前要设 IP_RADAR_DATA_DIR(容器恒有;本机不设就用 backend/data),或用
--root 直接指目录。退出码:status 0/1/2,verify 0/1/2,rebuild 0/1/2/3(见
status()/verify()/rebuild_from_raw() 的 docstring;用法错 = argparse 退出 2)。
status --json(#2000):任何结局 stdout 恰好一行 JSON,退出码不变;忙 /
不可用 / 出错三种异常也各打一行 JSON(rc 3 / 2 / 1)。
"""
import argparse
import contextlib
import io
import json
import sys

from ipdb._hashretention._layout import RetentionBusy, RetentionError, RetentionUnavailable, default_root
from ipdb._hashretention._store import (
    rebuild_from_raw,
    status,
    status_payload,
    status_report,
    verify,
)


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
    print(json.dumps(payload, ensure_ascii=False))
    return payload["rc"]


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
    args = parser.parse_args(argv)
    root = args.root if args.root is not None else default_root()
    try:
        if args.cmd == "status" and args.json:
            return _status_json(root)
        if args.cmd == "status":
            code, lines = status(root)
        elif args.cmd == "verify":
            code, lines = verify(root, args.source)
        else:
            try:
                lines = rebuild_from_raw(root, dry_run=args.dry_run)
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
