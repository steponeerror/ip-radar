"""命令行:python -m ipdb._hashretention status|verify|rebuild --from raw(H1 §8)。

跑之前要设 IP_RADAR_DATA_DIR(容器恒有;本机不设就用 backend/data),或用
--root 直接指目录。退出码:status 0/1/2,verify 0/1/2,rebuild 0/1/2/3(见
status()/verify()/rebuild_from_raw() 的 docstring;用法错 = argparse 退出 2)。
"""
import argparse
import sys

from ipdb._hashretention._layout import RetentionBusy, RetentionError, RetentionUnavailable, default_root
from ipdb._hashretention._store import rebuild_from_raw, status, verify


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m ipdb._hashretention",
        description="哈希留档存储层运维命令(H1,#1042)")
    parser.add_argument("--root", default=None,
                        help="留档根目录(缺省 $IP_RADAR_DATA_DIR/hash-retention)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="状态:格式版本、各源归档轮、条数核对、失败登记")
    v = sub.add_parser("verify", help="只读校验:原始文件逐行、索引出处、条数")
    v.add_argument("--source", default=None, help="只校验这一个源")
    r = sub.add_parser("rebuild", help="从原始文件回放重建索引")
    r.add_argument("--from", dest="from_", choices=["raw"], required=True)
    r.add_argument("--dry-run", action="store_true", help="回放+核对,不写不切指针")
    args = parser.parse_args(argv)
    root = args.root if args.root is not None else default_root()
    try:
        if args.cmd == "status":
            code, lines = status(root)
        elif args.cmd == "verify":
            code, lines = verify(root, args.source)
        else:
            lines = rebuild_from_raw(root, dry_run=args.dry_run)
            code = 0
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
