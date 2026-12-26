#!/usr/bin/env python3
"""dev/ 一次性数据的回收清单(#2040)。

用法(在主检出根跑;工作树里没有 dev/):
    python3 scripts/dev_scratch.py plan      # dev/ 每个目录归哪张票、票态、四个数、能不能回收(只看不删)

判定口径:票已关且满 24 小时、目录里没有 KEEP 文件 = 可回收。
票号从名字开头(dev/<票号>-<用途>/)或 dev/.scratch-alias.json / --ticket 指定来;
GitHub 上的 PR 编号不算归属(PR 合了不等于工单结了)。

每个目录报四个数(按 inode 去重,不用 du):
- 占用 size:单独对它跑 du -s 会报的数(躺在它目录树里的共享块也算在内)。
- 单独删腾出 alone:只删它一个,盘上真正多出来的字节;条件是这个 inode 的所有
  硬链接都落在它里面。目录自身的数据块算进 size 和 alone。
- 共享 shared_with / 清单外 held_outside:和清单里哪个条目共用多少字节;有链接
  在清单之外(dev/ 外面、点目录、顶层散文件)时删了腾不出来,记 held_outside。

为什么不用 du:一次调用喂多个路径时共享块记到先访问的参数头上(2026-12-26 实测
measure-1510 在前时 mem-budget/proto 少 65,826,816 字节);du -l 又把目录内部重复
的硬链接多算 1.4 GB;任何用法都看不见清单之外的链接——同日 dev/measure-1510 有
约 2.8 GB 的 inode 被仓根 .eval-gate-mirror/ 握着,du 一个字都不提。

尾部第四个数「这一批一起删腾出」= 可回收集合里各条目 alone 之和,再加上
「所有链接都落在可回收集合里」的共享 inode(这些块单独删腾不出、一批删才腾出)。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

KEEP_FILE = "KEEP"
ALIAS_FILE = ".scratch-alias.json"  # {"<目录或 前缀/>": 票号}:名字里没票号的目录由人指定归属
TICKETS_CACHE = ".scratch-tickets.json"
TICKETS_TTL_S = 3600
YEAR_LIKE = re.compile(r"20\d{2}")  # 名字里的四位年份(2000–2099)不当票号
LEADING_TICKET = re.compile(r"^(\d{3,4})(?!\d)")
ANY_TICKET = re.compile(r"(?<!\d)(\d{3,4})(?!\d)")


def _is_year(num: int) -> bool:
    return YEAR_LIKE.fullmatch(str(num)) is not None


# 宽限期缺省 24 小时(rulings-20261226-round1.md Q53:删除由人触发,挡的只是关单当天翻一眼;要留的放 KEEP)
DEFAULT_GRACE_DAYS = 1.0


@dataclass
class Entry:
    rel: str  # 相对 dev/ 的路径
    tickets: list[int] = field(default_factory=list)  # 空 = 没人认领
    note: str = ""
    size: int = 0  # 占用 = 单独 du -s 这个目录会报的数(含躺在树里的共享块)
    alone: int = 0  # 单独删腾出:这个 inode 的所有硬链接都在本条目里才计入
    shared_with: dict[str, int] = field(default_factory=dict)  # 和哪个条目共享多少字节
    held_outside: int = 0  # 同一 inode 有链接在清单之外,删了也不腾出来的字节
    verdict: str = ""  # reclaim / keep / pending / container
    why: str = ""


def repo_root(start: Path) -> Path:
    """从 start 往上找第一个带 .git 的目录(主检出是目录,工作树是文件)。"""
    for d in [start, *start.parents]:
        if (d / ".git").exists():
            return d
    raise SystemExit(f"找不到仓库根(从 {start} 往上没有 .git)")


def _gb(n: float) -> str:
    return f"{n / 1e9:.1f}G"


def _is_plain_dir(p: Path) -> bool:
    return p.is_dir() and not p.is_symlink()


# ---------------------------------------------------------------- 票态


def _repo_slug(repo: Path) -> tuple[str, str] | None:
    try:
        url = subprocess.run(
            ["git", "-C", str(repo), "config", "--get", "remote.origin.url"],
            capture_output=True, text=True, timeout=10, check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"github\.com[:/]([^/]+)/([^/]+?)(?:\.git)?$", url)
    return (m.group(1), m.group(2)) if m else None


def ticket_states(repo: Path, refresh: bool = False) -> dict[int, dict]:
    """全部 issue 与 PR 的票态(同一个编号空间),一次 gh api 分页拿全;结果在 dev/ 下缓存一小时。"""
    cache = repo / "dev" / TICKETS_CACHE
    now = time.time()
    if not refresh and cache.is_file():
        try:
            data = json.loads(cache.read_text())
            if 0 <= now - float(data["fetched_at"]) < TICKETS_TTL_S:  # 未来时间戳不算新鲜
                return {int(k): v for k, v in data["tickets"].items()}
        except (ValueError, KeyError, TypeError, OSError):
            pass
    slug = _repo_slug(repo)
    if slug is None:
        raise SystemExit("拿不到 origin 的 GitHub 仓库名,查不了票态")
    proc = subprocess.run(
        [
            "gh", "api", "--paginate",
            f"repos/{slug[0]}/{slug[1]}/issues?state=all&per_page=100",
            "--jq",
            '.[] | [.number, .state, (.closed_at // ""), (.pull_request != null), .title] | @tsv',
        ],
        capture_output=True, text=True, timeout=300, check=False,
    )
    if proc.returncode != 0:
        raise SystemExit(f"gh api 失败(退出码 {proc.returncode}):{proc.stderr.strip()[:300]}")
    tickets: dict[int, dict] = {}
    for line in proc.stdout.splitlines():
        parts = line.split("\t", 4)
        if len(parts) != 5:
            continue
        tickets[int(parts[0])] = {
            "state": parts[1], "closed_at": parts[2], "is_pr": parts[3] == "true", "title": parts[4],
        }
    cache.write_text(json.dumps({"fetched_at": now, "tickets": tickets}))
    return tickets


def _closed_ts(closed_at: str) -> float:
    if not closed_at:
        return 0.0  # 空关单时间由 judge 判 pending,不靠宽限期兜(review-2040-u1a P3)
    return datetime.fromisoformat(closed_at.replace("Z", "+00:00")).timestamp()


# ---------------------------------------------------------------- 目录清单


def load_alias(dev_dir: Path, extra: list[str]) -> dict[str, int]:
    """没票号的目录归哪张票:dev/.scratch-alias.json 加命令行 --ticket 目录=票号(目录以 / 结尾 = 它下面没票号的子目录都算)。"""
    alias: dict[str, int] = {}
    f = dev_dir / ALIAS_FILE
    if f.is_file():
        try:
            alias.update({str(k): int(v) for k, v in json.loads(f.read_text()).items()})
        except (ValueError, TypeError) as exc:
            raise SystemExit(f"{f} 读不了:{exc}")
    for item in extra:
        name, sep, num = item.partition("=")
        if not sep or not name.strip() or not num.strip().isdigit():
            raise SystemExit(f"--ticket 要写成 目录=票号,收到:{item}")
        alias[name.strip()] = int(num)  # 前缀项保留结尾的 /,和精确项区分开
    return alias


def _owner(rel: str, alias: dict[str, int]) -> int | None:
    """目录归哪张票:名单里的精确项 > 名字开头的票号 > 名单里的前缀项;年份开头不算票号。"""
    if rel in alias:
        return alias[rel]
    m = LEADING_TICKET.match(rel.rsplit("/", 1)[-1])
    if m and not _is_year(int(m.group(1))):
        return int(m.group(1))
    for prefix, ticket in alias.items():
        if prefix.endswith("/") and rel.startswith(prefix):
            return ticket
    return None


def _tickets_in_name(rel: str, alias: dict[str, int]) -> list[int]:
    """归属票号排第一;无归属的目录一律无票(子目录名里的数字不算,review-2040-u1a P1);
    有归属时名字里其余像票号的数字也列出来,多于一个时留给人工定归属。"""
    owner = _owner(rel, alias)
    if owner is None:
        return []
    found = {int(x) for x in ANY_TICKET.findall(rel.rsplit("/", 1)[-1]) if not _is_year(int(x))}
    rest = sorted(t for t in found if t != owner)
    return ([owner] if owner is not None else []) + rest


def list_entries(dev_dir: Path, alias: dict[str, int]) -> list[Entry]:
    """顶层目录一个一行。只有原型意义上的容器(顶层没归属、但有带归属的子目录)才展开,
    且展开时它的全部普通子目录都列一行(无票号的 tickets=[],判 keep 进 check 名单);
    没有带归属子目录的顶层(如 measure-1510)保持单条目整体量。"""
    entries: list[Entry] = []
    tops = sorted((p for p in dev_dir.iterdir() if _is_plain_dir(p) and not p.name.startswith(".")), key=lambda p: p.name)
    for top in tops:
        if _owner(top.name, alias) is not None:
            entries.append(Entry(top.name, _tickets_in_name(top.name, alias)))
            continue
        plain = sorted((s for s in top.iterdir() if _is_plain_dir(s) and not s.name.startswith(".")), key=lambda p: p.name)
        owned = [s for s in plain if _owner(f"{top.name}/{s.name}", alias) is not None]
        if not owned:
            entries.append(Entry(top.name, []))
            continue
        entries.append(Entry(top.name, [], note="容器:只判它的子目录"))
        entries.extend(Entry(f"{top.name}/{s.name}", _tickets_in_name(f"{top.name}/{s.name}", alias)) for s in plain)
    return entries


# ---------------------------------------------------------------- 量法(按 inode)


def _entry_of(parts: tuple[str, ...], owner_of: dict[str, Entry]) -> Entry | None:
    """路径归哪个条目:先试「容器/子目录」两段名,再试顶层一段名;都不是 = 清单之外。"""
    if len(parts) >= 2:
        e = owner_of.get("/".join(parts[:2]))
        if e is not None:
            return e
    return owner_of.get(parts[0])


def measure(dev_dir: Path, entries: list[Entry]) -> tuple[list[str], list[dict]]:
    """一次 os.scandir 量完所有条目,按 (st_dev, st_ino) 给硬链接去重。

    返回 (errors, batch_shared):errors 是读不了的路清单;batch_shared 是
    「见到的链接数 == nlink 且落在多个条目」的共享记录(rels / bytes),
    main 用它算「这一批一起删腾出」,不用全局变量。
    """
    owner_of = {e.rel: e for e in entries}
    # 容器条目只判子目录,不量(设计 §4.2-5):把它当清单之外
    container_of = {e.rel for e in entries if e.note.startswith("容器")}
    multi: dict[tuple[int, int], list] = {}  # (st_dev, st_ino) -> [nlink, bytes, {rel 或 "清单之外": 链接数}]
    errors: list[str] = []
    OUTSIDE = "清单之外"
    stack = [dev_dir]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError as exc:
            errors.append(f"{d}: {exc}")
            continue
        with it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    errors.append(f"{entry.path}: {exc}")
                    continue
                rel_parts = tuple(Path(entry.path).relative_to(dev_dir).parts)
                owner = _entry_of(rel_parts, owner_of)
                if owner is not None and owner.rel in container_of:
                    owner = None
                rel = owner.rel if owner is not None else None
                if entry.is_dir(follow_symlinks=False):
                    if owner is not None:
                        bytes_ = st.st_blocks * 512
                        owner.size += bytes_
                        owner.alone += bytes_
                    stack.append(Path(entry.path))
                    continue
                if not (st.st_mode & 0o170000) == 0o100000:  # 不是普通文件(符号链接等)不跟进也不计
                    continue
                bytes_ = st.st_blocks * 512
                if st.st_nlink == 1:
                    if owner is not None:
                        owner.size += bytes_
                        owner.alone += bytes_
                    continue
                rec = multi.get((st.st_dev, st.st_ino))
                if rec is None:
                    rec = [st.st_nlink, bytes_, {}]
                    multi[(st.st_dev, st.st_ino)] = rec
                key = rel if rel is not None else OUTSIDE
                rec[2][key] = rec[2].get(key, 0) + 1
    batch_shared: list[dict] = []
    for nlink, bytes_, seen in multi.values():
        seen_total = sum(seen.values())
        rels = [r for r in seen if r != OUTSIDE]
        for r in rels:
            owner_of[r].size += bytes_
        if seen_total < nlink:
            # 有链接在清单之外:删了腾不出来,只记 held_outside;
            # 多条目互记 shared_with(评审 P3),但不进「这一批一起删腾出」(review-2040-u1a P2)
            for r in rels:
                owner_of[r].held_outside += bytes_
            for i, x in enumerate(sorted(rels)):
                for y in sorted(rels)[i + 1:]:
                    owner_of[x].shared_with[y] = owner_of[x].shared_with.get(y, 0) + bytes_
                    owner_of[y].shared_with[x] = owner_of[y].shared_with.get(x, 0) + bytes_
            continue
        if len(rels) == 1:
            owner_of[rels[0]].alone += bytes_
        else:
            # 两两互记:每个条目的 shared_with 以对方 rel 为键
            for i, x in enumerate(sorted(rels)):
                for y in sorted(rels)[i + 1:]:
                    owner_of[x].shared_with[y] = owner_of[x].shared_with.get(y, 0) + bytes_
                    owner_of[y].shared_with[x] = owner_of[y].shared_with.get(x, 0) + bytes_
            batch_shared.append({"rels": sorted(rels), "bytes": bytes_})
    return errors, batch_shared


# ---------------------------------------------------------------- 判定


def judge(entries: list[Entry], dev_dir: Path, tickets: dict[int, dict], grace_days: float) -> None:
    now = time.time()
    for e in entries:
        e.verdict, e.why = "keep", ""
        if not e.tickets:
            if e.note:
                e.verdict = "container"
            else:
                e.why = "名字里没票号,也没人指定归属"
            continue
        if (dev_dir / e.rel / KEEP_FILE).is_file():
            e.why = f"有 {KEEP_FILE} 文件"
            continue
        if len(e.tickets) > 1:
            e.verdict, e.why = "pending", f"名字里有多个票号 {e.tickets},先指定归属"
            continue
        n = e.tickets[0]
        t = tickets.get(n)
        if t is None:
            e.verdict, e.why = "pending", f"查不到 #{n}(编号超出,或票态缓存旧了,试 --refresh)"
            continue
        # PR 编号不算归属(rulings-20261226-round1.md Q54:PR 合并了不等于工单关了)
        if t["is_pr"]:
            e.why = f"#{n} 是 PR 不是工单,先指定归属"
            continue
        if t["state"] != "closed":
            e.why = f"#{n} 开着:{t['title'][:24]}"
            continue
        if not t["closed_at"]:
            e.verdict, e.why = "pending", f"#{n} 已关但缺关单时间"
            continue
        age = (now - _closed_ts(t["closed_at"])) / 86400
        if age < grace_days:
            e.why = f"#{n} 关单 {age:.1f} 天,未满 {grace_days:g} 天"
            continue
        e.verdict, e.why = "reclaim", f"#{n} 已关 {age:.0f} 天"


def batch_free(entries: list[Entry], batch_shared: list[dict]) -> int:
    """这一批一起删腾出 = 可回收集合各自 alone 之和 + rels 全落在集合里的共享 inode 字节。"""
    reclaim = [e for e in entries if e.verdict == "reclaim"]
    s = {e.rel for e in reclaim}
    total = sum(e.alone for e in reclaim)
    for rec in batch_shared:
        if set(rec["rels"]) <= s:
            total += rec["bytes"]
    return total


def print_plan(entries: list[Entry], grace_days: float, min_size_gb: float, errors: list[str], batch: int) -> None:
    if errors:
        print(f"有 {len(errors)} 处读不了,相关目录的大小偏小")
    rows = sorted((e for e in entries if e.verdict != "container"), key=lambda e: -e.size)
    reclaim = [e for e in rows if e.verdict == "reclaim"]
    alone_total = sum(e.alone for e in reclaim)
    print(f"判定口径:票已关且满 {grace_days:g} 天、目录里没有 {KEEP_FILE} 文件 = 可回收;下表只列 ≥ {min_size_gb:g}G 的目录")
    print("大小 | 单独删腾出 | 共享 | 判定 | 票 | 目录 | 说明")
    for e in rows:
        if e.size < min_size_gb * 1e9:
            continue
        ticket = f"#{e.tickets[0]}" if len(e.tickets) == 1 else ("多票" if e.tickets else "-")
        share = ",".join(f"{k}:{_gb(v)}" for k, v in sorted(e.shared_with.items()))
        if e.held_outside:
            share = (share + "," if share else "") + f"清单外:{_gb(e.held_outside)}"
        if not share:
            share = "-"
        print(f"{_gb(e.size)} | {_gb(e.alone)} | {share} | {e.verdict} | {ticket} | dev/{e.rel} | {e.why}")
    print(f"可回收 {len(reclaim)} 项:单独删腾出合计 {_gb(alone_total)};这一批一起删腾出 {_gb(batch)}")
    print(f"其余保留 {len(rows) - len(reclaim)} 项,占用 {_gb(sum(e.size for e in rows) - sum(e.size for e in reclaim))}")


# ---------------------------------------------------------------- 入口


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--repo", type=Path, help="仓库根(缺省:从本文件所在位置往上找)")
    p.add_argument("--dev-dir", type=Path, help="缺省 <仓库根>/dev;工作树里没有 dev/,要在主检出跑")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("plan", help="列清单,只看不删")
    s.add_argument("--grace-days", type=float, default=DEFAULT_GRACE_DAYS, help="票关单后满几天才回收(缺省 24 小时)")
    s.add_argument("--ticket", action="append", default=[], metavar="目录=票号", help="指定没票号的目录归哪张票,可重复")
    s.add_argument("--refresh", action="store_true", help="票态不用缓存,重新拉")
    s.add_argument("--min-size", type=float, default=0.1, help="表格只列不小于这个大小的目录(GB,缺省 0.1)")
    s.add_argument("--json", action="store_true", help="整份清单按 JSON 输出")
    a = p.parse_args(argv)
    repo = a.repo.resolve() if a.repo else repo_root(Path(__file__).resolve().parent)
    dev_dir = (a.dev_dir or repo / "dev")
    if not _is_plain_dir(dev_dir):
        raise SystemExit(f"{dev_dir} 不是目录(工作树里没有 dev/,到主检出跑)")
    entries = list_entries(dev_dir, load_alias(dev_dir, a.ticket))
    errors, batch_shared = measure(dev_dir, entries)
    grace = a.grace_days
    judge(entries, dev_dir, ticket_states(repo, a.refresh), grace)
    batch = batch_free(entries, batch_shared)
    if a.json:
        print(json.dumps({
            "grace_days": grace,
            "reclaim_alone_free": sum(e.alone for e in entries if e.verdict == "reclaim"),
            "reclaim_batch_free": batch,
            "errors": errors,
            "entries": [
                {
                    "rel": e.rel, "tickets": e.tickets, "size": e.size, "alone": e.alone,
                    "shared_with": e.shared_with, "held_outside": e.held_outside,
                    "verdict": e.verdict, "why": e.why,
                }
                for e in sorted(entries, key=lambda e: -e.size)
            ],
        }, ensure_ascii=False, indent=1))
    else:
        print_plan(entries, grace, a.min_size, errors, batch)
    return 0


if __name__ == "__main__":
    sys.exit(main())
