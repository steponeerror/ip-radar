# backend/ipdb/_eval/external_control.py
"""外部阳性对照:jacobyoby/honeypot-blocklist(#1357,2026-12-18)。

为什么(#1357 任务书 / facts-honeypot.md §2.2):
- 现排他率探针(exclusive.py)的阳性对照是池内 binarydefense——拿池内
  源当对照去评池内源,是自证循环:对照只证「数据面加载正常」,证不了
  「池对一个独立观测点的覆盖」。
- jacobyoby/honeypot-blocklist 是单运营商 Cowrie/Heralding 蜜罐直证 IP
  (非转载、与池内任何源无派生关系),许可 CC0-1.0(数据+生成器逐字
  waive),30/45 天窗自动老化——干净的**独立**对照材料。
- 裁决:不接为池源(239 IP 里 98.74% 已被池内 malicious_ip 覆盖,池外
  仅 3 个),落成评估时才下载、离线计算的外部对照;查询路径绝不碰它
  (纯本地红线:下载一份清单到本地再算,不是 enricher)。

红线与边界:
- 不进源池(_sources/ 无本文件、无 Source 类)、不出现在 /api/sources、
  不进打分;仅 `--exclusive` 探针在评估时取用。
- 下载失败且无本地缓存:报告写明「外部对照取不到」,不当成 0 条覆盖
  (哲学 2 无证据即无话)。
"""
import json
import urllib.request
from collections import Counter
from datetime import datetime, timezone

from .._sources._base import DEFAULT_USER_AGENT
from .corpus import _IP_RE

NAME = "jacobyoby_honeypot_blocklist"
UPSTREAM_URL = ("https://raw.githubusercontent.com/jacobyoby/"
                "honeypot-blocklist/main/blocklist.txt")
LICENSE = "CC0-1.0"
DOWNLOAD_TIMEOUT = 60


def cache_path():
    """外部对照本地缓存(#1357:评估专用缓存,落 eval 目录树,不进源池
    数据目录;单真源 _paths.eval_dir,#453)。"""
    from .._paths import eval_dir
    return eval_dir() / "external" / f"{NAME}.txt"


def download_bytes(url: str) -> bytes:
    """直链 GET;User-Agent/超时照本仓下载器惯例(#679 对外身份单源点
    DEFAULT_USER_AGENT)。测试 monkeypatch 本函数,零网络。"""
    req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_USER_AGENT})
    with urllib.request.urlopen(req, timeout=DOWNLOAD_TIMEOUT) as resp:
        return resp.read()


def parse(text: str) -> tuple[list[str], int]:
    """bare-IP 提取(口径同 exclusive.extract_feed_keys:# 注释/空行跳过,
    _IP_RE 抓 token 剥 mask,v4 去重保序);坏行(有内容但无 IP)计数。"""
    out: list[str] = []
    bad = 0
    for ln in text.splitlines():
        ip = ln.strip()
        if not ip or ip.startswith("#"):
            continue
        found = [t.split("/")[0] for t in _IP_RE.findall(ip)
                 if t.split("/")[0].count(".") == 3]
        if found:
            out.extend(found)
        else:
            bad += 1
    return list(dict.fromkeys(out)), bad


def fetch() -> dict | None:
    """下载外部对照到缓存;失败落缓存则用缓存(note 注明);全无 → None。
    返回 meta 含:count/bad_lines/license/upstream_url/fetched_at/ips。"""
    text = None
    note = ""
    try:
        text = download_bytes(UPSTREAM_URL).decode(errors="ignore")
    except OSError:
        cp = cache_path()
        if cp.is_file():
            text = cp.read_text(errors="ignore")
            note = "下载失败,改用本地缓存(取回时间以缓存为准)"
        else:
            return None
    else:
        cp = cache_path()
        cp.parent.mkdir(parents=True, exist_ok=True)
        tmp = cp.with_suffix(".tmp")
        tmp.write_text(text)
        tmp.replace(cp)                     # 原子换,同源池下载惯例
    ips, bad = parse(text)
    return {
        "name": NAME,
        "upstream_url": UPSTREAM_URL,
        "license": LICENSE,
        "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "count": len(ips),
        "bad_lines": bad,
        "path": str(cache_path()),
        "note": note,
        "ips": ips,
    }


def external_control_coverage(meta: dict, lookup) -> dict:
    """对照集逐点查池:covered = 任一源指控;malicious_ip_covered = 该
    聚合器一个源盖住的条数(facts-honeypot.md §2.3 的口径)。lookup
    失败原样上抛(2026-10-10 假零判例,不 except-continue)。"""
    covered_sources: Counter = Counter()
    covered = 0
    malicious_covered = 0
    from .exclusive import flagged_sources
    for ip in meta["ips"]:
        srcs = flagged_sources(ip, lookup)
        if srcs:
            covered += 1
            covered_sources.update(srcs)
            if "malicious_ip" in srcs:
                malicious_covered += 1
    total = len(meta["ips"])
    return {
        "covered": covered,
        "total": total,
        "rate": covered / total if total else 0.0,
        "malicious_ip_covered": malicious_covered,
        "malicious_ip_rate": malicious_covered / total if total else 0.0,
        "covered_sources": dict(covered_sources.most_common()),
    }


def attach_to_result(res: dict, lookup) -> None:
    """--exclusive 结果追加 external_control 组(并列池内对照);
    取不到 → fetched=False + 说明,不冒充 0 条覆盖(#1357)。

    IP_RADAR_EVAL_EXTERNAL_CONTROL=0 关掉(测试套件缺省关:单测
    零网络零真数据目录写入,#1151 清点门;真跑探针不设即开)。"""
    import os
    if os.environ.get("IP_RADAR_EVAL_EXTERNAL_CONTROL") == "0":
        return
    meta = fetch()
    if meta is None:
        res["external_control"] = {
            "name": NAME, "fetched": False,
            "note": "外部对照取不到(下载失败且无本地缓存),"
                    "本次不出外部覆盖数",
        }
        return
    cov = external_control_coverage(meta, lookup)
    res["external_control"] = {
        "name": meta["name"], "fetched": True,
        "upstream_url": meta["upstream_url"], "license": meta["license"],
        "fetched_at": meta["fetched_at"], "count": meta["count"],
        "bad_lines": meta["bad_lines"], "note": meta["note"],
        **cov,
    }


def external_control_text(res: dict) -> list[str]:
    """人读输出行;措辞写清:外部对照才是独立印证的量度,池内对照
    (binarydefense)有自证循环(#1357)。"""
    ec = res.get("external_control") or {}
    if not ec.get("fetched"):
        return [f"[external-control] {ec.get('note', '外部对照取不到')}"]
    lines = [
        f"[external-control] {ec['name']}(外部对照,CC0-1.0,独立印证量度;"
        f"池内对照 binarydefense 有自证循环):",
        f"    取到 {ec['count']} 条(坏行 {ec['bad_lines']},取回 "
        f"{ec['fetched_at']};{ec['upstream_url']})",
        f"    池覆盖 {ec['covered']}/{ec['total']} = {ec['rate']:.1%},"
        f"其中 malicious_ip 覆盖 {ec['malicious_ip_covered']}/{ec['total']} "
        f"= {ec['malicious_ip_rate']:.1%}",
    ]
    return lines
