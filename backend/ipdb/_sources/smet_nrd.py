"""smet.cz New Registered Domains (NRD) — attribute-only key source
(#1460, first producer of the ``domain_reg_date`` attribute slot).

smet.cz (Smely & Partners vydavatelstvi s.r.o.) publishes the list of
newly observed registered domains, one file per closed UTC day. No key,
no registration; data license **CC BY 4.0** (manifest.json ``license``
field, verbatim 2026-12-19), attribution required: "smet.cz
(https://smet.cz/nrd/)" — carried by the frontend detail layer
(``CSV_ATTRIBUTION``) and the manual's source table row.

Window (design.md §10, main-session decision 2026-12-19): the **last 7
closed UTC days** (UTC today−1 … today−7) of ``daily/YYYY-MM-DD.txt``.
Not ``today.txt`` (it is a rolling aggregate that changes several times
a day — a rebuild would re-stamp dates) and not ``7d.txt`` (the
aggregate carries no per-row date, so the attribute value would be
lost). The attribute value of every row in a file is **the file-name
date** — never derived from the download or query clock (证据永不灭失:
closed-day files never change upstream, so the statement stays true
after any rebuild).

Freshness edge (P3-4, fact-pack): the newest file in the window can
still be the rolling value of the just-opened UTC day for a few hours
past 00:00 UTC (upstream does not reset at midnight; the new day's
first update lands hours later). The next daily round re-pulls the
finalized file — eventually consistent, delay at most 24 h.

This source is **attributes only, no accusations** (asset abstention,
ADR 0001 spelling): ``harvest()`` yields nothing, ``harvest_keys()``
yields one ``(domain, Evidence(verdict="", domain_reg_date=<file
date>))`` per line. No ``classification_type`` → ``Registry.ingest``
never turns these rows into observations; they ride the ``attributes``
channel only, so verdicts, scores and reporting-source counts are
byte-identical with the source disabled (pinned by PR A's
``test_attr_key_not_scored`` and by this module's end-to-end test).

Upstream facts (fact-pack 2026-12-19, docs repo
``research/2026-12-19-smet-nrd-facts/fact-pack.md``): ~218k–780k rows
per day (90-day daily_avg 396,569), cross-day duplication measured
**0** over 29 adjacent pairs and the whole 30-day window (each domain
is listed only on the UTC day it was first seen), 0 non-ASCII rows,
``normalize_domain`` rejects 0 of 12,940,486 rows. Because duplication
is 0, no earliest-day dedup is needed here (design §7-5 never
triggers); the real duplication source is the rolling window re-harvest
across rebuilds, accepted as-is.

Download guards (#1164 spirit, self-managed ``download()``): the
official ``manifest.json`` is fetched first (upstream-designated
first-read; its per-day ``count`` is the freshness floor). Each daily
file is rejected (old file kept) when empty, when its row count is
below 95% of the manifest count (truncation / content drift), or when
its date string is not ``YYYY-MM-DD``. One file failing only logs a
WARNING and keeps that day's existing file — the other days still
land; all seven failing raises. Requests are spaced ≥2 s apart (same
rate-limit courtesy as the fact-pack measurements) and the User-Agent
is the project default (attribution lives in the product/docs, not in
the UA — design §10).

``ip_rows=False`` + ``has_keys=True`` (the ``__init_subclass__`` guard
requires the pair); ``infra_noise_filter = False`` — no IP rows, so
there is nothing to filter (netapi_domains same shape).
"""
import json
import logging
import re
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from .._evidence import Evidence
from .._keys import normalize_domain
from .._source_base import Source
from ._base import DEFAULT_USER_AGENT, error_tail
from ._download import CancelToken, CancelledError, download_file
from ._retry import with_retries

logger = logging.getLogger(__name__)

_DATA_BASE = "https://smet.cz/nrd/data"
_MANIFEST_URL = f"{_DATA_BASE}/manifest.json"
_DAILY_URL = _DATA_BASE + "/daily/{date}.txt"

# 设计稿 §10(主会话 2026-12-19 定案):最近 7 个已关闭的 UTC 日
# (UTC 今天减 1 到减 7);不收 today.txt(滚动聚合,重跑刷日期)也不收
# 7d.txt(聚合档没有逐行日期)。
_WINDOW_DAYS = 7

# 行数守卫余量:实际行数 < manifest count 的 95% = 截断或内容漂移,
# 拒收该文件、保留旧文件(任务书 §规格;fail-closed)。
_COUNT_FLOOR_RATIO = 0.95

# 文件名日期必须逐字是这个形状(守卫三:日期格式不对 → 拒收该文件)。
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# 相邻请求最小间隔(秒):官方无速率限制条款,照事实包测量礼仪 ≥2 s
# (design.md §10;礼貌节流,不是契约)。
_REQUEST_GAP_S = 2.0


def _closed_days(today: datetime | None = None) -> list[str]:
    """最近 7 个已关闭的 UTC 日,升序(今天减 1 … 减 7)。纯函数,便于
    测试钉窗口语义(不收今天:当天档开放期间与 today.txt 逐字节一致,
    且仍在滚动)。"""
    now = today or datetime.now(timezone.utc)
    base = [(now - timedelta(days=i)).strftime("%Y-%m-%d")
            for i in range(1, _WINDOW_DAYS + 1)]
    return sorted(base)


class SmetNrdSource(Source):
    name = "smet_nrd"
    # #1622 数据许可声明;#1651 复核原文(2026-12-21,核对人 = #1651 实现者):
    # https://smet.cz/nrd/ 页面 JSON-LD 逐字
    # "license": "https://creativecommons.org/licenses/by/4.0/"(CC BY 4.0)。
    data_license = "CC-BY-4.0"
    attribution = {"name": "smet.cz (Smely & Partners vydavatelstvi s.r.o.)", "url": "https://smet.cz/nrd/",
                      "text": "smet.cz (https://smet.cz/nrd/)"}
    category = "asset"             # 属性陈述(注册日),不是指控(asset 弃权)
    filename = "smet_nrd"          # 目录,7 个逐日档 + manifest.json(jp_mobile_carriers 同式)
    url = None                     # 多端点(滚动日期);展示面链 https://smet.cz/nrd/
    fields = ("domain_reg_date",)  # ASSET_SLOTS 新槽(PR A,#1447)
    authoritative_for = ()         # 只提示不评分,照 jp_mobile_carriers
    stale_days = 1                 # 上游一天一关日;每日一轮重建(design §10)
    refresh_period_h = 24          # #1169:每天关日后一轮下载 + 重建
    reliability = 0.85             # 资产源先例档(design §7-10 推荐;PR 正文四值等所有者点头)
    provenance_tier = "A"          # A=官方一手(S21):smet.cz 运营方直接发布自己的 NRD 清单
    honeypot_methodology = False   # 非蜜罐:上游逐日注册观测清单
    infra_noise_filter = False     # 显式声明(#531 契约);无 IP 行无物可滤(netapi_domains 同形)
    has_keys = True
    # 只出属性不出指控(#1460 评审 P1-1):不进「被检举」反查面、
    # 不建反查索引(_registry.reverse_lookup 与 _strkeys 建库都按本声明滤)。
    key_accusations = False
    ip_rows = False                # 只出属性、零 IP 行(键路首个只出属性源)
    key_types = ("domain",)        # 每行一个域名键(#1371 闭集,顺序 domain → url → hash)
    publisher = ""                 # 缺省 = 源名(#1059):smet.cz 无同运营方第二面,
                                   # 单独声明 publisher="smet.cz" 会撞
                                   # _apply_publishers 的「独名声明启动即炸」
                                   # fail-loud(任务书写了 smet.cz,与该机制冲突;
                                   # 按机制缺省,待人裁记录在 PR 正文)

    @property
    def download_host(self) -> str | None:
        # url 类属性为 None 但下载真实发生在 _DATA_BASE(firehol 同款:调度侧
        # 主机锁组与考题 url 面都靠它)。
        return urlparse(_DATA_BASE).hostname

    def __init__(self, data_dir, *, today: datetime | None = None,
                 request_gap_s: float | None = None):
        """today:窗口锚点注入(仅测试用;缺省 = 真实 UTC 时钟);
        request_gap_s:相邻请求间隔覆盖(仅测试用,测试传 0 免
        monkeypatch time 模块本体 —— #1460 评审 P3-3;缺省 = 类常量
        _REQUEST_GAP_S,生产路径零影响)。注册表发现只传 data_dir;
        测试不再 monkeypatch 私名(patch 计数闸 #557:基线只降不升,
        CI --base-ref 守)。"""
        super().__init__(data_dir)
        self._today = today
        self._request_gap_s = _REQUEST_GAP_S if request_gap_s is None \
            else request_gap_s

    def _window(self) -> list[str]:
        return _closed_days(self._today)

    def download(self, token: CancelToken | None = None) -> None:
        """manifest.json 先读(官方指定先读件,per-day count 是行数地板),
        然后按窗口逐日拉 ``daily/YYYY-MM-DD.txt``。

        单日失败 logger.warning 记账并保留该日旧文件,其余日照常落地;
        七天全挂才 raise(jp_mobile_carriers.download 同式)。落盘前过
        内容守卫 _validate_daily(#1164 精神:200-OK 错误体当失败,自管
        download 在此自守)。传输经 with_retries(cn_isp 同式,#497)。
        相邻请求间隔 ≥2 秒(design §10);窗口外的旧日期文件清掉,
        目录不无界增长(证据在键库与上游关日档里,原始件可随时重下)。"""
        self._path.mkdir(parents=True, exist_ok=True)
        counts = self._fetch_manifest_counts(token)
        days = self._window()
        failed: list[str] = []
        self.last_partial_errors = {}
        for date in days:
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            time.sleep(self._request_gap_s)  # 每个逐日请求前隔 ≥2 秒(含 manifest 之后)
            dest = self._path / f"{date}.txt"
            scratch = dest.with_name(dest.name + ".dl")
            try:
                with_retries(
                    lambda d=date: download_file(
                        _DAILY_URL.format(date=d), scratch, token=token,
                        headers={"User-Agent": DEFAULT_USER_AGENT}),
                    what=f"{self.name}:{date}", token=token, log=logger)
                self._validate_daily(scratch, date,
                                     self._floor_for(date, counts))
                scratch.replace(dest)   # 同目录原子落地(jp_mobile_carriers 同式)
                logger.info(f"smet_nrd: downloaded {date}.txt")
            except CancelledError:
                raise
            except Exception as e:
                failed.append(date)
                self.last_partial_errors[date] = error_tail(e)
                logger.warning(
                    f"smet_nrd: {date}.txt download failed: {e} — "
                    f"keeping existing file for that day")
            finally:
                scratch.unlink(missing_ok=True)
        # 部分失败进任务台账(#1460 评审 P2-1):调度器据此对 done-但-
        # 部分失败走 download_failed 记账,运营巡检才看得到;jp_mobile_
        # carriers.download 同式。全败走下面的 raise,不走这里。
        self.last_partial_failure = failed
        if len(failed) == len(days):
            raise RuntimeError(
                f"all {self.name} daily files failed to download: {failed}")
        self._prune_outside_window(days)

    def _fetch_manifest_counts(self, token: CancelToken | None) -> dict[str, int]:
        """manifest.json → {date: count}(官方指定先读件)。抓不到或形状
        不对只 WARNING 降级(行数地板该日缺岗,空体/形状守卫仍在),
        不挡整轮下载。"""
        scratch = self._path / "manifest.json.dl"
        try:
            with_retries(
                lambda: download_file(
                    _MANIFEST_URL, scratch, token=token,
                    headers={"User-Agent": DEFAULT_USER_AGENT}),
                what=f"{self.name}:manifest", token=token, log=logger)
            doc = json.loads(scratch.read_bytes().decode("utf-8"))
            days = doc.get("days")
            if not isinstance(days, list):
                raise ValueError("manifest 'days' is not a list")
            counts = {}
            for d in days:
                if isinstance(d, dict) and isinstance(d.get("date"), str) \
                        and isinstance(d.get("count"), int):
                    counts[d["date"]] = d["count"]
            scratch.replace(self._path / "manifest.json")
            return counts
        except CancelledError:
            raise
        except Exception as e:
            logger.warning(
                "smet_nrd: manifest.json unavailable (%s) — per-day count "
                "floor off, shape guards stay on", e)
            return {}
        finally:
            scratch.unlink(missing_ok=True)

    @staticmethod
    def _validate_daily(path: Path, date: str, floor: int | None) -> None:
        """内容守卫(#1164 精神,任务书三条):①文件非空;②首行形状;
        ③行数 ≥ manifest count 的 95%(floor,manifest 缺该日条目时
        本条缺岗,WARNING 由调用方已记)。日期格式不在守卫序内 ——
        生产路径的 date 只来自 _closed_days,格式由构造保证;这里的
        YYYY-MM-DD 检查是防御性校验(#1460 评审 P3-1)。不过 raise,
        旧文件保留。行数口径 = 非空行数(harvest_keys 的计数口径)。"""
        if not _DATE_RE.match(date):
            raise RuntimeError(f"{date}: date is not YYYY-MM-DD")
        rows = 0
        first = ""
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rows += 1
                if not first:
                    first = line
        if rows == 0:
            raise RuntimeError(f"{date}: empty file")
        if normalize_domain(first) is None:
            raise RuntimeError(
                f"{date}: first row is not a domain: {first[:80]!r}")
        if floor is not None and rows < floor:
            raise RuntimeError(
                f"{date}: only {rows} rows (manifest floor {floor}) — "
                f"existing file kept")

    def _floor_for(self, date: str,
                   counts: dict[str, int] | None = None) -> int | None:
        """manifest count × 95% 的行数地板(#1460 评审 P3-2:守卫逻辑
        只此一份,下载层与收割层共用);counts 由调用方在循环外读一次
        传入,收割层不再每轮重读盘。缺该日条目 → None(本条缺岗)。"""
        if counts is None:
            counts = self._manifest_counts_from_disk()
        expected = counts.get(date)
        return None if expected is None \
            else int(expected * _COUNT_FLOOR_RATIO)

    def _prune_outside_window(self, days: list[str]) -> None:
        """窗口外的旧逐日档删掉(滚动窗;目录不无界增长)。manifest.json
        与本日批无关的失败残件(.dl)已在各自 finally 清。"""
        keep = {f"{d}.txt" for d in days} | {"manifest.json"}
        for p in self._path.glob("*.txt"):
            if p.name not in keep:
                p.unlink(missing_ok=True)
                logger.info(f"smet_nrd: pruned out-of-window {p.name}")

    def _data_files(self) -> list[Path]:
        # 只列滚动 7 日档(#1460 评审 P2-2):rebuild 签名守卫
        # (raw_signature)与 health 的新鲜度(content_age_h =
        # newest_mtime)都吃这里。manifest.json 不在内 —— 它每轮下载
        # 都先落地,新鲜度跟着它走会遮住逐日档的 stale(七份逐日档
        # 全败时 health 永不 stale、last_updated 每天照新)。manifest
        # 只在下载(_fetch_manifest_counts)与收割(_floor_for)里读。
        # 窗口每天滑动,签名照样每天变。
        return [self._path / f"{d}.txt" for d in self._window()]

    def harvest(self):
        """No IP rows: this source only carries domain-key attributes
        (ip_rows=False). Statements reach the query path exclusively
        through ``harvest_keys()`` — see there."""
        return iter(())

    def harvest_keys(self):
        """窗口内逐日档(升序)每行产 (规范域名, Evidence(verdict="",
        domain_reg_date=<文件名日期>))。

        文件级守卫(空文件 / 行数比 manifest 少很多 / 日期格式不对)在
        download 已把关(日期格式由 _validate_daily 与 _closed_days 的
        构造保证,窗口日期串不可能偏离 YYYY-MM-DD);这里对**磁盘上的
        存量文件**再核空与短两关(上轮下载失败留下的旧短文件不该被当
        新证据收)。任一文件被拒:WARNING +
        计数,其余文件照常。行级:空行跳过不计;``normalize_domain``
        拒收的行计数跳过不抛 —— 收集证据索引先于 IP 重建
        (_strkeys.rebuild_with_keys),这里一抛整轮刷新跟着失败。
        跑完发一条聚合 INFO(行数 / 接受 / 拒绝 / 前三名原因 +
        拒收文件数),urlhaus / threatfox 同款。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        rejected_files = 0
        counts = self._manifest_counts_from_disk()   # 循环外读一次(P3-2)
        for date in self._window():
            p = self._path / f"{date}.txt"
            if not p.exists():
                reasons["file-missing"] += 1
                logger.warning("smet_nrd: %s.txt missing — day skipped", date)
                continue
            # 先整读计数再决定收不收(拒收的文件一行都不产):任一
            # 守卫红 → 该文件整份拒、其余文件照常(任务书 §规格)。
            with open(p, "r", encoding="utf-8") as f:
                lines = [s for line in f if (s := line.strip())]
            if not lines:
                rejected_files += 1
                reasons["empty-file"] += 1
                logger.warning("smet_nrd: %s.txt empty — file rejected", date)
                continue
            floor = self._floor_for(date, counts)
            if floor is not None and len(lines) < floor:
                # 比 manifest 地板矮很多(上轮下载截断留下的旧短文件):
                # 整份拒收,不产证据(宁少算),下轮下载守卫换上新文件。
                rejected_files += 1
                reasons["short-file"] += 1
                logger.warning(
                    "smet_nrd: %s.txt has %d rows (manifest floor %d) "
                    "— file rejected", date, len(lines), floor)
                continue
            for line in lines:
                rows += 1
                domain = normalize_domain(line)
                if domain is None:
                    reasons["domain-rejected"] += 1
                    continue
                accepted += 1
                yield domain, Evidence(verdict="", domain_reg_date=date)
        logger.info(
            "smet_nrd keys harvest: rows=%d accepted=%d rejected=%d "
            "rejected_files=%d top=%s", rows, accepted, rows - accepted,
            rejected_files,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")

    def _manifest_counts_from_disk(self) -> dict[str, int]:
        """盘上 manifest.json → {date: count};缺 / 坏 → 空表(行数地板
        该轮缺岗,文件级形状守卫仍在)。"""
        p = self._path / "manifest.json"
        try:
            doc = json.loads(p.read_bytes().decode("utf-8"))
            return {d["date"]: d["count"] for d in doc.get("days", [])
                    if isinstance(d, dict) and isinstance(d.get("date"), str)
                    and isinstance(d.get("count"), int)}
        except Exception:
            return {}
