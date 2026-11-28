"""AlienVault OTX source — IPv4 indicators via REST /pulses/activity.

Replaces the old TAXII (cabby) implementation which was slow, depended on
the ``cabby`` library, and returned all indicators under a single hardcoded
``c2-server`` classification. The REST activity feed returns real-time
attacker IPv4s from auto-generated intrusion pulses. Per-entry classification
is derived from the protocol keyword in the pulse name (e.g. SMTP → brute-force).

Migrated from CsvSource onto the unified Source base (Task 4.1): the complex
REST pagination state machine in ``download()`` is preserved verbatim, while
``harvest()`` is the single CSV parser (replacing the former ``parse_row``).
``download()`` checks the optional CancelToken at the top of each page
iteration so a long-running pagination can be cancelled between pages.
The CSV's 4th column carries the pulse ``modified`` timestamp, which feeds
``first_seen`` (enables time decay on lookup).

Downloads accumulate (#447): each run merges the freshly fetched rows into
the existing ``otx_ips.csv`` instead of overwriting it, then drops rows
whose modified timestamp is older than ``retention_days``. Under the old
daily-overwrite rule a record lived only a day or two and the decay
discount never applied; now a record survives at least ``retention_days``
after its last modification.
"""

import csv
import datetime
import io
import json
import logging
import os
import re
import time
import urllib.request

from .._source_base import Source
from .._evidence import Evidence
from ._download import CancelToken, CancelledError, atomic_write_bytes

logger = logging.getLogger(__name__)

# OTX pulse name protocol keyword -> IntelMQ. The /pulses/activity feed is
# auto-generated "IMMEDIATE THREAT: {PROTO} Intrusion from..." pulses with
# adversary="Automated Scanner". Protocol keywords from the pulse name map
# to IntelMQ categories; unmapped protocols default to "scanner".
OTX_PROTOCOL_MAP = {
    "smtp": "brute-force",
    "ftp": "brute-force",
    "ssh": "brute-force",
    "imap": "brute-force",
    "pop3": "brute-force",
    "rdp": "brute-force",
    "sip": "brute-force",
    "http": "scanner",
    "https": "scanner",
    "apache": "exploit",
    "web": "scanner",
}

_ACTIVITY_URL = "https://otx.alienvault.com/api/v1/pulses/activity"
# Budget safety net. 累积保留(#447)后首个回看窗口最长 14 天,预算掐断
# 分页时部分数据照常合并落盘、游标回退到已抓边界,尾段由下次重试补齐
# (见 download() 的早停分支)。The per-request _TIMEOUT still bounds hangs.
_DEFAULT_POLL_SECONDS = 3600
_PAGE_SIZE = 20
_TIMEOUT = 120

# Pulse names from the activity feed follow the template:
#   "IMMEDIATE THREAT: <PROTO> Intrusion from <ip> identified by <source>"
_PULSE_NAME_RE = re.compile(
    r"IMMEDIATE THREAT:\s*(\S+)\s+Intrusion", re.IGNORECASE)


def _extract_protocol(pulse_name: str | None) -> str | None:
    """Extract protocol keyword (lowercased) from an OTX pulse name.

    Returns ``None`` when the name doesn't match the ``IMMEDIATE THREAT``
    template (e.g. manually submitted pulses with free-form descriptions).
    """
    m = _PULSE_NAME_RE.search(pulse_name or "")
    return m.group(1).lower() if m else None


def _classify(protocol: str | None) -> str:
    """Map an OTX protocol keyword to IntelMQ ``classification_type``.

    Unmapped/default protocols return ``"scanner"`` since *all* activity-feed
    pulses originate from ``adversary=Automated Scanner``.
    """
    if protocol and protocol in OTX_PROTOCOL_MAP:
        return OTX_PROTOCOL_MAP[protocol]
    return "scanner"


def _parse_modified(modified: str) -> datetime.datetime | None:
    """Parse a CSV 4th-column modified timestamp (OTX ISO-8601).

    Returns ``None`` for missing/unparseable values (legacy 3-column rows
    or blank timestamps). Unparseable rows are exempt from retention
    deletion (#447) and lose to any parseable version on same-key merge.
    """
    if not modified:
        return None
    try:
        dt = datetime.datetime.fromisoformat(modified)
    except ValueError:
        return None
    if dt.tzinfo is None:
        # OTX timestamps are naive UTC; pin tzinfo so comparisons against
        # the aware retention cutoff don't raise.
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def _newer_version(new: str, old: str) -> bool:
    """Same-key merge rule (#447): keep the row with the newer modified
    timestamp. A parseable new version always beats a missing/unparseable
    old one; an unparseable new version never replaces anything."""
    new_dt = _parse_modified(new)
    if new_dt is None:
        return False
    old_dt = _parse_modified(old)
    return old_dt is None or new_dt > old_dt


def _merge_now() -> datetime.datetime:
    """可注入的当前时间(合并的保留期基准)。测试 monkeypatch 此函数
    钉住 14 天滚动窗口的刀口位置。"""
    return datetime.datetime.now(datetime.timezone.utc)


def _cursor_now() -> datetime.datetime:
    """可注入的当前时间(游标日期基准)。测试 monkeypatch 此函数验证
    游标写 UTC 日期而非本地日期(#447 时区盲窗)。"""
    return datetime.datetime.now(datetime.timezone.utc)


class OtxSource(Source):
    name = "otx"
    category = "threat"
    url = "https://otx.alienvault.com/api/v1/pulses/activity"
    filename = "otx_ips.csv"
    fields = ("is_malicious",)
    classification_type = "scanner"
    verdict = "malicious"
    stale_days = 1
    # 累积保留窗口(#447,主会话裁决 2026-11-28):download() 不再整份覆盖
    # otx_ips.csv,而是与现有文件按 (indicator, ctype, protocol) 合并、修改
    # 时间早于「现在 − retention_days」的行删掉。此前的每日覆盖让记录活不过
    # 一两天,第 4 列修改时间的评分衰减(half-life 60 天,_logodds 的
    # decay_factor)从来轮不到。代价(裁决可接受):上游直接删掉的 pulse,
    # 本地记录最多多留 retention_days 天才消失。
    retention_days = 14
    reliability = 0.55
    derived = True                        # 聚合器:谱系去重用(spec 2026-08-29 §3.3)
    provenance_tier = "C"                 # C=聚合派生(S21):社区 pulse 平台聚合
    authoritative_for = ()
    # 载入期排除 infra_services curated 单址集(2026-11-25 #450:76.76.10.11
    # ControlD 公共 DNS 被单源误列恶意,唯一指控人即 otx;与 dataplane 等
    # 8 源同一开关,数据文件零改写,关 IP_RADAR_INFRA_NOISE_FILTER 重建即复原)
    infra_noise_filter = True
    # 未 bump HARVEST_REV(_lmdb.py「改 harvest 语义必须 bump」规矩的一笔明账;
    # 2026-11-25 评审后取舍:不为一个源在 964MB 小机上做一次全族迁移重建):
    # 存量 otx 族要到下次刷新重建才带上这道过滤——otx 是每日档(12 小时网格),
    # download 每次都重写数据文件,所以窗口不超过一个刷新周期;要立即生效就
    # 手动触发一次 otx 更新。下次 bump HARVEST_REV 时把这笔账划掉(CHANGELOG
    # 部署注记同文)。

    def __init__(self, data_dir):
        super().__init__(data_dir)
        self._cursor_path = data_dir / "otx_last_fetch.txt"


    # ── Download (REST pagination with modified_since) ──

    def _fetch(self, url: str, headers: dict, retries: int = 3) -> bytes:
        """GET with retries and exponential backoff."""
        for attempt in range(1, retries + 1):
            try:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
                    return resp.read()
            except Exception as e:
                if attempt == retries:
                    raise
                wait = 2 ** attempt
                logger.info(
                    f"{self.name}: request failed (attempt {attempt}), "
                    f"retrying in {wait}s: {type(e).__name__}")
                time.sleep(wait)
        # Unreachable: loop body always runs (retries >= 1) and
        # last-attempt failure raises via the ``except`` block.
        raise RuntimeError(  # pragma: no cover
            f"{self.name}: fetch failed after {retries} retries")

    def download(self, token: CancelToken | None = None) -> None:
        key = os.environ.get("OTX_API_KEY", "").strip()
        if not key:
            raise RuntimeError("OTX_API_KEY not set; skipping OTX download")

        budget = int(os.environ.get(
            "OTX_POLL_SECONDS", _DEFAULT_POLL_SECONDS))
        self._data_dir.mkdir(parents=True, exist_ok=True)

        cursor = self._read_cursor()
        # 回抓时多退 1 天重叠(#447):游标只记日期,游标当天早些的 pulse
        # 可能漏抓;退 1 天重抓的部分由合并规则吸收,不会留两份。
        modified_since = (
            datetime.date.fromisoformat(cursor)
            - datetime.timedelta(days=1)
        ).isoformat()

        logger.info(
            f"Downloading {self.name} (REST /activity, "
            f"modified_since={modified_since}, budget {budget}s)...")

        t0 = time.time()
        page = 1
        headers = {
            "X-OTX-API-KEY": key,
            "User-Agent": "ip-lookup-tool/1.0",
            "Accept": "application/json",
        }

        # indicator -> {(ctype, protocol, modified)}
        collected: dict[str, set[tuple[str, str, str]]] = {}
        first = True
        # 早停原因(budget 掐断 / 半路出错);非 None 时按失败收尾(#447)。
        stopped_early: str | None = None

        while True:
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            if time.time() - t0 > budget:
                stopped_early = f"reached {budget}s budget"
                logger.info(
                    f"{self.name}: reached {budget}s budget, stopping early")
                break

            params = f"limit={_PAGE_SIZE}&page={page}"
            params += f"&modified_since={modified_since}"
            url = f"{_ACTIVITY_URL}?{params}"

            try:
                body = self._fetch(url, headers, retries=3 if first else 1)
                data = json.loads(body)
                pulses = data.get("results") or []
                if not pulses:
                    break

                for pulse in pulses:
                    proto = _extract_protocol(pulse.get("name"))
                    ctype = _classify(proto)
                    modified = str(pulse.get("modified") or "")
                    for ind in (pulse.get("indicators") or []):
                        itype = ind.get("type")
                        if itype not in ("IPv4", "IPv6", "CIDR", "IPv4CIDR"):
                            continue
                        value = ind.get("indicator", "").strip()
                        if not value:
                            continue
                        collected.setdefault(value, set()).add(
                            (ctype, proto or "", modified))

                page += 1

            except Exception as e:
                if first:
                    raise RuntimeError(
                        f"{self.name} REST poll failed: {e}")
                logger.warning(
                    f"{self.name}: REST error after partial data: {e}")
                stopped_early = f"error after partial data: {e}"
                break

            first = False

        if not collected:
            raise RuntimeError(
                f"{self.name}: no IPv4 indicators harvested")

        # 累积保留(#447):与现有 CSV 合并后再整份原子写回,不再覆盖。
        merged = self._merge_with_existing(collected)

        # Write CSV for harvest() to consume (atomic install: a torn
        # mid-write CSV would otherwise look like fresh data on restart)
        self._data_dir.mkdir(parents=True, exist_ok=True)
        buf = io.StringIO()
        writer = csv.writer(buf)
        for (indicator, ctype, protocol), modified in sorted(merged.items()):
            writer.writerow([indicator, ctype, protocol, modified])
        atomic_write_bytes(self._path, buf.getvalue().encode("utf-8"))

        # Persist cursor for next incremental fetch。游标钉 UTC 日期而非本地
        # 日期(#447 时区盲窗):旧代码用本地日期,本地日期比 UTC 日期大时
        # (例如 +8 区的 0 点到 8 点),下次从本地日期起抓,UTC 已走过的那段
        # 永远抓不回来。早停例外:游标回退到已抓边界,没抓到的尾段由下次
        # 重试补齐,重叠部分由合并吸收。
        if stopped_early is not None:
            cursor_date = self._early_stop_cursor_date(collected) \
                - datetime.timedelta(days=1)
        else:
            cursor_date = _cursor_now().date()
        atomic_write_bytes(
            self._cursor_path, (cursor_date.isoformat() + "\n").encode("utf-8"))

        n_rows = len(merged)
        elapsed = time.time() - t0
        logger.info(
            f"Downloaded {self.name} "
            f"({len(collected)} indicators fetched, "
            f"{n_rows} rows on disk after merge, "
            f"{page - 1} pages in {elapsed:.1f}s)")

        if stopped_early is not None:
            # 早停仍按失败抛错(#447):部分数据已合并落盘、游标已回退到
            # 已抓边界,让调度器重试补齐没抓到的尾段。若按成功返回,游标
            # 会落到今天,首次 14 天回看超预算时没抓到的那段就永远丢了。
            raise RuntimeError(
                f"{self.name}: download stopped early ({stopped_early}); "
                f"partial data merged, cursor backdated to {cursor_date} "
                f"so the unfetched tail is retried")

    # ── Accumulation merge (#447) ──

    def _merge_with_existing(
            self,
            collected: dict[str, set[tuple[str, str, str]]],
    ) -> dict[tuple[str, str, str], str]:
        """把本次抓到的行并进现有 otx_ips.csv(累积保留,#447)。

        记录的键 = (indicator, ctype, protocol) 前三列,版本 = 第 4 列
        修改时间;同键留修改时间新的(整体替换,分类/协议跟着新版本走),
        异键各留各的(同款规则见 otx_subscribed.py 的 (ip, ctype) 合并);
        修改时间早于「现在 − retention_days」的行删掉(滚动时钟:第 4 列
        合并后实际是该键最近一次修改时间,评分按 #523 的时钟取较晚者,
        结果不变)。旧 3 列行(修改时间缺失/解析不了)不参与去留判定,
        原样保留;同键来了带解析得了的新版本时按 _newer_version 整体替换。
        合并后一行不剩 → 抛错不落盘。

        所有者裁决(2026-11-28):上游直接删掉的 pulse,本地记录最多多留
        retention_days 天——累积保留的固有代价,可接受。
        """
        merged: dict[tuple[str, str, str], str] = {}
        if self._path.exists():
            with open(self._path, "r", newline="", encoding="utf-8") as f:
                for row in csv.reader(f):
                    if len(row) < 2:
                        continue
                    indicator = row[0].strip()
                    ctype = row[1].strip()
                    if not indicator or not ctype:
                        continue
                    protocol = row[2].strip() if len(row) > 2 else ""
                    merged[(indicator, ctype, protocol)] = (
                        row[3].strip() if len(row) > 3 else "")

        for indicator, triples in collected.items():
            for ctype, protocol, modified in triples:
                key = (indicator, ctype, protocol)
                prev = merged.get(key)
                if prev is None or _newer_version(modified, prev):
                    merged[key] = modified

        cutoff = _merge_now() - datetime.timedelta(days=self.retention_days)
        kept: dict[tuple[str, str, str], str] = {}
        for key, modified in merged.items():
            dt = _parse_modified(modified)
            # 解析不了的修改时间(旧 3 列行)不受保留期约束,原样保留。
            if dt is None or dt >= cutoff:
                kept[key] = modified
        merged = kept

        if not merged:
            raise RuntimeError(
                f"{self.name}: merge left no rows within "
                f"{self.retention_days}d retention; refusing to write")
        return merged

    def _early_stop_cursor_date(
            self,
            collected: dict[str, set[tuple[str, str, str]]],
    ) -> datetime.date:
        """早停时的游标日期 = 已抓部分里离未抓部分最近的修改日期。

        前提(未核,#447 问 7):activity 分页按 modified 新的在前——
        这样早停时没抓到的是更旧的一段,取已抓的最旧修改日期即可;
        第二张 PR 的真实抓取由主会话顺带核对方向,若实为旧的在前,
        这里 min 改 max。返回后调用方再退 1 天做重叠。
        """
        parsed = [
            dt
            for triples in collected.values()
            for (_ctype, _proto, modified) in triples
            if (dt := _parse_modified(modified)) is not None
        ]
        if not parsed:
            # 全都解析不了:退回 UTC 今天,和正常成功路径一致。
            return _cursor_now().date()
        return min(parsed).date()

    # ── Cursor persistence ──

    def _read_cursor(self) -> str:
        """Read the last-fetch date from the cursor file (ISO ``YYYY-MM-DD``).

        First run (no cursor) defaults to ``retention_days`` days before
        today, computed in **UTC**(#447 时区盲窗):旧代码读写两端都用
        本地日期,本地日期比 UTC 日期大时(例如 +8 区的 0 点到 8 点),
        下次从本地日期起抓,中间那段 UTC 时间永远抓不回来。现读写两端
        都钉 UTC;读出后 download() 再退 1 天做重叠。
        """
        if self._cursor_path.exists():
            val = self._cursor_path.read_text().strip()
            if val:
                return val
        d = _cursor_now().date() - datetime.timedelta(
            days=self.retention_days)
        return d.isoformat()

    # ── CSV parser (single source of truth, replaces former parse_row) ──

    def harvest(self):
        """Yield (ip_or_cidr, Evidence) per CSV row written by download().

        Each row is ``[indicator, classification_type, protocol, modified]``
        (4th column = pulse modified timestamp, feeds ``first_seen`` for time
        decay; older 3-column CSVs without the timestamp still parse and
        simply leave ``first_seen`` unset). The protocol is carried in
        ``native_categories`` (matches the read path). ``reliability`` is
        left as None so lookup falls back to the source's class-level 0.55.
        """
        with open(self._path, "r", newline="", encoding="utf-8") as f:
            for row in csv.reader(f):
                if len(row) < 2:
                    continue
                ip_or_cidr = row[0].strip()
                ctype = row[1].strip()
                protocol = row[2].strip() if len(row) > 2 else ""
                modified = row[3].strip() if len(row) > 3 else ""
                if not ip_or_cidr or not ctype:
                    continue
                native_categories = [protocol] if protocol else []
                yield ip_or_cidr, Evidence(
                    classification_type=ctype,
                    verdict="malicious",
                    first_seen=modified or None,
                    native_categories=native_categories,
                )
