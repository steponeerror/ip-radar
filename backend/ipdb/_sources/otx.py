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
from ._base import DEFAULT_USER_AGENT
from .._evidence import Evidence
from ._download import CancelToken, CancelledError, atomic_write_bytes
# #497 第一张:重试判据与退避共享件(原 _fetch 独立循环并进 #491 那套)。
from ._retry import sleep_backoff, with_retries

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
# Budget safety net. 出处:旧估计 7 天窗口约 574 页、每页约 6 秒 ≈ 57 分钟;
# 2026-11-28 开发机实测(#447 第二张 PR 读数):1 天 53 秒、7 天 118 秒、
# 首次 14 天回看 179 秒(2,584 个 pulse、每页 20 个、约 130 页;分页新的
# 在前——第 1 页首条 modified 2026-11-28T13:50:09、末条 13:35:21)。3600s
# 对 14 天窗口绰绰有余;真掐断时 download() 不落盘直接抛错,下次重试从
# 同一窗口重抓(早停游标规则已删,#447 追加裁决 2026-11-29:接口只有
# modified_since 下界没有上界,已抓边界推不出未抓方向)。The per-request
# _TIMEOUT still bounds hangs.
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
    # #1622 数据许可声明(OTX pulses 为用户提交内容,无单一数据许可(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "AlienVault OTX", "url": "https://otx.alienvault.com"}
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
    # 手动触发一次 otx 更新。(已划账:HARVEST_REV 3→4 时一并兑付,
    # #1866 PR-3;当前代码代的 otx 重建都带这道过滤。)

    def __init__(self, data_dir):
        super().__init__(data_dir)
        self._cursor_path = data_dir / "otx_last_fetch.txt"


    # ── Download (REST pagination with modified_since) ──

    def _fetch(self, url: str, headers: dict, retries: int = 3,
               token: CancelToken | None = None) -> bytes:
        """GET with the shared retry/backoff (#497,原独立循环收口)。

        同 _http_get 的三条行为变化:①每次将重试记一条 warning(旧版
        logger.info 且无 URL);②4xx(除 ≥500/408/429,判据见
        _sources._retry.is_retryable)不再重试;③退避期间可被 token
        取消。调用点 ``retries=3 if first else 1`` 的取值不动(事实包
        §3:找不到区别对待的成文理由,但改行为不在本张)。次数语义、
        退避 2s/4s、最后一次失败原样 re-raise 不变。"""

        def _one() -> bytes:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
                return resp.read()

        # what 用源名不用 URL:旧版重试日志即无 URL,保持该形状。
        return with_retries(
            _one, what=self.name, retries=retries, token=token,
            log=logger)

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
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "application/json",
        }

        # indicator -> {(ctype, protocol, modified)}
        collected: dict[str, set[tuple[str, str, str]]] = {}
        first = True
        # #1982 翻页尽头判定状态(口径照同族 otx_subscribed,#1627/#1683
        # 先例;上游证据 docs 仓 reports/2026-12-25-batch-night/
        # facts-otx-stream-end.md §3:官方 SDK 只认 next 断链):尽头 =
        # 页内 next 为 null;next 在而 results 空、或 results 键缺席 =
        # 坏页(退避 8s 重试一次,仍坏走整体失败契约);count/next 缺席
        # 的老形状降级为「连续两个空页才算尽头」(otx_subscribed 同款)。
        empty_streak = 0
        pulses_taken = 0
        total_pulses: int | None = None

        while True:
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            if time.time() - t0 > budget:
                # 预算掐断:不合并、不写游标,整体抛错,下次重试从同一
                # 窗口重抓(#447 追加裁决 2026-11-29,早停游标规则已删——
                # 接口没有上界/排序参数,已抓边界推不出未抓段的方向)。
                # 日志顺手打出已抓部分的最早/最晚 modified,生产上能看见
                # 分页方向(实测新的在前,见 _DEFAULT_POLL_SECONDS 注释)。
                mods = [
                    dt
                    for triples in collected.values()
                    for (_c, _p, m) in triples
                    if (dt := _parse_modified(m)) is not None
                ]
                span = (
                    f", fetched modified {min(mods).isoformat()}.."
                    f"{max(mods).isoformat()}"
                    if mods else ", no parseable modified yet")
                logger.info(
                    f"{self.name}: reached {budget}s budget after "
                    f"{page - 1} pages, aborting without writing{span}")
                raise RuntimeError(
                    f"{self.name}: download exceeded {budget}s budget "
                    f"after {page - 1} pages; nothing written, next run "
                    f"refetches the same window")

            params = f"limit={_PAGE_SIZE}&page={page}"
            params += f"&modified_since={modified_since}"
            url = f"{_ACTIVITY_URL}?{params}"

            try:
                body = self._fetch(url, headers, retries=3 if first else 1,
                                   token=token)
                data = json.loads(body)
            except CancelledError:
                # 取消原样上抛(#497 评审必须改①):退避期间用户取消不能
                # 折成 RuntimeError——折了任务终态是 failed、进 1h 退避梯、
                # 连败 +1,而不是 _task_state 约定的 cancelled。
                raise
            except Exception as e:
                if first:
                    raise RuntimeError(
                        f"{self.name} REST poll failed: {e}")
                # 半路出错:同样不合并、不写游标,整体抛错重抓同一窗口
                # (#447 追加裁决 2026-11-29,同预算掐断)。
                logger.warning(
                    f"{self.name}: REST error after partial data: {e}")
                raise RuntimeError(
                    f"{self.name}: REST error after partial data: {e}; "
                    f"nothing written, next run refetches the same window")

            if first:
                # #1982:上线后核真实页形状的窗口(本机无 key,带凭据页
                # 形状未在线验证,facts-otx-stream-end.md §3)。只记字段
                # 有无与 count 值——不记 key、不记任何 URL / 查询串
                # (next 是带查询串的完整 URL,也只记有无)。
                # review-1986 P2-2:生产日志级别写死 INFO,debug 永远
                # 看不到,改 info(仍只首页打一次)。
                if isinstance(data, dict):
                    logger.info(
                        f"{self.name}: otx page shape: "
                        f"count={data.get('count', '<absent>')} "
                        f"next={'present' if data.get('next') else ('null' if 'next' in data else '<absent>')}")

            # #1982:2xx 但 results 键缺席,或 next 在而 results 空 = 坏页,
            # 不是尽头;退避 8s 重试一次(otx_subscribed 单次重试节奏同款),
            # 仍坏走现有整体失败契约(不落盘、游标不前进)。首页即坏快败
            # (镜像 otx_subscribed 首页语义)。review-1986 P2-1:页体不是
            # JSON object(如顶层是 list / 字符串)同样按坏页处理,下面的
            # data.get 才不会 AttributeError。
            next_link = data.get("next") if isinstance(data, dict) else None
            results = data.get("results") if isinstance(data, dict) else None
            bad_page = (not isinstance(data, dict)) or (
                "results" not in data) or (
                next_link is not None and not results)
            if bad_page:
                reason = (
                    "payload is not a valid payload" if not isinstance(data, dict)
                    else "payload lacks 'results'" if "results" not in data
                    else "next present but results empty")
                if first:
                    raise RuntimeError(
                        f"{self.name}: page 1 failed — {reason} "
                        f"(bad OTX_API_KEY / WAF / outage)")
                sleep_backoff(8, token)
                try:
                    body = self._fetch(url, headers, retries=1, token=token)
                    data = json.loads(body)
                except CancelledError:
                    raise
                except Exception as e:
                    logger.warning(
                        f"{self.name}: REST error after partial data: {e}")
                    raise RuntimeError(
                        f"{self.name}: REST error after partial data: {e}; "
                        f"nothing written, next run refetches the same window")
                results = data.get("results") if isinstance(data, dict) else None
                next_link = data.get("next") if isinstance(data, dict) else None
                if (not isinstance(data, dict)) or (
                        "results" not in data) or (
                        next_link is not None and not results):
                    logger.warning(
                        f"{self.name}: page {page} bad after retry: {reason}")
                    raise RuntimeError(
                        f"{self.name}: page {page} not a valid payload "
                        f"after retry ({reason}); nothing written, next "
                        f"run refetches the same window")

            pulses = results or []
            if not pulses:
                # 空页走到这里只有两种情况:next 为 null(真尽头),或
                # count/next 缺席的老形状(两连空才算尽头,otx_subscribed
                # 同款 empty_streak)。
                if "next" in data:
                    break
                empty_streak += 1
                if empty_streak >= 2:
                    break
                page += 1
                first = False
                continue
            empty_streak = 0
            # #1627 同款:每页读 count = 本窗口总 pulse 数,收尾对账用;
            # 缺席/非整数时对不了账,不冒充。
            pulses_taken += len(pulses)
            try:
                total_pulses = int(data.get("count"))
            except (TypeError, ValueError):
                pass

            # review-1986 P2-1:逐 pulse 处理循环包一层失败契约——上游
            # 返回 results 里混进非 pulse 形状(如字符串)时 pulse.get
            # 会炸,不能让裸 AttributeError 直穿:与半路 REST 错同口径
            # 转 RuntimeError(WARNING + 不落盘、游标不前进,下次重抓
            # 同一窗口)。
            try:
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
            except Exception as e:
                logger.warning(
                    f"{self.name}: REST error after partial data: {e}")
                raise RuntimeError(
                    f"{self.name}: REST error after partial data: {e}; "
                    f"nothing written, next run refetches the same window")

            # #1982:next 断链 = 尽头,不再试下一页(SDK walkapi 同款:
            # 只认 next 断链,空 results 不是尽头信号)。
            if "next" in data and next_link is None:
                break

            page += 1
            first = False

        # #1982 收尾对账(口径照 otx_subscribed #1627 的 dropped_pulses
        # 写法:早停/短缺必须带丢弃计数,无证据即无话):实收 pulse 数
        # 少于上游 count 时记账 + 告警,不改收尾结果(不自动重取);
        # count 缺席时报不了 dropped,不装 0。
        if total_pulses is not None and pulses_taken < total_pulses:
            dropped = max(0, total_pulses - pulses_taken)
            logger.warning(
                f"{self.name}: stream end but count reconciliation short — "
                f"dropped_pulses={dropped} of {total_pulses} "
                f"({pulses_taken} pulses taken)")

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
        # 永远抓不回来。走到这里 = 本轮完整抓完,游标写今天;预算掐断或
        # 半路出错在上面已抛错,不落盘、不写游标(#447 追加裁决 2026-11-29)。
        cursor_date = _cursor_now().date()
        atomic_write_bytes(
            self._cursor_path, (cursor_date.isoformat() + "\n").encode("utf-8"))

        n_rows = len(merged)
        elapsed = time.time() - t0
        logger.info(
            f"Downloaded {self.name} "
            f"({len(collected)} indicators fetched, "
            f"{n_rows} rows on disk after merge, "
            f"{page - 1} pages in {elapsed:.1f}s")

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
        unparsed_keys: list[tuple[str, str, str]] = []
        for key, modified in merged.items():
            dt = _parse_modified(modified)
            # 解析不了的修改时间(旧 3 列行)不受保留期约束,原样保留;
            # 这类行会永远留下,数出来打 warning 让它可见(评审建议 5,
            # #447:去留规则不变,只加可见性)。
            if dt is None:
                unparsed_keys.append(key)
            if dt is None or dt >= cutoff:
                kept[key] = modified
        merged = kept
        if unparsed_keys:
            sample = "; ".join(
                repr(k) for k in unparsed_keys[:2])
            logger.warning(
                f"{self.name}: {len(unparsed_keys)} row(s) kept with "
                f"unparseable modified timestamp (exempt from "
                f"{self.retention_days}d retention), e.g. {sample}")

        if not merged:
            raise RuntimeError(
                f"{self.name}: merge left no rows within "
                f"{self.retention_days}d retention; refusing to write")
        return merged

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
