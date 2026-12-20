"""AlienVault OTX subscribed-stream source — curated pulse library via REST.

2026-10-07 立项(方案 B),与 otx.py(activity 全网自动扫描流)同发布者不同流:

- 抓取面 = 账号订阅库(/api/v1/pulses/subscribed),数据 = 用户策展的作者群
  (蜜罐运营方/威胁研究团队),demo 账号实测 83 pulses/4 authors/16,929 唯一 IPv4,
  对比 activity 流同窗口仅数百条。
- 取数正解 = limit=1 逐页(每页单 pulse、指标全量内联,~0.5s/页;大页(≥5)必
  504——OTX 60s 网关闸,序列化整页全部 indicators 撞闸,2026-10-07 实测)。
  枚举页被巨型 pulse 挡住(504 重试一次仍败)则跳过该 pulse 记账继续,
  下轮 12h 槽位再补——流是滚动的,单轮缺页可容忍。
- 分类 = 双路:indicator 自带 role 字段优先(bruteforce→brute-force,逐 IP
  精确),pulse 名关键词兜底(Botnet List→c2-server 等,规则来自 2026-10-07
  实测 pulse 名分布),都miss→blacklist(通用策展榜)。
- 去重键 = (IP, 分类),非裸 IP:同分类重复观测(45,330 行→5,867 唯一,
  87% 重复——均指同一蜜罐内的同分类重复上报)保 created 最新行;跨 pulse
  异分类观测(同 IP 见于 Botnet List=c2-server 与 Phishing List=
  phishing)各自保留——证据不预坍缩,坍缩点在 rebuild 的逐 CIDR 累加
  (convention 3;otx.py 同型保 per-ctype 元组)。first_seen 落观测时间
  (provenance 三时间戳中的观测侧)。
- 谱系:derived=True(聚合平台,与 otx/firehol/ipsum 同层)。dedup_lineage
  在存在更强非派生源时剔除本源(spec 2026-08-29 §3.3);残余回声 = activity
  流与订阅流对同一 pulse 双计(仅当无任何非派生源覆盖该 IP 时),与 firehol/
  ipsum 重叠镜像同口径的保守近似,接受。
- 镜像卷谱系注:CyberHunterAutoFeed 的 URLHaus/Twitter 卷是公开 feed 搬运,
  与 urlhaus 源存在观测重叠——derived 标记 + 谱系去重兜底,不单独剔除
  (Botnet List 卷为 malware-traffic-analysis 谱系,非重复数据,保留)。

WAF 注(2026-10-07 实测):OTX 拦 Python-urllib 指纹(403),带本工具 UA
(_base.DEFAULT_USER_AGENT,对外身份串,#679 单源点)的 urllib 请求在
per-pulse indicators 端点被拦;subscribed 端点同 UA 可过。
若线上 403 频发,备选 = 换 UA 复测(风险栏,未启用)。

载入期基础设施过滤(2026-12-16 #1222 所有者裁决翻开):订阅流曾把 curated
名册里的公共解析器(OpenDNS 208.67.222.222)指成恶意,金标锚误报同形 8 起
的最新一起;声明翻 True 后载入面排除,与 otx activity 流 #450 同形同治。
"""
import csv
import io
import json
import logging
import os
import time

from .._source_base import Source
from ._base import DEFAULT_USER_AGENT
from .._evidence import Evidence
from .._classification import normalize
from ._download import CancelToken, CancelledError, atomic_write_bytes
from ._retry import sleep_backoff

logger = logging.getLogger(__name__)

_SUBSCRIBED_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"
_DEFAULT_BUDGET_SECONDS = 900
# #1627(2026-12-20 所有者裁「修分页取全 + 超量丢弃计数告警」):旧值 100
# 配 limit=1 意味着订阅 >100 pulse 时帽外部分每槽静默蒸发(旧 warning 写
# 「tail deferred to next slot」是假话——下槽从头翻页,tail 永不补取)。
# 1000 = 十倍余量(2026-10-07 实测 83 pulse,现 >100);env 可再调,
# 但任何早停(预算/页帽)都按丢弃 pulse 数告警,不再静默。
_MAX_PAGES = 1000
_TIMEOUT = 90

# otx_subscribed indicator 自带 role 字段(pr0viehh 蜜罐逐 IP 角色标签,
# 2026-10-07 实测仅 bruteforce 一种取值)→ IntelMQ。未命中走 pulse 名关键词
# 兜底链(otx_subscribed._NAME_RULES),两个都 miss → blacklist。
OTX_SUBSCRIBED_ROLE_MAP = {
    "bruteforce": "brute-force",
}

# pulse 名关键词 → IntelMQ 分类,首中即停(顺序=优先级)。规则来源:2026-10-07
# 对 demo 账号 83 个订阅 pulse 名的实测分布;"(s3" 捕捉非端口型 S3# 行为
# 脉冲(HTTP Range/敏感文件探测等均为扫描行为)。
_NAME_RULES: list[tuple[str, str]] = [
    ("botnet", "c2-server"),
    ("malware delivery", "malware-distribution"),
    ("urlhaus", "malware-distribution"),
    ("phishing", "phishing"),
    ("brute force", "brute-force"),
    ("bruteforce", "brute-force"),
    ("ics targeting", "scanner"),
    ("scan port", "scanner"),
    ("(s3", "scanner"),
]


def _classify_row(role: str, pulse_name: str) -> tuple[str, str]:
    """role → pulse 名关键词 → blacklist。返回 (classification_type, native_tag)。

    role 是 indicator 记录自带的逐 IP 角色标签(蜜罐源常用,如 bruteforce);
    native_tag 进 native_categories(前端 chip),取实际命中词保持可追溯。
    """
    if role:
        mapped = normalize(role, OTX_SUBSCRIBED_ROLE_MAP)
        if mapped != "other":
            return mapped, role
    name = (pulse_name or "").lower()
    for kw, ctype in _NAME_RULES:
        if kw in name:
            return ctype, kw
    return "blacklist", ""


class OtxSubscribedSource(Source):
    """Subscribed pulse library (curated) — Source subclass, CSV transport.

    download() 全量重写 CSV(滚动窗口语义,与 otx activity 同型):
    [indicator, ctype, tag, author, pulse, created, description]
    """

    name = "otx_subscribed"
    # #1622 数据许可声明(OTX pulses 为用户提交内容,无单一数据许可(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "AlienVault OTX", "url": "https://otx.alienvault.com"}
    category = "threat"
    fields = ("is_malicious",)
    classification_type = "blacklist"   # class-level default; harvest sets per-row
    verdict = "malicious"
    url = _SUBSCRIBED_URL
    filename = "otx_subscribed.csv"
    stale_days = 1          # 12h 槽位网格;Live 蜜罐 pulse 时更、CyberHunter 日更
    reliability = 0.6       # 策展库主体为原创蜜罐观测,略高于 activity 流的 0.55
    derived = True          # 聚合平台:谱系去重用(spec 2026-08-29 §3.3)
    provenance_tier = "C"   # C=聚合派生(S21):订阅 pulse 平台聚合(同 otx)
    authoritative_for = ()
    # 载入期基础设施过滤:开(#1222 所有者裁决 2026-12-16)。#531(2026-11-28)
    # 曾按存量源契约显式关;本源是 64 个 False 之一,但 curated 名册里的
    # 公共解析器(OpenDNS 208.67.222.222 等)被订阅流 pulse 指成恶意,
    # 金标锚巡检 finding 8 起同形误报的最新一起——与同平台 otx activity
    # 流 #450(2026-11-25,ControlD 76.76.10.11)同形同治。排除只发生
    # 在载入面(数据文件零改写,IP_RADAR_INFRA_NOISE_FILTER=0 + 重建
    # 可原样回算),走基类 A 车道 InfraNoiseGate 中央接线。
    infra_noise_filter = True

    def _fetch_json_page(self, page: int, headers: dict,
                         token: CancelToken | None = None) -> dict | None:
        """取第 page 页(limit=1);失败(含 504 HTML)返回 None(原因入 debug 日志)。

        #850:token 传进 _http_get;CancelledError 原样上抛不折成 None
        (折进去 = 吞取消,cn_isp 同判例)。"""
        url = f"{_SUBSCRIBED_URL}?limit=1&page={page}"
        try:
            return json.loads(self._http_get(
                url, headers=headers, timeout=_TIMEOUT, retries=2,
                token=token))
        except CancelledError:
            raise
        except Exception as e:
            logger.debug(
                f"{self.name}: page {page} fetch failed: "
                f"{type(e).__name__}: {e}")
            return None

    def download(self, token: CancelToken | None = None) -> None:
        key = os.environ.get("OTX_API_KEY", "").strip()
        if not key:
            raise RuntimeError(
                f"{self.name}: OTX_API_KEY not set — cannot poll subscribed stream")
        headers = {
            "X-OTX-API-KEY": key,
            "Accept": "application/json",
            "User-Agent": DEFAULT_USER_AGENT,
        }
        budget = int(os.environ.get(
            "OTX_SUBSCRIBED_BUDGET_SECONDS", _DEFAULT_BUDGET_SECONDS))
        max_pages = int(os.environ.get(
            "OTX_SUBSCRIBED_MAX_PAGES", _MAX_PAGES))
        t0 = time.time()

        # (ip, ctype) -> [tag, author, pulse, created, description]:跨 pulse
        # 异分类观测各自保留(convention 3 证据不预坍缩,坍缩点在 rebuild)
        collected: dict[tuple[str, str], list] = {}
        page, empty_streak, blocked, pulses_seen = 1, 0, 0, 0
        # #1627:OTX 每页带 count = 订阅库总 pulse 数,用它算「本槽丢弃数」
        total_pulses: int | None = None
        stop_reason: str | None = None   # None = 翻到订阅库尽头(取全)

        logger.info(f"Downloading {self.name} (REST /pulses/subscribed, limit=1 pages)")

        while page <= max_pages:
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            if time.time() - t0 > budget:
                stop_reason = f"reached {budget}s budget at page {page}"
                logger.info(f"{self.name}: {stop_reason}, stopping early")
                break

            data = self._fetch_json_page(page, headers, token=token)
            if data is None or "results" not in data:
                # 504/瞬时错误:重试一次(8s),仍败则记账跳过(巨型 pulse 挡页)
                # #850 修批(评审 S-10①):退避等待带令牌——等待期取消即醒抛
                # CancelledError,不再盲睡满 8s 才到下一步预检;无令牌时
                # sleep_backoff 等价裸 time.sleep。
                sleep_backoff(8, token)
                data = self._fetch_json_page(page, headers, token=token)
                if data is None or "results" not in data:
                    if page == 1:
                        # 首页即败 = key 错/WAF/断供,快败镜像 otx.py 首页语义:
                        # 不烧余下 ~99 页 + 900s 预算才在收尾 RuntimeError
                        reason = ("fetch/JSON failed after retry" if data is None
                                  else "payload lacks 'results'")
                        raise RuntimeError(
                            f"{self.name}: page 1 failed — {reason} "
                            f"(bad OTX_API_KEY / WAF / outage)")
                    blocked += 1
                    empty_streak = 0
                    page += 1
                    continue

            pulses = data.get("results") or []
            if not pulses:
                empty_streak += 1
                if empty_streak >= 2:
                    break            # 订阅库尽头(两连空确认)
                page += 1
                continue
            empty_streak = 0
            pulses_seen += 1
            try:
                total_pulses = int(data.get("count"))
            except (TypeError, ValueError):
                pass                 # 上游不给 count → 丢弃数报 unknown

            pulse = pulses[0]
            author = str(pulse.get("author_name") or "")
            pname = str(pulse.get("name") or "")

            for ind in (pulse.get("indicators") or []):
                itype = ind.get("type")
                if itype not in ("IPv4", "IPv6", "CIDR", "IPv4CIDR"):
                    continue        # domain/URL/FileHash 不入键空间(架构红线)
                value = ind.get("indicator", "").strip()
                if not value:
                    continue
                # 指标自己的 created 优先(#523 裁决 Q28);缺席退所属脉冲的
                # modified(字段名同 otx.py 用的「modified」);两处都没有
                # 才留空——CSV 的 created 列写的就是这个回退后的值,
                # harvest() 无需再回退。
                created = str(ind.get("created") or pulse.get("modified") or "")
                ctype, tag = _classify_row(
                    str(ind.get("role") or ""), pname)
                # 同 (IP, 分类) 重复观测保 created 最新行;异分类互不覆盖
                pair = (value, ctype)
                prev = collected.get(pair)
                if prev is not None and prev[3] >= created:
                    continue
                collected[pair] = [tag, author, pname, created,
                                   str(ind.get("description") or "")]

            page += 1

        if page > max_pages and stop_reason is None:
            stop_reason = f"hit {max_pages}-page cap at page {page - 1}"
        if stop_reason is not None:
            # #1627:早停必须带丢弃计数(无证据即无话——上游 count 缺席时
            # 明写 unknown,不冒充 0)。旧文案「deferred to next slot」是
            # 假话:下槽从头翻页,tail 永不补取。
            if total_pulses is not None:
                dropped = max(0, total_pulses - pulses_seen - blocked)
                dropped_repr = str(dropped)
            else:
                dropped_repr = "unknown"
            logger.warning(
                f"{self.name}: {stop_reason} before stream end — "
                f"dropped_pulses={dropped_repr} of {total_pulses or '?'} "
                f"NOT harvested this slot ({pulses_seen} taken, "
                f"{blocked} blocked pages)")
        if blocked:
            logger.warning(
                f"{self.name}: {blocked} page(s) blocked by 504 "
                f"(mega-pulse serialization); those pulses skipped this round")
        if not collected:
            raise RuntimeError(f"{self.name}: no IP indicators harvested")

        # 全量重写 CSV(滚动窗口,harvest() 的唯一消费源;原子落地,
        # 写一半的 CSV 不会以新 mtime 冒充新证据)
        self._data_dir.mkdir(parents=True, exist_ok=True)
        buf = io.StringIO()
        writer = csv.writer(buf)
        for (indicator, ctype), rest in sorted(collected.items()):
            writer.writerow([indicator, ctype] + rest)
        atomic_write_bytes(self._path, buf.getvalue().encode("utf-8"))

        unique_ips = len({ip for ip, _ in collected})
        elapsed = time.time() - t0
        logger.info(
            f"Downloaded {self.name} "
            f"({unique_ips} unique IPs, {len(collected)} rows, "
            f"{pulses_seen} pulses, {blocked} blocked pages, {elapsed:.0f}s)")

    # ── CSV parser(single source of truth)──

    def harvest(self):
        """Yield (ip_or_cidr, Evidence) per CSV row download() wrote.

        列 = [indicator, ctype, tag, author, pulse, created, description];
        created → first_seen(观测时间,接时间衰减;download 面已做过
        「指标 created 缺席退脉冲 modified」的回退,#523,这里直接用
        列值),tag → native_categories,
        author/pulse/description → extra(无损)。reliability 留 None 走类级 0.6。
        """
        with open(self._path, "r", newline="", encoding="utf-8") as f:
            for row in csv.reader(f):
                if len(row) < 2:
                    continue
                ip_or_cidr = row[0].strip()
                ctype = row[1].strip()
                if not ip_or_cidr or not ctype:
                    continue
                tag = row[2].strip() if len(row) > 2 else ""
                author = row[3].strip() if len(row) > 3 else ""
                pulse = row[4].strip() if len(row) > 4 else ""
                created = row[5].strip() if len(row) > 5 else ""
                description = row[6].strip() if len(row) > 6 else ""
                extra = {}
                if author:
                    extra["author"] = author
                if pulse:
                    extra["pulse"] = pulse
                if description:
                    extra["description"] = description
                yield ip_or_cidr, Evidence(
                    classification_type=ctype,
                    verdict="malicious",
                    first_seen=created or None,
                    native_categories=[tag] if tag else [],
                    extra=extra or None,
                )
