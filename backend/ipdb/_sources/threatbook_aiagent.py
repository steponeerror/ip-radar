"""ThreatBook Artex / CyberStrikeAI 情报 feed — 多子表目录源(echelon 模式).

微步在线(ThreatBook,threatbook.cn)为其 Artex AI 渗透测试智能体与
CyberStrikeAI 运营的两张每日更新 feed(工单 #1020;入口
https://threatbook.cn/ArtexFAQ.txt 第 7 问,2026-12-10 实抓):

- Artex:  ``https://threatbook.cn/hubfs/Feeds/ARTEX.txt``(2026-12-10 实抓
  844 行 / 721 个不同地址)
- CyberStrikeAI: ``https://threatbook.cn/hubfs/Feeds/CSAI.txt``(882 行 /
  770 个不同地址)

每行 ``IP:端口``,一行一条;同一地址多端口 = 多行。发布者自述:Artex
2026-07 开源、2026-10-08 转闭源后被攻击者滥用引发多起事件;两表是
「Artex / CyberStrikeAI 相关的主机、IP、域名及暴露控制台情报」,且官方
明言 **「IP 情报适合用于辅助识别和关联分析,不能仅凭 IP 是否命中就判断
是否存在 Artex 攻击」**(表内有授权渗透节点)。

一个发布者两张表做成**一个源**(不拆两个):同发布者的两张表不是两个
独立证人,拆开会让同时上两表的地址多得一票(「回声不是印证」);哪张表
命中照实留在每条证据的 ``native_categories``(``artex`` / ``cyberstrikeai``,
页面标签可见)。两表重叠实测 14 个地址(2026-12-10)。

分类与权重(2026-12-18 #1348 起,裁决 Q2/Q5/rulings.md):
- ``classification_type = "offensive-ai-agent"``(攻击型 AI 智能体):
  断言的是主机角色——这台主机上跑着一个对公网开放的攻击型 AI
  智能体实例,不说它攻击过谁、不知道运营者是谁(Q1/Q3)。此前挂
  ``blacklist``(词表当时没有对应类;新类型由所有者裁决扩词表,
  rulings.md Q5)。半衰期仍走缺省 60 天(类型不在
  ``DECAY_OVERRIDES``)。
- ``verdict = "malicious"``:同类策展名单(echelon / threatcluster /
  knock_knock)一致拼法。证据统一打 ``exposed-instance`` 标签
  (三家来源同标签,Q10):``_EXPOSED_INSTANCE_TAG``(「暴露实例」
  ——任何人都能调用的工具控制台)。
- ``reliability = 0.60``:第一方厂商策展、每日更新;但发布者自己说命中
  不等于在攻击(含授权渗透节点),不配第一方传感网源的 0.70。
- ``provenance_tier = "A"``:发布者 threatbook.cn 直接发布(官方一手,
  abuseipdb/threatfox 同档;非传感网自采,权重降档已在 reliability 体现)。

时间:文件首行 ``# Last updated: YYYY-MM-DD HH:MM:SS`` 是**北京时间
UTC+8**(2026-12-10 03:48 GMT 抓到当天 10:00:02 —— 偏移至少 +6h12m,
排除 UTC;取 +8 的依据是发布者在北京),入库前转 UTC ISO 带 ``+00:00``;
**不把原串直接写时间槽**
(``_logodds.parse_ts`` 把无时区串当 UTC,会漂 8 小时)。原串照实留
``extra.feed_updated``(证据不灭失)。单时间源只写 ``last_seen``
(#523;``single_timestamp_means = "last_seen"`` 声明契约),不写
``first_seen`` —— 缺 first_seen 只是衰减钟按最近见到走(= feed 首行的
Last updated),衰减从那一刻起算,只是不按首见打折
(``_logodds._age_days`` 单时间即用;本类型半衰期走缺省 60 天),匹配
「每日全量重摆、无逐行首见」的数据形状。

证据粒度:每个「地址 × 表」一条 —— 同地址多端口行在本表内聚合,
``extra.ports`` 升序去重整数列表(端口是这条观测的属性,不拆多条);两表
都有的地址在同一个组里有两条(``native_categories`` 不同);融合侧同源
多观测只取最强一条(``_merge._assess_classification`` →
``_logodds.accuser_pool``,backend/ipdb/_merge.py:317-343),归因也按源名
去重(:354-365),所以不会多得一票——主会话 2026-12-10 读码核实。

下载守卫(echelon / abuseipdb / blocklist_netua 先例):每份 200 后校验
首行匹配 ``# Last updated:`` 正则 **且** 至少 1 行数据,不合规 = 该份
下载失败、旧文件字节级不动;**两份全失败 = RuntimeError 零替换**
(fail-closed,200 但空文件不许让下次 rebuild 静默清库)。坏行
(非 ``IP:端口``)harvest 跳过并计数留痕。

许可 FLAG(2026-12-10):FAQ 页未标注数据许可 —— 按非商用本地情报用途
收(echelon 先例);日更一次、串行两 GET,礼貌不并发。
"""
import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .._evidence import Evidence
from .._source_base import Source, harvest_quiet
from ._base import DEFAULT_USER_AGENT, error_tail
from ._download import (CancelToken, CancelledError,
                        atomic_write_bytes, download_file)

logger = logging.getLogger(__name__)


# 两张 feed(权威清单;label = native_categories 里的表名,文件名照发布者)
_FEEDS = (
    ("artex", "ARTEX.txt",
     "https://threatbook.cn/hubfs/Feeds/ARTEX.txt"),
    ("cyberstrikeai", "CSAI.txt",
     "https://threatbook.cn/hubfs/Feeds/CSAI.txt"),
)

# 下载守卫锚:首行必须是「# Last updated: YYYY-MM-DD HH:MM:SS」(整行,
# 尾部不许挂别的 —— 截断/改版行拒收)
_HEADER_RE = re.compile(r"^# Last updated: (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})$")

# 首行时间戳的时区 = 北京时间 UTC+8(2026-12-10 03:48 GMT 抓到当天
# 10:00:02,比抓取时刻晚 —— 偏移至少 +6h12m 排除 UTC,取 +8 依据是
# 发布者在北京;见模块 docstring「时间」节)
_TZ_BEIJING = timezone(timedelta(hours=8))

# 三家来源(offensive.agency、ThreatBook、ThreatFox AI 行)统一打的
# 「暴露实例」标签(rulings.md Q10,2026-12-18)
_EXPOSED_INSTANCE_TAG = "exposed-instance"


def _header_utc(raw: str) -> str:
    """首行时间串(北京时间)→ UTC ISO 带 ``+00:00``。"""
    dt = datetime.strptime(raw, "%Y-%m-%d %H:%M:%S").replace(
        tzinfo=_TZ_BEIJING)
    return dt.astimezone(timezone.utc).isoformat()


class ThreatbookAiAgentSource(Source):
    name = "threatbook_aiagent"
    # #1622 数据许可声明(ThreatBook feed 条款未入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "ThreatBook", "url": "https://threatbook.io"}
    category = "threat"
    url = ""  # unused — custom download() handles the two feed endpoints
    url_exempt = True  # #253:url 有意空串(双端点走 _FEEDS),护栏豁免
    filename = "threatbook_aiagent"   # directory name(目录名 = 源名)
    fields = ("is_malicious",)        # typed 源装饰位;真正轴是 classification_type
    classification_type = "offensive-ai-agent"
    verdict = "malicious"
    stale_days = 1        # 日更档:声明刷新周期后一天一刷(#1169,_scheduler._period_of);过期线 48h,超过才算断供
    # #1169:上游两张每日更新 feed,声明刷新周期后一天只刷一次
    refresh_period_h = 24
    reliability = 0.60    # 第一方厂商策展;发布者自述命中≠在攻击(见 docstring)
    authoritative_for = ()   # 不给任何字段当权威(纯指控面,SM-F1)
    republishes = ()         # 不是谁的转载(共现是同源重合,声明 #464 口径)
    provenance_tier = "A"    # A=官方一手(S21):threatbook.cn 运营方直接发布
    infra_noise_filter = True    # #531:新威胁源默认开(显式写,不靠继承)
    single_timestamp_means = "last_seen"   # #523:单时间源声明(契约测试钉)

    def __init__(self, data_dir: Path):
        super().__init__(data_dir=data_dir)
        self._path = data_dir / "threatbook_aiagent"   # directory, not file

    @property
    def download_host(self) -> str | None:
        return "threatbook.cn"

    # ── 下载(串行两 GET,礼貌不并发;守卫见 docstring)──

    @staticmethod
    def _validate_body(fname: str, data: bytes) -> None:
        """下载守卫:非空 + 首行匹配时间戳正则 + 至少 1 行数据。
        不过 = 该份下载失败(raise,旧文件不动)。"""
        if not data.strip():
            raise ValueError(f"{fname}: empty response")
        lines = data.decode("utf-8-sig").splitlines()   # 严格解码:守卫与 harvest 同口径(#1020 评审 B-3,先例 maltrail_mass_scanner;utf-8-sig 吃首行 BOM)
        first = lines[0].strip()
        m = _HEADER_RE.match(first)
        if not m:
            raise ValueError(
                f"{fname}: header line missing/garbled (got {first[:40]!r}) "
                f"— refusing to overwrite existing data")
        try:                                # 日期要真能解析(评审 B-2):9999-99-99 形表头落地后 harvest strptime 会每轮重建炸
            _header_utc(m.group(1))
        except ValueError:
            raise ValueError(
                f"{fname}: header timestamp unparseable (got {first[:40]!r}) "
                f"— refusing to overwrite existing data")
        if not any(l.strip() and not l.strip().startswith("#")
                   for l in lines[1:]):
            raise ValueError(
                f"{fname}: header present but zero data lines — refusing "
                f"to overwrite existing data (200-empty guard)")

    def download(self, token: CancelToken | None = None) -> None:
        """串行抓两份(小文件 ~15KB,礼貌不并发):每份
        ``download_file`` 抓 ``<fname>.dl`` scratch → 守卫校验 →
        ``atomic_write_bytes`` 落地(echelon 两阶段模式;#1281 起裸
        ``os.replace`` 收进共享原子落地单入口,同款 scratch+replace
        契约)。单份失败容忍(旧文件
        字节级不动、记 last_partial_failure / errors);**两份全失败 =
        RuntimeError,零替换**(fail-closed,echelon / abuseipdb 先例 —
        200 但空文件不许让下次 rebuild 静默清库)。校验全部在替换前,
        任何失败路径旧文件不动。UA = ``_base.DEFAULT_USER_AGENT``。"""
        self._path.mkdir(parents=True, exist_ok=True)
        landed: list[tuple[Path, Path]] = []   # (scratch, dest) 待裁决
        failed: list[str] = []
        errors: dict[str, str] = {}
        try:
            for _label, fname, url in _FEEDS:
                if token is not None and token.is_cancelled():
                    raise CancelledError(f"{self.name} download cancelled")
                dest = self._path / fname
                scratch = dest.with_name(dest.name + ".dl")
                try:
                    download_file(url, scratch, token=token, timeout=120,
                                  headers={"User-Agent": DEFAULT_USER_AGENT})
                    self._validate_body(fname, scratch.read_bytes())
                    landed.append((scratch, dest))
                except CancelledError:      # 取消不折进 failed(#1020 评审 P2-1,#835 判例):原样上抛、清 scratch,旧文件不动
                    scratch.unlink(missing_ok=True)
                    raise
                except Exception as e:      # noqa: BLE001 — 单份失败容忍
                    failed.append(fname)
                    errors[fname] = error_tail(e)
                    logger.warning(
                        f"Failed to download threatbook_aiagent/{fname}: {e} "
                        f"— keeping existing file")
                    scratch.unlink(missing_ok=True)
            self.last_partial_failure = failed
            self.last_partial_errors = errors
            if len(failed) == len(_FEEDS):
                for scratch, _dest in landed:
                    scratch.unlink(missing_ok=True)
                raise RuntimeError(
                    f"threatbook_aiagent: both feeds failed "
                    f"({'; '.join(errors.values())}) — upstream appears "
                    f"dead, keeping existing data (fail-closed)")
            for scratch, dest in landed:
                atomic_write_bytes(dest, scratch.read_bytes())
                scratch.unlink(missing_ok=True)
            logger.info("Downloaded threatbook_aiagent (%d/%d feeds)",
                        len(landed), len(_FEEDS))
        except CancelledError:
            for scratch, _dest in landed:   # 已抓未裁决 scratch 不残留
                scratch.unlink(missing_ok=True)
            raise

    # ── 解析(harvest → 基类 rebuild;infra gate / 时间绊线 / 提交回
    #    调全套都在基类 Source.rebuild 里,不覆写)──

    def harvest(self):
        """逐表读 → 同表内按地址聚合(多端口行并一条)→ 每地址 yield
        一条 ``(addr, Evidence)``。坏行(非 ``IP:端口``)跳过并计数
        (INFO 留痕);首行时间戳缺失/不合规 = 整份跳过并 WARNING
        (下载守卫已挡,这里只兜底)。"""
        import ipaddress as _ipa
        bad = 0
        for label, fname, _url in _FEEDS:
            p = self._path / fname
            if not p.exists():
                continue
            with open(p, "r", encoding="utf-8-sig") as f:   # utf-8-sig:首行 BOM 不混进时间戳正则
                m = _HEADER_RE.match(f.readline().strip())
                if m is None:
                    logger.warning(
                        "threatbook_aiagent/%s: header line missing — "
                        "skipping this file (download guard should have "
                        "kept the old copy)", fname)
                    continue
                last_seen = _header_utc(m.group(1))
                feed_updated = m.group(1)        # 原串照实留档
                ports: dict = {}                 # ip_address -> set[int]
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    host, sep, port = line.rpartition(":")
                    if (not sep or not port.isdigit()
                            or host.endswith(":")        # 裸 IPv6 无端口(2001:db8::1)≠ 另一个地址,计坏行(评审 B-4)
                            or not 0 <= int(port) <= 65535):
                        bad += 1
                        continue
                    try:
                        ip = _ipa.ip_address(host)
                    except ValueError:
                        bad += 1
                        continue
                    ports.setdefault(ip, set()).add(int(port))
            def _sort_key(ip):
                return (ip.version, int(ip))
            for ip in sorted(ports, key=_sort_key):
                yield str(ip), Evidence(
                    classification_type=self.classification_type,
                    verdict=self.verdict,
                    reliability=self.reliability,
                    tags=[_EXPOSED_INSTANCE_TAG],
                    native_categories=[label],
                    last_seen=last_seen,
                    extra={"ports": sorted(ports[ip]),
                           "feed_updated": feed_updated},
                )
        if bad:
            if not harvest_quiet():   # 采样面静音(#1671,design-1506 §7)
                logger.info(
                    "threatbook_aiagent: skipped %d bad line(s) at load "
                    "(not IP:port shape; data file untouched)", bad)

    def _data_files(self) -> list[Path]:
        # #465 卡16:目录型源只声明数据文件清单,新鲜度算法统一走基类
        # health() → _freshness(取两份中较新的 mtime)
        return [self._path / fname for _label, fname, _url in _FEEDS]
