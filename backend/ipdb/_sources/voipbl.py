"""voipbl.org VoIP Blacklist — Source 子类(一行一个 IPv4 网段的威胁名单)。

``https://www.voipbl.org/update/`` — ScopServ International(蒙特利尔)运营
的分布式 VoIP 黑名单,收 VoIP/SIP 扫描与注册暴破指控;主页自述
「distributed VoIP blacklist … VoIP Fraud」,多算法 + 外部源 + 人工确认
后才定威胁级。2026-11-29 实抓全量 2,097,061 字节 / 122,337 行:首行
``# TOTAL NETBLOCK: 122336``,其余 122,336 行每行一个 IPv4 网段,全文
仅此一条注释;/32 111,150 个,比 /32 宽的网段 11,185 个(最长到 /23),
零坏行、零重复、无同起点异长、无嵌套、按起点有序、无 IPv6。

许可与条款(2026-11-29 开主页核):服务免费,「This service is offered
completely free and is sponsered by ScopServ International」;Warranty 节
为 GPL 式无担保声明(「BECAUSE THE PROGRAM IS LICENSED FREE OF CHARGE
… AS IS … may modify and/or redistribute the program as permitted
above」);主页无停更/弃用声明(页脚 Copyright 2012-2020)。收录依用户
2026-11-29 「#641/#642 开票」裁决立项(设计读数见 docs 仓
reports/2026-11-29-add-sources/设计草案-642-voipbl.md)。

新鲜度:响应无 ``Last-Modified`` 头、文件内无时间戳(Cloudflare 缓存,
``x-proxy-cache: HIT``),活性只能靠不同两天各拉一次比 sha256 ——
2026-11-29 样本 sha256 = fd3213bc6462c1020e75a7705842b13089dfb16239498097ea5ffbbee6d8d5eb
(122,337 行;同日三次拉取逐字节同,主会话/实现者各一对;同日相同是
边缘缓存 ``x-proxy-cache: HIT`` 的必然结果,不算活性证据);跨天比对
读数由主会话补在本行。上游推荐消费者 4 小时一刷(主页 cron 示例)。

网段行整段当指控(dshield /24、spamhaus DROP 同做法,主会话裁决
2026-11-29):查询网段成员命中该记录,证据带网段范围,用户看得出是
网段级指控;黑名单导出器本就把网段单元排除在榜单外,整段收不会让
榜单多出网段成员。分类 brute-force:仓内 SIP 类信号全在此类
(blocklist_de sip 表、dataplane sipquery/sipregistration 先例);
可靠度 0.60 = 社区传感器暴破名单档(bruteforce/f3csystems/turris_greylist
同档);provenance_tier B = VoIP 运营方各自上报、voipbl.org 汇总的社区面
(非自家蜜罐舰队一手观测)。

转载关系:不声明 republishes —— 设计读数(2026-11-29,聚合源快照偏旧,
下界):firehol level1 覆 2.0%、level2 1.3%、malicious_ip 12.2%、
data_shield 4.6% 的 /32,无任何一家整份照搬,不是转载关系;主页也未
列外部源名单——按重合读数(≤12.2%)不构成转载,故不声明 ``derived``。
"""
import ipaddress as _ipa
import logging

from .._evidence import Evidence
from .._source_base import Source
from ._base import DEFAULT_USER_AGENT
from ._download import atomic_write_bytes, redact_url

logger = logging.getLogger(__name__)


class VoipblSource(Source):
    name = "voipbl"
    category = "threat"
    url = "https://www.voipbl.org/update/"   # 直写 https(http 会 307 跳,省一跳也避开重定向告警)
    filename = "voipbl.txt"
    fields = ("is_malicious",)               # 装饰位,威胁源都这么写
    classification_type = "brute-force"      # SIP 扫描/注册暴破(blocklist_de/dataplane 的 SIP 信号同类)
    verdict = "malicious"
    reliability = 0.60                       # 社区传感器暴破名单档(bruteforce/f3csystems/turris_greylist 同档;#544:声明 r 无排序数据支撑,照档写)
    provenance_tier = "B"                    # B=社区(S21;VoIP 运营方上报汇总,非自采蜜罐舰队)
    authoritative_for = ()                   # corroboration only(SM-F1)
    stale_days = 1                           # 日更;调度 12 小时一刷(_scheduler.py 对 stale_days ≤ 1 的源按 12 小时槽排),24 小时没拉下来算陈旧,与 SIP 同类 blocklist_de / dataplane 同档;错过一次周期后按 1h/2h/…/12h 阶梯重试
    # #1169:上游日更(未写明发布时刻),声明刷新周期后一天只刷一次
    refresh_period_h = 24
    infra_noise_filter = True                # #531 新源默认开;2026-11-29 全量实测挡 9.9.9.9/114.114.114.114/193.0.14.129 三行(gorkemgun 2026-11-21 误报同形)
    # 流式 rebuild:2026-11-29 全量实测 122,336 行零重复键、无同起点异长、
    # 无嵌套 → 每网段最多一条证据,single_evidence 流式无损
    # (malicious_ip/stopforumspam/honeypot_fyi 同款声明纪律,CPU 换内存)。
    single_evidence = True
    # 下载守卫地板:约今日行数(122,336)的四成。上游无 Content-Length,
    # download_file 对它查不了截断;守卫 = 首行总数对账 + 此地板双保险。
    MIN_NETS = 50_000

    def harvest(self):
        """逐行 yield ``(cidr, Evidence)``。跳过空行与 ``#`` 注释行;
        ``ip_network(strict=False)`` 解析失败跳过(带主机位的行归一成
        网络地址);非全球单播网段(``not net.is_global``,Python 3.12
        恰好挡 0.0.0.0/31 形 + CGNAT 100.64/10 共 7 行,2026-11-29 实抓
        全量闭集)丢弃并计一条 INFO(计数不打整行,审计面同
        _infra_filter)—— 宁少算,不把不可路由地址当指控;宽于 /15
        (``prefixlen < 16``)的行跳过并打 WARNING(带网段不打整行):
        单行失控不该把半个互联网当指控(计数对账挡不住这种行,理智线
        挡;2026-11-29 实测最宽 /23,现状零命中)。名单无逐行类别 →
        不写 native_categories;无时间戳 → 不写 first_seen(不衰减,
        纯名单源同款);不写 extra.native_type(死约定);证据带网段范围
        (``ip_range`` = 归一后的网段,gaoyifan/aclas 先例)。"""
        dropped = 0
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    net = _ipa.ip_network(line, strict=False)
                except (ValueError, _ipa.AddressValueError,
                        _ipa.NetmaskValueError):
                    continue
                if not net.is_global:
                    dropped += 1
                    continue
                if net.prefixlen < 16:
                    logger.warning(
                        "voipbl: skipped overly wide netblock %s "
                        "(width sanity line: prefixlen < 16)", net)
                    continue
                yield str(net), Evidence(
                    classification_type=self.classification_type,
                    verdict=self.verdict,
                    reliability=self.reliability,
                    ip_range=str(net))
        if dropped:
            logger.info("voipbl: dropped %d non-global netblocks at load "
                        "(not routable; data file untouched)", dropped)

    def download(self, token=None) -> None:
        """A 系下载契约 = 原始字节直写 _path;上游无 ``Content-Length``,
        共享 ``download_file`` 的截断检测对它失效(每次只告警
        ``no Content-Length … truncation cannot be detected``,
        _download.py:124-137)—— 故拿上游首行自给的
        ``# TOTAL NETBLOCK: <n>`` 当截断防线:空体拒、首行不是总数行拒
        (fail-closed,blocklist_netua 表头守卫同做法)、全文解析出的
        网段数 ≠ n 拒、< MIN_NETS 地板拒;四关全过才原子写原始字节
        (首行总数留盘,以后可离线对账)。首行与正文来自同一次响应,
        上游按请求动态生成也不影响对账。任一关失败:旧文件一字节不动
        (「失败删好文件」P1 回归 2026-09-28 不复发)。"""
        from ._download import download_file
        self._data_dir.mkdir(parents=True, exist_ok=True)
        logger.info(f"Downloading {self.name}...")
        scratch = self._path.with_name(self._path.name + ".dl")
        try:
            # timeout=120 与基底默认下载同档(_source_base._http_get 同值);
            # 重试不在此接(#497/#650 共享件 with_retries 留给后续票)
            download_file(self.url, scratch, token=token, timeout=120,
                          headers={"User-Agent": DEFAULT_USER_AGENT})
            raw = scratch.read_bytes()
            if not raw.strip():
                raise RuntimeError(
                    f"Empty response from {redact_url(self.url)}")
            text = raw.decode("utf-8", errors="replace")
            first = text.splitlines()[0].strip()
            declared = None
            if first.startswith("# TOTAL NETBLOCK:"):
                try:
                    declared = int(first.split(":", 1)[1].strip())
                except ValueError:
                    declared = None
            if declared is None:
                raise RuntimeError(
                    f"voipbl: first line is not '# TOTAL NETBLOCK: <n>' "
                    f"(got {first[:40]!r}) — refusing to overwrite "
                    f"existing data (200-OK error page guard)")
            count = 0
            for line in text.splitlines()[1:]:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    _ipa.ip_network(line, strict=False)
                except (ValueError, _ipa.AddressValueError,
                        _ipa.NetmaskValueError):
                    continue
                count += 1
            if count != declared:
                raise RuntimeError(
                    f"voipbl: parsed {count} netblocks != declared total "
                    f"{declared} (truncation guard; upstream has no "
                    f"Content-Length) — refusing to overwrite existing data")
            if count < self.MIN_NETS:
                raise RuntimeError(
                    f"voipbl: parsed {count} netblocks < MIN_NETS "
                    f"{self.MIN_NETS} — refusing to overwrite existing data "
                    f"(floor guard)")
            atomic_write_bytes(self._path, raw)
            logger.info(f"Downloaded {self.name} ({count} netblocks)")
        finally:
            scratch.unlink(missing_ok=True)
