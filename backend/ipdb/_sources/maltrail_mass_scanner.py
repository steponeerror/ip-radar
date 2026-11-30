"""maltrail mass_scanner 名单 — Source 子类(大规模扫描商单地址名单)。

``https://raw.githubusercontent.com/stamparm/maltrail/master/data/mass_scanner.txt``
— stamparm/maltrail(Malicious traffic detection system)仓维护的
mass-scanner 名单:每行一个 IPv4 或 IPv6 单地址,多数行尾带
``# 组织名``;没有时间戳、没有网段行。2026-11-30 实抓全量 664,876
字节 / 19,323 行:解析出 19,200 条 / 18,826 个不同键(IPv4 17,219 /
IPv6 1,981;带注释 16,949 / 不带注释 2,251),坏行 2(L16325/L16329,
串位的 User-Agent 字串 ``/w00tw00t.at.*``),非全球单播 0、宽于 /16
的行 0(名单全是 /32、/128)。

许可(2026-11-30 核 ``repos/stamparm/maltrail/license`` 原文):MIT
(「Copyright (c) 2014-present Maltrail developers」)。允许无限制使用/
复制/再分发,唯一实质义务 = 保留版权与许可声明——本源只下载该名单
做本地检索、README 源表保留上游链接(署名),满足 MIT 条款。

新鲜度(2026-11-30 核,月级改动的策展名单,规矩与日更源不同——
不用「隔天内容一样」判死):文件自身提交历史
(``commits?path=data/mass_scanner.txt``)最近三次 2026-11-04 /
2026-09-04 / 2026-08-28,最近一次 26 天 ≤ 60 天;仓本体当天仍在提交
(pushed_at 2026-11-30);README 与仓主页无停更/弃用声明,仓未
archived。刷新周期 stale_days=7 天见类属性注释。

名册比对(2026-11-30,``python -m ipdb._registry --roster`` 72 行):
download_host 无匹配(``ipsum`` 是同作者另一个项目,不算同出版社);
公开源 71 → 72。

交集实测(2026-11-30,与本源 harvest 同一套解析;分析脚本 /tmp 一次性
件,读数记工单 #685):curated infra 单址集 ∩ 名单 = 0;CDN 回源段 ∩
名单 = 0(#450 事故形状不存在);云厂商段 ∩ 名单 = 4(52.216.80.226/
92.82/108.218/145.202,全落 AWS 52.216.0.0/15 的单台 S3 虚机,属正常,
只记录)。

转载关系(主会话 2026-11-30 代裁,#685 票面单列可否决):声明
``republishes = ("scanner_ranges",)`` —— 名单 19,200 条里 5,453 条
(28.4%)落在 scanner_ranges 自报段内,且分块整段照搬有出处证据
(censys 762/762 块的出处行直接指向 MISP censys-scanning 列表;
Alpha Strike 1024/1024、umich 744/744、Rapid7 361/363、InterneTTL
151/152、Onyphe 1032/1130,设计阶段 2026-11-30 读数);逐地址生效:
同地址 scanner_ranges 在场时本源当回声不投票。与 #525「只有共现
没有出处」不同案。对约 13,700 条不在自报段里的条目,本源是独立
第三方说法,故不写 ``derived``;不写 ``self_declared_ranges``(它是
指控名单,不是厂商自报)。

可靠度 0.60 = 第三方人工策展、每块带公开出处的扫描商名单档,介于
sw_scanners 0.55 与 dshield 0.70 之间(#544:声明 r 无排序数据支撑,
照档写)。provenance_tier B = 社区(一部分条目转录自厂商公开段)。
verdict malicious / classification_type scanner:研究型扫描商「还是
恶意但打标签」(ADR 0011;与 scanner_ranges / sw_scanners / dshield
同格)。
"""
import ipaddress as _ipa
import logging

from .._evidence import Evidence
from .._source_base import Source, _DOWNLOAD_RETRIES
from ._base import DEFAULT_USER_AGENT  # 对外身份 UA 一律引常量,不重写字面量(#679;守卫 test_user_agent_one_source.py::test_literal_defined_once)
from ._download import CancelledError, download_file, redact_url
from ._retry import is_retryable as _is_retryable
from ._retry import sleep_backoff as _sleep_backoff

logger = logging.getLogger(__name__)


def _parse_line(line: str):
    """单行 → ``(ip_network, comment)``;空行/注释行/坏行 → None。

    harvest 与下载守卫共用同一套解析。地板按「解析成功数」计,宽于
    入库一到两档:入库(harvest)还会再丢宽网段与非全球单播两类,两
    者的差 = 丢弃数(2026-11-30 实测均 0,所以数字相同;评审建议 7,
    2026-12-01 改如实)。"""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    addr, _, comment = line.partition("#")
    try:
        return _ipa.ip_network(addr.strip(), strict=False), comment.strip()
    except (ValueError, _ipa.AddressValueError, _ipa.NetmaskValueError):
        return None


class MaltrailMassScannerSource(Source):
    name = "maltrail_mass_scanner"
    category = "threat"
    url = ("https://raw.githubusercontent.com/stamparm/maltrail/"
           "master/data/mass_scanner.txt")
    filename = "maltrail_mass_scanner.txt"
    fields = ("is_malicious",)               # 装饰位,威胁源都这么写
    classification_type = "scanner"          # 大规模扫描商(scanner_ranges/sw_scanners/dshield 同格)
    verdict = "malicious"                    # ADR 0011:研究型扫描商「还是恶意但打标签」
    reliability = 0.60                       # 第三方人工策展扫描商名单档(sw_scanners 0.55 与 dshield 0.70 之间;#544:声明 r 无排序数据支撑,照档写)
    provenance_tier = "B"                    # B=社区(一部分条目转录自厂商公开段,见文件头转载关系节)
    authoritative_for = ()                   # corroboration only(SM-F1)
    # 月级改动的策展名单(文件提交历史最近三次 2026-11-04/09-04/08-28,
    # 见文件头新鲜度节):刷新周期 = stale_days 天(_scheduler._period_of);
    # 告警两段如实(评审建议 5,2026-12-01):下载失败 → 文件 stale_days
    # 天没成功落盘判陈旧,更快的是两连败即告(_alerts._FAIL_COUNT=2);
    # 内容停更 → 本源无逐行时间戳,告警管不到,靠人工看文件提交历史
    # (每月记 sha256/条目数,见 PR 观察项)。稳态 stall 阈值 =
    # max(stale_days×24, 4×实测更新间隔)≈ 4 周(_alerts.py:358-361),
    # 故月级名单头一个月内「隔天内容不变」不触发任何告警——已知盲区,
    # 人工兜底;cf. scanner_ranges / cps_collected_iocs 同为慢节奏策展
    # 名单的 7 天档。
    stale_days = 7
    infra_noise_filter = True                # #531 新源默认开;2026-11-30 curated 交集实测 0,今天不改变数据,留着挡以后
    # 不写 single_evidence(基类默认 False):实测 369 个键有多行、59 个键
    # 两条证据注释不同(2026-11-30 快照),必须靠累加器按整条证据相等
    # 去重留全(convention 3)。
    # 转载声明(主会话 2026-11-30 代裁,#685 票面单列可否决):名单
    # 19,200 条里 5,453 条(28.4%)落在 scanner_ranges 自报段内,censys
    # 等块的出处行直接指向 MISP censys-scanning 列表(设计读数
    # 2026-11-30,见文件头);逐地址生效:同地址 scanner_ranges 在场时
    # 本源当回声不投票(#464)。
    republishes = ("scanner_ranges",)
    # 下载守卫地板:约今日条目数(19,200)的四分之一。没有地板的话,
    # 一次 404 会让下一次重建把源清空且无任何声音(200-OK 空/坏载荷
    # 必须当失败,Phase 3 step 8)。公开名:测试要 patch 它。
    MIN_ENTRIES = 5_000

    def harvest(self):
        """逐行 yield ``(cidr, Evidence)``。空行(含全空白行)与 ``#``
        注释行跳过;``ip_network(strict=False)`` 解析失败跳过(串位
        User-Agent 脏行);宽于 /16(``prefixlen < 16``)的行跳过并打
        WARNING——单行失控不该把半个互联网当指控(理智线;2026-11-30
        实测名单全是 /32、/128,现状零命中;先于 is_global 检查:合成
        10.0.0.0/8 既非全球单播又超宽,按宽网段出声);非全球单播
        (``not net.is_global``)丢弃并计数,结束时一条 INFO(计数不打
        整行,审计面同 _infra_filter;2026-11-30 实测 0 条)——宁少算,
        不把不可路由地址当指控。行尾组织名 → native_categories(三方
        规则,原样保留);无时间戳 → 不写 first_seen(不衰减,纯名单源
        同款);无逐行类别词表 → 不写 _MAP,分类轴直接用现成词
        scanner;不写 extra.native_type(死约定)。IPv4、IPv6 都照常
        yield(基类按 ``:`` 分族写入)。"""
        dropped = 0
        # errors="replace" 与 _validate 同一解码口径(评审建议 6,
        # 2026-12-01):上游注释里混进一个非 UTF-8 字节时守卫放行、
        # 重建不该为一条注释停摆。
        with open(self._path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parsed = _parse_line(line)
                if parsed is None:
                    continue
                net, comment = parsed
                if net.prefixlen < 16:
                    logger.warning(
                        "maltrail_mass_scanner: skipped overly wide netblock "
                        "%s (width sanity line: prefixlen < 16)", net)
                    continue
                if not net.is_global:
                    dropped += 1
                    continue
                if comment:
                    yield str(net), Evidence(
                        classification_type=self.classification_type,
                        verdict=self.verdict,
                        reliability=self.reliability,
                        native_categories=[comment])
                else:
                    yield str(net), Evidence(
                        classification_type=self.classification_type,
                        verdict=self.verdict,
                        reliability=self.reliability)
        if dropped:
            logger.info("maltrail_mass_scanner: dropped %d non-global "
                        "addresses at load (not routable; data file "
                        "untouched)", dropped)

    def download(self, token=None) -> None:
        """A 系下载契约 = 原始字节直写 _path,三关守卫挂 ``download_file``
        的 ``validate`` 口子(#491:拒绝时 scratch 被清、旧文件字节不动,
        无需下载前快照/失败还原;「失败删好文件」P1 回归 2026-09-28 不
        复发)。GitHub raw 带 ``Content-Length``,截断由共享下载器管,
        不用像 voipbl 那样自己拼 scratch。三关任一不过抛 ``RuntimeError``
        (文案含脱敏 URL 与「existing data file kept」):
        1) 字节全空或全空白(200-OK 空体);
        2) 首行不含 ``Maltrail developers``——GitHub raw 的 404 是一行
           非空的 ``404: Not Found``,空体守卫拦不住;HTML 错误页同样
           过不了这一条(fail-closed,首行版权行 = 实抓快照 L1);
        3) 与 harvest 同一套解析(_parse_line 共用)数出的条目数
           < MIN_ENTRIES 地板。
        网络类失败重试与退避照基底 Source.download 同一套判据
        (_sources._retry);取消不重试,原样上抛。重试次数引基底私名
        _DOWNLOAD_RETRIES(评审建议 10,2026-12-01):基底没有 validate
        钩子,重试循环必须在本源覆写一份,次数不另写死第二份。"""
        self._data_dir.mkdir(parents=True, exist_ok=True)

        def _validate(scratch) -> None:
            raw = scratch.read_bytes()
            if not raw.strip():
                raise RuntimeError(
                    f"Empty response from {redact_url(self.url)} "
                    f"— existing data file kept")
            first = raw.decode("utf-8", errors="replace").splitlines()[0]
            if "Maltrail developers" not in first:
                raise RuntimeError(
                    f"maltrail_mass_scanner: first line does not carry the "
                    f"'Maltrail developers' list header (got "
                    f"{first[:60]!r}) from {redact_url(self.url)} — "
                    f"existing data file kept")
            count = sum(1 for line in raw.decode("utf-8",
                                                 errors="replace").splitlines()
                        if _parse_line(line) is not None)
            if count < self.MIN_ENTRIES:
                raise RuntimeError(
                    f"maltrail_mass_scanner: parsed {count} entries < "
                    f"MIN_ENTRIES {self.MIN_ENTRIES} from "
                    f"{redact_url(self.url)} — existing data file kept "
                    f"(floor guard)")

        for attempt in range(1, _DOWNLOAD_RETRIES + 1):
            try:
                download_file(
                    self.url, self._path, token=token, timeout=120,
                    headers={"User-Agent": DEFAULT_USER_AGENT},
                    validate=_validate)
                return
            except CancelledError:
                raise          # 取消不重试,原样上抛(基底 Source.download 同款)
            except Exception as e:
                if attempt == _DOWNLOAD_RETRIES or not _is_retryable(e):
                    raise
                delay = 2 ** attempt
                logger.warning(
                    "download attempt %d/%d failed for %s (%s), retrying in "
                    "%ds: %s: %s",
                    attempt, _DOWNLOAD_RETRIES, self.name, redact_url(self.url),
                    delay, type(e).__name__, e)
                _sleep_backoff(delay)
