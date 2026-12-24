"""dan.me.uk Tor node list — IpListSource.

Second independent witness for ``is_tor`` / classification ``tor``
(tor_exits = official check.torproject.org exit list, authoritative; this
list covers the full relay set — the /torlist/ URL ships ~10.7k rows
(2026-08-23 archived capture, re-verified 2026-09-28), an order of
magnitude above the ~1.4k live exits, i.e. all relay roles, not exits
only). Publisher: dan.me.uk, community standard since ~2009.

Plain IP-per-line, no timestamps, no comments beyond '#'. Free, no auth.
Rate-limited to one fetch per 30 minutes (list updates on the same
cadence per the publisher's rate-limit page): the 12h auto-refresh
slot grid stays well clear, manual Update counts against the limit
too, and enforcement is observed to exceed the window (a burst
double-fetch earned a block outlasting it) — hence the download()
content guard below.
"""
import logging

from ._base import DEFAULT_USER_AGENT, IpListSource

logger = logging.getLogger(__name__)


class DanMeUkTorSource(IpListSource):
    name = "danmeuk_tor"
    # #1622 数据许可声明(dan.me.uk torlist 无数据许可声明入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "dan.me.uk", "url": "https://www.dan.me.uk/torlist/"}
    category = "asset"
    url = "https://www.dan.me.uk/torlist/"
    filename = "danmeuk_tor.txt"
    fields = ("is_tor",)
    classification_type = "tor"
    verdict = "suspicious"
    stale_days = 1                       # publisher refreshes every 30 min
    reliability = 0.85                   # community standard, occasional multi-day lag
    authoritative_for = ()               # witness only; is_tor 展示层权威属 tor_exits(SM-F1:veto 机制不存在,措辞如实)
    # 转载声明(卡2上半,#464;实测 2026-11-26 生产镜像全库扫描,归档
    # docs/reports/2026-11-26-arch-r4-landing/#451-卡2-转载关系/verify/scan_step3.json(A5:曾为 untracked 本地件
    # dev/arch-r4-scan/,已归档文档仓)):⊇ tor_exits 1,226/1,249(98.2%;
    # dan.me.uk 全 relay 集 ⊇ 官方 exit 清单,docstring 同口径)。口径:
    # 镜像内 IPv4 单地址单元——分母 = 被 tor_exits 覆盖且作 IPv4 单地址
    # 单元出现的地址(扫描只数 v4 单地址 5,341,414 个;v4 网段 177,090 与 v6 不计)。「同场共现」非逐字照搬之证(评审 B3)。
    # 原创 tor_exits r=.95 强于转载者 .85,同场即剔。
    republishes = ("tor_exits",)
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测

    def _validate_raw(self, raw: bytes) -> None:
        """Content guard (add-intel-source Phase 3 step 8;#1931 收紧到
        #1925 同一把尺): the publisher's rate-limit response is HTTP 200
        with an HTML/text body, which the base's empty-body / zero-parsed-lines
        guards both let through. 旧判据「≥1 行是 IP 就放行」放过半好半坏
        页(好 IP 来自不可信响应,宁少算);现在 parse_raw 取出的词必须
        全部是 IP/网段,零条目或有一个坏词都抛 RuntimeError,旧文件
        一字不动。无开关。"""
        from ._base import _reject_non_ip_tokens
        entries = self.parse_raw(raw)
        if not entries:
            raise RuntimeError(
                f"{self.name}: no IP/CIDR lines in response — likely the "
                "30-minute rate-limit block page; existing data file kept")
        try:
            _reject_non_ip_tokens(self.name, entries)
        except RuntimeError as e:
            # review-1944 P3-3:守卫拒落的消息里保留原来的限速提示——
            # 本源对双取返回 200 的限速页,守卫拒落的常见原因就是它;
            # 运维信息不比修前少。原文案在消息前半,不变。
            raise RuntimeError(
                f"{e} — publisher enforces a 30-minute rate limit; this "
                "may be the rate-limit block page") from e

    def download(self, token=None) -> None:
        """Fetch to scratch + validate BEFORE any write: a 200-OK garbage
        payload must never replace the data file (next rebuild would
        silently clear the source)."""
        from ._download import download_file, atomic_write_bytes
        self._data_dir.mkdir(parents=True, exist_ok=True)
        scratch = self._path.with_name(self._path.name + ".dl")
        try:
            download_file(self.url, scratch, token=token,
                          headers={"User-Agent": DEFAULT_USER_AGENT})
            raw = scratch.read_bytes()
            self._validate_raw(raw)
            entries = self.parse_raw(raw)
            atomic_write_bytes(
                self._path, ("\n".join(entries) + "\n").encode("utf-8"))
            logger.info(f"Downloaded {self.name} ({len(entries)} entries)")
        finally:
            scratch.unlink(missing_ok=True)

    def get_insert_data(self) -> dict:
        from .._evidence import Evidence
        return Evidence(
            classification_type=self.classification_type,
            verdict=self.verdict,
            reliability=self.reliability,
            is_tor=True,
            native_types={"is_tor": "RELAY"},   # any-role relay (vs official "TOR" exits)
        ).to_dict()
