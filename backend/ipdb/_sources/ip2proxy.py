"""IP2Proxy PX2 LITE source — Source subclass with ZIP handling.

Range→CIDR expansion via ipaddress.summarize_address_range; one CSV row
yields one or more (cidr, Evidence) pairs. Asset labels (is_proxy /
is_hosting / is_tor) ride the Evidence slots; per-asset native labels
(used by the attributes channel) ride native_types → _native_types.

download() streams the ZIP atomically to a sibling .zip via the shared
`download_file` helper (token-aware, mid-stream cancel, long timeout for
the large PX2 LITE archive), then extracts the inner CSV onto `self._path`.
The URL is exposed as `_url` (not `url`) to avoid a property/str clash with
the base class's `url: str` class attribute.

#1747 许可停用·代码钉死(2026-12-21 所有者裁):LITE Agreement 明文
「Under no circumstances may the CSV, text, or database dump formats be
redistributed」+ 禁第三方 raw/bulk 查询,与公开演示站查询面相抵 —— 已按
doc/SOURCE-ADMISSION.md §3.3 停用(可逆,数据留盘)的代码钉死变体进
_registry._LICENSE_DISABLED;撤源五步或书面豁免另行裁(2026-12-21 所有者裁第一步停用/摘除)。条款
摘录与查证过程见文档仓 facts-1741-licenses.md。

#1791(2026-12-22 所有者裁):上游条款要点 = LITE Agreement 禁 CSV 再分发 +
禁第三方 raw 查询(facts-1741-licenses.md);按 2026-12-22 所有者裁决,
第二上游条款只记录不采取动作。本源停用系其直接上游条款所致(#1747),维持不变。
"""
import csv
import ipaddress
import io
import logging
import os
import zipfile

from .._source_base import Source
from ._base import DEFAULT_USER_AGENT
from .._evidence import Evidence
from ._download import download_file, CancelToken, atomic_write_bytes

logger = logging.getLogger(__name__)


# ip2proxy proxy_type → IntelMQ. EMPTY since ADR 0001 (2026-10-12, grill Q1):
# ip2proxy 全量资产弃权(VPN/PUB/TOR 继 DCH/SM-F2 之后),生产路径在
# ip2proxy._proxy_evidence 就走 asset-only 分支(classification_type=None,
# verdict="" 弃权),四型都不再喂给这张表。保持空表而非删定义:若回归把
# proxy_type 重新接回 normalize(),一律落 "other" 且绊线告警 —— 绝不
# 静默恢复 "proxy"/"tor" 指控(unmapped types must ring, no per-key
# exemption)。
PROXY_MAP = {}


class IP2ProxySource(Source):
    name = "ip2proxy"
    # #1622 数据许可声明;#1747:LITE Agreement 禁再分发 + 禁第三方 raw
    # 查询(冲突,2026-12-21 所有者裁),源已停用
    data_license = "unknown"
    attribution = {"name": "IP2Location", "url": "https://www.ip2location.com"}
    category = "asset"
    filename = "ip2proxy_px2.csv"  # post-extraction
    fields = ("is_proxy", "is_hosting")
    stale_days = 7
    reliability = 0.80
    single_evidence = True   # one evidence per CIDR → stream load() (OOM guard)
    authoritative_for = ("is_proxy",)
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)
    # #704 PR3b':批量写法——字典化源白名单唯一成员(_base.py
    # _BATCHED_DICTIONARY_ALLOWLIST,含不翻字典化源的三条理由)。例外
    # 依据:载荷字典实测仅 212 条,pidx 空页膨胀 ∝ 条数所以可忽略
    # (裸批量不膨胀 −0.1%、峰值内存 −39%,均 fact-pack-seal-compact.md
    # 读数;#704 本票对拍 −42%;pr3bprime §2.1:v4 输入 100% 有序
    # dup 0)。追加并非全额:字典化主库常驻 payloads/pidx 描述符键
    # (首字节 0x70),首字节 < 0x70 的 v4 键追不进、退普通写——实测
    # append_fallback=1,736,589(n4 3,183,085 的 54.5%;修批重跑
    # 704-pr3bprime/work-log-impl.md 修批节,fact-pack-seal-compact.md
    # §1 同数),records_sorted 只让描述符键以上的约 45% 走追加。
    # 复评信号:payloads/主库键比值 > 1%(守卫规则③机检,
    # test_batched_write_mode_guard.py;绝对数会随纪元时代漂,
    # 口径论证见 _base.py 名单注释)。
    rebuild_write_mode = "batched"
    records_sorted = True
    # ADR 0001(2026-10-12, grill Q1):全量资产弃权 —— 类级不再声明
    # classification_type/verdict,对齐 cloud_ranges 全弃权样板(DCH 时代
    # 残留的 "proxy"/"suspicious" 随 VPN/PUB/TOR 一并弃)。指控语料枚举
    # (fusion_replay_gate)与 /api/sources 据此类属性判指控章,勿回填。

    @property
    def _url(self) -> str:
        # token 使用点读取(sources-redesign T1 2026-10-17):admin API 热改
        # env 即时生效;启动时已设的行为逐字节等价。
        token = os.environ.get("IP2PROXY_TOKEN", "").strip()
        if not token:
            return ""
        return f"https://www.ip2location.com/download?token={token}&file=PX2LITECSV"

    @property
    def download_host(self) -> str | None:
        # Stable vendor host even before IP2PROXY_TOKEN is configured — used for
        # UX labeling, not as a readiness signal (_url="" still means "no fetch").
        return "www.ip2location.com"

    def download(self, token: CancelToken | None = None) -> None:
        if not self._url:
            logger.warning("IP2PROXY_TOKEN not set, skipping IP2Proxy download")
            return
        self._data_dir.mkdir(parents=True, exist_ok=True)
        logger.info("Downloading IP2Proxy PX2 LITE...")
        # download_file streams atomically to zip_path (token-aware, mid-stream
        # cancel); then we extract the inner CSV onto _path so base load()'s
        # `_path.exists()` guard passes and harvest() reads plain CSV.
        zip_path = self._data_dir / "ip2proxy_px2.zip"
        try:
            download_file(self._url, zip_path, token=token, timeout=900,
                          headers={"User-Agent": DEFAULT_USER_AGENT})
            data = zip_path.read_bytes()
            if not data:
                raise RuntimeError("Empty response")
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                csv_names = [n for n in zf.namelist()
                             if n.lower().endswith(".csv") and "/" not in n and "\\" not in n]
                if not csv_names:
                    raise RuntimeError("no .csv inside IP2Proxy zip")
                payload = zf.read(csv_names[0])
            atomic_write_bytes(self._path, payload)
        finally:
            zip_path.unlink(missing_ok=True)

    def harvest(self):
        """Parse the CSV at _path → yield (cidr, Evidence) per CIDR. Range→CIDR
        expansion means one CSV row may yield several pairs."""
        if not self._path.exists():
            return
        with open(self._path, "r", encoding="utf-8") as f:
            reader = csv.reader(f)
            first = next(reader, None)
            # PX2 LITE 实际下发无表头:首列是范围端点即数据行,不能丢
            # (带表头变体的首列是 "ip_from" 之类的标签,自然落入跳过分支)
            if first is not None and _is_range_start(first[0] if first else ""):
                yield from self._row_to_cidrs(first)
            for row in reader:
                yield from self._row_to_cidrs(row)

    @staticmethod
    def _row_to_cidrs(row):
        if len(row) < 3:
            return
        raw_start, raw_end, proxy_type = (
            row[0].strip(), row[1].strip(), row[2].strip())
        country_code = row[3].strip() if len(row) > 3 else ""
        country_name = row[4].strip() if len(row) > 4 else ""
        start_ip = _int_to_ip(raw_start) or raw_start
        end_ip = _int_to_ip(raw_end) or raw_end
        try:
            sa = ipaddress.IPv4Address(start_ip)
            ea = ipaddress.IPv4Address(end_ip)
        except (ipaddress.AddressValueError, ValueError):
            return
        ev = _proxy_evidence(proxy_type)
        if ev is None:
            return
        if country_code:
            ev.country_code = country_code.upper()
        if country_name or proxy_type:
            ev.extra = dict(ev.extra or {})
            if country_name:
                ev.extra["country_name"] = country_name
            ev.extra["proxy_type"] = proxy_type
        for cidr in ipaddress.summarize_address_range(sa, ea):
            yield str(cidr), ev


def _is_range_start(tok: str) -> bool:
    """数据行首列是范围端点:十进制整数或点分 IPv4;表头("ip_from" 等)不是。"""
    t = tok.strip().strip('"').strip()
    if t.isdigit():
        return True
    try:
        ipaddress.IPv4Address(t)
        return True
    except ValueError:
        return False


def _int_to_ip(s: str) -> str | None:
    try:
        n = int(s)
        if n < 0 or n > 0xFFFFFFFF:
            return None
        return str(ipaddress.IPv4Address(n))
    except (ValueError, ipaddress.AddressValueError):
        return None


def _proxy_evidence(proxy_type: str) -> Evidence | None:
    """Map an IP2Proxy proxy_type to asset-only Evidence (or None to drop).

    ADR 0001 (2026-10-12, grill Q1): ip2proxy 全量资产弃权 —— VPN/PUB/TOR
    继 DCH (SM-F2) 之后同判:挂着代理/出口节点是基础设施属性,不是滥用
    指控;滥用由行为源立证,corroborated 自然涨分。四型统一镜像
    cloud_ranges 形状(classification_type 缺省 None、verdict="" 弃权):
    只走 attributes 通道,不产分类组、不计票、不产 STIX Indicator。
    is_proxy/is_tor 标签照常;数据摄取(fields/harvest)不动 —— 改的是
    指控计票资格,不是数据面。

    Drops SES/WEB/etc. Per-asset labels ride in native_types (→ _native_types).
    """
    pt = proxy_type.strip().upper()
    if pt not in ("VPN", "PUB", "DCH", "TOR"):
        return None
    if pt == "DCH":
        return Evidence(
            is_hosting=True,
            native_types={"is_hosting": "DCH"},
            verdict="",   # 弃权拼写:由 to_dict 特判保留,读回按 "" 处理不兑底
        )
    if pt == "TOR":
        return Evidence(
            is_tor=True,
            native_types={"is_tor": "TOR"},
            verdict="",
        )
    # VPN / PUB
    return Evidence(
        is_proxy=True,
        native_types={"is_proxy": pt},
        verdict="",
    )
