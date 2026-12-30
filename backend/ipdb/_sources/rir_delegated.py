"""RIR delegated-extended 五件套 — 注册分配元数据源(信息维度批,2026-10-10 grill #3)。

五 RIR 每日发布的 delegated-extended 文件(NRO 标准 `|` 格式)聚合为单一源。
行:registry|cc|type|start|value|yyyymmdd|status|opaque-id。裁定口径:
- 只收 allocated/assigned;available/reserved 跳过(未分配行信息量为负,宁少算)
- **不投任何合并字段的票**(ip_range/country 已 100% 满格,第四证人是回声,
  违背「回声不是印证」);独有维度走 extra:registry/reg_country/alloc_date/status
  → lookup 的 rir 旁路 → LookupResult.registration 顶层信息块
- reg_country 是**注册国 ≠ 地理国**(geolite "registered_country deliberately
  never read" 同款纪律),绝不进 country_code 融合
- ipv4: start+count(地址数)→ 范围展开 CIDR;ipv6: value=前缀长,直取网络

多 feed 形(cloud_ranges 先例):data_dir/rir_delegated/ 目录,每 RIR 一文件;
部分失败容忍(last_partial_failure → scheduler backoff),全败才 raise;
每 RIR ≥3,000 ipv4 数据行守卫 fail-closed(最小 RIR AFRINIC 实测 6,108,
2026-10-10,余量 2×)。纯元数据证据:无 classification_type(永不进观测/
指控),verdict="" 弃权拼写(R17A1 同款;资产信息位作证不指控)。
"""
import logging
import os
import time
from pathlib import Path

import ipaddress

from .._evidence import Evidence
from .._source_base import Source, error_tail
from ._base import DEFAULT_USER_AGENT
from ._download import CancelledError, download_file

logger = logging.getLogger(__name__)

_BASE = {
    "afrinic": "https://ftp.afrinic.net/pub/stats/afrinic/"
               "delegated-afrinic-extended-latest",
    "apnic": "https://ftp.apnic.net/stats/apnic/"
             "delegated-apnic-extended-latest",
    "arin": "https://ftp.arin.net/pub/stats/arin/"
            "delegated-arin-extended-latest",
    "lacnic": "https://ftp.lacnic.net/pub/stats/lacnic/"
              "delegated-lacnic-extended-latest",
    "ripencc": "https://ftp.ripe.net/pub/stats/ripencc/"
               "delegated-ripencc-extended-latest",
}
_MIN_IPV4_ROWS = 3000     # per-RIR guard(最小 RIR 实测 6,108,2026-10-10)
_KEEP_STATUS = frozenset({"allocated", "assigned"})


def _norm_date(raw: str) -> str | None:
    """yyyymmdd → ISO;空/畸形 → None(纯函数,测试直接吃)。"""
    raw = (raw or "").strip()
    if len(raw) != 8 or not raw.isdigit():
        return None
    return f"{raw[:4]}-{raw[4:6]}-{raw[6:]}"


def _parse_row(parts: list[str]) -> tuple[str, str] | None:
    """一行数据 → (cidr_str, extra_dict);非收录行 → None(纯函数)。

    ipv4: value=count → 范围 summarize(allocations 通常对齐,少数落
    summarize 兜底);ipv6: value=前缀长。坏行静默跳过(宁少算:守卫
    兜总量,残行不炸 harvest)。
    """
    if len(parts) < 7:
        return None
    reg, cc, typ, start, value, date, status = (p.strip() for p in parts[:7])
    if status not in _KEEP_STATUS:
        return None
    extra = {"registry": reg, "status": status}
    if cc and cc != "*":
        extra["reg_country"] = cc
    iso = _norm_date(date)
    if iso:
        extra["alloc_date"] = iso
    if typ == "ipv4":
        try:
            sa = ipaddress.IPv4Address(start)
            count = int(value)
        except (ipaddress.AddressValueError, ValueError):
            return None
        if count <= 0:
            return None
        ea = ipaddress.IPv4Address(int(sa) + count - 1)
        if count == 1:
            nets = [ipaddress.ip_network(f"{sa}/{32}")]
        else:
            nets = list(ipaddress.summarize_address_range(sa, ea))
    elif typ == "ipv6":
        try:
            net = ipaddress.ip_network(f"{start}/{value}", strict=False)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError,
                ValueError):
            return None
        nets = [net]
    else:
        return None
    # 范围展开可能多网(非对齐分配少数);全部返回,丢了即覆盖缺口。
    # 同行多网共享同一 extra dict — Evidence 每 CIDR 一份,to_dict 原样
    # 序列化,共享安全。
    return [(str(n), extra) for n in nets]


def _parse_rows(line_iter):
    """逐行解析(文件级):summary/头行天然落空。yield (cidr, extra)。"""
    for line in line_iter:
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) < 7:
            continue
        parsed = _parse_row(parts)
        if parsed:
            yield from parsed


def _count_ipv4_rows(text: str) -> int:
    return sum(1 for ln in text.splitlines()
               if ln.count("|") >= 6
               and ln.split("|")[2].strip() == "ipv4")


class RirDelegatedSource(Source):
    # 扁平读原型(#2195 N2)代码已合、按 2026-12-30 裁决(docs/reports/
    # 2026-12-29-scale-1000/rulings-2026-12-30-1021.md Q4=(a))暂不勾选:
    # 冷查真实收益须在服务器机械盘上量到才启用。勾选 = 加
    # `flat_array = ("v4",)` 属性,勾选源每次 LMDB 纪元换 ptr 后自动派生
    # 扁平件并改读它(ptr 不同纪元/缺件一律退 LMDB,纯优化件)。
    name = "rir_delegated"
    # #1622 数据许可声明(注册局 delegated-extended 使用姿态见 docs/adr/0026;各 RIR 条款不一故用 LicenseRef)
    data_license = "LicenseRef-RIR-Whois-Terms"
    attribution = {"name": "Regional Internet Registries (NRO)", "url": "https://www.nro.net"}
    category = "geo_asn"          # 路由与分配族(展示聚合);零投票字段
    fields = ()                   # 不投任何合并字段的票(回声禁令)
    filename = "rir_delegated"    # 目录名;P1 热修:基类靠 filename 推 _lmdb_base,缺声明则共享裸 `.lmdb`(2026-10-10 生产事故,peeringdb 同病)
    url = None                    # 多 host(五 RIR 各自 ftp),cn_isp/cloud_ranges 先例
    stale_days = 2
    reliability = 0.99            # RIR 官方发布(NRO 标准,五家同步日更)
    authoritative_for = ()
    single_evidence = True        # ~300k CIDR → stream load(OOM 守卫)
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)

    def __init__(self, data_dir: Path):
        super().__init__(data_dir)   # _path/_lmdb_base 全由 filename 推导(目录形)
        self.last_partial_failure: list[str] = []

    def download(self, token=None) -> None:
        """五家逐个:fetch → scratch → 守卫 → os.replace 原子落地。

        部分失败:保留旧文件记 last_partial_failure(scheduler backoff 消费);
        全败 raise(任务失败,下轮重试)。守卫与 harvest 同口径:仅收
        allocated/assigned 后 ipv4 行 ≥ _MIN_IPV4_ROWS(200-OK 空/坏内容
        不替换旧数据防清源,fail-closed)。
        """
        self._path.mkdir(parents=True, exist_ok=True)
        self.last_partial_failure = []
        self.last_partial_errors = {}
        for reg, url in _BASE.items():
            dest = self._path / f"{reg}.txt"
            scratch = dest.with_name(dest.name + ".dl")
            try:
                download_file(url, scratch, token=token, timeout=300,
                              headers={"User-Agent": DEFAULT_USER_AGENT})
                text = scratch.read_text(encoding="utf-8", errors="replace")
                # 守卫数原始 ipv4 行(格式健全性),口径独立于状态过滤
                n4 = _count_ipv4_rows(text)
                if n4 < _MIN_IPV4_ROWS:
                    raise RuntimeError(
                        f"rir_delegated/{reg}: only {n4} ipv4 rows "
                        f"(<{_MIN_IPV4_ROWS}) — existing file kept")
                os.replace(scratch, dest)
                logger.info(f"rir_delegated/{reg}: ok ({n4} ipv4 rows)")
            except CancelledError:
                # #923:取消不是 feed 失败——cancel 必须原样传播给任务面,
                # 否则被 except Exception 吃进 last_partial_failure 后,
                # 单家取消变成「部分失败退避」,全停取消变成全败 RuntimeError
                # (cn_isp.py:99-100 同款)
                raise
            except Exception as e:
                scratch.unlink(missing_ok=True)
                self.last_partial_failure.append(reg)
                self.last_partial_errors[reg] = error_tail(e)
                logger.warning(f"rir_delegated/{reg} download failed: {e}")
        if len(self.last_partial_failure) == len(_BASE):
            raise RuntimeError(
                f"all rir_delegated feeds failed: "
                f"{self.last_partial_failure}")

    def _data_files(self) -> list[Path]:
        # #465 卡16 返工(主会话改判任务书第 6 条):数据文件清单 = 五个
        # RIR 档案;health() 逐家循环与 /api/sources content_age_h 同走
        # 本清单,目录型源「数据文件清单」入口统一(调度器 _read_mtime
        # 对目录早是这么做的)。
        return [self._path / f"{reg}.txt" for reg in _BASE]

    def health(self):
        """目录形覆写(cloud_ranges 同式):逐 RIR mtime → FeedHealth。
        #465 卡16:逐家新鲜度收 _freshness.feed_health 单源点;源级规则
        不变(last_updated = 最新文件;任一家过期或无任何文件 → 源级
        过期);文件清单走 _data_files() 返工入口。"""
        from . import _freshness
        from .._types import SourceHealth
        paths = self._data_files()
        specs = [(reg, p, self.stale_days) for reg, p in zip(_BASE, paths)]
        feeds = _freshness.feed_health(specs)
        file_mtime = _freshness.newest_mtime(paths)
        return SourceHealth(
            name=self.name,
            loaded=self._reader is not None,
            record_count=self._count,
            last_updated=(time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                        time.gmtime(file_mtime))
                          if file_mtime else None),
            is_stale=file_mtime is None or any(f.is_stale for f in feeds),
            covered_ips=self._covered_ips,
            covered_v6_nets=self._covered_v6_nets,
            feeds=feeds,
        )

    def harvest(self):
        """目录内五文件 → (cidr, Evidence)。v6 由写入侧按 ':' 双族分派。"""
        if not self._path.exists():
            return
        for reg in _BASE:
            p = self._path / f"{reg}.txt"
            if not p.exists():
                logger.warning(f"rir_delegated: missing {reg} file — skipped")
                continue
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for cidr, extra in _parse_rows(f):
                    yield cidr, Evidence(
                        verdict="",       # 弃权拼写(R17A-1):信息位不指控
                        extra=dict(extra),
                    )
