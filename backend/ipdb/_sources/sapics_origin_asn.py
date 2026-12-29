"""sapics/ip-location-db — origin-asn 子库(#1803,iptoasn 替身)。

上游构成:五家 RIR delegated 统计 + Route Views/RIPE RIS BGP 档案的
**独立编译**,日更(#1677 调研推荐 28/30;同仓 user-country 子库已由
sapics_user_country 日日在生产使用,同一条 GitHub release 通道)。
替代停更的 iptoasn(上游 2026-11-01 起字节冻结;本源不产 country_code,
国家票由 sapics_user_country / rir_delegated 顶着)。

许可:PDDL(README 逐子库声明);#1651 口径复核(2026-12-22,核对人 =
#1803 实现者):上游 README 逐字 "`user-country`, `server-country`, and
`origin-asn` are published under the [Public Domain Dedication and
License v1.0](https://opendatacommons.org/licenses/pddl/1.0/) (PDDL)
(**free use without attribution**).";repo 根无 LICENSE 文件,接的是
origin-asn 子库的 PDDL 条款,不进 CSV_ATTRIBUTION。

节奏与覆盖(均 2026-12-22 实测):commits 日更链(2026-12-17/18/19/19/20
连续)→ stale_days 3;合并单文件 origin-asn.csv(v4+v6)38,850,261 B、
577,277 行,守卫下限 = 快照行数的一半。

字段路由:asn / as_name / ip_range 均是现成标量槽,与 iptoasn 同形减
country(四列 CSV:ip_range_start, ip_range_end, autonomous_system_number,
autonomous_system_organization;README 逐字);无 classification_type
(地理证据走标量合并,不进威胁评估);不编 first_seen(无逐行时间戳,
sapics_user_country / iptoasn 惯例)。as_name 含逗号(实测样本
"Cloudflare, Inc."),解析必须走 csv.reader,不许裸 split。

聚合器身份(照 sapics_user_country 裁决口径):当独立证人——
republishes=()、不声明 derived;asn 轴与 ipinfo_lite(带钥)/ netapi /
dataplane / mirage_feed 各自独立,多证人投票,展示层不设权威
(authoritative_for=(),iptoasn 同口径)。

与 iptoasn 的回声关系(2026-12-22 实测,仅 v4 面,样本 200 = 随机
150 + 有序位置 50;分母 = 两源都有 asn 的可比对 173,其余 27/200 一方
无覆盖或 AS 0 不入分母):asn 共现率 162/173 = 93.64%,点估计低于
§1.5 的 95% 声明线,但 n=173 下标准误约 1.9 个百分点、单侧 95% 上界
约 96.7%,「低于线」落在噪声带内——按 §1.5 第 3 条归「拿不准」,不
声明 republishes。11 处不同推断集中在 iptoasn 停更后(2026-11-01 起
冻结)的再分配段与新路由段(三对 ASN 实例见 work-log-1803.md;两份
快照的日期口径未逐一核对,存疑)。同族回声风险(两源同属 RIR
delegated + BGP 系)标注「疑似回声」:并池期 asn 轴两票会把置信度抬
高,撤源另票(#1677 链)宜尽快。读数脚本与全文落 docs 仓
reports/2026-12-20-batch-1200/cooccur-1803.py(头注带复现命令)与
cooccur-1803-output.txt。
"""
import csv
import ipaddress
import logging
import socket
import struct

from .._evidence import Evidence
from .._source_base import Source

logger = logging.getLogger(__name__)

_RELEASE_BASE = ("https://github.com/sapics/ip-location-db/releases/"
                 "download/latest")

# 合形行数下限 = 2026-12-22 快照 577,277 行(= v4 448,357 + v6 128,920,
# 读数见 work-log-1803.md)的一半,防截断 / 防端点换成别的内容;掉破下限
# = 上游内容漂移,旧文件不落地(fail-closed,sapics_user_country 同式)。
_ROW_FLOOR = 288_638
# 族下限(P2-1,review-1816-r2):总量下限只拦 ≥ 50% 的总量缩水,
# 「丢掉整个 v6 部分」(22% 行)仍过总量下限与缩水闸——v4 / v6 各钉
# 本族快照行数的一半,把族级整段丢失也关进 fail-closed。
_V4_ROW_FLOOR = 224_178   # = 448,357 // 2
_V6_ROW_FLOOR = 64_460    # = 128,920 // 2


def _v4_int(s: str) -> int | None:
    """严格 dotted-quad 解析(sapics_user_country 同式,differential-tested)。"""
    try:
        return struct.unpack("!I", socket.inet_pton(socket.AF_INET, s))[0]
    except (OSError, ValueError):
        return None


def _v6_int(s: str) -> int | None:
    try:
        return int.from_bytes(socket.inet_pton(socket.AF_INET6, s), "big")
    except (OSError, ValueError):
        return None


def _fmt_v4(a: int, plen: int) -> str:
    return f"{a >> 24 & 255}.{a >> 16 & 255}.{a >> 8 & 255}.{a & 255}/{plen}"


def _fmt_v6(a: int, plen: int) -> str:
    # 全展开 hex(合法 IPv6Network 输入;串是瞬态,rebuild_lmdb 重解为整数键)
    h = f"{a:032x}"
    return (f"{h[0:4]}:{h[4:8]}:{h[8:12]}:{h[12:16]}:"
            f"{h[16:20]}:{h[20:24]}:{h[24:28]}:{h[28:32]}/{plen}")


def _expand(a: int, b: int, bits: int, fmt):
    """整数 range → CIDR 串;对齐段走位运算,非对齐段 stdlib 兜底
    (sapics_user_country 同式)。"""
    span = b - a + 1
    if span & (span - 1) == 0 and a & (span - 1) == 0:
        yield fmt(a, (bits + 1) - span.bit_length())
        return
    cls = (ipaddress.IPv6Address if bits == 128 else ipaddress.IPv4Address)
    for cidr in ipaddress.summarize_address_range(cls(a), cls(b)):
        yield str(cidr)


def _parse_row(row: list[str]) -> tuple[int, int, int, str, str] | None:
    """四列行 → (a, b, bits, asn, org);不合形 → None(纯函数)。

    validate_content 与 harvest 的行判据共用这一个函数(P2-7,
    review-1816-r2:两处重复靠人维持口径,抽成单真相)。判据:四列、
    range 两端同族可解析(任一端带冒号按 v6 解,否则按 v4;混族对在
    错的一族解不动 → None)、start ≤ end、asn 是 ASCII 数字
    (isdigit() 对 "²" 为真而 int() 抛 ValueError,必须 isascii,
    P2-5)。asn == 0 不在此拦(harvest 层按保留号丢弃,守卫层不判)。"""
    if len(row) != 4:
        return None
    s, e, asn, org = (x.strip() for x in row)
    if ":" in s or ":" in e:
        a, b, bits = _v6_int(s), _v6_int(e), 128
    else:
        a, b, bits = _v4_int(s), _v4_int(e), 32
    if (a is None or b is None or a > b
            or not (asn.isascii() and asn.isdigit())):
        return None
    return a, b, bits, asn, org


class SapicsOriginAsnSource(Source):
    # 扁平读开关(#2195 N2 原型):富化 v4 查询经 FlatReader(LMDB 纪元
    # 不动;ptr 不同纪元/缺件一律退 LMDB,纯优化件)。
    flat_array = ("v4",)
    name = "sapics_origin_asn"
    # #1651 数据许可声明;取证证据见模块头注(README 逐字引文,2026-12-22 复核)
    data_license = "PDDL-1.0"
    attribution = {"name": "sapics/ip-location-db", "url": "https://github.com/sapics/ip-location-db"}
    # 同发布者显式声明(#1059;与 sapics_user_country 同家;#1803 签核裁 2026-12-23)
    publisher = "sapics"
    category = "geo_asn"
    filename = "sapics_origin_asn.csv"  # 合并单文件(v4+v6 一份 CSV)
    url = f"{_RELEASE_BASE}/origin-asn.csv"
    fields = ("asn", "as_name", "ip_range")
    authoritative_for = ()             # 多证人投票轴,展示层不设权威(iptoasn 同口径)
    # 日更上游(2026-12-22 commits 链 2026-12-17..20 连续实测),3 天 ≈ 3 倍余量
    # (基类缺省 7;同上游 sapics_user_country 取 7 = 7 倍余量口径)。
    stale_days = 3
    # doc/SOURCE-ADMISSION.md §1.4:新源起始可靠度按类型取值,本源是 RIR +
    # BGP 混编(#1677 调研 28/30),从 0.60 档起步;2026-12-23 所有者签核:
    # 0.60 不批例外(裁决见 docs 仓 rulings-add-sources-20261223.md)。
    reliability = 0.60
    # 出处档 = B(来源混合,RIR delegated + BGP 编译非官方直采;基类缺省即
    # B,显式写出防漂移;签核裁 2026-12-23)。
    provenance_tier = "B"
    single_evidence = True             # 57 万段级 geo 大源流式惯例(geolite_city / iptoasn 同款)
    infra_noise_filter = False         # 只产网段的地理类源;显式声明是 #531 契约(基类默认已翻 True)
    # 可推导字段(#1866 PR-3 I-P3):证据里 ip_range = 网段串,写库剥成
    # None、原串进行值尾部,读侧按键算回(ADR 0031 决策二);字段名放类
    # 属性的理由见底座 SourceBase.derivable_fields 注释(_base.py)。
    derivable_fields = ("ip_range",)

    def validate_content(self, lines: "FileLines") -> str | None:
        """单文件直链 → 基类默认下载,守卫写在覆写里(#1281 规则 1):
        合形行(判据在 _parse_row,P2-7 单真相)数 ≥ _ROW_FLOOR,且
        v4 / v6 各自 ≥ 族下限(P2-1:总量下限拦不住丢掉整个 v6 部分);
        空白体 / HTML 错误页先走 ``super()`` 保留基类文案。
        #1865 第③步 A3 起行序列由调用方给(FileLines 分块读不整读,
        38.8 MB 原始件不进内存),逐行流式数完;旧行数同改逐行流式
        (#1879 同款)。"""
        base = super().validate_content(lines)
        if base is not None:
            return base
        good = v4_good = v6_good = 0
        for line in lines:
            row = next(csv.reader([line]), None)
            if row is None:
                continue
            parsed = _parse_row(row)
            if parsed is None:
                continue
            good += 1
            if parsed[2] == 128:
                v6_good += 1
            else:
                v4_good += 1
        if good < _ROW_FLOOR:
            return (f"{self.name}: only {good} well-formed rows "
                    f"(<{_ROW_FLOOR}) — refusing to overwrite existing data")
        if v4_good < _V4_ROW_FLOOR:
            return (f"{self.name}: v4 side only {v4_good} well-formed rows "
                    f"(<{_V4_ROW_FLOOR}) — refusing to overwrite existing data")
        if v6_good < _V6_ROW_FLOOR:
            return (f"{self.name}: v6 side only {v6_good} well-formed rows "
                    f"(<{_V6_ROW_FLOOR}) — refusing to overwrite existing data")
        # 缩水守卫(offensive_agency 同式,P2-4):盘上有旧文件时,新合形行
        # 数 × 2 < 旧行数 → 拒收;只拦 ≥ 50% 的总量缩水。「丢掉整个 v6
        # 部分」的形态由上面的 v6 族下限关掉(P2-1,review-1816-r2)。
        if self._path.exists():
            try:
                old = 0
                with open(self._path, "r", encoding="utf-8",
                          errors="replace") as f:
                    for l in f:
                        if l.strip():
                            old += 1
            except OSError:
                old = 0
            if old and good * 2 < old:
                return (f"{self.name}: {good} rows is less than half the "
                        f"existing {old} rows (shrink guard) — refusing to "
                        f"overwrite existing data")
        return None

    def harvest(self):
        """四列 CSV 逐行 → (cidr, Evidence);坏行计数跳过,不抛。

        ip_range 槽逐 CIDR 回填(iptoasn 同款);as_name 空串归 None,
        Evidence.to_dict() 会略掉。"""
        if not self._path.exists():
            return
        bad = 0
        with self._path.open("rt", encoding="utf-8", errors="replace") as f:
            for row in csv.reader(f):
                parsed = _parse_row(row)
                if parsed is None:
                    bad += 1
                    continue
                a, b, bits, asn, org = parsed
                n = int(asn)
                if n == 0:
                    # AS 0 是保留号,不是真实 origin(iptoasn 同款丢弃)
                    bad += 1
                    continue
                fmt = _fmt_v6 if bits == 128 else _fmt_v4
                for cidr in _expand(a, b, bits, fmt):
                    yield cidr, Evidence(asn=n, as_name=org or None,
                                         ip_range=cidr)
        if bad:
            # 宁少算:不合形行计数跳过,不进库;一行汇总 WARNING。
            logger.warning(
                f"sapics_origin_asn: skipped {bad} malformed row(s)")
