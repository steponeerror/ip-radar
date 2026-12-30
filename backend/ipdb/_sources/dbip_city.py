"""db-ip City Lite — the city slot's second voting source (sanctioned since 2026-08-15).

Monthly CC BY 4.0 dump (~83MB gz). download() streams the .gz to disk;
harvest() reads it as a gzip text stream (no decompressed intermediate —
the plain CSV would be ~0.5GB). Ranges expand to CIDRs via
summarize_address_range; v4 and v6 rows both ride the dual-family rebuild.

Routing mirrors geolite_city: city → canonical `city` (FactualVoting
vote-coherent), country → `country_code`, lat/lon → extra (display-only).
'ZZ' continent/country is db-ip's unknown marker (no signal, row skipped);
lat/lon 0/0 is the missing-coordinate marker and is dropped.

Lineage note: db-ip lite is independently compiled but aggregates open geo
sources, so agreement with geolite_city is expected to be high; no
DERIVED_SOURCES declaration — it votes, it is not treated as a copy.
"""
import csv
import gzip
import ipaddress
import logging
import socket
import struct
import zlib

logger = logging.getLogger(__name__)

from .._evidence import Evidence
from .._source_base import Source
from ._base import DEFAULT_USER_AGENT

# 行数下限(#2015):2026-11-30 件实测 7,777,816 行
# (docs/reports/2026-12-25-batch-day2/facts-2015.md §5.1),留约 35% 余量;
# 月更 dump 只增不减。误拒的解脱 = 经评审下调 _MIN_ROWS;不要删旧
# 原始件——下限是写死常数,删件不改它,重下的件照样被拒,只会把上月
# 好件弄丢(codelake_hashes 的「删件重下」能用是因为它的半量守卫拿旧
# 件头注声明数当基准,本源没有这个前提)。
_MIN_ROWS = 5_000_000


def _v4_int(s: str) -> int | None:
    """Strict dotted-quad parse via inet_pton (C-fast).

    Differential-tested byte-equivalent to ipaddress.IPv4Address on
    accept/reject + value (edge battery + 300k real rows, 2026-09-01);
    ipaddress is 81% of this source's parse cost, so both families take
    integer fast paths. Theoretical drift: scoped v6 ("%zone") is accepted
    by ipaddress but rejected here — nonexistent in machine-generated geo
    CSVs (300k-row differential: zero)."""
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
    # Full (uncompressed) hex form — valid IPv6Network input; the string is
    # transient (rebuild_lmdb re-parses to int keys), canonical compression
    # buys nothing downstream and costs a Python compressor.
    h = f"{a:032x}"
    return (f"{h[0:4]}:{h[4:8]}:{h[8:12]}:{h[12:16]}:"
            f"{h[16:20]}:{h[20:24]}:{h[24:28]}:{h[28:32]}/{plen}")


class DbIpCitySource(Source):
    # 扁平读原型(#2195 N2)代码已合、按 2026-12-30 裁决(docs/reports/
    # 2026-12-29-scale-1000/rulings-2026-12-30-1021.md Q4=(a))暂不勾选:
    # 冷查真实收益须在服务器机械盘上量到才启用。勾选 = 加
    # `flat_array = ("v4",)` 属性,勾选源每次 LMDB 纪元换 ptr 后自动派生
    # 扁平件并改读它(ptr 不同纪元/缺件一律退 LMDB,纯优化件)。
    name = "dbip_city"
    # #1622 数据许可声明(db-ip.com Lite 月度 dump(CC BY 4.0;模块头注))
    data_license = "CC-BY-4.0"
    attribution = {"name": "db-ip.com", "url": "https://db-ip.com"}
    category = "geo_asn"
    filename = "dbip_city.csv.gz"
    fields = ("city", "country_code")
    stale_days = 27                  # MUST stay < 28 (shortest month): the
    # upstream rolls monthly edition URLs, and a refresh period longer than the
    # release gap let a month-boundary refresh lock in the outgoing edition
    # and skip the next one entirely (2026-09: served the Aug edition all
    # September). Ceiling: ~1/yr a refresh lands in the month-end pre-publish
    # window and re-downloads the same edition (~85MB + one rebuild) — fine.
    reliability = 0.80
    single_evidence = True           # ~4M rows → stream load (OOM guard, cf. geolite)
    authoritative_for = ()
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)

    def __init__(self, data_dir):
        super().__init__(data_dir=data_dir)
        # Monthly date-stamped URL: keep the class contract `url: str` (property/
        # str clash warning, cf. ip2proxy docstring) — compute it per instance.
        import datetime
        m = datetime.date.today().replace(day=1)
        self.url = f"https://download.db-ip.com/free/dbip-city-lite-{m:%Y-%m}.csv.gz"
        prev = (m - datetime.timedelta(days=1)).replace(day=1)
        self._prev_month_url = (
            f"https://download.db-ip.com/free/dbip-city-lite-{prev:%Y-%m}.csv.gz")

    def download(self, token=None):
        from ._download import download_file

        def _validate(path):
            # #2015 落盘前校验(在 scratch 上,经 download_file 的 validate=
            # 钩子):gzip 模块读到底自动验 CRC32 + ISIZE,截断抛 EOFError、
            # 篡改抛 BadGzipFile(改前 read(64) 试开对「合法 gzip 外壳 +
            # 内容截断」放行,facts-2015 §5.2 实测);同时数行,低于
            # _MIN_ROWS 拒收。此前是先 os.replace 落盘、后试开、坏了
            # unlink——那时旧件已被顶掉,坏件一来旧件也没了,与
            # 「证据永不灭失」冲突;现在旧件只在新件验过后才被替换。
            rows = 0
            try:
                with gzip.open(path, "rb") as f:
                    while True:
                        chunk = f.read(65536)
                        if not chunk:
                            break
                        rows += chunk.count(b"\n")
            except (EOFError, gzip.BadGzipFile, zlib.error) as exc:
                # 只包 gzip 内容损坏(截断/篡改);OSError、MemoryError 等
                # 原样上抛,账本才能记成 disk / memory 而不是 parse。
                raise RuntimeError(
                    f"dbip_city: corrupt gzip stream ({exc}); "
                    f"existing data file kept") from exc
            if rows < _MIN_ROWS:
                raise RuntimeError(
                    f"dbip_city: only {rows} rows (<{_MIN_ROWS}) — "
                    f"existing data file kept")

        try:
            download_file(self.url, self._path, token=token,
                          headers={"User-Agent": DEFAULT_USER_AGENT},
                          validate=_validate)
        except Exception as exc:
            # early-month: current-month file not published yet → previous month
            # 不改控制流(仍对所有异常回退),但持续拒收必须在日志里可见:
            # 当月件被拒、上月件完好时任务报 done,不记这笔就没人知道。
            logger.warning(
                "dbip_city: current-month download rejected, falling back "
                "to previous month (%s: %s)", type(exc).__name__, exc)
            download_file(self._prev_month_url, self._path, token=token,
                          headers={"User-Agent": DEFAULT_USER_AGENT},
                          validate=_validate)

    def harvest(self):
        if not self._path.exists():
            return
        with gzip.open(self._path, "rt", encoding="utf-8", errors="replace") as f:
            for row in csv.reader(f):
                if len(row) < 8:
                    continue
                start, end, _continent, cc, _state, city, lat, lon = (
                    x.strip() for x in row[:8])
                if cc in ("", "ZZ"):
                    cc = ""
                city = city.strip('"')
                if not cc and not city:
                    continue
                extra = {}
                try:
                    la, lo = float(lat), float(lon)
                    if (la, lo) != (0.0, 0.0):
                        extra["lat"] = la
                        extra["lon"] = lo
                except ValueError:
                    pass
                ev = Evidence(
                    city=city or None,
                    country_code=cc or None,
                    extra=extra or None,
                )
                if ":" in start or ":" in end:
                    a, b, bits, fmt = _v6_int(start), _v6_int(end), 128, _fmt_v6
                else:
                    a, b, bits, fmt = _v4_int(start), _v4_int(end), 32, _fmt_v4
                if a is None or b is None or a > b:
                    continue
                span = b - a + 1
                if span & (span - 1) == 0 and a & (span - 1) == 0:
                    # exact aligned CIDR — integer bit-math, no ipaddress objects
                    yield fmt(a, (bits + 1) - span.bit_length()), ev
                else:
                    # rare non-aligned range → stdlib summarize
                    cls = (ipaddress.IPv6Address if bits == 128
                           else ipaddress.IPv4Address)
                    for cidr in ipaddress.summarize_address_range(cls(a), cls(b)):
                        yield str(cidr), ev
