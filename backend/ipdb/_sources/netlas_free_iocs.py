"""netlas_free_iocs — Netlas free IOC list (netlas-io/netlas-free-iocs).

`https://public.netlas.io/netlas_sslbl_malicious_hosts.csv` (CC0 1.0, daily
regen via upstream GitHub Actions) — Netlas LLC's cross of the abuse.ch SSL
certificate blacklist (SSLBL SHA1s) with their own internet scan data: hosts
that are alive and serving a cert known to SSLBL. One certificate per host
family row; scan-verified liveness is Netlas's first-party face, the
maliciousness label derives from abuse.ch SSLBL (upstream not otherwise in the
pool — pool abuse.ch sources are urlhaus/threatfox, different feeds; roster
diff 2026-12-16: no match).

Measured 2026-12-16 (facts-1177, full download): 93,861,359 bytes, 308,803
data rows, 64,597 unique IPv4 (`ip` column is always IPv4; the `host` column
carries domains but is NOT used as a key — no domain→IP resolution, house
red line). Exclusivity vs the then pool: 94.0% (282/300, control 20/20, seed
20261018, `ipdb._eval --exclusive`). Columns:
`timestamp,host,port,protocol,path,ip,threat,netlas:fseen,netlas:link,
x509:sha1,x509:timestamp,x509:link`. Only `ip` / `threat` / `port` /
`timestamp` / `netlas:fseen` are consumed; `path` / `netlas:link` /
`x509:*` ride nowhere (no slot; certificate face has no key space here).
Since #1259 the `host` and `x509:sha1` columns are additionally read for
the sinkhole skip decision only (see below) and still never stored.

Threat labels (three-way rule, convention 2): `threat` is "<Family> C&C"
measured 2026-12-16: 76 distinct labels over 308,803 rows, 308,801 rows end
with "C&C" (Gootkit/Ransomware/ConnectWise/…), 1 row "Malware distribution",
1 row "Gootkit " (trailing space). Suffix rule: "…C&C" → c2-server (the
label's own semantics: these ARE command-and-control hosts); the two
non-suffix shapes map via NETLAS_MAP; anything else falls to `other` via the
counted lane (no per-key WARN storm over 76 labels). Raw labels survive in
`native_categories` (frontend chips); no malware_name slot (family rides in
the raw label, sw_threats precedent).

Field routing: `netlas:fseen` → first_seen (decay axis), `timestamp` →
last_seen (both original strings; min/max computed on parsed datetimes, PR
#1060 mixed-format lesson), `port` → extra["ports"] merged per (ip,
classification) group (threatbook_aiagent multi-port precedent — the feed
lists one row per (host, cert) sighting and a single C2 host routinely spans
hundreds of rows; per-row evidence would push ~309k entries into the
accumulator for 64k keys).

Download guard (brief #1177): the CSV ships with a sibling `.md5`; both are
fetched and the digest must match before the atomic install, plus a header
guard on the 5 consumed columns only (review P2-2: requiring unconsumed
columns would permanently stall the source if upstream drops one; upstream
README: "file formats may change"). A 200-OK wrong-shape payload therefore
never replaces the previous raw file (#993 lesson: bad rows skip-and-count, a
broken file never fails the whole rebuild — short rows / non-IP `ip` cells
are counted and skipped in harvest, with a one-line summary).

CDN edge skip (P1-A ruling b1, docs repo decision-p1a.md): rows whose `ip`
falls inside a cdn_edges publisher segment (combined `cdn_edges.csv`, two
columns "network,publisher", no header) are skipped and counted — a shared
CDN edge address is not the C2 landing spot (measured 2026-12-16, full CSV +
repo segment table, 298 lines: 234 rows / 153 unique IPs, all Cloudflare —
the earlier 231/152 figure was the hardcoded 14-segment scoping, superseded).
The CDN judgement looks at the `ip` column only (the `host` column is read
only for the sinkhole rule below, and only as one boolean; red line intact). If the segment file is missing or empty the
rows stay unfiltered with a WARNING — 缺表不丢整源证据(裁决 b1 定向):
a missing table must not throw away the whole source's evidence (note:
a dropped table under-counts CDN skip and thus over-reports accusations —
the opposite direction of 宁少算; we only borrow the eval-side practice of
tolerating a missing file without erroring, `_eval/__main__.py:454-456`,
where a missing file means less sampling — direction differs, practice
borrowed, not the semantics).

Sinkhole-IP domain-row skip (variant B, owner ruling #1259 2026-12-17;
facts docs repo facts-1206.md / facts-1206-measure.md): the row mass is not
only CDN edges — takeover sinkholes (Shadowserver Foundation, traffic.club,
shared-cert hosting pairs) each carry >500 rows across hundreds of distinct
domains while serving at most 2 different x509:sha1 certificates (sinkhole
answers every hijacked domain with one and the same cert; a real C2 host
serves its own cert and a handful of domains). Behaviour signature, not a
name list: same-ip row count > 500 AND distinct non-empty `x509:sha1`
count ≤ 2 (and ≥ 1 — no cert record, no skip, 宁少算) → the ip is a
sinkhole-style aggregation point; rows whose `host` column is a domain are
skipped and counted, rows whose `host` is an IP literal (host==ip sightings
of a genuinely exposed host) are kept. The `host` column is read ONLY for
this one boolean (is it an IP literal?) — never taken as a value, never
stored, no domain key space (P1-A red line intact for everything else).
Measured on the full 2026-12-16 CSV (facts-1206): 147,583 rows (47.8%)
skipped over 8 IPs (top: 216.218.185.162 = 130,262 Shadowserver sinkhole
rows skipped; that IP keeps its 1 host==ip row), all 10 real host==ip hosts
kept (7 of them individually verified in facts-1206). Two-pass scan (pass 1
counts rows/certs per ip, pass 2 harvests); raw CSV untouched (evidence
recomputable). Header missing `host` or `x509:sha1` → the whole rule is
disabled this rebuild (no certificate evidence, no skip — 宁少算).

Declaration knobs (owner sign-off section lives in the PR body): category
threat; reliability 0.60 (scan-verified single-operator C2 feed; bracketed by
sw_threats 0.55 self-collected and mirage_feed 0.65 multi-sensor honeypot);
provenance_tier "A" (published by the scanning operator itself, threatfox
"abuse.ch 运营方直接发布" precedent); infra_noise_filter True (#531 default
ON for new sources); no republishes declaration (measured co-occurrence is
6%, 18/300, attribution spread over firehol/spamhaus/ustc_blackip — far
below any republisher threshold; no derived either — Netlas crosses SSLBL
with its own scans, it does not re-serve another feed's list).
"""
import bisect
import csv
import hashlib
import ipaddress
import logging
import time
from collections import Counter

from .._classification import normalize_counted
from .._evidence import Evidence
from .._logodds import parse_ts
from .._source_base import Source, harvest_quiet
from ._base import DEFAULT_USER_AGENT

logger = logging.getLogger(__name__)

URL = "https://public.netlas.io/netlas_sslbl_malicious_hosts.csv"

# Only the columns harvest() actually consumes; upstream serves 12 (observed
# 2026-12-16) but requiring unconsumed ones would permanently stall the source
# if upstream drops one (review P2-2). Download refuses a payload whose header
# lacks any of these (upstream README warns formats may change).
REQUIRED_COLUMNS = frozenset({
    "timestamp", "port", "ip", "threat", "netlas:fseen",
})

# threat 标签里不带 "C&C" 后缀的实测形状 → IntelMQ(2026-12-16 全量实测:
# 76 个 distinct 标签,308,801/308,803 行以 "C&C" 结尾,其余两行如下)。
# 后缀规则之外的键走本表;显式映射同时免掉 normalize 绊线逐键告警
# (REPORTEDIP "28" 先例)。再冒出新形状 → other + 计数摘要,不硬拟合。
NETLAS_MAP = {
    "malware distribution": "malware-distribution",
    "gootkit": "c2-server",     # 同族标签 "Gootkit C&C" 已走后缀规则;
                                # 裸 "Gootkit "(尾随空格)行按族语义归 c2
}

# ── CDN 边缘段跳过(P1-A 裁决 b1,decision-p1a.md)──
# `host` 列是域名的行,`ip` 是域名当时解析出的地址;落在 Cloudflare 这类
# 共享 CDN 官方边缘段里的地址不是 C2 落点(实测 2026-12-16 全量 CSV +
# 仓内段表 298 行口径:234 行/153 个唯一 IP,全在 Cloudflare 段;
# p1a-edge-hits.md;早前 231/152 是硬编码 14 段口径,已废弃)。只按
# `ip` 判,不读 `host`
# (红线不动),段表读 cdn_edges 的原始文件 cdn_edges.csv(两列
# 「网段,出版商」、无表头)——照 _curated_infra「不查别源 LMDB」的规矩
# 读原始文件。正式收数侧首个跨源读文件,缺文件当空表不报错的做法照
# 评测侧现成样子(_eval/__main__.py:454-456;那边缺文件是少采样、
# 方向不同,只借做法)。
CDN_EDGES_FILE = "cdn_edges.csv"    # == CdnEdgesSource.filename(测试钉住)

# ── 接管型汇聚点( sinkhole )域名行跳过(变体 B,所有者裁 #1259)──
# 行为特征判,不挂名单:同 ip 行数 > 阈值且不同 x509:sha1 数 ≤ 2
# (汇聚点上千域名共用一两张统一应答证书;真 C2 主机证书自持、域名
# 寥寥)。命中 ip 只跳 `host` 是域名的行,host 是 IP 字面量的行
# (host==ip 真暴露主机,facts-1206 计 7 个)照收。`host` 列只读这
# 一个布尔,不取值不入记录不开域名键空间。出处:事实包
# docs/reports/2026-12-17-triage-batch2/facts-1206.md 与
# facts-1206-measure.md(全量 CSV 实测:147,583 行/47.8%,8 个 ip,
# 前 5 见 facts-1206 表)。
SINKHOLE_ROW_THRESHOLD = 500        # 行数严格大于才命中(恰好 500 不跳)
SINKHOLE_MAX_CERTS = 2              # 不同证书数 ≤ 2(0 张 = 无证据,不跳)


def _sinkhole_candidates(path, seg_starts, seg_ends):
    """第一遍扫(#1259 变体 B):统计每个 ip 的行数与不同非空
    x509:sha1 数;CDN 段内行不参与计数(变体读数口径:先排 cdn_edges
    段内行)。命中集 = 行数 > SINKHOLE_ROW_THRESHOLD 且证书数在
    [1, SINKHOLE_MAX_CERTS]。表头缺 `host` / `x509:sha1` 列时调用方
    整条规则不生效(宁少算:没有证据不跳)。已知偏差(评审 P2-3,记录不
    修):`threat` 为空的行第一遍扫计入行数,第二遍扫在汇聚点判定前按
    short 跳掉——方向是让 IP 更容易过阈值(多跳),全量 2026-12-16 CSV
    实测受影响 0 行(work-log-1259)。"""
    counts: Counter = Counter()
    certs: dict[str, set[str]] = {}
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            ip = (row.get("ip") or "").strip()
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.version != 4:
                continue
            if seg_starts and _in_cdn_segments(int(addr),
                                               seg_starts, seg_ends):
                continue
            counts[ip] += 1
            sha1 = (row.get("x509:sha1") or "").strip()
            if sha1:
                certs.setdefault(ip, set()).add(sha1)
    return {
        ip for ip, n in counts.items()
        if n > SINKHOLE_ROW_THRESHOLD
        and 0 < len(certs.get(ip, ())) <= SINKHOLE_MAX_CERTS
    }


def _load_cdn_edge_segments(path):
    """读段表 → (starts, ends, rows):排序合并后的 IPv4 整数闭区间平行表 +
    解析出的段行数。重叠/嵌套段在读表时合并(P2-3:上游不保证段不重叠,
    一大段套小段时不合并会漏跳小段之外、大段之内的地址)。文件不在/读不了/
    全坏行 → 空表 + 0,调用方打 WARNING 后行照收(缺表不丢整源证据,
    裁决 b1 定向:缺表是多收指控,不是宁少算;评测侧 `_eval/__main__.py:
    454-456` 缺文件是少采样、方向不同,只借「缺文件当空表不报错」的做法)。"""
    starts, ends = [], []
    rows = 0
    try:
        with open(path, "r", encoding="utf-8-sig", newline="") as f:
            for line in csv.reader(f):
                if not line:
                    continue
                try:
                    net = ipaddress.ip_network(line[0].strip(), strict=False)
                except ValueError:
                    continue       # 坏行跳过(表是别人的,不因它停收)
                rows += 1
                if net.version != 4:
                    continue       # netlas `ip` 列实测恒 IPv4,v6 段判不着
                starts.append(int(net.network_address))
                ends.append(int(net.broadcast_address))
    except OSError:
        return [], [], 0
    if starts:
        order = sorted(range(len(starts)), key=lambda i: starts[i])
        s = [starts[i] for i in order]
        e = [ends[i] for i in order]
        starts, ends = [], []
        cur_s, cur_e = s[0], e[0]
        for a, b in zip(s[1:], e[1:]):
            if a <= cur_e + 1:     # 重叠/相邻(含嵌套)→ 并入当前区间
                cur_e = max(cur_e, b)
            else:
                starts.append(cur_s)
                ends.append(cur_e)
                cur_s, cur_e = a, b
        starts.append(cur_s)
        ends.append(cur_e)
    return starts, ends, rows


def _in_cdn_segments(addr_int, starts, ends):
    """整数二分:段表读入时已合并重叠区间(P2-3),按 start 定位再看 end。"""
    i = bisect.bisect_right(starts, addr_int) - 1
    return i >= 0 and addr_int <= ends[i]


def _classify_threat(raw: str, unknown: Counter) -> str:
    """Suffix rule + explicit map, counted lane (#241 共享件:76 个标签逐键
    WARN 会刷屏,聚合成一条摘要)。"""
    key = (raw or "").strip().lower()
    if key.endswith("c&c"):
        return "c2-server"
    return normalize_counted(key, NETLAS_MAP, unknown,
                             logger=logger, label="netlas_free_iocs threat")


class NetlasFreeIocsSource(Source):
    name = "netlas_free_iocs"
    # #1622 数据许可声明(模块头注「CC0 1.0, daily」(netlas-io/netlas-free-iocs))
    data_license = "CC0-1.0"
    attribution = {"name": "Netlas", "url": "https://github.com/netlas-io/netlas-free-iocs"}
    category = "threat"
    url = URL
    filename = "netlas_free_iocs.csv"
    fields = ("is_malicious",)
    classification_type = "c2-server"   # class default; harvest overrides per group
    verdict = "malicious"
    stale_days = 1                      # daily regen (upstream CI, measured commits)
    # #1611:refresh_period_h = 24(#1169 旋钮)——上游日更(daily regen via
    # upstream GitHub Actions,模块头注),12h 档一天两拉、账本实测 66.7%(4/6,
    # 2026-12-20 explore-51)拉回同一文件,每轮白付 94MB 下载 + 25.9s 重建
    # (rebuild_cost.json 实测)。声明后一天一拉,上游每一版都会拉到,但发布后
    # 拉到的滞后上限 12h → 24h(均值约 +6h;评审 #1638 P2-1 口径);stale_days=1
    # 留作断供告警线(声明周期下超龄线 = 2×24h = 48h,_freshness 口径)。
    refresh_period_h = 24
    reliability = 0.60                  # 见模块 docstring 声明面(2026-12-16)
    provenance_tier = "A"               # A=官方一手(S21):Netlas 扫描运营方直接发布
    authoritative_for = ()              # corroboration only (SM-F1)
    infra_noise_filter = True           # #531 契约:新源显式声明,缺省 ON
    # #1443:去重率 0.995(键/载荷 64,670/64,361);两臂同输入实测纪元 v4
    # 19,873,792→24,756,224 字节(+24.6%):内联值变大后主库每页装的键变少,
    # 页统计见 readings.md。读数:docs/reports/2026-12-19-1443-dedup-roster/readings.md
    intern_payloads = False

    # ── 下载:CSV + 同名 .md5 双取,digest 与列头双关才原子安装 ──

    # 留后(#1281 第二批):CSV+.md5 双文件编排与 md5 对账要原始字节和
    # 第二个载荷,单探针口子装不下;守卫收口见 #1281 后续票。
    def download(self, token=None) -> None:
        """94 MB CSV(2026-12-16 实测 93,861,359 字节)与其 .md5 同取;
        digest 不符或列头缺消费列 = 判失败,旧原始文件一字节不动
        (200-OK 坏体守卫,threatfox/voipbl 同律;#993 教训:坏文件宁可
        让本轮失败,也不能顶掉旧证据)。timeout=300:体量约 5×常规源,
        沿用基底 120 会在慢链路上误判传输失败。"""
        from ._download import atomic_write_bytes, download_file, redact_url
        self._data_dir.mkdir(parents=True, exist_ok=True)
        logger.info("Downloading %s...", self.name)
        scratch = self._path.with_name(self._path.name + ".dl")
        md5_scratch = self._path.with_name(self._path.name + ".md5.dl")
        try:
            download_file(self.url, scratch, token=token, timeout=300,
                          headers={"User-Agent": DEFAULT_USER_AGENT})
            download_file(self.url + ".md5", md5_scratch, token=token,
                          timeout=60,
                          headers={"User-Agent": DEFAULT_USER_AGENT})
            md5_text = md5_scratch.read_text(errors="replace").split()
            if not md5_text:
                raise RuntimeError(
                    f"{self.name}: empty .md5 payload for "
                    f"{redact_url(self.url)} — refusing to overwrite "
                    f"existing data")
            declared = md5_text[0].strip().lower()
            data = scratch.read_bytes()
            actual = hashlib.md5(data).hexdigest()
            if declared != actual:
                raise RuntimeError(
                    f"{self.name}: md5 mismatch for "
                    f"{redact_url(self.url)} (declared {declared}, "
                    f"actual {actual}) — refusing to overwrite existing data")
            first_line = data.split(b"\n", 1)[0].decode(
                "utf-8-sig", errors="replace").lstrip("\ufeff").strip()
            if not first_line:
                raise RuntimeError(
                    f"{self.name}: empty CSV payload for "
                    f"{redact_url(self.url)} — refusing to overwrite "
                    f"existing data")
            header = {c.strip() for c in next(csv.reader([first_line]))}
            missing = REQUIRED_COLUMNS - header
            if missing:
                raise RuntimeError(
                    f"{self.name}: unexpected CSV header (missing "
                    f"{sorted(missing)}; upstream format may have changed, "
                    f"README warns formats may change) — refusing to "
                    f"overwrite existing data")
            atomic_write_bytes(self._path, data)
            logger.info("Downloaded %s (%d bytes)", self.name, len(data))
        finally:
            scratch.unlink(missing_ok=True)
            md5_scratch.unlink(missing_ok=True)

    # ── 解析:逐行读 → 按 (ip, classification) 聚合 → yield Evidence ──

    def harvest(self):
        """CSV 逐行扫描,按 (ip, 规范分类) 聚合端口/首见/末见后 yield
        ``(ip, Evidence)``(threatbook_aiagent 多端口并条先例:同主机同一
        分类数百行是常态,不并条会把 30.9 万条证据塞进累加器)。坏行
        (列数不足 / `ip` 列非 IP)与 CDN 边缘段行(P1-A 裁决 b1:官方
        段表为证的共享边缘地址不是 C2 落点;缺表 WARNING 后照收——缺表
        是多收指控,「缺表不丢整源证据」是裁决 b1 定向的取舍,见模块
        docstring)与汇聚点域名行(#1259 变体 B,见模块 docstring:同
        IP 行数 > 500 且不同非空证书 ≤ 2 的 IP 上 host 为域名的行;
        host 为 IP 字面量的行照收)
        跳过并计数;端口非数字只丢端口不丢
        行(端口是装饰,指控不该连坐),跑完一条
        INFO 摘要(#993 教训:坏行不许让整轮重建崩;证据不灭失 = 计数
        留痕)。时间聚合走共享 parse_ts(naive 串当 UTC 补时区,解析失败
        回 None 并计数——基类 bad_ts 绊线只看发出去的值,harvest 把
        解析不了的值吞成 None 它看不见,所以这里自己数;PR #1060 混
        格式教训:先解析成 datetime 再比大小,原串照发)。"""
        if not self._path.exists():
            return
        # CDN 边缘段表只读一次(b1 裁决);读不到 → WARNING + 行照收
        seg_starts, seg_ends, seg_rows = _load_cdn_edge_segments(
            self._path.with_name(CDN_EDGES_FILE))
        if not seg_starts:
            logger.warning(
                "netlas_free_iocs: CDN edge segment table %s missing or "
                "empty — rows on CDN edge ranges stay unfiltered this "
                "rebuild (缺表不丢整源证据,裁决 b1 定向:缺表是多收指控; "
                "评测侧 _eval/__main__.py:454-456 缺文件当空表不报错,那边是 "
                "少采样、方向不同,只借做法)", CDN_EDGES_FILE)
        # ip -> {ctype: 聚合桶}
        acc: dict[str, dict[str, dict]] = {}
        unknown: Counter = Counter()
        short = bad_ip = bad_port = bad_ts = 0
        cdn_rows = 0
        cdn_ips: set[str] = set()
        sinkhole_rows = 0
        sinkhole_ip_rows: Counter = Counter()
        sinkhole: set[str] = set()
        with open(self._path, "r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            # 汇聚点规则变体 B(#1259):表头缺 `host` 或 `x509:sha1`
            # → 整条规则本次重建不生效(宁少算:没有证据不跳),只留
            # 一行 INFO 让「为什么没跳」可诊断。
            if ("host" in (reader.fieldnames or [])
                    and "x509:sha1" in (reader.fieldnames or [])):
                sinkhole = _sinkhole_candidates(
                    self._path, seg_starts, seg_ends)
            else:
                if not harvest_quiet():   # 采样面静音(#1671,design-1506 §7)
                    logger.info(
                        "netlas_free_iocs: header missing 'host' or "
                        "'x509:sha1' column — sinkhole domain-row skip rule "
                        "disabled this rebuild (#1259: no certificate "
                        "evidence, no skip)")
            for row in reader:
                ip = (row.get("ip") or "").strip()
                threat = (row.get("threat") or "").strip()
                port_raw = (row.get("port") or "").strip()
                ts_raw = (row.get("timestamp") or "").strip()
                fseen_raw = (row.get("netlas:fseen") or "").strip()
                if not ip or not threat:
                    short += 1
                    continue
                # 端口只是装饰(评审 P2-3):非数字/空 → 不加端口,
                # 指控照收,整行不丢
                if not port_raw.isdigit():
                    bad_port += 1
                    port_raw = ""
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    bad_ip += 1
                    continue
                if addr.version != 4:
                    bad_ip += 1
                    continue       # 防御:`ip` 列实测恒 IPv4,变了不冒充
                # CDN 边缘段跳过(P1-A 裁决 b1):有出版商官方段表为证的
                # 共享边缘地址不是 C2 落点;跳行计数进摘要,原始文件不动
                # (证据永不灭失:改回代码重建即恢复,同 infra_noise_filter)。
                if seg_starts and _in_cdn_segments(int(addr),
                                                   seg_starts, seg_ends):
                    cdn_rows += 1
                    cdn_ips.add(ip)
                    continue
                # 汇聚点域名行跳过(变体 B,#1259):host 列只判「是不是
                # IP 字面量」这一个布尔;域名行不是 C2 主机指控,IP 字面
                # 量行(host==ip 真暴露主机)照收。原始 CSV 不动,证据可
                # 回算。空 host 照收(既不是域名也不是 IP 字面量 → 保留,
                # 宁少算;全量实测无此行)。
                if ip in sinkhole:
                    host = (row.get("host") or "").strip()
                    try:
                        ipaddress.ip_address(host)
                        host_is_ip = True
                    except ValueError:
                        host_is_ip = False
                    if host and not host_is_ip:
                        sinkhole_rows += 1
                        sinkhole_ip_rows[ip] += 1
                        continue
                ctype = _classify_threat(threat, unknown)
                bucket = acc.setdefault(ip, {}).setdefault(ctype, {
                    "natives": [], "ports": set(),
                    "fseen": None, "fseen_dt": None,
                    "seen": None, "seen_dt": None})
                if threat not in bucket["natives"]:
                    bucket["natives"].append(threat)
                if port_raw:
                    bucket["ports"].add(int(port_raw))
                fseen_dt = parse_ts(fseen_raw)
                if fseen_raw and fseen_dt is None:
                    bad_ts += 1
                if fseen_dt is not None and (
                        bucket["fseen_dt"] is None
                        or fseen_dt < bucket["fseen_dt"]):
                    bucket["fseen_dt"], bucket["fseen"] = fseen_dt, fseen_raw
                seen_dt = parse_ts(ts_raw)
                if ts_raw and seen_dt is None:
                    bad_ts += 1
                if seen_dt is not None and (
                        bucket["seen_dt"] is None
                        or seen_dt > bucket["seen_dt"]):
                    bucket["seen_dt"], bucket["seen"] = seen_dt, ts_raw
        for ip, groups in acc.items():
            for ctype, b in groups.items():
                yield ip, Evidence(
                    classification_type=ctype,
                    verdict=self.verdict,
                    reliability=self.reliability,
                    native_categories=list(b["natives"]),
                    first_seen=b["fseen"],
                    last_seen=b["seen"],
                    extra={"ports": sorted(b["ports"])},
                )
        if unknown:
            from .._classification import unmapped_summary
            unmapped_summary(unknown, logger=logger, label="netlas_free_iocs",
                             hits="threat label(s)", item="row")
        # 摘要措辞(复核 P2-1):真正丢掉的行(skipped)和保留但丢端口的
        # 行(kept with port dropped)分开写——坏端口行是被保留的,不能
        # 读起来像丢了指控。CDN 跳行带段表行数与文件日期,让「cdn_edges
        # 被关后 netlas 还在用旧表」这件事看得见(decision-p1a.md §b1)。
        skipped = short + bad_ip + cdn_rows + sinkhole_rows
        if skipped or bad_ts or bad_port:
            seg_date = ""
            seg_file = self._path.with_name(CDN_EDGES_FILE)
            if seg_file.exists():
                seg_date = time.strftime(
                    "%Y-%m-%d", time.gmtime(seg_file.stat().st_mtime))
            # 汇聚点命中明细(#1259):一行 INFO 报跳行数、命中 ip 数与
            # 前 5 个 ip(按各自被跳行数降序)。
            sinkhole_detail = ""
            if sinkhole_rows:
                top5 = sorted(sinkhole_ip_rows.items(),
                              key=lambda kv: -kv[1])[:5]
                sinkhole_detail = (
                    "; %d on sinkhole aggregation ip(s) "
                    "(%d unique ip, top by skipped rows: %s)" % (
                        sinkhole_rows, len(sinkhole_ip_rows),
                        ", ".join(f"{ip}={n}" for ip, n in top5)))
            if not harvest_quiet():   # 采样面静音(#1671,design-1506 §7)
                logger.info(
                    "netlas_free_iocs: skipped %d row(s) — %d short/empty, "
                    "%d non-IPv4 ip cell, %d on CDN edge segment(s) "
                    "(%d unique ip; segment table %d line(s), file dated %s)%s; "
                    "%d row(s) kept with port dropped; %d unparseable "
                    "timestamp cell(s) kept as no-timestamp evidence "
                    "(data file untouched)",
                    skipped, short, bad_ip, cdn_rows, len(cdn_ips),
                    seg_rows, seg_date or "missing", sinkhole_detail,
                    bad_port, bad_ts)
