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
guard on the 12 observed columns (upstream README: "file formats may
change"). A 200-OK wrong-shape payload therefore never replaces the previous
raw file (#993 lesson: bad rows skip-and-count, a broken file never fails the
whole rebuild — short rows / non-IP `ip` cells are counted and skipped in
harvest, with a one-line summary).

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
import csv
import hashlib
import logging
from collections import Counter

from .._classification import normalize_counted
from .._evidence import Evidence
from .._logodds import parse_ts
from .._source_base import Source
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
    category = "threat"
    url = URL
    filename = "netlas_free_iocs.csv"
    fields = ("is_malicious",)
    classification_type = "c2-server"   # class default; harvest overrides per group
    verdict = "malicious"
    stale_days = 1                      # daily regen (upstream CI, measured commits)
    reliability = 0.60                  # 见模块 docstring 声明面(2026-12-16)
    provenance_tier = "A"               # A=官方一手(S21):Netlas 扫描运营方直接发布
    authoritative_for = ()              # corroboration only (SM-F1)
    infra_noise_filter = True           # #531 契约:新源显式声明,缺省 ON

    # ── 下载:CSV + 同名 .md5 双取,digest 与列头双关才原子安装 ──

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
        (列数不足 / `ip` 列非 IP)跳过并计数;端口非数字只丢端口不丢
        行(端口是装饰,指控不该连坐),跑完一条
        INFO 摘要(#993 教训:坏行不许让整轮重建崩;证据不灭失 = 计数
        留痕)。时间聚合走共享 parse_ts(naive 串当 UTC 补时区,解析失败
        回 None 并计数——基类 bad_ts 绊线只看发出去的值,harvest 把
        解析不了的值吞成 None 它看不见,所以这里自己数;PR #1060 混
        格式教训:先解析成 datetime 再比大小,原串照发)。"""
        if not self._path.exists():
            return
        # ip -> {ctype: 聚合桶}
        acc: dict[str, dict[str, dict]] = {}
        unknown: Counter = Counter()
        short = bad_ip = bad_port = bad_ts = 0
        with open(self._path, "r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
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
                    import ipaddress as _ipa
                    addr = _ipa.ip_address(ip)
                except ValueError:
                    bad_ip += 1
                    continue
                if addr.version != 4:
                    bad_ip += 1
                    continue       # 防御:`ip` 列实测恒 IPv4,变了不冒充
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
        skipped = short + bad_ip + bad_port
        if skipped or bad_ts:
            logger.info(
                "netlas_free_iocs: skipped %d bad row(s) — %d short/empty, "
                "%d non-IPv4 ip cell, %d bad port; %d unparseable "
                "timestamp cell(s) kept as no-timestamp evidence "
                "(data file untouched)",
                skipped, short, bad_ip, bad_port, bad_ts)
