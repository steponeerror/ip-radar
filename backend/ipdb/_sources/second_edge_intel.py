"""Second Edge Intel — Source subclass(三文件 gzip CSV 蜜罐源,#1433)。

Second Edge(www.second-edge.com)自营蜜罐 fleet,SIEM 平台每小时再生三份
攻击源清单(工单事实包 §1,2026-12-19 08:07Z 实抓):

- ``threatintel_bruteforce.csv.gz`` — 暴力破解(brute-force)
- ``threatintel_portscan.csv.gz`` — 端口扫描(scanner;实测当轮为空,
  2026-12-19 三抓均 0 行,疑整点再生窗口——空件跳过不装、不断供)
- ``threatintel_webattack.csv.gz`` — 网页攻击(exploit)

每文件一行一类:CSV 无类别列,文件名即类别。归一走本模块 ``SECOND_EDGE_MAP``
(声明面在源模块,#409);原文件名保进 ``native_categories``(三向规则)。

行格式(2026-12-19 08:07Z 抓样,表头逐字)::

    ip,weight,"last_seen"

- ``weight`` → ``reporter_count``(dshield ``attacks_n`` 先例;列损坏只丢
  计数不丢指控,netlas 端口列同律)
- ``last_seen``(Unix 秒)→ ISO 串进 ``last_seen``;衰减只读 ``first_seen``
  而上游时间语义是「最后一次观测到」,按 reportedip/dataplane 先例双写
  ``first_seen`` = ``last_seen`` 让衰减生效。epoch 解析失败的行指控照收、
  时间双空(缺时间 = 衰减不生效,宁少算)。

许可 CC BY 4.0(页面 + ``/data/LICENSE.txt`` 实抓 436 行),署名串逐字:
"Threat data from Second Edge (https://www.second-edge.com/intel.html),
licensed under CC BY 4.0"(手册附录源表已带)。

公平使用:上游明文 "The files are regenerated every hour. Please download
each file no more than once an hour: addresses that download more often are
banned."(intel 页逐字)→ 刷新周期声明 2 小时(不得快于每小时一次,留
一倍余量防调度抖动撞封禁线);``stale_days = 1``(小时级再生,一天未见
新文件才算陈旧,#1169 过期线 = 2×周期)。
"""
import csv
import gzip
import ipaddress
import logging
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from ._base import DEFAULT_USER_AGENT
from .._source_base import Source
from .._evidence import Evidence
from .._classification import normalize

logger = logging.getLogger(__name__)

_DATA_BASE = "https://www.second-edge.com/data"

# 文件名(去扩展)→ 规范分类。文件名是原生类别值,三向规则保进
# native_categories;三个值 2026-12-19 实抓闭集。
SECOND_EDGE_MAP = {
    "bruteforce": "brute-force",
    "portscan": "scanner",
    "webattack": "exploit",
}

_REQUIRED_COLUMNS = ("ip", "weight", "last_seen")


def _iso_from_epoch(raw: str) -> str | None:
    """Unix 秒 → ISO UTC 串;解析不了返回 None(调用方计数)。"""
    try:
        return datetime.fromtimestamp(
            int(raw), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError, OverflowError, OSError):
        return None


class SecondEdgeIntelSource(Source):
    name = "second_edge_intel"
    category = "threat"
    url = ""  # unused — custom download() handles three gzip CSV endpoints
    url_exempt = True   # #253:url 有意空串(多文件端点走 _DATA_BASE),护栏豁免
    filename = "second_edge_intel"   # directory name(data files live inside)
    fields = ("is_malicious",)
    classification_type = "other"   # default; overridden per-file in harvest
    verdict = "malicious"
    stale_days = 1                  # hourly regen upstream; a day without a
                                    # new file means stale
    refresh_period_h = 2            # fair use: ≤1 download/file/hour (intel
                                    # page verbatim) — declare 2h so the
                                    # scheduler never races the ban line
    reliability = 0.60              # independent honeypot fleet, weight+
                                    # last_seen evidence columns, hourly
                                    # fresh (cf. mirage_feed 0.65 for ≥3
                                    # sensors/IP; siberkapan 0.60 single
                                    # undifferentiated sensor)
    authoritative_for = ()
    provenance_tier = "A"           # official first-party feed (S21)
    honeypot_methodology = True     # honeypot fleet (S33; mirage_feed/knock_knock precedent)
    infra_noise_filter = True       # #531 契约:新威胁源缺省开载入期基础设施
                                    # 地址过滤(蜜罐指控单源误报形状同 #347)
    single_timestamp_means = "last_seen"   # #523:上游只有 last_seen 单时间戳;
                                    # harvest 里 first_seen 双写是为衰减生效
                                    # (reportedip/dataplane 先例),语义仍是 last seen

    def __init__(self, data_dir: Path):
        super().__init__(data_dir=data_dir)
        self._path = data_dir / "second_edge_intel"   # directory, not file
        self._files = [self._path / f"{kind}.csv" for kind in SECOND_EDGE_MAP]

    @property
    def download_host(self) -> str | None:
        # url class attr is "" but downloads actually come from _DATA_BASE.
        return urlparse(_DATA_BASE).hostname

    def _data_files(self) -> list[Path]:
        # 新鲜度(health() / content_age_h)输入集 = 三份数据文件
        # (#465 卡16);portscan 常空不装文件,清单里缺 = 占位 None 签名
        # (raw_signature 口径,补上即变)。
        return list(self._files)

    # ── 下载(bespoke 多文件,#1281 分类的多文件编排款:自管 download(),
    #    不覆写 validate_content——bespoke 路径没人调它)──

    def download(self, token=None) -> None:
        """逐文件下载 gzip CSV,解压验形后原子落地 CSV。

        每文件:raw 先落 ``<kind>.csv.dl`` scratch(firehol/cloud_ranges
        模式),解压 + 形状校验通过才 os.replace 落地;失败/空载荷保留
        旧文件一字节不动,失败文件名记 last_partial_failure(基类 SA-F1
        契约),全挂才 raise。portscan 实测常空(2026-12-19 三抓均 0 行):
        解压后 0 行 → 跳过不装、记一条 INFO(不断供、不算失败)。
        bruteforce / webattack 空载荷 = RuntimeError(200-OK 空响应会顶掉
        好证据,#1164/#1281 契约)。公平使用 ≤1 次/文件/小时(上游明文,
        见模块 docstring)由调度周期保证,本方法不加节流。
        """
        from ._base import error_tail
        from ._download import (
            CancelToken, CancelledError, download_file, atomic_write_bytes)
        self._path.mkdir(parents=True, exist_ok=True)
        failed: list[str] = []
        errors: dict[str, str] = {}
        installed: list[str] = []
        for kind in SECOND_EDGE_MAP:
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            url = f"{_DATA_BASE}/threatintel_{kind}.csv.gz"
            dest = self._path / f"{kind}.csv"
            scratch = dest.with_name(dest.name + ".dl")
            try:
                download_file(url, scratch, token=token,
                              headers={"User-Agent": DEFAULT_USER_AGENT})
                try:
                    data = gzip.decompress(scratch.read_bytes())
                except (OSError, EOFError) as e:
                    raise RuntimeError(
                        f"{self.name}: {kind} payload is not valid gzip "
                        f"({e}) — refusing to overwrite existing data")
                text = data.decode("utf-8-sig", errors="replace")
                if kind == "portscan" and not self._has_rows(text):
                    # 实测常空(2026-12-19 三抓均 0 行,连表头都无):
                    # 空件跳过不装、旧文件不动,不算失败
                    logger.info(
                        "%s: %s file has no rows this window — keeping "
                        "previous file (if any), not a failure",
                        self.name, kind)
                    continue
                rows = self._validate_rows(kind, text)
                if not rows:
                    raise RuntimeError(
                        f"{self.name}: empty payload for {kind} — refusing "
                        f"to overwrite existing data")
                atomic_write_bytes(dest, data)
                installed.append(f"{kind}={rows}")
            except Exception as e:
                failed.append(kind)
                errors[kind] = error_tail(e)
                logger.warning(
                    f"Failed to download {kind}: {e} — keeping existing file")
            finally:
                scratch.unlink(missing_ok=True)
        self.last_partial_failure = failed
        self.last_partial_errors = errors
        if len(failed) == len(SECOND_EDGE_MAP):
            raise RuntimeError(
                f"all {self.name} files failed to download: "
                f"{list(SECOND_EDGE_MAP)}")
        if installed:
            logger.info("%s: downloaded (%s)", self.name, ", ".join(installed))

    def _has_rows(self, text: str) -> bool:
        """宽松判行(仅 portscan 空件预判):任一行含非空字段即算有行。"""
        for row in csv.reader(text.splitlines()):
            if any((c or "").strip() for c in row):
                return True
        return False

    def _validate_rows(self, kind: str, text: str) -> int:
        """形状守卫:表头含 ip/weight/last_seen 三列 + 至少一行 ip 列可
        解析;不合格抛 RuntimeError(调用方转失败、旧文件不动)。
        返回可解析行数(仅日志用)。"""
        reader = csv.DictReader(text.splitlines())
        header = {c.strip().strip('"') for c in (reader.fieldnames or [])}
        missing = [c for c in _REQUIRED_COLUMNS if c not in header]
        if missing:
            raise RuntimeError(
                f"{self.name}: unexpected {kind} header (missing "
                f"{missing}; upstream format may have changed) — refusing "
                f"to overwrite existing data")
        n = 0
        for row in reader:
            ip = (row.get("ip") or "").strip()
            if not ip:
                continue
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            n += 1
        return n

    # ── 解析(harvest → 基类 rebuild;infra gate / 时间绊线 / 提交回
    #    调全套都在基类 Source.rebuild 里,不覆写)──

    def harvest(self):
        """三份 CSV 逐行扫 → yield ``(ip, Evidence)``,每文件一行一类。

        坏行(IP 列不可解析)跳过并计数;weight / epoch 列坏只降级不丢
        指控(列是装饰,netlas 端口列同律);跑完一条 INFO 摘要(行数 /
        接受 / 拒收,#993 教训:坏行不许让整轮重建崩,证据不灭失 = 计数
        留痕)。"""
        for kind in SECOND_EDGE_MAP:
            p = self._path / f"{kind}.csv"
            if not p.exists():
                continue
            rows = accepted = bad_ip = bad_weight = bad_epoch = 0
            with open(p, "r", encoding="utf-8-sig", newline="") as f:
                for row in csv.DictReader(f):
                    rows += 1
                    ip = (row.get("ip") or "").strip()
                    try:
                        ipaddress.ip_address(ip)
                    except ValueError:
                        bad_ip += 1
                        continue
                    accepted += 1
                    weight_raw = (row.get("weight") or "").strip()
                    reporter_count = (
                        int(weight_raw) if weight_raw.isdigit() else None)
                    if weight_raw and reporter_count is None:
                        bad_weight += 1
                    seen = None
                    epoch_raw = (row.get("last_seen") or "").strip()
                    if epoch_raw:
                        seen = _iso_from_epoch(epoch_raw)
                        if seen is None:
                            bad_epoch += 1
                    yield ip, Evidence(
                        classification_type=normalize(kind, SECOND_EDGE_MAP),
                        verdict=self.verdict,
                        reliability=self.reliability,
                        reporter_count=reporter_count,
                        # #701:声明 single_timestamp_means="last_seen" 的源
                        # 不再双写 first_seen(reportedip 同律);打分侧经
                        # _source_ts_semantics 按 last_seen 计钟,同值同分。
                        last_seen=seen,
                        native_categories=[kind],
                    )
            skipped = bad_ip
            if skipped or bad_weight or bad_epoch:
                logger.info(
                    "%s: %s rows=%d accepted=%d skipped_bad_ip=%d "
                    "kept_bad_weight=%d kept_bad_epoch=%d",
                    self.name, kind, rows, accepted, skipped,
                    bad_weight, bad_epoch)
