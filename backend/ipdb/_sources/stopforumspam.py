"""StopForumSpam listed IP feed — per-IP spam evidence (Source subclass).

`listed_ip_365_all.zip` lists every IP active as a forum spammer within the
last 365 days, one record per line as `"ip","total","last_seen"` (total =
report count). Replaces the old toxic_ip_cidr.txt (60 CIDRs, zero extra
fields) — spec 2026-08-19 §4.4 D7 / Q13-A. Download limited to 3/day/IP; stale_days=1 keeps
the daily scheduler under the limit. NOTE: the .txt→.csv rename orphans the
old LMDB on upgrade — load() sweeps it; until the first download lands the
source contributes nothing (self-heals, see _cleanup_legacy_txt).

License: non-commercial use only (downloads-page terms sentence; see
class-body note).

Per-record grading (2026-09-03): last_seen within 90 days → verdict=suspicious
(active spammer); the stale tail keeps informational (commit ffae4caf rationale
— reputation context must not drive accusation). Advisory 0-100 score rides in
Evidence.confidence (native_confidence display slot); fusion confidence stays
the log-odds posterior over reliability + recency decay (last_seen preferred,
falling back to first_seen; #523), untouched.
"""
import csv
import datetime
import errno
import logging
import math
import zipfile

from .._source_base import Source
from ._base import DEFAULT_USER_AGENT
from .._evidence import Evidence
from ._download import download_file, CancelToken, redact_url, atomic_write_bytes

logger = logging.getLogger(__name__)

# ── Per-record grading ──
_ACTIVE_DAYS = 90          # active-spammer window
# 清理遗留件被挡住的预期情形:只读挂载(EROFS)/无权限(EACCES、EPERM)→ info;
# 其余 OSError(盘满、IO 错)→ warning。两种都不算加载失败(#444 评审 P3-8:
# 日志要带 errno、要分得出「只读挂载」和「别的错」)。
_READONLY_ERRNOS = frozenset({errno.EROFS, errno.EACCES, errno.EPERM})
_TS_FMT = "%Y-%m-%d %H:%M:%S"


def _grade(last_seen: str | None, total: int) -> tuple[str, int]:
    """(verdict, score) per record. Verdict: last_seen ≤90d → suspicious, else
    informational (missing/unparseable timestamp = no recency claim).
    Score 0-100: 50% recency (linear decay over the feed's 365-day horizon)
    + 50% report volume (log10, saturates at 1000 reports). Advisory display
    only — fusion posterior stays log-odds."""
    age = None
    if last_seen:
        # 产物随建库时刻变(recency 分随 now() 漂移);逐字节门须冻结时钟
        # 或排除本源(#658 PR3a 发现)
        try:
            age = (datetime.datetime.now()
                   - datetime.datetime.strptime(last_seen, _TS_FMT)).days
        except ValueError:
            pass
    recency = max(0, 100 - age * 100 // 365) if age is not None else 0
    volume = min(100, round(math.log10(max(total, 1)) / 3 * 100))
    verdict = ("suspicious" if age is not None and age <= _ACTIVE_DAYS
               else "informational")
    return verdict, round(0.5 * recency + 0.5 * volume)


class StopForumSpamSource(Source):
    # Hard cap on the decompressed inner file (streamed, never fully trusted):
    # real feed ≈15 MB; cap leaves headroom while stopping zip bombs.
    MAX_INNER_BYTES = 256 * 1024 * 1024
    name = "stopforumspam"
    # #1510 切片 1:下载页条款句 "Your use of this data and supporting software
    # is non-commercial."(https://www.stopforumspam.com/downloads;export-repo
    # PR #12 记录 verified 2026-12-19,记录未钉页面内锚点,逐字锚没核到)
    data_license = "LicenseRef-StopForumSpam-NC"
    attribution = {"name": "StopForumSpam", "url": "https://www.stopforumspam.com"}
    # 上游唯一时间 = 最近一次出现(#523 裁决 Q27):只写 last_seen,
    # 时钟按它算(分数与旧双填同值);不再写 first_seen。
    single_timestamp_means = "last_seen"
    category = "threat"
    url = "https://www.stopforumspam.com/downloads/listed_ip_365_all.zip"
    filename = "stopforumspam.csv"
    fields = ("spam",)
    classification_type = "spam"
    verdict = "informational"   # stale-tail default; harvest() grades per record
    stale_days = 1
    # 0.70→0.60(2026-09-28 拍板,规则内保守档):月轮 eval 首跑 θ=0.001
    # (n=117, k=0 零佐证)+below-market 标记;缓解面=spam 轴 niche
    # (unique 0.48)+informational 裁决,故不一步到 .55。语料 20260928-144045。
    reliability = 0.60
    # 流式 rebuild 声明(2026-10-11 加固批 T4):全量实测 485,960 行
    # bucket>1=0(每 IP 恰一行一证据)→ 流式无损,免 acc dict 常驻
    # (-246MB Python 堆,964MB 生产小机)。对照:threatfox 16.8% 键真
    # 多证据,不可同批声明;若 feed 出现重复行须撤此声明(covered=Auto
    # 按行计会虚增 .cov,见 test_single_evidence_dual_path_equivalence)。
    single_evidence = True
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测
    # #1443:去重率 0.947(键/载荷 496,007/469,611),字典总共只省 3.3MB
    # (先例 #667 dataplane 内联 +29% 仍内联);两臂同输入实测纪元 v4
    # 96,927,744→81,600,512 字节(−15.8%)。
    # 读数:docs/reports/2026-12-19-1443-dedup-roster/readings.md
    intern_payloads = False

    def load(self) -> int:
        self._cleanup_legacy_txt()
        return super().load()

    def _cleanup_legacy_txt(self):
        """One-shot: D7 renamed filename .txt→.csv, so the old raw file and
        its LMDB base (raw + epoch dirs + sidecars) are orphaned forever —
        cleanup_stale only sweeps the current base name.

        遗留件清理是 best-effort(#444):只读挂载/无权限(OSError 族)
        时旧件原地保留,记 info 继续加载——加载失败比遗留件留在盘上严重
        得多;非 OSError(未预期)照旧向外抛。"""
        import shutil
        try:
            (self._data_dir / "stopforumspam.txt").unlink(missing_ok=True)
        except OSError as e:
            self._log_cleanup_skipped("legacy .txt", e)
        for child in self._data_dir.glob("stopforumspam.txt.lmdb*"):
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                try:
                    child.unlink(missing_ok=True)
                except OSError as e:
                    self._log_cleanup_skipped("legacy sidecar", e)

    @staticmethod
    def _log_cleanup_skipped(what: str, e: OSError) -> None:
        readonly = e.errno in _READONLY_ERRNOS
        logger.log(logging.INFO if readonly else logging.WARNING,
                   "stopforumspam %s cleanup skipped (errno=%s: %s; file "
                   "left in place, load continues)%s",
                   what, e.errno, e,
                   "" if readonly else " — not a read-only/permission error")

    def download(self, token: CancelToken | None = None) -> None:
        self._data_dir.mkdir(parents=True, exist_ok=True)
        zip_path = self._data_dir / "stopforumspam.zip"
        try:
            download_file(self.url, zip_path, token=token,
                          headers={"User-Agent": DEFAULT_USER_AGENT})
            data = zip_path.read_bytes()
            if not data.strip():
                raise RuntimeError(f"Empty response from {redact_url(self.url)}")
            if data[:4] == b"PK\x03\x04":
                with zipfile.ZipFile(zip_path) as z:
                    name = next((n for n in z.namelist() if n.endswith(".txt") or n.endswith(".csv")), None)
                    if name is None:
                        raise RuntimeError("no data file inside sfs zip")
                    buf = bytearray()
                    with z.open(name) as inner:   # stream: bomb hits the cap, not RAM
                        while chunk := inner.read(1 << 20):
                            buf += chunk
                            if len(buf) > self.MAX_INNER_BYTES:
                                raise RuntimeError(
                                    f"inner file too large (> {self.MAX_INNER_BYTES} bytes): {name}")
                    data = bytes(buf)
            # #1964:非 zip 坏体(HTML 错误页)此前绕过全部守卫直写;
            # PK 校验之上另加零条目判(两道都要,#1962 同一把尺)。条目
            # 定义照 harvest:csv 行 ≥3 列、首列非空、第二列可 int。
            entries = 0
            for row in csv.reader(
                    data.decode("utf-8", errors="ignore").splitlines()):
                if len(row) < 3 or not row[0].strip():
                    continue
                try:
                    int(row[1].strip().strip('"'))
                except ValueError:
                    continue
                entries += 1
            if not entries:
                raise RuntimeError(
                    f"{self.name}: no entries parsed; likely an error page, "
                    "existing data file kept")
            atomic_write_bytes(self._path, data)
        finally:
            zip_path.unlink(missing_ok=True)

    def harvest(self):
        with open(self._path, "r", encoding="utf-8", errors="ignore") as f:
            for row in csv.reader(f):
                if len(row) < 3 or not row[0].strip():
                    continue
                ip = row[0].strip().strip('"')
                try:
                    total = int(row[1].strip().strip('"'))
                except ValueError:
                    continue
                last_seen = row[2].strip().strip('"') or None
                verdict, score = _grade(last_seen, total)
                yield ip, Evidence(
                    classification_type=self.classification_type,
                    verdict=verdict,
                    confidence=score,
                    reporter_count=total,
                    last_seen=last_seen,   # 单时间源只写 last_seen(#523;时钟按它)
                )
