"""Second Edge Intel — Source subclass(三文件 gzip CSV 蜜罐源,#1433)。

Second Edge(www.second-edge.com)自营蜜罐 fleet,SIEM 平台每小时再生三份
攻击源清单(工单事实包 §1,2026-12-19 08:07Z 实抓):

- ``threatintel_bruteforce.csv.gz`` — 暴力破解(brute-force)
- ``threatintel_portscan.csv.gz`` — 端口扫描(scanner;实测当轮为空,
  2026-12-19 两个独立再生窗口都为 0 行——空件跳过不装、不断供)
- ``threatintel_webattack.csv.gz`` — 网页攻击(exploit)

每文件一行一类:CSV 无类别列,文件名即类别。归一走本模块 ``SECOND_EDGE_MAP``
(声明面在源模块,#409);原文件名保进 ``native_categories``(三向规则)。

行格式(2026-12-19 08:07Z 抓样,表头逐字)::

    ip,weight,"last_seen"

- ``weight`` → ``extra["weight"]``:上游 intel 页列义逐字 "How active the
  address has been. Higher numbers mean more activity." —— 是活跃度分数,
  不是上报方数;``_types.reporter_count`` 的契约是 intra-source reporters,
  分数冒充人数会把「多少人报」这个字段说谎,所以只进 extra 留痕(列损坏
  只丢分数不丢指控,netlas 端口列同律)。
- ``last_seen``(Unix 秒)→ ISO 串进 ``last_seen``。#701 后声明
  ``single_timestamp_means="last_seen"`` 的源不双写 first_seen:打分侧经
  ``_source_ts_semantics`` 按 last_seen 取时钟,同值同分。epoch 解析失败
  的行指控照收、时间为空——不衰减 = 系数偏大(往多了算,不是宁少算),
  靠基类 rebuild 的时间绊线出声。

**同源回声警示(P1-4)**:Second Edge 会把攻击 IP 自动上报 AbuseIPDB
(intel 页原文注明的运营行为)。同一地址若本源与 abuseipdb 同时列,按现
行计分口径算两个非派生源、corroborated 为真,但 abuseipdb 那一票很可能
就是 Second Edge 自己报上去的——回声不是印证(哲学 3)。读印证增益时这一
对应按非独立处理(实测共现数见 PR 接入关报告);abuseipdb 无 ``derived=True``
声明面,这条关系在 IP 侧没有声明面(doc/NEEDS.md 已记,待所有者裁)。

许可 CC BY 4.0(页面 + ``/data/LICENSE.txt`` 实抓),署名串逐字(本模块
``ATTRIBUTION`` 常量,手册附录源表已带)::

    Threat data from Second Edge (https://www.second-edge.com/intel.html), licensed under CC BY 4.0

公平使用:上游明文 "The files are regenerated every hour. Please download
each file no more than once an hour: addresses that download more often are
banned."(intel 页逐字)。本仓不声明 ``refresh_period_h``(旋钮最小 24h,
调度器校验不收 2h),``_period_of`` 缺省给 12 小时网格槽、失败退避首档
3600 秒,均满足每小时最多一次;``stale_days = 1``(小时级再生,一天未见
新文件才算陈旧,#1169 过期线不适用——未声明周期,不走 2× 抬线,过期线
就是 1 天)。数据新鲜度实事求是:本仓 12 小时
才拉一次,平均陈旧约 6 小时,卖点不是「小时级新鲜」而是「带逐行 last_seen,
衰减时钟准」。
"""
import csv
import gzip
import ipaddress
import logging
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from ._base import DEFAULT_USER_AGENT
from .._source_base import Source, harvest_quiet
from .._evidence import Evidence
from .._classification import normalize

logger = logging.getLogger(__name__)

_DATA_BASE = "https://www.second-edge.com/data"

# CC BY 4.0 署名串(上游 intel 页逐字;手册附录源表同串,scripts/check_copy_sync.py
# second-edge-attribution 组防漂:许可合规文案,漂移该红)。
ATTRIBUTION = "Threat data from Second Edge (https://www.second-edge.com/intel.html), licensed under CC BY 4.0"

# 文件名(去扩展)→ 规范分类。文件名是原生类别值,三向规则保进
# native_categories;三个值 2026-12-19 实抓闭集。
SECOND_EDGE_MAP = {
    "bruteforce": "brute-force",
    "portscan": "scanner",
    "webattack": "exploit",
}

_REQUIRED_COLUMNS = ("ip", "weight", "last_seen")

# raise 判定用的「真数据腿」:portscan 实测常空(两个独立再生窗口都为
# 0 行),空件跳过分支不算失败腿;bruteforce / webattack 是常态有数据的
# 腿,两条全挂 = 上游封禁 / 站挂,必须 raise 让任务级失败行落账。
_REQUIRED_LEGS = ("bruteforce", "webattack")

# webattack 腿残缺下限守卫(#1496 / review-1483-r2 P3,可选不阻塞项):
# 新文件可解析行数低于旧件一成时按失败处理、保留旧件——上游若发一份
# 只有几十行的合法 webattack 文件,不守卫会直接顶掉约 2,865 行的好证据,
# 要等下一次成功拉取(最长约 12 小时)才恢复,期间本源证据大面积消失。
# 与 malicious_ip 的 MIN_UNION_KEYS、rir_abuse 的 _MIN_NET_OBJECTS 同款
# fail-closed 做法:200-OK 残缺载荷按 RuntimeError 拒收 → 旧文件一字节
# 不动、leg 记 last_partial_failure / last_partial_errors(任务面提示)+
# logger.warning(日志出声)。只护 webattack:bruteforce 实测仅百余行,
# 一成线易误伤正常波动。
_WEBATTACK_FLOOR_FRACTION = 0.1


def _iso_from_epoch(raw: str) -> str | None:
    """Unix 秒 → ISO UTC 串;解析不了返回 None(调用方计数)。"""
    try:
        return datetime.fromtimestamp(
            int(raw), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError, OverflowError, OSError):
        return None


class SecondEdgeIntelSource(Source):
    name = "second_edge_intel"
    # #1622 数据许可声明(页面 + /data/LICENSE.txt 实抓 CC BY 4.0(模块头注);署名串逐字)
    data_license = "CC-BY-4.0"
    attribution = {"name": "Second Edge", "url": "https://www.second-edge.com/intel.html",
                      "text": "Threat data from Second Edge (https://www.second-edge.com/intel.html), licensed under CC BY 4.0"}
    category = "threat"
    url = ""  # unused — custom download() handles three gzip CSV endpoints
    url_exempt = True   # #253:url 有意空串(多文件端点走 _DATA_BASE),护栏豁免
    filename = "second_edge_intel"   # directory name(data files live inside)
    fields = ("is_malicious",)
    classification_type = "other"   # default; overridden per-file in harvest
    verdict = "malicious"
    stale_days = 1                  # hourly regen upstream; a day without a
                                    # new file means stale
    # 公平使用:上游明文 ≤1 次/文件/小时(intel 页 verbatim,超频封地址)。
    # 调度侧缺省 12h 网格槽(_due_at)天然满足;refresh_period_h 旋钮
    # 最小值 24h(#1169 校验),小时级源不声明,靠 stale_days 驱动。
    reliability = 0.60              # 下限值:单运营方蜜罐,先例 honeypot_fyi
                                    # 0.60 / netapi 0.60(同款单运营方);fleet
                                    # 规模上游未披露,不该高于 0.60
    authoritative_for = ()
    provenance_tier = "A"           # official first-party feed (S21)
    honeypot_methodology = True     # honeypot fleet (S33; mirage_feed/knock_knock precedent)
    infra_noise_filter = True       # #531 契约:新威胁源缺省开载入期基础设施
                                    # 地址过滤(蜜罐指控单源误报形状同 #347)
    single_timestamp_means = "last_seen"   # #523/#701:上游只有 last_seen 单时间戳;
                                    # 只写 last_seen、不双写 first_seen,打分侧
                                    # 经 _source_ts_semantics 按 last_seen 取时钟

    # portscan 空件取舍(P2-7):从「有行」变「空」时旧 portscan.csv 永远
    # 不清(download 空件分支保留旧件,不走「声明空列表」的 0 字节出清路)。
    # 因为从没见过 portscan 有行,现在不出问题;首次见到有行后再定。
    # portscan 空件不算 download 的失败腿(_REQUIRED_LEGS 只收 bruteforce /
    # webattack),否则常空腿让「全挂才 raise」永不触发。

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
        契约)。raise 条件 = 两条真数据腿(bruteforce / webattack)都失败;
        portscan 实测常空(2026-12-19 两个独立再生窗口都为 0 行,见模块
        docstring 公平使用段),空件走跳过分支,既不算安装成功也不算
        一条失败腿——否则 portscan 常空时「全挂才 raise」永远不会触发,
        上游封地址 / 站挂了只报部分失败、任务级失败行不落(P1-2)。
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
                    # 实测常空(两个独立再生窗口,均 0 行):空件跳过不装、
                    # 旧文件不动,不算失败;「只有表头没数据行」在下面
                    # _validate_rows 出 0 可解析行时同路跳过,不当失败腿
                    logger.info(
                        "%s: %s file has no rows this window — keeping "
                        "previous file (if any), not a failure",
                        self.name, kind)
                    continue
                rows = self._validate_rows(kind, text)
                if kind == "webattack":
                    self._webattack_floor(kind, dest, rows)
                if not rows:
                    if kind == "portscan":
                        # 只有表头(或 0 可解析数据行)的 portscan:同空件
                        # 处置,跳过不装不算失败腿(#1483-r2 评审 P2-4:
                        # 否则 CSV 发布方给空表配一行表头时每轮都部分失败)
                        logger.info(
                            "%s: %s file has header but no data rows this "
                            "window — keeping previous file (if any), not "
                            "a failure", self.name, kind)
                        continue
                    raise RuntimeError(
                        f"{self.name}: empty payload for {kind} — refusing "
                        f"to overwrite existing data")
                atomic_write_bytes(dest, data)
                installed.append(f"{kind}={rows}")
            except CancelledError:
                raise                 # #923:取消不许被 except Exception 吞成一条假失败
            except Exception as e:
                failed.append(kind)
                errors[kind] = error_tail(e)
                logger.warning(
                    f"Failed to download {kind}: {e} — keeping existing file")
            finally:
                scratch.unlink(missing_ok=True)
        self.last_partial_failure = failed
        self.last_partial_errors = errors
        core_failed = [k for k in _REQUIRED_LEGS if k in failed]
        if len(core_failed) == len(_REQUIRED_LEGS):
            # portscan 空件不算一条腿(见 docstring):真数据腿全挂才算全挂
            raise RuntimeError(
                f"all required {self.name} files failed to download: "
                f"{list(_REQUIRED_LEGS)} (failed={failed})")
        if installed:
            logger.info("%s: downloaded (%s)", self.name, ", ".join(installed))

    def _has_rows(self, text: str) -> bool:
        """宽松判行(仅 portscan 空件预判):任一行含非空字段即算有行。"""
        for row in csv.reader(text.splitlines()):
            if any((c or "").strip() for c in row):
                return True
        return False

    def _webattack_floor(self, kind: str, dest: Path, rows: int) -> None:
        """#1496 残缺下限守卫:旧件存在且新件行数 < 旧件一成时抛
        RuntimeError(调用方按失败处置,旧件不动、任务面出声)。旧件
        不存在或读不了 = 无基线,不拦。"""
        if not dest.exists():
            return
        try:
            old = self._count_parseable_ips(
                dest.read_text(encoding="utf-8-sig", errors="replace"))
        except OSError:
            return
        if rows < old * _WEBATTACK_FLOOR_FRACTION:
            raise RuntimeError(
                f"{self.name}: {kind} payload has only {rows} parseable "
                f"rows, below {_WEBATTACK_FLOOR_FRACTION:.0%} of previous "
                f"{old} — likely truncated upstream, refusing to "
                f"overwrite existing data")

    def _count_parseable_ips(self, text: str) -> int:
        """可解析 ip 行数(_validate_rows 的计数半身,守卫复用)。"""
        reader = csv.DictReader(text.splitlines())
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
        return self._count_parseable_ips(text)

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
                    weight = int(weight_raw) if weight_raw.isdigit() else None
                    if weight_raw and weight is None:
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
                        # weight 是上游活跃度分数(见模块 docstring P2-4),
                        # 不是上报方数,不冒充 reporter_count,只进 extra。
                        extra={"weight": weight} if weight is not None else {},
                        # #701:声明 single_timestamp_means="last_seen" 的源
                        # 不再双写 first_seen(reportedip 同律);打分侧经
                        # _source_ts_semantics 按 last_seen 计钟,同值同分。
                        last_seen=seen,
                        native_categories=[kind],
                    )
            skipped = bad_ip
            if skipped or bad_weight or bad_epoch:
                if not harvest_quiet():   # 采样面静音(#1671,design-1506 §7)
                    logger.info(
                        "%s: %s rows=%d accepted=%d skipped_bad_ip=%d "
                        "kept_bad_weight=%d kept_bad_epoch=%d",
                        self.name, kind, rows, accepted, skipped,
                        bad_weight, bad_epoch)
