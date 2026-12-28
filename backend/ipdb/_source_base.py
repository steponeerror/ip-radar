# backend/ipdb/_source_base.py
"""A-family Source base for complex/bespoke sources(挂源底座 SourceBase,
_sources/_base.py,#248;与 B 家族 IpListSource 共享生命周期底座)。

Hooks (override what you need):
  download()           — default guarded streaming GET to self.url →
                         self._path (#491: honours token, retries network-
                         class failures, truncation guard). Override for
                         state machines (cursor/budget/bg thread), gzip,
                         multi-file, auth headers.
  harvest()            — parse/transform → yields (cidr_str, Evidence) pairs.
                         Returning pairs (not bare Evidence) supports range→CIDR
                         expansion (one input row → many CIDRs).
  normalize(raw)       — optional per-source classification/field mapping.

Shared(底座 SourceBase 提供):LMDB write from harvest (epoch/ptr swap),
mmap query, health (file-mtime staleness), HTTP get with retries + auth
header + atomic tmp→rename write,__init__ 状态槽与 v6 双族 sidecar。
"""
import csv as _csv
import ipaddress as _ipaddress
import logging
from pathlib import Path
from typing import Iterator

from ._evidence import Evidence
# #1865 第③步 A3:validate_content 改吃行序列(FileLines,分块读、
# 增量解码、splitlines 边界切行),下载守卫不再整读原始件进内存。
from ._sources._textlines import FileLines
# #291 三车道收尾共享件:载入期 infra 过滤+排除记账(InfraNoiseGate;
# 覆盖数 v4/v6 分流 covered_counts 为 B/C 预扫描口径,A 车道用 covered=Auto
# 写库循环内统计,不经该件)。namespace pkg:无 __init__ 环,模块级安全。
from ._sources._rebuild_tail import InfraNoiseGate
# 底座(#248):生命周期(__init__/load/query/_query6/health/_http_get/
# download_host)与两家族同款类属性收敛在 _sources/_base.SourceBase;
# 本模块只留 A 家族钩子(download/harvest/normalize)与 harvest 驱动的
# rebuild。import 方向与既有 _lmdb/_download 一致(ipdb 层 → _sources 内部)。
from ._sources._base import SourceBase, DEFAULT_USER_AGENT, error_tail
from ._sources._download import (
    CancelledError, download_file, redact_url)
# #497 第一张:重试判据与退避收口到共享件 _sources/_retry(原 #491 的
# 本模块级 _is_retryable/_sleep_backoff 挪过去共享,连同 _http_get、
# otx._fetch 三处一套判据)。sleep_backoff 用公开名(#2126:#491 的
# 测试桩点 monkeypatch.setattr("ipdb._source_base.sleep_backoff", …)
# 跟着打公开名);_is_retryable 旧名保留做别名(无测试桩挂它)。
from ._sources._retry import is_retryable as _is_retryable
from ._sources._retry import sleep_backoff

logger = logging.getLogger(__name__)

# harvest 车道摘要静音闸(#1671,#1506 T3)实现在 _classification(叶
# 模块):本模块经 _sources/_base → _types → _logodds 依赖 _classification,
# 反向导入会成 import 环(CI backend_toplevel 实发);这里再导出保持
# 既有导入面(测试从 ipdb._source_base 导入)不变。
from ._classification import (  # noqa: F401 — re-export
    _HARVEST_QUIET,
    harvest_quiet,
    quiet_harvest_logs,
)

# 请求级重试帽(#491):网络类失败最多试 3 次,退避 2s/4s。#497 第一张
# 起判据与退避收口在 _sources/_retry(与 _http_get、otx._fetch 一套);
# 本循环本体仍留在这层——#491 的桩点(sleep_backoff,公开名)与日志
# 格式(含源名、脱敏 URL)不变。受益源仍只有走默认下载的 9 个
# (bruteforce/metowolf_iplist/mirage_feed/reportedip/tweetfeed +
# #1281 收口的 maltrail_mass_scanner/voipbl/netapi/netapi_domains);
# 自 #1164 起它们的下载多一道内容守卫(可覆写 validate_content,
# 缺省拒空白体与 HTML 错误页),九个源各覆写了形状校验。
_DOWNLOAD_RETRIES = 3

# 旧名 _sleep_backoff 已去别名(#2126 桩点改打公开名);
# _is_retryable 仍为 _sources._retry 共享件的别名(见文件头 import);#491 的判据 docstring 随真身挪去 _retry.py,
# 截断判别改 DownloadTruncated 类型(#497),字符串前缀判别已删。


def _csv_ip_column_guard(lines: "FileLines", column: str,
                         base_reason: str | None = None) -> str | None:
    """CSV 形状守卫(#1281 追加收口):表头含指定列 + 首条该列可解析为
    IP 即过,不限 IP 版本(reportedip 与 mirage_feed 的守卫改前逐字
    相同,都收双族清单;review-1281-r2 P1-A 所有者裁定 2026-12-18:
    回到不限版本,要收紧另开票带真理由)。理由串沿用 #1164 两源
    覆写的原文(``no <column> column in header`` / ``no record-shaped
    row``)。``base_reason`` 传 ``super().validate_content(lines)`` 的
    结果,非 None 时原样返回——基类的空白体/HTML 错误页文案一字不动。
    ``lines`` 是可重复迭代的行序列(#1865 A3):``DictReader`` 消费一遍,
    super() 再从头读一遍,顺序不变。"""
    if base_reason is not None:
        return base_reason
    reader = _csv.DictReader(lines)
    if reader.fieldnames is None or column not in reader.fieldnames:
        return f"no {column} column in header"
    for row in reader:
        value = (row.get(column) or "").strip()
        if not value:
            continue
        try:
            addr = _ipaddress.ip_address(value)
        except ValueError:
            continue
        return None
    return "no record-shaped row"


def _scan_until_record(rows, pred, reason: str) -> str | None:
    """「扫到首条可解析记录就过」的共享循环骨架(#1281 追加收口;
    bruteforce / metowolf_iplist / tweetfeed 复用,各源只留自己的探针
    谓词与拒收理由串)。"""
    for row in rows:
        if pred(row):
            return None
    return reason


class Source(SourceBase):
    # When True, rebuild() streams one (cidr, [evidence]) per harvest yield
    # straight into rebuild_lmdb instead of accumulating a full acc dict. Safe
    # only for sources whose harvest yields each CIDR at most once (geo/asset
    # lists like ip2proxy/iptoasn); insert_network overwrites idempotently, so
    # a stray duplicate is harmless. Multi-evidence threat sources must leave
    # this False — they rely on acc to group several evidence per CIDR.
    # 仅 A 家族 rebuild 消费(#248 裁决 5),留在 Source 不上底座。
    single_evidence: bool = False

    def download(self, token=None) -> None:
        """Default: guarded streaming GET → self._path. Override for bespoke.

        #491(2026-11-27):streams via ``_sources._download.download_file``
        so ``token`` is now honored — pre-cancel raises before any request,
        mid-stream cancel between chunks, a body shorter than its
        Content-Length is rejected as truncated, redirects trip
        ``warn_if_redirected`` inside, and per-chunk progress lands on
        ``token.on_progress``. The landing contract is unchanged: raw
        bytes, one atomic replace (ADR 0014 splits the *disk* contract,
        not transport guarantees). The empty-body guard keeps its exact
        message but moved pre-replace into ``download_file``'s ``validate``
        hook, so a blank response leaves the previous file byte-identical.

        #1164(2026-12-17):a content guard runs pre-replace via the same
        ``validate`` hook. ``Source.validate_content`` (overridable) returns
        None to accept or a reason string to reject; the default rejects
        blank bodies (message and behavior unchanged from the old
        ``_reject_blank``) and HTML error pages (leading-whitespace-trimmed
        body starting with ``<!doctype html`` or ``<html``, case
        insensitive). A rejection raises RuntimeError without replacing the
        previous file. The nine default-download sources (#1164 五源 +
        #1281 收口的 maltrail_mass_scanner / voipbl / netapi /
        netapi_domains) each override it with a record-shape check
        (defense-in-depth assumption: an upstream failure is assumed to
        answer 200 + an error body; not verified online, ticket #1164).

        Network-class failures (see ``_sources._retry.is_retryable``) retry
        up to ``_DOWNLOAD_RETRIES`` attempts with 2s/4s backoff via the
        shared retry module (#497 merged the formerly separate
        ``_http_get`` loop onto the same criteria/backoff; this loop's
        body and its ``sleep_backoff`` stub seam stay here). Cancellation,
        empty responses and definitive 4xx answers are not retried; after
        the last attempt the original exception propagates unchanged.
        """
        self._data_dir.mkdir(parents=True, exist_ok=True)

        def _reject_bad_content(scratch: Path) -> None:
            # 内容守卫(#491 空体守卫并入,#1164 扩到可覆写校验):
            # download_file 直接原子落 self._path,校验挪进落盘前 validate
            # 口子——拒绝时 scratch 被 download_file 清掉、旧文件字节不动,
            # 无需下载前快照/失败还原。空白体的文案与旧实现一字不差。
            # #1865 第③步 A3:不再整读原始件(read_bytes 曾使 214 MB 的
            # codelake_hashes 守卫段匿名页峰到 1246 MB),改交可重复迭代
            # 的行序列;size 取 stat 不读内容,拒收正文头只读前 8 KiB。
            lines = FileLines(scratch)
            reason = self.validate_content(lines)
            if reason is None:
                return
            # 拒收日志一行带源名、字节数、理由、正文前 80 字符(repr 转义,
            # 错误页里可能混不可打印字节)。RuntimeError 不在重试判据里,
            # 同一次下载只记一行。
            logger.warning(
                "content guard rejected download for %s (%d bytes): %s — "
                "body head: %.80r", self.name, lines.size, reason,
                lines.head(80))
            raise RuntimeError(f"{reason} from {redact_url(self.url)}")

        for attempt in range(1, _DOWNLOAD_RETRIES + 1):
            try:
                download_file(
                    self.url, self._path, token=token, timeout=120,
                    headers={"User-Agent": DEFAULT_USER_AGENT},
                    validate=_reject_bad_content)
                return
            except CancelledError:
                raise          # 取消不重试,原样上抛(#491 §2)
            except Exception as e:
                if attempt == _DOWNLOAD_RETRIES or not _is_retryable(e):
                    raise
                delay = 2 ** attempt
                logger.warning(
                    "download attempt %d/%d failed for %s (%s), retrying in "
                    "%ds: %s: %s",
                    attempt, _DOWNLOAD_RETRIES, self.name, redact_url(self.url),
                    delay, type(e).__name__, e)
                sleep_backoff(delay)

    def validate_content(self, lines: "FileLines") -> str | None:
        """Content guard for the default download (#1164): None = accept,
        str = rejection reason (surfaces as ``f"{reason} from <redacted
        url>"`` — keep the blank-body reason "Empty response" so the old
        message stays byte-identical). The default rejects blank bodies
        (merged from the former inline ``_reject_blank``) and HTML error
        pages (first non-blank line starting with ``<!doctype html`` or
        ``<html``, case-insensitive). Override for a per-source
        record-shape check. Defensive assumption (#1164): an upstream
        failure is assumed to answer 200 + an error body; not verified
        online.

        入参(#1865 第③步 A3):``lines`` 是可重复迭代的行序列
        (``ipdb._sources._textlines.FileLines``,每次迭代从文件头重读、
        分块解码逐行产出,行 == 整读解码后 ``splitlines()`` 的行),
        覆写里不要整读文件;``super().validate_content(lines)`` 会从头
        再读一遍,这是有意的——先/后顺序约定(下第 3 条)不受影响。

        #1281 起的两条规则与顺序约定:
        - 规则 1:走基类默认下载的源,探针只写在 ``validate_content``
          覆写里,不再出现 ``download_file(..., validate=…)`` 调用。
        - 规则 2:保留自管 ``download()`` 的源(多文件编排、md5 对账、
          zip 解包这类基类单文件骨架装不下的),可以给 ``download_file``
          传自己的 ``validate=`` 闭包,但不要覆写 ``validate_content``
          ——自管路径上没有任何代码调它,覆写了是死代码。
        - 顺序两种都可以:想沿用基类空白体/HTML 文案的先调 ``super()``;
          测试钉了源自己理由串的先自判,``super()`` 放最后(HTML 体
          会落在源自己的表头/探针关,而不是基类的 "HTML error page")。"""
        # 逐行找首条非空行(#1865 A3):等价于旧口径的整读 lstrip() 后
        # 取前 1024 字符——lstrip 去掉的全部前导空白含换行,看的正是
        # 第一条非空行的开头;逐行isspace 只判单行,不复制大串。
        for line in lines:
            if not line or line.isspace():
                continue                       # 空行
            head = line.lstrip()[:1024].lower()
            if head.startswith("<!doctype html") or head.startswith("<html"):
                return "HTML error page"
            return None                       # 第一条非空行不是 HTML 就过
        return "Empty response"

    def harvest(self) -> Iterator[tuple[str, Evidence]]:
        """Parse → yield (cidr_str, Evidence). Override in every concrete source."""
        raise NotImplementedError

    def normalize(self, raw: Evidence) -> Evidence:
        """Optional per-source classification/field mapping. Default: passthrough."""
        return raw

    def _harvest_checked(self, gate, bad_ts_both: set, bad_ts_one: set):
        """harvest() 的统一检查包装(#1671 从 rebuild 内闭包提成方法):
        infra 噪声闸 + 脏时间戳分档记账,逐条 yield (cidr, ev)。
        rebuild 与 member_networks() 共用这一个生成器,不抄第二份
        (design-1506 §5.2)。"""
        import ipaddress as _ipa
        from ._logodds import parse_ts
        for cidr, ev in self.harvest():
            if gate.enabled:
                try:
                    net = _ipa.ip_network(str(cidr), strict=False)
                except (ValueError, _ipa.AddressValueError,
                        _ipa.NetmaskValueError):
                    net = None
                if net is not None and gate.blocks(net):
                    continue
            fs, ls = getattr(ev, "first_seen", None), getattr(ev, "last_seen", None)
            fs_bad = bool(fs) and parse_ts(fs) is None
            ls_bad = bool(ls) and parse_ts(ls) is None
            if fs_bad and ls_bad:
                bad_ts_both.add(("first_seen", str(fs)))
                bad_ts_both.add(("last_seen", str(ls)))
            elif fs_bad:
                # 另一个字段能兜住才进「退用」档;缺席/也解析不出 = 衰减已关
                if ls and parse_ts(ls) is not None:
                    bad_ts_one.add(("first_seen", str(fs)))
                else:
                    bad_ts_both.add(("first_seen", str(fs)))
            elif ls_bad:
                if fs and parse_ts(fs) is not None:
                    bad_ts_one.add(("last_seen", str(ls)))
                else:
                    bad_ts_both.add(("last_seen", str(ls)))
            yield cidr, ev

    def member_networks(self) -> Iterator[str]:
        """harvest 车道成员网段流(#1671,#1506 T3,design-1506 §5.2 路 A):
        走 rebuild 同一份 _harvest_checked()(噪声闸之后才算成员),
        按 acc 键口径去重保首现序——acc 车道序列与 rebuild 提交的
        records 键逐条相等;single_evidence 车道只有集合口径(提交序列
        含重复:rir_abuse / rir_org 实发,gate-1671.log 实读)。脏时间戳分档只归 rebuild 报告,
        采样面丢弃不重复记账;gate.flush() 挂生成器 finally(#1670
        CsvSource 同款;静音上下文里 flush 只跳日志行,记账不动)。
        采样调用方(T5)应包 quiet_harvest_logs() 静音摘要。

        缺件契约已统一(#1674 T6 PR-B;所有者 2026-12-21 裁 design-1674
        §6 问题 2 推荐案「抛 OSError」,review-1758 P2-4 收窄为
        FileNotFoundError 子类):缺数据文件本车道抛 FileNotFoundError——
        「文件缺」与「真没成员」采样面必须分得开(镜像缺原始件 ≠ 上游
        发了空文件,meta.json 要能分开写);rebuild 侧自己的 exists()
        缺数据护栏(#1671 门实发:镜像缺 netapi / offensive_agency 数据
        文件,rebuild 返 0)不受影响,消费侧(keysets._source_ips 一处盖
        五处)接住转空并留痕。"""
        gate = InfraNoiseGate(self.name, self.infra_noise_filter)
        if not self._path.exists():
            # review-1758 P2-4:抛 FileNotFoundError(OSError 子类)——
            # 「缺原始件」与「目录源未接解析器(IsADirectoryError)」靠
            # 类型分得开,不靠消息文本;消费侧 pytest.raises(OSError) 仍成立。
            raise FileNotFoundError(
                f"{self.name}: raw data file missing: {self._path}")
            # 缺件契约统一(design §2③;rebuild 车道仍走自己的护栏返 0,
            # 成员口径 =「这次会入库的」只约束 rebuild,不再约束采样面)
        bad_ts_both: set = set()   # 采样面不报告;丢弃即静音
        bad_ts_one: set = set()
        seen: dict = {}
        try:
            for cidr, _ev in self._harvest_checked(gate, bad_ts_both,
                                                   bad_ts_one):
                seen.setdefault(cidr, None)
            yield from seen
        finally:
            gate.flush()

    def rebuild(self, progress=None) -> int:
        """重建 LMDB(唯一入口,经 manager 队列调用)。新 epoch + ptr swap。

        旧 env 不显式 close(各平行副本同此约定):依赖 CPython 引用计数
        在在途读 txn 结束后自然释放 — 查询线程在 reader swap 瞬间正握着旧
        env 时,显式 close 是文档化的段错误路径;而 rebuild 失败时 finally
        里 close 掉的其实是现役 reader(自残)。旧 epoch 目录的磁盘清理由
        rebuild_lmdb 的 prune rmtree 负责(Linux 上 fd 未关亦可删)。"""
        from ._sources._lmdb import Auto, commit_dual_family, raw_signature
        from ._logodds import parse_ts
        if not self._path.exists():
            return 0
        # #675 返工必改 1:签名在读之前预取(经 raw_sig0 当一取),读窗口
        # 纳入守卫。cloud_ranges 走本路且是先物化后提交(先读后提交型);
        # rir_abuse/rir_delegated 是流式(single_evidence),预取只是把
        # 窗口起点从 rebuild_lmdb 入口提前到 harvest 之前,无害。
        raw_sig0 = raw_signature(self._path, self._data_files)
        # 绊线(2026-09-05 IntelMQ 审计;#523 扩到 last_seen + 返工文案
        # 2026-11-28):脏时间戳按字段分档出声——两个字段都不可解析的行
        # 才是「衰减已关」(decay_factor(None)=1.0=最大权重);只有一个
        # 字段脏的行时钟退用另一个,衰减仍在,单独计数。中央检查按
        # distinct 值去重(set 吸收;#658 PR3c 起工厂只调一遍,改前
        # 双遍 harvest 的重复记账同由这里的 set 去重吸收,不双计)。
        bad_ts_both: set[tuple[str, str]] = set()     # 两字段都脏(衰减已关)
        bad_ts_one: set[tuple[str, str]] = set()      # 只有一个字段脏(退用另一个)
        # 载入期 infra 噪声排除(issue #183;harvest 车道,与
        # _sources/_base.py 的 IpListSource/CsvSource 车道平行):排除只挡
        # 投影,数据文件零改写;宁少算 = 仅 curated 单址精确指控,更大
        # CIDR 不排。single_evidence 的重复 append 由 log_exclusions 的
        # set 去重吸收(#658 PR3c 起工厂只调一次,「双遍 harvest」不再
        # 存在,评审二-6 改口径)。
        # 过滤+记账收共享 #291(InfraNoiseGate,三车道同源)。
        gate = InfraNoiseGate(self.name, self.infra_noise_filter)

        if self.single_evidence:
            # factory 零参 callable,每次调用返回新迭代器(rebuild_dual_family
            # 只调一次做一遍分流,#658 PR3c;严禁传裸生成器对象)。harvest
            # 型源的解析次数见 _harvest_checked(InfraNoiseGate 一遍 + lane
            # 一遍,评审三-3 记一笔:将来让 gate 连解析结果一起交出可再省)。
            def factory():
                for cidr, ev in self._harvest_checked(gate, bad_ts_both,
                                                      bad_ts_one):
                    yield cidr, [self.normalize(ev).to_dict()]
        else:
            acc: dict[str, list[dict]] = {}
            for cidr, ev in self._harvest_checked(gate, bad_ts_both,
                                                  bad_ts_one):
                ev = self.normalize(ev)
                d = ev.to_dict()
                bucket = acc.setdefault(cidr, [])
                if d not in bucket:
                    bucket.append(d)
            factory = lambda: iter(acc.items())   # 已物化;统一 callable 形态
        # 覆盖数不再预扫描(省两次全量 harvest):cov=Auto 在写库循环内
        # 统计实际入库记录,ptr 提交后经 setter 落内存(#656 起经
        # commit_dual_family 接线,六态回写收口一处)。
        # 流式 factory 无 __len__:total 用上一轮计数估计(刷新场景极准);
        # 首次重建无历史 → 0,UI --% 不变。
        n4 = commit_dual_family(
            self, factory, cov4=Auto, cov6=Auto,
            progress=progress,
            total_est=self._count + self._count6,
            raw_sig0=raw_sig0)     # #675 返工必改 1:读前预取签名透传(raw/raw_files 由 commit_dual_family 从 owner 取;intern_payloads 由本函数从 owner 读,#658 PR3a)
        gate.flush()
        if bad_ts_both:
            logger.warning(
                "%s: %d distinct row(s) with both first_seen and last_seen unparseable "
                "— time-decay disabled for those rows, e.g. %s",
                self.name, len(bad_ts_both), sorted(bad_ts_both)[:3])
        if bad_ts_one:
            logger.warning(
                "%s: %d distinct row(s) with only one timestamp field unparseable "
                "— decay falls back to the other field, e.g. %s",
                self.name, len(bad_ts_one), sorted(bad_ts_one)[:3])
        return n4
