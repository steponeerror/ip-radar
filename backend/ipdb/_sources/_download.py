"""Cancel-aware atomic download helper shared by file-backed sources."""
import logging
import os
import re
import threading
import urllib.request
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger(__name__)


def redact_url(url: str) -> str:
    """下载 URL 日志打码(2026-10-08 C 批 Task 1,事故驱动:OTX 与
    IP2PROXY token 各泄过一次——warn_if_redirected 绊线把带 token 的完整
    下载 URL 打进了 docker 日志)。策略:保留 scheme+host+path(feed 腐烂
    排查需要可见落点),query 整体替换为 "?q=REDACTED"——逐参数白名单
    不做(YAGNI):token 可能藏在任意参数名下,全部 query 按敏感处理;
    userinfo(user:pass@)与 fragment 同属凭据面,一并丢弃。"""
    parts = urlsplit(url)
    host = parts.netloc.rsplit("@", 1)[-1]
    redacted = urlunsplit((parts.scheme, host, parts.path, "", ""))
    if parts.query:
        redacted += "?q=REDACTED"
    return redacted


def redact_url_in_text(text: str) -> str:
    r"""文本里出现的每个完整 URL 逐个过 redact_url(#922):双 URL 源 v4
    挂时 last_partial_errors 尾摘在源侧自脱敏——异常串可能带完整下载
    URL,token 可藏在 query;正则与 _tasks.py rebuild-log 尾摘脱敏
    (#916)同款,消费端再过一遍是防御性重复(输出 "…?q=REDACTED"
    已是 redact_url 不动点,幂等)。redact_url 本身只吃裸 URL:嵌在
    句中的 URL 经 urlsplit 解析不出 scheme 会原样漏过,必须先按
    https?://\S+ 切出再逐个打码。"""
    def _one(m: re.Match) -> str:
        # #925 评审 P2-1:解析不了的 URL(畸形 IPv6 括号等)redact_url 会
        # 抛 ValueError;本函数的调用点在源的 except 处理器里,抛出去会
        # 盖掉原始下载异常——整段抹成占位符,不漏也不盖(宁少算)。
        try:
            return redact_url(m.group(0))
        except Exception:  # noqa: BLE001
            return "<url>"
    return re.sub(r"https?://\S+", _one, text)


def _mask_secret(url: str, secret: str | None) -> str:
    """redact_url 之上再打路径段内嵌 secret(票 #159 P0):abuse.ch v2
    认证端点把 Auth-Key 放在 URL 路径段(v2/files/exports/<KEY>/file),
    redact_url 的「path 保留」策略对它失效——入日志/异常串前把 key 替换
    为 ***。secret 缺省 None 时零操作,既有调用面(40+ 源)行为不变。"""
    masked = redact_url(url)
    if secret:
        masked = masked.replace(secret, "***")
    return masked


def warn_if_redirected(url: str, resp, secret: str | None = None) -> None:
    """feed URL 腐烂早期信号绊线(2026-09-05 IntelMQ 审计):urllib 静默跟随
    重定向,落点 URL ≠ 请求 URL = 上游搬家/改路径——在 404 之前就可见。
    (IntelMQ 用版本化迁移函数沉淀这类变更;我们的等价物 = 本绊线 +
    CHANGELOG feed-change 条目约定。)

    secret: URL 路径段内嵌凭据(abuse.ch v2 Auth-Key,票 #159)——警告
    串里 key 替换为 ***;缺省 None 走既有 redact_url 契约。"""
    final = getattr(resp, "geturl", lambda: None)()
    if final and final != url:
        logger.warning("redirected: %s -> %s (feed URL rot early signal)",
                       _mask_secret(url, secret), _mask_secret(final, secret))


class CancelledError(Exception):
    """Raised when a download is cancelled via its CancelToken."""


class DownloadTruncated(RuntimeError):
    """Body shorter than its Content-Length (download_file truncation guard).

    #497:截断从「普通 RuntimeError + 文案前缀判别」改专用异常——文案即
    契约太脆(任何一侧改前缀会静默改变重试行为,事实包 §8 第 4 条)。
    消息前缀 ``truncated download: `` 保持不变:异常串可能被日志/下游
    按前缀检索,类型判别(_retry.is_retryable)与文案解耦,文案不动。"""


class CancelToken:
    """Thread-safe cancellation flag checked between download chunks.

    Also carries an optional ``on_progress`` reporter so ``download_file`` can
    stream byte progress (received, total) to the task runner without each
    source having to thread a callback through its ``download()`` signature —
    every source already passes its ``token`` to ``download_file``.
    """

    def __init__(self):
        self._event = threading.Event()
        self.on_progress: Optional[Callable[[int, int], None]] = None

    def cancel(self) -> None:
        self._event.set()

    def is_cancelled(self) -> bool:
        return self._event.is_set()

    def wait(self, timeout: float) -> bool:
        """Block up to ``timeout`` seconds for cancellation; True if cancelled.

        #497 退避可取消的挂点:threading.Event.wait 的返回值就是「是否
        已置位」——已取消立即返回 True,超时未取消返回 False,退避
        不再睡满整个窗口。"""
        return self._event.wait(timeout)


def download_file(
    url: str,
    dest: Path,
    token: CancelToken | None = None,
    *,
    timeout: float = 30,
    headers: dict | None = None,
    chunk_size: int = 65536,
    secret: str | None = None,
    validate: Callable[[Path], None] | None = None,
) -> None:
    """Stream `url` to `dest` atomically.

    Writes a sibling .tmp file, then os.replace onto `dest` on success — so
    readers only ever see a complete old or new file. Checks `token` between
    chunks; on cancel/failure the .tmp is removed and `dest` is untouched.
    A body shorter than its Content-Length is rejected as truncated, so a
    mid-body disconnect can't masquerade as clean EOF and replace the
    previous good file with a partial one. Only a close-delimited response
    (no Content-Length header and not chunked) can't be truncation-checked
    at all — chunked bodies get IncompleteRead from http.client on early
    EOF — so only that case logs one warning (#491, warn-only) and completes.

    Args:
        timeout: stdlib urllib socket timeout applied to all socket ops
            (connect+read); it cannot be split, and bounds abort latency
            to one read.
        secret: 凭据串(abuse.ch v2 Auth-Key,票 #159)——截断报错串里
            URL 的该串替换为 ***;缺省 None 走既有 redact_url 契约。
        validate: #491 落盘前最后校验口子:os.replace 之前收到 scratch
            路径,抛异常 = 拒绝落盘(scratch 被清、dest 原样保留)。缺省
            None 零操作——B 家族 37 源既有行为一字不变;A 家族默认下载
            用它挂空体守卫(_source_base.Source.download)。
    """
    if token is not None and token.is_cancelled():
        raise CancelledError("cancelled before start")

    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / (dest.name + ".tmp")
    req = urllib.request.Request(url, headers=headers or {})
    on_progress = getattr(token, "on_progress", None) if token is not None else None
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            warn_if_redirected(url, resp, secret=secret)
            cl_header = resp.headers.get("Content-Length")
            total = int(cl_header or 0)
            chunked = (resp.headers.get("Transfer-Encoding") or "").lower() == "chunked"
            if cl_header is None and not chunked:
                # #491:无 Content-Length 且非分块(close-delimited)时截断
                # 守卫形同虚设(total=0 → 下方 `if total and …` 恒跳过),
                # 响应半截不抛异常、静默返回部分字节(事实包 _prep/事实包
                # -25-7.md 实测,Python 3.12.3)。分块响应排除在外:CPython
                # 对分块截断会抛 IncompleteRead(http/client.py read 路径),
                # 这行告警对它是假话且每次刷新都来一遍(评审 2026-11-27
                # 建议改 1;头名不分大小写,email.message 语义;值先 lower
                # 再比)。只告警不拦截(Q-C 裁定 warn-only:拦了会把正常源
                # 打成永久失败);B 家族同吃这一行日志,落盘行为零变化。
                # 地址走 _mask_secret 同款脱敏(与重定向绊线同一形状)。
                logger.warning(
                    "no Content-Length from %s — truncation cannot be detected",
                    _mask_secret(url, secret))
            received = 0
            with open(tmp, "wb") as f:
                while True:
                    if token is not None and token.is_cancelled():
                        raise CancelledError("cancelled mid-stream")
                    chunk = resp.read(chunk_size)
                    if not chunk:
                        break
                    f.write(chunk)
                    received += len(chunk)
                    if on_progress is not None:
                        on_progress(received, total)
            if total and received != total:
                # #497:专用异常 DownloadTruncated(消息前缀不变,文案即
                # 日志检索契约);判别方 _retry.is_retryable 改按类型。
                raise DownloadTruncated(
                    f"truncated download: {_mask_secret(url, secret)} — got {received} of {total} bytes")
            if validate is not None:
                # #491 落盘前最后校验:对 scratch 判,拒绝 = 抛异常 → 外层
                # except 清 scratch、dest 零触碰。放在 final 100% 进度事件
                # 之前——校验拒绝的下载不该报 100%。
                validate(tmp)
            if on_progress is not None and total > 0:
                on_progress(received, total)  # ensure final 100% lands
        os.replace(str(tmp), str(dest))
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def atomic_write_bytes(dest: Path, data: bytes) -> None:
    """Atomically install in-memory `data` at `dest` (single repo entry point).

    Same scratch+replace contract as `download_file`, for the sources that
    build their payload in memory (join/parse/zip-extract/gunzip) instead of
    streaming it: write a sibling .tmp, then os.replace — readers only ever
    see the complete old or new bytes, so a kill/OOM/ENOSPC mid-write can
    never leave a truncated file whose fresh mtime masquerades as new
    evidence (DL-F2). Any exception removes the scratch; `dest` is never
    touched on failure. Text callers encode first (single bytes entry point,
    no per-source variants)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / (dest.name + ".tmp")
    try:
        tmp.write_bytes(data)
        os.replace(str(tmp), str(dest))
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
