"""A 家族默认下载的传输保证(#491,2026-11-27;返工按评审建议改 1-3/6/7)。

钉的行为(``ipdb._source_base.Source.download`` 重写后):
- 内部走 ``_sources._download.download_file``:预取消/流中取消生效、
  Content-Length 截断守卫生效、逐块 ``token.on_progress`` 回调、原子落盘
  (落盘契约不变:原始字节,ADR 0014);
- 网络类失败重试 3 次、退避 2s/4s(经 ``ipdb._source_base.sleep_backoff``
  可观察缝桩掉真 sleep);确定性 4xx 不重试(5xx/408/429 照旧,返工 2);
- 空响应立刻失败不重试,旧文件字节保留(空体守卫挂 download_file 的
  ``validate`` 口子,落盘前拒绝);
- 无 Content-Length 且非分块(close-delimited):一行告警(截断不可判),
  下载照常完成;分块响应不告警(分块截断由 http.client 的 IncompleteRead
  兑底,返工 1)。

全部用例只打 127.0.0.1 一次性 stub 服务器(零外网;事实包探针同法)。
真实源类取 BruteforceSource / TweetFeedSource 两个代表(任务书测试 1),
``url`` 实例属性覆写指向 stub。用例编号对应任务书「测试」一节 1-7,
返工新增用例在文件尾部。
"""
import http.client
import logging
import socket
import ssl
import struct
import threading
import time
import urllib.error

import pytest

from ipdb._source_base import Source, _is_retryable
from ipdb._sources._download import (
    CancelToken, CancelledError, DownloadTruncated)
from ipdb._sources.bruteforce import BruteforceSource
from ipdb._sources.tweetfeed import TweetFeedSource


@pytest.fixture(autouse=True)
def _no_proxy_for_loopback(monkeypatch):
    """返工 6(评审建议 7):本文件是仓里第一组真 127.0.0.1 socket + 真
    urllib 的用例(其余测试都 patch urlopen)。环境有 HTTP_PROXY 而没有
    NO_PROXY=127.0.0.1 时,urllib 会把回环请求发给代理,用例卡到读超时;
   本地门和 CI 都没设代理才一直是绿的——这里把两条大小写形态都钉住。"""
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")


class _FeedServer:
    """一次性 127.0.0.1 stub HTTP 服务器:每个连接回放 ``behavior(conn, n)``
    写的原始字节(n = 第几次请求,1 起),``requests`` 记请求次数。行为函数
    写裸字节,方便构造半截 / RST / 无 Content-Length 的非常规响应。"""

    def __init__(self, behavior):
        self.behavior = behavior
        self.requests = 0
        self._lsock = socket.create_server(("127.0.0.1", 0))
        self.port = self._lsock.getsockname()[1]
        # 轮询 accept(0.2s 超时):Linux 上 close 监听口不唤醒阻塞中的
        # accept,不轮询的话 close() 的 join 每测试白等 5s(实测)。
        self._lsock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        n = 0
        while True:
            try:
                conn, _ = self._lsock.accept()
            except TimeoutError:      # socket.timeout 别名:轮询周期
                continue
            except OSError:
                return                    # 监听口关闭 = 服务器下线
            n += 1
            self.requests = n
            try:
                self._drain(conn)
                self.behavior(conn, n)
            except OSError:
                pass                      # 客户端中途断连(取消/重试)是常态
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    @staticmethod
    def _drain(conn):
        conn.settimeout(5)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf += chunk

    def close(self):
        self._lsock.close()
        self._thread.join(timeout=5)


def _http_ok(body: bytes, content_length: bool = True) -> bytes:
    head = b"HTTP/1.1 200 OK\r\n"
    if content_length:
        head += b"Content-Length: %d\r\n" % len(body)
    return head + b"Connection: close\r\n\r\n" + body


def _http_status(code: int, reason: str) -> bytes:
    """非 2xx 空体响应(urllib 对 4xx/5xx 抛 HTTPError,响应不进 download_file)。"""
    return (b"HTTP/1.1 %d %s\r\nContent-Length: 0\r\n"
            b"Connection: close\r\n\r\n" % (code, reason.encode()))


def _reset(conn):
    """连接级 RST(SO_LINGER 0 秒猛关):客户端读到 ConnectionResetError
    (urllib 连接期包成 URLError,同属可重试判据)。"""
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                    struct.pack("ii", 1, 0))
    conn.close()


def _make_source(cls, tmp_path, port):
    src = cls(data_dir=tmp_path)
    src.url = f"http://127.0.0.1:{port}/feed"
    return src


def test_normal_download_bytes_identical_and_progress(tmp_path):
    """用例 1:两个真实 A 家族类走默认下载,落盘字节与服务器发送逐字节
    相同、scratch 不残留;``token.on_progress`` 被调过(旧实现从不回调)。"""
    # #1164 起两个代表源各有形状守卫,正文按各自口径给(都能认出记录)
    bodies = {
        BruteforceSource: b"# header\n1.2.3.4\n5.6.7.8\n",
        TweetFeedSource: b"2026-12-17 00:00:00,rep,ip,1.2.3.4,phishing\n",
    }
    progress = []
    for cls in (BruteforceSource, TweetFeedSource):
        body = bodies[cls]
        server = _FeedServer(lambda conn, n: conn.sendall(_http_ok(body)))
        try:
            src = _make_source(cls, tmp_path, server.port)
            token = CancelToken()
            token.on_progress = lambda r, t: progress.append((r, t))
            src.download(token=token)
            assert src._path.read_bytes() == body
            assert not (tmp_path / (src.filename + ".tmp")).exists()
        finally:
            server.close()
    assert progress, "on_progress never called"


def test_pre_cancelled_token_no_request_old_file_intact(tmp_path):
    """用例 2:预先取消 → CancelledError 原样上抛,零网络请求,_path 不
    存在(test_download.py 预取消用例的形状搬到 A 家族默认路径)。"""
    server = _FeedServer(lambda conn, n: conn.sendall(_http_ok(b"data")))
    try:
        src = _make_source(BruteforceSource, tmp_path, server.port)
        token = CancelToken()
        token.cancel()
        with pytest.raises(CancelledError):
            src.download(token=token)
        assert not src._path.exists()
        assert server.requests == 0
    finally:
        server.close()


def test_cancel_mid_stream_old_file_untouched(tmp_path):
    """用例 3:发到一半取消 → CancelledError,旧文件字节不变。服务器先
    发半截再停住——客户端阻塞在带长度 read 上,直到 EOF 才收到首块并经
    on_progress 取消(on_progress 里取消 = 确定性,不赌时序)。"""
    old = b"previous-good-evidence"
    release = threading.Event()

    def partial_then_stall(conn, n):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n"
                     + b"x" * 20)
        # 握手:原 sleep(0.5) 是把「半截已发、连接还开着」摆一会儿,给客户端
        # 读到首块并取消留墙钟余量;现在替身停在 release 上——半截不发完,
        # 连接保持开,主线程验完取消行为再放行。取消不发生 = 客户端读到 EOF
        # 才回落,报截断守卫错而非 CancelledError(确定性红)。
        release.wait(10)

    server = _FeedServer(partial_then_stall)
    try:
        src = _make_source(TweetFeedSource, tmp_path, server.port)
        src._path.write_bytes(old)
        token = CancelToken()
        token.on_progress = lambda r, t: token.cancel()
        with pytest.raises(CancelledError):
            src.download(token=token)
        assert src._path.read_bytes() == old
        assert server.requests == 1          # 取消不重试
    finally:
        release.set()
        server.close()


def test_truncated_with_cl_retries_three_times_keeps_old(tmp_path, monkeypatch):
    """用例 4:带 Content-Length 的半截响应三次都半截 → 最终抛截断守卫错
    (download_file 的 read(n) 形态吃短读、由守卫报 DownloadTruncated
    (#497 专用异常,⊂ RuntimeError),非 IncompleteRead);服务器记到
    3 次请求 = 重试确实发生;旧文件字节不变。"""
    monkeypatch.setattr("ipdb._source_base.sleep_backoff", lambda secs: None)
    old = b"previous-good-evidence"

    def half(conn, n):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
                     + b"y" * 40)

    server = _FeedServer(half)
    try:
        src = _make_source(BruteforceSource, tmp_path, server.port)
        src._path.write_bytes(old)
        with pytest.raises(DownloadTruncated, match="truncated download"):
            src.download()
        assert server.requests == 3
        assert src._path.read_bytes() == old
    finally:
        server.close()


def test_reset_retry_succeeds_with_observed_backoff(tmp_path, monkeypatch,
                                                    caplog):
    """用例 5:前两次连接被重置、第三次正常 → 下载成功;退避缝被调两次、
    时长 2s/4s(真 sleep 桩掉,测试不真等);重试日志带源名与原因。"""
    sleeps = []
    monkeypatch.setattr("ipdb._source_base.sleep_backoff", sleeps.append)

    def two_resets_then_ok(conn, n):
        if n <= 2:
            _reset(conn)
        else:
            conn.sendall(_http_ok(
                b"2026-12-17 00:00:00,rep,ip,1.2.3.4,phishing\n"))

    server = _FeedServer(two_resets_then_ok)
    try:
        src = _make_source(TweetFeedSource, tmp_path, server.port)
        with caplog.at_level(logging.WARNING, logger="ipdb._source_base"):
            src.download()
        assert src._path.read_bytes() == (
            b"2026-12-17 00:00:00,rep,ip,1.2.3.4,phishing\n")
        assert sleeps == [2, 4]
        retries = [r for r in caplog.records if "retrying" in r.message]
        assert len(retries) == 2 and "tweetfeed" in retries[0].getMessage()
        # 返工 4:同一行里还有脱敏地址与异常类名字段(格式 "retrying in "
        # "Nds: <类名>: <文本>",至少两处 ": ";类名随断连位置变,不钉具体名)
        assert "127.0.0.1" in retries[0].getMessage()
        assert retries[0].getMessage().count(": ") >= 2
    finally:
        server.close()


def test_empty_response_no_retry_old_file_kept(tmp_path):
    """用例 6:空响应 → Empty response 立刻失败(服务器只收 1 次请求 =
    不重试),旧文件字节保留,scratch 清掉。"""
    server = _FeedServer(
        lambda conn, n: conn.sendall(_http_ok(b"", content_length=False)))
    try:
        src = _make_source(BruteforceSource, tmp_path, server.port)
        old = b"keep-me"
        src._path.write_bytes(old)
        with pytest.raises(RuntimeError, match="Empty response from"):
            src.download()
        assert server.requests == 1
        assert src._path.read_bytes() == old
        assert not (tmp_path / (src.filename + ".tmp")).exists()
    finally:
        server.close()


def test_no_content_length_warns_but_completes(tmp_path, caplog):
    """用例 7:无 Content-Length(close-delimited)完整响应 → 一行告警
    (截断不可判,地址经脱敏带出),下载照常完成、落盘字节正确。"""
    body = (b"2026-12-17 00:00:00,rep,ip,1.2.3.4,phishing\n"
            b"2026-12-17 00:00:01,rep,ip,5.6.7.8,phishing\n")
    server = _FeedServer(
        lambda conn, n: conn.sendall(_http_ok(body, content_length=False)))
    try:
        src = _make_source(TweetFeedSource, tmp_path, server.port)
        with caplog.at_level(logging.WARNING,
                             logger="ipdb._sources._download"):
            src.download()
        assert src._path.read_bytes() == body
        hits = [r for r in caplog.records if "Content-Length" in r.getMessage()]
        assert len(hits) == 1
        assert "truncation cannot be detected" in hits[0].getMessage()
        assert "127.0.0.1" in hits[0].getMessage()
    finally:
        server.close()


# ── 返工(评审 2026-11-27「可直接合并」建议改 1-3 + 顺手建议)───────────

# 解出一条 tweetfeed 形状行(#1164 形状守卫认得,否则落盘被拒)
_CHUNKED_BODY = b"2026-12-17 00:00:00,rep,ip,1.2.3.4,phishing\n"
_CHUNKED_RESPONSE = (b"HTTP/1.1 200 OK\r\n"
                     b"Transfer-Encoding: chunked\r\n"
                     b"Connection: close\r\n\r\n"
                     + b"%x\r\n%s\r\n" % (len(_CHUNKED_BODY), _CHUNKED_BODY)
                     + b"0\r\n\r\n")


def test_chunked_complete_no_content_length_warning(tmp_path, caplog):
    """返工 1:分块传输本来就没有 Content-Length,但 CPython 对分块截断
    会抛 IncompleteRead(http.client read 路径),「无法判断截断」对它是
    假话且每次刷新都来一遍——告警条件排除分块后,完整分块体正常落盘、
    零告警记录。"""
    server = _FeedServer(lambda conn, n: conn.sendall(_CHUNKED_RESPONSE))
    try:
        src = _make_source(TweetFeedSource, tmp_path, server.port)
        with caplog.at_level(logging.WARNING,
                             logger="ipdb._sources._download"):
            src.download()
        assert src._path.read_bytes() == _CHUNKED_BODY
        assert not [r for r in caplog.records
                    if "Content-Length" in r.getMessage()]
    finally:
        server.close()


def test_http_404_not_retried(tmp_path, monkeypatch):
    """返工 2:404 是确定性服务端答案,不重试——一次请求、退避桩零调用、
    旧文件原样、HTTPError 原样上抛。"""
    sleeps = []
    monkeypatch.setattr("ipdb._source_base.sleep_backoff", sleeps.append)
    old = b"previous-good-evidence"

    def not_found(conn, n):
        conn.sendall(_http_status(404, "Not Found"))

    server = _FeedServer(not_found)
    try:
        src = _make_source(BruteforceSource, tmp_path, server.port)
        src._path.write_bytes(old)
        with pytest.raises(urllib.error.HTTPError) as ei:
            src.download()
        assert ei.value.code == 404
        assert server.requests == 1
        assert sleeps == []
        assert src._path.read_bytes() == old
    finally:
        server.close()


def test_http_503_retried_then_success(tmp_path, monkeypatch):
    """返工 2:5xx 照旧重试——503 后回 200 → 成功、两次请求、退避一次
    2 秒。"""
    sleeps = []
    monkeypatch.setattr("ipdb._source_base.sleep_backoff", sleeps.append)
    body = b"2026-12-17 00:00:00,rep,ip,1.2.3.4,phishing\n"

    def service_unavailable_then_ok(conn, n):
        if n == 1:
            conn.sendall(_http_status(503, "Service Unavailable"))
        else:
            conn.sendall(_http_ok(body))

    server = _FeedServer(service_unavailable_then_ok)
    try:
        src = _make_source(TweetFeedSource, tmp_path, server.port)
        src.download()
        assert src._path.read_bytes() == body
        assert server.requests == 2
        assert sleeps == [2]
    finally:
        server.close()


def test_bad_status_line_retried(tmp_path, monkeypatch):
    """返工 3:http.client.HTTPException 家族入判据——桩回非 HTTP 垃圾
    状态行 → BadStatusLine(⊂ HTTPException;原判据只单列 IncompleteRead,
    不认它)重试满 3 次后原样上抛。"""
    monkeypatch.setattr("ipdb._source_base.sleep_backoff", lambda secs: None)

    def garbage(conn, n):
        conn.sendall(b"NOT-HTTP\r\n\r\n")

    server = _FeedServer(garbage)
    try:
        src = _make_source(BruteforceSource, tmp_path, server.port)
        with pytest.raises(http.client.BadStatusLine):
            src.download()
        assert server.requests == 3
    finally:
        server.close()


@pytest.mark.parametrize("exc,expected", [
    # 返工 2:4xx 确定性答案不重试;5xx/408/429 照旧
    (urllib.error.HTTPError("http://x/y", 404, "Not Found", None, None), False),
    (urllib.error.HTTPError("http://x/y", 403, "Forbidden", None, None), False),
    (urllib.error.HTTPError("http://x/y", 500, "Server Error", None, None), True),
    (urllib.error.HTTPError("http://x/y", 503, "Service Unavailable", None, None), True),
    (urllib.error.HTTPError("http://x/y", 408, "Request Timeout", None, None), True),
    (urllib.error.HTTPError("http://x/y", 429, "Too Many Requests", None, None), True),
    # urllib 包装 / 连接级 / 超时
    (urllib.error.URLError(ConnectionResetError("reset")), True),
    (urllib.error.URLError(TimeoutError("timed out")), True),
    (ConnectionResetError("reset"), True),
    (TimeoutError("timed out"), True),
    # 返工 3:HTTPException 基类取代单列 IncompleteRead(更稳)
    (http.client.IncompleteRead(b"xx", 3), True),
    (http.client.BadStatusLine("NOT-HTTP"), True),
    # 返工 3:ssl.SSLError ⊂ OSError 但不在 ConnectionError/TimeoutError 之下
    (ssl.SSLError("WRONG_VERSION_NUMBER"), True),
    # download_file 截断守卫(#497 起专用异常 DownloadTruncated);空体守卫不重试
    (DownloadTruncated("truncated download: http://x/y — got 1 of 2 bytes"), True),
    (RuntimeError("Empty response from http://x/y"), False),
    # 普通异常与磁盘满不重试(刻意不放宽成整个 OSError)
    (ValueError("nope"), False),
    (OSError(28, "No space left on device"), False),
])
def test_retry_predicate_table(exc, expected):
    """返工 3(评审顺手建议):_is_retryable 判据表驱动单测,每种异常
    类型一行,判据不再只被行为用例间接钉住。ssl.SSLError 只能在这里钉:
    端到端构造它需要真 TLS 握手中途失败——纯 HTTP stub 给不出,stdlib
    也造不出证书——这条写明不另钉。"""
    assert _is_retryable(exc) is expected


# ── 内容守卫(#1164):基类可覆写 validate_content,默认拒空白体与 HTML
#    错误页;五个走默认下载的源各覆写一次「形状」校验。防御性假设:上游
#    故障时会回 200 + 错误正文(工单标注未连网核实,守卫按「会」防)。

_HTML_BODY = b"<html><h1>404 Not Found</h1></html>"

# 五源「正常样本」:各按自己 harvest() 的解析口径给一条最小可识别记录。
_SAMPLES = {
    "bruteforce": b"# header\n1.2.3.4\t# 2026-07-22 00:59:47 30 2836349\n",
    "metowolf_iplist": b"1.2.3.0/24\n",
    "mirage_feed": (
        b"ip,asn,as_org,country,first_seen,last_seen,services,tags,cves,"
        b"kev,attack,sensors,networks,hits,confidence\n"
        b"1.2.3.4,64512,acme,US,2026-12-01T00:00:00Z,2026-12-02T00:00:00Z,"
        b",,scanner,,,,,,\n"),
    "reportedip": (
        b"ip,categories,confidence,last_reported\n"
        b"1.2.3.4,bruteforce,80,2026-12-17 00:00:00\n"),
    "tweetfeed": b"2026-12-17 00:00:00,reporter,ip,1.2.3.4,phishing,tweet\n",
}

class _PlainGuardSource(Source):
    """不覆写 validate_content 的最小 Source:钉「基类缺省」两拒一过。"""
    name = "plain_guard_test"
    category = "threat"
    url = "http://127.0.0.1/plain"
    filename = "plain_guard_test.txt"
    fields = ("is_malicious",)

    def harvest(self):
        return iter(())


def test_base_content_guard_rejects_html_error_page(tmp_path):
    """#1164 证红用例:200 + HTML 错误页 → 基类缺省拒收(RuntimeError,
    不重试),旧文件字节保留,scratch 清掉。改动前跑:错误页整页落盘,
    本用例红。"""
    old = b"previous-good-evidence"
    server = _FeedServer(lambda conn, n: conn.sendall(_http_ok(_HTML_BODY)))
    try:
        src = _make_source(_PlainGuardSource, tmp_path, server.port)
        src._path.write_bytes(old)
        with pytest.raises(RuntimeError, match="HTML error page from"):
            src.download()
        assert server.requests == 1
        assert src._path.read_bytes() == old
        assert not (tmp_path / (src.filename + ".tmp")).exists()
    finally:
        server.close()


def test_base_content_guard_rejects_doctype_page(tmp_path):
    """变体:前导空白 + <!DOCTYPE html>(大小写不敏感)同样拒。"""
    server = _FeedServer(lambda conn, n: conn.sendall(
        _http_ok(b"  \n<!DOCTYPE HTML><html></html>")))
    try:
        src = _make_source(_PlainGuardSource, tmp_path, server.port)
        with pytest.raises(RuntimeError, match="HTML error page from"):
            src.download()
        assert not src._path.exists()
    finally:
        server.close()


def test_base_content_guard_accepts_normal_body(tmp_path):
    """正常正文(非空白、非 HTML)照旧落盘——守卫不收紧合法载荷。"""
    body = (b"2026-12-17 00:00:00,rep,ip,1.2.3.4,phishing\n"
            b"2026-12-17 00:00:01,rep,ip,5.6.7.8,phishing\n")
    server = _FeedServer(lambda conn, n: conn.sendall(_http_ok(body)))
    try:
        src = _make_source(_PlainGuardSource, tmp_path, server.port)
        src.download()
        assert src._path.read_bytes() == body
    finally:
        server.close()


@pytest.mark.parametrize("src_name", sorted(_SAMPLES))
def test_content_guard_html_rejected_sample_accepted(tmp_path, src_name,
                                                    monkeypatch):
    """五个走默认下载的源各一条:HTML 错误页被各自形状校验拒收、旧文件
    保留;正常样本通过落盘。源类经注册表取,避免逐家 import 漂移。"""
    from ipdb._registry import sources
    cls = type(next(s for s in sources() if s.name == src_name))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    old = b"previous-good-evidence"

    server = _FeedServer(lambda conn, n: conn.sendall(_http_ok(_HTML_BODY)))
    try:
        src = _make_source(cls, tmp_path, server.port)
        src._path.write_bytes(old)
        with pytest.raises(RuntimeError):
            src.download()
        assert src._path.read_bytes() == old
    finally:
        server.close()

    # 评审 P2-1:非 HTML 的垃圾正文(维护页纯文本)——基类放行,必须由各源自己的
    # 形状校验拒收;删掉覆写末尾的 `return "no record-shaped line"` 这里会红。
    garbage = b"maintenance, please retry\n"
    server = _FeedServer(lambda conn, n: conn.sendall(_http_ok(garbage)))
    try:
        src = _make_source(cls, tmp_path, server.port)
        src._path.write_bytes(old)
        with pytest.raises(RuntimeError):
            src.download()
        assert src._path.read_bytes() == old
    finally:
        server.close()

    body = _SAMPLES[src_name]
    server = _FeedServer(lambda conn, n: conn.sendall(_http_ok(body)))
    try:
        src = _make_source(cls, tmp_path, server.port)
        src.download()
        assert src._path.read_bytes() == body
    finally:
        server.close()


# ── #1865 第③步 A3:样本表复算(F4)与「守卫不再整读」(T5)──────────

import content_guard_samples as _cg

_CG_SOURCE_SPECS = _cg.SOURCE_SPECS


def _sample_source_cls(module_name: str):
    import importlib
    mod = importlib.import_module(f"ipdb._sources.{module_name}")
    return next(obj for obj in vars(mod).values()
                if isinstance(obj, type)
                and obj.__module__ == mod.__name__
                and obj.__name__.endswith("Source"))


# 已裁定的差异格(R1 路 A,2026-12-23 主会话代裁):逐格与旧代码冻结表
# 对过,全部落在 D1 / D2 两类,方向都是「旧拒 → 新收」,零反向。
# D1 = 旧口径只认 \n(StringIO / find("\n") / split("\n")),裸 \r /
# \x1c 分隔符当正文;新口径 splitlines 边界切行。D2 = phishdestroy 缩水
# 守卫量纲字符数 → 字节数。真实镜像原始件(20 个)零命中(任务书附录 A.4)。
_ALLOWED_DIFFS = {
    ("artex_ioc_feed", "mirror_bare_cr#old_absent"): "D1",
    ("artex_ioc_feed", "mirror_bare_cr#old_mirror"): "D1",
    ("artex_ioc_feed", "mirror_fs_sep#old_absent"): "D1",
    ("artex_ioc_feed", "mirror_fs_sep#old_mirror"): "D1",
    ("codelake_hashes", "mirror_bare_cr#old_absent"): "D1",
    ("codelake_hashes", "mirror_bare_cr#old_mirror"): "D1",
    ("netapi_domains", "mirror_bare_cr"): "D1",
    ("phishdestroy", "mirror_bare_cr#old_absent"): "D1",
    ("phishdestroy", "mirror_bare_cr#old_mirror"): "D1",
    ("phishdestroy", "mirror_fs_sep#old_absent"): "D1",
    ("phishdestroy", "mirror_fs_sep#old_mirror"): "D1",
    ("phishdestroy", "shrink_band_nonascii#old_1000b"): "D2",
    ("phishing_database", "mirror_bare_cr"): "D1",
}


import json as _json
import re as _re


def _verdict_matches(exp: str | None, got: str | None,
                     masked: bool = False) -> bool:
    """#1920(代裁甲,P2-3 收窄):期望值不记镜像行数——冻结时被掩的格
    (``_note.masked_digits`` 点名,见 content_guard_samples)数字串已
    写成 ``#`` 落盘,比对时两边数字归一;其余格(构造样本与守卫放行格)
    逐字比对,数字差异是真信号,不再被归一遮掉。判词里的字面 ``#``
    (如 ``'# TOTAL NETBLOCK'``)不触发归一,只有点名格才归一。"""
    if exp is None or got is None:
        return exp == got
    if masked:
        return _re.sub(r"\d+", "#", got) == exp
    return got == exp


# ── #1920 回修 R3(review-r2 P1-1):镜像指纹守卫用例────────────────
# 模块级状态 + 控制器 terminal 钩子在 xdist 下不成立(控制器不导入测试
# 模块),conftest 汇总行已删;可见性改走两样天然成立的通道:
# ① 本用例逐镜像文件一条,指纹变 / 缺席即 skip,skip 原因自带全部信息
#   (哪个源、哪个镜像文件、冻结指纹对现读指纹、重冻命令原文),
#   ``-rs`` 必打印(CI `backend_toplevel` job「Tests — remaining suites
#   whole-dir」步用 ``-rs`` 打印);
# ② 样本表用例剔镜像派生样本时 warnings.warn(xdist 转发进 warnings
#   summary)。缺件不判「变」:缺件 = 本机无镜像,镜像派生样本本就不建。
_CG_NOTE = _json.loads(
    _cg.EXPECTED_JSON.read_text(encoding="utf-8")).get("_note", {})
_FROZEN_MIRROR_FILES = _CG_NOTE.get("mirror_files", {})


@pytest.mark.real_mirror
@pytest.mark.parametrize("filename", sorted(_FROZEN_MIRROR_FILES))
def test_mirror_fingerprint_matches_freeze(filename):
    """逐镜像文件指纹守卫(review-r2 P1-1):现读指纹对冻结指纹。

    缺席 = 本机无镜像(CI):skip,镜像派生样本本就不建,不算「变」。
    变了 = 镜像刷新:skip 且原因写全——哪些源的镜像派生样本被剔、
    冻结/现读指纹、重冻命令原文(样本表用例同时只剔这些源的镜像派生
    样本,构造样本照跑并另发 warnings.warn)。"""
    frozen = _FROZEN_MIRROR_FILES[filename]
    path = _cg.MIRROR_DIR / filename
    if not path.exists():
        pytest.skip(
            f"mirror file {filename} not present on this machine — "
            f"mirror-derived cells not built here (freeze saw {frozen}; "
            f"#1920)")
    current = _cg.file_fingerprint(filename)
    if current == frozen:
        return
    sources = sorted(src for src, spec in _CG_SOURCE_SPECS.items()
                     if spec[1] == filename)
    pytest.skip(
        f"mirror file {filename} changed since freeze: "
        f"frozen={frozen} current={current} — dropping mirror-derived "
        f"samples of {', '.join(sources)} (constructed samples still "
        f"run); re-verify against the current mirror, then re-freeze: "
        f"python3 backend/tests/source_infra/content_guard_samples.py "
        f"--freeze (#1920)")


@pytest.mark.real_mirror
@pytest.mark.parametrize("src_name", sorted(_CG_SOURCE_SPECS))
def test_content_guard_mirror_samples(tmp_path, src_name):
    """F4 镜像半(#2055 拆分):镜像派生样本(mirror* 前缀)的冻结
    期望表逐格比对;打 real_mirror 缺省跳过。剔镜像派生样本时发
    warnings.warn(xdist 转发进 warnings summary);skip 可见性由逐
    镜像文件的 test_mirror_fingerprint_matches_freeze 负责(skip
    原因自带全部信息,-rs/-ra 可见)。"""
    return _content_guard_sample_table_case(
        tmp_path, src_name, mirror_derived_only=True)


@pytest.mark.parametrize("src_name", sorted(_CG_SOURCE_SPECS))
def test_content_guard_constructed_samples(tmp_path, src_name):
    """F4 构造半(#2055 拆分):构造样本(empty / blank / html /
    html_ws / garbage)永远照跑,不读镜像、不打标;CI 无镜像也跑,
    覆盖不丢。"""
    return _content_guard_sample_table_case(
        tmp_path, src_name, mirror_derived_only=False)


def _content_guard_sample_table_case(tmp_path, src_name, *,
                                     mirror_derived_only: bool):
    """样本表逐格比对共用体;mirror_derived_only = True 时只跑 mirror*
    样本(镜像文件指纹变时剔掉,发 warnings.warn),False 时只跑构造
    样本(#2055 拆分的两半)。"""
    import json
    import tempfile
    import warnings
    from pathlib import Path

    from ipdb._sources._textlines import FileLines

    expected = json.loads(_cg.EXPECTED_JSON.read_text(encoding="utf-8"))
    note = expected.get("_note", {})
    frozen_files = note.get("mirror_files", {})
    masked_cells = set(note.get("masked_digits", []))
    # pre-A3 text = 旧代码整文件口径冻结,新旧对拍,13 格已裁差异;
    # FileLines = 当前代码重冻,两边同口径,无已裁差异。
    declared_all = (_ALLOWED_DIFFS if "pre-A3" in note.get(
        "call_signature", "pre-A3 text") else set())
    cls = _sample_source_cls(_CG_SOURCE_SPECS[src_name][0])
    all_names = _cg.sample_names(src_name)
    filename = _CG_SOURCE_SPECS[src_name][1]
    if mirror_derived_only:
        names = [n for n in all_names if n.startswith("mirror")]
    else:
        names = [n for n in all_names if not n.startswith("mirror")]
    # 缺件 ≠ 变了(review-r2 P1-2):缺件 = 本机无镜像,镜像派生样本
    # 本就不建(mirror* 名不出现),指纹检查不触发;只有文件在而指纹
    # 对不上才算「变」,才剔、才 warn。构造半不碰镜像,不做此检查。
    if (mirror_derived_only and filename and filename in frozen_files
            and (_cg.MIRROR_DIR / filename).exists()):
        current_fp = _cg.file_fingerprint(filename)
        if current_fp != frozen_files[filename]:
            dropped = sorted(n for n in names if n.startswith("mirror"))
            names = [n for n in names if not n.startswith("mirror")]
            warnings.warn(
                f"content-guard sample table: mirror file {filename} "
                f"changed since freeze (frozen={frozen_files[filename]} "
                f"current={current_fp}) — dropping {len(dropped)} "
                f"mirror-derived samples of {src_name}, constructed "
                f"samples still run; re-verify against the current "
                f"mirror, then re-freeze: python3 "
                f"backend/tests/source_infra/content_guard_samples.py "
                f"--freeze (#1920)")
    diffs = {}
    for s_name in names:
        body, old = _cg.make_sample(src_name, s_name)
        exp = expected[src_name][s_name]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = cls(root / "d")
            (root / "d").mkdir(exist_ok=True)
            new = root / "new.bin"
            new.write_bytes(body)
            if old is None:
                if src._path.exists():
                    src._path.unlink()
            else:
                src._path.write_bytes(old)
            got = src.validate_content(FileLines(new))

        if not _verdict_matches(exp, got,
                                masked=(f"{src_name}::{s_name}"
                                        in masked_cells)):
            diffs[(src_name, s_name)] = (exp, got)
    unexpected = {k: v for k, v in diffs.items() if k not in declared_all}
    assert not unexpected, f"undeclared guard verdict diffs: {unexpected}"
    declared_here = {k for k in declared_all if k[0] == src_name
                     and k[1] in names}   # 镜像缺件时对应样本不建,CI 同样跳过
    assert {k for k in diffs} == declared_here, (
        f"declared diffs for {src_name} did not reproduce: "
        f"expected {declared_here}, got {set(diffs)}")


# ── #1920 回修 P2-4:新函数单测(指纹确定 / 缺件计入 / None 透传)──────


def test_file_fingerprint_deterministic_and_absent(tmp_path):
    """指纹单测:同目录同内容两次计算结果一致;字节一变指纹就变;缺件
    记 <absent>(镜像目录经参数注入,不读真镜像)。#1920 P2-4"""
    d = tmp_path / "mirror"
    d.mkdir()
    (d / "a.txt").write_bytes(b"hello")
    fp1 = _cg.file_fingerprint("a.txt", str(d))
    assert fp1 == _cg.file_fingerprint("a.txt", str(d))
    assert len(fp1) == 16
    assert fp1 != _cg.file_fingerprint("a.txt", str(tmp_path))  # 缺件 <absent>
    _cg.file_fingerprint.cache_clear()   # 单测内改字节:指纹按调用时字节算,
    (d / "a.txt").write_bytes(b"hellO")  # lru_cache 只按 (文件名, 目录) 记忆
    assert _cg.file_fingerprint("a.txt", str(d)) != fp1


def test_mirror_file_fingerprints_empty_dir_absent_distinct():
    """空目录(模拟 CI 无镜像)下 20 个镜像文件全部 <absent>,且两两之间
    指纹互不相同(文件名参与哈希,不因缺件全同)。"""
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        fps = _cg.mirror_file_fingerprints(td)
    assert len(fps) == 20
    assert len(set(fps.values())) == len(fps)


def test_verdict_matches_none_passthrough_and_masks():
    """_verdict_matches:None 原样透传(None 只等于 None);期望带 # 时
    数字归一、形状变则红;期望不带 # 时逐字比对、数字差异算真信号
    (#1920 P2-3 收窄)。"""
    assert _verdict_matches(None, None)
    assert not _verdict_matches(None, "x")
    assert not _verdict_matches("x", None)
    assert _verdict_matches("declares # indicators", "declares 42 indicators",
                            masked=True)
    assert not _verdict_matches("declares # indicators", "header mismatch",
                                masked=True)
    # 未点名的格逐字比对:字面 # 与数字差异都算真信号(P2-3 收窄)
    assert _verdict_matches("HTML error page", "HTML error page")
    assert not _verdict_matches("keeps 1000 bytes", "keeps 999 bytes")
    assert not _verdict_matches("no '# TOTAL' header, 401 page",
                                "no '# TOTAL' header, 402 page")


def test_sample_table_content_sha256_reproducible():
    """#1920 P2-1:期望表 _note.table_sha256 = 全部源判词(不含 _note)
    canonical JSON 的 sha256,测试侧可复核表未被手改漂移。"""
    import hashlib
    import json
    table = json.loads(_cg.EXPECTED_JSON.read_text(encoding="utf-8"))
    payload = {k: v for k, v in table.items() if k != "_note"}
    assert table["_note"]["table_sha256"] == hashlib.sha256(
        json.dumps(payload, ensure_ascii=False,
                   sort_keys=True).encode("utf-8")).hexdigest()


def test_freeze_aborts_when_mirror_file_absent(tmp_path, monkeypatch,
                                               capsys):
    """#1920 review-r2 P1-2:任一镜像文件缺席时 --freeze 必须响亮失败
    (非 0 退出 + 列出缺件),不许把 <absent> 指纹冻进表。镜像目录用
    公开名 MIRROR_DIR 注入空目录(模拟 CI / 无镜像机器)。"""
    monkeypatch.setattr(_cg, "MIRROR_DIR", tmp_path)
    with pytest.raises(SystemExit) as ei:
        _cg.freeze()
    assert ei.value.code != 0
    err = capsys.readouterr().err
    assert "freeze aborted" in err and "mirror files absent" in err
    # 缺件检查在任何写盘之前,真期望表未被触碰:
    assert _cg.EXPECTED_JSON.exists()   # 原表仍在（本仓提交件）


def test_freeze_aborts_on_cell_count_change(tmp_path, monkeypatch, capsys):
    """#1920 review-r2 P1-2:冻结前后格数变化时 --freeze 必须响亮失败
    (非 0 退出 + 打印前后格数),不落盘。镜像目录造 20 个空件让缺件
    检查通过,sample_names 换成单源单格假样本缝(公开名注入),与现
    有表的格数必不
    相等(格数从提交的期望表现读,不硬编码;公开名注入,不碰私名,
    #557)。格数检查在 validate_once 复算之前(review-r3 P2-4),不等
    时不白跑复算。"""
    d = tmp_path / "mirror"
    d.mkdir()
    for filename in {spec[1] for spec in _cg.SOURCE_SPECS.values()
                     if spec[1]}:
        (d / filename).write_bytes(b"")
    monkeypatch.setattr(_cg, "MIRROR_DIR", d)

    monkeypatch.setattr(
        _cg, "sample_names",
        lambda src: ["empty"] if src == "malwarebazaar" else [])
    with pytest.raises(SystemExit) as ei:
        _cg.freeze()
    assert ei.value.code != 0
    err = capsys.readouterr().err
    frozen = _json.loads(_cg.EXPECTED_JSON.read_text(encoding="utf-8"))
    old_cells = sum(len(v) for k, v in frozen.items() if k != "_note")
    assert "cell count changed" in err and str(old_cells) in err


def test_frozen_mirror_fingerprints_are_real_files(tmp_path):
    """review-r3 P2-6:冻结表里不许有 <absent> 指纹(运行时守卫之外的
    CI 钉子):每个冻结指纹必须不等于同一文件在空镜像目录下的缺件指纹。
    旧版生成器或手改把缺件冻进表时,这条红并直接指名成因。"""
    empty_dir = str(tmp_path)
    for filename, frozen in _FROZEN_MIRROR_FILES.items():
        assert frozen != _cg.file_fingerprint(filename, empty_dir), (
            f"{filename} is frozen with the <absent> fingerprint (#1920)")


def test_content_guard_does_not_whole_read(tmp_path, monkeypatch):
    """T5:守卫段不整读——5 MB 样本上,``Path.read_bytes`` 与
    ``io.StringIO`` 一调用就抛,``validate_content(FileLines(...))``
    仍返回预期结论(证红:改回整读即红;任务书 §5 T5)。"""
    from ipdb._sources._textlines import FileLines

    body = (b"http://example.com/ok\n"
            + b"http://example.com/x\n" * (5 * 1024 * 1024 // 22))
    p = tmp_path / "big.bin"
    p.write_bytes(body)

    import pathlib

    def _boom(self, *a, **k):
        raise AssertionError("validate_content must not read_bytes()")
    monkeypatch.setattr(pathlib.Path, "read_bytes", _boom)

    import io as _io
    real_stringio = _io.StringIO

    def _stringio_boom(*a, **k):
        raise AssertionError("validate_content must not use io.StringIO")
    monkeypatch.setattr(_io, "StringIO", _stringio_boom)

    from ipdb._sources.phishing_database import PhishingDatabaseSource
    from ipdb._sources.codelake_hashes import CodelakeHashesSource

    assert PhishingDatabaseSource(tmp_path).validate_content(
        FileLines(p)) is None
    # codelake_hashes 需要 '# codelake research' 头注 + ≥5 行 sha256
    # 才探针过;探针不过也是合法结论(拒收理由串),这里钉它照常给出
    # 理由而非整读崩溃。
    reason = CodelakeHashesSource(tmp_path).validate_content(FileLines(p))
    assert reason is not None and "codelake research header" in reason
    del real_stringio
