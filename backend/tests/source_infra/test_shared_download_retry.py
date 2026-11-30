"""#497 第一张:共享下载重试件(_sources/_retry)与三个消费方收口后的行为。

判据与退避逐字沿用 #491(判据表已由
tests/source_infra/test_default_download_guarantee.py 的
test_retry_predicate_table 钉住,这里不重复),本文件钉 #497 新增面:

- ``is_retryable``:截断改专用异常 DownloadTruncated(#497),403 这类
  4xx 仍不重试;
- ``with_retries`` / ``sleep_backoff``:每次重试一条 warning、4xx 不重试、
  退避期间可被 CancelToken 取消;
- ``SourceBase._http_get`` 与 ``otx._fetch`` 并进同一套后的三条行为变化
  (静默重试补 warning / 4xx 不再连试满 / 退避可取消),次数与退避
  2s/4s 不变。

打桩纪律(#615 闸):只 patch 公开名(urllib.request.urlopen、
time.sleep、_retry 模块自身公开函数),不给私有名字打补丁。
"""
import logging
import threading
import time
import urllib.error
from pathlib import Path
from unittest.mock import patch

import pytest

from ipdb._sources._base import IpListSource
from ipdb._sources._download import (
    CancelToken, CancelledError, DownloadTruncated)
from ipdb._sources._retry import (
    is_retryable, sleep_backoff, with_retries)
from ipdb._sources.otx import OtxSource
from ipdb._source_base import Source

logger = logging.getLogger("ipdb._sources._retry")


# ── is_retryable:#497 截断专用异常 + 4xx 口径 ─────────────────────────

def test_truncated_dedicated_exception_is_retryable():
    """#497:截断守卫从「RuntimeError + 文案前缀」改 DownloadTruncated
    类型判别;普通 RuntimeError(空体守卫文案)照旧不重试。"""
    assert is_retryable(
        DownloadTruncated("truncated download: http://x/y — got 1 of 2")) is True
    assert is_retryable(RuntimeError("Empty response from http://x/y")) is False


def test_http_403_is_not_retryable():
    """4xx 是确定性服务端答案(#491 判据沿用):403 不重试——旧
    _http_get 会把它连试满 3 次,#497 收口后必须一次即停。"""
    assert is_retryable(
        urllib.error.HTTPError("http://x/y", 403, "Forbidden", None, None)
    ) is False


# ── sleep_backoff:退避可取消 ────────────────────────────────────────

def test_sleep_backoff_without_token_uses_plain_sleep(monkeypatch):
    """无令牌:保持 time.sleep 原样(秒数原样传入)。"""
    slept = []
    monkeypatch.setattr("time.sleep", slept.append)
    sleep_backoff(4)
    assert slept == [4]


def test_sleep_backoff_token_not_cancelled_wakes_after_timeout():
    """令牌未取消:token.wait 超时返回 False → 不抛,正常睡完。"""
    token = CancelToken()
    t0 = time.monotonic()
    sleep_backoff(0.01, token)          # 不抛即过(等待窗刻意极短)
    # 建议改③(评审):下限断言——根本不等待的实现必须红。
    assert time.monotonic() - t0 >= 0.01


def test_sleep_backoff_cancelled_token_raises_immediately():
    """已取消的令牌:Event 已置位 → wait 立即 True → CancelledError,
    不等满退避窗(窗口故意给 30s,若实现睡满测试会挂)。"""
    token = CancelToken()
    token.cancel()
    with pytest.raises(CancelledError):
        sleep_backoff(30, token)


def test_cancel_token_wait_returns_cancellation_state():
    """CancelToken.wait(#497 新增):超时未取消 False,取消后 True。"""
    token = CancelToken()
    assert token.wait(0.01) is False
    threading.Thread(target=token.cancel).start()
    assert token.wait(5) is True


def test_with_retries_cancelled_during_backoff_aborts(monkeypatch):
    """退避期间取消(变化③):第一次失败进退避,退避中令牌置位 →
    CancelledError,不再发起第二次尝试。确定性写法(建议改②,评审):
    失败桩在抛异常前置位令牌,time.sleep 桩成 pytest.fail——不看令牌
    的坏实现立刻红,零时序依赖(原 1s 时序帽废弃)。"""
    token = CancelToken()
    calls = []

    def _always_reset():
        calls.append(1)
        token.cancel()                  # 退避开始前令牌已置位
        raise urllib.error.URLError(ConnectionResetError("reset"))

    monkeypatch.setattr(
        "time.sleep",
        lambda secs: pytest.fail("slept through backoff"))
    with pytest.raises(CancelledError):
        with_retries(_always_reset, what="t", retries=3,
                     token=token, log=logger)
    assert len(calls) == 1              # 退避中断后不再试


def test_with_retries_precancelled_token_never_starts():
    """开跑前已取消:一次请求都不发(download_file 同款语义)。"""
    token = CancelToken()
    token.cancel()
    with pytest.raises(CancelledError):
        with_retries(lambda: pytest.fail("must not run"), what="t",
                     retries=3, token=token, log=logger)


# ── with_retries:次数 / 4xx / 日志 ──────────────────────────────────

def test_with_retries_retries_retryable_three_times(monkeypatch):
    """可重试失败连试 3 次、退避 2s/4s(真 sleep 桩掉)、最后一次原样
    re-raise;每次将重试记一条 warning(格式含 what/attempt/秒数)。"""
    monkeypatch.setattr("time.sleep", lambda s: None)
    calls = []

    def _always_reset():
        calls.append(1)
        raise ConnectionResetError("reset")

    with pytest.raises(ConnectionResetError):
        with_retries(_always_reset, what="unit", retries=3,
                     token=None, log=logger)
    assert len(calls) == 3


def test_with_retries_backoff_sequence_and_warning(monkeypatch, caplog):
    """退避序列 2s/4s;warning 每次重试一条,带 what、attempt/3、
    异常类名(与 #491 默认下载的 retrying 行同形状)。"""
    sleeps = []
    monkeypatch.setattr("time.sleep", sleeps.append)
    attempts = {"n": 0}

    def _two_resets_then_ok():
        attempts["n"] += 1
        if attempts["n"] <= 2:
            raise TimeoutError("timed out")
        return b"ok"

    with caplog.at_level(logging.WARNING, logger="ipdb._sources._retry"):
        assert with_retries(_two_resets_then_ok, what="unit", retries=3,
                            token=None, log=logger) == b"ok"
    assert sleeps == [2, 4]
    warns = [r for r in caplog.records if "retrying" in r.message]
    assert len(warns) == 2
    assert "unit" in warns[0].getMessage()
    assert "attempt 1/3" in warns[0].getMessage()
    assert "TimeoutError" in warns[0].getMessage()


def test_with_retries_4xx_raises_after_single_attempt():
    """4xx(403)不重试:一次尝试即原样上抛——收口前 _http_get 对 403
    也连试满 3 次,#497 起对齐 #491 判据。"""
    calls = []

    def _forbidden():
        calls.append(1)
        raise urllib.error.HTTPError("http://x/y", 403, "Forbidden", None, None)

    with pytest.raises(urllib.error.HTTPError):
        with_retries(_forbidden, what="unit", retries=3,
                     token=None, log=logger)
    assert len(calls) == 1


def test_with_retries_non_network_error_no_retry():
    """普通异常(磁盘满 ValueError 类)不重试,立刻原样上抛。"""
    calls = []

    def _boom():
        calls.append(1)
        raise ValueError("nope")

    with pytest.raises(ValueError):
        with_retries(_boom, what="unit", retries=3, token=None, log=logger)
    assert len(calls) == 1


# ── SourceBase._http_get 并进共享件后的行为 ────────────────────────

def _patch_urlopen_side(effect):
    return patch("urllib.request.urlopen", side_effect=effect)


def test_http_get_404_no_retry_no_retry_log(caplog):
    """真网络形态(冒烟同款,离线桩):404 → 立刻抛,只发一次请求,
    日志里没有 retrying 行(旧版 4xx 连试满 3 次且静默)。"""
    err = urllib.error.HTTPError("http://x/y", 404, "Not Found", None, None)
    calls = []

    def _open(req, timeout=None):
        calls.append(1)
        raise err

    with caplog.at_level(logging.WARNING, logger="ipdb._sources._base"):
        with _patch_urlopen_side(_open):
            with pytest.raises(urllib.error.HTTPError):
                Source._http_get("http://x/y")
    assert len(calls) == 1
    assert not [r for r in caplog.records if "retrying" in r.message]


def test_http_get_503_retries_three_attempts_with_warnings(caplog,
                                                           monkeypatch):
    """5xx 照旧重试满 3 次;每次重试一条 warning(变化①:原静默);
    退避经 time.sleep 桩掉,不真等。"""
    monkeypatch.setattr("time.sleep", lambda s: None)
    attempts = {"n": 0}

    def _open(req, timeout=None):
        attempts["n"] += 1
        if attempts["n"] <= 2:
            raise urllib.error.HTTPError(
                "http://x/y", 503, "Service Unavailable", None, None)

        class _Resp:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self):
                return b"data"
        return _Resp()

    with caplog.at_level(logging.WARNING, logger="ipdb._sources._base"):
        with _patch_urlopen_side(_open):
            assert Source._http_get("http://x/y") == b"data"
    assert attempts["n"] == 3                       # 变异④的靶:次数钉死 3
    warns = [r for r in caplog.records if "retrying" in r.message]
    assert len(warns) == 2
    assert "http://x/y" in warns[0].getMessage()    # what = redact_url(url)
    assert "HTTPError" in warns[0].getMessage()


def test_http_get_precancelled_token_no_request():
    """变化③:令牌已取消 → CancelledError,一次请求都不发。
    urlopen 桩成 pytest.fail(建议改④,评审):预检查一旦回归,坏实现
    不会真联网、真睡满退避窗才红。"""
    token = CancelToken()
    token.cancel()
    with _patch_urlopen_side(lambda req, timeout=None: pytest.fail(
            "precancelled token must not reach urlopen")):
        with pytest.raises(CancelledError):
            Source._http_get("http://x/y", token=token)


def test_http_get_truncation_class_not_broken_by_message_edit():
    """回归锚:#497 后判别走类型不走文案——改消息前缀不再影响重试
    行为(is_retryable 对非截断文案的 DownloadTruncated 仍判 True,
    对带截断文案的普通 RuntimeError 仍判 False)。"""
    assert is_retryable(DownloadTruncated("文案随便改")) is True
    assert is_retryable(RuntimeError("truncated download: 伪装文案")) is False


# ── otx._fetch 并进共享件后的行为 ──────────────────────────────────

def _otx_source(tmp_path):
    src = OtxSource(tmp_path)
    return src


def test_otx_fetch_403_single_attempt(tmp_path):
    """otx._fetch:403 一次即抛(旧版无区分,连试满 retries)。"""
    src = _otx_source(tmp_path)
    calls = []

    def _open(req, timeout=None):
        calls.append(1)
        raise urllib.error.HTTPError("http://x/y", 403, "Forbidden", None, None)

    with _patch_urlopen_side(_open):
        with pytest.raises(urllib.error.HTTPError):
            src._fetch("http://x/y", {}, retries=3)
    assert len(calls) == 1


def test_otx_fetch_retries_per_call_and_warns(tmp_path, monkeypatch, caplog):
    """otx._fetch:重试次数由调用点给(retries=2 → 恰 2 次尝试);每次
    重试一条 warning(旧版 info),what = 源名、无 URL(旧形状保持)。"""
    monkeypatch.setattr("time.sleep", lambda s: None)
    src = _otx_source(tmp_path)
    calls = []

    def _open(req, timeout=None):
        calls.append(1)
        raise urllib.error.URLError(ConnectionResetError("reset"))

    with caplog.at_level(logging.WARNING, logger="ipdb._sources.otx"):
        with _patch_urlopen_side(_open):
            with pytest.raises(urllib.error.URLError):
                src._fetch("http://x/y", {}, retries=2)
    assert len(calls) == 2
    warns = [r for r in caplog.records if "retrying" in r.message]
    assert len(warns) == 1
    assert "otx" in warns[0].getMessage()


def test_otx_fetch_cancel_during_backoff(tmp_path, monkeypatch):
    """otx._fetch:退避期间令牌取消 → CancelledError(变化③;token 由
    download 分页循环透传,调用点 retries 取值不动)。确定性写法
    (建议改②,评审):失败桩抛异常前置位令牌,time.sleep 桩成
    pytest.fail,零时序依赖(原 1s 时序帽废弃)。"""
    src = _otx_source(tmp_path)
    token = CancelToken()
    calls = []

    def _open(req, timeout=None):
        calls.append(1)
        token.cancel()
        raise urllib.error.URLError(ConnectionResetError("reset"))

    monkeypatch.setattr(
        "time.sleep",
        lambda secs: pytest.fail("slept through backoff"))
    with _patch_urlopen_side(_open):
        with pytest.raises(CancelledError):
            src._fetch("http://x/y", {}, retries=3, token=token)
    assert len(calls) == 1              # 退避中断后不再试


def test_otx_download_propagates_cancel_from_fetch(tmp_path, monkeypatch):
    """必须改①(评审):download 分页 try 的 except Exception 不得把
    退避期间的 CancelledError 折成 RuntimeError(否则任务终态 failed、
    进 1h 退避梯、连败 +1,而不是 _task_state 约定的 cancelled)。
    确定性写法:令牌未预取消(预取消会让分页循环头先抛,坏实现下也绿),
    urlopen 桩(公开名,#615 闸)在第一次请求抛可重试异常前置位令牌——
    with_retries 进退避后 sleep_backoff 立刻醒,CancelledError 穿出
    _fetch 进分页 try,断言 download 原样上抛。"""
    monkeypatch.setenv("OTX_API_KEY", "k-test")
    src = _otx_source(tmp_path)
    token = CancelToken()

    def _open(req, timeout=None):
        token.cancel()                  # 退避开始前用户已取消
        raise urllib.error.URLError(ConnectionResetError("reset"))

    with _patch_urlopen_side(_open):
        with pytest.raises(CancelledError):
            src.download(token=token)


# ── IpListSource.download 传输步包 with_retries(#497 第二张)───────
# 29 个 IpListSource 子类共用的 download:原先传输失败一次即抛;#497 起
# 只把 download_file 这一步包进共享重试件(判据/次数/退避/取消全用共
# 享件)。打桩缝沿用 test_base_sources.py 的公开名
# ipdb._sources._download.download_file(download 方法体内 import,#615
# 闸口径:最后一段无下划线,不计私名)。


class _List(IpListSource):
    name = "iplist_retry_probe"
    url = "https://example.com/list.txt"
    filename = "list.txt"
    fields = ("is_malicious",)


def _patch_download_file_seq(monkeypatch, effects):
    """按序消费 effects:Exception 原样抛,bytes 写进 dest(scratch)。
    次数超出 effects 视为坏实现,直接断言失败。返回调用计数列表。"""
    calls = []

    def _fake(url, dest, token=None, headers=None, **kw):
        calls.append(1)
        if len(calls) > len(effects):
            pytest.fail(f"unexpected extra attempt #{len(calls)}")
        eff = effects[len(calls) - 1]
        if isinstance(eff, Exception):
            raise eff
        Path(dest).write_bytes(eff)

    monkeypatch.setattr("ipdb._sources._download.download_file", _fake)
    return calls


def test_iplist_download_retryable_failure_then_success(
        tmp_path, monkeypatch, caplog):
    """①第一次连接类失败、第二次成功 → 最终成功;记一条重试 warning
    (what=源名,不带完整地址);scratch 清掉;传输失败期间旧文件字节
    未动,成功后才被替换。"""
    old = b"1.2.3.0/24\n"
    (tmp_path / "list.txt").write_bytes(old)
    src = _List(data_dir=tmp_path)
    seen_old_intact = []

    def _fake(url, dest, token=None, headers=None, **kw):
        n = len(seen_old_intact) + 1
        seen_old_intact.append(1)
        if n == 1:
            # 第一次尝试(传输中)旧文件必须原样——「成功后才替换」。
            assert (tmp_path / "list.txt").read_bytes() == old
            raise ConnectionResetError("reset")
        Path(dest).write_bytes(b"5.6.7.0/24\n")

    monkeypatch.setattr("time.sleep", lambda s: None)
    monkeypatch.setattr("ipdb._sources._download.download_file", _fake)
    with caplog.at_level(logging.WARNING, logger="ipdb._sources._base"):
        src.download()
    assert len(seen_old_intact) == 2
    assert (tmp_path / "list.txt").read_bytes() == b"5.6.7.0/24\n"
    assert not (tmp_path / "list.txt.dl").exists()
    warns = [r for r in caplog.records if "retrying" in r.message]
    assert len(warns) == 1
    assert "iplist_retry_probe" in warns[0].getMessage()
    assert "ConnectionResetError" in warns[0].getMessage()


def test_iplist_download_truncated_retried(tmp_path, monkeypatch):
    """②第一次抛 DownloadTruncated(截断,可重试判据)→ 重试成功。"""
    (tmp_path / "list.txt").write_bytes(b"1.2.3.0/24\n")
    src = _List(data_dir=tmp_path)
    calls = _patch_download_file_seq(monkeypatch, [
        DownloadTruncated(
            "truncated download: https://example.com/list.txt — got 1 of 2 bytes"),
        b"5.6.7.0/24\n",
    ])
    monkeypatch.setattr("time.sleep", lambda s: None)
    src.download()
    assert len(calls) == 2
    assert (tmp_path / "list.txt").read_bytes() == b"5.6.7.0/24\n"


def test_iplist_download_404_no_retry_task_fails(tmp_path, monkeypatch):
    """③404(确定性服务端答案)不重试:一次即抛,任务失败;旧文件
    字节级完好,scratch 清理(finally 契约不变)。"""
    old = b"1.2.3.0/24\n"
    (tmp_path / "list.txt").write_bytes(old)
    src = _List(data_dir=tmp_path)
    calls = _patch_download_file_seq(monkeypatch, [
        urllib.error.HTTPError("http://x/y", 404, "Not Found", None, None),
    ])
    monkeypatch.setattr("time.sleep", lambda s: None)
    with pytest.raises(urllib.error.HTTPError):
        src.download()
    assert len(calls) == 1
    assert (tmp_path / "list.txt").read_bytes() == old
    assert not (tmp_path / "list.txt.dl").exists()


def test_iplist_download_empty_body_still_no_retry(tmp_path, monkeypatch):
    """空体/零条目 RuntimeError 在重试层之外(内容判断不是传输失败,
    任务书第二节第 2 条):一次即抛,行为与收口前一致。"""
    (tmp_path / "list.txt").write_bytes(b"1.2.3.0/24\n")
    src = _List(data_dir=tmp_path)
    calls = _patch_download_file_seq(monkeypatch, [b"   \n"])
    with pytest.raises(RuntimeError, match="Empty response"):
        src.download()
    assert len(calls) == 1


def test_iplist_download_cancel_during_backoff(tmp_path, monkeypatch):
    """④退避期间令牌置位 → CancelledError。确定性写法(与 otx 同款):
    失败桩抛异常前置位令牌,time.sleep 桩成 pytest.fail——不看令牌的
    坏实现睡满 2s 必红,零时序依赖。"""
    src = _List(data_dir=tmp_path)
    token = CancelToken()

    def _fake(url, dest, token=None, headers=None, **kw):
        token.cancel()
        raise ConnectionResetError("reset")

    monkeypatch.setattr(
        "time.sleep", lambda secs: pytest.fail("slept through backoff"))
    monkeypatch.setattr("ipdb._sources._download.download_file", _fake)
    with pytest.raises(CancelledError):
        src.download(token=token)
