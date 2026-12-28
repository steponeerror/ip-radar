"""Shared download retry criteria + cancellable backoff (#497 第一张).

工单 #497:三处下载重试收成一套判据与退避。判据与退避形状逐字沿用
#491 那套(原 ``ipdb._source_base`` 模块级 ``_is_retryable`` /
``_sleep_backoff``,挪到这里共享);消费方三处:

- ``Source.download``(#491 默认下载,``_source_base.py``):循环本体
  留在原处,经旧名别名 ``_is_retryable`` 引到这里;退避自 #2126 起
  直接用公开名 ``sleep_backoff``(别名 ``_sleep_backoff`` 已去),
  tests/source_infra/test_default_download_guarantee.py 的桩点也改打
  ``monkeypatch.setattr("ipdb._source_base.sleep_backoff", …)``。
- ``SourceBase._http_get``(_sources/_base.py):改走
  ``with_retries``,三条行为变化(每次重试记 warning / 4xx 不重试 /
  退避期间可取消)见其 docstring。
- ``otx._fetch``(_sources/otx.py):同上三条;调用点
  ``retries=3 if first else 1`` 的取值不动(事实包 §3:找不到区别
  对待的成文理由,但改行为不在 #497 第一张)。

函数名不带下划线前缀(公开名):#615 私名补丁闸要求新测试只打桩
公开名,共享件按此命名。
"""
import http.client
import logging
import ssl
import time
import urllib.error

from ._download import CancelToken, CancelledError, DownloadTruncated


def is_retryable(exc: Exception) -> bool:
    """网络类失败判据(判据逐字沿用 #491 §2;#497 挪到共享件):连接被
    重置(ConnectionResetError ⊂ ConnectionError)、超时(TimeoutError;
    socket.timeout 在 3.10+ 就是它,连接期超时经 urllib 包成 URLError)、
    HTTP 层残缺(http.client.HTTPException:IncompleteRead、BadStatusLine、
    LineTooLong 的共同基类,比单列 IncompleteRead 稳)、TLS 半途断开
    (ssl.SSLError ⊂ OSError 但不在 ConnectionError/TimeoutError 之下;
    urllib 只把发请求阶段的 OSError 包成 URLError,读响应阶段的原样
    抛出)、urllib 包装(URLError ⊂ OSError)、download_file 截断守卫
    报错(#497:专用异常 DownloadTruncated(⊂ RuntimeError),不再按
    文案前缀判别——空体守卫仍是普通 RuntimeError,类型不同,照旧
    立刻失败不重试)。

    4xx 不重试(确定性服务端答案,#491 评审建议改 2):HTTPError 只有
    ≥500 或 408/429 才值得再试,其余立刻失败。磁盘满这类普通 OSError
    不重试(刻意不放宽成整个 OSError)。取消(CancelledError)在调用
    方先行原样上抛,不进这里。"""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code >= 500 or exc.code in (408, 429)
    if isinstance(exc, (urllib.error.URLError, http.client.HTTPException,
                        ConnectionError, TimeoutError, ssl.SSLError)):
        return True
    return isinstance(exc, DownloadTruncated)


def sleep_backoff(seconds: float, token: CancelToken | None = None) -> None:
    """重试退避。有令牌时在令牌的 Event 上等 ``seconds`` 秒——期间被
    取消立即醒来抛 CancelledError(#497 三条行为变化之③:退避不再
    睡满);没令牌保持 ``time.sleep`` 原样。真身可观测缝:#491 的桩点
    原是 ``ipdb._source_base._sleep_backoff``(别名进口),#2126 去掉别名
    后桩点改打 ``ipdb._source_base.sleep_backoff``;#497 新测试直接
    打桩本公开名。"""
    if token is not None:
        if token.wait(seconds):
            raise CancelledError("cancelled during backoff")
        return
    time.sleep(seconds)


def with_retries(fn, *, what: str, retries: int = 3,
                 token: CancelToken | None = None,
                 log: logging.Logger | None = None):
    """以共享判据与退避跑 ``fn()`` 至多 ``retries`` 次,返回首个成功值。

    - 每次将重试记一条 ``log.warning``(#497:``_http_get`` 原静默重试
      的补课;格式对齐 #491 默认下载的 retrying 行:what、attempt/x、
      退避秒数、异常类名与文本)。
    - 4xx(除 ≥500/408/429)不重试,原异常立刻上抛。
    - ``token`` 非 None 时:开跑前已取消 → CancelledError;退避期间被
      取消 → CancelledError(sleep_backoff 醒来即抛)。
    - 最后一次尝试的失败原样 re-raise,不包装。

    ``fn`` 无参,一次完整尝试(请求 + 读体)。"""
    last: Exception | None = None
    for attempt in range(1, retries + 1):
        if token is not None and token.is_cancelled():
            raise CancelledError(f"cancelled before attempt {attempt}")
        try:
            return fn()
        except CancelledError:
            raise
        except Exception as e:
            last = e
            if attempt == retries or not is_retryable(e):
                raise
            delay = 2 ** attempt
            if log is not None:
                log.warning(
                    "%s: request failed (attempt %d/%d), retrying in "
                    "%ds: %s: %s",
                    what, attempt, retries, delay, type(e).__name__, e)
            sleep_backoff(delay, token)
    # retries < 1 时循环体不执行;与旧 _http_get 的兜底同形状。
    raise RuntimeError(f"unreachable: {last}")  # pragma: no cover
