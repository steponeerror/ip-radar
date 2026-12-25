"""dbip_city download guards (#2015) — validate= hook keeps the old raw file.

Before #2015 the source replaced the file first, then try-opened it and
unlinked on failure — so a corrupt download took the previous raw file down
with it. Now validation runs on the scratch path via download_file's
validate= hook (full streaming decompress: the gzip module verifies CRC32 +
ISIZE; truncation raises EOFError — the old read(64) try-open passes a
valid-gzip-shell-but-truncated file, facts-2015 §5.2) plus a row floor.
"""
import datetime as _dt
import gzip
import unittest.mock

import pytest

from ipdb._sources.dbip_city import DbIpCitySource, _MIN_ROWS

# 合成行:字面内容对校验无关紧要(校验只验 gzip 完整性 + 行数)。
_ROW = b"1.0.0.0,1.0.0.255,OC,US,City,,33.0,1.0\n"
GOOD_GZ = gzip.compress(_ROW * (_MIN_ROWS + 10), compresslevel=1)


def _gz(rows: int) -> bytes:
    return gzip.compress(_ROW * rows, compresslevel=1)


def _truncate_gz(rows: int, keep: int = 4096) -> bytes:
    """合法 gzip 外壳 + 内容截断:头与流中部都合法,尾巴被切。"""
    return _gz(rows)[:keep]


class _Resp:
    def __init__(self, b: bytes):
        self._b, self._done = b, False
        self.headers = {"Content-Length": str(len(b))}

    def read(self, n=-1):
        if self._done:
            return b""
        self._done = True
        return self._b

    def geturl(self):
        return "stub"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture()
def src(tmp_path, monkeypatch):
    """date.today() 钉到 2020-01-15,__init__ 算出的当月/上月 URL 与下面的
    桩 URL 对齐(dbip_city 在 __init__ 里局部 import datetime)。"""
    class _Date(_dt.date):
        @classmethod
        def today(cls):
            return cls(2020, 1, 15)

    # dbip_city 在 __init__ 函数体里 `import datetime` 拿到的是同一个模块
    # 对象,monkeypatch 会恢复——只覆盖本测试创建源实例的那一瞬间。
    monkeypatch.setattr(_dt, "date", _Date)
    return DbIpCitySource(data_dir=tmp_path)


def _urlopen(mapping):
    def fake(req, timeout=120):
        url = req.full_url
        if url.endswith("-2020-01.csv.gz") and "-2020-01.csv.gz" in mapping:
            payload = mapping["-2020-01.csv.gz"]
            if isinstance(payload, Exception):
                raise payload
            return _Resp(payload)
        if url.endswith("-2019-12.csv.gz") and "-2019-12.csv.gz" in mapping:
            payload = mapping["-2019-12.csv.gz"]
            if isinstance(payload, Exception):
                raise payload
            return _Resp(payload)
        raise AssertionError(f"unexpected url {url}")

    return fake


TMP_SUFFIX = ".tmp"


def test_download_rejects_truncated_gzip_keeps_old_file(src):
    old = GOOD_GZ
    src._path.write_bytes(old)
    # 当月与上月都是截断件(两个月都坏 → 任务失败,旧原始件保住,
    # is_stale 下轮重下)。现行 read(64) 试开对同一截断夹具放行
    # (facts-2015 §5.2 实测),全量解压才炸——这正是本守卫存在的理由。
    mapping = {"-2020-01.csv.gz": _truncate_gz(_MIN_ROWS + 10),
               "-2019-12.csv.gz": _truncate_gz(_MIN_ROWS + 10)}
    with unittest.mock.patch(
            "ipdb._sources._download.urllib.request.urlopen",
            _urlopen(mapping)):
        with pytest.raises(RuntimeError, match="corrupt gzip stream"):
            src.download()
    assert src._path.read_bytes() == old
    assert not (src._path.parent / (src._path.name + TMP_SUFFIX)).exists()


def test_download_rejects_row_floor_keeps_old_file(src):
    """行数低于 _MIN_ROWS:完整体(gzip 解压无错)也拒收,旧件保住。"""
    old = GOOD_GZ
    src._path.write_bytes(old)
    # 当月、上月都给行数不足的完整体(回退路同样要过校验)
    with unittest.mock.patch(
            "ipdb._sources._download.urllib.request.urlopen",
            _urlopen({"-2020-01.csv.gz": _gz(100),
                      "-2019-12.csv.gz": _gz(100)})):
        with pytest.raises(RuntimeError, match=r"only 100 rows"):
            src.download()
    assert src._path.read_bytes() == old
    assert not (src._path.parent / (src._path.name + TMP_SUFFIX)).exists()


def test_download_lands_valid_file_replacing_old(src):
    old = _gz(100)
    src._path.write_bytes(old)
    with unittest.mock.patch(
            "ipdb._sources._download.urllib.request.urlopen",
            _urlopen({"-2020-01.csv.gz": GOOD_GZ})):
        src.download()
    assert src._path.read_bytes() == GOOD_GZ
    assert not (src._path.parent / (src._path.name + TMP_SUFFIX)).exists()


def test_download_fallback_prev_month_also_validated(src):
    """当月 URL 404 回退上月:上月件同样要过 validate(两路各自 validate)。"""
    old = _gz(100)
    src._path.write_bytes(old)
    import urllib.error

    err = urllib.error.HTTPError("u", 404, "Not Found", None, None)
    # 上月件行数不足 → 必须被拒
    mapping = {"-2020-01.csv.gz": err, "-2019-12.csv.gz": _gz(100)}
    with unittest.mock.patch(
            "ipdb._sources._download.urllib.request.urlopen",
            _urlopen(mapping)):
        with pytest.raises(RuntimeError, match=r"only 100 rows"):
            src.download()
    assert src._path.read_bytes() == old

    # 上月件完整 → 落盘替换
    mapping = {"-2020-01.csv.gz": err, "-2019-12.csv.gz": GOOD_GZ}
    with unittest.mock.patch(
            "ipdb._sources._download.urllib.request.urlopen",
            _urlopen(mapping)):
        src.download()
    assert src._path.read_bytes() == GOOD_GZ
    assert not (src._path.parent / (src._path.name + TMP_SUFFIX)).exists()


def test_download_fallback_logs_rejection(src, caplog):
    """review-2026 P2-2:当月件被拒、回退上月前要留一行 warning——
    当月件被拒、上月件完好时任务报 done,不记这笔持续拒收就不可见。"""
    import logging
    import urllib.error

    old = _gz(100)
    src._path.write_bytes(old)
    err = urllib.error.HTTPError("u", 404, "Not Found", None, None)
    mapping = {"-2020-01.csv.gz": _gz(100), "-2019-12.csv.gz": GOOD_GZ}
    with unittest.mock.patch(
            "ipdb._sources._download.urllib.request.urlopen",
            _urlopen(mapping)):
        with caplog.at_level(logging.WARNING, logger="ipdb._sources.dbip_city"):
            src.download()
    assert src._path.read_bytes() == GOOD_GZ   # 回退照常落盘(控制流不变)
    warns = [r for r in caplog.records
             if r.levelno == logging.WARNING
             and "current-month download rejected" in r.getMessage()]
    assert len(warns) == 1
    assert "RuntimeError" in warns[0].getMessage()   # 带拒收原因(行数下限)
