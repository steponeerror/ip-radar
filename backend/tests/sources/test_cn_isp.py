# backend/test_cn_isp.py
"""cn_isp cross-file priority dedup (具体 ISP overrides '其他') + Source subclass."""
from pathlib import Path

import pytest

from ipdb._sources.cn_isp import ChineseISPSource


def test_cn_isp_is_subclass_of_source():
    from ipdb._source_base import Source
    assert issubclass(ChineseISPSource, Source)


def test_cn_isp_specific_isp_wins_over_other(tmp_path: Path):
    # The same CIDR in both 中国电信 (chinatelecom) and 其他 (othernet) must
    # resolve to the specific ISP — '其他' is overridden, not duplicated.
    isp_dir = tmp_path / "isp"
    isp_dir.mkdir()
    (isp_dir / "chinatelecom.txt").write_text("1.0.0.0/24\n")
    (isp_dir / "othernet.txt").write_text("1.0.0.0/24\n")

    s = ChineseISPSource(data_dir=tmp_path)
    n = s.rebuild()
    assert n == 1, f"expected 1 deduped CIDR, got {n}"

    rec = s.query("1.0.0.5")
    assert "as_name" not in rec          # D6: region/ISP names never pollute org slot
    assert rec["country_code"] == "CN"
    assert rec["is_isp"] is True         # CN network → ISP badge
    assert rec["carrier"] == "中国电信"
    assert rec["ip_range"] == "1.0.0.0/24"

    # rebuild→load roundtrip: fresh instance must serve identical answers
    s._reader.close()   # LMDB 同进程禁止双开同一 epoch 目录
    s._reader6.close()  # v6 族同约定(T6):重建打开的 reader6 也要关
    s2 = ChineseISPSource(data_dir=tmp_path)
    assert s2.load() == 1
    assert s2.query("1.0.0.5") == rec


def test_cn_isp_hk_no_isp_badge(tmp_path: Path):
    isp_dir = tmp_path / "isp"
    isp_dir.mkdir()
    (isp_dir / "hk.txt").write_text("154.203.132.0/24\n")
    s = ChineseISPSource(data_dir=tmp_path)
    s.rebuild()
    rec = s.query("154.203.132.81")
    assert rec["country_code"] == "HK"
    assert rec["is_isp"] is False        # D6: HK/MO/TW hosting IPs are not ISPs
    assert rec["carrier"] == "香港"
    assert "as_name" not in rec


def test_cn_isp_content_mtime_tracks_isp_dir(tmp_path: Path):
    """cn_isp 数据在 isp/ 子目录:_path 必须指向它,scheduler._read_mtime 才能
    种子/测 content_age(2026-10-03 线上误报根因:_path 从不存在 → age=None
    按无文件视为 ∞ → 恒报 stale 且成功刷新也测不到 mtime 变化、永不自愈)。"""
    from ipdb._scheduler import RefreshScheduler

    s = ChineseISPSource(data_dir=tmp_path)
    assert RefreshScheduler._read_mtime(s) is None       # 无任何文件 → None 语义不变

    isp = tmp_path / "isp"
    isp.mkdir()
    (isp / "chinatelecom.txt").write_text("1.0.0.0/24\n")
    old = tmp_path / "isp" / "old.txt"
    old.write_text("x\n")
    import os
    os.utime(old, (1000000, 1000000))   # 旧文件:证明取的是 max 而非目录/首个
    mtime = RefreshScheduler._read_mtime(s)
    assert mtime is not None
    # 期望值 = 声明清单(_data_files)里已存在文件的 max(#509 起调度器
    # 与 _read_mtime 同输入集;exists 过滤与 _freshness.newest_mtime 一致,
    # _ISP_FILES 另 9 个文件本用例没下载)。旧写法按「目录内全部文件」
    # 取 max 靠巧合绿:old.txt 不在清单里、只是恰比 chinatelecom.txt 旧
    # (CI run 38553834119 的 µs 级翻车即因此;钉清单口径后巧合不复存在)
    expected = max(p.stat().st_mtime for p in s._data_files() if p.exists())
    assert mtime == expected


def test_all_isp_files_failed_raises(tmp_path):
    """全部 ISP 文件下载失败必须 raise(防空 rebuild 清库)。"""
    import pytest
    from unittest.mock import patch
    from ipdb._sources.cn_isp import ChineseISPSource
    src = ChineseISPSource(tmp_path)
    with patch("urllib.request.urlopen", side_effect=RuntimeError("net down")):
        with pytest.raises(RuntimeError):
            src.download()


def test_all_isp_files_failed_raises_even_with_old_files(tmp_path):
    """全挂判据 = 本轮失败计数,非文件存在性(SA-F1 语义修正;firehol 同名
    测试同款):旧实现下旧文件还在时全挂会静默不 raise,源停在旧证据且无信号。"""
    import pytest
    from unittest.mock import patch
    from ipdb._sources.cn_isp import ChineseISPSource, _ISP_FILES
    src = ChineseISPSource(tmp_path)
    src._isp_dir.mkdir(parents=True)
    old = src._isp_dir / f"{next(iter(_ISP_FILES))}.txt"
    old.write_text("1.2.3.0/24\n")
    with patch("urllib.request.urlopen", side_effect=RuntimeError("net down")):
        with pytest.raises(RuntimeError):
            src.download()
    assert old.read_text() == "1.2.3.0/24\n"


def test_partial_failure_flags_without_touching_old_file(tmp_path):
    """SA-F1(A1/Task 3):单 feed 空响应/失败 → 旧文件保留 + flag 记名
    (空响应路径与网络失败同语义;bytes 级验证见 test_storage_helpers.py
    同款测试)。

    #497 第二张:传输改走 download_file 后 urlopen 桩必须是流式响应
    (download_file 按 chunk_size 分块读到空,一次性全文 _Resp 会死循环)。"""
    from unittest.mock import patch
    from ipdb._sources.cn_isp import ChineseISPSource, _ISP_FILES
    src = ChineseISPSource(tmp_path)
    src._isp_dir.mkdir(parents=True)
    empty_name = next(iter(_ISP_FILES))
    for name in _ISP_FILES:
        (src._isp_dir / f"{name}.txt").write_text("1.2.3.0/24\n")

    class _StreamResp:
        def __init__(self, b):
            self._b = b
            self._pos = 0
            self.headers = {}
        def read(self, n=-1):
            chunk = self._b[self._pos:] if n < 0 else self._b[self._pos:self._pos + n]
            self._pos += len(chunk)
            return chunk
        def geturl(self): return "https://ispip.clang.cn/x.txt"
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def fake_urlopen(req, timeout=30):
        if empty_name in req.full_url:
            return _StreamResp(b"   \n")     # 空 body(200-OK)
        return _StreamResp(b"5.6.7.0/24\n")

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        src.download()
    assert (src._isp_dir / f"{empty_name}.txt").read_text() == "1.2.3.0/24\n"
    assert src.last_partial_failure == [empty_name]


def test_single_feed_retry_success_not_flagged(tmp_path, monkeypatch):
    """#497 第二张:单 feed 第一次传输失败(可重试判据)、经 with_retries
    重试成功 → 不计入 last_partial_failure(SA-F1 记账只在最终失败;
    变异靶:重试次数改 1 时此用例红)。"""
    from ipdb._sources.cn_isp import ChineseISPSource, _ISP_FILES
    src = ChineseISPSource(tmp_path)
    calls = []

    def _fake(url, dest, token=None, headers=None, **kw):
        calls.append(1)
        if "chinatelecom" in str(url) and len(calls) == 1:
            raise ConnectionResetError("reset")
        from pathlib import Path as _P
        _P(dest).write_bytes(b"5.6.7.0/24\n")

    monkeypatch.setattr("time.sleep", lambda s: None)
    monkeypatch.setattr("ipdb._sources.cn_isp.download_file", _fake)
    src.download()
    # 10 个 feed 各一次 + chinatelecom 重试一次
    assert len(calls) == len(_ISP_FILES) + 1
    assert src.last_partial_failure == []
    assert (src._isp_dir / "chinatelecom.txt").read_text() == "5.6.7.0/24\n"
    assert not (src._isp_dir / "chinatelecom.txt.dl").exists()


def test_single_feed_cancel_during_retry_propagates(tmp_path, monkeypatch):
    """#497 第二张:退避期间取消 → CancelledError 原样上抛,不折进
    failed 记账(折进去 = 吞取消,otx 分页循环同判例)。确定性写法:
    失败桩抛异常前置位令牌,time.sleep 桩成 pytest.fail。"""
    from ipdb._sources._download import CancelToken, CancelledError
    from ipdb._sources.cn_isp import ChineseISPSource
    src = ChineseISPSource(tmp_path)
    token = CancelToken()

    def _fake(url, dest, token=None, headers=None, **kw):
        token.cancel()
        raise ConnectionResetError("reset")

    monkeypatch.setattr(
        "time.sleep", lambda s: pytest.fail("slept through backoff"))
    monkeypatch.setattr("ipdb._sources.cn_isp.download_file", _fake)
    with pytest.raises(CancelledError):
        src.download(token=token)
