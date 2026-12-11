# backend/test_source_base.py
import inspect
import os
from pathlib import Path
from ipdb._source_base import Source
from ipdb._evidence import Evidence
from ipdb._sources.bruteforce import BruteforceSource
from ipdb._sources.tweetfeed import TweetFeedSource
from ipdb._sources.urlhaus import URLhausSource


class _Demo(Source):
    name = "demo"; fields = ("is_malicious",); stale_days = 7; reliability = 0.6
    def harvest(self):
        # one range → two CIDRs (proves the (cidr, Evidence) pair return)
        yield "10.0.0.0/24", Evidence(classification_type="blacklist",
                                       verdict="malicious",
                                       extra={"native_type": "blacklist"})
        yield "10.0.1.0/24", Evidence(classification_type="blacklist",
                                       verdict="malicious",
                                       extra={"native_type": "blacklist"})


class _DemoSingle(Source):
    """single_evidence variant — load() must stream instead of building acc."""
    name = "demo_single"; fields = ("is_malicious",); stale_days = 7; reliability = 0.6
    single_evidence = True
    def harvest(self):
        yield "10.0.0.0/24", Evidence(classification_type="blacklist",
                                       verdict="malicious",
                                       extra={"native_type": "blacklist"})
        yield "10.0.1.0/24", Evidence(classification_type="blacklist",
                                       verdict="malicious",
                                       extra={"native_type": "blacklist"})


def test_harvest_pairs_become_mmdb_records(tmp_path: Path):
    s = _Demo(data_dir=tmp_path)
    # pre-create the data file so rebuild() proceeds without download
    (tmp_path / "demo.dat").write_text("placeholder\n")
    s._path = tmp_path / "demo.dat"           # base exposes _path
    n = s.rebuild()
    assert n == 2
    # query() returns list[dict] (MMDB stores multi-evidence lists per CIDR,
    # matching _base.py + test_abuseipdb.py:23 indexing convention)
    assert s.query("10.0.0.5")[0]["classification_type"] == "blacklist"
    assert s.query("10.0.1.5")[0]["classification_type"] == "blacklist"


class _DemoBadFirstSeen(Source):
    """Yield one ISO-clean and one unparseable first_seen."""
    name = "demo_badfs"; fields = ("is_malicious",); stale_days = 7; reliability = 0.6
    def harvest(self):
        yield "10.0.0.0/24", Evidence(classification_type="blacklist",
                                      verdict="malicious", first_seen="2026-09-01T00:00:00")
        yield "10.0.1.0/24", Evidence(classification_type="blacklist",
                                      verdict="malicious", first_seen="31/12/2026 junk")


class _DemoBadLastSeen(Source):
    """#523:脏 last_seen 同样要出声——时钟改「最近见到」后,
    last_seen 也是时钟;first_seen 可解析时属「退用另一字段」档。"""
    name = "demo_badls"; fields = ("is_malicious",); stale_days = 7; reliability = 0.6
    def harvest(self):
        yield "10.0.2.0/24", Evidence(classification_type="blacklist",
                                      verdict="malicious", first_seen="2026-09-01T00:00:00",
                                      last_seen="not/a/date")


class _DemoBadBoth(Source):
    """两个字段都脏 = 衰减已关,单独计数(返工评审 3 文案分档)。"""
    name = "demo_badboth"; fields = ("is_malicious",); stale_days = 7; reliability = 0.6
    def harvest(self):
        yield "10.0.3.0/24", Evidence(classification_type="blacklist",
                                      verdict="malicious",
                                      first_seen="31/12/2026 junk",
                                      last_seen="also/not/a/date")


def test_rebuild_warns_on_unparseable_timestamps(tmp_path: Path, caplog):
    """绊线(2026-05-09 IntelMQ 审计;#523 扩到 last_seen):两个字段都
    不可解析的行衰减已关(decay_factor(None)=1.0=最大权重),单独出声。
    rebuild 中央检查按 distinct 值去重告警——一处代码覆盖全部源,单/双遍
    harvest(factory 双调用)不双计。"""
    import logging as _logging
    s = _DemoBadFirstSeen(data_dir=tmp_path)
    s._path = tmp_path / "demo.dat"
    (tmp_path / "demo.dat").write_text("x\n")
    with caplog.at_level(_logging.WARNING, logger="ipdb._source_base"):
        assert s.rebuild() == 2
    bad = [r for r in caplog.records if "both first_seen and last_seen unparseable" in r.message]
    assert len(bad) == 1 and "31/12/2026 junk" in bad[0].getMessage()
    # 只有 first_seen 脏(另一字段缺席 = 兜不住)也归衰减已关档,不进「退用」档
    assert not [r for r in caplog.records if "only one timestamp field" in r.message]


def test_rebuild_warns_one_field_dirty_falls_back(tmp_path: Path, caplog):
    """返工评审 3:last_seen 脏但 first_seen 可解析 → 衰减仍在(退用另一
    字段),单独计数、不冒充「衰减已关」。"""
    import logging as _logging
    s = _DemoBadLastSeen(data_dir=tmp_path)
    s._path = tmp_path / "demo.dat"
    (tmp_path / "demo.dat").write_text("x\n")
    with caplog.at_level(_logging.WARNING, logger="ipdb._source_base"):
        assert s.rebuild() == 1
    one = [r for r in caplog.records if "only one timestamp field unparseable" in r.message]
    assert len(one) == 1 and "not/a/date" in one[0].getMessage()
    assert "('last_seen', 'not/a/date')" in one[0].getMessage()
    assert not [r for r in caplog.records if "both first_seen and last_seen unparseable" in r.message]


def test_rebuild_warns_both_fields_dirty_disabled(tmp_path: Path, caplog):
    """返工评审 3:两个字段都脏 → 衰减已关档;文案含「disabled」。"""
    import logging as _logging
    s = _DemoBadBoth(data_dir=tmp_path)
    s._path = tmp_path / "demo.dat"
    (tmp_path / "demo.dat").write_text("x\n")
    with caplog.at_level(_logging.WARNING, logger="ipdb._source_base"):
        assert s.rebuild() == 1
    both = [r for r in caplog.records if "both first_seen and last_seen unparseable" in r.message]
    assert len(both) == 1 and "disabled" in both[0].getMessage()
    assert not [r for r in caplog.records if "only one timestamp field" in r.message]


def test_http_get_and_default_download_warn_on_redirect(tmp_path: Path, caplog):
    """绊线(2026-09-05):_http_get 与默认 download() 两处直连 urlopen 的
    共享路径,重定向(geturl()!=请求 URL)→ warn,URL 腐烂早期可见。"""
    import logging as _logging
    from unittest.mock import patch

    class _Resp:
        def __init__(self, final_url):
            self.final_url = final_url
            # #491 起默认 download 内部走 download_file(流式):fake 需
            # headers.get("Content-Length") 与带量 read(n);末次读空号
            # 结束流。_http_get 那条路不用这些,共用同一个 fake 无妨。
            self.headers = {}
            self._pending = True
        def geturl(self):
            return self.final_url
        def read(self, n=-1):
            if self._pending:
                self._pending = False
                return b"data"
            return b""
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    with caplog.at_level(_logging.WARNING, logger="ipdb._source_base"):
        with patch("urllib.request.urlopen", return_value=_Resp("http://moved.example/n")):
            assert Source._http_get("http://x/y") == b"data"
        s = _Demo(data_dir=tmp_path)
        s.url = "http://x/y"
        s._path = tmp_path / "dl.bin"            # _Demo 无 filename,手动指落盘
        with patch("urllib.request.urlopen", return_value=_Resp("http://moved.example/n")):
            s.download()                       # 默认 GET 路径
    hits = [r for r in caplog.records if "redirected" in r.message]
    assert len(hits) == 2                      # _http_get + 默认 download 各一


def test_http_get_redirect_log_has_no_token(caplog):
    """事故驱动(2026-10-08 C 批 Task 1):OTX/IP2PROXY token 各泄过一次
    ——绊线曾把带 token 的完整下载 URL 打进 docker 日志。_http_get 是
    otx_subscribed/dataplane/cloud_ranges 等带 query 源的共用直连路径:
    warn 消息零 token 子串、host/path 保留、query 打 "?q=REDACTED"。"""
    import logging as _logging
    from unittest.mock import patch

    class _Resp:
        def __init__(self, final_url):
            self.final_url = final_url
        def geturl(self):
            return self.final_url
        def read(self):
            return b"data"
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    with caplog.at_level(_logging.WARNING, logger="ipdb._source_base"):
        with patch("urllib.request.urlopen",
                   return_value=_Resp("https://moved.example/new?token=SEKRIT2")):
            Source._http_get(
                "https://otx.alienvault.com/api/v1/pulses/subscribed"
                "?limit=1&page=7&modified_since=2026-10-01")
    hits = [r for r in caplog.records if "redirected" in r.message]
    assert len(hits) == 1
    msg = hits[0].getMessage()
    assert "SEKRIT2" not in msg and "modified_since=2026-10-01" not in msg
    assert "otx.alienvault.com/api/v1/pulses/subscribed" in msg
    assert "moved.example/new" in msg
    assert "?q=REDACTED" in msg


def test_health_uses_file_mtime(tmp_path: Path):
    s = _Demo(data_dir=tmp_path)
    s._path = tmp_path / "demo.dat"
    (tmp_path / "demo.dat").write_text("x\n")
    s.rebuild()                                # populate _reader so loaded=True
    h = s.health()
    assert h.loaded and not h.is_stale        # just-written file is fresh


def test_base_download_accepts_token():
    """UpdateManager._run_task calls source.download(token=task.token): every
    download signature must accept the keyword. Since #491 the default
    Source.download honours it (pre/mid-stream cancel + per-chunk progress);
    bruteforce and tweetfeed ride that default path, while bespoke sources
    like urlhaus (own download in urlhaus.py) keep their own handling — none
    may crash with `Source.download() got an unexpected keyword argument
    'token'`."""
    assert "token" in inspect.signature(Source.download).parameters
    for cls in (BruteforceSource, TweetFeedSource, URLhausSource):
        assert "token" in inspect.signature(cls.download).parameters, (
            f"{cls.__name__}.download must accept token")


class _LmdbMulti(Source):
    """LMDB 生命周期 multi-evidence 形态(single_evidence=False,acc 聚合)。
    rows 是类属性,测试就地改写以驱动 rebuild 新值。"""
    name = "t_lmdb_multi"; filename = "t_lmdb_multi.txt"; fields = ("is_malicious",)
    rows: list = []

    def harvest(self):
        for cidr, ev in self.rows:
            yield cidr, ev


class _LmdbSingle(_LmdbMulti):
    """single_evidence=True 形态:rebuild 流式直写,无 acc。"""
    name = "t_lmdb_single"; filename = "t_lmdb_single.txt"
    single_evidence = True


def _ev(v: str) -> Evidence:
    return Evidence(classification_type="blacklist", verdict=v)


def test_lmdb_lifecycle_build_load_query_rebuild(tmp_path: Path):
    """build → load(新实例,不 harvest) → query → rebuild(新值) → query 新值
    → sidecar 计数。两种 single_evidence 形态共用同一断言(query 均返回 list[dict])。"""
    for cls in (_LmdbMulti, _LmdbSingle):
        raw = tmp_path / cls.filename
        raw.write_text("placeholder\n")
        base = tmp_path / f"{cls.filename}.lmdb"
        cls.rows = [("10.0.0.0/24", _ev("old"))]

        s1 = cls(data_dir=tmp_path)
        assert s1.rebuild() == 1
        assert s1.query("10.0.0.5")[0]["verdict"] == "old"
        assert s1.query("9.9.9.9") == {}
        # sidecar 计数:count=1,cov=2^8
        assert (tmp_path / f"{cls.filename}.lmdb.count").read_text().strip() == "1"
        assert (tmp_path / f"{cls.filename}.lmdb.cov").read_text().strip() == "256"

        # load:全新实例,纯 mmap,绝不触发 harvest
        # (先关 s1 的 env:LMDB 同进程禁止双开同一 epoch 目录;
        #  v6 双族后源持有两个 env 句柄,重开前两族都要关)
        s1._reader.close(); s1._reader6.close()
        cls.rows = []          # harvest 若被调用将产出空 → count 会撒谎
        s2 = cls(data_dir=tmp_path)
        assert s2.load() == 1
        assert s2.query("10.0.0.5")[0]["verdict"] == "old"
        s2._reader.close(); s2._reader6.close()

        # rebuild 新值:旧 range 退位,新 range 上位,sidecar 刷新
        cls.rows = [("10.0.0.0/24", _ev("new")), ("10.0.1.0/24", _ev("new"))]
        # 分族增量(2026-10-14):rebuild 以 raw mtime 为新内容信号,已收敛族跳过
        # ——本源收割自内存 rows,占位 raw 不变会被判收敛;模拟新下载推进 mtime
        os.utime(raw, ns=((raw.stat().st_mtime_ns + 10**9),) * 2)
        s1 = cls(data_dir=tmp_path)       # 复用同名源,新实例续跑
        s1._path = raw
        assert s1.rebuild() == 2
        assert s1.query("10.0.0.5")[0]["verdict"] == "new"
        assert s1.query("10.0.1.5")[0]["verdict"] == "new"
        assert (tmp_path / f"{cls.filename}.lmdb.count").read_text().strip() == "2"
        assert (tmp_path / f"{cls.filename}.lmdb.cov").read_text().strip() == "512"
        s1._reader.close(); s1._reader6.close()


def test_lmdb_load_of_inline_built_store(tmp_path: Path):
    """load 能加载由 rebuild_lmdb 直接构建(绕过 Source.rebuild)的库。"""
    from ipdb._sources._lmdb import rebuild_lmdb
    (tmp_path / "t_lmdb_multi.txt").write_text("placeholder\n")
    base = tmp_path / "t_lmdb_multi.txt.lmdb"
    rebuild_lmdb([("9.9.9.0/24", [{"verdict": "x"}])], base,
                 on_commit=lambda e, d: e.close())   # 立即 close,避免同进程双开
    _LmdbMulti.rows = []
    s = _LmdbMulti(data_dir=tmp_path)
    assert s.load() == 1
    assert s.query("9.9.9.1") == [{"verdict": "x"}]
    s._reader.close()


def test_lmdb_query_tolerates_closed_env(tmp_path: Path):
    """query 撞到被 close 的 env 时,读 ptr 重开重试一次,不抛。"""
    (tmp_path / "t_lmdb_multi.txt").write_text("placeholder\n")
    _LmdbMulti.rows = [("10.0.0.0/24", _ev("v"))]
    s = _LmdbMulti(data_dir=tmp_path)
    s.rebuild()
    s._reader.close()                 # 模拟 rebuild 期间旧 env 被 close
    result = s.query("10.0.0.5")
    assert isinstance(result, list) and result[0]["verdict"] == "v"
    s._reader.close()


def test_single_evidence_load_streams_and_queries(tmp_path: Path):
    """single_evidence=True streams (cidr, [evidence]) per yield — no full acc
    dict — yet must produce the same queryable MMDB as the acc path. OOM guard
    for million-row geo sources (ip2proxy/iptoasn)."""
    s = _DemoSingle(data_dir=tmp_path)
    (tmp_path / "demo_single.dat").write_text("placeholder\n")
    s._path = tmp_path / "demo_single.dat"
    n = s.rebuild()
    assert n == 2
    assert s.query("10.0.0.5")[0]["classification_type"] == "blacklist"
    assert s.query("10.0.1.5")[0]["classification_type"] == "blacklist"
    assert s.query("9.9.9.9") == {}


def test_base_related_objects_hook_defaults(tmp_path):
    """普通源 has_related_objects 缺省 False、related_objects 返回 []、
    stix_objects 返回 {}
    (#1017 B1 基类钩子的缺省面,B2 靠它让其余源零变化;fix-B1 5g;
    stix_objects 缺省 = #1017 终审 P2-4)。"""
    s = _Demo(data_dir=tmp_path)
    assert s.has_related_objects is False
    assert s.related_objects([]) == []
    assert s.related_objects([{"source": "demo", "extra": {}}]) == []
    assert s.stix_objects({"a", "b"}) == {}
