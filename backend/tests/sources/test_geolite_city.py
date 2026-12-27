"""geolite_city source tests — first .mmdb-input source (spec 2026-08-16)."""
from pathlib import Path

import pytest

from ipdb._sources.geolite_city import GeoLiteCitySource

FIXTURE = Path(__file__).parent.parent / "fixtures" / "geolite_city_sample.mmdb"


@pytest.fixture()
def src(tmp_path):
    s = GeoLiteCitySource(data_dir=tmp_path)
    s._path.write_bytes(FIXTURE.read_bytes())   # 模拟已下载完成的 data file
    return s


def test_rebuild_counts_distinct_cidrs(src):
    # 3 个有信号 IPv4 网络；空记录不入计数;IPv6 网络采入 v6 族(rebuild() 返回 n4)
    assert src.rebuild() == 3
    assert src.health().record_count == 3


def test_query_routes_city_country_zh(src):
    src.rebuild()
    rec = src.query("1.0.0.5")[0]   # 单证据源 query 返回 list[dict]（同 iptoasn 约定）
    assert rec["city"] == "Hangzhou"
    assert rec["country_code"] == "CN"
    assert rec["extra"]["city_zh"] == "杭州"


def test_city_without_zh_has_no_extra(src):
    src.rebuild()
    rec = src.query("2.0.0.7")[0]
    assert rec["city"] == "Lyon"
    assert "city_zh" not in (rec.get("extra") or {})


def test_country_only_network_keeps_vote_without_city(src):
    src.rebuild()
    rec = src.query("3.0.0.9")[0]
    assert rec["country_code"] == "US"
    assert "city" not in rec


def test_empty_record_skipped(src):
    src.rebuild()
    assert src.query("4.0.0.1") == {}


def test_no_native_type_dead_convention(src):
    src.rebuild()
    for ip in ("1.0.0.5", "2.0.0.7", "3.0.0.9"):
        assert "native_type" not in (src.query(ip)[0].get("extra") or {})


def test_query_routes_location_into_extra(src):
    src.rebuild()
    rec = src.query("1.0.0.5")[0]
    assert rec["extra"]["city_zh"] == "杭州"
    assert rec["extra"]["lat"] == 30.25
    assert rec["extra"]["lon"] == 120.17
    assert rec["extra"]["accuracy_radius"] == 50


def test_query_location_without_accuracy_radius(src):
    src.rebuild()
    rec = src.query("2.0.0.7")[0]
    assert rec["extra"]["lat"] == 45.76
    assert rec["extra"]["lon"] == 4.84
    assert "accuracy_radius" not in rec["extra"]


# ── #2015 下载守卫:validate= 钩子在 scratch 上判,拒绝 = 旧原始件一字节不动 ──

import unittest.mock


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


def _dl_src(tmp_path):
    s = GeoLiteCitySource(data_dir=tmp_path)
    return s


def test_download_rejects_unopenable_mmdb_keeps_old_file(tmp_path):
    s = _dl_src(tmp_path)
    old = FIXTURE.read_bytes()
    s._path.write_bytes(old)
    # 打不开的 mmdb:合法件截掉尾部(元数据在文件尾,截尾后 open_database 抛)
    bad = old[:-64]
    with unittest.mock.patch(
            "ipdb._sources._download.urllib.request.urlopen",
            lambda req, timeout=120: _Resp(bad)):
        with pytest.raises(RuntimeError, match="cannot open mmdb"):
            s.download()
    assert s._path.read_bytes() == old
    assert not (tmp_path / "geolite_city.mmdb.tmp").exists()


def test_download_rejects_head_truncated_mmdb_keeps_old_file(tmp_path):
    """头部截断(#2033):截掉前 16 字节后 open_database 仍开得开、node_count
    也对,但搜索树坏,harvest 第一条就抛 search tree is corrupt——落盘前
    试读第一条网络拦下。走 s.download(min_node_count=100) 而不是缺省:
    样件 node_count=200 过不了生产下限 _MIN_NODE_COUNT=3_000_000,不调低
    下限会先被下限拒(only 200 mmdb nodes),测不到这个缺口。"""
    s = _dl_src(tmp_path)
    old = FIXTURE.read_bytes()
    s._path.write_bytes(old)
    bad = old[16:]
    with unittest.mock.patch(
            "ipdb._sources._download.urllib.request.urlopen",
            lambda req, timeout=120: _Resp(bad)):
        with pytest.raises(RuntimeError, match="cannot open mmdb"):
            s.download(min_node_count=100)
    assert s._path.read_bytes() == old
    assert not (tmp_path / "geolite_city.mmdb.tmp").exists()


def test_download_rejects_empty_mmdb_keeps_old_file(tmp_path):
    """零字节件:maxminddb 3.3.0 MODE_AUTO(生产路径,C 扩展在)对空文件抛
    InvalidDatabaseError(2026-12-25 探针实测;MODE_MMAP 纯 Python 路径才抛
    ValueError,生产不走)——收窄后的 except 元组接得住,包成 RuntimeError,
    旧件保住。钉住该行为(review-2026-r2 P3-2 探针后判「只钉不守」)。"""
    s = _dl_src(tmp_path)
    old = FIXTURE.read_bytes()
    s._path.write_bytes(old)
    with unittest.mock.patch(
            "ipdb._sources._download.urllib.request.urlopen",
            lambda req, timeout=120: _Resp(b"")):
        with pytest.raises(RuntimeError, match="cannot open mmdb"):
            s.download()
    assert s._path.read_bytes() == old
    assert not (tmp_path / "geolite_city.mmdb.tmp").exists()


def test_download_rejects_low_node_count_keeps_old_file(tmp_path):
    """仓里现成小样件 node_count=200,远低于 _MIN_NODE_COUNT → 拒收保旧。"""
    s = _dl_src(tmp_path)
    old = b"OLD-RAW"
    s._path.write_bytes(old)
    with unittest.mock.patch(
            "ipdb._sources._download.urllib.request.urlopen",
            lambda req, timeout=120: _Resp(FIXTURE.read_bytes())):
        with pytest.raises(RuntimeError, match=r"only 200 mmdb nodes"):
            s.download()
    assert s._path.read_bytes() == old
    assert not (tmp_path / "geolite_city.mmdb.tmp").exists()


def test_download_lands_valid_mmdb_replacing_old(tmp_path):
    """样件在真实下限下会被拒(200 < 3M),走测试专用参数缝(缺省 None
    = 生产行为不变,#557 私名 patch 基线门)验证「正常件落盘替换」一路。"""
    s = _dl_src(tmp_path)
    s._path.write_bytes(b"OLD-RAW")
    good = FIXTURE.read_bytes()
    with unittest.mock.patch(
            "ipdb._sources._download.urllib.request.urlopen",
            lambda req, timeout=120: _Resp(good)):
        s.download(min_node_count=100)
    assert s._path.read_bytes() == good
    assert not (tmp_path / "geolite_city.mmdb.tmp").exists()
