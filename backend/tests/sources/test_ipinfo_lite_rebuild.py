"""ipinfo_lite load/rebuild 分离:load 纯 mmap,rebuild 重建(LMDB 试点)。"""
import builtins
from pathlib import Path

import pytest

from ipdb._sources._lmdb import (decode_value, read_row, rebuild_lmdb,
                                 ptr_path)


def test_ipinfo_lite_load_pure_mmap(tmp_path):
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource
    s = IPinfoLiteSource(tmp_path)
    envs = []
    rebuild_lmdb(
        [("9.9.9.0/24", {"country_code": "US", "_net": "9.9.9.0/24", "has_asn": False})],
        tmp_path / "ipinfo_lite.csv.lmdb", lambda e, d: envs.append(e),
    )
    # py-lmdb 禁止同进程对同一路径双开:生产中 load() 只在启动调用
    # (rebuild 后走 on_commit,不再 load),这里关掉 rebuild 句柄再让 load 开。
    envs[0].close()
    assert s.load() == 1
    assert s.query("9.9.9.9")["country_code"] == "US"
    s._reader.close()


def test_ipinfo_lite_rebuild_from_csv(tmp_path):
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource
    (tmp_path / "ipinfo_lite.csv").write_text(
        "network,country,country_code,continent,continent_code,asn,as_name,as_domain\n"
        "1.0.0.0/24,Australia,AU,Oceania,OC,AS13335,Cloudflare,cloudflare.com\n"
    )
    s = IPinfoLiteSource(tmp_path)
    n = s.rebuild()
    assert n == 1
    assert s.query("1.0.0.1")["country_code"] == "AU"
    s._reader.close()


def test_ipinfo_lite_rebuild_interned_form_and_keywise_equal(tmp_path):
    """#658 钉子按 I-P3 翻字典化改写(#1866 PR-3:剥掉 _net 后字典化重新
    划算,ADR 0031 决策二;产品路径 intern_payloads 回缺省 True,#667 的
    「开关关着」前提消掉):产物是字典化形态——payloads 命名库在场、
    pidx 提交前 drop 不在场、引用行经 read_row 解回 dict 证据;同一份
    小样本产品路径与手工 rebuild_lmdb 各建一次,逐键 (end, evidence)
    逻辑值全等。"""
    import lmdb as _lmdb
    import orjson as _orjson
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource
    from ipdb._sources._lmdb import rebuild_lmdb
    header = ("network,country,country_code,continent,continent_code,"
              "asn,as_name,as_domain\n")
    rows = (
        '1.0.0.0/24,Australia,AU,Oceania,OC,AS13335,"Cloudflare, Inc.",cloudflare.com\n'
        '8.8.8.0/24,,US,,,AS15169,Google,google.com\n'
        "2001:db8::/32,,,JP,AS,AS65531,V6 AS,v6.example\n")
    (tmp_path / "ipinfo_lite.csv").write_text(header + rows)
    s = IPinfoLiteSource(tmp_path)
    s.rebuild()                                   # 产品路径(字典化)

    def _check_interned_form(env, expect_keys):
        env.open_db(b"payloads", create=False)    # 字典化:命名库在场
        with pytest.raises(_lmdb.NotFoundError):
            env.open_db(b"pidx", create=False)    # 提交前 drop,不在场
        # 主库 entries = 数据键 + payloads 描述符键(count_keys 同口径)
        assert env.stat()["entries"] == expect_keys + 1
        pay = env.open_db(b"payloads")
        with env.begin() as txn:
            for k, v in txn.cursor():
                if k == b"payloads":
                    continue
                end, ev = read_row(txn, k, v, pay_db=pay,
                                   derivable=("_net",))   # 剥字段的源:按键还原
                assert isinstance(ev, dict)       # 解引用后的证据,非 int ref

    _check_interned_form(s._reader, 2)
    _check_interned_form(s._reader6, 1)

    # 同一份样本手工建字典化形态,逐键解引用对拍(两侧行值都是二进制
    # 引用行,经 read_row 比逻辑值,字节本可不同)
    val4 = {"country_code": "AU", "asn": 13335,
            "as_name": "Cloudflare, Inc.",
            "has_asn": True, "_net": "1.0.0.0/24",
            "continent_code": "OC", "country_name": "Australia",
            "as_domain": "cloudflare.com"}
    val4b = {"country_code": "US", "asn": 15169, "as_name": "Google",
             "has_asn": True, "_net": "8.8.8.0/24",
             "as_domain": "google.com"}
    val6 = {"country_code": "", "asn": 65531, "as_name": "V6 AS",
            "has_asn": True, "_net": "2001:db8::/32", "continent_code": "AS",
            "as_domain": "v6.example"}
    envs4 = []
    rebuild_lmdb([("1.0.0.0/24", val4), ("8.8.8.0/24", val4b)],
                 tmp_path / "interned4.lmdb",
                 lambda e, d: envs4.append(e))          # 缺省 True
    envs6 = []
    rebuild_lmdb([("2001:db8::/32", val6)], tmp_path / "interned6.lmdb",
                 lambda e, d: envs6.append(e), ip_version=6)
    for product, interned in ((s._reader, envs4[0]),
                              (s._reader6, envs6[0])):
        pay_prod = product.open_db(b"payloads")
        pay = interned.open_db(b"payloads")
        with product.begin() as ta, interned.begin() as tb:
            ca, cb = ta.cursor(), tb.cursor()
            ka, va = ca.item() if ca.first() else (None, None)
            kb, vb = cb.item() if cb.first() else (None, None)
            while ka is not None:
                if ka == b"payloads":              # 描述符键两侧同有,都跳
                    ka, va = ca.item() if ca.next() else (None, None)
                    continue
                if kb == b"payloads":
                    kb, vb = cb.item() if cb.next() else (None, None)
                    continue
                assert ka == kb, (ka, kb)
                end_a, ev_a = read_row(ta, ka, va, pay_db=pay_prod,
                                       derivable=("_net",))
                end_b, ref_b = decode_value(vb, interned=True)
                raw = tb.get(ref_b.to_bytes(8, "big"), db=pay)
                assert int(end_a) == int(end_b)
                assert ev_a == _orjson.loads(raw)
                ka, va = ca.item() if ca.next() else (None, None)
                kb, vb = cb.item() if cb.next() else (None, None)
            assert kb is None or kb == b"payloads"
    envs4[0].close()
    envs6[0].close()
    s._reader.close()
    s._reader6.close()


def test_ipinfo_lite_not_built_returns_empty(tmp_path):
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource
    s = IPinfoLiteSource(tmp_path)
    assert s.load() == 0
    assert s.query("1.2.3.4") == {}


def test_ipinfo_lite_mmdb_path_points_at_ptr(tmp_path):
    """注册表重建判定靠 _mmdb_path + needs_convert 的 mtime 比较;
    试点把它重指向 ptr 文件,raw 更新后 ptr 旧 → 触发重建。"""
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource
    from ipdb._sources._lmdb import needs_convert
    s = IPinfoLiteSource(tmp_path)
    assert s._mmdb_path.name == "ipinfo_lite.csv.lmdb.ptr"
    (tmp_path / "ipinfo_lite.csv").write_text("network\n1.0.0.0/24\n")
    assert needs_convert(tmp_path / "ipinfo_lite.csv", s._lmdb_base) is True


def test_ipinfo_lite_query_returns_three_new_keys(tmp_path):
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource
    header = ("network,country,country_code,continent,continent_code,"
              "asn,as_name,as_domain\n")
    row = '1.0.0.0/24,Australia,AU,Oceania,OC,AS13335,"Cloudflare, Inc.",cloudflare.com\n'
    (tmp_path / "ipinfo_lite.csv").write_text(header + row)
    s = IPinfoLiteSource(data_dir=tmp_path)
    s.rebuild()
    r = s.query("1.0.0.1")
    assert r["country_code"] == "AU"
    assert r["continent_code"] == "OC"
    assert r["country_name"] == "Australia"
    assert r["as_domain"] == "cloudflare.com"
    s._reader.close()


def test_ipinfo_lite_empty_geo_columns_omit_keys(tmp_path):
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource
    header = ("network,country,country_code,continent,continent_code,"
              "asn,as_name,as_domain\n")
    row = "1.0.1.0/24,,CN,,,AS13335,,\n"
    (tmp_path / "ipinfo_lite.csv").write_text(header + row)
    s = IPinfoLiteSource(data_dir=tmp_path)
    s.rebuild()
    r = s.query("1.0.1.5")
    for k in ("continent_code", "country_name", "as_domain"):
        assert k not in r
    s._reader.close()


def test_ipinfo_rebuild_parses_csv_once(tmp_path, monkeypatch):
    """一遍分流(#658 PR3c)后 CSV 只被 _records 解析一次(改前按族两遍)。"""
    from ipdb._sources import ipinfo_lite as mod
    (tmp_path / "ipinfo_lite.csv").write_text(
        "ip,network_start,network_end,country,continent,asn,as_name,as_domain\n"
        "1.2.3.0/24,,,US,NA,AS65530,Test AS,test.example\n"
        "2001:db8::/32,,,JP,AS,AS65531,V6 AS,v6.example\n"
    )
    opened = {"n": 0}
    real_open = builtins.open
    def counting_open(file, *a, **k):
        if str(file).endswith("ipinfo_lite.csv"):
            opened["n"] += 1
        return real_open(file, *a, **k)
    monkeypatch.setattr(builtins, "open", counting_open)
    src = mod.IPinfoLiteSource(tmp_path)
    src.rebuild()
    assert opened["n"] == 1                  # 一遍分流(#658 PR3c);旧行为 4:_cidrs 2 + _records 2
    assert src._covered_ips == 256
    assert src._covered_v6_nets == 1


def test_ipinfo_lite_download_gunzip_replaces_old_csv(tmp_path, monkeypatch):
    """F-5 成功路径:gz 下载 → 解压 scratch → replace;旧 CSV 换新,gz/scratch 清理。"""
    import gzip as _gzip
    import ipdb._sources.ipinfo_lite as mod
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource

    csv_new = "network,country_code\n9.9.9.0/24,DE\n8.8.8.0/24,US\n"

    def fake_download_file(url, dest, token=None, **kw):
        dest.write_bytes(_gzip.compress(csv_new.encode()))

    monkeypatch.setenv("IPINFO_TOKEN", "t")
    monkeypatch.setattr(mod, "download_file", fake_download_file)
    src = IPinfoLiteSource(tmp_path)
    src._path.write_text("network,country_code\n1.1.1.0/24,AU\n")
    src.download()
    assert src._path.read_text() == csv_new
    assert not (tmp_path / "ipinfo_lite.csv.dl").exists()
    assert not (tmp_path / "ipinfo_lite.csv.gz").exists()


def test_ipinfo_lite_gunzip_write_failure_keeps_old_csv(tmp_path, monkeypatch):
    """F-5 代表源(gz 形):解压写 scratch 半途抛(模拟 ENOSPC)→ 旧 CSV
    字节级保留、scratch/gz 清理,异常上抛走退避(旧实现的直写会留半文件,
    且 except 分支 unlink 会把旧证据一并删掉)。"""
    import gzip as _gzip
    import pytest
    import ipdb._sources.ipinfo_lite as mod
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource

    def fake_download_file(url, dest, token=None, **kw):
        dest.write_bytes(_gzip.compress(b"network,country_code\n9.9.9.0/24,DE\n"))

    wrote_partial = False

    def partial_then_enospc(src_f, dst_f, length=None):
        # 先解出部分字节再抛(半途 ENOSPC):「scratch 被清」断言面对真内容
        nonlocal wrote_partial
        dst_f.write(src_f.read(16))
        wrote_partial = True
        raise OSError(28, "No space left on device")

    monkeypatch.setenv("IPINFO_TOKEN", "t")
    monkeypatch.setattr(mod, "download_file", fake_download_file)
    monkeypatch.setattr(mod.shutil, "copyfileobj", partial_then_enospc)
    src = IPinfoLiteSource(tmp_path)
    csv_old = "network,country_code\n1.1.1.0/24,AU\n"
    src._path.write_text(csv_old)
    with pytest.raises(OSError):
        src.download()
    assert wrote_partial                         # 失败时盘上确有真 scratch
    assert src._path.read_text() == csv_old          # 字节级完好
    assert not (tmp_path / "ipinfo_lite.csv.dl").exists()
    assert not (tmp_path / "ipinfo_lite.csv.gz").exists()
