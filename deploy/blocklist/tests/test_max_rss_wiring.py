"""#2135 U1b —— --max-rss-mb 一路传到底:扫描段和补值段都收到同一个
数字;缺省 256。用 run_pipeline 的注入缝捕获,不起子进程。"""
import generate_blocklist as gb      # noqa: E402
from ipdb import _units_export as ue  # noqa: E402

from conftest import _args  # noqa: E402


def test_max_rss_mb_reaches_scan_and_geo(tmp_path, monkeypatch):
    captured = {}

    def fake_geo_fill(db, *, asof, budget_min, probe_n, max_rss_mb,
                      lookup_fn, clock, log=None):
        captured["geo"] = max_rss_mb
        return {"state": "skipped", "reason": "no_geo_sources",
                "filled": 0, "rows_per_second": 0.0,
                "projected_minutes": None, "seconds": 0.0}

    def scan_fn(data_dir, db, *, asof, log, max_rss_mb):
        captured["scan"] = max_rss_mb
        db.execute(
            "INSERT INTO units(ip, is_v6, is_cidr, last_seen, first_seen,"
            " verdict, confidence, classes, sources, source_count, asn,"
            " country) VALUES ('1.2.3.5', 0, 0, NULL, NULL, 'malicious',"
            " 70, 'scanner', 'dataplane', 1, NULL, NULL)")
        db.commit()
        return {"units_total": 1, "units_v4": 1, "units_v6": 0,
                "units_single": 1, "units_cidr": 0, "scanner_units": {},
                "malicious": 1, "records_total": 0,
                "skipped_anomalies": 0, "anomalous_records": 0,
                "skipped_geo_sources": [], "elapsed_s": 0.1,
                "peak_rss_anon_mb": 1.0, "epochs": {}, "asof": asof}

    # verify 的注入缝:与入库行一致的罐头行(判定五列对得上)
    threat = {"verdict": "malicious", "confidence": 70, "types": [],
              "is_cdn": False, "first_hand_source_count": 1}
    cls = {"scanner": {"type": "scanner", "verdict": "malicious",
                       "detected": True, "confidence": 70,
                       "algorithm": "logodds", "corroborated": False,
                       "reporter_total": 1, "verdict_conflict": False,
                       "has_archive": False, "malware_names": [],
                       "details": [],
                       "sources": [{"source": "dataplane", "value": True,
                                    "reliability": 0.9,
                                    "authoritative": False}]}}
    merge = lambda v: {"value": v, "confidence": 0,
                       "algorithm": "voting", "sources": []}
    row = {"ip": "1.2.3.5", "country": merge(None), "city": merge(None),
           "city_zh": None, "location": None, "asn": merge(None),
           "as_name": merge("TEST AS"), "ip_range": merge(None),
           "is_isp": False, "threat": threat, "classifications": cls,
           "attributes": {}, "is_reserved": False}

    def fake_lookup(ip, *, allowed_sources, asof):
        return row

    monkeypatch.setattr(gb, "_geo_fill", fake_geo_fill)
    rc = gb.run_pipeline(_args(tmp_path / "out", max_rss_mb=777),
                         scan_fn=scan_fn, lookup_fn=fake_lookup)

    assert rc == 0
    assert captured == {"scan": 777, "geo": 777}


def test_default_max_rss_mb_is_256(tmp_path):
    # review-2145 F7:断言 _parse_args 的真缺省,不测夹具自己
    args = gb._parse_args(["--data-dir", "x", "--units-dir",
                           str(tmp_path / "o")])
    assert args.max_rss_mb == 256


def test_schema_literal_fallback_matches_engine(monkeypatch):
    # review-2145-r2 R4:引擎导入不到时用的字面量必须等于 _units_export.SCHEMA
    import sys
    monkeypatch.setitem(sys.modules, "ipdb", None)   # 让「from ipdb import …」抛 ImportError
    assert gb._schema_const() == ue.SCHEMA
