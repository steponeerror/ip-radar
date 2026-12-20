"""Tests for the OTX subscribed-stream source (otx_subscribed).

Pulse names/roles below are verbatim from the 2026-10-07 live probe of the
demo account's subscription cart (4 authors, 83 pulses): pr0viehh's live SSH
honeypot (role="bruteforce"), ladarrellmiller's TSEC weeklies, CyberHunter
mirrors (Malware Filter / URLHaus / Twitter), BotnetExposer S3# scanners.
"""
import csv

from ipdb._classification import normalize
from ipdb._sources.otx_subscribed import OTX_SUBSCRIBED_ROLE_MAP
from ipdb._sources.otx_subscribed import _classify_row, OtxSubscribedSource


class TestRoleMap:
    def test_bruteforce_role_maps(self):
        assert normalize("bruteforce", OTX_SUBSCRIBED_ROLE_MAP) == "brute-force"

    def test_unknown_role_falls_through(self):
        # normalize() sends unmappable values to the "other" bucket;
        # _classify_row must then try the pulse name instead.
        assert normalize("c2", OTX_SUBSCRIBED_ROLE_MAP) == "other"


class TestClassifyRow:
    """role > pulse-name keyword > blacklist fallback."""

    def test_role_takes_priority(self):
        ctype, tag = _classify_row("bruteforce",
                                   "Scan port 3389 RDP (S3#)")
        assert ctype == "brute-force"
        assert tag == "bruteforce"

    def test_mega_honeypot_pulse_via_role(self):
        # pr0viehh rows carry role="bruteforce"
        ctype, tag = _classify_row("bruteforce", "SSH Brute-Force Honeypot Live")
        assert ctype == "brute-force"

    def test_tsec_brute_force_weekly(self):
        ctype, _ = _classify_row("", "TSEC Honeypot: Brute Force - Week of 2026-10-05")
        assert ctype == "brute-force"

    def test_tsec_malware_delivery(self):
        ctype, _ = _classify_row("", "TSEC Honeypot: Malware Delivery - Week of 2026-09-07")
        assert ctype == "malware-distribution"

    def test_tsec_ics_targeting(self):
        ctype, _ = _classify_row("", "TSEC Honeypot: ICS Targeting - Week of 2026-09-07")
        assert ctype == "scanner"

    def test_malware_filter_botnet_list(self):
        ctype, _ = _classify_row("", "Malware Filter - Botnet List - 06-10-2026 (Part 6)")
        assert ctype == "c2-server"

    def test_urlhaus_mirror(self):
        ctype, _ = _classify_row("", "URLHaus data - 06-10-2026 (Part 3)")
        assert ctype == "malware-distribution"

    def test_phishing_list(self):
        ctype, _ = _classify_row("", "Malware Filter - Phishing List - 06-10-2026")
        assert ctype == "phishing"

    def test_s3_scan_port(self):
        ctype, _ = _classify_row("", "Scan port 3389 RDP (S3#)")
        assert ctype == "scanner"

    def test_s3_variant_scanner(self):
        # non-port S3# pulses ("HTTP Range in small image (S3#)") are
        # scanner-behaviour pulses too
        ctype, _ = _classify_row("", "HTTP Range in small image (S3#)")
        assert ctype == "scanner"

    def test_s3_bruteforce_name(self):
        ctype, _ = _classify_row("", "Bruteforce SSH port 22 (S3)")
        assert ctype == "brute-force"

    def test_unmapped_role_falls_through_to_name_keyword(self):
        # role="c2" 不在 OTX_SUBSCRIBED_ROLE_MAP(normalize → "other"),
        # 契约 = 脉冲名关键词接手而非丢行(契约钉住,防未来漂移)
        assert _classify_row(
            "c2", "Malware Filter - Botnet List - 06-10-2026 (Part 6)") \
            == ("c2-server", "botnet")

    def test_unmatched_falls_back_to_blacklist(self):
        # Twitter Feed mirrors and unknown future pulses → generic curated list
        ctype, tag = _classify_row("", "Twitter Feed - harugasumi - 06-10-2026")
        assert ctype == "blacklist"
        assert tag == ""

    def test_empty_everything(self):
        assert _classify_row("", "") == ("blacklist", "")


class TestOtxSubscribedConfig:
    def test_config(self):
        assert OtxSubscribedSource.fields == ("is_malicious",)
        assert OtxSubscribedSource.category == "threat"
        assert OtxSubscribedSource.reliability == 0.6
        assert OtxSubscribedSource.authoritative_for == ()
        # Aggregator platform (same lineage tier as otx/firehol/ipsum):
        # dedup_lineage suppresses us when a stronger non-derived source
        # reports the same IP (spec 2026-08-29 §3.3).
        assert OtxSubscribedSource.derived is True

    def test_stale_days(self):
        # 12h slot grid (stale_days<=1 → SLOT_GRID 43200s): honeypot Live
        # pulse + CyberHunter dailies both refresh intraday.
        assert OtxSubscribedSource.stale_days == 1


class TestTimestampFallback:
    """#523 裁决 Q28:指标自己的 created 优先;缺席退所属脉冲 modified
    (字段名同 otx.py);两处都没有才留空。回退在 download() 写 CSV 时
    做完,harvest() 直接用列值。monkeypatch _fetch_json_page 喂三页:
    两页有脉冲 + 两连空页收尾(订阅库尽头判据)。"""

    @staticmethod
    def _pulse(modified, indicators):
        return {"author_name": "pr0viehh", "name": "SSH Brute-Force Honeypot Live",
                "modified": modified, "indicators": indicators}

    def test_created_preferred_then_pulse_modified_then_blank(self, monkeypatch, tmp_path):
        pages = {
            1: {"results": [self._pulse("2026-10-01T00:00:00+00:00", [
                {"type": "IPv4", "indicator": "82.165.104.10",
                 "role": "bruteforce", "created": "2026-09-29T20:38:49",
                 "description": "ssh attempt"}])]},
            2: {"results": [self._pulse("2026-10-05T12:00:00+00:00", [
                # created 缺席 → 退脉冲 modified
                {"type": "IPv4", "indicator": "1.2.3.4",
                 "role": "bruteforce", "description": "no created"}])]},
            3: {"results": [self._pulse(None, [
                # 两处都没有 → 留空
                {"type": "IPv4", "indicator": "5.6.7.8",
                 "role": "bruteforce", "description": "nothing"}])]},
            4: {"results": []},
            5: {"results": []},
        }
        s = OtxSubscribedSource(tmp_path)
        monkeypatch.setattr(s, "_fetch_json_page",
                            lambda page, headers, token=None: pages.get(page))
        monkeypatch.setenv("OTX_API_KEY", "test-key")
        s.download()
        rows = {r[0]: r for r in
                (list(csv.reader(open(s._path, newline="", encoding="utf-8"))))}
        assert rows["82.165.104.10"][5] == "2026-09-29T20:38:49"   # 指标 created 优先
        assert rows["1.2.3.4"][5] == "2026-10-05T12:00:00+00:00"   # 退脉冲 modified
        assert rows["5.6.7.8"][5] == ""                            # 两处都没有才留空
        evs = {ip: ev for ip, ev in s.harvest()}
        assert evs["82.165.104.10"].first_seen == "2026-09-29T20:38:49"
        assert evs["1.2.3.4"].first_seen == "2026-10-05T12:00:00+00:00"
        assert evs["5.6.7.8"].first_seen is None


class TestHarvest:
    """harvest() reads the 7-col CSV download() writes:
    [indicator, ctype, tag, author, pulse, created, description]
    """

    def _write_fixture(self, path, rows):
        import csv as _csv
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = _csv.writer(f)
            for r in rows:
                w.writerow(r)

    def test_harvest_yields_evidence(self, tmp_path):
        self._write_fixture(
            tmp_path / "otx_subscribed.csv",
            [["82.165.104.10", "brute-force", "bruteforce",
              "pr0viehh", "SSH Brute-Force Honeypot Live",
              "2026-09-29T20:38:49",
              "SSH intrusion attempt from 82.165.104.10"],
             ["182.138.158.182", "scanner", "ics targeting",
              "ladarrellmiller",
              "TSEC Honeypot: ICS Targeting - Week of 2026-09-07",
              "2026-09-09T13:14:42",
              "ICS targeting. confidence 81/100. source: TSEC T-Pot"]],
        )
        src = OtxSubscribedSource(tmp_path)
        rows = list(src.harvest())

        ip0, ev0 = rows[0]
        assert ip0 == "82.165.104.10"
        assert ev0.classification_type == "brute-force"
        assert ev0.verdict == "malicious"
        assert ev0.first_seen == "2026-09-29T20:38:49"
        assert ev0.native_categories == ["bruteforce"]
        assert ev0.extra["author"] == "pr0viehh"
        assert ev0.extra["pulse"] == "SSH Brute-Force Honeypot Live"
        assert "intrusion attempt" in ev0.extra["description"]
        assert ev0.reliability is None   # falls back to class-level 0.6

        ip1, ev1 = rows[1]
        assert ev1.classification_type == "scanner"
        assert ev1.native_categories == ["ics targeting"]
        assert ev1.extra["author"] == "ladarrellmiller"

    def test_round_trip_rebuild_and_query(self, tmp_path):
        self._write_fixture(
            tmp_path / "otx_subscribed.csv",
            [["82.165.104.10", "brute-force", "bruteforce",
              "pr0viehh", "SSH Brute-Force Honeypot Live",
              "2026-09-29T20:38:49", ""]],
        )
        src = OtxSubscribedSource(tmp_path)
        src.rebuild()
        rec = src.query("82.165.104.10")[0]
        assert rec["classification_type"] == "brute-force"
        assert rec["verdict"] == "malicious"
        assert rec["first_seen"] == "2026-09-29T20:38:49"
        assert rec["native_categories"] == ["bruteforce"]
        assert rec["extra"]["author"] == "pr0viehh"
        assert "description" not in rec["extra"]   # empty desc not stored

    def test_optional_columns_graceful(self, tmp_path):
        # 4-col minimal row (no pulse/created/description)
        self._write_fixture(
            tmp_path / "otx_subscribed.csv",
            [["1.2.3.4", "c2-server", "botnet", "CyberHunterAutoFeed"]],
        )
        src = OtxSubscribedSource(tmp_path)
        rows = list(src.harvest())
        ip, ev = rows[0]
        assert ip == "1.2.3.4"
        assert ev.classification_type == "c2-server"
        assert ev.first_seen is None
        assert ev.extra == {"author": "CyberHunterAutoFeed"}

    def test_skips_short_and_blank_rows(self, tmp_path):
        self._write_fixture(
            tmp_path / "otx_subscribed.csv",
            [["1.2.3.4", "scanner", "", "", "", "", ""],   # valid
             ["only-one-column"],                            # too short
             ["", "scanner", "", "", "", "", ""],           # blank indicator
             ["9.9.9.9", "", "", "", "", "", ""],           # blank ctype
             ],
        )
        src = OtxSubscribedSource(tmp_path)
        rows = list(src.harvest())
        assert [ip for ip, _ in rows] == ["1.2.3.4"]
        # empty tag → no native_categories entry
        assert rows[0][1].native_categories == []

    def test_cross_pulse_classifications_both_survive(self, tmp_path):
        # 同一 IP 见于两个 pulse、分类不同(Botnet List=c2-server vs
        # Phishing List=phishing):(IP, 分类) 去重不得互相覆盖——
        # convention 3 证据不预坍缩,坍缩点在 rebuild
        self._write_fixture(
            tmp_path / "otx_subscribed.csv",
            [["203.0.113.9", "c2-server", "botnet", "CyberHunterAutoFeed",
              "Malware Filter - Botnet List - 06-10-2026 (Part 6)",
              "2026-10-06T02:00:00", ""],
             ["203.0.113.9", "phishing", "phishing", "CyberHunterAutoFeed",
              "Malware Filter - Phishing List - 06-10-2026",
              "2026-10-06T03:00:00", "Phishing website"]],
        )
        src = OtxSubscribedSource(tmp_path)
        src.rebuild()
        recs = src.query("203.0.113.9")
        assert sorted(r["classification_type"] for r in recs) == [
            "c2-server", "phishing"]
        by_ctype = {r["classification_type"]: r for r in recs}
        assert by_ctype["c2-server"]["native_categories"] == ["botnet"]
        assert by_ctype["phishing"]["extra"]["pulse"] == \
            "Malware Filter - Phishing List - 06-10-2026"

    def test_cidr_row_supported(self, tmp_path):
        self._write_fixture(
            tmp_path / "otx_subscribed.csv",
            [["5.6.7.0/24", "scanner", "scan port", "BotnetExposer",
              "Scan port 445 SMB (S3#)", "2026-10-07T03:39:10", ""]],
        )
        src = OtxSubscribedSource(tmp_path)
        src.rebuild()
        rec = src.query("5.6.7.3")[0]
        assert rec["classification_type"] == "scanner"


class TestDownloadDedup:
    """download() 的 (IP, 分类) 去重键:异分类互不覆盖,同键保最新 created。

    免网络:monkeypatch 实例 _fetch_json_page 喂合成页(两连空页终结,
    与真实流同型)。"""

    @staticmethod
    def _page(name, indicators, author="CyberHunterAutoFeed"):
        return {"results": [{
            "author_name": author, "name": name,
            "indicators": indicators,
        }]}

    def _run_download(self, tmp_path, pages):
        import csv as _csv
        seq = list(pages) + [{"results": []}, {"results": []}]
        src = OtxSubscribedSource(tmp_path)
        src._fetch_json_page = lambda page, headers, token=None: seq[page - 1]
        src.download()
        with open(tmp_path / "otx_subscribed.csv") as f:
            return [row for row in _csv.reader(f)]

    def test_distinct_classifications_keep_both_rows(
            self, tmp_path, monkeypatch):
        # 同 IP 跨 pulse 异分类:两行都要落 CSV(裸 IP 键会丢一行)
        monkeypatch.setenv("OTX_API_KEY", "test-key")
        rows = self._run_download(tmp_path, [
            self._page("Malware Filter - Botnet List - 06-10-2026 (Part 6)",
                       [{"type": "IPv4", "indicator": "203.0.113.9",
                         "created": "2026-10-06T02:00:00"}]),
            self._page("Malware Filter - Phishing List - 06-10-2026",
                       [{"type": "IPv4", "indicator": "203.0.113.9",
                         "created": "2026-10-06T03:00:00"}]),
        ])
        assert rows == [
            ["203.0.113.9", "c2-server", "botnet", "CyberHunterAutoFeed",
             "Malware Filter - Botnet List - 06-10-2026 (Part 6)",
             "2026-10-06T02:00:00", ""],
            ["203.0.113.9", "phishing", "phishing", "CyberHunterAutoFeed",
             "Malware Filter - Phishing List - 06-10-2026",
             "2026-10-06T03:00:00", ""],
        ]

    def test_same_pair_dedups_to_latest_created(self, tmp_path, monkeypatch):
        # 同 (IP, 分类) 重复观测:只保 created 最新那行(87% 重复的成因)
        monkeypatch.setenv("OTX_API_KEY", "test-key")
        rows = self._run_download(tmp_path, [
            self._page("SSH Brute-Force Honeypot Live",
                       [{"type": "IPv4", "indicator": "198.51.100.7",
                         "role": "bruteforce",
                         "created": "2026-10-05T00:00:00"}],
                       author="pr0viehh"),
            self._page("SSH Brute-Force Honeypot Live",
                       [{"type": "IPv4", "indicator": "198.51.100.7",
                         "role": "bruteforce",
                         "created": "2026-10-06T00:00:00",
                         "description": "newer observation"}],
                       author="pr0viehh"),
        ])
        assert rows == [
            ["198.51.100.7", "brute-force", "bruteforce", "pr0viehh",
             "SSH Brute-Force Honeypot Live",
             "2026-10-06T00:00:00", "newer observation"],
        ]


class TestInfraNoiseFilter:
    """载入期基础设施过滤(#1222 所有者裁决 2026-12-16 翻 True)。

    curated 名册地址(OpenDNS 208.67.222.222)被订阅流指成恶意是反复出现的
    误报形状(同形 8 起,同平台 otx #450 先例);开关翻 True 后,载入(rebuild)
    面排除对 curated 单址的精确指控——数据文件零改写,总开关
    IP_RADAR_INFRA_NOISE_FILTER=0 + 重建可原样回算。声明缺失由契约测试
    tests/source_infra/test_infra_noise_filter_contract.py fail-loud。
    """

    def _write_fixture(self, path, rows):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            for r in rows:
                w.writerow(r)

    def test_rebuild_excludes_curated_infra_accusation(self, tmp_path, caplog):
        import logging

        tmp_rows = [
            # 事故 IP:curated 名册在册(_curated_infra.py:39 Cisco OpenDNS)
            ["208.67.222.222", "blacklist", "", "jamesbrine",
             "DNS劫持", "2026-12-16T00:00:00", ""],
            # 非 infra 指控原样保留(宁少算:只排 curated 单址精确指控)
            ["82.165.104.10", "brute-force", "bruteforce",
             "pr0viehh", "SSH Brute-Force Honeypot Live",
             "2026-09-29T20:38:49", ""],
        ]
        src = OtxSubscribedSource(tmp_path)
        self._write_fixture(src._path, tmp_rows)
        assert src.infra_noise_filter is True
        with caplog.at_level(logging.INFO,
                             logger="ipdb._sources._infra_filter"):
            assert src.rebuild() == 1            # 208.67.222.222 载入面被排
        assert not src.query("208.67.222.222")   # 名册地址不再被本源指控
        rec = src.query("82.165.104.10")[0]      # 正常指控不受影响
        assert rec["verdict"] == "malicious"
        log = [r for r in caplog.records
               if "infra noise filter" in r.getMessage()]
        assert len(log) == 1
        assert "otx_subscribed" in log[0].getMessage()
        assert "208.67.222.222/32" in log[0].getMessage()   # 排除留痕

    def test_env_switch_off_restores_original_ingest(self, tmp_path, monkeypatch):
        from ipdb._sources._infra_filter import ENV_SWITCH

        raw_rows = [
            ["208.67.222.222", "blacklist", "", "jamesbrine",
             "DNS劫持", "2026-12-16T00:00:00", ""],
        ]
        src = OtxSubscribedSource(tmp_path)
        self._write_fixture(src._path, raw_rows)
        monkeypatch.setenv(ENV_SWITCH, "0")
        assert src.rebuild() == 1                # 关过滤 = 原样回算复原
        assert src.query("208.67.222.222")[0]["verdict"] == "malicious"
        # 注:过滤开 + 纯 curated 行的重建会撞 _lmdb 空纪元守卫
        # (zero records parsed but previous count was 1),排除面行为
        # 由上面的双行夹具钉住,这里只钉证据永不灭失面。


class TestPagingTakeAllAndDropCounting:
    """#1627(2026-12-20 所有者裁「修分页取全 + 超量丢弃计数告警」):

    - 多页合并:翻页直到两连空(订阅库尽头),全部 pulse 的指标入 CSV;
    - 早停(页帽/预算)必须带丢弃 pulse 数的结构化告警(dropped_pulses=N),
      上游 count 缺席时明写 unknown,不冒充 0;
    - 被丢弃的 pulse 的指标不得进 CSV(旧 100-page cap 静默蒸发行为的反锚)。
    """

    @staticmethod
    def _pulse(ip):
        return {"author_name": "pr0viehh",
                "name": "SSH Brute-Force Honeypot Live",
                "modified": "2026-10-01T00:00:00+00:00",
                "indicators": [{"type": "IPv4", "indicator": ip,
                                "role": "bruteforce",
                                "created": "2026-09-29T20:38:49"}]}

    @staticmethod
    def _pages(total, n):
        # n 个有脉冲的页 + 两连空页收尾;每页带 count=total(上游总量)
        pages = {i: {"count": total, "results": [TestPagingTakeAllAndDropCounting._pulse(f"10.0.0.{i}")]}
                 for i in range(1, n + 1)}
        pages[n + 1] = {"count": total, "results": []}
        pages[n + 2] = {"count": total, "results": []}
        return pages

    @staticmethod
    def _run(monkeypatch, tmp_path, pages):
        # 子类覆写 _fetch_json_page 而非 monkeypatch 私名(#557 patch 基线只降不升,
        # CI 实红 test_real_tree_matches_baseline assert 190 == 191 后改道)
        s = type("_FakePagedSource", (OtxSubscribedSource,), {
            "_fetch_json_page": lambda self, page, headers, token=None: pages.get(page),
        })(tmp_path)
        monkeypatch.setenv("OTX_API_KEY", "test-key")
        return s

    def _rows(self, s):
        return {r[0] for r in
                csv.reader(open(s._path, newline="", encoding="utf-8"))}

    def test_multi_page_merge_takes_all(self, monkeypatch, tmp_path, caplog):
        # 5 页全取:每页一 pulse,5 个 IP 都入 CSV
        s = self._run(monkeypatch, tmp_path, self._pages(total=5, n=5))
        s.download()
        assert self._rows(s) == {f"10.0.0.{i}" for i in range(1, 6)}
        assert "dropped_pulses" not in caplog.text   # 取全无丢弃告警

    def test_page_cap_stop_counts_dropped(self, monkeypatch, tmp_path, caplog):
        # 页帽=2、订阅 5 pulse:取 2 丢 3,告警带计数,丢的 IP 不进 CSV
        monkeypatch.setenv("OTX_SUBSCRIBED_MAX_PAGES", "2")
        s = self._run(monkeypatch, tmp_path, self._pages(total=5, n=5))
        s.download()
        assert self._rows(s) == {"10.0.0.1", "10.0.0.2"}
        assert "dropped_pulses=3 of 5" in caplog.text
        assert "page cap" in caplog.text

    def test_budget_stop_counts_dropped(self, monkeypatch, tmp_path, caplog):
        # 预算 0s:一页都取不到 → 上游 count 无从得知,丢弃数报 unknown
        # (0 taken;不冒充 0),仍 RuntimeError 快败
        monkeypatch.setenv("OTX_SUBSCRIBED_BUDGET_SECONDS", "0")
        s = self._run(monkeypatch, tmp_path, self._pages(total=3, n=3))
        import pytest
        with pytest.raises(RuntimeError, match="no IP indicators"):
            s.download()
        assert "dropped_pulses=unknown of ?" in caplog.text
        assert "budget" in caplog.text
        assert "0 taken" in caplog.text

    def test_unknown_total_reports_unknown(self, monkeypatch, tmp_path, caplog):
        # 上游不给 count(或非整数):丢弃数写 unknown,不冒充 0
        monkeypatch.setenv("OTX_SUBSCRIBED_MAX_PAGES", "2")
        pages = self._pages(total=5, n=5)
        for p in pages.values():
            del p["count"]
        s = self._run(monkeypatch, tmp_path, pages)
        s.download()
        assert "dropped_pulses=unknown" in caplog.text

    def test_blocked_pages_not_double_counted(self, monkeypatch, tmp_path, caplog):
        # 504 挡掉的页已计入 blocked,丢弃数 = total - taken - blocked,不重复算
        monkeypatch.setenv("OTX_SUBSCRIBED_MAX_PAGES", "3")
        pages = self._pages(total=4, n=4)
        pages[2] = None   # 第 2 页挡掉(重试后仍败 → blocked)
        monkeypatch.setattr(
            "ipdb._sources.otx_subscribed.sleep_backoff", lambda *a, **k: None)
        s = self._run(monkeypatch, tmp_path, pages)
        s.download()
        assert self._rows(s) == {"10.0.0.1", "10.0.0.3"}
        assert "dropped_pulses=1 of 4" in caplog.text
        assert "1 blocked pages" in caplog.text
