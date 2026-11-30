from ipdb._sources.dataplane import DataplaneSource

# Concatenation of three dataplane.org signal files (sshpwauth + telnetlogin +
# dnsrd), each with its own comment header — download() merges them into one
# file, and the `category` column disambiguates the signal per row.
_SAMPLE = (
    "# Dataplane.org - for operators, by operators\n"
    "# sshpwauth\n"
    "# 2026-07-28 12:00 - 2026-08-04 12:00\n"
    "#\n"
    "174          |  COGENT-174 - Cogent Communicat  |  149.13.96.133    |  2026-08-04 10:13:29  |  sshpwauth\n"
    "not-an-ip-row |  Bad AS  |  999.999.999.999  |  2026-08-04 10:00:00  |  sshpwauth\n"
    "# telnetlogin block\n"
    "5            |  SYMBOLICS - WFA Group LLC       |  201.216.86.55    |  2026-08-03 14:02:49  |  telnetlogin\n"
    "# dnsrd block\n"
    "174          |  COGENT-174 - Cogent Communicat  |  170.75.162.201   |  2026-07-31 19:52:41  |  dnsrd\n"
)


def test_dataplane_loads_three_signals_with_per_row_classification(tmp_path):
    (tmp_path / "dataplane.txt").write_text(_SAMPLE)
    s = DataplaneSource(data_dir=tmp_path)
    assert s.rebuild() == 3   # 3 valid IPs; malformed row + comments dropped

    ssh = s.query("149.13.96.133")[0]
    assert ssh["classification_type"] == "brute-force"
    assert ssh["native_categories"] == ["sshpwauth"]
    assert "native_type" not in ssh.get("extra", {})
    assert ssh["asn"] == 174
    assert ssh["as_name"] == "COGENT-174 - Cogent Communicat"
    assert ssh["last_seen"] == "2026-08-04 10:13:29"

    telnet = s.query("201.216.86.55")[0]
    assert telnet["classification_type"] == "brute-force"
    assert telnet["native_categories"] == ["telnetlogin"]
    assert "native_type" not in telnet.get("extra", {})

    dns = s.query("170.75.162.201")[0]
    assert dns["classification_type"] == "scanner"
    assert dns["native_categories"] == ["dnsrd"]
    assert "native_type" not in dns.get("extra", {})

    assert s.query("203.0.113.42") == {}   # not in feed


def test_dataplane_new_signal_categories_map(tmp_path):
    lines = "\n".join([
        "# test",
        "174 |  COGENT-174 - Cogent  |  154.3.40.77  |  2026-08-22 00:31:31  |  sipquery",
        "174 |  COGENT-174 - Cogent  |  154.3.40.78  |  2026-08-22 00:31:31  |  sipregistration",
        "174 |  COGENT-174 - Cogent  |  207.90.244.10  |  2026-08-22 14:39:14  |  smtpgreet",
        # #686 三行夹具逐字抄自 2026-11-30 全量存证
        # (docs/reports/2026-11-30-add-sources-mw/dataplane-20261130/),行尾对齐空格照抄
        "7552         |  VIETEL-AS-AP - Viettel Group    |  171.225.223.108  |  2026-11-30 00:04:58  |  dnsrdany",
        "14           |  COLUMBIA-GW - Columbia Univers  |  128.59.65.44     |  2026-11-30 01:33:15  |  sshclient",
        "174          |  COGENT-174 - Cogent Communicat  |  104.153.208.185  |  2026-11-30 10:56:05  |  vncrfb",
        # sshclient 是本源第一个带成规模 v6 行的信号(576 行),夹具抄存证 sshclient.txt:2692
        "6939         |  HURRICANE - Hurricane Electric  |  2001:470:1:332::157  |  2026-11-26 04:10:14  |  sshclient",
    ])
    (tmp_path / "dataplane.txt").write_text(lines)
    s = DataplaneSource(data_dir=tmp_path)
    s.rebuild()
    assert s.query("154.3.40.77")[0]["classification_type"] == "brute-force"
    assert s.query("154.3.40.78")[0]["classification_type"] == "brute-force"
    assert s.query("207.90.244.10")[0]["classification_type"] == "scanner"
    assert s.query("154.3.40.77")[0]["native_categories"] == ["sipquery"]
    # #686:三个新信号都归 scanner(探测行为);native_categories 存信号名原词
    assert s.query("171.225.223.108")[0]["classification_type"] == "scanner"
    assert s.query("171.225.223.108")[0]["native_categories"] == ["dnsrdany"]
    assert s.query("128.59.65.44")[0]["classification_type"] == "scanner"
    assert s.query("128.59.65.44")[0]["native_categories"] == ["sshclient"]
    assert s.query("104.153.208.185")[0]["classification_type"] == "scanner"
    assert s.query("104.153.208.185")[0]["native_categories"] == ["vncrfb"]
    # v6 行按键后缀 /128 入库,查询命中且信号名原词
    v6 = s.query("2001:470:1:332::157")
    assert len(v6) == 1 and v6[0]["classification_type"] == "scanner"
    assert v6[0]["native_categories"] == ["sshclient"]


def test_dataplane_signals_dict_has_eleven_feeds():
    from ipdb._sources.dataplane import DataplaneSource
    assert set(DataplaneSource.SIGNALS) == {
        "sshpwauth", "telnetlogin", "dnsrd",
        "sipquery", "sipregistration", "smtpgreet",
        "smtpdata", "ntpmode7",
        "dnsrdany", "sshclient", "vncrfb"}


def test_dataplane_signals_order_new_signals_at_tail():
    """#686:download() 按 SIGNALS 顺序拼接,新信号放表尾 → 旧 8 份在
    dataplane.txt 里的先后顺序不变。"""
    old_eight = ["sshpwauth", "telnetlogin", "dnsrd", "sipquery",
                 "sipregistration", "smtpgreet", "smtpdata", "ntpmode7"]
    assert list(DataplaneSource.SIGNALS)[:8] == old_eight
    assert list(DataplaneSource.SIGNALS)[-3:] == ["dnsrdany", "sshclient", "vncrfb"]


def test_dataplane_map_and_signals_stay_in_sync():
    """#686 最该有的测试:SIGNALS 加了信号而 DATAPLANE_MAP 没加(或反过来)
    时,上万行会在 harvest() 落 other 并告警——两处必须同票改。"""
    from ipdb._sources.dataplane import DATAPLANE_MAP
    assert set(DataplaneSource.SIGNALS) == set(DATAPLANE_MAP)


def test_dataplane_same_ip_two_signals_two_evidence_not_self_corroboration(tmp_path):
    """#686:同一地址在两个信号下 = 两条证据(证据保留,不算自我印证——
    同一源的多条观测从不互相印证,#523 的同款口径)。rebuild() 计数
    只多 1(同一个 CIDR 键),但 query() 返回 2 条证据,分类同 scanner、
    native_categories 不同。"""
    lines = "\n".join([
        "# test",
        "174          |  COGENT-174 - Cogent Communicat  |  170.75.162.201   |  2026-07-31 19:52:41  |  dnsrd",
        "7552         |  VIETEL-AS-AP - Viettel Group    |  170.75.162.201   |  2026-11-30 00:04:58  |  dnsrdany",
    ])
    (tmp_path / "dataplane.txt").write_text(lines)
    s = DataplaneSource(data_dir=tmp_path)
    assert s.rebuild() == 1   # 同一 CIDR 键
    hits = s.query("170.75.162.201")
    assert len(hits) == 2     # 两条证据
    assert {h["native_categories"][0] for h in hits} == {"dnsrd", "dnsrdany"}
    assert all(h["classification_type"] == "scanner" for h in hits)


# ── download 部分失败语义(SA-F1,A1/Task 3)──

_OK = {"sshpwauth", "telnetlogin"}   # 模拟仅存的两路信号


def _fake_get(urls: dict):
    def _get(url, **kw):
        if url not in urls:
            raise RuntimeError(f"fetch failed: {url}")
        return urls[url]
    return _get


def test_download_partial_failure_writes_ok_parts_and_flags(tmp_path):
    """部分失败:成功 parts join 原子写(join 文件无法新旧混合,缩水窗口由
    scheduler 的 done-但-部分失败 backoff 封顶,计划已裁)+ 失败信号名
    记 last_partial_failure。"""
    from unittest.mock import patch
    from ipdb._source_base import Source
    from ipdb._sources.dataplane import DataplaneSource
    s = DataplaneSource(data_dir=tmp_path)
    urls = {
        f"https://dataplane.org/signals/{n}.txt":
            f"174|A|10.0.{i}.1|2026-10-07 00:00:00|{n}\n".encode()
        for i, n in enumerate(sorted(_OK))}
    with patch.object(Source, "_http_get", side_effect=_fake_get(urls)):
        s.download()
    content = (tmp_path / "dataplane.txt").read_text()
    assert "10.0.0.1" in content and "10.0.1.1" in content   # 成功 parts 落盘
    assert s.last_partial_failure == [
        n for n in DataplaneSource.SIGNALS if n not in _OK]


def test_download_all_signals_failed_raises_and_keeps_old_file(tmp_path):
    """全挂 raise 保留;join 文件全程不被触碰(旧证据字节级保留)。"""
    import pytest
    from unittest.mock import patch
    from ipdb._source_base import Source
    from ipdb._sources.dataplane import DataplaneSource
    s = DataplaneSource(data_dir=tmp_path)
    old = b"174|A|1.2.3.4|2026-10-01 00:00:00|sshpwauth\n"
    s._path.write_bytes(old)
    with patch.object(Source, "_http_get",
                      side_effect=RuntimeError("net down")):
        with pytest.raises(RuntimeError, match="all signals failed"):
            s.download()
    assert s._path.read_bytes() == old
    assert len(s.last_partial_failure) == len(DataplaneSource.SIGNALS)


def test_dataplane_smtpdata_spam_and_ntpmode7_scanner(tmp_path):
    """2026-09-05 修正( dataplane.org 文件头实证):ntpmode7 列的是
    "sending NTP mode 7 requests" 的源 IP——探测方(为找 DDoS 放大器而
    扫 monlist),非被探测的开放 NTP 服务(RSIT DDoS Amplifier 的定义
    对象)。改归 scanner/malicious(此前误读为 victim 侧反射器,归
    vulnerable-system/informational)。smtpdata 维持 spam:DATA = 实际
    投递报文体(非 EXPN/RCPT 探测),与 IntelMQ 官方 parser 的 scanner
    是有意分歧(数据头实测 "SMTP clients sending DATA commands")。"""
    lines = "\n".join([
        "# test",
        "2018 |  Tertiary Education  |  146.64.140.28  |  2026-09-04 09:04:07  |  smtpdata",
        "4134 |  CHINANET-BACKBONE  |  113.95.143.91  |  2026-08-31 06:33:52  |  ntpmode7",
        "5 |  SYMBOLICS - WFA  |  201.216.86.55  |  2026-08-03 14:02:49  |  telnetlogin",
    ])
    (tmp_path / "dataplane.txt").write_text(lines)
    s = DataplaneSource(data_dir=tmp_path)
    s.rebuild()
    smtp = s.query("146.64.140.28")[0]
    assert smtp["classification_type"] == "spam"
    assert smtp["verdict"] == "malicious"
    ntp = s.query("113.95.143.91")[0]
    assert ntp["classification_type"] == "scanner"
    assert ntp["verdict"] == "malicious"
    telnet = s.query("201.216.86.55")[0]
    assert telnet["classification_type"] == "brute-force"
    assert telnet["verdict"] == "malicious"
