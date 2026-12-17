"""scripts/honeypot_share/threatfox_share.py 的单测(#1224 第一刀)。

跑法(backend/): python -m pytest ../scripts/honeypot_share -q
(与 scripts 门 pytest ../scripts -q 同一道收集)。

覆盖:dry-run 输出形状 / 去重台账(同指纹跳过、内容变化放行)/
curated+reserved+蜜罐本机+CDN 排除面 / 冻结契约与 honyport.py 逐字一致 /
缺 THREATFOX_AUTH_KEY 拒发。全部纯本地夹具,零网络。
"""
import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import threatfox_share as ts  # noqa: E402

REPO = HERE.parent.parent
HONYPORT_SRC = REPO / "backend" / "ipdb" / "_sources" / "honyport.py"

CSV_HEADER = "# generated_at=2026-12-16T03:10:00Z\n# a\n# b\n# c\n# d\n"


def write_aggregate(d: Path, rows, day="2026-12-16") -> Path:
    p = d / f"honeypot-observed-{day}.csv"
    lines = [CSV_HEADER, ts._COLUMNS] + list(rows)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def write_techniques(d: Path, ips: dict, day="2026-12-16") -> Path:
    p = d / f"honeypot_techniques-{day}.json"
    p.write_text(json.dumps(
        {"date": day, "ips": {
            ip: {k: [] for k in sorted(ts._TECHNIQUES_IP_KEYS)} | extra
            for ip, extra in ips.items()}},
        ensure_ascii=False), encoding="utf-8")
    return p


def payload_line(ip="1.2.3.4", sha=None, port=8080, url=None,
                 kind="alert", action="http_request", tags=None) -> str:
    """真实 php2shell 事件形状(第二刀修正:动作在 event.action 下,
    照新机样本结构手写,IP 用公网测试地址)。"""
    sha = sha or hashlib.sha256(b"payload").hexdigest()
    url = url or f"http://{ip}:{port}/x.php"
    return json.dumps({
        "@timestamp": "2026-12-16T01:00:00Z",
        "event": {"kind": kind, "action": action},
        "tags": tags if tags is not None else [],
        "source": {"ip": ip},
        "url": {"original": url},
        "http": {"request": {"body": {"stored": {
            "sha256": sha, "path": f"bodies/{sha}.bin.gz"}}}}},
        ensure_ascii=False)


@pytest.fixture
def aggregate(tmp_path):
    write_aggregate(tmp_path, [
        "1.2.3.4,2026-12-16T01:00:00Z,2026-12-16T02:00:00Z,ssh,10",
        "5.6.7.8,2026-12-16T01:00:00Z,2026-12-16T02:00:00Z,http,3",
        "9.9.9.9,2026-12-16T01:00:00Z,2026-12-16T02:00:00Z,ssh,7",
    ])
    write_techniques(tmp_path, {
        "1.2.3.4": {"services": [
            "evt1/CVE-2026-109618,CVE-2026-109619"]},
        "5.6.7.8": {"services": ["evt2/CVE-2026-109620"]}})
    # 9.9.9.9:events 够但 techniques 无 CVE → P2-5 收窄后不进待裁档
    return tmp_path


def run(aggregate, tmp_path, **kw):
    out = tmp_path / "dryrun.jsonl"
    ledger = tmp_path / "sent-ledger.jsonl"
    summary = ts.run_pipeline(
        aggregate, out, ledger,
        php2shell_events=kw.get("php2shell_events"),
        cdn_ranges_path=kw.get("cdn_ranges"),
        min_events=kw.get("min_events"))
    records = [json.loads(l) for l in
               out.read_text(encoding="utf-8").splitlines() if l.strip()]
    return summary, records, ledger


# ── 冻结契约与 honyport.py 单源点逐字一致 ────────────────────

def test_frozen_contract_matches_honyport_source():
    src = HONYPORT_SRC.read_text(encoding="utf-8")
    for ours, pattern in (
            (ts._COLUMNS, r'^_COLUMNS = "([^"]+)"'),
            (ts._DATE_RE.pattern,
             r'^_DATE_RE = re\.compile\(r"([^"]+)"\)'),
            (ts._AGGREGATE_NAME_RE.pattern,
             r'^_AGGREGATE_NAME_RE = re\.compile\(\s*r"([^"]+)"\)'),
            (ts._TECHNIQUES_NAME_RE.pattern,
             r'_TECHNIQUES_NAME_RE = re\.compile\(\s*r"([^"]+)"\)'),
            (ts._CVE_RE.pattern,
             r'^_CVE_RE = re\.compile\(r"([^"]+)"\)')):
        m = re.search(pattern, src, re.M)
        assert m, f"honyport.py literal not found for {pattern}"
        assert m.group(1) == ours, f"contract drift: {ours!r}"
    m = re.search(r"_TECHNIQUES_IP_KEYS = frozenset\(\{(.*?)\}\)", src, re.S)
    assert m, "honyport.py key set literal not found"
    src_keys = frozenset(re.findall(r'"([a-z_]+)"', m.group(1)))
    assert src_keys == ts._TECHNIQUES_IP_KEYS


def test_curated_module_is_backend_source():
    # 单源点:装载的必须就是 backend/ipdb/_curated_infra.py(路径可追溯)
    mod = ts.load_backend_module("_curated_infra")
    assert str(mod.__file__).endswith("backend/ipdb/_curated_infra.py")
    assert len(mod.addresses()) >= 62  # #1222 教训面规模(设计稿 ③)


# ── 取数段 ───────────────────────────────────────────────────

def test_load_aggregate_fail_loud(aggregate):
    p = write_aggregate(aggregate, ["1.2.3.4,a,b,ssh,1"], day="2026-12-15")
    text = p.read_text(encoding="utf-8").replace(ts._COLUMNS, "ip,x", 1)
    p.write_text(text, encoding="utf-8")
    with pytest.raises(ts.ShareError, match="bad column header"):
        ts.load_aggregate(p)


def test_load_aggregate_bad_row_fail_loud(tmp_path):
    p = write_aggregate(tmp_path, ["1.2.3.4,only,three"])
    with pytest.raises(ts.ShareError, match="want 5 columns"):
        ts.load_aggregate(p)


def test_load_techniques_bad_keyset_fail_loud(tmp_path):
    p = tmp_path / "honeypot_techniques-2026-12-16.json"
    p.write_text(json.dumps({"date": "2026-12-16",
                             "ips": {"1.2.3.4": {"services": []}}}))
    with pytest.raises(ts.ShareError, match="key set mismatch"):
        ts.load_techniques(p)


def test_load_techniques_cve_extraction(aggregate):
    tech = ts.load_techniques(
        aggregate / "honeypot_techniques-2026-12-16.json")
    assert tech["1.2.3.4"]["cves"] == [
        "CVE-2026-109618", "CVE-2026-109619"]


def test_load_payload_events_port_and_skip(tmp_path):
    # 第二刀:事件行换真实形状(event.action 在场),非 http_request 跳过
    p = tmp_path / "events.jsonl"
    p.write_text("\n".join([
        payload_line(),                            # 带端口 → 收
        payload_line(url=f"http://5.6.7.8/x"),  # 无端口 → port None
        payload_line(action="connection_dropped"),  # 非 http_request → 跳
        "{bad json",                               # 坏行 fail-loud
    ]), encoding="utf-8")
    with pytest.raises(ts.ShareError, match="bad JSON"):
        ts.load_payload_events(p)
    p.write_text("\n".join(p.read_text().splitlines()[:-1]) + "\n")
    evs = ts.load_payload_events(p)
    assert len(evs) == 2
    assert evs[0]["port"] == 8080 and evs[1]["port"] is None


def test_load_php2shell_events_missing_action_fails_loud(tmp_path):
    # 第二刀:行里缺 event.action / event.kind 报 ShareError(格式变了
    # 要响,不静默返回空 —— 任务书 3.1 节事故的防线)
    p = tmp_path / "events.jsonl"
    p.write_text(json.dumps({
        "event": {"kind": "alert"}, "source": {"ip": "1.2.3.4"},
        "url": {"original": "http://1.2.3.4/x"}}) + "\n", encoding="utf-8")
    with pytest.raises(ts.ShareError, match="missing event.action"):
        ts.load_php2shell_events(p)
    p.write_text(json.dumps({"action": "http_request",  # 第一刀误读的旧形状
                             "source": {"ip": "1.2.3.4"}}) + "\n",
                 encoding="utf-8")
    with pytest.raises(ts.ShareError, match="missing event.action"):
        ts.load_php2shell_events(p)


# ── 排除面(逐条)────────────────────────────────────────────

def make_events_file(tmp_path, ip):
    p = tmp_path / "events.jsonl"
    p.write_text(payload_line(ip=ip) + "\n", encoding="utf-8")
    return p


def test_reject_curated_infra_ip(tmp_path, aggregate):
    # curated 名单真源里的一个真实地址(#1222 教训:8.8.8.8 在册)
    curated_ip = "8.8.8.8"
    write_aggregate(aggregate, [f"{curated_ip},a,b,dns,5"])
    summary, records, _ = run(aggregate, tmp_path,
                              php2shell_events=make_events_file(
                                  tmp_path, curated_ip))
    assert summary["stats"]["rejected_curated_infra"] == 2  # hash+ip:port
    assert records == []


def test_reject_reserved_ip(tmp_path, aggregate):
    summary, records, _ = run(aggregate, tmp_path,
                              php2shell_events=make_events_file(
                                  tmp_path, "10.0.0.5"))
    assert summary["stats"]["rejected_reserved"] == 2
    assert records == []


def test_reject_honeypot_self_ip(tmp_path, aggregate):
    summary, records, _ = run(aggregate, tmp_path,
                              php2shell_events=make_events_file(
                                  tmp_path, "203.88.116.84"))
    assert summary["stats"]["rejected_honeypot_self"] == 2
    assert records == []


def test_reject_cdn_range(tmp_path, aggregate):
    cdn = tmp_path / "cdn.csv"
    cdn.write_text("1.2.3.0/24,TestCDN\n", encoding="utf-8")
    summary, records, _ = run(aggregate, tmp_path,
                              php2shell_events=make_events_file(
                                  tmp_path, "1.2.3.4"),
                              cdn_ranges=cdn)
    assert summary["stats"]["rejected_cdn_range"] == 2
    assert records == []


# ── dry-run 输出形状 ─────────────────────────────────────────

def test_dryrun_shape_payload_tier(tmp_path, aggregate):
    ev = tmp_path / "events.jsonl"
    sha = hashlib.sha256(b"payload").hexdigest()
    ev.write_text(payload_line(sha=sha), encoding="utf-8")
    summary, records, _ = run(aggregate, tmp_path, php2shell_events=ev)
    assert summary["stats"]["emitted"] == 2
    kinds = {r["ioc_type"] for r in records}
    assert kinds == {"hash_file", "ip:port"}
    for r in records:
        assert r["platform"] == "threatfox"
        assert r["malware"] is None
        assert any("malware" in n for n in r["needs_owner"])
        body = r["request_body"]
        assert body["query"] == "submit_ioc"
        assert body["threat_type"] == "payload_delivery"
        assert body["iocs"] == [r["ioc"]]
    hashes = {r["ioc"] for r in records if r["ioc_type"] == "hash_file"}
    assert hashes == {sha}
    ports = {r["ioc"] for r in records if r["ioc_type"] == "ip:port"}
    assert ports == {"1.2.3.4:8080"}


def test_dryrun_interactive_tier_needs_min_events_flag(tmp_path, aggregate):
    # 缺省:CSV 交互 IP 不进 ThreatFox(Confirmed-only 硬约束 + ④-1 待裁)
    summary, records, _ = run(aggregate, tmp_path)
    assert summary["stats"]["emitted"] == 0 and records == []
    # 显式给阈值才带出,且只带 techniques 里有 CVE 的交互 IP(P2-5 收窄)
    summary, records, _ = run(aggregate, tmp_path, min_events=2)
    ips = {r["ioc"].rsplit(":", 1)[0] for r in records}
    assert "5.6.7.8" in ips       # total_events=3 ≥ 2 且有 CVE
    assert "9.9.9.9" not in ips   # total_events=7 但无 CVE → 不带出
    assert all(r["request_body"] is None for r in records
               if r["ioc"].rsplit(":", 1)[0] == "5.6.7.8")


# ── 去重台账 ─────────────────────────────────────────────────

def test_ledger_dedup_same_fingerprint_skip(tmp_path, aggregate):
    ev = tmp_path / "events.jsonl"
    ev.write_text(payload_line(), encoding="utf-8")
    s1, r1, ledger = run(aggregate, tmp_path, php2shell_events=ev)
    assert s1["stats"]["emitted"] == 2
    # 第一轮只写了 action="dry-run" 的行;把同一批标记为已 sent
    rows = [json.loads(l) for l in
            ledger.read_text(encoding="utf-8").splitlines() if l.strip()]
    with ledger.open("a", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps({**row, "action": "sent"}) + "\n")
    # 第二轮:同内容 → sent 台账指纹命中,全跳
    s2, r2, _ = run(aggregate, tmp_path, php2shell_events=ev)
    assert s2["stats"]["rejected_ledger_dedup"] == 2
    assert r2 == []


def test_ledger_dryrun_rows_do_not_block(tmp_path, aggregate):
    # P1-1 裁决:dry-run 不算「发过」。台账只有 dry-run 行时,
    # 同指纹第二轮照常带出(否则第三刀真发会被整批跳掉)。
    ev = tmp_path / "events.jsonl"
    ev.write_text(payload_line(), encoding="utf-8")
    s1, _, ledger = run(aggregate, tmp_path, php2shell_events=ev)
    actions = {json.loads(l)["action"] for l in
               ledger.read_text(encoding="utf-8").splitlines() if l.strip()}
    assert actions == {"dry-run"}
    s2, r2, _ = run(aggregate, tmp_path, php2shell_events=ev)
    assert s2["stats"]["rejected_ledger_dedup"] == 0
    assert s2["stats"]["emitted"] == 2
    assert len(r2) == 2


def test_same_run_duplicate_emitted_once(tmp_path, aggregate):
    # P1-2:同一轮里完全相同的事件只出一条,计入 rejected_same_run
    ev = tmp_path / "events.jsonl"
    ev.write_text(payload_line() + "\n" + payload_line() + "\n",
                  encoding="utf-8")
    summary, records, _ = run(aggregate, tmp_path, php2shell_events=ev)
    assert summary["stats"]["emitted"] == 2       # hash + ip:port 各一条
    assert summary["stats"]["rejected_same_run"] == 2  # 重复行两类各一
    iocs = [r["ioc"] for r in records]
    assert len(iocs) == len(set(iocs))            # 输出里无重复


def test_fingerprint_event_scope(tmp_path, aggregate):
    # P2-1/P2-6:ip:port 指纹只按 IOC 字符串(换载荷不重发同一 ip:port);
    # hash_file 指纹仍跟内容走(新载荷 = 新事件)
    ev1 = {"kind": "ip:port", "ip": "1.2.3.4", "port": 8080,
           "sha256": "a" * 64, "sample_path": "bodies/a.gz",
           "url": "http://1.2.3.4:8080/x.php"}
    ev1_new_payload = {**ev1, "sha256": "b" * 64}
    assert ts.fingerprint_event(ev1) == ts.fingerprint_event(ev1_new_payload)
    ev2 = {"kind": "hash_file", "sha256": "a" * 64,
           "sample_path": "bodies/a.bin.gz"}
    ev2_new_payload = {**ev2, "sha256": "b" * 64}
    assert ts.fingerprint_event(ev2) != ts.fingerprint_event(ev2_new_payload)


def test_classify_reject_ipv6_reserved():
    # P2-2:backend _reserved.py 只盖 IPv4,IPv6 用 not is_global 兜底
    for ip in ("::1", "fc00::1", "fe80::1"):
        assert ts.classify_reject(ip, frozenset(), []) == "reserved"


def test_reject_ipv6_reserved_in_pipeline(tmp_path, aggregate):
    ev = tmp_path / "events.jsonl"
    ev.write_text(payload_line(ip="::1"), encoding="utf-8")
    summary, records, _ = run(aggregate, tmp_path, php2shell_events=ev)
    assert summary["stats"]["rejected_reserved"] == 2
    assert records == []


def test_ledger_allows_new_content(tmp_path, aggregate):
    ev = tmp_path / "events.jsonl"
    sha = hashlib.sha256(b"payload-v1").hexdigest()
    ev.write_text(payload_line(sha=sha), encoding="utf-8")
    run(aggregate, tmp_path, php2shell_events=ev)
    # 内容变化(新载荷)→ 指纹变 → 允许重发
    sha2 = hashlib.sha256(b"payload-v2").hexdigest()
    ev.write_text(payload_line(sha=sha2), encoding="utf-8")
    s2, r2, _ = run(aggregate, tmp_path, php2shell_events=ev)
    assert s2["stats"]["emitted"] == 2
    assert {r["ioc"] for r in r2 if r["ioc_type"] == "hash_file"} == {sha2}


# ── 发送段:缺 key 拒跑 ──────────────────────────────────────

def test_submit_refuses_without_key():
    with pytest.raises(ts.ShareError, match="THREATFOX_AUTH_KEY"):
        ts.submit_threatfox({"query": "submit_ioc"}, None)


def test_submit_refuses_even_with_key_first_cut():
    with pytest.raises(ts.ShareError, match="第一刀不实现真发"):
        ts.submit_threatfox({"query": "submit_ioc"}, "some-key")


def test_cli_rejects_bad_aggregate(tmp_path, capsys):
    rc = ts.main(["--aggregate-dir", str(tmp_path), "--out",
                  str(tmp_path / "o.jsonl"), "--ledger",
                  str(tmp_path / "l.jsonl")])
    assert rc == 1
    assert "no matching file" in capsys.readouterr().err


def test_cli_rejects_negative_min_events(tmp_path, capsys):
    # P2-5:负数阈值直接拒,不静默当 0 用
    with pytest.raises(SystemExit):
        ts.main(["--aggregate-dir", str(tmp_path), "--out",
                 str(tmp_path / "o.jsonl"), "--ledger",
                 str(tmp_path / "l.jsonl"), "--min-events", "-1"])
    assert "非负" in capsys.readouterr().err
