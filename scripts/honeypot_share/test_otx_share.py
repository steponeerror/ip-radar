"""scripts/honeypot_share/otx_share.py 的单测(#1224 第二刀)。

跑法(backend/): python -m pytest ../scripts/honeypot_share -q

网络只经 otx_share.http_request 一个函数,测试把它换成假的传进去;同时
把 otx_share._urlopen 换成一调用就抛错的桩 —— 谁不小心发了真请求测试就
红(任务书 6 节第 10 步)。时间用参数传进去,全程零真实网络。
"""
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import threatfox_share as ts  # noqa: E402
import otx_share as ox  # noqa: E402

# 防真请求:模块顶把真 urlopen 换成桩(任务书第 10 步)。抛 BaseException
# 派生异常,http_request 的 except Exception 吞不掉(P2-4,#1314 评审)
class RealNetworkCall(BaseException):
    pass


ox._urlopen = lambda *a, **kw: (_ for _ in ()).throw(
    RealNetworkCall("real network call attempted in tests"))

NOW = datetime(2026, 12, 17, 4, 30, 0, tzinfo=timezone.utc)
# 运行日按宿主本地日期派生(#1381 评审 P2-1):生产 run_round 用
# now.astimezone() 的宿主本地日期找聚合/技术件,种子文件日期必须同口径,
# 否则非 UTC 宿主上走种子的用例集体误判 stale_aggregate(2026-12-18
# 实测 TZ=Etc/GMT+6 下 43 条红,根因在种子层字面日期,不在四条显式
# today=DAY 的用例——评审原预测漏看了这一层)。
DAY = NOW.astimezone().strftime("%Y-%m-%d")


@pytest.fixture(autouse=True)
def _freeze_ox_clock(monkeypatch):
    # #1381(#1380 评审 P2-3):ox.main --health 等入口的缺省时钟是真实
    # 时间(health_check 在 now is None 时取 datetime.now),夹具的 NOW
    # 固定在 2026-12-17,真实时间越过 NOW+30h 后整类入口用例会集体变红
    # (2026-12-18 实炸一次)。模块级把 ox.datetime 钉在 NOW,一次清掉
    # 同结构炸弹;显式传 now=NOW 的路径不受影响;run_round 和
    # delete_recorded_pulse 给台账行写时间戳的 datetime.now(timezone.utc)
    # 也一并变成 NOW,现无断言依赖(#1381 评审 P3-1)。
    class _FrozenNow(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW

    monkeypatch.setattr(ox, "datetime", _FrozenNow)
CSV_HEADER = ("# generated_at=2026-12-17T02:23:56Z\n# a\n# b\n# c\n"
              "# d\n")
KEY = "SECRET"


def write_aggregate(d: Path, rows, day=DAY) -> Path:
    p = d / f"honeypot-observed-{day}.csv"
    lines = [CSV_HEADER, ts._COLUMNS] + list(rows)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def write_techniques(d: Path, ips: dict, day=DAY) -> Path:
    p = d / f"honeypot_techniques-{day}.json"
    p.write_text(json.dumps(
        {"date": day, "ips": {
            ip: {k: [] for k in sorted(ts._TECHNIQUES_IP_KEYS)} | extra
            for ip, extra in ips.items()}}, ensure_ascii=False),
        encoding="utf-8")
    return p


def payload_line(ip, kind="alert", action="http_request",
                 tags=("exploit.code_in_request",), port=8080):
    return json.dumps({
        "@timestamp": "2026-12-17T01:00:00Z",
        "event": {"kind": kind, "action": action},
        "tags": list(tags),
        "source": {"ip": ip},
        "url": {"original": f"http://{ip}:{port}/x.php"},
        "http": {"request": {"body": {"stored": {
            "sha256": hashlib.sha256(ip.encode()).hexdigest(),
            "path": f"bodies/x.bin.gz"}}}}}, ensure_ascii=False)


def write_events(d: Path, lines) -> Path:
    p = d / "events.jsonl"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


class FakeHttp:
    """假网络层:按序返回 (status, parsed) 或抛 OTXNetworkError;
    记录每次 (method, url, body) 供断言。"""

    def __init__(self, responses=(), errors=()):
        self.calls = []
        self.bodies = []
        self.responses = list(responses)   # popped per call
        self.errors = list(errors)         # popped per call

    def __call__(self, method, url, api_key, body=None,
                 timeout=ox.HTTP_TIMEOUT_SECONDS):
        self.calls.append((method, url))
        self.bodies.append(body)
        if self.errors:
            raise ox.OTXNetworkError(self.errors.pop(0))
        if not self.responses:
            raise AssertionError(f"unexpected network call: {method} {url}")
        status, parsed = self.responses.pop(0)
        return status, parsed, ""


def _d1(tmp_path, name="ev1"):
    d = tmp_path / name
    d.mkdir(exist_ok=True)
    return d


def run_round(tmp_path, fake=None, send=False, events=None, **kw):
    agg = kw.pop("aggregate", None) or tmp_path / "aggregate"
    ev = events if events is not None else write_events(
        tmp_path, [payload_line("1.2.3.4")])
    cdn = kw.pop("cdn", None)
    if cdn is None:
        cdn = tmp_path / "cdn.csv"
        cdn.write_text("45.147.11.0/24,TestCDN\n", encoding="utf-8")
    pre_dryrun = kw.pop("pre_dryrun", True)
    fake = fake or FakeHttp([(200, {"id": "pulse-1"})])
    if send and pre_dryrun:
        # 运营节拍:先 dry-run 写台账,再开真发(三道闸之一:台账必须在)
        ox.run_round(agg, ev, tmp_path, cdn, send=False, api_key=KEY,
                     now=NOW, sleep_fn=lambda s: None, http=FakeHttp(),
                     **kw)
    row = ox.run_round(agg, ev, tmp_path, cdn, send=send, api_key=KEY,
                       now=NOW, sleep_fn=lambda s: None, http=fake, **kw)
    return row, fake


def seed_fixture(tmp_path, mid_ips=("45.147.10.9",), high_ips=("1.2.3.4",)):
    """中档:total_events>=5 且 techniques 有 CVE;高档:事件 alert +
    exploit.code_in_request。返回 (aggregate_dir, events_path)。"""
    agg = tmp_path / "aggregate"
    agg.mkdir()
    rows = [f"{ip},2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,7"
            for ip in mid_ips]
    if not rows:
        rows = ["45.147.10.200,2026-12-17T01:00:00Z,"
                "2026-12-17T02:00:00Z,ssh,1"]  # 无 CVE 且事件数 1,不进
    write_aggregate(agg, rows)
    write_techniques(agg, {
        ip: {"services": ["evt1/CVE-2024-1234"]} for ip in mid_ips})
    ev = write_events(tmp_path, [payload_line(ip) for ip in high_ips])
    return agg, ev


# ── 1. 两档的挑选 ─────────────────────────────────────────────

def test_tier_selection(tmp_path):
    # 高档 2 个;只有扫描器 UA 标签的 3 个 IP 不进(alert 但标签不对);
    # CVE 够 5 次的进,4 次的不进,只有命令没有 CVE 的不进
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9", "45.147.10.10"),
                           high_ips=("1.2.3.4", "5.6.7.8"))
    rows = [
        "1.2.3.4,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,7",                 # 高档同时也在聚合件(both)
        "5.6.7.8,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,7",
        "45.147.10.9,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,7",                 # 中档进
        "45.147.10.10,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,4",                # 事件数 4 → 不进
        "45.147.10.11,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,9",                # 无 CVE → 不进
    ]
    write_aggregate(agg, rows)
    write_techniques(agg, {
        ip: {"services": ["evt1/CVE-2024-1234"]}
        for ip in ("1.2.3.4", "5.6.7.8", "45.147.10.9", "45.147.10.10")})
    # 45.147.10.11 有事件无 CVE(techniques 里不给它),只有命令的不进
    scanner = [payload_line(ip, tags=("http.scanner_user_agent",
                                      "php2shell.upload_progress_field"))
               for ip in ("100.100.100.1", "100.100.100.2",
                          "100.100.100.3")]
    ev = write_events(tmp_path, [payload_line("1.2.3.4"),
                                 payload_line("5.6.7.8")] + scanner)
    row, fake = run_round(tmp_path, aggregate=agg, events=ev)
    ips = set(row["indicators"])
    assert ips == {"1.2.3.4", "5.6.7.8", "45.147.10.9"}
    assert row["counts"]["both_tiers"] == 2      # 1.2.3.4 / 5.6.7.8 两档都命中
    assert row["counts"]["new_ips"] == 3
    # 两档命中只出一条,档位记高档(dry-run 不经 fake,断言读清单)
    body = json.loads(
        (tmp_path / f"manifest-{row['round_id']}.json")
        .read_text(encoding="utf-8"))
    ind = [i for i in body["indicators"]
           if i["indicator"] == "1.2.3.4"][0]
    assert "tier=payload" in ind["description"]


def test_mid_tier_requires_cve_and_threshold(tmp_path):
    agg, _ = seed_fixture(tmp_path, mid_ips=())
    write_aggregate(agg, [
        "45.147.10.9,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,5",    # 够 5 且有 CVE → 进
        "45.147.10.10,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,4",   # 4 次 → 不进
        "45.147.10.11,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,9",   # 只有命令无 CVE → 不进
    ])
    write_techniques(agg, {"45.147.10.9": {"services": ["e/CVE-2024-1234"]}})
    ev = write_events(tmp_path, [])  # 无高档 → 但 events 文件必填,空文件
    row, _ = run_round(tmp_path, aggregate=agg, events=ev)
    assert row["indicators"] == ["45.147.10.9"]
    assert row["counts"]["new_ips"] == 1


# ── 2. 去重 ──────────────────────────────────────────────────

def test_ledger_sent_dedup_and_same_ip_two_ports_one_indicator(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    fake = FakeHttp([(200, {"id": "pulse-1"}),
                     (200, {"id": "pulse-1", "indicators": [
                         {"indicator": "1.2.3.4"},
                         {"indicator": "45.147.10.9"}]})])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev, send=True)
    assert row["outcome"] == "sent"
    # 第二轮:同 IP 已 sent → 拦
    row2, _ = run_round(tmp_path, FakeHttp(), aggregate=agg, events=ev,
                        send=True)
    assert row2["outcome"] == "no_new"
    assert row2["counts"]["rejected_sent_dedup"] == 2  # 两个 IP 都已 sent
    # dry-run 行不拦:新状态目录(只有 dry-run 行)再 send 照发
    tmp2 = tmp_path / "dryonly"
    tmp2.mkdir()
    rowd, _ = run_round(tmp2, FakeHttp(), aggregate=agg, events=ev)
    assert rowd["outcome"] == "dry-run"
    fake2 = FakeHttp([(200, {"id": "p2"}),
                      (200, {"id": "p2", "indicators": [
                          {"indicator": "1.2.3.4"},
                          {"indicator": "45.147.10.9"}]})])
    rows, _ = run_round(tmp2, fake2, aggregate=agg, events=ev, send=True)
    assert rows["outcome"] == "sent"
    # 同一 IP 两个端口(两个事件)只出一条
    tp = tmp_path / "tp-ev"
    tp.mkdir()
    ev2 = write_events(tp, [payload_line("1.2.3.4", port=8080),
                            payload_line("1.2.3.4", port=9090)])
    tmp3 = tmp_path / "twoports"
    (tmp3 / "aggregate").mkdir(parents=True)
    write_aggregate(tmp3 / "aggregate",
                    ["45.147.10.200,2026-12-17T01:00:00Z,"
                     "2026-12-17T02:00:00Z,ssh,1"])  # 仅供 zero-row 防线
    write_techniques(tmp3 / "aggregate", {})
    row3, _ = run_round(tmp3, FakeHttp(), aggregate=tmp3 / "aggregate",
                        events=ev2)
    assert row3["indicators"] == ["1.2.3.4"]


# ── 3. 排除面 ────────────────────────────────────────────────

def test_exclusion_surfaces(tmp_path):
    agg, _ = seed_fixture(tmp_path, mid_ips=())
    ips = {
        "8.8.8.8": "rejected_curated_infra",      # curated 名单真实地址
        "10.0.0.5": "rejected_reserved",
        "203.88.116.84": "rejected_honeypot_self",
        "45.147.11.5": "rejected_cdn_range",
    }
    write_aggregate(agg, [f"{ip},2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,7" for ip in ips])
    write_techniques(agg, {ip: {"services": ["e/CVE-2024-1234"]}
                           for ip in ips})
    ev = write_events(tmp_path, [])
    row, fake = run_round(tmp_path, aggregate=agg, events=ev)
    for ip, counter in ips.items():
        assert row["counts"][counter] >= 1, ip
    assert row["outcome"] == "no_new"
    assert fake.calls == []  # 零网络


# ── 4. 缺省模式 dry-run:零网络,清单 == POST 请求体 ──────────

def test_dryrun_zero_network_and_manifest_matches_body(tmp_path):
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    row, fake = run_round(tmp_path, aggregate=agg, events=ev)
    assert fake.calls == []
    assert row["outcome"] == "dry-run"
    manifest = tmp_path / f"manifest-{row['round_id']}.json"
    body = json.loads(manifest.read_text(encoding="utf-8"))
    assert set(body["indicators"][0].keys()) == {"type", "indicator",
                                                 "description"}
    # 干净状态目录、同输入再跑一轮 dry-run + send,POST 体与清单逐字节相同
    tmp2 = tmp_path / "again"
    (tmp2 / "aggregate").mkdir(parents=True)
    write_aggregate(tmp2 / "aggregate", [
        "45.147.10.9,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,7",
        "1.2.3.4,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,7"])
    write_techniques(tmp2 / "aggregate",
                     {"45.147.10.9": {"services": ["evt1/CVE-2024-1234"]}})
    ev2 = write_events(tmp2, [payload_line("1.2.3.4")])
    fake2 = FakeHttp([
        (200, {"id": "p"}),
        (200, {"id": "p", "indicators": [
            {"indicator": "1.2.3.4"}, {"indicator": "45.147.10.9"}]})])
    rows, _ = run_round(tmp2, fake2, aggregate=tmp2 / "aggregate",
                        events=ev2, send=True)
    posted = fake2.bodies[0]
    m2 = json.loads((tmp2 / f"manifest-{rows['round_id']}.json")
                    .read_text(encoding="utf-8"))
    assert m2 == posted
    assert fake2.bodies[1] is None  # GET 无 body


# ── 5. 发送成功:_sent 行数 == 指标数,记 reconciled ──────────

def test_send_success_reconciled(tmp_path):
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",),
                           high_ips=("1.2.3.4", "5.6.7.8"))
    fake = FakeHttp([(200, {"id": "pulse-1"}),
                     (200, {"id": "pulse-1",
                            "indicators": [
                                {"indicator": "1.2.3.4"},
                                {"indicator": "5.6.7.8"},
                                {"indicator": "45.147.10.9"}]})])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev, send=True)
    assert row["outcome"] == "sent" and row["pulse_id"] == "pulse-1"
    assert fake.calls == [("POST", f"{ox.OTX_BASE}/pulses/create"),
                          ("GET", f"{ox.OTX_BASE}/pulses/pulse-1")]
    ledger = [json.loads(l) for l in (tmp_path / "sent-ledger.jsonl")
              .read_text(encoding="utf-8").splitlines() if l.strip()]
    sent = [e for e in ledger if e["action"] == "sent"]
    assert len(sent) == 3
    assert all(e["response_id"] == "pulse-1" for e in sent)
    assert any(e["action"] == "reconciled"
               and e["ioc"] == "pulse-1" for e in ledger)


# ── 6. 超时 → unknown → 下轮搜索认领 / 搜索空则回待发 ─────────

def test_timeout_unknown_then_search_backfill(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    fake = FakeHttp(errors=["timeout"])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev, send=True)
    assert row["outcome"] == "unknown"
    assert len(fake.calls) == 1          # 不重试
    # 下一轮:搜索返回同名 pulse → 认下来,补 sent 台账,不再 POST
    name = row["pulse_name"]
    fake2 = FakeHttp([(200, {"results": [{"id": "found-1",
                                          "name": name}]}),
                      (200, {"id": "found-1", "indicators": [
                          {"indicator": "1.2.3.4"},
                          {"indicator": "45.147.10.9"}]})])
    row2, _ = run_round(tmp_path, fake2, aggregate=agg, events=ev,
                        send=True)
    assert row2["outcome"] == "no_new"   # 认领后那批 IP 不再是新 IP
    methods = [c[0] for c in fake2.calls]
    # 搜索 + 读回对账(#1318 第 2 条,一审 P2-3),无 POST
    assert methods == ["GET", "GET"]
    ledger = [json.loads(l) for l in (tmp_path / "sent-ledger.jsonl")
              .read_text(encoding="utf-8").splitlines() if l.strip()]
    assert any(e["action"] == "sent" and e["response_id"] == "found-1"
               for e in ledger)
    assert any(e["action"] == "reconciled"
               and e["response_id"] == "found-1" for e in ledger)


def test_timeout_unknown_then_search_empty_returns_to_pending(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    fake = FakeHttp(errors=["timeout"])
    run_round(tmp_path, fake, aggregate=agg, events=ev, send=True)
    fake2 = FakeHttp([(200, {"results": []}),
                      (200, {"id": "p2"}),
                      (200, {"id": "p2", "indicators": [
                          {"indicator": "1.2.3.4"},
                          {"indicator": "45.147.10.9"}]})])
    row2, _ = run_round(tmp_path, fake2, aggregate=agg, events=ev,
                        send=True)
    assert row2["outcome"] == "sent"     # 那批 IP 回到待发并发出
    assert any(c[0] == "POST" for c in fake2.calls)


# ── 7. 429 重试 ──────────────────────────────────────────────

def test_429_retried_then_success(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    fake = FakeHttp([(429, None), (200, {"id": "p"}),
                     (200, {"id": "p", "indicators": [
                         {"indicator": "1.2.3.4"},
                         {"indicator": "45.147.10.9"}]})])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev, send=True)
    assert row["outcome"] == "sent"
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert len(posts) == 2               # 429 后重试一次成功


# ── 8. 删除到期 pulse ────────────────────────────────────────

def test_expiry_deletion(tmp_path):
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    # #1381(评审 P2-4):过期判定的基准时钟是 run_round 显式传的 NOW,
    # 台账条目注释以 NOW 为基准;旧变量 now_old 从未传进 run_round,
    # 是死变量且注释误导,直接删(#1381 任务书二选一里选删)。
    ledger = tmp_path / "sent-ledger.jsonl"
    fp = lambda ip: ts.content_fingerprint({"ioc": ip, "platform": "otx"})
    with ledger.open("w", encoding="utf-8") as f:
        f.write(json.dumps({  # 31 天前发的 → 该删
            "ts": "2026-11-16T00:00:00+00:00", "platform": "otx",
            "ioc": "1.2.3.4", "fingerprint": fp("1.2.3.4"),
            "action": "sent", "response_id": "old-pulse",
            "round_id": "r1"}) + "\n")
        f.write(json.dumps({  # 29 天前发的 → 不删
            "ts": "2026-11-18T00:00:00+00:00", "platform": "otx",
            "ioc": "45.147.10.9", "fingerprint": fp("45.147.10.9"),
            "action": "sent", "response_id": "young-pulse",
            "round_id": "r2"}) + "\n")
        f.write(json.dumps({  # 只在 dry-run 行里出现的 id → 不删
            "ts": "2026-10-01T00:00:00+00:00", "platform": "otx",
            "ioc": "5.6.7.8", "fingerprint": fp("5.6.7.8"),
            "action": "dry-run", "response_id": None,
            "round_id": "r0"}) + "\n")
    fake = FakeHttp([(204, None)])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=False)  # 无真发标记:只删到期,不发新建
    assert ("DELETE", f"{ox.OTX_BASE}/pulses/old-pulse") in fake.calls
    assert not any("young-pulse" in c[1] for c in fake.calls)
    assert not any(c[0] == "POST" for c in fake.calls)
    entries = [json.loads(l) for l in ledger.read_text(
        encoding="utf-8").splitlines() if l.strip()]
    deleted = [e for e in entries if e["action"] == "deleted"]
    assert len(deleted) == 1 and deleted[0]["ioc"] == "old-pulse"


def test_delete_404_records_already_gone(tmp_path):
    agg, ev = seed_fixture(tmp_path, mid_ips=())
    ledger = tmp_path / "sent-ledger.jsonl"
    fp = ts.content_fingerprint({"ioc": "1.2.3.4", "platform": "otx"})
    ledger.write_text(json.dumps({
        "ts": "2026-11-01T00:00:00+00:00", "platform": "otx",
        "ioc": "1.2.3.4", "fingerprint": fp, "action": "sent",
        "response_id": "gone", "round_id": "r1"}) + "\n",
        encoding="utf-8")
    fake = FakeHttp([(404, None)])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=False)  # 挂台账不挂标记:404 也照删记账
    entries = [json.loads(l) for l in ledger.read_text(
        encoding="utf-8").splitlines() if l.strip()]
    assert entries[-1]["action"] == "deleted"
    assert row["deleted"] == [{"pulse_id": "gone", "note": "already_gone"}]


# ── 9. 读回对账:多一条自动删,少一条不删 ─────────────────────

def test_reconcile_extra_indicator_auto_deletes(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    fake = FakeHttp([(200, {"id": "p"}),
                     (200, {"id": "p", "indicators": [
                         {"indicator": "1.2.3.4"},
                         {"indicator": "45.147.10.9"},
                         {"indicator": "6.6.6.6"}]}),
                     (204, None)])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=True)
    assert ("DELETE", f"{ox.OTX_BASE}/pulses/p") in fake.calls
    ledger = [json.loads(l) for l in (tmp_path / "sent-ledger.jsonl")
              .read_text(encoding="utf-8").splitlines() if l.strip()]
    assert any(e["action"] == "deleted_automatic" for e in ledger)
    assert row["outcome"] == "reconcile_extra_deleted"


def test_reconcile_missing_indicator_no_delete_nonzero(tmp_path):
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    fake = FakeHttp([(200, {"id": "p"}),
                     (200, {"id": "p", "indicators": [
                         {"indicator": "1.2.3.4"}]})])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=True)
    assert row["outcome"] == "reconcile_missing"
    assert not any(c[0] == "DELETE" for c in fake.calls)


# ── 10. 三道闸与拒发面 ───────────────────────────────────────

def test_send_gates_and_limits(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    # ① 台账不在(没跑过 dry-run)→ 拒
    fake = FakeHttp()
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=True, pre_dryrun=False)
    # 台账不在(没跑过 dry-run)→ 拒发且零网络
    assert row["outcome"] == "gate_refused" and fake.calls == []
    # ② CDN 文件不在 → 拒
    tmp2 = tmp_path / "nocdn"
    tmp2.mkdir()
    (tmp2 / "aggregate").mkdir()
    write_aggregate(tmp2 / "aggregate", [
        "1.2.3.4,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,7"])
    write_techniques(tmp2 / "aggregate", {})
    ev2 = write_events(tmp2, [payload_line("1.2.3.4")])
    fake2 = FakeHttp()
    row2, _ = run_round(tmp2, fake2, aggregate=tmp2 / "aggregate",
                        events=ev2, send=True, cdn=tmp2 / "nope.csv")
    assert row2["outcome"] == "gate_refused" and fake2.calls == []
    # ③ CDN 文件 8 天前改的 → 拒
    import os
    tmp3 = tmp_path / "oldcdn"
    tmp3.mkdir()
    (tmp3 / "aggregate").mkdir()
    write_aggregate(tmp3 / "aggregate", [
        "1.2.3.4,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,7"])
    write_techniques(tmp3 / "aggregate", {})
    ev3 = write_events(tmp3, [payload_line("1.2.3.4")])
    cdn3 = tmp3 / "cdn.csv"
    cdn3.write_text("198.51.100.0/24,X\n", encoding="utf-8")
    old = NOW.timestamp() - 8 * 86400
    os.utime(cdn3, (old, old))
    fake3 = FakeHttp()
    row3, _ = run_round(tmp3, fake3, aggregate=tmp3 / "aggregate",
                        events=ev3, send=True, cdn=cdn3)
    assert row3["outcome"] == "gate_refused" and fake3.calls == []
    # ④ 聚合件日期不是运行日 → 不跑(异日按「本地日期 − 1 天」派生,
    # 不写死字面日期,#1381)
    stale_day = (NOW.astimezone() - timedelta(days=1)).strftime("%Y-%m-%d")
    agg4 = tmp_path / "stale"
    agg4.mkdir()
    write_aggregate(agg4, [
        f"1.2.3.4,{stale_day}T01:00:00Z,{stale_day}T02:00:00Z,http,7"],
        day=stale_day)
    write_techniques(agg4, {}, day=stale_day)
    fake4 = FakeHttp()
    row4, _ = run_round(tmp_path, fake4, aggregate=agg4,
                        events=write_events(
                            tmp4 := (tmp_path / "st-ev").mkdir() or
                            (tmp_path / "st-ev"),
                            [payload_line("1.2.3.4")]),
                        send=True)
    assert row4["outcome"] == "stale_aggregate" and fake4.calls == []


def test_limit_exceeded_refuses(tmp_path):
    agg, ev = seed_fixture(tmp_path, mid_ips=())
    ips = [f"10.{a}.{b}.{c}" for a in range(2) for b in range(20)
           for c in range(6)]  # 240 个保留段?不行,会先被排除
    # 用真实公网段 45.x(不在 curated/保留/CDN/蜜罐本机)
    ips = [f"45.{a}.{b}.{c}" for a in range(2) for b in range(4)
           for c in range(26)]  # 208 个
    write_aggregate(agg, [f"{ip},2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,7" for ip in ips])
    write_techniques(agg, {ip: {"services": ["e/CVE-2024-1234"]}
                           for ip in ips})
    fake = FakeHttp()
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=True)
    assert row["outcome"] == "limit_exceeded" and fake.calls == []


# ── 11. 请求体白名单 ─────────────────────────────────────────

def test_request_body_whitelist(tmp_path):
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    row, fake = run_round(tmp_path, FakeHttp([
        (200, {"id": "p"}),
        (200, {"id": "p", "indicators": [
            {"indicator": "1.2.3.4"}, {"indicator": "45.147.10.9"}]})]),
        aggregate=agg, events=ev, send=True)
    body = fake.bodies[0]
    assert set(body.keys()) == {"name", "public", "tags", "description",
                                "indicators"}
    assert set(body.keys()) == {
        "name", "public", "tags", "description", "indicators"}
    for ind in body["indicators"]:
        desc = ind["description"]
        assert not __import__("re").fullmatch(
            r"(.*[0-9a-f]{64}.*)", desc), desc      # 无 64 位十六进制串
        assert "sample_path" not in desc
        assert "http://" not in desc and "https://" not in desc
        assert ".bin.gz" not in desc
    assert body["name"] == f"ipradar-honeypot-{DAY}"
    assert body["public"] is True
    assert body["tags"] == ["honeypot", "ipradar"]
    assert "references" not in body and "TLP" not in body \
        and "tlp" not in body


# ── 12. 没有新指标:零次网络调用,no_new ──────────────────────

def test_no_new_zero_network(tmp_path):
    agg, ev = seed_fixture(tmp_path, mid_ips=())
    ledger = tmp_path / "sent-ledger.jsonl"
    fp = ts.content_fingerprint({"ioc": "1.2.3.4", "platform": "otx"})
    ledger.write_text(json.dumps({
        "ts": NOW.isoformat(), "platform": "otx", "ioc": "1.2.3.4",
        "fingerprint": fp, "action": "sent", "response_id": "p",
        "round_id": "old"}) + "\n", encoding="utf-8")
    fake = FakeHttp()
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=True, pre_dryrun=False)
    assert row["outcome"] == "no_new" and fake.calls == []


# ── 12b. 台账为空 + 无标记 = 零网络请求(ADR 0029 约束)───────

def test_empty_ledger_no_marker_zero_network(tmp_path):
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    fake = FakeHttp()
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=False)
    assert row["outcome"] == "dry-run" and fake.calls == []


# ── CLI 与误发处置 ───────────────────────────────────────────

def test_cli_dry_run_and_delete_pulse_guard(tmp_path, capsys, monkeypatch):
    today = DAY  # 运行日按宿主本地日期(run_round 的 host_today 同口径,#1381)
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    (tmp_path / "cdn.csv").write_text("198.51.100.0/24,TestCDN\n",
                                      encoding="utf-8")
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    rc = ox.main(["--aggregate-dir", str(agg),
                  "--php2shell-events", str(ev),
                  "--state-dir", str(tmp_path),
                  "--cdn-ranges", str(tmp_path / "cdn.csv")])
    assert rc == 0
    # --delete-pulse 只认台账里 sent 过的 id
    rc = ox.main(["--aggregate-dir", str(agg),
                  "--php2shell-events", str(ev),
                  "--state-dir", str(tmp_path),
                  "--cdn-ranges", str(tmp_path / "cdn.csv"),
                  "--delete-pulse", "never-sent"])
    assert rc == 1


def test_load_php2shell_events_gzip(tmp_path):
    # 新机 events.jsonl.gz:同内容 gzip 形也要能读(#1224 第二刀)
    import gzip as _gz
    p = tmp_path / "events.jsonl.gz"
    p.write_bytes(_gz.compress(payload_line("1.2.3.4").encode("utf-8")))
    evs = ox.ts.load_php2shell_events(p)
    assert len(evs) == 1 and evs[0]["ip"] == "1.2.3.4"


def test_events_file_required(tmp_path):
    agg, _ = seed_fixture(tmp_path, mid_ips=())
    with pytest.raises(ts.ShareError, match="events file missing"):
        ox.run_round(agg, tmp_path / "missing.jsonl", tmp_path,
                     tmp_path / "cdn.csv", now=NOW)


def test_run_date_uses_host_local_timezone(tmp_path, monkeypatch):
    # #1318 第 8 条(一审 P2-13 名不副实):用 TZ + time.tzset() 真换时区
    # 验证运行日按宿主本地日期比。NOW = UTC 2026-12-17 04:30。
    import os as _os
    import time as _t
    if not hasattr(_t, "tzset"):
        pytest.skip("platform has no time.tzset")
    orig_tz = _os.environ.get("TZ")
    # 异日文件写死字面日期 2026-12-17:两条腿各自 tzset 之后现算宿主本地
    # 日期来比对,异日文件在两条腿的 TZ 下都不等于本地日(#1381;DAY 自
    # 本票起按宿主本地日期派生,不能再用种子件当「异日」侧)
    agg_other = tmp_path / "agg-other-day"
    agg_other.mkdir()
    write_aggregate(agg_other, [
        "45.147.10.200,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,ssh,1"],
        day="2026-12-17")
    write_techniques(agg_other, {}, day="2026-12-17")
    ev_other = write_events(_d1(tmp_path, "ev-other"),
                            [payload_line("1.2.3.4")])
    try:
        # Etc/GMT+6 = UTC-6(POSIX 反号)→ 本地 12-16 22:30,与写死
        # 12-17 的聚合件日期不符 → stale_aggregate(说明比对用的是本地日期)
        monkeypatch.setenv("TZ", "Etc/GMT+6")
        _t.tzset()
        fake = FakeHttp()
        row, _ = run_round(tmp_path, fake, aggregate=agg_other,
                           events=ev_other, send=True, pre_dryrun=False)
        assert row["outcome"] == "stale_aggregate" and fake.calls == []
        # UTC+14 → 本地 12-17 18:30:tzset 之后现算本地日期写聚合件,
        # 日期对上 → 走到台账闸拦(gate_refused)
        monkeypatch.setenv("TZ", "Pacific/Kiritimati")
        _t.tzset()
        host_today = NOW.astimezone().strftime("%Y-%m-%d")
        agg2 = tmp_path / "agg-plus14"
        agg2.mkdir()
        write_aggregate(agg2, [
            f"45.147.10.200,{host_today}T01:00:00Z,{host_today}T02:00:00Z,ssh,1"],
            day=host_today)
        write_techniques(agg2, {}, day=host_today)
        ev2 = write_events(_d1(tmp_path, "ev-plus14"), [payload_line("1.2.3.4")])
        fake2 = FakeHttp()
        (tmp_path / "st-plus14").mkdir()
        row2, _ = run_round(tmp_path / "st-plus14", fake2, aggregate=agg2,
                            events=ev2, send=True, pre_dryrun=False)
        assert row2["outcome"] == "gate_refused" and fake2.calls == []
    finally:
        if orig_tz is None:
            _os.environ.pop("TZ", None)
        else:
            _os.environ["TZ"] = orig_tz
        _t.tzset()


# ── P1-1:真 http_request 对非 2xx(HTTPError)回真实状态码 ────

def test_http_request_http_error_passes_status(monkeypatch):
    # urlopen 对非 2xx 抛 HTTPError,http_request 必须把 e.code 当状态码、
    # e.read() 当响应体返回,而不是吞成网络错误(否则 429/4xx/404 分支
    # 真实环境永远走不到,#1314 评审 P1-1)
    import io
    import urllib.error

    def fake_urlopen(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 429, "rate", None,
                                     io.BytesIO(b'{"bad":true}'))

    monkeypatch.setattr(ox, "_urlopen", fake_urlopen)
    status, parsed, raw = ox.http_request("POST", "https://otx.example/x",
                                          "k", {"a": 1})
    assert status == 429
    assert parsed == {"bad": True}
    assert '"bad"' in raw


# ── P1-2:删除失败写 delete_pending,下一轮重试 ────────────────

def test_expiry_delete_500_writes_pending_and_retries(tmp_path):
    agg, _ = seed_fixture(tmp_path, mid_ips=())
    ledger = tmp_path / "sent-ledger.jsonl"
    fp = ts.content_fingerprint({"ioc": "1.2.3.4", "platform": "otx"})
    ledger.write_text(json.dumps({
        "ts": "2026-11-01T00:00:00+00:00", "platform": "otx",
        "ioc": "1.2.3.4", "fingerprint": fp, "action": "sent",
        "response_id": "old-pulse", "round_id": "r1"}) + "\n",
        encoding="utf-8")
    fake = FakeHttp([(500, None)])   # 删除返回 5xx
    row, _ = run_round(tmp_path, fake, aggregate=agg,
                       events=write_events(_d1(tmp_path),
                                           [payload_line("1.2.3.4")]),
                       send=False, pre_dryrun=False)
    assert row["outcome"] == "delete_failed"
    entries = [json.loads(l) for l in ledger.read_text(
        encoding="utf-8").splitlines() if l.strip()]
    assert not any(e["action"] == "deleted" for e in entries)
    assert any(e["action"] == "delete_pending"
               and e["ioc"] == "old-pulse" for e in entries)
    # 下一轮:delete_pending 不看天数直接重试,成功后才写 deleted
    fake2 = FakeHttp([(204, None)])
    row2, _ = run_round(tmp_path, fake2, aggregate=agg,
                        events=write_events(_d1(tmp_path),
                                            [payload_line("1.2.3.4")]),
                        send=False, pre_dryrun=False)
    assert ("DELETE", f"{ox.OTX_BASE}/pulses/old-pulse") in fake2.calls
    entries = [json.loads(l) for l in ledger.read_text(
        encoding="utf-8").splitlines() if l.strip()]
    assert sum(e["action"] == "deleted" for e in entries) == 1


def test_reconcile_extra_delete_network_error_pending(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    calls = []

    def fake(method, url, api_key, body=None, timeout=None):
        calls.append(method)
        if method == "POST":
            return 200, {"id": "p"}, ""
        if method == "GET":
            return 200, {"id": "p", "indicators": [
                {"indicator": "1.2.3.4"}, {"indicator": "45.147.10.9"},
                {"indicator": "6.6.6.6"}]}, ""
        raise ox.OTXNetworkError("net down")     # DELETE 抛网络错

    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=True)
    assert "DELETE" in calls
    assert row["outcome"] == "reconcile_extra_delete_failed"
    ledger = [json.loads(l) for l in (tmp_path / "sent-ledger.jsonl")
              .read_text(encoding="utf-8").splitlines() if l.strip()]
    assert not any(e["action"] == "deleted_automatic" for e in ledger)
    assert any(e["action"] == "delete_pending"
               and e["response_id"] == "p" for e in ledger)


# ── P2-5:台账闸不被本轮搜索认领造出来的台账骗过 ──────────────

def test_send_gate_not_fooled_by_backfill_ledger(tmp_path):
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    # load_rounds 逐行解析,一行一 dict
    (tmp_path / "rounds.jsonl").write_text(json.dumps({
        "round_id": "r0", "ts": "2026-12-16T00:00:00+00:00",
        "mode": "send", "outcome": "unknown",
        "pulse_name": "ipradar-honeypot-2026-12-17",
        "indicators": ["1.2.3.4"]}, ensure_ascii=False)   # 子集:留一个新 IP 走到闸
        + "\n", encoding="utf-8")
    # 无台账文件;搜索会认领并当场把台账建出来,读回对账一致 —— 闸仍要用
    # 进轮时的状态拒
    fake = FakeHttp([(200, {"results": [{"id": "found-1",
                                         "name": "ipradar-honeypot-"
                                         "2026-12-17"}]}),
                     (200, {"id": "found-1", "indicators": [
                         {"indicator": "1.2.3.4"}]})])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=True, pre_dryrun=False)
    assert row["outcome"] == "gate_refused"
    assert not any(c[0] == "POST" for c in fake.calls)


# ── P2-6:到期删除与 --delete-pulse 只认 platform == otx ──────

def test_expiry_deletion_ignores_other_platform(tmp_path):
    agg, _ = seed_fixture(tmp_path, mid_ips=())
    ledger = tmp_path / "sent-ledger.jsonl"
    ledger.write_text(json.dumps({
        "ts": "2026-11-01T00:00:00+00:00", "platform": "threatfox",
        "ioc": "1.2.3.4", "fingerprint": "x", "action": "sent",
        "response_id": "tf-pulse", "round_id": "r1"}) + "\n",
        encoding="utf-8")
    fake = FakeHttp()
    row, _ = run_round(tmp_path, fake, aggregate=agg,
                       events=write_events(_d1(tmp_path),
                                           [payload_line("1.2.3.4")]),
                       send=False, pre_dryrun=False)
    assert fake.calls == []          # threatfox 的 id 不当 OTX pulse 删


def test_delete_pulse_guard_requires_otx_platform(tmp_path, monkeypatch):
    agg, ev = seed_fixture(tmp_path, mid_ips=())
    ledger = tmp_path / "sent-ledger.jsonl"
    ledger.write_text(json.dumps({
        "ts": "2026-11-01T00:00:00+00:00", "platform": "threatfox",
        "ioc": "1.2.3.4", "fingerprint": "x", "action": "sent",
        "response_id": "tf-pulse", "round_id": "r1"}) + "\n",
        encoding="utf-8")
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    rc = ox.main(["--aggregate-dir", str(agg),
                  "--php2shell-events", str(ev),
                  "--state-dir", str(tmp_path),
                  "--cdn-ranges", str(tmp_path / "cdn.csv"),
                  "--delete-pulse", "tf-pulse"])
    assert rc == 1


# ── P2-7:dry-run 缺 CDN 文件 → 每轮记录带 warnings ───────────

def test_dryrun_missing_cdn_warns(tmp_path):
    agg, ev = seed_fixture(tmp_path, mid_ips=())
    row, fake = run_round(tmp_path, FakeHttp(), aggregate=agg, events=ev,
                          cdn=tmp_path / "nope.csv")
    assert row["outcome"] == "dry-run"
    assert any("cdn" in w.lower() for w in row.get("warnings", []))


# ── P2-8:save_rounds 原子写(临时文件 + 改名)────────────────

def test_save_rounds_atomic_replace(tmp_path, monkeypatch):
    seen = []
    real = ox.os.replace

    def spy(a, b):
        seen.append((str(a), str(b)))
        return real(a, b)

    monkeypatch.setattr(ox.os, "replace", spy)
    ox.save_rounds(tmp_path / "rounds.jsonl", [{"a": 1}])
    assert seen and seen[0][1] == str(tmp_path / "rounds.jsonl")
    assert ox.load_rounds(tmp_path / "rounds.jsonl") == [{"a": 1}]
    assert [p.name for p in tmp_path.iterdir()] == ["rounds.jsonl"]


# ── P2-12 / #1318 第 7 条:key 不落 stdout / stderr / 盘面 ────

def test_key_never_leaks(tmp_path, capsys, monkeypatch):
    # #1318 第 7 条(二审小尾巴 4):自己 print 自己再扫是形式上的,改成
    # 真调 ox.main(dry-run,假 key)后扫 capsys 的 stdout 与 stderr,
    # 以及轮记录与台账文件内容里都没有 key
    today = DAY  # 运行日按宿主本地日期(run_round 的 host_today 同口径,#1381)
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    (tmp_path / "cdn.csv").write_text("198.51.100.0/24,TestCDN\n",
                                      encoding="utf-8")
    monkeypatch.setenv("OTX_API_KEY", KEY)
    rc = ox.main(["--aggregate-dir", str(agg),
                  "--php2shell-events", str(ev),
                  "--state-dir", str(tmp_path),
                  "--cdn-ranges", str(tmp_path / "cdn.csv")])
    assert rc == 0
    captured = capsys.readouterr()
    assert KEY not in captured.out and KEY not in captured.err
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert KEY not in path.read_text(encoding="utf-8"), path


# ── P2-14:指标类型按地址版本选 ──────────────────────────────

def test_indicator_type_follows_address_version(tmp_path):
    ip6 = "2400:cb00::1"   # 全局 v6,不在 curated / CDN 面
    ev = write_events(tmp_path, [payload_line(ip6)])
    tmp6 = tmp_path / "v6agg"
    (tmp6 / "aggregate").mkdir(parents=True)
    write_aggregate(tmp6 / "aggregate",
                    ["45.147.10.200,2026-12-17T01:00:00Z,"
                     "2026-12-17T02:00:00Z,ssh,1"])
    write_techniques(tmp6 / "aggregate", {})
    (tmp6 / "cdn.csv").write_text("45.147.11.0/24,TestCDN\n",
                                  encoding="utf-8")
    fake = FakeHttp()
    row = ox.run_round(tmp6 / "aggregate", ev, tmp6,
                       tmp6 / "cdn.csv", api_key=KEY, now=NOW,
                       sleep_fn=lambda s: None, http=fake)  # dry-run
    assert row["outcome"] == "dry-run" and fake.calls == []
    body = json.loads((tmp6 / f"manifest-{row['round_id']}.json")
                      .read_text(encoding="utf-8"))
    ind = body["indicators"][0]
    assert ind["indicator"] == ip6
    assert ind["type"] == "IPv6"


# ── P2-1:分页读回封顶(indicator_count 与页数双保险)──────────

def test_read_pulse_pagination_capped():
    calls = []

    def fake(method, url, api_key, body=None, timeout=None):
        calls.append(url)
        if "/indicators?" not in url:
            return 200, {"id": "p", "indicator_count": 500}, ""
        # 永远返回满页(上游不认 offset 的最坏形态):靠 count 到数收口
        return 200, {"results": [{"indicator": f"1.2.3.{len(calls)}"}
                                 for _ in range(100)]}, ""

    got = ox.read_pulse_indicators("p", "k", fake)
    assert len(got) == 500                # count 到了就停,不再翻页
    assert len(calls) == 1 + 5            # 详情一次 + 五页
    # 无 indicator_count:页数封顶,不死循环
    calls.clear()

    def fake2(method, url, api_key, body=None, timeout=None):
        calls.append(url)
        if "/indicators?" not in url:
            return 200, {"id": "p", "more_indicators": True}, ""
        return 200, {"results": [{"indicator": "1.2.3.4"}
                                 for _ in range(100)]}, ""

    got2 = ox.read_pulse_indicators("p", "k", fake2)
    assert len(got2) == 20 * 100          # 20 页封顶
    assert len(calls) == 1 + 20


# ══ #1318 真发前清单九条整改 ═══════════════════════════════════

# ── 第 6 条:LEDGER_ACTIONS 常量补 delete_pending ─────────────

def test_ledger_actions_contains_delete_pending():
    # 二审小尾巴 2:删除失败记的 delete_pending 不在常量里,会误导读码人
    assert "delete_pending" in ox.LEDGER_ACTIONS


# ── 第 1 条:unknown 轮搜不到 → 标 not_found,之后不再搜 ──────

def test_unknown_search_empty_marks_not_found(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    fake = FakeHttp(errors=["timeout"])
    run_round(tmp_path, fake, aggregate=agg, events=ev, send=True)
    # 第二轮:搜索返回空 → 上一轮标 not_found;那批 IP 回到待发并发出
    fake2 = FakeHttp([(200, {"results": []}),
                      (200, {"id": "p2"}),
                      (200, {"id": "p2", "indicators": [
                          {"indicator": "1.2.3.4"},
                          {"indicator": "45.147.10.9"}]})])
    row2, _ = run_round(tmp_path, fake2, aggregate=agg, events=ev,
                        send=True)
    assert row2["outcome"] == "sent"
    rounds = ox.load_rounds(tmp_path / "rounds.jsonl")
    assert rounds[1]["outcome"] == "not_found"   # rounds[0] 是前置 dry-run
    # 第三轮:同输入已被台账拦(no_new),且 not_found 轮不再触发搜索
    fake3 = FakeHttp()
    row3, _ = run_round(tmp_path, fake3, aggregate=agg, events=ev,
                        send=True)
    assert row3["outcome"] == "no_new"
    assert fake3.calls == []   # 零网络:not_found 轮不再每轮重搜


# ── 第 2 条:搜索认领回来的 pulse 要读回对账 ─────────────────

def test_backfill_claim_readback_equal_reconciles(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    fake = FakeHttp(errors=["timeout"])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev, send=True)
    name = row["pulse_name"]
    # 认领后读回一致:补 reconciled 台账,不再留尾巴
    fake2 = FakeHttp([(200, {"results": [{"id": "found-1",
                                          "name": name}]}),
                      (200, {"id": "found-1", "indicators": [
                          {"indicator": "1.2.3.4"},
                          {"indicator": "45.147.10.9"}]})])
    row2, _ = run_round(tmp_path, fake2, aggregate=agg, events=ev,
                        send=True)
    methods = [c[0] for c in fake2.calls]
    assert methods == ["GET", "GET"]   # 搜索 + 读回对账
    ledger = [json.loads(l) for l in (tmp_path / "sent-ledger.jsonl")
              .read_text(encoding="utf-8").splitlines() if l.strip()]
    assert any(e["action"] == "reconciled"
               and e["response_id"] == "found-1" for e in ledger)


def test_backfill_claim_readback_mismatch_marks_prev_round(tmp_path):
    # #1325 两路统一:认领路读回不一致 → 那条轮记录标 reconcile_mismatch
    agg, ev = seed_fixture(tmp_path)
    fake = FakeHttp(errors=["timeout"])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev, send=True)
    name = row["pulse_name"]
    fake2 = FakeHttp([(200, {"results": [{"id": "found-1",
                                          "name": name}]}),
                      (200, {"id": "found-1", "indicators": [
                          {"indicator": "1.2.3.4"},
                          {"indicator": "45.147.10.9"},
                          {"indicator": "6.6.6.6"}]})])
    row2, _ = run_round(tmp_path, fake2, aggregate=agg, events=ev,
                        send=True)
    assert row2["outcome"] == "reconcile_mismatch"
    rounds = ox.load_rounds(tmp_path / "rounds.jsonl")
    # 上一轮那条已标 reconcile_mismatch(本轮 fail 行之外只有一条)
    prevs = [r for r in rounds if r["outcome"] == "reconcile_mismatch"]
    assert len(prevs) == 2 and prevs[0] is not rounds[-1]
    assert "1325" in prevs[0].get("note", "")
    # 证据还在(P2-2):pulse_id 与原 note 线索不被覆盖
    assert prevs[0]["pulse_id"] == "found-1"
    assert prevs[0]["note"].startswith("backfilled from search")


def test_backfill_claim_readback_mismatch(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    fake = FakeHttp(errors=["timeout"])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev, send=True)
    name = row["pulse_name"]
    # 认领后读回不一致(OTX 上多出没发过的 IP)→ 轮记录 + 非零退出码
    fake2 = FakeHttp([(200, {"results": [{"id": "found-1",
                                          "name": name}]}),
                      (200, {"id": "found-1", "indicators": [
                          {"indicator": "1.2.3.4"},
                          {"indicator": "45.147.10.9"},
                          {"indicator": "6.6.6.6"}]})])
    row2, _ = run_round(tmp_path, fake2, aggregate=agg, events=ev,
                        send=True)
    assert row2["outcome"] == "reconcile_mismatch"
    assert "6.6.6.6" in (row2.get("error") or "")
    assert not any(c[0] == "POST" for c in fake2.calls)


# ── 第 2 条:reconcile_failed 的轮下一轮补读 ─────────────────

def _seed_reconcile_failed_round(tmp_path, indicators):
    (tmp_path / "rounds.jsonl").write_text(json.dumps({
        "round_id": "r0", "ts": "2026-12-16T00:00:00+00:00",
        "mode": "send", "outcome": "reconcile_failed",
        "pulse_name": "ipradar-honeypot-2026-12-16",
        "pulse_id": "p-lost", "indicators": indicators,
        "error": "read-back p-lost: timeout"}, ensure_ascii=False)
        + "\n", encoding="utf-8")


def test_reconcile_failed_backfill_equal(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    _seed_reconcile_failed_round(tmp_path,
                                 ["1.2.3.4", "45.147.10.9"])
    # 上一轮读回失败,这一轮补读一致 → 上一轮转 reconciled,台账补记
    fake = FakeHttp([(200, {"id": "p-lost", "indicators": [
        {"indicator": "1.2.3.4"}, {"indicator": "45.147.10.9"}]})])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=True, pre_dryrun=False)
    assert fake.calls == [("GET", f"{ox.OTX_BASE}/pulses/p-lost")]
    rounds = ox.load_rounds(tmp_path / "rounds.jsonl")
    assert rounds[0]["outcome"] == "reconciled"
    ledger = [json.loads(l) for l in (tmp_path / "sent-ledger.jsonl")
              .read_text(encoding="utf-8").splitlines() if l.strip()]
    assert any(e["action"] == "reconciled"
               and e["response_id"] == "p-lost" for e in ledger)


def test_reconcile_failed_backfill_mismatch(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    _seed_reconcile_failed_round(tmp_path,
                                 ["1.2.3.4", "45.147.10.9"])
    # 补读不一致 → 本轮轮记录 + 非零退出码(outcome 不在白名单)
    fake = FakeHttp([(200, {"id": "p-lost", "indicators": [
        {"indicator": "1.2.3.4"}]})])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=True, pre_dryrun=False)
    assert row["outcome"] == "reconcile_mismatch"
    assert "45.147.10.9" in (row.get("error") or "")


def test_reconcile_failed_backfill_mismatch_then_next_round_normal(tmp_path):
    # #1325 两路统一:补读不一致 → 上一轮标 reconcile_mismatch,本轮
    # 非零退出码,下一轮不再补读、照常发新指标(一审 P2-3)
    agg, ev = seed_fixture(tmp_path)
    _seed_reconcile_failed_round(tmp_path,
                                 ["1.2.3.4", "45.147.10.9"])
    fake = FakeHttp([(200, {"id": "p-lost", "indicators": [
        {"indicator": "1.2.3.4"}]})])
    # pre_dryrun 先建台账,让下一轮能过台账闸走到真发
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=True, pre_dryrun=True)
    assert row["outcome"] == "reconcile_mismatch"
    rounds = ox.load_rounds(tmp_path / "rounds.jsonl")
    # 上一轮那条已标 reconcile_mismatch(本轮 fail 行之外只有一条)
    prevs = [r for r in rounds if r["outcome"] == "reconcile_mismatch"]
    assert len(prevs) == 2 and prevs[0] is not rounds[-1]
    assert "1325" in prevs[0].get("note", "")
    # 下一轮:不再读 p-lost,正常走发新指标
    fake2 = FakeHttp([(200, {"id": "p2"}),
                      (200, {"id": "p2", "indicators": [
                          {"indicator": "1.2.3.4"},
                          {"indicator": "45.147.10.9"}]})])
    row2, _ = run_round(tmp_path, fake2, aggregate=agg, events=ev,
                        send=True, pre_dryrun=False)
    assert not any(c[0] == "GET" and "p-lost" in c[1]
                   for c in fake2.calls)
    assert row2["outcome"] == "sent"


def test_backfill_claim_readback_mismatch_then_next_round_normal(tmp_path):
    # #1325 两路统一:认领路读回不一致同样标 reconcile_mismatch,
    # 本轮非零退出码;那批 IP 台账里已有 sent 行,下一轮去重后 no_new
    # 零网络 —— 证明不再卡住、也不重发
    agg, ev = seed_fixture(tmp_path)
    fake = FakeHttp(errors=["timeout"])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev, send=True)
    name = row["pulse_name"]
    fake2 = FakeHttp([(200, {"results": [{"id": "found-1",
                                          "name": name}]}),
                      (200, {"id": "found-1", "indicators": [
                          {"indicator": "1.2.3.4"},
                          {"indicator": "45.147.10.9"},
                          {"indicator": "6.6.6.6"}]})])
    row2, _ = run_round(tmp_path, fake2, aggregate=agg, events=ev,
                        send=True)
    assert row2["outcome"] == "reconcile_mismatch"
    rounds = ox.load_rounds(tmp_path / "rounds.jsonl")
    # 上一轮那条已标 reconcile_mismatch(本轮 fail 行之外只有一条)
    prevs = [r for r in rounds if r["outcome"] == "reconcile_mismatch"]
    assert len(prevs) == 2 and prevs[0] is not rounds[-1]
    assert "1325" in prevs[0].get("note", "")
    fake3 = FakeHttp()
    row3, _ = run_round(tmp_path, fake3, aggregate=agg, events=ev,
                        send=True)
    assert fake3.calls == []
    assert row3["outcome"] == "no_new"


def test_health_warns_on_abnormal_last_round(tmp_path, monkeypatch):
    # #1325(brief-1325;一审 P2-1,裁决第 8 条另一半):上一轮 outcome
    # 是未知 / 对账失败 / 被拒 → 健康轮单列告警、退出码非零;
    # 已发 / 已对账 / 无新指标 → 不因此告警
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    run_round(tmp_path, FakeHttp(), aggregate=agg, events=ev)  # 建台账+轮记录
    monkeypatch.setenv("OTX_API_KEY", KEY)
    for outcome, bad in (("unknown", True), ("reconcile_failed", True),
                         ("rejected", True), ("reconcile_mismatch", True),
                         ("sent", False),
                         ("reconciled", False), ("no_new", False)):
        rp = tmp_path / "rounds.jsonl"
        rounds = ox.load_rounds(rp)
        rounds[-1]["outcome"] = outcome
        ox.save_rounds(rp, rounds)
        lines, warns = ox.health_check(tmp_path, ev, now=NOW)
        assert (warns > 0) == bad, outcome
        text = "\n".join(lines)
        if bad:
            assert outcome in text


def test_health_main_no_stale_warn_on_fresh_round(tmp_path, monkeypatch,
                                                  capsys):
    # #1381(证红用例):轮记录钉在 NOW,健康轮不该判「上一轮超 30h」。
    # autouse fixture 缺位时 --health 读真实时钟(已越过 NOW+30h)必红,
    # 用来钉住时钟没有被钉住这一类问题。
    monkeypatch.setenv("OTX_API_KEY", KEY)
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    run_round(tmp_path, FakeHttp(), aggregate=agg, events=ev)
    argv = ["--health", "--state-dir", str(tmp_path),
            "--php2shell-events", str(ev)]
    assert ox.main(argv) == 0
    assert "old (over" not in capsys.readouterr().out


def test_health_main_nonzero_on_unknown_last_round(tmp_path, monkeypatch,
                                                   capsys):
    # 只测 outcome=unknown 这一条(时钟由 autouse fixture 钉住)
    monkeypatch.setenv("OTX_API_KEY", KEY)

    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    run_round(tmp_path, FakeHttp(), aggregate=agg, events=ev)  # dry-run: rc 0
    argv = ["--health", "--state-dir", str(tmp_path),
            "--php2shell-events", str(ev)]
    assert ox.main(argv) == 0
    rp = tmp_path / "rounds.jsonl"
    rounds = ox.load_rounds(rp)
    rounds[-1]["outcome"] = "unknown"
    ox.save_rounds(rp, rounds)
    assert ox.main(argv) == 1
    assert "unknown" in capsys.readouterr().out


def test_reconcile_failed_backfill_network_error_retries(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    _seed_reconcile_failed_round(tmp_path,
                                 ["1.2.3.4", "45.147.10.9"])
    # 补读又遇网络错 → 保持 reconcile_failed,下一轮再补
    fake = FakeHttp(errors=["still down"])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=True, pre_dryrun=False)
    assert row["outcome"] == "reconcile_failed"


# ── 第 3 条:事件文件新鲜度 ──────────────────────────────────

def test_events_mtime_recorded_and_stale_warns(tmp_path):
    import os as _os
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    row, _ = run_round(tmp_path, FakeHttp(), aggregate=agg, events=ev)
    assert row.get("events_mtime")          # 每轮记录带事件文件修改时间
    assert not any("stale" in w.lower() for w in row["warnings"])
    # 超 48 小时(EVENTS_STALE_HOURS)→ 告警;发不发仍按现有逻辑
    old = NOW.timestamp() - 49 * 3600
    _os.utime(ev, (old, old))
    row2, _ = run_round(tmp_path, FakeHttp(), aggregate=agg, events=ev)
    assert row2["events_stale"] is True
    assert any("stale" in w.lower() for w in row2["warnings"])
    assert row2["outcome"] == "dry-run"     # 不自动停发


def test_events_stale_dryrun_exit_code_nonzero(tmp_path, monkeypatch,
                                                capsys):
    import os as _os
    today = DAY  # 运行日按宿主本地日期(run_round 的 host_today 同口径,#1381)
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    write_aggregate(agg, [
        f"45.147.10.9,{today}T01:00:00Z,{today}T02:00:00Z,http,7"],
        day=today)
    write_techniques(agg, {
        "45.147.10.9": {"services": ["e/CVE-2024-1234"]}}, day=today)
    (tmp_path / "cdn.csv").write_text("198.51.100.0/24,TestCDN\n",
                                      encoding="utf-8")
    old = NOW.timestamp() - 49 * 3600
    _os.utime(ev, (old, old))
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    rc = ox.main(["--aggregate-dir", str(agg),
                  "--php2shell-events", str(ev),
                  "--state-dir", str(tmp_path),
                  "--cdn-ranges", str(tmp_path / "cdn.csv")])
    assert rc == 1   # 事件文件超龄:不拦发,但退出码要响
    # 退出码 1 不是因为 stale_aggregate(对的理由退出,#1381 评审 P3-2)
    _out, _err = capsys.readouterr()
    assert "stale_aggregate" not in _out + _err


# ── 第 4 条:健康轮只读检查 ──────────────────────────────────

def test_health_check_readonly_summary(tmp_path, monkeypatch):
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    # 造一份有台账、有轮记录的状态
    run_round(tmp_path, FakeHttp(), aggregate=agg, events=ev)
    def triples(root):
        return sorted((str(p), p.stat().st_size, p.stat().st_mtime)
                      for p in root.rglob("*") if p.is_file())
    before = triples(tmp_path)
    monkeypatch.setenv("OTX_API_KEY", KEY)
    lines, warns = ox.health_check(tmp_path, ev, now=NOW)
    assert warns == 0
    text = "\n".join(lines)
    assert "ledger" in text and "rounds" in text
    assert "events" in text and "send marker" in text
    assert "set" in text      # key 有/无,只报有无
    assert KEY not in text    # 不打印 key 值
    after = triples(tmp_path)
    assert before == after    # 零写入:文件名、大小、修改时间都不变(P2-5)


def test_health_check_warns_and_nonzero(tmp_path, monkeypatch):
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    agg, ev = seed_fixture(tmp_path, mid_ips=())
    lines, warns = ox.health_check(tmp_path, ev, now=NOW)
    assert warns > 0
    text = "\n".join(lines)
    assert "ledger missing" in text
    assert "not set" in text


def test_health_main_flag(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    agg, ev = seed_fixture(tmp_path, mid_ips=())
    rc = ox.main(["--health", "--state-dir", str(tmp_path),
                  "--php2shell-events", str(ev)])
    assert rc == 1   # 有告警项非零
    assert "WARN" in capsys.readouterr().out


# ── 第 5 条:台账缺失的 gate_refused 要人工处理后才能真发 ─────

def test_ledger_loss_gate_requires_ack(tmp_path, monkeypatch):
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    # 历史轮里有 gate_refused 且理由是台账缺失;台账后来又被建出来
    # (比如搜索认领当场建的)→ 没有显式解除参数就拒发
    (tmp_path / "rounds.jsonl").write_text(json.dumps({
        "round_id": "r0", "ts": "2026-12-16T00:00:00+00:00",
        "mode": "send", "outcome": "gate_refused",
        "pulse_name": "ipradar-honeypot-2026-12-17",
        "indicators": [],
        "error": "send gate: ledger missing at x"}, ensure_ascii=False)
        + "\n", encoding="utf-8")
    run_round(tmp_path, FakeHttp(), aggregate=agg, events=ev)  # dry-run 建台账
    fake = FakeHttp([(200, {"id": "p"}),
                     (200, {"id": "p", "indicators": [
                         {"indicator": "1.2.3.4"},
                         {"indicator": "45.147.10.9"}]})])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev,
                       send=True)
    assert row["outcome"] == "gate_refused"
    assert "--ack-ledger-loss" in (row.get("error") or "")
    assert not any(c[0] == "POST" for c in fake.calls)
    # 带显式参数解除后放行
    fake2 = FakeHttp([(200, {"id": "p"}),
                      (200, {"id": "p", "indicators": [
                          {"indicator": "1.2.3.4"},
                          {"indicator": "45.147.10.9"}]})])
    row2, _ = run_round(tmp_path, fake2, aggregate=agg, events=ev,
                        send=True, ack_ledger_loss=True)
    assert row2["outcome"] == "sent"
    assert row2.get("ack_ledger_loss") is True   # P1-1:确认标记落轮记录
    # 第三轮(#1318 评审 P1-1):不带参数不再因这条历史被拒
    fake3 = FakeHttp()
    row3, _ = run_round(tmp_path, fake3, aggregate=agg, events=ev,
                        send=True)
    assert row3["outcome"] == "no_new" and fake3.calls == []
    # 健康轮同口径:不再报台账缺失告警
    lines, warns = ox.health_check(tmp_path, ev, now=NOW)
    assert not any("ledger missing" in l for l in lines)
    # 确认之后再丢一次台账(新的未确认拒发历史)→ 重新拦
    with (tmp_path / "rounds.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps({
            "round_id": "r9", "ts": "2026-12-17T00:00:00+00:00",
            "mode": "send", "outcome": "gate_refused",
            "pulse_name": "x", "indicators": [],
            "error": "send gate: ledger missing at x"},
            ensure_ascii=False) + "\n")
    fake4 = FakeHttp()
    row4, _ = run_round(tmp_path, fake4, aggregate=agg, events=ev,
                        send=True)
    assert row4["outcome"] == "gate_refused" and fake4.calls == []
    assert "--ack-ledger-loss" in (row4.get("error") or "")
    assert "ledger missing" not in (row4.get("error") or "")  # P2-7
# ── 第 9 条:聚合件首末时间两列解析,坏行计不静默 ─────────────

def test_bad_timestamp_rows_counted_and_times_normalized(tmp_path):
    agg, _ = seed_fixture(tmp_path, mid_ips=())
    write_aggregate(agg, [
        "45.147.10.9,2026-12-17T01:00:00Z,2026-12-17T02:00:00Z,http,7",
        "45.147.10.10,not-a-date,also-bad,http,7"])
    write_techniques(agg, {ip: {"services": ["e/CVE-2024-1234"]}
                           for ip in ("45.147.10.9", "45.147.10.10")})
    ev = write_events(tmp_path, [])
    row, fake = run_round(tmp_path, FakeHttp(), aggregate=agg, events=ev)
    assert row["indicators"] == ["45.147.10.9"]      # 坏行 IP 不发
    assert row["counts"]["rejected_bad_timestamp"] == 1   # 计数,不静默
    assert any("timestamp" in w.lower() for w in row["warnings"])
    body = json.loads((tmp_path / f"manifest-{row['round_id']}.json")
                      .read_text(encoding="utf-8"))
    desc = body["indicators"][0]["description"]
    assert "first_seen=2026-12-17T01:00:00Z" in desc   # 解析后再格式化
    assert "last_seen=2026-12-17T02:00:00Z" in desc


# ══ #1318 评审修正轮(改后合并)══════════════════════════════

# ── P1-2:搜索认领后读回遇网络错 → 上一轮改标 reconcile_failed
#    (保留 pulse id),下一轮补读接上 ─────────────────────────

def test_backfill_claim_readback_network_error_then_backfill(tmp_path):
    agg, ev = seed_fixture(tmp_path)
    fake = FakeHttp(errors=["timeout"])
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev, send=True)
    name = row["pulse_name"]
    # 认领成功但读回抛网络错:上一轮必须改标 reconcile_failed 并保留
    # pulse id,否则下一轮补读循环永远跳过(评审 P1-2)
    calls2 = []

    def fake2(method, url, api_key, body=None, timeout=None):
        calls2.append((method, url))
        if len(calls2) == 1:   # 搜索
            return 200, {"results": [{"id": "found-1", "name": name}]}, ""
        raise ox.OTXNetworkError("net down")   # 读回

    row2, _ = run_round(tmp_path, fake2, aggregate=agg, events=ev,
                        send=True)
    assert row2["outcome"] == "reconcile_failed"
    rounds = ox.load_rounds(tmp_path / "rounds.jsonl")
    prev = [r for r in rounds if r.get("pulse_id") == "found-1"][0]
    assert prev["outcome"] == "reconcile_failed"
    # 下一轮:一次 GET 补读一致 → 上一轮转 reconciled
    fake3 = FakeHttp([(200, {"id": "found-1", "indicators": [
        {"indicator": "1.2.3.4"}, {"indicator": "45.147.10.9"}]})])
    row3, _ = run_round(tmp_path, fake3, aggregate=agg, events=ev,
                        send=True)
    assert fake3.calls == [("GET", f"{ox.OTX_BASE}/pulses/found-1")]
    rounds = ox.load_rounds(tmp_path / "rounds.jsonl")
    prev = [r for r in rounds if r.get("pulse_id") == "found-1"][0]
    assert prev["outcome"] == "reconciled"


# ── P2-4:key 不泄漏再钉真发路径(假网络跑真发)───────────────

def test_key_never_leaks_send_path(tmp_path, monkeypatch):
    agg, ev = seed_fixture(tmp_path, mid_ips=("45.147.10.9",))
    fake = FakeHttp([(200, {"id": "p"}),
                     (200, {"id": "p", "indicators": [
                         {"indicator": "1.2.3.4"},
                         {"indicator": "45.147.10.9"}]})])
    monkeypatch.setenv("OTX_API_KEY", KEY)
    row, _ = run_round(tmp_path, fake, aggregate=agg, events=ev, send=True)
    assert row["outcome"] == "sent"
    # 轮记录 JSON 与盘面文件都没有 key
    rounds_text = (tmp_path / "rounds.jsonl").read_text(encoding="utf-8")
    assert KEY not in rounds_text
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert KEY not in path.read_text(encoding="utf-8"), path


# ── P2-6:有坏时间计数时退出码非零 ──────────────────────────

def test_bad_timestamp_exit_code_nonzero(tmp_path, monkeypatch, capsys):
    today = DAY  # 运行日按宿主本地日期(run_round 的 host_today 同口径,#1381)
    agg, ev = seed_fixture(tmp_path, mid_ips=())
    # 唯一候选的两个时间列都坏 → 结果 no_new,退出码也要响(评审 P2-6)
    write_aggregate(agg, [
        f"45.147.10.9,not-a-date,also-bad,http,7"], day=today)
    write_techniques(agg, {
        "45.147.10.9": {"services": ["e/CVE-2024-1234"]}}, day=today)
    (tmp_path / "cdn.csv").write_text("198.51.100.0/24,TestCDN\n",
                                      encoding="utf-8")
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    rc = ox.main(["--aggregate-dir", str(agg),
                  "--php2shell-events", str(ev),
                  "--state-dir", str(tmp_path),
                  "--cdn-ranges", str(tmp_path / "cdn.csv")])
    assert rc == 1
    _out, _err = capsys.readouterr()
    assert "stale_aggregate" not in _out + _err
