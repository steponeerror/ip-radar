"""#1954 手写 CsvSource 下载期抽样行级校验。

走基类 download 的手写 CsvSource(proxyscrape / sw_threats /
sw_scanners / f3csystems / drb_ra / turris_greylist)修前下载期零内容
校验:200-OK 错误页会顶掉数据文件,LMDB 由重建期零记录守卫保住,之后
每轮重建都失败(review-1944-r2 N-2;facts-1954)。

修后:`CsvSource._guard_entries` 缺省 = 抽样行级校验(前 1000 行过
skip_lines → parse_row → IP 可解析判定,< 1 行可解析拒)。覆盖:
- T1 proxyscrape × HTML 页 → RuntimeError,旧数据文件一字不动;
- T2 六个手写源 × 干净 CSV → 落盘成功,字节 = 喂入经 atomic_write_bytes
  的规范形式(成功路径落盘字节不变);
- T3 turris_greylist 列头陷阱:列头 + 0 数据行 → 拒;列头 + 1 数据行
  → 落盘(抽样数「IP 可解析」,不是「parse_row 非 None」);
- T4 声明式 csv × HTML → 由声明式自己的整份走查拒(钉既有行为),
  且编译分支显式覆写回不查(不重复校验);
- T5 honyport:表头不对 → 拷贝前拒、旧文件不动;表头对 → 落盘;
- T6 名册:CsvSource 一族(不覆写 download / _guard_entries 的子类)
  对生产真文件逐个过抽样守卫不误拒。

打桩方法照 test_handwritten_ip_list_guard.feed_download(同目录导入;
替 `ipdb._sources._download.download_file` 与各源模块顶层的同名绑定)。
真文件用生产数据只读副本(只 read_bytes;untracked 本地件,CI 无副本
→ T6 skip)。
"""

import hashlib
import os
from pathlib import Path

import pytest

from test_handwritten_ip_list_guard import CSV_SPEC, PROD_DIR, feed_download

# 六个手写 CsvSource(facts-1954 §1):干净样例 = 各自冻结表头 + 2 数据行。
CSV_SOURCES = [
    dict(mod="proxyscrape", cls="ProxyScrapeSource", fname="proxyscrape.csv",
         body=b"protocol,ip,port\nhttp,203.0.113.7,8080\nhttp,203.0.113.8,8080\n"),
    dict(mod="sw_threats", cls="SWThreatsSource", fname="sw_threats.csv",
         body=(b"ip,category,detail,note,tags,first_seen,last_seen\n"
               b"203.0.113.7,malware,x,n,[],2026-12-23,2026-12-24\n"
               b"203.0.113.8,malware,x,n,[],2026-12-23,2026-12-24\n")),
    dict(mod="sw_scanners", cls="SWScannersSource", fname="sw_scanners.csv",
         body=b"ip,company\n203.0.113.7,Acme\n203.0.113.8,Acme\n"),
    dict(mod="f3csystems", cls="F3cSystemsSource", fname="f3csystems.csv",
         body=(b"ip,first_seen,last_seen,scan_count,country,scanner_types\n"
               b"203.0.113.7,2026-12-23,2026-12-24,3,US,ssh\n"
               b"203.0.113.8,2026-12-23,2026-12-24,3,US,ssh\n")),
    dict(mod="drb_ra", cls="DrbRaSource", fname="drb_ra.csv",
         body=b"#ip,ioc\n203.0.113.7,scan\n203.0.113.8,scan\n"),
    dict(mod="turris_greylist", cls="TurrisGreylistSource",
         fname="turris_greylist.csv",
         body=(b"# For the terms of use see https://example.com/terms\n"
               b"Address,Tags\n203.0.113.7,scan\n203.0.113.8,scan\n")),
]

HTML_PAGE = (b"<!DOCTYPE html><html><head><title>503 Service Unavailable"
             b"</title></head><body><p>Rate limit exceeded</p></body></html>\n")


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def _csv_spec(spec):
    """喂 download 用的 spec(照 test_handwritten_ip_list_guard 形状)。"""
    return dict(mod=spec["mod"], cls=spec["cls"])


# ── T1 HTML 错误页拒、旧文件不动 ────────────────────────────────────

def test_csv_html_page_rejected_keeps_old_file(tmp_path):
    """proxyscrape 喂 HTML 页走基类 download:修前整份落盘(错误页顶
    掉数据文件,红证见工作日志);修后 RuntimeError 且旧文件一字不动。"""
    old = tmp_path / "proxyscrape.csv"
    old_bytes = b"protocol,ip,port\nhttp,203.0.113.7,8080\n"
    old.write_bytes(old_bytes)
    inst, err = feed_download(CSV_SPEC, tmp_path, HTML_PAGE)
    assert isinstance(err, RuntimeError), (
        f"expected rejection, got {err!r}; on-disk={old.read_bytes()[:80]!r}")
    assert "parse as IP/CIDR" in str(err)
    assert old.read_bytes() == old_bytes


# ── T2 干净 CSV 不误拒、落盘字节 = 喂入的规范形式 ───────────────────

@pytest.mark.parametrize("spec", CSV_SOURCES, ids=lambda s: s["mod"])
def test_csv_clean_body_roundtrip(spec, tmp_path):
    body = spec["body"]
    inst, err = feed_download(_csv_spec(spec), tmp_path, body)
    assert err is None, err
    # 基类 download 写 "\n".join(entries) + "\n";entry 是整份文本
    # (自带尾换行),落盘比 body 多一个尾换行。
    assert (tmp_path / spec["fname"]).read_bytes() == body + b"\n"


# ── T3 turris_greylist 列头陷阱 ─────────────────────────────────────

TURRIS = next(s for s in CSV_SOURCES if s["mod"] == "turris_greylist")


def test_turris_header_only_rejected(tmp_path):
    """列头 + 0 数据行:列头会被 parse_row 收下(_ip="Address"),靠
    _member_rows 才丢 —— 抽样必须数「IP 可解析」而非「parse_row 非
    None」(facts-1954 §0-5):0 数据行 → 拒、旧文件不动。"""
    old = tmp_path / "turris_greylist.csv"
    old_bytes = TURRIS["body"]
    old.write_bytes(old_bytes)
    header_only = (b"# For the terms of use see https://example.com/terms\n"
                   b"Address,Tags\n")
    inst, err = feed_download(_csv_spec(TURRIS), tmp_path, header_only)
    assert isinstance(err, RuntimeError), err
    assert old.read_bytes() == old_bytes


def test_turris_header_plus_one_row_accepted(tmp_path):
    """列头 + 1 数据行:999/1000 的真文件密度量级,N=1 放行。"""
    body = (b"# For the terms of use see https://example.com/terms\n"
            b"Address,Tags\n203.0.113.7,scan\n")
    inst, err = feed_download(_csv_spec(TURRIS), tmp_path, body)
    assert err is None, err
    assert (tmp_path / "turris_greylist.csv").read_bytes() == body + b"\n"


# ── T4 声明式 csv:自己的整份走查拒,抽样不重复查 ───────────────────

DECL_CSV_YAML = """\
name: decl_csv_guard
url: https://example.com/feed.csv
filename: decl_csv_guard.csv
stale_days: 2
category: threat
reliability: 0.60
provenance_tier: B
publisher: Example Feeds
attribution:
  name: Example Feeds
  url: https://example.com/feeds
data_license: MIT
fields: ["is_malicious"]
classification_type: blacklist
verdict: malicious
parser: csv
csv:
  header: true
  ip_column: ip
  columns:
    verdict:
      from: threat
      values: {malware: malicious}
  empty_values: ["", "N/A"]
  unmapped: keep
"""


def _decl_cls(yaml_text, tmp_path):
    import yaml
    from ipdb import _declarations as decl
    p = tmp_path / "decl.yaml"
    p.write_text(yaml_text, encoding="utf-8")
    return decl._compile(yaml.safe_load(yaml_text), "repo", p)


def test_declared_csv_html_rejected_by_own_walk(tmp_path):
    """声明式 csv × HTML:拒(既有行为,parse_raw 整份走查的表头核对
    或零行门槛),且编译分支把 _guard_entries 显式覆写回不查 —— 不在
    抽样守卫里重复校验(#1954)。"""
    from ipdb._sources._base import CsvSource
    cls = _decl_cls(DECL_CSV_YAML, tmp_path)
    assert cls._guard_entries is not CsvSource._guard_entries
    inst, err = feed_download(dict(mod="_base", cls_obj=cls), tmp_path,
                              HTML_PAGE)
    assert isinstance(err, RuntimeError), err


# ── T5 honyport 下载期表头预检 ──────────────────────────────────────

HONY_GOOD = (
    "# generated_at=2026-11-02T03:10:00+08:00\n"
    "# window_days=30\n"
    "# source_files=2\n"
    "# scanner_filtered=0\n"
    "# allowlist_filtered=0\n"
    "ip,first_seen,last_seen,services,total_events\n"
    "203.0.113.7,2026-11-01T17:28:32Z,2026-11-01T17:53:43Z,mssql,1\n"
    "203.0.113.8,2026-11-01T10:42:12Z,2026-11-01T10:42:44Z,ssh,2\n"
)
HONY_BAD_HEADER = HONY_GOOD.replace(
    "ip,first_seen,last_seen,services,total_events",
    "ip,first_seen,last_seen,services,events")


def _hony_download(aggregate_files, tmp_path, monkeypatch):
    from ipdb._sources.honyport import AGGREGATE_DIR_ENV, HonyportSource
    agg = tmp_path / "agg"
    agg.mkdir()
    for name, text in aggregate_files.items():
        (agg / name).write_text(text)
    monkeypatch.setenv(AGGREGATE_DIR_ENV, str(agg))
    inst = HonyportSource(data_dir=tmp_path / "data")
    err = None
    try:
        inst.download()
    except Exception as e:      # noqa: BLE001 — 失败契约本身就是被测对象
        err = e
    return inst, err


def test_honyport_bad_header_rejected_before_copy(tmp_path, monkeypatch):
    """列头漂移:拷贝前拒(RuntimeError),旧数据文件一字不动(#1954:
    修前数据文件已被换坏,之后每轮 rebuild 都炸)。"""
    data = tmp_path / "data" / "honyport_observed.csv"
    old_bytes = HONY_GOOD.encode()
    data.parent.mkdir(parents=True)
    data.write_bytes(old_bytes)
    inst, err = _hony_download({"honeypot-observed-2026-12-24.csv":
                                HONY_BAD_HEADER}, tmp_path, monkeypatch)
    assert isinstance(err, RuntimeError), err
    assert data.read_bytes() == old_bytes


def test_honyport_good_header_copies(tmp_path, monkeypatch):
    inst, err = _hony_download({"honeypot-observed-2026-12-24.csv":
                                HONY_GOOD}, tmp_path, monkeypatch)
    assert err is None, err
    assert (tmp_path / "data" / "honyport_observed.csv").read_bytes() == \
        HONY_GOOD.encode()


# ── T6 名册:CsvSource 一族过抽样守卫不误拒 ─────────────────────────

def _walk_subclasses(cls):
    for sub in cls.__subclasses__():
        yield sub
        yield from _walk_subclasses(sub)


def test_csv_sampling_guard_roster_no_false_reject(tmp_path):
    """每个走基类 download 且继承 CsvSource 缺省抽样守卫的子类,对
    生产真文件(只读副本)过 _guard_entries 必须放行(facts-1954 §4:
    真文件前 1000 行好行密度 99.9%–100%,N=1 千倍余量)。"""
    if not PROD_DIR.exists():
        pytest.skip("生产数据只读副本不在本机(untracked)")
    from ipdb._sources._base import CsvSource, IpListSource
    checked = sampled_ok = 0
    names = []
    for cls in _walk_subclasses(CsvSource):
        mod = cls.__module__
        if "test" in mod or mod.startswith("conftest"):
            continue   # 测试类
        if "download" in cls.__dict__:
            continue   # 自写 download(honyport / threatcluster),守卫各自接在写盘之前
        if cls._guard_entries is not CsvSource._guard_entries:
            continue   # 声明式 csv(覆写回不查,已整份走查)等
        fname = getattr(cls, "filename", None)
        p = PROD_DIR / fname if fname else None
        if not fname or not p.is_file():
            continue   # 无真文件,不产证据
        checked += 1
        names.append(cls.__name__)
        inst = cls(data_dir=tmp_path / cls.__name__)
        entries = inst.parse_raw(p.read_bytes())
        assert entries, f"{cls.__name__}: parse_raw empty on real file"
        cls._guard_entries(inst, entries)   # 拒则抛 RuntimeError
        sampled_ok += 1
    assert sampled_ok >= 1, (
        f"roster alive check failed: checked={checked} names={names}")
