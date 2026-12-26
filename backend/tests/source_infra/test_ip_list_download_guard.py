"""#1925 声明式名单源的下载期守卫。

守卫 = parser: ip_list 编译出的 parse_raw 末尾多一步:取出的词必须全部
是 IP 或网段(判法与 IpListSource.member_networks 同一把尺),有一个
认不出就整份不落盘、旧文件一字不动、下载任务失败。

先红后绿(#1925 §7.4):T1 / T2 / T5 改动前跑是红的;T3 / T4 / T6 钉
行为(绿)。逐源对拍(13 源 × 3 处盘上根 = 39 格)不许改用例迁就;
快照根目录 .eval-prod-data(旧名带日期的 fresh-20261224 已废,#1929)是 untracked 本
地件,目录不在时对应格 skip(与既有 mirror / data 根同一模式)。

#1940 加固(只钉不修:mtime / .dl 残留在修好的代码上本来就绿):
T1 补留痕断言(mtime 不动、.dl 不残留、任务面挂点三处留痕),
T6 补数词(测试里现数:放行词数 > 0、不过守卫尺的词数 = 0)。
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest
import yaml

from ipdb import _declarations as decl
from ipdb._sources._base import IpListSource

_SOURCES_DIR = Path(__file__).resolve().parents[2] / "ipdb" / "sources.d"
# 13 份 parser: ip_list 声明(ipsum 是 csv,不在内)。
SOURCES = sorted(
    p.stem for p in _SOURCES_DIR.glob("*.yaml")
    if yaml.safe_load(p.read_text(encoding="utf-8"))["parser"] == "ip_list"
)

# 主检出:两代盘上数据文件(T6 只读它们,落盘比对写 tmp 目录)。
# 从本文件位置向上推(backend/ 的上一级);CI 无镜像数据时 T6 全 skip,
# 只有本机有读数。工作树里没有 untracked 数据副本,可用环境变量指到
# 主检出的副本(与 test_handwritten_ip_list_guard.py 的
# IPRADAR_1931_REAL_DIR 同一做法,#1951)。
MAIN_CHECKOUT = Path(os.environ.get(
    "IPRADAR_GUARD_DATA_ROOT",
    str(Path(__file__).resolve().parents[2].parent)))


# ── 夹具 ────────────────────────────────────────────────────────────

def _compiled(name: str):
    """按仓内声明编译出类(doc, cls)。"""
    p = _SOURCES_DIR / f"{name}.yaml"
    doc = yaml.safe_load(p.read_text(encoding="utf-8"))
    return doc, decl._compile(doc, "repo", p)


def _probe_yaml(name: str, ip_list: dict | None) -> str:
    """零选项(或带选项)探针声明,必填字段照 binarydefense.yaml 写。"""
    opts = ""
    if ip_list:
        opts = "ip_list:\n" + "\n".join(
            f"  {k}: "
            f"{yaml.safe_dump(v, default_flow_style=True).strip()}"
            for k, v in ip_list.items()) + "\n"
    return f"""\
name: {name}
url: https://example.com/probe.txt
filename: {name}.txt
stale_days: 1
category: threat
reliability: 0.65
provenance_tier: B
publisher: probe
attribution:
  name: probe
  url: https://example.com/probe
data_license: CC-BY-4.0
fields: ["is_malicious"]
classification_type: blacklist
verdict: malicious
parser: ip_list
{opts}sample:
  input: |
    203.0.113.7
    203.0.113.8
  expect: ["203.0.113.7", "203.0.113.8"]
"""


def _probe_cls(tmp_path: Path, ip_list: dict | None):
    text = _probe_yaml("probe_guard", ip_list)
    p = tmp_path / "probe_guard.yaml"
    p.write_text(text, encoding="utf-8")
    doc = yaml.safe_load(text)
    return decl._compile(doc, "repo", p)


def _patch_download(monkeypatch, body: bytes) -> None:
    """假 download_file:把给定字节写进 scratch(照
    test_declarations.py::test_csv_html_response_raises_and_keeps_old_file
    的写法;download 每次调用时才 import,patch 模块属性即可)。"""
    import ipdb._sources._download as dl_mod

    def fake_download(url, dest, token=None, **kw):
        Path(dest).write_bytes(body)

    monkeypatch.setattr(dl_mod, "download_file", fake_download)


# ── T1:错误页整份拒收,旧文件一字不动(修前红)────────────────────

_HTML_PAGE = (b"<html>\n<head><title>403 Forbidden</title></head>\n"
              b"<body>Too Many Requests</body>\n</html>\n")
_ONE_LINE = b"Too Many Requests\n"
_JSON_ERR = b'{"error":"rate limited","retry":3600}\n'
_HALF_GOOD = b"203.0.113.7\n203.0.113.8\nPlease wait 30 minutes\n"


@pytest.mark.parametrize("body", [
    pytest.param(_HTML_PAGE, id="html-page"),
    pytest.param(_ONE_LINE, id="one-line-text"),
    pytest.param(_JSON_ERR, id="json-error"),
    pytest.param(_HALF_GOOD, id="half-good"),
])
def test_error_page_rejected_and_old_file_kept(tmp_path, monkeypatch, body):
    cls = _probe_cls(tmp_path, ip_list=None)
    inst = cls(data_dir=tmp_path)
    old = b"203.0.113.7\n203.0.113.8\n"
    inst._path.write_bytes(old)
    old_mtime = inst._path.stat().st_mtime_ns
    _patch_download(monkeypatch, body)
    with pytest.raises(RuntimeError, match="not IP/CIDR"):
        inst.download()
    assert inst._path.read_bytes() == old
    # #1940 P2-3 留痕:拒收前后旧文件连 mtime 都不动;.dl 暂存件不残留
    # (scratch 由 download 的 finally 清;本就绿,本票是钉子不是修 bug)。
    assert inst._path.stat().st_mtime_ns == old_mtime
    assert not inst._path.with_name(
        inst._path.name + ".dl").exists()


@pytest.mark.parametrize("body", [
    pytest.param(_HTML_PAGE, id="html-page"),
    pytest.param(_ONE_LINE, id="one-line-text"),
    pytest.param(_JSON_ERR, id="json-error"),
    pytest.param(b"203.0.113.7 # ok\nTotal: 3\n", id="half-good"),
])
def test_error_page_rejected_with_opts(tmp_path, monkeypatch, body):
    cls = _probe_cls(tmp_path, ip_list={"strip_inline_comment": ["#"]})
    inst = cls(data_dir=tmp_path)
    old = b"203.0.113.7\n"
    inst._path.write_bytes(old)
    _patch_download(monkeypatch, body)
    with pytest.raises(RuntimeError, match="not IP/CIDR"):
        inst.download()
    assert inst._path.read_bytes() == old


# ── T1b:#1940 P2-3 守卫拒收经任务面挂点留痕 ─────────────────────

def test_guard_rejection_visible_via_task_hook(tmp_path, monkeypatch, caplog):
    """守卫的 RuntimeError 经 UpdateManager._run_task 的通用挂点产出三处
    留痕(先例 = tests/sources/test_rebuild_log_ndjson.py 的
    _run_one_download_failure / _wait_rows):容器 WARNING「download
    failed for <源名>」、任务 failed 且 error_code=download(str(e) 进
    task.error)、rebuild-log 恰一行 download_failed(status=异常类名、
    host=主机名;任务级行不带 error_tail —— 异常文案只进 WARNING 与
    task.error,尾摘只在单家 partial 行 / rebuild_failed 行,#1940
    P2-2 口径)。"""
    import logging
    import threading

    import ipdb._rebuild_log as rl
    from ipdb._rebuild_log import LOG_NAME
    from ipdb._tasks import UpdateManager

    # 节流态是模块级内存 dict(同 #910 修批 S-6:.clear() 直清隔离,
    # 不走 monkeypatch,#557 patch 基线棘轮保持精确相等)。
    # 清理放 try/finally:用例中途失败也不把键留给同进程后续用例。
    rl._recent_failures.clear()
    try:
        _guard_rejection_visible_via_task_hook_body(
            tmp_path, monkeypatch, caplog)
    finally:
        rl._recent_failures.clear()


def _guard_rejection_visible_via_task_hook_body(tmp_path, monkeypatch,
                                                caplog):
    import logging
    import threading

    from ipdb._rebuild_log import LOG_NAME
    from ipdb._tasks import UpdateManager

    cls = _probe_cls(tmp_path, ip_list=None)
    inst = cls(data_dir=tmp_path)
    old = b"203.0.113.7\n"
    inst._path.write_bytes(old)
    _patch_download(monkeypatch, _HTML_PAGE)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    mgr = UpdateManager(
        resolve_source=lambda n: inst if n == inst.name else None,
        lock_for=lambda n: threading.Lock(), concurrency=1)
    with caplog.at_level(logging.WARNING):
        mgr.enqueue_one(inst.name)
        snap = mgr.wait_snapshot(
            lambda s: all(tk["state"] in ("done", "failed", "cancelled")
                          for tk in s["tasks"]), timeout=5)
    (tk,) = snap["tasks"]
    assert tk["state"] == "failed"
    assert mgr.task_failure_kind(tk["id"]) == "download"
    # WARNING「download failed for」在 _set_state 之前发,行落卷在
    # _set_state 之后同线程:到达终态时记录必已在 caplog。与
    # _wait_log_record 盯的 append-failed warning(在终态之后发)不是
    # 一条,结论相反,不能混引。
    assert any("download failed for probe_guard" in r.message
               and r.levelno == logging.WARNING
               and r.name == "ipdb._tasks"
               for r in caplog.records)
    assert "not IP/CIDR" in mgr.task_error(tk["id"])
    assert inst._path.read_bytes() == old          # 旧文件仍一字不动
    # 落卷行可能晚终态半拍,直接等文件面(#910 修批同款轮询)。
    log = tmp_path / LOG_NAME
    deadline = time.monotonic() + 5
    rows = []
    while time.monotonic() < deadline:
        rows = ([json.loads(ln) for ln in log.read_text().splitlines() if ln]
                if log.exists() else [])
        if len(rows) >= 1:
            break
        time.sleep(0.02)
    # 超时/双行时给出卷上现值,不抛裸 ValueError(同 review-1595 P2)。
    assert rows, (log.read_text() if log.exists() else "<no rebuild-log>")
    (row,) = rows
    assert row["event"] == "download_failed"
    assert row["source"] == "probe_guard"
    assert row["status"] == "RuntimeError"          # 非 HTTP 异常 → 类名
    assert row["host"] == "example.com"
    assert row["retries"] is None
    assert "error_tail" not in row                   # 任务级行不带异常文案
    assert "partial" not in row and "feed" not in row


# ── T2:文案带源名、N of M、坏词 repr,不带 URL(修前红)──────────

def test_guard_message_names_source_and_bad_tokens(tmp_path, monkeypatch):
    cls = _probe_cls(tmp_path, ip_list=None)
    inst = cls(data_dir=tmp_path)
    inst._path.write_bytes(b"203.0.113.7\n")
    _patch_download(
        monkeypatch, b"203.0.113.7\n203.0.113.8\nnot-an-ip\n")
    with pytest.raises(RuntimeError) as ei:
        inst.download()
    msg = str(ei.value)
    assert "probe_guard" in msg
    assert "1 of 3 lines are not IP/CIDR" in msg
    assert repr("not-an-ip") in msg
    assert "http" not in msg


# ── T3:干净名单守卫开 / 关字节相同(钉行为,常绿)────────────────

_SPLIT_ON = {"split_on": ":", "column": 0}
_INLINE = {"strip_inline_comment": ["#"]}


def _clean_body(ip_list: dict | None):
    """按源的真实形状拼干净正文 + 期望词(顺序同 token_of_line)。"""
    if ip_list == _SPLIT_ON:
        body = ("# header comment\n"
                "203.0.113.7\n"
                "203.0.113.8:8080\n"
                "\n"
                "198.51.100.9:1080\n")
        want = ["203.0.113.7", "203.0.113.8", "198.51.100.9"]
    elif ip_list == _INLINE:
        body = ("# header comment\n"
                "\n"
                "203.0.113.7\n"
                "2001:db8::1\n"
                "198.51.100.0/24\n"
                "2001:db8::/32\n"
                "203.0.113.9 # tagged\n")
        want = ["203.0.113.7", "2001:db8::1", "198.51.100.0/24",
                "2001:db8::/32", "203.0.113.9"]
    else:
        body = ("# header comment\n"
                "\n"
                "203.0.113.7\n"
                "2001:db8::1\n"
                "198.51.100.0/24\n"
                "2001:db8::/32\n"
                "203.0.113.9 # tagged\n")
        # 零选项缺省不剥行内注释:词带着注释原样落盘(守卫判前剥掉)。
        want = ["203.0.113.7", "2001:db8::1", "198.51.100.0/24",
                "2001:db8::/32", "203.0.113.9 # tagged"]
    return body.encode("utf-8"), want


@pytest.mark.parametrize("src", SOURCES)
def test_clean_lists_install_identical_bytes_guard_on_and_off(
        tmp_path, monkeypatch, src):
    doc, cls = _compiled(src)
    body, want = _clean_body(doc.get("ip_list"))
    inst = cls(data_dir=tmp_path)
    inst._path.write_bytes(b"203.0.113.7\n")
    _patch_download(monkeypatch, body)
    inst.download()
    on_bytes = inst._path.read_bytes()
    # 守卫关 = 修前行为:编译一份不带守卫的 parse_raw 装到实例上
    # (guard 参数只给测试用,生产行为不变;不 patch 私名,#557 计数闸)。
    plan = decl._compile_ip_list_parse(doc.get("ip_list"), None, guard=False)
    monkeypatch.setattr(inst, "parse_raw", lambda raw: plan.parse_raw(inst, raw))
    inst.download()
    off_bytes = inst._path.read_bytes()
    expected = ("\n".join(want) + "\n").encode("utf-8")
    assert on_bytes == expected
    assert off_bytes == expected


# ── T4:守卫谓词与 member_networks 同一把尺(59 条边角输入)────────

EDGE = ["1.2.3.4", "1.2.3.4/24", "1.2.3.4/32", "1.2.3.4/33", "255.255.255.255",
        "0.0.0.0", "::1", "2001:db8::/32", "2001:DB8::1", "::ffff:1.2.3.4",
        "::ffff:1.2.3.4/128", "1.2.3.04", "01.2.3.4", "0177.0.0.1", "1.2.3",
        "1.2.3.4.5", "1.2.3.4:80", "[::1]:80", "fe80::1%eth0", "fe80::1%25eth0",
        "1.2.3.4%eth0", "::/129", "1.2.3.4/024", "1.2.3.4/", "/24",
        "1.2.3.4 /24", "1.2.3.4/ 24", "1.2.3.4/-1", "2130706433", "0x7f000001",
        "1.2.3.4 # x", "1.2.3.4;x", "1.2.3.4;a#b", "a#1.2.3.4;b", "#1.2.3.4",
        ";x", "﻿1.2.3.4", "1.2.3.4\r", " 1.2.3.4", "1.2.3.4 ",
        "1.2.3.4​", "1.2.3.4\t#x", "1.2.3.4,1700000000", "localhost",
        "example.com", "N/A", "-", "Total: 12", "<html>",
        "Too Many Requests", '{"error":"rate limited"}', "<!DOCTYPE html>",
        "1.2.3.4/24#note", "1.2.3.4/24;x", "1.2.3.4#;x", "1;2.3.4",
        "1.2.3.4 /24;x", "　1.2.3.4", "１.２.３.４"]


class _MemberProbe(IpListSource):
    name = "probe_member_networks"
    url = "https://example.com/probe.txt"
    filename = "probe_member_networks.txt"
    fields = ["is_malicious"]
    infra_noise_filter = False


@pytest.mark.parametrize("tok", EDGE)
def test_guard_verdict_equals_member_networks(tmp_path, tok):
    inst = _MemberProbe(data_dir=tmp_path)
    inst._path.write_bytes((tok + "\n").encode("utf-8"))
    got = sum(1 for _ in inst.member_networks())
    assert decl._list_line_is_ip(tok) == (got == 1)


# ── T5:样例含坏词 → 校验期就红(修前红)─────────────────────────

def test_sample_with_bad_token_fails_validation(tmp_path):
    text = _probe_yaml("probe_bad_sample", ip_list=None).replace(
        "    203.0.113.8\n", "    203.0.113.8\n    error-page-garbage\n")
    p = tmp_path / "probe_bad_sample.yaml"
    p.write_text(text, encoding="utf-8")
    doc = yaml.safe_load(text)
    errs, cls = decl._build_decl(doc, p, text, "repo")
    assert cls is None
    assert len(errs) == 1
    reason = errs[0]["reason"]
    assert reason.startswith("编译/样例执行失败: RuntimeError:")
    assert "probe_bad_sample" in reason
    assert "not IP/CIDR" in reason


# ── T6:逐源对拍 13 源 × 3 处盘上根 = 39 格 ──────────────────────
# 带日期的快照根(fresh-prod)是 untracked 本地件,目录不在时对应格
# skip(与既有 mirror / data 根同一模式,CI 无这些数据)。
_ON_DISK_ROOTS = [
    ("mirror", MAIN_CHECKOUT / ".eval-gate-mirror"),
    ("data", MAIN_CHECKOUT / "backend" / "data"),
    # #1951 T6:生产数据只读快照(untracked 本地件,CI 无 → real_mirror
    # 缺省 skip,#2055;旧目录名 .eval-prod-data.fresh-20261224 已不存在,
    # #1929 改名后指 .eval-prod-data)。
    ("fresh-prod", MAIN_CHECKOUT / ".eval-prod-data"),
]


@pytest.mark.real_mirror
@pytest.mark.parametrize("src,root_name,root", [
    (s, n, r) for s in SOURCES for n, r in _ON_DISK_ROOTS
])
def test_real_on_disk_files_pass_guard(tmp_path, monkeypatch, src,
                                       root_name, root):
    doc, cls = _compiled(src)
    p = root / doc["filename"]
    if not p.exists():
        pytest.skip(f"on-disk file missing: {p}")
    raw = p.read_bytes()
    inst = cls(data_dir=tmp_path)
    _patch_download(monkeypatch, raw)
    inst.download()
    assert inst._path.read_bytes() == raw
    # #1940 P2-4 数词(测试里现数):守卫放行的词数 = 守卫开 parse_raw
    # 的条目数(ip_list 每行一词,行含行内注释时词带注释、判前剥掉)。
    # 真读数 = 不过守卫尺的词数(守卫关−守卫开的差按构造恒为 0,不是
    # 读数,review-1948 P2-2);放行 > 0(download 的 no-entries 抛错
    # 已兜一层,这里显式钉)。PR #1937 正文的「462,093 词拒 0」是设计稿
    # 附录 A 的扫描读数,不属本用例。
    on_plan = decl._compile_ip_list_parse(doc.get("ip_list"), None)
    off_plan = decl._compile_ip_list_parse(doc.get("ip_list"), None,
                                           guard=False)
    words_on = on_plan.parse_raw(inst, raw)
    words_off = off_plan.parse_raw(inst, raw)
    rejected = sum(1 for t in words_on if not decl._list_line_is_ip(t))
    assert len(words_on) > 0
    assert rejected == 0
    # 守卫关字节比对复用 off_plan,不重复编译(review-1948 P3-c)。
    monkeypatch.setattr(inst, "parse_raw",
                        lambda r: off_plan.parse_raw(inst, r))
    inst.download()
    assert inst._path.read_bytes() == raw
    print(f"guard-on/off byte-identical: {src} {root_name} "
          f"({len(raw)} bytes, words on/off = "
          f"{len(words_on)}/{len(words_off)}, rejected {rejected}, {p})")


# ── #1951:纯注释行不再整份拒(先红后绿)──────────────────────

# 修前两条守卫路径对「纯 ; 整行」当坏词整份拒(_ip_list_tokens 路径
# 不产出所以不查,基类 parse_raw 与声明式取词器拒),读循环对所有源
# 都跳——整份拒 = 误拒真上游数据(对照表 facts-1951 §2)。
_SEMI_HEADER = b"; header comment\n203.0.113.7\n198.51.100.8\n"
_HASH_HEADER = b"# header comment\n203.0.113.7\n"
_COMMENT_PLUS_BAD = b"203.0.113.7\n; pure comment\nnot-an-ip\n"


def _base_path_instance(tmp_path):
    """基类 parse_raw + 基类 download 的真源(nerd_medconf)。"""
    from ipdb._sources.nerd_medconf import NerdMedConfSource
    return NerdMedConfSource(data_dir=tmp_path)


@pytest.mark.parametrize("kind", ["declared", "base"])
def test_pure_semi_comment_line_not_rejected(tmp_path, monkeypatch, kind):
    """#1951 T1 / T2:纯 ; 注释行 + 数据行,修前整份拒(红)、修后
    落盘成功。基类 parse_raw 路径字节 = 纯数据行(注释行不进落盘,
    读循环本来就跳);声明式取词器原样落盘的契约不变(读循环会跳
    过该行)。"""
    if kind == "base":
        inst = _base_path_instance(tmp_path)
    else:
        inst = _probe_cls(tmp_path, ip_list=None)(data_dir=tmp_path)
    _patch_download(monkeypatch, _SEMI_HEADER)
    inst.download()   # 修前:RuntimeError not IP/CIDR
    written = inst._path.read_bytes()
    assert b"203.0.113.7" in written and b"198.51.100.8" in written
    if kind == "base":
        assert written == b"203.0.113.7\n198.51.100.8\n"
    else:
        # P3-5(review-1955):声明式取词器原样落盘(含纯注释行)的
        # 契约钉死在字节级,以实际落盘为准。
        assert written == _SEMI_HEADER


@pytest.mark.parametrize("kind", ["declared", "base"])
def test_pure_hash_comment_line_still_installs(tmp_path, monkeypatch, kind):
    """#1951 T3:# 整行注释本来就过(钉子,防回退成整份拒)。"""
    if kind == "base":
        inst = _base_path_instance(tmp_path)
        want = b"203.0.113.7\n"
    else:
        inst = _probe_cls(tmp_path, ip_list=None)(data_dir=tmp_path)
        want = b"203.0.113.7\n"   # 声明式取词器滤 # 开头行 → 注释行不进词不落盘
    _patch_download(monkeypatch, _HASH_HEADER)
    inst.download()
    assert inst._path.read_bytes() == want


# ── #1951 回修 P1-1(review-1955):只有纯注释行的响应零数据,不得落盘 ──

_COMMENT_ONLY = b"; header\n"


@pytest.mark.parametrize("kind", ["declared", "nordvpn"])
def test_pure_comment_only_response_rejected(tmp_path, monkeypatch, kind):
    """只有纯 ``;`` 注释行的响应 = 零数据:修前声明式 ip_list 与
    nordvpn 的取词器把 ``; header`` 当条目(entries 非空)、守卫又跳
    过纯注释词,零数据文件落盘顶掉好文件(红);修后基类 download
    的零条目判改成「没有一个非纯注释条目」就抛 No entries parsed,
    旧文件一字不动。一处改盖住基类缺省、nordvpn、声明式(都走基类
    download);共用尺不动(坏词判归守卫,零数据判归 download)。"""
    if kind == "declared":
        inst = _probe_cls(tmp_path, ip_list=None)(data_dir=tmp_path)
    else:
        from ipdb._sources.nordvpn import NordVPNSource
        inst = NordVPNSource(data_dir=tmp_path)
    old = b"203.0.113.7\n"
    inst._path.write_bytes(old)
    _patch_download(monkeypatch, _COMMENT_ONLY)
    with pytest.raises(RuntimeError, match="No entries parsed"):
        inst.download()
    assert inst._path.read_bytes() == old


@pytest.mark.parametrize("kind", ["declared", "base"])
def test_bad_data_word_with_pure_comment_still_rejected(
        tmp_path, monkeypatch, kind):
    """#1951 T4:数据行一个坏词 + 一行纯注释 → 仍然整份拒(零阈值
    不变,跳过的只有纯注释行这一类词)。"""
    if kind == "base":
        inst = _base_path_instance(tmp_path)
    else:
        inst = _probe_cls(tmp_path, ip_list=None)(data_dir=tmp_path)
    old = b"203.0.113.7\n"
    inst._path.write_bytes(old)
    _patch_download(monkeypatch, _COMMENT_PLUS_BAD)
    with pytest.raises(RuntimeError, match="not IP/CIDR"):
        inst.download()
    assert inst._path.read_bytes() == old


def _walk_subclasses(cls):
    for sub in cls.__subclasses__():
        yield sub
        yield from _walk_subclasses(sub)


def test_guard_roster_pure_comment_only_class_skipped(tmp_path):
    """#1951 T5 名册:所有走缺省守卫(_guard_entries 未覆写)的具体
    子类,数据行坏词 + 纯注释行仍然整份拒(改动只少查纯注释行这一
    类词,没有源从「查」变「不查」);纯注释行本身不拒。

    口径(review-1955 P3-3):不排除 ``Declared_`` 声明类——它们没覆
    写 _guard_entries,和 PR 描述同一口径,此处写明。已知类名钉死:
    NerdMedConfSource(基类 parse_raw 路径)与 DanMeUkTorSource(自写
    download、守卫挂在 _validate_raw)在册;CsvSource 覆写了
    _guard_entries(entry 是整份文件文本)不在册;声明式 ip_list 探
    针类在册。"""
    from ipdb._sources._base import CsvSource, IpListSource, \
        _reject_non_ip_tokens
    from ipdb._sources.danmeuk_tor import DanMeUkTorSource
    # 声明式 ip_list 探针类先编译(建类即注册子类),进本测试的名册。
    probe_cls = _probe_cls(tmp_path, ip_list=None)
    assert CsvSource._guard_entries is not IpListSource._guard_entries
    checked = []
    for cls in _walk_subclasses(IpListSource):
        if "test" in cls.__module__ or cls.__module__.startswith("conftest"):
            continue   # 测试类
        if cls._guard_entries is not IpListSource._guard_entries:
            continue   # 按类型声明 entry 不是 IP 词(CsvSource 一族等)
        inst = cls(data_dir=tmp_path / f"{cls.__name__}-{len(checked)}")
        with pytest.raises(RuntimeError, match="not IP/CIDR"):
            inst._guard_entries(
                ["203.0.113.7", "; pure comment", "# pure comment",
                 "not-an-ip"])
        inst._guard_entries(
            ["203.0.113.7", "; pure comment", "# pure comment"])
        checked.append(cls.__name__)
    # 存活断言钉已知类名(名册不能空转):基类 parse_raw 路径、自写
    # download 路径、声明式 ip_list 各一个必须在场。
    assert "NerdMedConfSource" in checked, checked
    assert "DanMeUkTorSource" in checked, checked
    assert probe_cls.__name__ in checked, checked
    assert "CsvSource" not in checked, checked
    assert len(checked) >= 3, checked
