"""#1925 声明式名单源的下载期守卫。

守卫 = parser: ip_list 编译出的 parse_raw 末尾多一步:取出的词必须全部
是 IP 或网段(判法与 IpListSource.member_networks 同一把尺),有一个
认不出就整份不落盘、旧文件一字不动、下载任务失败。

先红后绿(#1925 §7.4):T1 / T2 / T5 改动前跑是红的;T3 / T4 / T6 钉
行为(绿)。逐源对拍(26 份盘上文件)不许改用例迁就。
"""
from __future__ import annotations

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
MAIN_CHECKOUT = Path("/home/huxiao/dev/pi-ip-lookup-tool")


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
    _patch_download(monkeypatch, body)
    with pytest.raises(RuntimeError):
        inst.download()
    assert inst._path.read_bytes() == old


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
    with pytest.raises(RuntimeError):
        inst.download()
    assert inst._path.read_bytes() == old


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
        "  expect: [\"203.0.113.7\", \"203.0.113.8\"]\n",
        "  expect: [\"203.0.113.7\", \"203.0.113.8\"]\n").replace(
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


# ── T6:逐源对拍 13 源 × 两处盘上文件 = 26 份 ────────────────────

_ON_DISK_ROOTS = [
    ("mirror", MAIN_CHECKOUT / ".eval-gate-mirror"),
    ("data", MAIN_CHECKOUT / "backend" / "data"),
]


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
    plan = decl._compile_ip_list_parse(doc.get("ip_list"), None, guard=False)
    monkeypatch.setattr(inst, "parse_raw", lambda r: plan.parse_raw(inst, r))
    inst.download()
    assert inst._path.read_bytes() == raw
    print(f"guard-on/off byte-identical: {src} {root_name} "
          f"({len(raw)} bytes, {p})")
