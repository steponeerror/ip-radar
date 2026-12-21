"""#1797 T4a-2:数据目录 .py 源加载与统一扫描入口。

要证红:每条用例先于实现写好、先跑红再实现。数据目录用 tmp_path,
照 test_declarations.py 的 patched_dirs 写法把两个声明目录指过去。
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

from ipdb import _declarations as decl
from ipdb import _registry


# ── 夹具与 .py 源文件模板 ───────────────────────────────────────────

@pytest.fixture()
def patched_dirs(tmp_path, monkeypatch):
    """把两个声明目录指到 tmp_path(不真往仓里放文件)。"""
    repo = tmp_path / "repo.d"
    data = tmp_path / "data.d"
    repo.mkdir()
    data.mkdir()
    monkeypatch.setattr(decl, "repo_decl_dir", lambda: repo)
    monkeypatch.setattr(decl, "data_decl_dir", lambda _d: data)
    return repo, data


# 四种相对导入各一行(事实:backend/ipdb/_sources 下 102 个文件 21 种
# 写法,模块名 ipdb._sources._data_* 时 __package__ 自然成立)。
PY_SOURCE_MODULE = '''\
from ._base import IpListSource
from .._evidence import Evidence
from . import _base
from .. import _evidence


class PyDataSample(IpListSource):
    name = "py_data_sample"
    url = "https://example.com/py-data.txt"
    filename = "py_data_sample.txt"
    stale_days = 3
    category = "threat"
    reliability = 0.55
    fields = ("is_malicious",)
'''


def _variant(cls_name: str, source_name: str, **overrides: str) -> str:
    """按模板换类名/源名/属性的一份合法 .py 源。"""
    text = PY_SOURCE_MODULE.replace("PyDataSample", cls_name).replace(
        '"py_data_sample"', f'"{source_name}"')
    for old, new in overrides.items():
        text = text.replace(old, new)
    return text


# ── 1. .py 源文件加载(相对导入 + 类标记)───────────────────────────

def test_py_source_loaded_with_relative_imports(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    p = data / "sample_py.py"
    p.write_text(PY_SOURCE_MODULE, encoding="utf-8")
    sources = _registry._discover_sources(tmp_path / "dataroot")
    inst = [s for s in sources if s.name == "py_data_sample"]
    assert len(inst) == 1
    inst = inst[0]
    assert inst.declared_in == "data"
    assert type(inst).__module__ == "ipdb._sources._data_sample_py"
    assert inst.declaration_path == str(p)
    assert inst.declaration_sha256 == hashlib.sha256(
        p.read_bytes()).hexdigest()


# ── 2. 语法错误:记错、sys.modules 干净、启动不炸 ──────────────────

def test_syntax_error_recorded_sysmodules_clean(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    (data / "broken.py").write_text("class Broken(:\n", encoding="utf-8")
    scan = decl.scan_data_sources(tmp_path / "dataroot")
    assert any("broken.py" in e["file"] for e in scan.errors)
    assert "ipdb._sources._data_broken" not in sys.modules
    # 启动不炸(统一扫描入口对坏文件不抛)
    sources = _registry._discover_sources(tmp_path / "dataroot")
    assert all("broken" not in s.name for s in sources)
    assert any("broken.py" in e["file"] for e in decl.declaration_errors())


# ── 3. 类定义期抛错两种:记错跳过、sys.modules 干净 ─────────────────

def test_class_body_raise_recorded(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    (data / "boom.py").write_text(
        'from ._base import IpListSource\n\n\n'
        'class PyBoomSource(IpListSource):\n'
        '    name = "py_boom"\n'
        '    url = "https://example.com/boom.txt"\n'
        '    filename = "py_boom.txt"\n'
        '    fields = ("is_malicious",)\n'
        '    raise RuntimeError("boom in class body")\n',
        encoding="utf-8")
    scan = decl.scan_data_sources(tmp_path / "dataroot")
    assert any("boom.py" in e["file"] for e in scan.errors)
    assert "ipdb._sources._data_boom" not in sys.modules
    sources = _registry._discover_sources(tmp_path / "dataroot")
    assert all(s.name != "py_boom" for s in sources)


def test_init_subclass_guard_recorded(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    (data / "nokeys.py").write_text(
        'from ._base import IpListSource\n\n\n'
        'class PyNoKeysSource(IpListSource):\n'
        '    name = "py_nokeys"\n'
        '    url = "https://example.com/nokeys.txt"\n'
        '    filename = "py_nokeys.txt"\n'
        '    fields = ("is_malicious",)\n'
        '    ip_rows = False\n',
        encoding="utf-8")
    scan = decl.scan_data_sources(tmp_path / "dataroot")
    assert any("nokeys.py" in e["file"] and "TypeError" in e["reason"]
               for e in scan.errors)
    assert "ipdb._sources._data_nokeys" not in sys.modules
    sources = _registry._discover_sources(tmp_path / "dataroot")
    assert all(s.name != "py_nokeys" for s in sources)


# ── 4. 同一文件改内容再扫:新定义生效,不留旧类 ─────────────────────

def test_changed_file_reloads(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    p = data / "evolve.py"
    p.write_text(_variant("PyEvolveSource", "py_evolve_a"), encoding="utf-8")
    sources = _registry._discover_sources(tmp_path / "dataroot")
    assert any(s.name == "py_evolve_a" for s in sources)
    p.write_text(_variant("PyEvolveBSource", "py_evolve_b"), encoding="utf-8")
    sources = _registry._discover_sources(tmp_path / "dataroot")
    names = {s.name for s in sources}
    assert "py_evolve_b" in names
    assert "py_evolve_a" not in names


# ── 5. 一个文件两个源类:都进名单;文件搬走,都出名单 ────────────────

def test_two_classes_come_and_go_as_one_file(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    p = data / "twin.py"
    p.write_text(
        'from ._base import IpListSource\n\n\n'
        'class PyTwinA(IpListSource):\n'
        '    name = "py_twin_a"\n'
        '    url = "https://example.com/a.txt"\n'
        '    filename = "py_twin_a.txt"\n'
        '    stale_days = 3\n'
        '    category = "threat"\n'
        '    reliability = 0.55\n'
        '    fields = ("is_malicious",)\n\n\n'
        'class PyTwinB(IpListSource):\n'
        '    name = "py_twin_b"\n'
        '    url = "https://example.com/b.txt"\n'
        '    filename = "py_twin_b.txt"\n'
        '    stale_days = 3\n'
        '    category = "threat"\n'
        '    reliability = 0.55\n'
        '    fields = ("is_malicious",)\n',
        encoding="utf-8")
    sources = _registry._discover_sources(tmp_path / "dataroot")
    names = {s.name for s in sources}
    assert {"py_twin_a", "py_twin_b"} <= names
    p.unlink()
    sources = _registry._discover_sources(tmp_path / "dataroot")
    names = {s.name for s in sources}
    assert "py_twin_a" not in names and "py_twin_b" not in names


# ── 6. 辅助类(无 name/fields)不进名单 ─────────────────────────────

def test_helper_class_not_registered(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    (data / "helpers.py").write_text(
        'from ._base import IpListSource\n\n\n'
        'class _RowUtil:\n'
        '    pass\n\n\n'
        'class PyHelperSrc(IpListSource):\n'
        '    name = "py_with_helper"\n'
        '    url = "https://example.com/h.txt"\n'
        '    filename = "py_with_helper.txt"\n'
        '    stale_days = 3\n'
        '    category = "threat"\n'
        '    reliability = 0.55\n'
        '    fields = ("is_malicious",)\n',
        encoding="utf-8")
    sources = _registry._discover_sources(tmp_path / "dataroot")
    names = {s.name for s in sources}
    assert "py_with_helper" in names
    assert all(s.name != "_RowUtil" for s in sources)


# ── 7. 重名:与仓内源 / 与数据目录 YAML 声明 ────────────────────────

def test_name_clash_with_repo_source(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    (data / "clashrepo.py").write_text(_variant(
        "PyClashRepo", "py_clash_repo",
        **{'name = "py_clash_repo"': 'name = "tor_exits"'}),
        encoding="utf-8")
    sources = _registry._discover_sources(tmp_path / "dataroot")
    hits = [s for s in sources if s.name == "tor_exits"]
    assert len(hits) == 1
    assert getattr(hits[0], "declared_in", None) != "data"
    errs = decl.declaration_errors()
    assert any("clashrepo.py" in e["file"] for e in errs)


def test_name_clash_with_data_yaml(tmp_path, patched_dirs):
    from tests.source_infra.test_declarations import VALID_IP_LIST
    _repo, data = patched_dirs
    (data / "clash.yaml").write_text(VALID_IP_LIST, encoding="utf-8")
    (data / "clashpy.py").write_text(_variant(
        "PyClashYaml", "py_clash_yaml",
        **{'name = "py_clash_yaml"': 'name = "decl_sample_list"'}),
        encoding="utf-8")
    sources = _registry._discover_sources(tmp_path / "dataroot")
    names = {s.name for s in sources}
    assert "decl_sample_list" in names
    # .py 先扫,YAML 后扫:后扫到的 YAML 声明记错跳过,进名单的是 .py 源
    hits = [s for s in sources if s.name == "decl_sample_list"]
    assert len(hits) == 1 and hits[0].declared_in == "data"
    errs = decl.declaration_errors()
    assert any("clash.yaml" in e["file"] for e in errs)


# ── 8. 开关与演示模式 + 判法一致性 ──────────────────────────────────

def test_switch_off_skips(tmp_path, patched_dirs, monkeypatch):
    _repo, data = patched_dirs
    (data / "sample_py.py").write_text(PY_SOURCE_MODULE, encoding="utf-8")
    monkeypatch.setenv("IP_RADAR_DATA_PY_SOURCES", "0")
    monkeypatch.delenv("IP_RADAR_PUBLIC_DEMO", raising=False)
    scan = decl.scan_data_sources(tmp_path / "dataroot")
    # 每个被跳过的 .py 文件各一条(P2-2 评审),不再是整目录一条
    assert len(scan.skipped) == 1
    s = scan.skipped[0]
    assert s["file"].endswith("sample_py.py")
    assert s["kind"] == "py" and s["status"] == "skipped"
    assert "开关关闭" in s["reason"]
    assert all(x.name != "py_data_sample" for x in scan.instances)


def test_public_demo_skips(tmp_path, patched_dirs, monkeypatch):
    _repo, data = patched_dirs
    (data / "a.py").write_text(PY_SOURCE_MODULE, encoding="utf-8")
    (data / "b.py").write_text(_variant("PyB", "py_b"), encoding="utf-8")
    monkeypatch.setenv("IP_RADAR_PUBLIC_DEMO", "1")
    monkeypatch.delenv("IP_RADAR_DATA_PY_SOURCES", raising=False)
    scan = decl.scan_data_sources(tmp_path / "dataroot")
    # 每个被跳过的 .py 文件各一条(P2-2 评审)
    assert {Path(s["file"]).name for s in scan.skipped} == {"a.py", "b.py"}
    assert all(s["kind"] == "py" and s["status"] == "skipped"
               and "公开演示模式" in s["reason"] for s in scan.skipped)
    assert all(x.name not in ("py_data_sample", "py_b")
               for x in scan.instances)


# ── 8b. 模块体副作用:演示模式不执行、启动路径只执行一次(P2-6 评审)──

def test_demo_mode_module_body_not_executed(tmp_path, patched_dirs, monkeypatch):
    """模块体里的副作用代码(往标记文件 touch)在演示模式下绝不执行。"""
    _repo, data = patched_dirs
    marker = data / "marker.txt"
    (data / "toucher.py").write_text(
        "from pathlib import Path\n"
        "Path(__file__).with_name('marker.txt').touch()\n\n"
        + PY_SOURCE_MODULE, encoding="utf-8")
    monkeypatch.setenv("IP_RADAR_PUBLIC_DEMO", "1")
    monkeypatch.delenv("IP_RADAR_DATA_PY_SOURCES", raising=False)
    _registry._discover_sources(tmp_path / "dataroot")
    assert not marker.exists()


def test_module_body_executed_exactly_once(tmp_path, patched_dirs):
    """启动路径(._discover_sources)对同一 .py 只执行一次模块体。"""
    _repo, data = patched_dirs
    counter = data / "counter.txt"
    (data / "counter_src.py").write_text(
        "from pathlib import Path\n"
        "with Path(__file__).with_name('counter.txt').open('a',"
        " encoding='utf-8') as f:\n"
        "    f.write('x\\n')\n\n"
        + PY_SOURCE_MODULE, encoding="utf-8")
    _registry._discover_sources(tmp_path / "dataroot")
    assert counter.read_text(encoding="utf-8") == "x\n"


# ── 8c. 加载不写 __pycache__(P2-5 评审)──────────────────────────

def test_load_does_not_write_pycache(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    p = data / "sample_py.py"
    p.write_text(PY_SOURCE_MODULE, encoding="utf-8")
    scan = decl.scan_data_sources(tmp_path / "dataroot")
    assert any(x.name == "py_data_sample" for x in scan.instances)
    assert not (data / "__pycache__").exists()


def test_demo_judgment_matches_main(tmp_path, monkeypatch):
    from main import public_demo_enabled
    for v in ["", "1", "true", "0"]:
        monkeypatch.setenv("IP_RADAR_PUBLIC_DEMO", v)
        assert decl._public_demo_active() == public_demo_enabled(), v


# ── 9. 文件名不是合法标识符:记错 ───────────────────────────────────

def test_invalid_stem_recorded(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    (data / "my-list.py").write_text(PY_SOURCE_MODULE, encoding="utf-8")
    scan = decl.scan_data_sources(tmp_path / "dataroot")
    assert any("my-list.py" in e["file"] for e in scan.errors)
    sources = _registry._discover_sources(tmp_path / "dataroot")
    assert all(s.name != "py_data_sample" for s in sources)


# ── 10. 元数据契约不过:记错跳过、启动不炸 ──────────────────────────

def test_metadata_contract_fail_recorded(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    (data / "badcat.py").write_text(_variant(
        "PyBadCat", "py_badcat",
        **{'category = "threat"': 'category = "bogus"'}),
        encoding="utf-8")
    scan = decl.scan_data_sources(tmp_path / "dataroot")
    assert any("badcat.py" in e["file"] and "metadata_problems" in e["reason"]
               for e in scan.errors)
    sources = _registry._discover_sources(tmp_path / "dataroot")
    assert all(s.name != "py_badcat" for s in sources)
    assert any("badcat.py" in e["file"] for e in decl.declaration_errors())


# ── 补充:move_data_source_aside(验搬文件函数本身,总纲把接口测试
#    放在第 4 张,这里先钉函数行为)────────────────────────────────────

def test_move_data_source_aside(tmp_path):
    d = tmp_path / "sources.d"
    d.mkdir()
    f = d / "foo.yaml"
    f.write_text("x: 1\n", encoding="utf-8")
    new = decl.move_data_source_aside(f, tmp_path)
    assert not f.exists()
    assert new.parent == tmp_path / "sources.d.removed"
    assert new.name.endswith("-foo.yaml")
    assert new.exists()
    assert new.read_text(encoding="utf-8") == "x: 1\n"
