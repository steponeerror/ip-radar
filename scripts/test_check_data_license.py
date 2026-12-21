"""#1622:check_data_license.py 自测(合成桩,不依赖真实源目录内容)。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_data_license import ALLOWED_LICENSES, check, source_classes  # noqa: E402


def _write(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "sample.py"
    p.write_text(body, encoding="utf-8")
    return p


GOOD = '''
class GoodSource(IpListSource):
    name = "good"
    data_license = "CC-BY-4.0"
    attribution = {"name": "X", "url": "https://example.com"}
    fields = ("is_malicious",)
'''

MISSING = '''
class BadSource(IpListSource):
    name = "bad"
    fields = ("is_malicious",)
'''

OFF_SET = '''
class OffsetSource(IpListSource):
    name = "off"
    data_license = "CC-BY-NC-SA-4.1"
    attribution = {"name": "X", "url": "https://example.com"}
    fields = ("is_malicious",)
'''

HELPER = '''
class _Helper(IpListSource):
    # 无 name/fields 声明 → 不被识别为源类(与 _discover_sources 同谓词)
    pass
'''


def test_good_class_passes(tmp_path):
    _write(tmp_path, GOOD)
    assert check(tmp_path) == []


def test_missing_fields_red(tmp_path):
    _write(tmp_path, MISSING)
    errors = check(tmp_path)
    assert len(errors) == 1 and "data_license 未声明" in errors[0]


def test_off_closed_set_red(tmp_path):
    _write(tmp_path, OFF_SET)
    errors = check(tmp_path)
    assert any("不在闭集内" in e for e in errors)


def test_helper_class_ignored(tmp_path):
    _write(tmp_path, HELPER)
    assert check(tmp_path) == []


def test_bad_attribution_shape_red(tmp_path):
    _write(tmp_path, GOOD.replace('"url": "https://example.com"', '"url": ""'))
    errors = check(tmp_path)
    assert any("attribution.url" in e for e in errors)


def test_closed_set_contains_known_values():
    for v in ("CC-BY-4.0", "unknown", "LicenseRef-IPRadar-Curated"):
        assert v in ALLOWED_LICENSES


def test_closed_set_contains_1741_group2_values():
    """#1741 第二组(Q26)三个新 SPDX 值已入闭集。"""
    for v in ("BSD-3-Clause", "Apache-2.0", "CC-BY-SA-4.0"):
        assert v in ALLOWED_LICENSES


def test_source_classes_skips_non_name_classes(tmp_path):
    _write(tmp_path, HELPER)
    assert list(source_classes(tmp_path / "sample.py")) == []


# ── 声明文件腿(#1796):sources.d/*.yaml 同受许可与署名检查 ──

GOOD_DECL = """name: decl_src
data_license: "CC-BY-4.0"
attribution:
  name: X
  url: https://example.com
"""

BAD_LICENSE_DECL = GOOD_DECL.replace('"CC-BY-4.0"', '"CC-BY-NC-SA-4.1"')


def test_declaration_green_counts_in_tail(tmp_path, capsys):
    import check_data_license as cdl
    # main 的声明目录 = sources_dir 同级 sources.d:按真仓形状摆 backend/ipdb/ 两级
    sources = tmp_path / "backend/ipdb/_sources"
    sources.mkdir(parents=True)
    decl_dir = tmp_path / "backend/ipdb/sources.d"
    decl_dir.mkdir()
    (decl_dir / "decl_src.yaml").write_text(GOOD_DECL, encoding="utf-8")
    assert check(sources, decl_dir) == []
    assert cdl.main(["prog", str(sources)]) == 0   # argv 按 sys.argv 形状:第 0 位是程序名
    assert "声明文件 1 份" in capsys.readouterr().out


def test_declaration_off_closed_set_red(tmp_path):
    (tmp_path / "sources.d").mkdir()
    (tmp_path / "sources.d" / "decl_src.yaml").write_text(BAD_LICENSE_DECL,
                                                          encoding="utf-8")
    errors = check(tmp_path, tmp_path / "sources.d")
    assert len(errors) == 1 and "不在闭集内" in errors[0]
    assert "decl_src.yaml" in errors[0]   # 路径是 YAML 的


def test_declaration_missing_attribution_red(tmp_path):
    (tmp_path / "sources.d").mkdir()
    (tmp_path / "sources.d" / "decl_src.yaml").write_text(
        "name: decl_src\ndata_license: MIT\n", encoding="utf-8")
    errors = check(tmp_path, tmp_path / "sources.d")
    assert any("attribution 未声明" in e for e in errors)
