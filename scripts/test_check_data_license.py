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
