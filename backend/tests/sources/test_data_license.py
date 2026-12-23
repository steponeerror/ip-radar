"""#1622:全源 data_license / attribution 结构化声明非空断言(防新增源漏登)。

闸的两条腿:
- 静态腿 = scripts/check_data_license.py(CI backend job「Source-count doc
  gate」步;闭集校验在那里)。
- 本组 = 运行时腿:真实源类(与 _discover_sources 同一识别谓词:name +
  fields 类属性)必须两字段非空。unknown 不是清白(上游未声明或仓内无
  证据,待所有者补证,#1622 工作日志),但结构上必须声明。
"""
import importlib
from pathlib import Path

SOURCES_DIR = Path(__file__).resolve().parents[2] / "ipdb" / "_sources"


def _real_source_classes():
    """与 _discover_sources 同谓词(name + fields,模块内自有类)。"""
    found = []
    for module_path in sorted(SOURCES_DIR.glob("*.py")):
        stem = module_path.stem
        if stem.startswith("_"):
            continue
        mod = importlib.import_module(f"ipdb._sources.{stem}")
        for attr_name in dir(mod):
            obj = getattr(mod, attr_name)
            if (isinstance(obj, type)
                    and hasattr(obj, "name")
                    and hasattr(obj, "fields")
                    and obj.__module__ == mod.__name__):
                found.append((stem, obj))
    return found


def test_every_real_source_declares_data_license_and_attribution():
    classes = _real_source_classes()
    # 防呆:发现器一旦找不到源(目录移动/谓词漂移)要红,不许静默过。
    # #1798 T2 批 1:仓内 sources.d 声明也算已登记源,计入防呆分母。
    import ipdb._declarations as _d
    decl_classes = [(p.stem, _d._compile(doc, "repo", str(p)))
                    for p, doc, _text, _errs in _d._scan_dir(_d.repo_decl_dir())
                    if doc is not None and not _errs]
    classes = classes + decl_classes
    assert len(classes) >= 90, f"unexpectedly few source classes: {len(classes)}"
    missing = []
    for stem, cls in classes:
        lic = getattr(cls, "data_license", None)
        if not (isinstance(lic, str) and lic):
            missing.append(f"{stem}:{cls.__name__} data_license 缺失/非字符串")
            continue
        attr = getattr(cls, "attribution", None)
        if not (isinstance(attr, dict) and attr.get("name") and attr.get("url")):
            missing.append(f"{stem}:{cls.__name__} attribution 缺 name/url")
    assert not missing, "漏登源:\n" + "\n".join(missing)


def test_data_license_and_attribution_text_are_strings():
    """取值闭集校验归静态闸;这里只钉「值是字面量、可被 /api/sources 透出」。

    attribution.text(逐字署名串)出现时必须也是 str——非字符串会在
    消费点炸。"""
    for _stem, cls in _real_source_classes():
        assert isinstance(getattr(cls, "data_license"), str), cls.__name__
        attr = getattr(cls, "attribution", None)
        if attr and "text" in attr:
            assert isinstance(attr["text"], str), cls.__name__
