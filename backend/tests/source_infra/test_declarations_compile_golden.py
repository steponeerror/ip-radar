# 声明编译结果金夹具(#2138 锁 ①):把「每份声明编译出来的类在 22 个
# 属性键上的落点」快照进 fixtures/decl_compile_golden.json,与字节比。
# 用途:#2138 把 _TOP_KEYS / _compile 手抄表换成 _DECL_ATTR_MODES 键名单
# 循环时,证明编译行为(设哪些键、值是什么、哪些键继承基类)一个比特
# 都没变。快照只取 22 个属性键,不含路径,天然无绝对路径。
import json
import sys
import tempfile
from pathlib import Path

import yaml

from ipdb import _declarations as decl

FIXTURE = Path(__file__).parent / "fixtures" / "decl_compile_golden.json"

# 声明里会变成源类属性的 22 个键,与 _DECL_ATTR_MODES 的键集合相同
# (test_attr_keys_match_modes 钉住)。刻意手抄、不从键名单推导:键名单里
# 删一行时这里仍查那个键,快照才会红(变异锁)。parser / ip_list / csv /
# sample / evidence / key_types 六个形状键不在内。
ATTR_KEYS = (
    "name", "url", "filename", "stale_days", "category", "reliability",
    "provenance_tier", "publisher", "attribution", "data_license",
    "authoritative_for", "infra_noise_filter", "fields",
    "classification_type", "verdict",
    "description", "derived", "republishes", "refresh_period_h",
    "honeypot_methodology", "single_timestamp_means", "cidr_rows",
)


def _repo_classes():
    """仓内 sources.d/ 全部 yaml,走 _scan_dir(与 _scan_repo_yaml 同一条
    路),逐份 validate_declaration(必须空)+ _compile(declared_in 取
    _scan_repo_yaml 给仓内文件的那个值,即 "repo")。"""
    repo_dir = decl.repo_decl_dir()
    scanned = decl._scan_dir(repo_dir, suffixes=decl.REPO_DECL_SUFFIXES,
                             ignored_suffixes=decl.REPO_IGNORED_SUFFIXES)
    out = []
    for p, doc, text, load_errs in scanned:
        assert not load_errs, f"{p}: 装载失败 {load_errs}"
        assert doc is not None, f"{p}: 装载不出文档"
        errs = decl.validate_declaration(doc, p, text=text)
        assert not errs, f"{p}: 校验失败 {errs}"
        out.append((decl._compile(doc, "repo", p), p))
    return out


# 合成声明甲:最小合法 ip_list 声明(只写必填键 + sample)。
# 合成声明乙:写满 22 个属性键。null 语义备注:校验器允许 null 的键才写
# null——refresh_period_h / republishes / single_timestamp_means /
# authoritative_for 允许 null(校验器对 None 直接放行或折成空);description
# / derived / honeypot_methodology / cidr_rows 的校验规则不许 null
# (None 不是 str / bool 会报错),所以这四个写真实值,不写 null。
_DECL_JIA = {
    "name": "golden_jia",
    "url": "https://example.invalid/golden-jia.txt",
    "filename": "golden_jia.txt",
    "stale_days": 1,
    "category": "threat",
    "reliability": 0.5,
    "provenance_tier": "B",
    "publisher": "golden jia publisher",
    "attribution": {"name": "golden jia", "url": "https://example.invalid"},
    "data_license": "CC0-1.0",
    "fields": ["ip"],
    "classification_type": "other",
    "verdict": "",
    "parser": "ip_list",
    "sample": {"input": "192.0.2.1\n", "expect": ["192.0.2.1"]},
}
_DECL_YI = {
    "name": "golden_yi",
    "url": "https://example.invalid/golden-yi.txt",
    "filename": "golden_yi.txt",
    "stale_days": 3,
    "category": "geo_asn",
    "reliability": 0.8,
    "provenance_tier": "A",
    "publisher": "golden yi publisher",
    "attribution": {"name": "golden yi", "url": "https://example.invalid/a"},
    "data_license": "MIT",
    "authoritative_for": None,          # 校验器允许 null(折成空)
    "infra_noise_filter": False,
    "fields": ["ip"],
    "classification_type": "other",
    "verdict": "",
    "description": "golden yi description",
    "derived": True,
    "republishes": None,                # 写了 null:不盖基类缺省
    "refresh_period_h": None,           # 校验器允许 null;显式 null 也设
    "honeypot_methodology": True,
    "single_timestamp_means": None,     # 写了 null:不盖基类缺省
    "cidr_rows": True,
    "parser": "ip_list",
    "sample": {"input": "192.0.2.2\n", "expect": ["192.0.2.2"]},
}


def _synthetic_classes():
    out = []
    for doc, tag in ((_DECL_JIA, "jia"), (_DECL_YI, "yi")):
        # 合成声明没有仓内盘上路径:_compile 打 declaration_sha256 要读
        # 文件字节,写进临时文件(路径不进快照,快照只取 22 个属性键)。
        text = yaml.safe_dump(doc, allow_unicode=True, sort_keys=True)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / f"synthetic_{tag}.yaml"
            p.write_text(text, encoding="utf-8")
            errs = decl.validate_declaration(doc, p, text=text)
            assert not errs, f"合成声明 {tag} 校验失败: {errs}"
            out.append((decl._compile(doc, "synthetic", p), p))
    return out


def _snapshot():
    snap = {}
    for cls, p in _repo_classes() + _synthetic_classes():
        snap[cls.__name__] = {
            key: ([key in vars(cls),
                   repr(getattr(cls, key)) if hasattr(cls, key) else "<缺>"])
            for key in ATTR_KEYS
        }
    return json.dumps(snap, ensure_ascii=False, indent=1, sort_keys=True)


def test_compile_golden():
    fixture_text = FIXTURE.read_text(encoding="utf-8")
    text = _snapshot()
    assert text == fixture_text, (
        "声明编译结果与金夹具不一致(#2138 三道锁之锁 ①)。\n"
        "--- 夹具\n+++ 当前\n" + "\n".join(
            l for l in _difflines(fixture_text, text)))


def test_attr_keys_match_modes():
    # 键名单加键时快照必须跟着查那个键,否则金夹具这道锁对新键是哑的。
    assert {k for k, _ in decl._DECL_ATTR_MODES} == set(ATTR_KEYS)


def _difflines(a: str, b: str) -> list[str]:
    import difflib
    return difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="")


if __name__ == "__main__":
    if "--regen" in sys.argv:
        FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        FIXTURE.write_text(_snapshot(), encoding="utf-8")
        print(f"written: {FIXTURE}")
    else:
        raise SystemExit("用法: python -m tests.source_infra."
                         "test_declarations_compile_golden --regen")
