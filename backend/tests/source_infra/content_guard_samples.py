"""样本表生成器(#1865 第③步 A3,F4 的门;任务书 §3.7)。

给 23 个覆写 ``validate_content`` 的源各构造一组样本,期望表在旧代码
(整文件文本入参)上生成并冻结到 ``content_guard_expected.json``,新代码
(行序列入参)上由 ``test_default_download_guarantee.py`` 复算比对。
样本名后缀 ``#old_mirror`` / ``#old_1000b`` = 复算时把对应字节摆成盘上
旧文件(缩水守卫的 ``self._path``);无后缀 = 不摆旧文件。

镜像原始件取 ``.eval-gate-mirror/<filename>``(CI 上没有就跳过对应样本,
见测试的 skip 逻辑)。生成表头 ``_note`` 记录冻结时的提交 sha。

__main__ 用法:: ``python content_guard_samples.py --freeze``(旧代码上跑)。
"""
import hashlib
import importlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]


def _mirror_dir() -> Path:
    """镜像目录:本检出根就近向上找 ``.eval-gate-mirror``;worktree 共享
    主检出的镜像时也能找到(找不到 = 无镜像环境,CI 照常跳过)。"""
    for p in Path(__file__).resolve().parents:
        if (p / ".eval-gate-mirror").is_dir():
            return p / ".eval-gate-mirror"
    return REPO_ROOT / ".eval-gate-mirror"


MIRROR_DIR = _mirror_dir()
EXPECTED_JSON = Path(__file__).with_name("content_guard_expected.json")


def mirror_fingerprint() -> str:
    """镜像指纹(#1920):SOURCE_SPECS 引用的全部镜像文件按文件名排序后
    对「文件名 + 字节内容」算 sha256,取前 16 个十六进制位。冻结表
    ``_note.mirror_fingerprint`` 记录「样本表由哪一版镜像生成」;测试侧
    比对当前指纹,不一致 = 镜像已刷新,冻结表未经当前镜像验证 → 明确
    skip 并写原因,不许红(2026-12-24 代裁甲)。"""
    h = hashlib.sha256()
    for _mod, filename, _shrink in sorted(
            SOURCE_SPECS.values(), key=lambda s: s[1] or ""):
        if not filename:
            continue
        path = MIRROR_DIR / filename
        h.update(filename.encode("utf-8"))
        if path.exists():
            h.update(path.read_bytes())
        else:
            h.update(b"<absent>")
    return h.hexdigest()[:16]

# (模块名,镜像文件名或 None,是否带缩水守卫读旧文件)。镜像缺件的源
# (offensive_agency / malwarebazaar / netapi)只有构造样本,覆盖最薄,
# 报告写明(任务书 §3.7)。
SOURCE_SPECS = {
    "aprensec_malware": ("aprensec_malware", "aprensec_malware.csv", False),
    "artex_ioc_feed": ("artex_ioc_feed", "artex_ioc_feed.csv", True),
    "bruteforce": ("bruteforce", "bruteforce_blocker.txt", False),
    "certsi_hashes": ("certsi_hashes", "certsi_hashes.txt", False),
    "codelake": ("codelake", "codelake.txt", False),
    "codelake_hashes": ("codelake_hashes", "codelake_hashes.txt", True),
    "loldrivers": ("loldrivers", "loldrivers.csv", False),
    "maltrail_mass_scanner": ("maltrail_mass_scanner",
                              "maltrail_mass_scanner.txt", False),
    "malwarebazaar": ("malwarebazaar", None, False),
    "metowolf_iplist": ("metowolf_iplist", "metowolf_iplist_china.txt", False),
    "mirage_feed": ("mirage_feed", "mirage_feed.csv", False),
    "netapi": ("netapi", None, False),
    "netapi_domains": ("netapi_domains", "netapi_domains.jsonl", False),
    "offensive_agency": ("offensive_agency", None, True),
    "phishdestroy": ("phishdestroy", "phishdestroy.txt", True),
    "phishing_database": ("phishing_database", "phishing_database.txt", False),
    "phishunt": ("phishunt", "phishunt.txt", False),
    "reportedip": ("reportedip", "reportedip.csv", False),
    "sgitf_ai_agents": ("sgitf_ai_agents", "sgitf_ai_agents.txt", False),
    "spamdomains": ("spamdomains", "spamdomains.txt", False),
    "threatdefence": ("threatdefence", "threatdefence.csv", False),
    "tweetfeed": ("tweetfeed", "tweetfeed.csv", False),
    "voipbl": ("voipbl", "voipbl.txt", False),
}


def _source_class(module_name: str):
    mod = importlib.import_module(f"ipdb._sources.{module_name}")
    return next(obj for obj in vars(mod).values()
                if isinstance(obj, type)
                and obj.__module__ == mod.__name__
                and obj.__name__.endswith("Source"))


def _mirror_bytes(filename: str) -> bytes | None:
    path = MIRROR_DIR / filename
    return path.read_bytes() if path.exists() else None


def _mirror_samples(raw: bytes) -> dict[str, bytes]:
    """镜像派生样本(任务书 §3.7 表;变换只动字节,不解释内容)。"""
    out = {
        "mirror": raw,
        "mirror_half": raw[:len(raw) // 2],
        "mirror_head64k": raw[:65536],
        "mirror_blank_prefix": b"\n\n\n" + raw,
        "mirror_html_prefix": (b"<!DOCTYPE html><html><body>oops"
                               b"</body></html>\n" + raw),
        "mirror_crlf": raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"),
        "mirror_lf": raw.replace(b"\r\n", b"\n"),
        "mirror_bare_cr": raw.replace(b"\n", b"\r"),
        "mirror_fs_sep": raw.replace(b"\n", b"\x1c", 50),
        "mirror_bom": b"\xef\xbb\xbf" + raw,
        "mirror_nonascii_top": "ééé unicode line\n".encode("utf-8") + raw,
        "mirror_no_trailing_nl": raw.rstrip(b"\r\n"),
        "mirror_extra_nl": raw + b"\n\n",
    }
    return out


def _constructed_samples() -> dict[str, bytes]:
    return {
        "empty": b"",
        "blank": b" \n\t\n",
        "html": b"<!DOCTYPE html><html><body>oops</body></html>\n",
        "html_ws": b"  \n<html><body>oops</body></html>",
        "garbage": b"maintenance, please retry\n",
    }


def build_samples() -> dict[str, dict[str, tuple[bytes, bytes | None]]]:
    """{源名: {样本名: (新正文字节, 旧文件字节或 None)}}。
    镜像缺件时对应样本不出现(测试侧自然跳过)。"""
    result: dict[str, dict[str, tuple[bytes, bytes | None]]] = {}
    for src_name, (_mod, filename, has_shrink) in SOURCE_SPECS.items():
        samples: dict[str, tuple[bytes, bytes | None]] = {}
        raw = _mirror_bytes(filename) if filename else None
        bodies = dict(_constructed_samples())
        if raw is not None:
            bodies.update(_mirror_samples(raw))
        for name, body in bodies.items():
            if has_shrink:
                samples[f"{name}#old_absent"] = (body, None)
                if raw is not None:
                    samples[f"{name}#old_mirror"] = (body, raw)
            else:
                samples[name] = (body, None)
        if src_name == "phishdestroy":
            # 专钉 D2(字符数 → 字节数):旧文件 1000 字节,新正文
            # 195 字符 / 205 字节。旧按字符数 975 < 1000 拒,新按字节数
            # 1025 ≥ 1000 不拒(任务书 §3.7;裁决 R1 路 A 接受)。
            body = ("http://example.com/a\n"
                    + "x" * 164 + "é" * 10).encode("utf-8")
            assert len(body.decode("utf-8")) == 195 and len(body) == 205
            samples["shrink_band_nonascii#old_1000b"] = (body, b"a" * 1000)
        result[src_name] = samples
    return result


def validate_once(cls, body: bytes, old: bytes | None,
                  root: Path) -> str | None:
    """旧代码口径:整读解码成 text 后调 ``validate_content(text)``。
    ``old`` 非 None 时摆成盘上旧文件(缩水守卫读 ``self._path``)。"""
    d = root / "data"
    d.mkdir(parents=True, exist_ok=True)
    src = cls(d)
    new = root / "new.bin"
    new.write_bytes(body)
    if old is None:
        if src._path.exists():
            src._path.unlink()
    else:
        src._path.write_bytes(old)
    text = body.decode("utf-8", errors="replace")
    try:
        return src.validate_content(text)
    except Exception as e:               # 旧口径上守卫可整建崩(StringIO
        # + csv 遇裸 \r):下载链里同样以异常收场 = fail-closed 拒收,
        # 表里记异常名占位;新代码口径差归 D1,报告逐格列出。
        return f"<{type(e).__name__}>"


def freeze() -> None:
    sha = subprocess.run(["git", "rev-parse", "--short=9", "HEAD"],
                         cwd=REPO_ROOT, capture_output=True,
                         text=True).stdout.strip()
    table: dict[str, object] = {
        "_note": {
            "frozen_at_commit": sha,
            "mirror_fingerprint": mirror_fingerprint(),
            "method": ("validate_content called with the whole file "
                       "decoded via utf-8/replace (pre-A3 text signature); "
                       "#old_* suffix = shrink-guard old file placed at "
                       "self._path; mirror samples need .eval-gate-mirror/; "
                       "verdicts compared with digits normalized (#1920: "
                       "shrink-guard row counts drift on mirror refresh)"),
            "lmdb": "unrelated — pure in-memory guard calls",
        }
    }
    for src_name, samples in build_samples().items():
        cls = _source_class(SOURCE_SPECS[src_name][0])
        out: dict[str, str | None] = {}
        for s_name, (body, old) in samples.items():
            with tempfile.TemporaryDirectory() as td:
                out[s_name] = validate_once(cls, body, old, Path(td))
        table[src_name] = out
    EXPECTED_JSON.write_text(
        json.dumps(table, ensure_ascii=False, indent=1, sort_keys=True)
        + "\n", encoding="utf-8")
    n = sum(len(v) for k, v in table.items() if k != "_note")
    print(f"frozen {EXPECTED_JSON.name}: {len(table) - 1} sources, "
          f"{n} cells")


if __name__ == "__main__":
    if "--freeze" in sys.argv:
        freeze()
    else:
        print("usage: content_guard_samples.py --freeze")
