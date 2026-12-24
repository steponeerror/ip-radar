"""样本表生成器(#1865 第③步 A3,F4 的门;任务书 §3.7)。

给 23 个覆写 ``validate_content`` 的源各构造一组样本,期望表冻结到
``content_guard_expected.json``,由 ``test_default_download_guarantee.py``
复算比对。样本**按名现用现造**(#1941:旧 ``build_samples`` 一次造齐
20 文件 × 8 份拷贝 ≈ 3.3GB/worker,本机 OOM 两次)——``sample_names``
只算名字、``make_sample`` / ``iter_samples`` 只造取用的那一格。样本名后缀 ``#old_mirror`` / ``#old_1000b`` = 复算时把对应字节
摆成盘上旧文件(缩水守卫的 ``self._path``);无后缀 = 不摆旧文件。

样本分两类(#1920 回修代裁②,2026-12-24):
- **构造样本**(empty / blank / html / html_ws / garbage 等):字节写死,
  与镜像无关,任何环境(CI 无镜像也一样)永远照跑;
- **镜像派生样本**(``mirror*`` 前缀):字节取自
  ``.eval-gate-mirror/<filename>``,镜像缺件时不出现(测试侧自然跳过)。

镜像指纹(#1920 代裁①):**按源文件逐个记**——``_note.mirror_files`` 是
``{镜像文件名: sha256(文件名+字节) 前 16 位}``,缺件记 ``<absent>``;
只有某个源自己的镜像文件变了,该源的镜像派生样本才被剔除,构造样本
照跑;镜像文件在本机缺席时指纹守卫本就不触发(镜像派生样本本就不
建)。可见性(#1920 回修 R3,review-r2 P1-1:模块级状态 + 控制器
terminal 钩子在 xdist 下不成立,控制器不导入测试模块——已删
conftest 汇总行)靠两样在 xdist 下天然成立的通道:①逐镜像文件一条
指纹守卫用例(``test_mirror_fingerprint_matches_freeze``),指纹变 /
缺席即 ``pytest.skip`` 且 skip 原因自带全部信息(哪个源、哪个镜像
文件、冻结指纹对现读指纹、重冻命令原文),``-rs`` / ``-ra`` 必打印;
②样本表用例剔镜像派生样本时 ``warnings.warn``(xdist 转发到控制器
进 warnings summary,``-q`` 也显示)。CI 步已补 ``-ra``。CI 上没有
镜像 ⇒ 全部缺席 ⇒ 镜像派生样本本就不建 ⇒ 等于只有构造样本照跑,
覆盖不丢(约 116 格)。

期望表口径:`_note.call_signature` 记冻结时 ``validate_content`` 的入参
口径。``pre-A3 text``(整文件 str,旧代码)= 与新代码(行序列)对拍,
13 格已裁差异(D1/D2)在 ``_ALLOWED_DIFFS`` 里;``FileLines``(当前代码
重冻)= 两边同口径,任何一格变都是 bug,无已裁差异。镜像派生格的判词
里嵌着从镜像量出来的行数,冻结时数字串直接写成 ``#``(代裁 P2-2)。

重冻(--freeze,#1920 P1-4 修到可用):**在当前代码上直接跑**
``python3 backend/tests/source_infra/content_guard_samples.py --freeze``
——用当前 FileLines 口径复算全部判词、重记每文件指纹、重算表内容
sha256,产出 ``call_signature: FileLines`` 的新表。守卫(review-r2
P1-2):任一镜像文件缺席、或冻结前后格数变化,都非零退出并列出缺
件 / 前后格数,不许把 ``<absent>`` 指纹冻进表静默丢覆盖。要在旧代码
口径上保持「旧 vs 新」对拍的交叉验证,光检出
``_note.frozen_at_commit`` 那一版代码、拷入本生成器**不够**(review-r2
P2-1):还得把 ``validate_once`` 改回旧代码的整文件文本入参口径再跑
``--freeze``,否则产出的仍是 FileLines 口径的表;手册无对应段落,见
PR 正文。
"""
import functools
import hashlib
import importlib
import json
import re
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]


def _mirror_dir() -> Path:
    """镜像目录:本检出根就近向上找 ``.eval-gate-mirror``;worktree 共享
    主检出的镜像时也能找到(找不到 = 无镜像环境,CI 照常只跑构造样本)。"""
    for p in Path(__file__).resolve().parents:
        if (p / ".eval-gate-mirror").is_dir():
            return p / ".eval-gate-mirror"
    return REPO_ROOT / ".eval-gate-mirror"


MIRROR_DIR = _mirror_dir()
EXPECTED_JSON = Path(__file__).with_name("content_guard_expected.json")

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


@functools.lru_cache(maxsize=None)
def file_fingerprint(filename: str, mirror_dir: str = str(MIRROR_DIR)) -> str:
    """单个镜像文件的指纹(#1920 回修代裁①):sha256(文件名 + 字节内容)
    前 16 个十六进制位;缺件记 ``<absent>``(缺件状态也算指纹的一部分,
    文件从有到无同样算「变了」)。只读自己这一个文件(评审 P2-5:不再
    23 条各读一遍全部 20 个文件、含 213 MB 的 codelake_hashes.txt);
    lru_cache 后同文件只读一次。"""
    path = Path(mirror_dir) / filename
    h = hashlib.sha256()
    h.update(filename.encode("utf-8"))
    h.update(path.read_bytes() if path.exists() else b"<absent>")
    return h.hexdigest()[:16]


def mirror_file_fingerprints(mirror_dir: str | Path | None = None) -> dict[str, str]:
    """SOURCE_SPECS 引用的全部镜像文件 → 各自指纹(按文件名排序)。"""
    d = str(mirror_dir) if mirror_dir else str(MIRROR_DIR)
    return {filename: file_fingerprint(filename, d)
            for filename in sorted(
                {s[1] for s in SOURCE_SPECS.values() if s[1]})}


def _mask_mirror_digits(verdict: str | None) -> str | None:
    """镜像派生格的判词嵌着从镜像件量出来的行数("2352 rows is less than
    half the existing 5675 rows"),镜像一刷新必漂(#1920 P2-2/P2-3):
    冻结时把数字串写成 ``#`` 落盘——只掩镜像派生格,构造样本格的数字
    是确定字节量出来的,原样保留、原样比对。哪些格被掩记进
    ``_note.masked_digits``(判词本身可能含字面 ``#``,如 voipbl 的
    ``'# TOTAL NETBLOCK: <n>'``,不能用「含 #」当掩码标记)。"""
    if verdict is None:
        return None
    return re.sub(r"\d+", "#", verdict)


def _source_class(module_name: str):
    mod = importlib.import_module(f"ipdb._sources.{module_name}")
    return next(obj for obj in vars(mod).values()
                if isinstance(obj, type)
                and obj.__module__ == mod.__name__
                and obj.__name__.endswith("Source"))


# #1941:样本表从「一次造齐全部源的全部变体」改成「按名现用现造」。
# 旧 build_samples() 整读 20 个镜像文件(387MB,最大 231MB)并给每个
# 文件复制 8 种整份大小的变体,一次约 3.3GB 字节拷贝,xdist 多 worker
# 相乘即工单量到的 6.7GB 峰值(本机两次 OOM)。现在同一时刻内存里最多
# 一个文件原件加一个变体,样本内容和名字逐字节不变。


@functools.lru_cache(maxsize=1)
def _mirror_bytes(filename: str) -> bytes | None:
    """整读一个镜像文件;maxsize=1:换下一个文件时前一个自然释放,
    同一文件在一次源的迭代里只读一次。"""
    path = MIRROR_DIR / filename
    return path.read_bytes() if path.exists() else None


def _mirror_crlf(raw: bytes) -> bytes:
    # 链式 replace 会同时摆三份(lf 中间件 + 结果),231MB 文件上多占
    # 一份;拆两步、中间变量用完即 del(#1941)。
    lf = raw.replace(b"\r\n", b"\n")
    out = lf.replace(b"\n", b"\r\n")
    del lf
    return out


# 每个镜像变体一个小函数:make_sample 按名字只造取用的那一个,
# 不为取一个变体把 13 个都造出来(#1941)。变换只动字节,不解释内容。
def _mirror_variant(name: str, raw: bytes) -> bytes:
    if name == "mirror":
        return raw
    if name == "mirror_half":
        return raw[:len(raw) // 2]
    if name == "mirror_head64k":
        return raw[:65536]
    if name == "mirror_blank_prefix":
        return b"\n\n\n" + raw
    if name == "mirror_html_prefix":
        return (b"<!DOCTYPE html><html><body>oops"
                b"</body></html>\n" + raw)
    if name == "mirror_crlf":
        return _mirror_crlf(raw)
    if name == "mirror_lf":
        return raw.replace(b"\r\n", b"\n")
    if name == "mirror_bare_cr":
        return raw.replace(b"\n", b"\r")
    if name == "mirror_fs_sep":
        return raw.replace(b"\n", b"\x1c", 50)
    if name == "mirror_bom":
        return b"\xef\xbb\xbf" + raw
    if name == "mirror_nonascii_top":
        return "ééé unicode line\n".encode("utf-8") + raw
    if name == "mirror_no_trailing_nl":
        return raw.rstrip(b"\r\n")
    if name == "mirror_extra_nl":
        return raw + b"\n\n"
    raise KeyError(name)


# 与旧 _mirror_samples 的 dict 顺序逐名一致(sample_names 的顺序、
# 期望表的键序都由它决定,不许漂)。
_MIRROR_VARIANT_NAMES = (
    "mirror",
    "mirror_half",
    "mirror_head64k",
    "mirror_blank_prefix",
    "mirror_html_prefix",
    "mirror_crlf",
    "mirror_lf",
    "mirror_bare_cr",
    "mirror_fs_sep",
    "mirror_bom",
    "mirror_nonascii_top",
    "mirror_no_trailing_nl",
    "mirror_extra_nl",
)


def _constructed_samples() -> dict[str, bytes]:
    return {
        "empty": b"",
        "blank": b" \n\t\n",
        "html": b"<!DOCTYPE html><html><body>oops</body></html>\n",
        "html_ws": b"  \n<html><body>oops</body></html>",
        "garbage": b"maintenance, please retry\n",
    }


def sample_names(src_name: str) -> list[str]:
    """这个源全部样本名,顺序与期望表键序一致;只查镜像文件是否存在,
    不读文件内容(#1941:格的存在性由缺件决定,字节只在 make_sample
    里现用现读)。镜像缺件时镜像派生样本不出现(测试侧自然跳过)。"""
    _mod, filename, has_shrink = SOURCE_SPECS[src_name]
    has_mirror = bool(filename) and (MIRROR_DIR / filename).exists()
    names = list(_constructed_samples())
    if has_mirror:
        names += list(_MIRROR_VARIANT_NAMES)
    out: list[str] = []
    for name in names:
        if has_shrink:
            out.append(f"{name}#old_absent")
            if has_mirror:
                out.append(f"{name}#old_mirror")
        else:
            out.append(name)
    if src_name == "phishdestroy":
        out.append("shrink_band_nonascii#old_1000b")
    return out


def _phishdestroy_band() -> tuple[bytes, bytes]:
    # 专钉 D2(字符数 → 字节数):旧文件 1000 字节,新正文
    # 195 字符 / 205 字节。旧按字符数 975 < 1000 拒,新按字节数
    # 1025 ≥ 1000 不拒(任务书 §3.7;裁决 R1 路 A 接受)。
    body = ("http://example.com/a\n"
            + "x" * 164 + "é" * 10).encode("utf-8")
    assert len(body.decode("utf-8")) == 195 and len(body) == 205
    return body, b"a" * 1000


def make_sample(src_name: str, s_name: str) -> tuple[bytes, bytes | None]:
    """只造这一格:(新正文字节, 旧文件字节或 None)。
    ``#old_mirror`` 格的旧文件 = 镜像原件(_mirror_bytes 带
    lru_cache(maxsize=1),与今天一样是同一个 bytes 对象)。"""
    if s_name == "shrink_band_nonascii#old_1000b":
        return _phishdestroy_band()
    _mod, filename, _has_shrink = SOURCE_SPECS[src_name]
    base, _, suffix = s_name.partition("#")
    constructed = _constructed_samples()
    raw = _mirror_bytes(filename) if filename else None
    if base in constructed:
        body: bytes = constructed[base]
    elif raw is not None:
        body = _mirror_variant(base, raw)
    else:
        raise KeyError(f"unknown sample {src_name}::{s_name}")
    if suffix == "old_absent":
        return body, None
    if suffix == "old_mirror":
        if raw is None:
            raise KeyError(f"mirror file absent: {filename}")
        return body, raw
    return body, None


def iter_samples(src_name: str) -> Iterator[tuple[str, bytes, bytes | None]]:
    """逐格产出 (样本名, 新正文字节, 旧文件字节或 None)。同一时刻
    内存里最多一个文件原件加一个变体(#1941)。"""
    for s_name in sample_names(src_name):
        body, old = make_sample(src_name, s_name)
        yield s_name, body, old


def validate_once(cls, body: bytes, old: bytes | None,
                  root: Path) -> str | None:
    """当前代码口径:``validate_content(FileLines(新正文))``。
    ``old`` 非 None 时摆成盘上旧文件(缩水守卫读 ``self._path``)。"""
    from ipdb._sources._textlines import FileLines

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
    try:
        return src.validate_content(FileLines(new))
    except Exception as e:               # 守卫可整建崩(与下载链一致的
        # fail-closed 行为):表里记异常名占位,任何一格变都是信号。
        return f"<{type(e).__name__}>"


def _table_sha256(table: dict) -> str:
    """期望表内容 sha256(#1920 P2-1,代裁甲「记样本表内容的 sha256」):
    对全部源判词(不含 ``_note`` 本身,指纹与口径注记不属于表内容)的
    canonical JSON 算全量哈希,测试侧可复核表未被手改漂移。"""
    payload = {k: v for k, v in table.items() if k != "_note"}
    return hashlib.sha256(json.dumps(
        payload, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()


def freeze() -> None:
    """在**当前代码**上重冻期望表(见模块 docstring 的两条重冻路)。

    review-r2 P1-2:镜像文件缺席、或冻结前后格数变化时必须响亮失败
    (非 0 退出 + 打印缺席清单 / 前后格数),不许把 ``<absent>`` 冻进
    表——那样的表在 CI 上全 ``<absent>`` 与冻结值一致什么都不报,在
    有镜像的机器上则全部「变了」、镜像派生样本全被剔,静默丢覆盖。
    """

    missing = sorted({spec[1] for spec in SOURCE_SPECS.values()
                      if spec[1] and not (MIRROR_DIR / spec[1]).exists()})
    if missing:
        print("freeze aborted — mirror files absent on this machine; "
              "freezing would record <absent> fingerprints and silently "
              "drop mirror-derived coverage everywhere (#1920):",
              file=sys.stderr)
        for f in missing:
            print(f"  {MIRROR_DIR / f}", file=sys.stderr)
        raise SystemExit(1)

    old_cells = None
    if EXPECTED_JSON.exists():
        old = json.loads(EXPECTED_JSON.read_text(encoding="utf-8"))
        old_cells = sum(len(v) for k, v in old.items() if k != "_note")

    # 格数检查提到 validate_once 复算之前(review-r3 P2-4):格数只由
    # sample_names 的样本数决定,不等时不必白跑几分钟复算才报错。
    n = sum(len(sample_names(s)) for s in SOURCE_SPECS)
    if old_cells is not None and old_cells != n:
        print(f"freeze aborted — cell count changed: frozen table had "
              f"{old_cells} cells, re-freeze produced {n}; investigate the "
              "delta before re-freezing (#1920, review-r2 P1-2)",
              file=sys.stderr)
        raise SystemExit(1)

    sha = subprocess.run(["git", "rev-parse", "--short=9", "HEAD"],
                         cwd=REPO_ROOT, capture_output=True,
                         text=True).stdout.strip()
    table: dict[str, object] = {}
    masked: list[str] = []
    for src_name in SOURCE_SPECS:
        cls = _source_class(SOURCE_SPECS[src_name][0])
        out: dict[str, str | None] = {}
        for s_name in sample_names(src_name):
            body, old = make_sample(src_name, s_name)
            with tempfile.TemporaryDirectory() as td:
                verdict = validate_once(cls, body, old, Path(td))
            if s_name.startswith("mirror") and verdict is not None:
                masked.append(f"{src_name}::{s_name}")
                verdict = _mask_mirror_digits(verdict)
            out[s_name] = verdict
        table[src_name] = out
    table["_note"] = {
        "frozen_at_commit": sha,
        "call_signature": "FileLines (current code)",
        "mirror_files": mirror_file_fingerprints(),
        "masked_digits": masked,
        "table_sha256": _table_sha256(table),
        "method": ("validate_content called with FileLines over the new "
                   "body (current signature); #old_* suffix = shrink-guard "
                   "old file placed at self._path; mirror-derived samples "
                   "(mirror* names) get digit runs masked to '#' at freeze "
                   "(row counts drift on mirror refresh, #1920); only the "
                   "cells named in masked_digits get digit-run normalization "
                   "at compare time, every other cell compares verbatim; "
                   "re-freeze in place with --freeze (aborts on absent "
                   "mirror files or a cell-count change); to keep the "
                   "pre-A3 cross-check, checkout frozen_at_commit's code, "
                   "copy this generator in AND revert validate_once to the "
                   "whole-file-text signature before freezing — copying the "
                   "generator alone still produces a FileLines table"),
        "lmdb": "unrelated — pure in-memory guard calls",
    }
    EXPECTED_JSON.write_text(
        json.dumps(table, ensure_ascii=False, indent=1, sort_keys=True)
        + "\n", encoding="utf-8")
    print(f"frozen {EXPECTED_JSON.name}: {len(table) - 1} sources, "
          f"{n} cells, table_sha256={table['_note']['table_sha256'][:16]}")
    for src_name in sorted(table):
        if src_name == "_note":
            continue
        print(f"  {src_name}: {len(table[src_name])} cells")


if __name__ == "__main__":
    if "--freeze" in sys.argv:
        freeze()
    else:
        print("usage: content_guard_samples.py --freeze")
