"""P3 ops 只读面(票 #135):包/台账/判例列表与详情、kws 检索、导出 zip。

- 全部只读零写入;ops 根唯一拼写 = _ops_store.ops_root(裁④);
- _schema.md 非判例:列表/详情排除(检索排除同口径),导出随库携带保持
  自描述(P1 import_seeds 口径);
- 导出 = precedents/ 全量 + ledger.md;固定 zip 时间戳(1980-01-01)+ 排序
  遍历 → 同树两次导出字节一致(无损回算,哲学 1);
- 列表/检索倒序(日期前缀文件名 = 新条目先见,与包列表同惯例);
- 读缺失树 = 先 init(幂等)再读:空是真实态,不是 404(P2 spawn 前置
  init 同判例——目录缺失会让 rg 伪装 rc=2 基础设施故障)。
"""

import io
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from . import _ops_store

_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)  # 固定时间戳:导出确定性(可回算)


def parse_kws(kws: str) -> list[str]:
    """检索串 → 词表:逗号/空白分隔,去空(P4 搜索框单输入友好形)。"""
    return [p for p in kws.replace(",", " ").split() if p]


def _resolve(kind: str, name: str) -> Path:
    _ops_store.validate_ops_filename(name)
    return _ops_store.ops_root() / kind / name


# 正文第一个 `**结论:` 行(#961 跟进 2026-12-07:旧中间格式报告的结论在
# 正文不在标题,列表 API 标题不够用);去 `**` 标记后出海。惰性组匹配到第一个
# `**` 为止(S-3 修批:锚 `$` 会吃进 why 里后续 `**粗体**` 的尾部,两键出垃圾)。
_CONCL_RE = re.compile(r"^\*\*结论:\s*(.*?)\s*\*\*")
# 「## 分型读数」节里能当档位推导原料的行(幸存/抑制/假设/锚巡检/入队/排队;
# 发现轮旧格式入队计数行形「- 入队:enqueued=0 skipped=0 flagged=0」)。
_TIER_MATERIAL_RE = re.compile(r"幸存信号|抑制信号|假设[:：]|锚巡检|入队|enqueued|排队")


def _conclusion(text: str) -> str | None:
    """正文第一个 `**结论:` 行去标记(档案页存量报告状态翻译,#961 跟进:
    行内一句的显示原料);没有 = None(前端不编造,宁少算)。"""
    for line in text.splitlines():
        m = _CONCL_RE.match(line.strip())
        if m:
            return m.group(1).strip() or None
    return None


def _tier_hint(text: str, conclusion: str | None) -> str | None:
    """档位推导原料(后端不推档位,只给原料;推导统一在前端
    opsReport.legacyStatus 一处):结论行原文优先;结论缺(2026-11-22 前
    中间格式)取「## 分型读数」节幸存/抑制/假设/锚巡检/入队/排队行的原文
    分号拼接;都没有 = None(前端推不出 = unknown,不编)。"""
    if conclusion is not None:
        return conclusion
    material: list[str] = []
    in_sec = False
    for line in text.splitlines():
        if line.startswith("## "):
            in_sec = line.strip() == "## 分型读数"
            continue
        if in_sec and line.startswith("- ") and _TIER_MATERIAL_RE.search(line):
            material.append(line[2:].strip())
    return ";".join(material) or None


def _headline(text: str) -> str | None:
    """全文第一个 `# ` 行后的文本(档案页改造第 1 步:列表行显结论一句;
    #961 评审 S-11:docstring 对齐实现——非首行,是全文第一个 `# ` 行);
    无 `# ` 行(旧格式包,2026-10-23 前)= None(前端不编造,宁少算)。"""
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return None


def list_packages() -> list[dict]:
    """包列表:仅 *.md,按名倒序(新包先见),带 size/modified(ISO-UTC)
    + headline(全文第一个 `# ` 行标题文本;旧格式包 = None)
    + conclusion(正文第一个 `**结论:` 行去标记)与 tier_hint(档位推导
    原料:结论行或分型读数原文;#961 跟进 2026-12-07——存量旧报告一个字
    不改,状态翻译只在页面解析层)。读败 = 三键全 None(宁少算)。"""
    _ops_store.init_ops_tree()
    out = []
    for p in sorted((_ops_store.ops_root() / "packages").glob("*.md"), reverse=True):
        st = p.stat()
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            text = ""
        conclusion = _conclusion(text)
        out.append({
            "name": p.name, "size": st.st_size,
            "modified": datetime.fromtimestamp(
                st.st_mtime, tz=timezone.utc).isoformat(),
            "headline": _headline(text),
            "conclusion": conclusion,
            "tier_hint": _tier_hint(text, conclusion),
        })
    return out


def read_package(name: str) -> str:
    """包全文逐字;不存在/名字形状非法显式报错(不伪装空)。"""
    path = _resolve("packages", name)
    if not path.is_file():
        raise FileNotFoundError(f"裁决包不存在: {name}")
    return path.read_text(encoding="utf-8")


def read_ledger() -> str:
    """台账全文(表头自建,空树 = 仅表头)。"""
    _ops_store.init_ops_tree()
    return (_ops_store.ops_root() / "ledger.md").read_text(encoding="utf-8")


def list_precedents() -> list[str]:
    """判例文件名列表(_schema.md 排除,倒序 = 新判例先见)。"""
    _ops_store.init_ops_tree()
    names = (p.name for p in (_ops_store.ops_root() / "precedents").glob("*.md")
             if not p.name.startswith("_"))
    return sorted(names, reverse=True)


def read_precedent(name: str) -> str:
    """判例全文逐字;_schema.md 非判例 → 不存在(列表/检索同口径)。"""
    if name.startswith("_"):
        raise FileNotFoundError(f"判例不存在: {name}(_ 前缀为库内说明/索引件,非判例)")
    path = _resolve("precedents", name)
    if not path.is_file():
        raise FileNotFoundError(f"判例不存在: {name}")
    return path.read_text(encoding="utf-8")


def search_precedents(keywords: Sequence[str]) -> list[str]:
    """kws 检索:P1 rg_search_precedents(OR、大小写不敏感、_schema.md 排除),
    命中倒序;rc≥2 基础设施故障原样上抛(不伪装空,T2 Minor-3 判例)。"""
    return sorted(_ops_store.rg_search_precedents(keywords), reverse=True)


def export_zip_bytes() -> bytes:
    """全量判例(含 _schema.md)+ 台账 → 内存 zip 字节。

    precedents 空目录不产空目录项(zip 无目录项语义,判例缺失 = 仅
    ledger.md,形状在而非 404)。"""
    _ops_store.init_ops_tree()
    root = _ops_store.ops_root()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted((root / "precedents").glob("*.md")):
            _add(zf, f"precedents/{path.name}", path)
        _add(zf, "ledger.md", root / "ledger.md")
    return buf.getvalue()


def _add(zf: zipfile.ZipFile, arcname: str, path: Path) -> None:
    info = zipfile.ZipInfo(arcname, date_time=_ZIP_EPOCH)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    zf.writestr(info, path.read_bytes())
