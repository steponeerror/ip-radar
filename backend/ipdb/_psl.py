"""Public Suffix List:注册域计算(纯库,#678 切法一 B1,工单 #979)。

数据文件 `backend/ipdb/_data/public_suffix_list.dat` 逐字节原样入仓
(官方要求只从 https://publicsuffix.org/list/public_suffix_list.dat 取);
许可:该文件是 Mozilla Public Suffix List,MPL 2.0,文件头自带许可声明,
本仓逐字节原样分发、未改动,来源 https://publicsuffix.org/list/;
算法照 publicsuffix.org 列表页「Algorithm」一节逐条实现,含 PRIVATE 段
并在结果里标注规则来源段。首次用到时加载一次并缓存(模块级 + 锁)。

2026-12-08 主会话裁决(切法一 B1 中途):例外规则 `!name` 命中时,后缀
= 规则去掉 `!` 再去掉最左标签——即 `www.ck` 的注册域是它自己(`!www.ck`
例外正是为了让 www.ck 可注册)。任务书 / 设计稿 C 节旧用例「www.ck →
None」作废;设计稿作者的一次性对拍脚本把例外名本身当成了后缀。

规则总数钉在 `backend/tests/core/test_psl.py`(换数据文件必须是有意的
一次提交,改动即测试红)。
"""
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import idna

_DATA_PATH = Path(__file__).with_name("_data") / "public_suffix_list.dat"

# 文件头 `// VERSION:` 行的值。import 时即从文件头读出(只扫前几十行,
# 微秒级;全表规则仍在首次查询时才惰性加载)——避免 `from ipdb._psl
# import PSL_VERSION` 拿到空串的坑。
PSL_VERSION: str = ""


def _read_version() -> str:
    with open(_DATA_PATH, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if "VERSION:" in line:
                return line.split("VERSION:", 1)[1].strip()
            if line and not line.startswith("//"):
                break  # 版本行只会在文件头注释里
    return ""


PSL_VERSION = _read_version()

# 规范域名的形状约束:ASCII 小写字母数字连字符 + 点(即 _keys.normalize_domain
# 的输出)。非规范输入(大写、非 ASCII、空标签)一律返回 None——docstring 契约。
_CANONICAL_RE = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*")


@dataclass(frozen=True)
class Registrable:
    """注册域查询结果。section=None 表示只命中默认规则 `*`(无名可依)。"""

    domain: str
    section: Optional[str]  # "ICANN" | "PRIVATE" | None
    rule: str  # 命中的规则原文(如 "co.uk"、"*.ck"、"*")


class _Rules:
    __slots__ = ("exact", "wild", "exc", "version")

    def __init__(self, exact, wild, exc, version):
        self.exact = exact  # "co.uk"  -> ("ICANN", "co.uk")
        self.wild = wild    # "ck"     -> ("ICANN", "*.ck")   # 键 = 去掉 "*."
        self.exc = exc      # "www.ck" -> ("ICANN", "!www.ck") # 键 = 去掉 "!"
        self.version = version


_rules: Optional[_Rules] = None
_load_lock = threading.Lock()


def _load() -> _Rules:
    global _rules
    with _load_lock:
        if _rules is not None:
            return _rules
        exact, wild, exc = {}, {}, {}
        section = None
        version = ""
        with open(_DATA_PATH, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                if line.startswith("//"):
                    if "VERSION:" in line:
                        version = line.split("VERSION:", 1)[1].strip()
                    if "BEGIN ICANN DOMAINS" in line:
                        section = "ICANN"
                    elif "BEGIN PRIVATE DOMAINS" in line:
                        section = "PRIVATE"
                    continue
                rule = line.split()[0]  # 官方格式:每行首 token 是规则
                # 文件里约 280 条规则是 unicode 原文(如 `рф`、`公司.cn`);
                # 查询侧名字恒为 ASCII 规范形(xn--),所以每条规则同时按
                # 其 IDNA ASCII 形(UTS-46 非过渡)做键,rule 字段保留原文。
                for key in _rule_keys(rule):
                    if key.startswith("!"):
                        exc.setdefault(key[1:], (section, rule))
                    elif key.startswith("*."):
                        wild.setdefault(key[2:], (section, rule))
                    else:
                        exact.setdefault(key, (section, rule))
        _rules = _Rules(exact, wild, exc, version)
        return _rules


def _rule_keys(rule: str):
    """产出一条规则的查找键:原文本身;含非 ASCII 时再产出其 ASCII 形。"""
    yield rule
    if not rule.isascii():
        try:
            yield idna.encode(rule, uts46=True, transitional=False).decode("ascii").lower()
        except (idna.IDNAError, UnicodeError):
            pass


def registrable_domain(name: str) -> Optional[Registrable]:
    """返回 `name`(规范域名,ASCII 小写)的注册域。

    空串 / None / 非规范输入 → **None**(不抛异常;这里不做归一化,归一化
    是 _keys.normalize_domain 的事)。域名本身就是后缀(标签数不足后缀 + 1)
    → None。算法:publicsuffix.org「Algorithm」— 例外规则 > 最长匹配 >
    默认规则 `*`;例外命中时规则去 `!` 再去最左标签。
    """
    rules = _load()
    if not isinstance(name, str):
        return None
    s = name.strip()
    if not s or not s.isascii() or _CANONICAL_RE.fullmatch(s) is None:
        return None
    labels = s.split(".")

    best = None  # (匹配标签数, section, rule)
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        exc_hit = rules.exc.get(cand)
        if exc_hit is not None:
            # 官方算法:例外规则优先生效(数据里不会同域撞多条例外)
            exc_name, (section, rule) = cand, exc_hit
            modified = exc_name.split(".", 1)[1] if "." in exc_name else ""
            suffix = modified.split(".") if modified else []
            extra = len(labels) - len(suffix)
            if extra < 1:
                return None
            return Registrable(
                domain=".".join(labels[-(len(suffix) + 1):]),
                section=section,
                rule=rule,
            )
        n = len(labels) - i
        hit = rules.exact.get(cand)
        if hit is not None and (best is None or n > best[0]):
            best = (n, hit[0], hit[1])
        if i + 1 < len(labels):
            wild_hit = rules.wild.get(".".join(labels[i + 1:]))
            # 通配 `*.parent` 匹配「任意一个标签 + parent」→ 匹配标签数 = n
            if wild_hit is not None and (best is None or n > best[0]):
                best = (n, wild_hit[0], wild_hit[1])

    if best is not None:
        n, section, rule = best
        suffix = labels[len(labels) - n:]
    else:
        # 无规则命中 → 默认规则 `*`:后缀 = 最右一个标签,section = None
        suffix, section, rule = [labels[-1]], None, "*"
    extra = len(labels) - len(suffix)
    if extra < 1:
        return None
    return Registrable(
        domain=".".join(labels[-(len(suffix) + 1):]),
        section=section,
        rule=rule,
    )
