"""Canonical forms and recognition for non-IP keys: domain / URL / file hash.

#678 切法一 B1(工单 #979)。纯库——识别与归一化,不接任何查询路径
(接入在 B2 / B3)。规则出处:`design-draft.md` A 节表;URL 片段保留是
所有者 2026-12-08 第三轮裁决(rulings.md:片段不能丢,要在详情里显示;
只差片段的两个 URL 是两个键,各留各的证据)。

`recognize()` 是唯一入口:返回 `Key(type, value, raw)`,value = 规范键
(唯一写法),raw = 用户原串(仅去首尾空白)。返回 None = 三种键都不是。
IP 串不在这里收(`recognize` 显式让路给现有 IP 路径 _cidr.py)。
"""
import ipaddress
import re
from dataclasses import dataclass
from typing import Literal, Optional
from urllib.parse import urlsplit, urlunsplit

import idna

KeyType = Literal["domain", "url", "hash"]

# 哈希:长度定算法(设计稿 A 节表);规范键 = "算法:十六进制小写"。
_HASH_ALGO_BY_LEN = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
# 前缀剥除:md5/sha1/sha256/sha512 + ":" 或 "=",大小写不敏感。
_HASH_PREFIX_RE = re.compile(r"(?i)^(md5|sha1|sha256|sha512)[:=](.+)$")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")

_URL_DEFAULT_PORTS = {"http": 80, "https": 443}
_MAX_URL_LEN = 2048  # 设计稿 A 节:规范键总长 > 2048 的 URL 不收
# 纯 ASCII 标签的通常规则(已转小写):字母数字连字符、不以连字符开头
# 结尾、1–63 字符。整条正则一并钉死长度(单字符 1 + 中段 61 + 尾字符 1)。
_ASCII_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def normalize_domain(raw: str) -> Optional[str]:
    """域名规范写法:小写、去一个末尾点、非 ASCII 标签转 xn--。

    校验链:纯 ASCII 标签按通常标签规则校验(_ASCII_LABEL_RE,不走
    idna——IDNA 2008 的「第 3、4 位不许同是连字符」会把
    en--coinbase-pro-pag.pages.dev 这类钓鱼主机名误拒,浏览器 UTS-46
    处理不查这条规则;B1 追加修 2026-12-08,tweetfeed 镜像实测 13 个);
    xn-- 开头的交 idna.encode 校验 punycode 合法性,解码失败但符合
    _ASCII_LABEL_RE 的按普通 ASCII 主机名照收——回退只在整域名纯
    ASCII 时生效(WHATWG URL 的快速路径只看整域名;含非英文字符的
    域名整串走 UTS-46 校验,任一 xn-- 标签解不出就整个失败;工单
    #1001,所有者 2026-12-09 裁决「按域名合不合法定」,tweetfeed
    镜像实测 6 个,#1001 修批);含非 ASCII 字符的标签走 idna.encode
    (UTS-46,非过渡)。标签 1–63 字节,总长 ≤253,至少两个标签(单
    标签内网名不收);末尾标签纯数字不收(没有纯数字顶级域,顺带挡
    住 IP 串)。不收 → None。
    """
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if s.endswith("."):
        # 只去一个末尾点;`example.com..` 剩下的点产生的空标签会被拒绝
        s = s[:-1]
    if not s or ".." in s:
        return None
    # 必须在小写之前取:个别非英文字符小写后会变成英文(如开尔文符号
    # U+212A → k),而回退看的是输入本身是不是 ASCII(#1001 修批)
    ascii_only = s.isascii()
    s = s.lower()
    labels = s.split(".")
    if len(labels) < 2:
        return None  # 单标签名(localhost 类)不收
    if labels[-1].isdigit():
        return None  # 1.2.3.4 / 256.1.1.1 / example.123——没有纯数字 TLD
    out = []
    for label in labels:
        if label.isascii():
            if label.startswith("xn--"):
                # A-label:交 idna 校验 punycode 是否合法;解码失败但符合
                # 普通 ASCII 标签规则的照收(不是 punycode 就当普通主机名,
                # WHATWG URL 快速路径同款行为,#1001)——含非法字符或长度
                # 越界的仍由 _ASCII_LABEL_RE 拒;回退只在整域名纯 ASCII 时
                # 生效(见 docstring:#1001 修批,与浏览器一致)
                try:
                    enc = idna.encode(label, uts46=True, transitional=False).decode("ascii")
                except (idna.IDNAError, UnicodeError):
                    if not ascii_only or _ASCII_LABEL_RE.fullmatch(label) is None:
                        return None
                    enc = label
            else:
                # 纯 ASCII 标签只按通常标签规则校验,不过 idna(理由见
                # docstring:B1 追加修,连字符规则误拒真实主机名)
                if _ASCII_LABEL_RE.fullmatch(label) is None:
                    return None
                enc = label
        else:
            try:
                enc = idna.encode(label, uts46=True, transitional=False).decode("ascii")
            except (idna.IDNAError, UnicodeError):
                return None
        if not (1 <= len(enc) <= 63):
            return None
        out.append(enc)
    name = ".".join(out)
    if len(name) > 253:
        return None
    try:
        ipaddress.ip_address(name)
        return None  # 能解析成 IP 的串归 IP 键,这里不收
    except ValueError:
        pass
    return name


def normalize_url(raw: str) -> Optional[str]:
    """URL 规范写法(设计稿 A 节表 + 第三轮裁决)。

    只收 http / https;缺省端口(80/443)去掉,其他保留;用户名密码丢弃;
    空路径补 `/`;查询串与片段**原样保留**(不解百分号、不排序、不去尾
    斜杠——不同地址合并等于让它们共享证据,宁多留键);总长 >2048 不收。
    """
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s):
        return None  # 含空白或控制字符不收
    # 评审 P2(#979 修批):含反斜杠不收——浏览器把 `\` 当 `/`(WHATWG URL),
    # urlsplit 不这么看,同一个串两边会落到不同主机,键不稳定。
    if "\\" in s:
        return None
    try:
        parts = urlsplit(s)
        scheme = parts.scheme.lower()
        if scheme not in _URL_DEFAULT_PORTS:
            return None
        host = parts.hostname  # 已小写、不含 [] 方括号
        if not host:
            return None
        port = parts.port  # 非法端口在此抛 ValueError → 整条不收
    except ValueError:
        return None
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        host_norm = normalize_domain(host)
        if host_norm is None:
            return None
        netloc = host_norm
    else:
        # IP 字面量主机:IPv4 原样(IPv4Address 已规范),IPv6 套回方括号
        netloc = (
            f"[{addr.compressed}]" if isinstance(addr, ipaddress.IPv6Address) else addr.compressed
        )
    if port is not None and port != _URL_DEFAULT_PORTS[scheme]:
        netloc = f"{netloc}:{port}"
    path = parts.path or "/"  # 空路径补 /
    out = urlunsplit((scheme, netloc, path, parts.query, parts.fragment))
    if len(out) > _MAX_URL_LEN:
        return None
    return out


def normalize_hash(raw: str) -> Optional[str]:
    """文件哈希规范写法:剥 `algo:`/`algo=` 前缀(大小写不敏感),
    必须纯十六进制,按长度定算法,规范键 = `算法:十六进制小写`。
    """
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    m = _HASH_PREFIX_RE.match(s)
    if m is not None:
        s = m.group(2)
    if not s or _HEX_RE.fullmatch(s) is None:
        return None
    algo = _HASH_ALGO_BY_LEN.get(len(s))
    if algo is None:
        return None
    # 评审 P1-2(#979 修批):串带前缀时,前缀算法必须与按长度定出的算法
    # 一致——`sha256:<32位>` 是矛盾声明,宁少算,不静默按长度定算法。
    if m is not None and m.group(1).lower() != algo:
        return None
    return f"{algo}:{s.lower()}"


@dataclass(frozen=True)
class Key:
    """识别结果。value = 规范键(唯一写法);raw = 用户原串(仅去首尾空白)。"""

    type: KeyType
    value: str
    raw: str


def recognize(raw: str) -> Optional[Key]:
    """识别一行为三种非 IP 键之一;认不出返回 None。

    顺序(设计稿 A 节):含 `://` → URL;有 `/` 无 `://` → None(路径串
    与 CIDR 同拒,CIDR 归 IP 路径);带 md5/sha1/sha256/sha512 前缀(`:` 或
    `=`)→ 哈希(评审 P1-1:#979 修批,前缀形长度超限,原哈希支接不住);
    纯十六进制且长度 ∈ {32,40,64,128} → 哈希;能被 ipaddress 解析 → None
    (IP 行走现有 _cidr.py);否则按域名。

    规则改动闸(2026-12-29 #2195 裁决第 9 条):改本函数的判定顺序,
    或 normalize_domain / normalize_url / normalize_hash 的收与不收、
    或规范键写法,都会改变「哪些串进哪个键库、键长什么样」——存量键库
    是按旧规则写的,内容会和规则对不上。所以必须同时升 _strkeys/__init__.py 的
    KEYS_FORMAT_REV 让证据索引重建(下次启动时 keys_rebuild_reason 判
    stale_rev,排后台重建),并更新 test_keys.py 里
    test_recognize_rules_fingerprint_paired_with_format_rev 的两个常量
    (样本指纹 + 配对版本);那条绊线红了不是把规则改回去,是升版本 +
    换指纹。
    """
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if "://" in s:
        value = normalize_url(s)
        if value is None:
            return None
        return Key(type="url", value=value, raw=s)
    if "/" in s:
        return None
    if _HASH_PREFIX_RE.match(s) is not None:
        value = normalize_hash(s)
        if value is None:
            return None
        return Key(type="hash", value=value, raw=s)
    if len(s) in _HASH_ALGO_BY_LEN and _HEX_RE.fullmatch(s) is not None:
        value = normalize_hash(s)
        if value is None:
            return None
        return Key(type="hash", value=value, raw=s)
    try:
        ipaddress.ip_address(s)
        return None  # IP 串由现有 IP 路径处理
    except ValueError:
        pass
    value = normalize_domain(s)
    if value is None:
        return None
    return Key(type="domain", value=value, raw=s)
