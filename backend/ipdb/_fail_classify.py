"""失败归类纯函数(#1564)。

七类闭集(design-1564 §3.3,2026-12-20 所有者裁「按推荐」):timeout /
network / http_status / parse / disk / memory / other。认法全靠错误文字
与异常类名——上游改错误文案会掉进 other,other 占比是要盯的读数。

独立小文件的理由(design §3.3):_alerts.py 是存储模块,不该认识异常
类型;_tasks.py 已 1918 行;_ops_detectors._error_family 的现成闭集
(401/403/4xx/5xx/timeout/network)搬进来当 http_status / timeout /
network 三类的认法,委托后行为由 test_ops_mirror_literals 钉住不变。
"""
from __future__ import annotations

from typing import Optional

import re

# urllib HTTPError 的文字形状「HTTP Error 403: Forbidden」(与
# _ops_detectors 原实现同一正则,搬入后原处改委托)。
_HTTP_STATUS_RE = re.compile(r"HTTP Error (\d{3})")

# 格式漂移词表:_alerts._FORMAT_DRIFT_RE 同款(零记录守卫 / 表头列形),
# 惰性 import 避免本模块被 _tasks 早段引入时拖起整个存储模块。
_DRIFT_WORDS_RE = re.compile(
    r"zero records|no records|only \d+ rows|\d+ rows"
    r"|header|column|field|shape|mismatch|delimiter",
    re.IGNORECASE)

# #1714 裁④(2026-12-21):数量下限拒收的文字形状。逐清单行(_write_
# failure_rows 的逐 feed 段)手里没有异常对象,只能靠文字认;生产真实
# 语料(2026-12-07 rir_org ripe/afrinic):「only 4163380 inetnum objects
# (<5160000) — existing file kept」原落 other,把设计件要盯的 other 占比
# 撑大。归 parse(内容检查拒收 = 解析/格式类,同 design-1564 §3.3)。
# 量纲词前修饰词可选(\S+ 组带 ?):不带修饰词的「only N nodes (<M)」
# 也要命中(review-2026 P3-3,单靠 \S+ 贪掉量纲词会落 other)。
_COUNT_FLOOR_RE = re.compile(
    r"only \d+ (?:\S+ )?(objects?|nodes?) \(\s*<\s*\d+", re.IGNORECASE)

# #1965(2026-12-24):本仓自己的下载期守卫文案(facts-1964 §4 实测 16 条,
# caida_asorg / cloudzy / dns_public / root_servers / insightflare /
# rir_abuse / vps_geofeeds / malicious_ip / gaoyifan / scanner_ranges /
# cloud_ranges / 基类 HTML 拒收 / honeypot_fyi / otx / second_edge /
# JSONDecodeError)。#1714 裁④同款问题的变体:守卫文案带修饰词就掉出
# 上面两个形状,全落 other,把模块头要盯的 other 占比撑大、淹没
# 「上游改版」信号。主会话代裁 = 扩归类、存量文案字节不动(已进
# rebuild-log 与告警历史,改文案就对不上旧记录)。松形状两条 + 短语
# 闭集;排在 http / timeout / network 判之后 = 既有类别优先级不变,
# 把 other 里的守卫文案重划进 parse(disk / memory 判在 parse 之前,
# 文案同时含守卫词汇与磁盘/内存字样时仍归 disk / memory,测试有钉)。
_LOCAL_GUARD_RE = re.compile(
    r"only \d+ .{0,40}?\b(rows?|lines|objects|keys|cidrs?|records)\b"
    # 「no … in response / rows / lines / indicators / cidr」:cloud_ranges
    # 「no IP/CIDR lines in response」、honeypot_fyi「no valid 'ip, hits'
    # rows」、otx「no IPv4 indicators harvested」等。前缀全开(40 字内
    # 任意修饰词),不是闭集。
    r"|\bno .{0,40}?\b"
    r"(in response|rows|lines|indicators|cidr)\b"
    # malicious_ip 并集下限:「union N < M keys」。
    r"|\bunion \d+ < \d+ keys\b"
    # scanner_ranges:「Xpanse page yielded 0 CIDR」。
    r"|yielded 0"
    # 基类 _reject_html 的「HTML error page」及各源「… error page」拒收。
    r"|error page"
    r"|\bhtml\b"
    # #1988(2026-12-25,review-1986 P2-5):OTX / ransomware_live 新
    # RuntimeError 文案(#1965 同类:认不出会落 other,撑大 other 占比)。
    r"|\bpayload lacks\b"
    r"|\bnot a valid payload\b"
    # #2015(2026-12-25):dbip_city / geolite_city 落盘前校验的两条
    # 坏件拒收文案(#1965 同类;node_count 下限文案已写成
    # 「only N nodes (<M)」形状命中 _COUNT_FLOOR_RE,不再加短语)。
    r"|\bcorrupt gzip stream\b"
    r"|\bcannot open mmdb\b"
    # x4bnet_vpn / spamhaus / gaoyifan 的 v6 路空体;second_edge 空载荷。
    r"|empty v6 sibling"
    r"|empty payload"
    # 标准库 json.JSONDecodeError 文案(「Expecting value…」等)。词本身
    # 只是冗余兜底:该家族所有文案都带「line N column M」,drift 词表的
    # `column` 早已归 parse。
    r"|\bexpecting\b",
    re.IGNORECASE)

_TIMEOUT_EXCS = {"TimeoutError", "socket.timeout", "timeout"}
_NETWORK_EXCS = {"URLError", "ConnectionError", "DownloadTruncated"}
_DISK_EXCS = {"OSError", "PermissionError"}
_DISK_TEXTS = ("No space left on device", "Permission denied",
               "Read-only file system")


def classify_failure(stage: str, exc_type: Optional[str],
                     error_code: Optional[str],
                     error_text: Optional[str]) -> tuple[str, Optional[str]]:
    """错误现场 → (category, family)。family 只有 http_status 类非空
    (http_401 / http_403 / http_4xx / http_5xx);认不出 → ("other", None)。

    归类不能只看 error_code(design §3.3 说明二):解析类失败两个相位
    都出现——下载阶段的内容检查拒收记 error_code="download",建库的
    零记录守卫记 "rebuild"。stage 参数进签名是为将来按相位细分留缝,
    现行认法不用它。
    """
    text = error_text or ""
    low = text.lower()
    exc = exc_type or ""
    # 顺序即优先级:http 状态最先(_error_family 委托后的位等价要求——
    # 文字同时含「HTTP Error」与「timed out」时历史行为归 http 族)。
    m = _HTTP_STATUS_RE.search(text)
    if m:
        status = int(m.group(1))
        if status in (401, 403):
            return "http_status", f"http_{status}"
        if 400 <= status < 500:
            return "http_status", "http_4xx"
        if 500 <= status < 600:
            return "http_status", "http_5xx"
    # #1987:「重建停顿」= 子进程停顿线杀,超过静默阈值的语义(慢而
    # 合法,facts-1987:九次中止无一真卡死),修前归 memory 假冒内存
    # 问题;归 timeout 不新增类别、七类闭集不变。
    if ("timed out" in low or "timeout" in low or "重建停顿" in text
            or exc in _TIMEOUT_EXCS):
        return "timeout", None
    if ("urlopen error" in low or "connection" in low
            # #1714 裁④:「truncated download: … got N of M bytes」= 截断
            # 下载的文字形状(生产 2026-12-13 真实语料;DownloadTruncated
            # 异常已有,这里是逐清单行无异常对象时的文字认法)。
            or "truncated download" in low
            or exc in _NETWORK_EXCS):
        return "network", None
    # 磁盘:exc + 盘上字样同时成立才归;排在 parse 判之前 = 文案同时
    # 含守卫词汇与磁盘字样时归 disk(review-1966 P2-1 钉住)。
    if (exc in _DISK_EXCS and any(t.lower() in low for t in _DISK_TEXTS)) \
            or exc == "MapFullError":
        return "disk", None
    # 内存:建库守卫 RebuildAborted(可用内存 <8%)。内存阀门本身只推迟
    # 不失败,不入此类(design §3.3 说明一)。与磁盘同批排在 parse 之前,
    # 守卫词汇不许抢走这两类的既有归类。(#1987:「重建停顿」已改归
    # timeout——慢而合法被杀不是内存问题。)
    if exc == "RebuildAborted":
        return "memory", None
    # 解析/格式漂移:内容检查拒收、零记录守卫、表头列形词命中;
    # #1714 裁④补数量下限拒收(生产 rir_org 2026-12-07 真实语料);
    # #1965 补本仓守卫词汇(16 条实测文案见 _LOCAL_GUARD_RE 注释)。
    if ("empty response" in low or "no entries parsed" in low
            or _DRIFT_WORDS_RE.search(text) is not None
            or _COUNT_FLOOR_RE.search(text) is not None
            or _LOCAL_GUARD_RE.search(text) is not None):
        return "parse", None
    return "other", None
