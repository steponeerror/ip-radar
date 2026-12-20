"""热门域判定模块(#1511 T2/T3;设计稿
docs/reports/2026-12-20-1511-popular-domain-negative-list/design.md §2)。

判定输入主机(域名行 / URL 行的 host),输出 None 或可对账原因串:

- ``popular-host:<主机>``             —— (甲)热门域自己的主机(host
  等于主域名,或 ``www.`` + 主域名)。谁都可能联系它 / 列它,「被联系
  过」不是指控;联络型源(声明 ``popular_hosts = "reject"``,首发
  threatdefence #1511 T3)载入期拒收这类行。#1511 实测 threatdefence
  索引里有 4 条域名行落在 Tranco 前 100 万。
- ``popular-vendor-subdomain:<主机>`` —— (丙)厂商子域(主域名热门、
  子域是厂商自己运营的端点,如 api.anthropic.com)。同(甲)处置。
- None                                —— (乙)租户子域与非热门主机:
  照收(指控只针对子域本身;#1511 T4 的查询期打标也以「命中本函数」
  为打标条件,评分不动)。

按「主域名」比,不是子串:``www.nike.com`` 命中(Tranco 原表
只有 ``nike.com``,主域名层面命中),``nike.com.evil.cn`` 不命中(主域
名是 evil.cn)。主域名用 ``.._psl.registrable_domain``(离线,数据文件
带固定版本,零新依赖)。

清单来源 = 已装的 pymispwarninglists(BSD-3-Clause;constraints.txt
钉死,requirements.txt 已进生产镜像)的 Tranco 前 100 万(设计稿 §6
第 1/2 条推荐,所有者 2026-12-20 令「按推荐做」):只取前 1 万不够,
codelake 命中样本里 cursor.com / shop.app / openlibrary.org 一类只在
1 万–100 万档;不另外分发 Tranco,独立快照(#1511 T7)等许可裁定。
包缺失 / 清单读不出 → 空集 + WARNING 一条(fail-open:排除是破坏性
方向,清单缺失绝不能变成丢行,「证据永不灭失」)。

租户平台补充表(#1511 设计稿 §2.1(乙)):PSL 没收全「按子域分租户」
的平台(weebly.com 一族实测不在 PSL),手抄表收实测到租户行的平台;
表只收实测到的,新平台按计数补(设计稿 §6 第 7 条推荐:不让规则随
数据自动认定租户——同一条行的含义会随别的行变,详情面板解释不清)。
候选平台由各源 harvest 日志报计数后人工补(§6 第 7 条;候选计数报
日志挪到 #1511 T5,codelake 行数才够看)。

开关 IP_RADAR_POPULAR_HOST_POLICY(缺省开;"0"/"false"/"no"/"off" 关;
设计稿 §6 第 5 条推荐),调用时读、不缓存(_infra_filter 同款);关掉
后联络型源重建即恢复全部行,T4 的查询期打标也即时消失。

内存与加载时间实测(2026-12-20,开发机 python3.12,前 100 万份
list.json 整读 + frozenset 构建;量法 = dev/measure-1511/
measure_tranco.py:perf_counter 墙钟、getrusage maxrss 峰值、gc 后
/proc/self/statm 常驻):墙钟 ≈0.3 s,常驻 ≈131 MB,峰值 ≈131 MB
(常驻 = gc 后 frozenset 净增量,与峰值持平——glibc 不把释放的临时
对象还给 OS;演示站整机 1975 MB、ipradar 容器现役
129 MiB;设计稿 §5.3 要求实测入注,数字出处 = 本票实现记录)。
"""
import importlib.util
import json
import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Optional

from .._psl import registrable_domain

logger = logging.getLogger(__name__)

ENV_SWITCH = "IP_RADAR_POPULAR_HOST_POLICY"
_OFF_VALUES = frozenset({"0", "false", "no", "off"})

# pymispwarninglists 里 Tranco 清单目录名(另有 tranco10k,太小不用,
# §6 第 2 条:前 1 万漏掉 codelake 的主要痛点档)。
TRANCO_LIST_DIR = "tranco"

# 租户平台补充表(§2.1 乙;初版 = #1511 实测到租户行的平台,按计数补)。
# 匹配法 = 后缀比(host 等于表项或以「.表项」结尾),与 _shared_infra
# 后缀表同判;命中 → 返回 None(租户子域照收)。
TENANT_PLATFORM_SUFFIXES = (
    "weebly.com",
    "godaddysites.com",
    "wordpress.com",
    "000webhostapp.com",
    "teachable.com",
    "glitch.me",
    "mybluehost.me",
    "webcindario.com",
    "ghost.io",
    "zapier.app",
    "readme.io",
    "mystrikingly.com",
    "backblazeb2.com",
    "sslip.io",
    "nip.io",
    # 以下两家出自 threatdefence 真数据回修(评审 P1-1,2026-12-20):
    # 乙被漏判成丙、真指控被丢,补表收回来。
    # <租户>.gateway.scarf.sh:Scarf 遥测网关的按客户子域(实测
    #   strix.gateway.scarf.sh 一行 high 置信遥测,与 workers.dev
    #   租户同形);只收 gateway.scarf.sh 后缀,不收整个 scarf.sh
    #   ——api.scarf.sh 这类厂商端点不是租户。
    "gateway.scarf.sh",
    # dnsrd.com:动态 DNS 族(实测 redhatupdating432.dnsrd.com 一行
    #   medium 真指控),随机标签 + 固定域与 sslip.io / nip.io 同族。
    "dnsrd.com",
)


def popular_hosts_enabled() -> bool:
    """热门域处置总开关,调用时读 env(子进程车道 env 继承,测试可切换;
    _infra_filter.filter_enabled 同款写法,缺省开)。"""
    return os.environ.get(ENV_SWITCH, "1").strip().lower() not in _OFF_VALUES


def load_tranco_snapshot() -> tuple[frozenset[str], str]:
    """读已装 pymispwarninglists 的 Tranco 前 100 万 → (主机集, 版本串)。

    注入缝:测试与未来的数据卷快照(#1511 T7)不 patch 本名——测试把
    替身集合经 ``popular_host_reason(host, snapshot=…)`` 传入;查询侧
    换快照时换本函数体即可(lru_cache 在 tranco_snapshot 一层)。
    包缺失 / 数据读不出 → 空集 fail-open(WARNING 一条,不炸重建);
    Key/TypeError = JSON 可解析但形状不对(缺 list 键等),同 fail-open
    (评审 P3-2:与「清单缺失绝不丢行 / 不炸重建」口径一致)。
    """
    spec = importlib.util.find_spec("pymispwarninglists")
    if spec is None or not spec.submodule_search_locations:
        logger.warning(
            "popular hosts: pymispwarninglists not installed — Tranco "
            "exclusion disabled (fail-open, no rows dropped)")
        return frozenset(), ""
    base = Path(next(iter(spec.submodule_search_locations)))
    list_file = (base / "data" / "misp-warninglists" / "lists"
                 / TRANCO_LIST_DIR / "list.json")
    # return 也进 try(评审 r2 P3-2:JSON 可解析但缺 list 键时
    # payload["list"] 抛 KeyError,须同样 fail-open,不炸重建)。
    try:
        payload = json.loads(list_file.read_text(encoding="utf-8"))
        return frozenset(payload["list"]), str(payload.get("version", ""))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        logger.warning(
            "popular hosts: Tranco list unreadable at %s (%s) — exclusion "
            "disabled (fail-open, no rows dropped)", list_file, exc)
        return frozenset(), ""


@lru_cache(maxsize=1)
def tranco_snapshot() -> tuple[frozenset[str], str]:
    """集合加载一次、进程内复用(实测常驻 / 峰值见模块头注)。"""
    return load_tranco_snapshot()


def popular_host_reason(host: str, *,
                        snapshot: Optional[frozenset[str]] = None,
                        ) -> Optional[str]:
    """甲 / 丙 → 可对账原因串;乙 / 非热门 / 开关关 / 清单缺 → None。

    ``snapshot`` 注入缝:缺省 None = 读进程内缓存的全量快照;测试传小
    替身集合(不 patch 私名,check_patch_baseline 纪律)。"""
    if not popular_hosts_enabled():
        return None
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return None
    hosts = tranco_snapshot()[0] if snapshot is None else snapshot
    if not hosts:
        return None
    reg = registrable_domain(h)
    if reg is None or reg.domain not in hosts:
        return None
    # (甲)热门域自己的主机:裸域,或 www. + 裸域。
    if h == reg.domain or h == "www." + reg.domain:
        return f"popular-host:{h}"
    # (乙)租户子域:PSL 私有段(foo.github.io)或补充表平台
    # (foo.weebly.com)——指控只针对子域,照收。
    if reg.section == "PRIVATE":
        return None
    for suffix in TENANT_PLATFORM_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return None
    # (丙)厂商子域:主域名热门、子域是厂商自己的端点(api.anthropic.com)。
    return f"popular-vendor-subdomain:{h}"
