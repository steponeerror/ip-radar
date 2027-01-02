"""Base classes for IP data sources — eliminate ~70% boilerplate across sources.

SourceBase(#248 源底座)= A/B 两家族共享的生命周期底座;取数钩子分家:
IpListSource = B 家族(parse_raw/get_insert_data),_source_base.Source =
A 家族(download/harvest/normalize),各自覆写自家基类,底座不含取数路径。
"""
import logging
import struct
import time
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlparse

import lmdb

from .._types import SourceHealth
from . import _flatarray
from . import _freshness
from ._download import CancelToken, redact_url, warn_if_redirected
# #497 第一张:重试判据与退避收口共享件(_http_get 原 #248 时代的独立
# 循环并进 #491 那套判据;三条行为变化见 _http_get docstring)。
from ._retry import with_retries
# #291 三车道收尾共享件:载入期 infra 过滤+排除记账(InfraNoiseGate)
# 与覆盖数 v4/v6 分流(covered_counts);本文件 B/C 两车道与 A 车道
# (_source_base.py)同源使用,同一段逻辑只存在一份。
from ._rebuild_tail import InfraNoiseGate, covered_counts
# 热路径共享:函数体内缓存 import 复测 273ns/调用(2026-10-11 配对
# A/B 修正侦察预估 1.075µs;43µs/IP 为已修正的侦察预估,非实测);提升后
# 配对 A/B 实测 -21µs/IP(5/5 全胜)。_lmdb 仅依赖
# stdlib/lmdb/orjson,无对本模块的反向 import,模块级提升安全(PR-2 Task 3)
from ._lmdb import (
    ip_to_int, ip_to_int6, lookup, read_ptr, open_env_read,
    read_disjoint_flag, load_v6_side_state, raw_signature)

logger = logging.getLogger(__name__)

# 对外身份 UA(#679 单源点):对外发出的 User-Agent 一律引用本常量,不在别处
# 重写字面量(守卫 tests/source_infra/test_user_agent_one_source.py)。这是
# 「对外身份」不是随手字面量——otx_subscribed.py 有靠改这个串过 WAF 的
# 先例(2026-10-07 实测);改值要主人点头。
# 已知同串副本:ops/pipeline-core/lib.sh 的 _ff_probe_once 里两处
# curl -A(健康轮探测;shell 不能 import,改值要同步)。
DEFAULT_USER_AGENT = "ip-lookup-tool/1.0"


def error_tail(e) -> str:
    """单家 feed 失败的错误尾摘(#880 告警/探测器证据面):空白折叠 +
    截 200 字(告警体按行 join 不得炸行;同式代码权威版 =
    RefreshScheduler._task_error_tail,_scheduler.py——折叠+截 200 另见
    _alerts._fail_reason_suffix)。落 source.last_partial_errors,消费面
    = scheduler _partial_error_tail(Lark 文案带家名)与 _ops_detectors
    (错误族 http_403 等单列)。"""
    return " ".join(str(e).split())[:200]


def _parseable_ip(s: str) -> bool:
    """与 CsvSource._member_rows 同一口径的 IP/网段判法(标准库
    ipaddress,带 / 当网段):样例对拍里 IP 无效的行算丢弃,和建库
    丢行行为一致(#1813 §7)。

    分工(#1951,对照表 facts-1951 §2):本函数只判「一个词是不是
    IP/网段」;「整份拒 vs 丢一行」的粒度差(BOM 行守卫整份拒、读
    循环只丢第一行)见 _list_line_is_ip 与 member_networks 的
    docstring,逐行对拍量不到这个差。"""
    import ipaddress as _ipa
    try:
        if "/" in s:
            _ipa.ip_network(s, strict=False)
        else:
            _ipa.ip_address(s)
        return True
    except (ValueError, _ipa.AddressValueError, _ipa.NetmaskValueError):
        return False


def _list_line_is_ip(tok: str) -> bool:
    """#1925 下载期守卫的谓词,与 IpListSource.member_networks 同一把
    尺:先 strip,再按读循环的次序剥行内 ; 和 #,然后 _parseable_ip。
    守卫放行的每一行重建都收;重建会丢的每一行守卫都拒(59 条边角
    输入逐条等价,T4 钉着;读循环漂移时 T4 红)。

    分工(#1951,对照表 facts-1951 §2):守卫只回答「这份响应是不是
    错误页」(下载期,错了整份不落盘);读循环 member_networks 只
    回答「这一行收不收」(错了丢一行)。行内注释 `1.2.3.4 ; x` /
    `1.2.3.4 # x`:两边都放行(守卫剥注释判前半,R1 读循环剥注释
    收前半;spamhaus R2 只收 `;` 前半不剥 `#`,blocklist_de /
    firehol / echelon R3 不剥行内注释——带注释行在那些源是死行,
    宁少算不是误收)。BOM 行两边粒度不同(守卫整份拒、读循环只丢
    第一行),是逐行对拍量不到的盲区。纯注释行(剥完为空)不是数据
    词,三处同判见 _pure_comment_line。"""
    t = tok.strip()
    for sep in (";", "#"):
        if sep in t:
            t = t.split(sep, 1)[0].strip()
    return bool(t) and _parseable_ip(t)


def _pure_comment_line(tok: str) -> bool:
    """剥掉行内 ; 与 # 注释后什么都不剩的行(#1951,逐形状对照表见
    文档仓 facts-1951 §2):纯注释行与空行不是数据词。修前守卫的两
    条路径对这类行不一致——_ip_list_tokens 路径(整份文本源)不产出
    所以不查,而基类 parse_raw 缺省把 `; header` 整行当条目、声明式
    ip_list 的取词器只滤 # 开头行——这两条都把它当坏词整份拒,误拒
    真上游数据(上游哪天加一行 `; header` 该源就停更)。#1951 起三
    处同判:基类 parse_raw 不产出这类条目、_reject_non_ip_tokens 跳
    过这类词、读循环 member_networks 本来就跳。数据行剥完注释仍有
    剩余的照常查(零阈值不变)。"""
    t = tok.strip()
    for sep in (";", "#"):
        if sep in t:
            t = t.split(sep, 1)[0].strip()
    return not t


def _count_cidr_lines(data: bytes) -> int:
    """#1964:一段 CIDR 列表体里 harvest 收得下的行数(非纯注释、
    ip_network(strict=False) 可解析);守卫与 harvest 同一解析器。
    原在 cn_isp 与 gaoyifan_china_operator_ip 各留逐字一份,
    re-1967 P3-5 上提为共用助手(放 _pure_comment_line 旁)。"""
    import ipaddress as _ipa
    n = 0
    for line in data.decode("utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or _pure_comment_line(line):
            continue
        try:
            _ipa.ip_network(line, strict=False)
        except (ValueError, _ipa.AddressValueError,
                _ipa.NetmaskValueError):
            continue
        n += 1
    return n


def _reject_non_ip_tokens(name: str, tokens) -> None:
    """#1925 下载期守卫:有一个词认不出就整份不落盘(R2,零阈值——
    半好半坏页里的「好 IP」来自不可信响应,收就是多算)。旧文件由
    基类 download 的失败契约保住:抛错发生在写盘之前。失败留痕
    (review-1948 P2-1):坏词的截断 repr(最多 48 字符)只进 WARNING
    日志与 task.error;rebuild-log 的任务级 download_failed 行不带
    异常文案(带 error_tail 的只有单家 partial 行,#916,与
    rebuild_failed 行,#1628)。

    #1931 起本函数也插在手写名单源的写盘之前(基类 IpListSource.download
    经 _guard_entries,自写 download 的源直接调,共用同一把尺);函数
    定义从 _declarations.py 搬到本文件:基类要用它,而 _declarations
    本来就导入 _base,反过来在模块顶层导入会成环。

    #1931 回修(review-1944 P2-3)起逐词惰性消费、遇第一个坏词即抛:
    tokens 可以是生成器(_ip_list_tokens),不再把全部数据行收成 list
    (firehol_proxies 约 280 万行,收成 list 白吃一份内存);消息里的
    分母 = 抛错前已检查的词数(含坏词本身),坏词恒为第一个;纯注释
    行(#1951 起经 _pure_comment_line 跳过)不计入分母——修前声明式
    ip_list 与基类 parse_raw 路径把它当坏词整份拒,误拒真上游数据。"""
    seen = 0
    for t in tokens:
        if _pure_comment_line(t):
            continue
        seen += 1
        if not _list_line_is_ip(t):
            raise RuntimeError(
                f"{name}: 1 of {seen} lines are not IP/CIDR "
                f"(first: {t[:48]!r}); likely an error page, existing "
                "data file kept")


def _ip_list_tokens(text: str):
    """整份文本里的数据行(生成器逐行惰性产出,调用方直接喂
    _reject_non_ip_tokens,不收成 list——review-1944 P2-3):剥掉行内
    ; 和 # 注释后还剩东西的行。纯注释行、空行不是数据行,守卫不查
    (读循环也跳过它们)。(#1931;剥法与 _list_line_is_ip 同一套次序)。"""
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        t = line
        for sep in (";", "#"):
            if sep in t:
                t = t.split(sep, 1)[0].strip()
        if t:
            yield line


def _guard_tokens(name: str, text: str):
    """下载期守卫的单遍惰性通道(#1956,#1962 = review-1958 P3-1 上提):
    对 _ip_list_tokens 产出的每个数据词先计数再原样 yield,消费者
    (_reject_non_ip_tokens)一遍扫完、不收成 list(firehol_proxies 约
    280 万行,review-1944 P2-3);扫完零数据词(整份只有注释行)=
    这一份抓取失败,抛「no entries parsed」,与基类 download 的零条目
    判(#1951 回修)同一把尺 _pure_comment_line。firehol / blocklist_de
    / echelon 三处自写 download 原先各持一份逐字相同的闭包(含十几行
    注释),上提为模块级助手;name 进错误文案供任务面留痕。无开关。"""
    seen_data = 0
    for t in _ip_list_tokens(text):
        if not _pure_comment_line(t):
            seen_data += 1
        yield t
    if not seen_data:
        raise RuntimeError(
            f"{name}: no entries parsed; likely an error page, "
            "existing data file kept")

# (#1866 淘汰:第二阶段收尾统一成按键序重写 _seal_sorted_rewrite 后,
# 旧名单(#704 时代限制字典化源用 batched 的常量,已删)及其三条理由的前提消失——
# 字典化源翻 batched 的膨胀(pidx 空页留文件)由重写收尾回收,
# ADR 0031 决策三;历史读数出处见
# docs/reports/2026-11-29-lookup-parallel/658/。)


class SourceBase:
    """源底座(issue #248,形态 A:抽共享底座、钩子分家):Source(A 家族,
    _source_base.py)与 IpListSource(B 家族,本文件)逐字重复的
    __init__/load/_load_v6_side/query/_query6/health 收敛于此;另将
    _http_get/download_host 原属单侧的两项上收底座(_http_get 原只在 A
    侧、download_host 原只在 B 侧,非两家族逐字重复——PR #250 第 1 轮
    审查勘正);两家族的取数钩子协议与 download 落盘契约
    (A=原始字节直写 _path;B=暂存→parse_raw→规范化明单,失败保留旧文件)
    原样留在各自基类,底座对表不裁决(统一是另一张语义票)。

    为什么分底座不合成单类:三套 rebuild 取数路径(harvest 驱动 / 明单
    行驱动 / CSV 行驱动)钩子互不兼容,合成单类会把 B 家族 32 个
    "只定义 name/url/filename/fields" 子类与 A 家族 28 个
    "覆写 download/harvest" 子类的约定强行耦合。
    """

    name: str
    fields: tuple[str, ...]
    # url/filename 空串默认(原 Source 侧形态,合一沿用):漏定义的子类
    # 构造不炸、落空路径/空 URL;原 IpListSource 侧为裸注解(漏定义
    # __init__ 即 AttributeError),61 个现存子类全部显式定义,取空串
    # 默认零差异。上收后 API 层可见翻转共两处(PR #250 第 1 轮审查
    # C 席 P1,2026-10-31 逐源实测核对):
    # ① ipinfo_lite url null→""(前端 s.url 真值判空,显示不变);
    # ② A 家族 11 个未覆写 download_host 且 url 非空的源(tweetfeed/
    #    urlhaus/bruteforce/cloudzy/dns_public/reportedip/caida_asorg/
    #    geolite_city/root_servers/dbip_city/anycast_census),任务侧
    #    host 从 None 翻为真实主机名(_tasks 的 UpdateManager 经 getattr 落到本
    #    property);其中 cloudzy/dns_public/reportedip/tweetfeed 四源
    #    同为 raw.githubusercontent.com,加入既有 15 源共享 host 锁组
    #    (_tasks 的 host 锁组登记),download/rebuild 从不串行变串行——对齐
    #    B 家族同 host 源既有调度行为,裁定良性接受。
    url: str = ""
    filename: str = ""
    stale_days: int = 7
    # #1169:可选的刷新周期声明(小时)。stale_days 仍只表示「几天没换新
    # 算断供」;调度器(_scheduler._period_of/_due_at)按本声明排刷新。
    # 只接受 12 的整数倍且 ≥24(_period_of 校验)。上游一天只发一次的
    # 日更源(stale_days=1)声明 24,把一天两刷降成一天一刷;不声明的
    # 源所有判定逐秒不变。
    refresh_period_h: int | None = None
    reliability: float = 0.5
    # ── 元数据契约(spec 2026-08-28 §5.1):源文件是唯一真相 ──
    category: str = "other"            # geo_asn | threat | asset | other
    authoritative_for: tuple = ()      # 本源权威的字段名(反转成 AUTHORITATIVE_SOURCES)
    # eval 元数据(S21/S33,2026-10-14 eval-loop phase1):纯元数据,不参与
    # 抓取/解析/合并;仅偏离默认的源在类内覆写。
    provenance_tier: str = "B"          # A 官方/自采 | B 社区 | C 聚合派生
    honeypot_methodology: bool = False  # 蜜罐法采集(k_nonhoneypot 剔除依据)
    # 评估面恒禁用(spec 2026-11-02 §3,honyport #272):True = 该源永不
    # 参与评估跑批任何一面(被批改:θ/消融/verdict;批改:锚回归/融合
    # 读数的 lookup 投票)——评估 CLI 启动即强制禁用。纯元数据,
    # 抓取/解析/合并/查询面零参与;月报记分卡对它单列「评估禁用源」行。
    eval_excluded: bool = False
    # 设计上无 per-IP LMDB 面的源置 False(caida_asorg:文件即持久层);
    # 2026-10-14 demo 幻影环:ptr 永不存在被当 needs_rebuild → 每 30min 全量重抓。
    # 消费方 _registry.needs_rebuild 为 getattr 鸭子型(默认 True),上收后
    # 由裸属性提供同值。
    lmdb_backed: bool = True
    # 每源物化内存预算 MB(#1864,所有者 2026-12-22 裁,doc/
    # SOURCE-ADMISSION.md §1.7「每源物化预算 500MB」条):物化时进程的
    # K3' 峰值(匿名页与私有脏页取大再加共享脏页,不可回收内存;
    # 2026-12-24 判线口径改 K3',rulings 2026-12-24 条目 Q3/#1973,
    # scripts/mem_ticket.py 量;VmHWM 照量照记只进台账不判)超过
    # 本值 → materialize_source.sh 以独立退出码拒绝生效。缺省 500;
    # 存量越线源的显式上限在 scripts/mem_ticket.py 的 LIMITS 限额表(治理
    # 面优先于本属性,只许变小,清单内源改预算走清单评审);环境变量
    # IP_RADAR_MEM_BUDGET_MB 可整体覆盖(0 = 关闸,全池普查量读数用)。
    mem_budget_mb: int = 500
    # 载入期基础设施噪声过滤(issue #183):True = rebuild 载入面排除
    # infra_services curated 单址集;三条取数车道(harvest/明单行/CSV 行)
    # 各自接线本 flag。
    # 缺省 True(#531 裁决 2026-11-28):名单里的地址被单一源指控是反复
    # 出现的误报形状(114DNS #392、ControlD #450、1.0.0.1 #514),新接入
    # 的源默认打开;存量源必须显式声明(现役显式声明 62 个 False / 13 个
    # True,共 75 源;词条命令不带 $ 锚的读数是 63/14,口径差异记在
    # GLOSSARY「载入期基础设施过滤」词条;缺声明
    # 由契约测试 tests/source_infra/test_infra_noise_filter_contract.py
    # fail-loud)。名单增改仍由所有者裁决。
    infra_noise_filter: bool = True
    # 转载关系声明(卡2上半,#464):本源转载的原创源名,写在转载者
    # 上,每条声明旁注实测同场共现率与日期(哲学 6:一切声明可证伪;
    # 共现证不了照搬——同一上游或各自独立封同一批地址也会共现,评审
    # B3;判式只在同场地址上起作用,分不清成因不影响剔除方向)。A/B
    # 两家族经本底座同享(_source_base.Source 继承本类),缺省空元组 =
    # 没有声明。消费 = _registry 启动灌装 LINEAGE_ANCHORS(计分谱系锚:
    # 同场且锚系数不低于转载者时,转载者不计票)+ _eval 转载闭包
    # (评测判独立:同链不算佐证)——计分与评测读同一份声明;锚源名
    # 必须已登记(registry 启动校验,拼错/已撤/发现期实例化失败即炸,
    # 元数据契约同款 fail-loud)。
    republishes: tuple[str, ...] = ()
    # 单时间源的时间含义声明(#523 裁决 Q27,2026-11-28):上游只给一个
    # 时间时,这个时间是「首次见到」(first_seen,默认)还是「最近一次
    # 见到」(last_seen)。声明 last_seen 的源只写 last_seen、不写
    # first_seen(时钟按最近见到,分数与旧双填完全同值,只是证据里
    # 不再出现 first_seen 键);双时间源两个都可解析时取较晚的当最近
    # 见到(返工裁决 2026-11-28,_age_days 取小年龄)。AST 契约测试
    # 钉住声明与写法一致(tests/source_infra/test_single_timestamp_contract.py)。
    single_timestamp_means: str = "first_seen"
    # 按行可靠度开关(票 #1349,裁决 Q15,2026-12-18 所有者):False =
    # DM-1 现状,SOURCE_RELIABILITY 表(含 _calibrated.json 覆盖)优先,
    # 行内 reliability 被盖掉——存量源零漂移。True = 行内显式写了
    # reliability 的行以行内值为准(effective_reliability 在读表之前
    # 返回),供 per-row r 不同的源使用(现役 threatfox 的 AI 行
    # 0.50/0.60);payload 缺键的行仍走表,声明开关 ≠ 关校准。
    per_row_reliability: bool = False
    # 载荷字典化开关(#667,#658 后续):True = rebuild 走 payloads/pidx 字典
    # (缺省,firehol/geolite 等低去重率源仍在挣钱);≥ 0.9 是主人裁
    # 2026-11-30 的门槛——0.93–0.99 这一段字典化仍省盘,dataplane(去重率
    # 0.935)内联后 v4 产物 +29%(单次本机读数,代价记在工单 #667)。
    # 子类翻 False = 证据内联(主库值直接 [end, evidence]);读侧双形态
    # 兼容,不迁移。名册与规则 = 离线体检
    # backend/tests/sources/test_dedup_ratio_inline_gate.py(#658 补充②,
    # 主人裁 2026-11-30);读数出处(文档仓,不入主仓;数字记在工单 #667)
    # docs/reports/2026-11-29-lookup-parallel/667/work-log.md。
    # 覆写 rebuild 的源不需要转传这个(#658 PR3a 起):commit_dual_family
    # 读源对象的同名属性,子类把它设为 False 时生效;属性不存在按 True
    # (字典化)。
    intern_payloads: bool = True
    # 可推导字段名元组(#1866 PR-3 I-P3 启用,ADR 0031 决策二)。含义:
    # _net / ip_range 这类能由库键算出规范串的字段,写库时剥成 None
    # (原串 ≠ 规范串时进行值尾部),读到时按键算回原位 —— 接口看到的
    # 字段值逐字节不变。现役六源:ipinfo_lite / cn_isp 填 ('_net',),
    # sapics_origin_asn / voipbl / gaoyifan_china_operator_ip /
    # metowolf_iplist 填 ('ip_range',);其余源恒空元组。字段名放
    # 类属性(而不是每行自带或纪元描述符):源类本来就是「这个源有哪些
    # 字段」的唯一主人,三处读(基类 query/_query6、_scan 的 _decode、
    # epoch_diff 按目录名查注册表)都拿得到源,行值字节不用多花;
    # Evidence.ip_range 是 Optional,「见到 None 就填」会把本来为 None
    # 的字段填错,所以字段名必须显式(R-A1 路 A,裁决
    # rulings-20261223-delegated.md 2026-12-24 03:50 段)。硬规矩:改
    # 内容或顺序 = 行值语义变 = 必须升 HARVEST_REV(ADR 0009 机制,
    # 旧纪元自动重建一次迁完)。
    derivable_fields: "tuple[str, ...]" = ()
    # 扁平读开关(#2195 N2 原型,设计稿 §4.2 画法一):勾 "v4" = 该源富化
    # v4 查询经 _flatarray.FlatReader(派生件,LMDB 纪元不动)。ptr 不同
    # 纪元 / 目录缺件 / 嵌套库一律退 LMDB,FlatReader 是纯优化件;v6
    # 恒 LMDB。缺省 () = 全部源零变化。
    flat_array: "tuple[str, ...]" = ()
    # 重建写法选择(#658 PR3b;#1978 起第三个值):"legacy"(缺省)=
    # LegacyWriteMode(writemap 随机插入);"batched" = BatchedWriteMode
    # (no-writemap、有序输入走 put(append=True));"legacy_synced" =
    # SyncedLegacyWriteMode(legacy + 每批提交自动落盘,暂存库文件脏页
    # 不堆积,rir_abuse 在用)。消费方 commit_dual_family 读源对象同名
    # 属性,非法值 fail-loud 不静默回落;
    # 开法规则(#1866 起,#704 名单规则作废):内联源与字典化源都可翻
    # batched——收尾统一成按键序重写,pidx 空页不再留在文件里
    # (#1866,ADR 0031 决策三);守卫
    # backend/tests/source_infra/test_batched_write_mode_guard.py。
    # 读数出处见
    # BatchedWriteMode 类注释与文档仓
    # docs/reports/2026-11-29-lookup-parallel/658/。
    rebuild_write_mode: str = "legacy"
    # 输入有序声明(#658 PR3b):True = harvest/records 产出的 (cidr,
    # evidence) 流经编码后按键不降,可安全走追加写;由
    # commit_dual_family 读源对象同名属性,经 rebuild_lmdb 透传给写法的
    # sorted_input。声明错了不会丢数据(BatchedWriteMode 逐行退普通
    # 写,回退次数落日志 append_fallback=N),只是少挣追加的顺序 IO;
    # 不声明(缺省 False)= 普通写,行为与今日逐位相同。
    records_sorted: bool = False
    # 非 IP 键库开关(伞票 #678 切法一,B2,#981):True = 源的
    # harvest_keys() 产非 IP 行(域名 / URL / 哈希)证据,重建经
    # _strkeys.rebuild_with_keys 接线、查询经 query_key()。三个真源
    # (threatfox / urlhaus / tweetfeed)在 B2b 翻 True;本票只用测试
    # 假源验证。getattr 鸭子型消费方(lmdb_backed 同款)缺省 False =
    # 全部 IP 源零变化。
    has_keys: bool = False
    # #2116:重新加载失败状态(「曾加载过、后失败」才记,启动期失败
    # 仍走 load_db 的 load_error);reload_failed_at 只记第一次的时刻,
    # 连续失败不刷新;成功加载(含 epoch None 的早退 return 0)双清。
    reload_error: "str | None" = None
    reload_failed_at: "float | None" = None
    # 反查面准入声明(#1460 评审 P1-1,2026-12-19):True = 这个带键源出
    # 指控(键行带 verdict/classification_type),它的键可以出现在
    # 「被检举」反查面(Registry.reverse_lookup 与按它的反查索引);
    # False = 只出属性(asset 弃权,首例 smet_nrd)——键照样进键库、
    # 照样出属性陈述,但不进反查面、不建反查索引:把只出属性的键挂
    # 在「被检举」标题下违反「无证据即无话」。缺省 True = 现役全部
    # 带键源都出指控,行为不变。getattr 鸭子型消费方
    # (_registry.reverse_lookup / _strkeys.rebuild_with_keys)缺省 True。
    key_accusations: bool = True
    # IP 行声明(#1069 前置,#1071,2026-12-11):True = 这个源产出 IP 行
    # (现役全部源,含 threatfox / tweetfeed / urlhaus 这种 IP 行 + 键行
    # 都有的混源);False = 只有键行(第一例是 #1069 的 NetAPI 域名源)。
    # 消费三处:①键车道守卫 —— ip_rows=False 的源在 _strkeys.
    # rebuild_with_keys 里走对称严格守卫(零键行按有历史拒提交);
    # ②状态面 —— Registry.source_info 把它带出(health.ip_rows);
    # ③验收面 —— ipdb._eval --sentinel 按它分派键探针/IP 哨兵。
    ip_rows: bool = True
    # 网段行声明(#1506,接 #1500/#1509;#1515 评审 P2-1 订正):True =
    # 网段形成员(带 /掩码的 token)是合法成员 —— B 家族两条行路径全收;
    # A 家族以各源 harvest 为准,刻意不收网段的源应声明 False。
    # False = 网段形 token 视为噪声,
    # 采样面丢弃并计 non_ipv4_tokens(#1509 评审 F8「跳过必须计数」)。
    # 只影响采样面挑哪些成员当考题,**不改变入库面**(证据永不灭失,
    # 哲学 1;入库三条路径照旧全收)。消费面唯一:corpus.py 采样咽喉
    # _ips_from_tokens;缺省 True = 存量全部源采样面逐字零漂移。该显式
    # 写 False 的源 = 刻意不收网段的源(纯单 IP 名单源只是其中一类,
    # artex_ioc_feed 同类);列选择则由下面的 indicator_columns 源级
    # 声明承担(#1516),首批评选铺开见 PR #1515/#1516 正文。
    cidr_rows: bool = True
    # CSV 指示符列名声明(#1516,退役 #1500 的模块级硬编码白名单
    # _INDICATOR_COLUMNS):源级声明「CSV 里哪一列是指示符」(列选择,
    # 与 cidr_rows 的行形状正交)。缺省 = 旧白名单两列名 ip / indicator,
    # 存量零漂移;CSV 表头认出声明列时只采该列单元格(#1500 语义)。
    # 消费面唯一:corpus.py _csv_indicator_cells(sample_source_ips 传
    # getattr;采样比对工具 _new_face 无源对象走缺省)。
    # artex_ioc_feed 显式声明单列 "indicator"(#1516,其余列 slash24 /
    # announced_prefix 是派生网段列,harvest 刻意不收)。
    indicator_columns: tuple[str, ...] = ("ip", "indicator")
    # 行排除声明(#1536,与 indicator_columns 的列选择、cidr_rows 的行
    # 形状正交):列名 → 该列取到这些值的行,入库面刻意不收(harvest
    # 判定为准),采样面同口径不采 —— 考题只取会入库的档。覆盖面如实:
    # 声明是 (列, 值集) 白名单式表达,只盖得住「可枚举」的丢弃档;
    # harvest 的开集丢弃原因(如 unmapped category)枚举不尽,不在声明
    # 里,各源自查注释写清(artex 判例见其 exclude_rows 注)。消费面:
    # corpus.py _csv_indicator_cells(经 sample_source_ips 的 getattr)
    # 与 scripts/audit_sample_vs_ingest.py regex_face(评审 P1-2,同一
    # 口径);采样比对工具 _new_face 无源对象,走缺省。缺省空 = 存量全
    # 部源采样面逐字零漂移;跳过计数 excluded_rows(跳过必须计数不静
    # 默,#747)。声明式过滤,禁止按源名硬编码。artex_ioc_feed 判例:
    # tier 列 compromised(受害主机段)+ category 列 monitor 不收五类
    # 与 llm-reseller(评审 P1-1 补),采样面同律。
    exclude_rows: ClassVar[dict[str, frozenset[str]]] = {}
    # 热门域处置声明(#1511,设计稿 §2.8;字段名 popular_hosts = §6 第 9
    # 条候选,命名裁决件待人裁):带域名/网址键的源声明「主域名落在热门
    # 域清单(pymispwarninglists Tranco 前 100 万,_popular_hosts)时怎么
    # 处置」——
    #   "reject" = 拒收(联络型源:「某个包联系过这台主机」不是指控;
    #             命中(甲)裸主机 / (丙)厂商子域的行不出任何键,
    #             (乙)租户子域照收;首发 threatdefence #1511 T3)
    #   "tag"    = 只打标(缺省;指控型源,查询期打标 #1511 T4,评分
    #             不动,与 #1490「CDN 照算」同律)——指控型源一行不用写
    #   "off"    = 连标都不打(非指控源,如 smet_nrd)
    # 缺省 "tag" 而非工单原文的布尔缺省 True(#1511 实测:布尔 True 会
    # 让在途 phishdestroy 丢 2.7%、sgitf_ai_agents 丢 36.7% 真指控)。
    # 值合法性在 __init_subclass__ fail-loud;契约测试扫类体声明值
    # (tests/source_infra/test_infra_noise_filter_contract.py 扩表)。
    popular_hosts: str = "tag"
    # 发布者声明(#1059):同一个发布者的几个源,打分时算一个证人。空串 =
    # 用源名(每家自成一家)。值写运营方名(threatfox / urlhaus 写
    # "abuse.ch")或另一个已登记的源名(netapi_domains 写 "netapi")。
    # 消费 = _registry 启动灌装 _logodds.SOURCE_PUBLISHERS(键侧计分去重 +
    # 评估侧同运营方分组);校验在 _registry._apply_publishers。
    publisher: str = ""
    # 键类型声明(#1371,decisions.md D2 / 接口约定 1):带证据索引的源
    # 声明自己出哪几类非 IP 键,消费三处 —— ①状态面 —— Registry.
    # source_info 顶层 key_types 带给 /api/sources(前端子页签按声明出
    # 行);②建库对账 —— _strkeys.stage_keys 遇声明外类型记 WARNING
    # (键照常入库,证据不灭失);③查询面 —— 按类型总开关按声明类型
    # 拦截。取值只许 domain / url / hash,顺序固定 domain → url → hash。
    key_types: ClassVar[tuple[str, ...]] = ()
    # 数据许可声明(#1510 切片 1,design-1510 §6 问题 4 推荐采用,所有者
    # 可改):SPDX 许可标识(CC-BY-4.0 / CC-BY-NC-4.0 / CC-BY-NC-SA-4.0
    # 这类);非标准条款用 SPDX 的 LicenseRef-<自拟短名> 形式(仍是合法
    # SPDX 表达式语法);unknown = 上游未声明**或**仓内暂无许可证据
    # (#1622 起 95/95 全录,None 只剩「尚未登记的新源」这一种;
    # unknown ≠ 清白 —— #1621/#1510 切片 4 导出侧把 unknown 与
    # GPL-3.0 / CC-BY-NC 同判为不可进公开导出;消费端遇 None 响亮报错)。
    # 「能否进公开导出」的推导函数在导出仓切片 4,规则只写一处,不在
    # 引擎里再判一遍。
    data_license: ClassVar[str | None] = None
    # 署名声明(#1510 切片 1):形状与前端 CSV_ATTRIBUTION 条目同形
    # ({name, url},frontend/src/components/csvExport.ts),外加可选
    # text = 条款原文要求的逐字署名串(条款明文给出署名串时必填,
    # 如 mirage_feed / artex_ioc_feed / offensive_agency)与可选
    # license_note = 许可限制句(STIX 导出「我们产的 indicates」关系的
    # external_references.description 用,#1742 后署名单一出处 = 本声明,
    # 导出侧不再有第二份静态表;现役只有 ransomware_live 带)。None = 该源
    # 无署名义务。消费面:#1510 切片 2/4 导出器从注册表读,消掉
    # 第三份署名拷贝;STIX 署名由 _stix_export._source_attribution 读
    # (#1742)。
    attribution: ClassVar[dict[str, str] | None] = None

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        # 声明自洽守卫:没有 IP 行的源必须同时有键库,否则它对查询面、
        # 状态面、验收面全是空集 —— 与其带病登记,类创建处即炸(fail-
        # loud,元数据契约同款)。
        if getattr(cls, "ip_rows", True) is False \
                and not getattr(cls, "has_keys", False):
            raise TypeError(
                f"{cls.__name__}: ip_rows=False (key-only source) requires "
                f"has_keys=True")
        # 键类型声明守卫(#1371):has_keys 与 key_types 必须同有同无,
        # 值合法且有序 —— 声明是前端子页签成员的依据(决定记录 D2),
        # 半态/错序都按带病登记处理,类创建处即炸。顺序校验 = 声明必须
        # 等于它在 domain→url→hash 固定序上的子序列(不是任意排列)。
        kt = tuple(getattr(cls, "key_types", ()))  # #1371 评审 P3:声明值不会是 None,去无依据 or ()
        if getattr(cls, "has_keys", False) and not kt:
            raise TypeError(
                f"{cls.__name__}: has_keys=True requires a non-empty "
                f"key_types declaration (#1371)")
        # 热门域处置声明值合法性(#1511):写错拼法在类创建处炸,
        # 不带病进重建(fail-loud,同 has_keys/key_types 守卫)。
        ph = getattr(cls, "popular_hosts", "tag")
        if ph not in ("reject", "tag", "off"):
            raise TypeError(
                f"{cls.__name__}: popular_hosts must be one of "
                f"'reject'/'tag'/'off', got {ph!r} (#1511)")
        if kt and not getattr(cls, "has_keys", False):
            raise TypeError(
                f"{cls.__name__}: key_types declared but has_keys is "
                f"False (#1371)")
        if kt:
            allowed = ("domain", "url", "hash")
            unknown = [t for t in kt if t not in allowed]
            if unknown:
                raise TypeError(
                    f"{cls.__name__}: unknown key_types value(s) "
                    f"{unknown}; allowed: {allowed}")
            if kt != tuple(t for t in allowed if t in kt):
                raise TypeError(
                    f"{cls.__name__}: key_types {kt} out of fixed order "
                    f"domain -> url -> hash (#1371)")
        # 行排除声明守卫(#1536):形状 = 列名 → 非空字符串集合;空列名 /
        # 空集合是带病声明(采样面永远不命中,声明形同虚设却看着像在
        # 过滤),类创建处即炸(fail-loud,同 key_types / indicator_columns
        # 守卫)。
        d = getattr(cls, "exclude_rows", None) or {}
        # 非 dict(如 list)同样在守卫处炸,不让它漏到 .items() 上抛
        # AttributeError(评审 P2-5)
        if not isinstance(d, dict):
            raise TypeError(
                f"{cls.__name__}: exclude_rows must be a dict of "
                f"column name -> frozenset of strings (#1536)")
        for col, vals in d.items():
            if (not isinstance(col, str) or not col.strip()
                    or not isinstance(vals, frozenset) or not vals
                    or not all(isinstance(v, str) and v for v in vals)):
                raise TypeError(
                    f"{cls.__name__}: exclude_rows must map a non-empty "
                    f"column name to a non-empty frozenset of non-empty "
                    f"strings (#1536)")
        # 指示符列声明守卫(#1528 评审 P2-2,与 key_types 守卫同款):
        # 空元组会让 _csv_indicator_cells 对所有 CSV 返回 None(采样面
        # 静默回退全文抽取,派生网段列重新进考题,不报错不计数);
        # 空串项 / 重复项同理是带病声明,类创建处即炸。
        ic = getattr(cls, "indicator_columns", ())
        if ic != ("ip", "indicator"):   # 缺省值不重复校验(仅显式声明时)
            if not isinstance(ic, tuple) or not ic \
                    or not all(isinstance(c, str) for c in ic):
                raise TypeError(
                    f"{cls.__name__}: indicator_columns must be a "
                    f"non-empty tuple of column names (#1516)")
            stripped = [c.strip() for c in ic]
            if any(not c for c in stripped):
                raise TypeError(
                    f"{cls.__name__}: indicator_columns {ic} has an "
                    f"empty/whitespace-only column name (#1516)")
            if len(set(stripped)) != len(stripped):
                raise TypeError(
                    f"{cls.__name__}: indicator_columns {ic} has "
                    f"duplicate column names (#1516)")

    def __init__(self, data_dir: Path):
        self._data_dir = data_dir
        self._path = data_dir / self.filename
        self._lmdb_base = data_dir / f"{self.filename}.lmdb"
        # scheduler 快照契约名(名保留):ptr 文件;C2 后 needs_convert 的
        # 比较对象是 _lmdb_base 族(ptr mtime + .rev harvest 版本戳,ADR 0009)
        from ._lmdb import ptr_path as _ptr_path
        self._mmdb_path = _ptr_path(self._lmdb_base)
        # reader/disjoint 配对槽(#630,#619 评审 N1):每族一个二元组
        # (reader, disjoint),一次赋值 = 一次完整替换(CPython 单条
        # STORE_ATTR 原子)。写入口只许 _set_reader4/_set_reader6(下
        # 面);旧名字 _reader/_reader6 是只读兼容属性(#645),内存里
        # 不再存在「半对」状态。
        self._pair4: tuple[object, bool] = (None, False)
        # 扁平读槽(#2195 N2):FlatReader 或 None;写点 = _load_body(载
        # 入与重开)、commit_dual_family 的 v4 提交回调(先清后接)、
        # query() 的读失败丢弃与纪元亡/重开分支——与 _pair4 同步刷新
        # (ptr 同纪元才非 None)。
        self._flat4: object | None = None
        self._count: int = 0
        self._covered_ips: int = 0
        self._loaded_at: float = 0.0
        # v6 并行族(spec §3.2):base/ptr/reader/disjoint 全套独立 sidecar
        self._lmdb6_base = data_dir / f"{self.filename}.v6.lmdb"
        self._mmdb6_path = _ptr_path(self._lmdb6_base)
        self._pair6: tuple[object, bool] = (None, False)
        self._count6: int = 0
        self._covered_v6_nets: int = 0
        # SA-F1 部分失败信号(cloud_ranges 模式,A1/Task 3):download() 把
        # 失败子项名记入此列表(空 = 全绿);RefreshScheduler._partial_failure_of
        # 消费(done-但-部分失败 → backoff 封顶重试,spec §2.3)。
        # cloud_ranges 在自己 __init__ 里重复声明同名属性,赋值覆写零冲突。
        self.last_partial_failure: list[str] = []
        # #880:同轮失败家的错误尾摘(家名 → 尾摘,与上面清单同轮覆写;
        # 空字典 = 全绿或该源未接尾摘记录)。消费面见 error_tail 注。
        self.last_partial_errors: dict[str, str] = {}

    # ── reader/disjoint 配对槽(#630)──
    # 为什么是槽:query 原先先读 _reader 再读 _disjoint,load/重试分两次写,
    # 无锁下查询撞上重载会拿到「新 reader + 旧 disjoint」或反向(#619 评审
    # N1,全库唯一并发错误状态);lookup 按 disjoint 决定走不走嵌套前缀
    # 探测,错配一次查询就少查(漏报)或多查(白付探测)。收成一个二元组
    # 槽后,读侧一次解包、写侧一次赋值,「半对」在内存里不存在。
    # 写入口只有 _set_reader4/_set_reader6:load()、_load_v6_side、query()
    # /_query6() 重试路径,以及 rebuild 提交尾经必填回调 on_commit(env,
    # disjoint)(#646)都落在这里。#645 退役 #630 的四个兼容属性:
    # _reader/_reader6 留只读 getter(.close() 与 health() 经它拿句柄,
    # fusion_replay_gate.py 只读),setter 与 _disjoint/_disjoint6 整体
    # 删除——setter 是读-改-写,是代码里唯一还能把一对值分两次写的路。
    # 查询热路径不走属性——直接解包槽。

    def _set_reader4(self, env: object, disjoint: bool) -> None:
        """一次写 v4 槽:产品代码写这对值的唯一入口,不许在别处分两次写。
        调用方 = load()、query() 重试路径、rebuild 提交尾的 on_commit
        回调(#646 接线)与并发测试;v6 同款入口 _set_reader6 的调用方
        = load()(经 _load_v6_side)、_query6() 重试路径与并发测试。
        源码级守卫:tests/source_infra/test_reader_pair.py(写点只收口
        在本名单;_reader/_reader6 只读、_disjoint/_disjoint6 已删,#645)。"""
        self._pair4 = (env, disjoint)

    def _set_reader6(self, env: object, disjoint: bool) -> None:
        """一次写 v6 槽:同 _set_reader4,产品代码写这对值的唯一入口。"""
        self._pair6 = (env, disjoint)

    @property
    def _reader(self):
        """LMDB env (readonly, lock=False);只读属性(#645 退役 setter),
        真身是 _pair4[0]。"""
        return self._pair4[0]

    @property
    def _reader6(self):
        """v6 并行族 reader;只读属性(#645 退役 setter),真身是 _pair6[0]。"""
        return self._pair6[0]

    def drop_staging(self) -> int:
        """定点暂存清扫(#478 返工裁决):两族 base 的 .new.<pid>/.cmp
        暂存各清一遍(_lmdb.drop_staging),只清暂存不动纪元。调用方 =
        子进程重建车道四个失败终态(_tasks._drop_child_staging);不清
        纪元目录,成功/子进程自错退出仍走 load() 里的 cleanup_stale。
        返回删除的目录总数(v4 + v6)。
        """
        from . import _lmdb
        n = _lmdb.drop_staging(self._lmdb_base)
        n = _lmdb.drop_staging(self._lmdb6_base) + n
        if self.has_keys:      # #981 B2:键库暂存同律清扫(同一判定,<base>.<epoch>.new.<pid>)
            from .. import _strkeys
            n += _lmdb.drop_staging(_strkeys.keys_base(self))
        return n

    # ── 非 IP 键库钩子(伞票 #678 切法一,B2,#981)──

    def harvest_keys(self):
        """域名 / 网址 / 文件哈希证据钩子,缺省不产任何行(has_keys=True 的源覆写)。

        契约:yield (规范键, 证据) 二元组——第一个元素是规范键(域名 /
        URL / 哈希的唯一写法,#678 切法一 A 节),第二个是该行证据,与该
        源 IP 行用的 Evidence 同构(to_dict 形状)。规范键为空串 / 含 NUL
        / 超 2048 字符是编程错误,_strkeys.stage_keys 直接抛 ValueError,
        不吞。"""
        return iter(())

    # ── 关系对象钩子(伞票 #678,B1 #1017)──

    # True = 源能对一批本源证据行返回证据指向的 STIX 对象与关系
    # (related_objects 覆写;B2 接查询接口与 STIX 导出)。getattr 鸭子型
    # 消费方(同 has_keys / lmdb_backed),缺省 False = 其余源零变化。
    has_related_objects: bool = False

    def related_objects(self, details) -> list[dict]:
        """关系对象钩子,缺省不产任何项(声明 has_related_objects=True 的源覆写)。

        契约(#1017 任务书 §4.7):输入 = 本源证据行列表(Evidence.to_dict
        形状,带 source / extra);输出 = 每项形如
        {"source": <源名>, "relationship_type": "indicates"|"uses"|
         "derived-from", "direction": "out"|"in",
         "relationship_id": <发布者 relationship 对象 id,恒有>,
         "object": {stix_type, stix_id, name, description, first_seen,
                    aliases, tool_types, external_references 八键恒在}}。
        顺序:先各团伙的 indicates(按 details 首现顺序去重),再逐团伙
        uses(原始文件顺序,团伙内去重),最后逐团伙 derived-from
        (先 out 后 in)。没有 group_stix_id 的行跳过;团伙不在索引里跳过
        不抛;空列表返回 []。"""
        return []

    def stix_objects(self, ids) -> dict[str, dict]:
        """STIX 导出取发布者原始对象的钩子,缺省不给任何对象(声明
        has_related_objects=True 的源覆写;#1017 终审 P2-4)。"""
        return {}

    @property
    def keys_base(self) -> Path:
        """本源非 IP 键库 base(<数据文件名>.strkeys.lmdb)。"""
        from .. import _strkeys
        return _strkeys.keys_base(self)

    def query_key(self, key: str) -> list[dict]:
        """非 IP 键查询:返回形状 = 该源 query(ip) 的返回形状(证据 dict
        列表),Registry.ingest 原样能吃。没有键库的源恒 []。"""
        if not self.has_keys:
            return []
        from .. import _strkeys
        return _strkeys.read_rows(self.keys_base, key)

    @property
    def download_host(self) -> str | None:
        """Hostname of the primary remote URL (None when url is unset/local)."""
        return urlparse(self.url).hostname or None if getattr(self, "url", "") else None

    # ── shared lifecycle(两家族逐字同款,#248 收编)──

    def member_networks(self) -> Iterator[str]:
        """依次给出本源这次会入库的成员网段字符串(design-1506 §5.1 路 A,
        #1670):IP 采样面与重建共用这一份「谁是成员」的事实。缺省空——
        A 家族(Source/harvest)在 T3(#1671)接线、自写 rebuild 的 13 源
        在 T4(#1672)逐个抽;本票(#1670, T2)只落行路径与 CSV 行路径
        (见子类覆写),不切任何调用方,行为零变化。语义契约(review-1708
        P2-8):产出可含重复(行/CSV 逐行产出,消费方自行去重,与 T3
        `Source.member_networks()` 的按 acc 键去重不同);原始件缺失时抛
        OSError(open() 直接抛,而 rebuild 对缺文件返回 0)——T5 采样
        接线前先知。"""
        yield from ()

    def load(self) -> int:
        """纯 mmap:加载现有 LMDB env(若有),永不重建。读 sidecar。
        #2116:键库源在加载前先放掉本源非现役纪元的键库句柄
        (release_stale_key_envs)——重建提交新纪元后旧纪元目录被删,
        挂在 _KEY_ENVS 里的旧句柄名下 lock.mdb 的 inode 会被新目录复用,
        不放手就撞 py-lmdb 同进程禁双开。pop-only:在途读者持局部强引
        用,不受影响。异常面:曾加载过(was_loaded)才记 reload_error /
        reload_failed_at(后者只记第一次),并把原始异常原样抛出;从未
        加载成功的启动期失败不碰这两个状态(归 load_db 的 load_error)。
        成功路径(含 epoch None 早退)双清——上一轮失败、本轮恢复时
        状态不许残留。"""
        was_loaded = (self._reader is not None
                      or getattr(self, "_reader6", None) is not None)
        try:
            n = self._load_body()
        except Exception as e:
            if was_loaded:
                self.reload_error = f"{type(e).__name__}: {e}"
                if self.reload_failed_at is None:
                    self.reload_failed_at = time.time()
            raise
        else:
            self.reload_error = None
            self.reload_failed_at = None
            return n

    def _load_body(self) -> int:
        """load() 的函数体(#2116 开头加清扫)。"""
        if self.has_keys:
            from .. import _strkeys
            _strkeys.release_stale_key_envs(_strkeys.keys_base(self))
        from ._lmdb import (
            read_ptr, open_env_read, cleanup_stale, count_path, cov_path,
            read_disjoint_flag)
        cleanup_stale(self._lmdb_base)
        epoch = read_ptr(self._lmdb_base)
        if epoch is None:
            self._flat4 = None                 # 扁平件随主库同态(#2195 N2)
            self._set_reader4(None, False)
            self._load_v6_side()                  # v6 状态照常解析(v4 缺 ≠ v6 缺)
            return 0
        # 副作用顺序照旧(#630):先读 disjoint sidecar,后开 env,两个值
        # 都算好再一次写槽——写入瞬间查询看到的永远是完整一对。
        disjoint = read_disjoint_flag(self._lmdb_base, epoch)
        env = open_env_read(
            self._lmdb_base.parent / f"{self._lmdb_base.name}.{epoch}")
        # 评审 P0-2(#2195 N2):写槽前先清扁平槽——build 派生与 LMDB
        # 提交之间隔着下一次 load(),这段窗口里旧扁平件答旧纪元;置 None
        # 后接上,避免「新 LMDB 纪元配旧扁平件」。
        self._flat4 = None
        self._set_reader4(env, disjoint)
        # 扁平读槽(#2195 N2):ptr 同纪元才拿 FlatReader,否则 None。
        # open_reader 不抛 OSError/ValueError/KeyError(缺件/坏件/缺行记
        # warning 返 None)。
        self._flat4 = (_flatarray.open_reader(self._lmdb_base,
                                              source_name=self.name)
                       if "v4" in self.flat_array else None)
        if self._flat4 is not None:
            logger.info("flat reader active source=%s family=v4 epoch=%d",
                        self.name, epoch)
        cp, vp = count_path(self._lmdb_base), cov_path(self._lmdb_base)
        self._count = int(cp.read_text().strip()) if cp.exists() else 0
        # cov 只读,缺失则 0,不触发 harvest(rebuild 负责)
        self._covered_ips = int(vp.read_text().strip()) if vp.exists() else 0
        self._load_v6_side()
        self._loaded_at = time.time()
        return self._count

    def _load_v6_side(self) -> None:
        """v6 族 sidecar 解析(additive):早退/正常两条 v4 路径共用;旧数据
        目录(无 v6 sidecar)静默零态。收敛至 _lmdb.load_v6_side_state
        单源点(#243;Source 侧原逐字拷贝随 #248 底座收编一并消除)。"""
        # #630:四元组先解到局部变量,(reader6, disjoint6) 一次写槽。
        # 不许保留对兼容属性的四目标解包——那会变成四次读-改-写 setter,
        # 第 1 次到第 2 次之间就是「新 reader6 + 旧 disjoint6」,窗口原地留下。
        # #645 起兼容 setter 已删,分步写只剩直接写槽一条路,由
        # tests/source_infra/test_reader_pair.py 的槽守卫拦。
        reader6, disjoint6, count6, covered6 = (
            load_v6_side_state(self._lmdb6_base))
        self._count6 = count6
        self._covered_v6_nets = covered6
        self._set_reader6(reader6, disjoint6)

    def _shape_result(self, raw: Any, *, ip_version: int) -> Any:
        """整形钩子(#630):lookup 的原始返回 → 对外值,query/_query6 在
        lookup(含重试)之后各调一次。基类缺省 = 「None 转 {},其它原样」
        (原 query 尾行逐字上收)。证据源的 query 必须返回原始 list——
        基类不替它们过 representative_record(_registry 在 ingest 里自己
        取代表记录;_lmdb 模块的契约说明),需要整形的源覆写本钩子
        (cn_isp / ipinfo_lite)。"""
        return raw if raw is not None else {}

    def _reopen_after_fault(self, base: Path) -> tuple[Any, bool, Any]:
        """#644 返工:query/_query6 的重试循环抽成同构一份(原 v4/v6 两段
        逐字同构,只差 base)。只读不写槽——写槽与兜底归调用方(各族
        _set_readerN 一次写,test_reader_pair.py 的 AST 写点守卫)。
        循环(#644 竞态防线,上限 2):lookup 炸后「读 ptr → 按纪元
        open_env_read → 核对 ptr」,两种落空都按「重读 ptr、按新纪元重开」:
        - open 落空:ptr 与 open 之间旧纪元目录被删——rebuild_lmdb 提交
          尾部的 best-effort prune 与 load() 开头的 cleanup_stale(删一切
          非现役纪元目录)都会制造这条缝;
        - 开完核对 ptr 已变(开到死纪元):open_env_read 的进程内缓存
          句柄在 Unix 上仍有效,不核会答陈旧记录。
        返回 (new_env, new_flag, epoch):new_env 非 None = 核对过
        ptr==epoch 的活纪元 env;new_env=None 时 epoch 是循环里最后一次
        ptr 读数,调用方据此分流——epoch is None = 纪元真没了(走「纪元
        消失」兜底),epoch 非 None = 纪元还在、只是打不开/没追上(照
        修前把原异常炸出,#644 评审 M2:静默清槽会粘滞到下次 load())。
        第三元就是为这条分流免一次额外的 ptr 读。
        """
        epoch = read_ptr(base)
        new_env: object | None = None
        new_flag = False
        for _ in range(2):
            new_env = None            # 每轮防御复位,不靠上一轮出口的复位
            if epoch is None:
                break
            try:
                new_env = open_env_read(
                    base.parent / f"{base.name}.{epoch}")
            except (lmdb.Error, OSError):
                epoch = read_ptr(base)   # 目录被 prune:换纪元再试
                continue
            if read_ptr(base) == epoch:
                new_flag = read_disjoint_flag(base, epoch)
                break
            # 开到死纪元:丢引用即释放,不显式 close——open_env_read 返回
            # 进程内按路径共享的同一对象(_lmdb._OPEN_ENVS 弱值表),此刻
            # 可能正是槽里现役 reader、或别的线程在途 lookup 正握着的 env;
            # 仓内约定「旧 env 不显式 close」(_lmdb.py:667,查询线程握着
            # 旧 env 时显式 close 是文档化的段错误/异常路径),refcount 会
            # 在末个持有者用完后回收(#644 评审 M1)。唯一例外 = 进程退出
            # 前的整表关闭口 _lmdb.close_read_envs(#909,lifespan shutdown
            # 调;前提在途查询已排空,见其 docstring)。
            new_env = None
            epoch = read_ptr(base)
        return new_env, new_flag, epoch

    def query(self, ip: str) -> Any:
        if ":" in ip:                      # v6 查询走并行族 reader(spec §3.2)
            return self._query6(ip)
        # #630:开头解包槽一次,判空与 lookup 用同一对局部变量。
        r, d = self._pair4
        if r is None:
            return {}
        ip_int = ip_to_int(ip)
        # 扁平读(#2195 N2,纯优化件):槽非 None = ptr 同纪元,查扁平。
        # 命中/未命中(含 miss→{})直接走 _shape_result 返回,输出与
        # LMDB 路逐字节同源(build 存的就是 _read_hit 的结果);扁平件
        # 读不动(OSError/ValueError/struct.error)记 warning、清槽退
        # LMDB 路——清槽 = 只告警一次,后续查询直接走 LMDB,不再每次
        # 踩同一个坏件(评审 P0-2/P2-2;mmap.error 本就是 OSError 别名)。
        flat = self._flat4
        if flat is not None:
            try:
                result = flat.lookup(ip_int)
            except (OSError, ValueError, struct.error):
                self._flat4 = None
                logger.warning("flat read failed for %s, falling back to "
                               "LMDB", self.name, exc_info=True)
            else:
                return self._shape_result(result, ip_version=4)
        try:
            result = lookup(r, ip_int, disjoint=d,
                            derivable_fields=self.derivable_fields)
        except (lmdb.Error, OSError):
            # 撞上刚 close 的旧 env:读 ptr 重开重试(与 MMDB 时代同模式)。
            # #644 竞态防线:循环与核对见 _reopen_after_fault(rebuild 提交
            # 尾部 prune 与 load() 开头 cleanup_stale 都会在「读 ptr →
            # open」之间删掉旧纪元目录)。交错证据:
            # tests/source_infra/test_retry_pruned_epoch.py。
            new_env, new_flag, epoch = self._reopen_after_fault(
                self._lmdb_base)
            if new_env is None:
                if epoch is not None:
                    # ptr 还在 = 纪元没消失、只是打不开/没追上(句柄耗尽、
                    # 库损坏等):照修前把触发重试的原异常炸出(#644 评审
                    # M2)——静默清槽会让该源此后对所有地址答空、粘滞到
                    # 下次 load(),collect() 连 warning 都不记。裸 raise
                    # 仍在 except 块内,重抛的是上面 lookup 的那个异常。
                    raise
                # 纪元真没了(ptr 消失):与修前「epoch is None」分支逐位
                # 相同(_reader=None、_disjoint 不动)——写 (None, 槽里
                # 现在的 flag),一次写槽。
                _, cur_d = self._pair4
                self._flat4 = None            # 扁平件随纪元同亡(#2195 N2)
                self._set_reader4(None, cur_d)
                return {}
            self._flat4 = None                # 评审 P0-2:重开先清扁平槽
            self._set_reader4(new_env, new_flag)
            # 扁平槽随重开同刷(#2195 N2):新纪元若已派生扁平件则接上。
            self._flat4 = (_flatarray.open_reader(self._lmdb_base,
                                                  source_name=self.name)
                           if "v4" in self.flat_array else None)
            result = lookup(new_env, ip_int, disjoint=new_flag,
                            derivable_fields=self.derivable_fields)
        return self._shape_result(result, ip_version=4)

    def _query6(self, ip: str) -> Any:
        """v6 版 query():与 v4 同构(ptr 重开重试),独立族状态。
        无 v6 env(源无 v6 数据/旧目录)安静返回 {}——与该源不存在同体验。"""
        r, d = self._pair6
        if r is None:
            return {}
        ip_int = ip_to_int6(ip)
        try:
            result = lookup(r, ip_int, disjoint=d, ip_version=6,
                            derivable_fields=self.derivable_fields)
        except (lmdb.Error, OSError):
            # 撞上刚 close 的旧 env:读 ptr 重开重试(与 v4 同模式;循环、
            # 核对与兜底分流见 _reopen_after_fault 与 query() 注释)。
            new_env, new_flag, epoch = self._reopen_after_fault(
                self._lmdb6_base)
            if new_env is None:
                if epoch is not None:
                    # ptr 还在:照修前炸出,不清槽(#644 评审 M2,同 v4)。
                    raise
                # 纪元真没了(ptr 消失):与修前「epoch is None」分支逐位
                # 相同(_reader6=None、_disjoint6 不动)。
                _, cur_d = self._pair6
                self._set_reader6(None, cur_d)
                return {}
            self._set_reader6(new_env, new_flag)
            result = lookup(new_env, ip_int, disjoint=new_flag, ip_version=6,
                            derivable_fields=self.derivable_fields)
        return self._shape_result(result, ip_version=6)

    def _data_files(self) -> list[Path]:
        """数据文件清单——新鲜度(health() 与 /api/sources content_age_h)
        的输入集合(#465 卡16)。缺省 = 单文件 _path(#248 底座语义);
        目录型源覆写返回子文件清单,两条消费面同走本钩子,保证
        content_age_h 与 health() 真正同源(旧 registry 直接 stat _path,
        对目录型源取到目录自身 mtime,注释却声称同源)。"""
        return [self._path]

    def health(self) -> SourceHealth:
        # convention 4:staleness 跟 DATA FILE 的 mtime,不跟内存 _loaded_at
        # (load_db 前为 0,跟内存值会逼每次重启都重下载)。#465 卡16:
        # 算法本体收 _freshness.freshness 单源点(准则全文见其模块
        # docstring);单文件源输入集不变([_path]),逐字段行为不变
        # (工单验收:改前改后逐源逐字段相同)。
        # #1169:声明刷新周期的源过期线抬到 2×周期(漏掉一整轮才算
        # 过期);没声明的源传 0 = 旧口径不变
        rp = getattr(self, "refresh_period_h", None)
        last_updated, is_stale = _freshness.freshness(
            self._data_files(), stale_days=self.stale_days,
            min_window_s=2 * rp * 3600 if rp is not None else 0)
        return SourceHealth(
            name=self.name, loaded=self._reader is not None,
            record_count=self._count, last_updated=last_updated, is_stale=is_stale,
            covered_ips=self._covered_ips,
            covered_v6_nets=self._covered_v6_nets)

    # ── HTTP helper for subclasses(原 Source._http_get,staticmethod 保留,
    # patch 锚 Source._http_get 经继承仍命中)──
    @staticmethod
    def _http_get(url: str, *, headers: dict | None = None,
                  timeout: int = 120, retries: int = 3,
                  token: CancelToken | None = None) -> bytes:
        """GET with the shared retry/backoff (#497,原 #248 独立循环)。

        相对旧实现的三条行为变化(均已记 CHANGELOG):
        ①每次将重试记一条 warning(旧版完全静默——生产上一个源慢
          6 秒失败无痕迹,事实包 §1a);
        ②4xx 不再重试:HTTPError 只有 ≥500 或 408/429 才再试
          (_sources._retry.is_retryable,与 #491 默认下载同一套判据;
          旧版 403 也连试满 3 次);
        ③退避期间可被 token 取消(旧版签名无 token,退避睡满)。
        不变:次数(retries,默认 3)、退避 2s/4s、warn_if_redirected
        绊线、最后一次失败原样 re-raise。
        """
        h = {"User-Agent": DEFAULT_USER_AGENT}   # #679:对外身份单源点
        if headers:
            h.update(headers)

        def _one() -> bytes:
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                warn_if_redirected(url, resp)
                return resp.read()

        # 日志 what 用 redact_url(query 整体打码):retrying 行进 docker
        # 日志,与 warn_if_redirected 同一脱敏契约(2026-10-08 C 批)。
        return with_retries(
            _one, what=redact_url(url), retries=retries,
            token=token, log=logger)


class IpListSource(SourceBase):
    """Base for IP/CIDR list sources (tor_exits, x4bnet_vpn, firehol, spamhaus, blocklist_de).

    Subclasses must define: name, url, filename, fields.
    Optionally override: parse_raw(), get_insert_data(), stale_days, reliability, authoritative_for.

    生命周期(__init__/load/query/health/_http_get 等)继承自 SourceBase
    (源底座,#248);本类只保留 B 家族取数钩子与 download 落盘契约。
    """

    # url 非空护栏的显式豁免(#253,ADR 0014 护栏弱化声明的还原动作):
    # True = url 有意为空串/None(多端点/分片取数走定制 download(),真
    # URL 在模块常量,如 firehol 的 _BASE_URL、blocklist_de 的 _BASE_URL);
    # 消费方 _validate.metadata_problems 按 IpListSource 家族门控——B 家族
    # 漏定义 url 且未豁免 = registry 发现期启动即拒(空 url 走本类默认
    # download() 必坏)。2026-10-31 普查+2026-11-22 三源批:现役豁免源
    # firehol/blocklist_de/echelon。
    url_exempt: bool = False

    # ── Overridable hooks ──

    def parse_raw(self, raw: bytes) -> list[str]:
        """Parse downloaded bytes → list of IP/CIDR strings.

        Default: strip lines, skip comments and empty lines. Pure
        comment lines (nothing left after stripping inline ``;`` / ``#``)
        are dropped too (#1951): they were previously kept as entries
        and then whole-file-rejected by the download guard, while the
        rebuild read loop has always skipped them.
        Override for custom formats (e.g. tor_exits regex extraction).
        """
        return [
            line.strip()
            for line in raw.decode(errors="ignore").splitlines()
            if not _pure_comment_line(line)
        ]

    def get_insert_data(self) -> dict:
        """Evidence-shaped value stored per CIDR. Constructs via Evidence so the
        dict is the canonical contract form (routes losslessly at query time)."""
        from .._evidence import Evidence
        if getattr(self, "classification_type", None):
            return Evidence(
                classification_type=self.classification_type,
                verdict=getattr(self, "verdict", "malicious"),
                reliability=getattr(self, "reliability", 0.5),
            ).to_dict()
        return {self.fields[0]: True}   # legacy non-threat list shape

    # ── Standard lifecycle ──

    def member_networks(self) -> Iterator[str]:
        """行路径成员网段生成器(#1670, design-1506 §5.2):原 rebuild 读
        循环逐字抽出(剥注释 → ip_network → 噪声闸),rebuild 消费它再
        提交。噪声闸记账(gate.flush)挂在生成器 finally——消费方提前
        止住也不丢排除留痕(证据永不灭失,AGENTS 哲学 1)。行为口径:
        成功路径(完整耗尽)与旧 rebuild 读循环零变化;失败/提前止住
        路径比旧代码多一次排除留痕(flush 提前到 finally)。

        分工(#1951,对照表 facts-1951 §2):本读循环只回答「这一行
        收不收」(错了丢一行);下载期守卫 _list_line_is_ip 只回答
        「这份响应是不是错误页」(错了整份不落盘)。纯注释行(# 或
        ;)两边都跳。行内注释 `ip ; x` / `ip # x`:本循环剥注释收
        前半;spamhaus R2 只收 `;` 前半不剥 `#`,blocklist_de /
        firehol / echelon R3 不剥任何行内注释(带注释行 = 死行,宁
        少算不是误收)。BOM 行本循环只丢第一行,守卫整份拒——粒度
        差修前即存在,逐行对拍量不到,#1951 注释写明。"""
        import ipaddress as _ipa
        gate = InfraNoiseGate(self.name, self.infra_noise_filter)
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    for sep in (";", "#"):
                        if sep in line:
                            line = line.split(sep, 1)[0].strip()
                    if not line:
                        continue
                    try:
                        net = _ipa.ip_network(line, strict=False)
                    except (ValueError, _ipa.AddressValueError,
                            _ipa.NetmaskValueError):
                        continue
                    # 载入期 infra 噪声排除(数据文件零改写,仅挡投影;issue #183;
                    # 过滤+记账收共享 #291)
                    if gate.blocks(net):
                        continue
                    yield str(net)
        finally:
            gate.flush()

    def _guard_token(self, entry: str) -> str:
        """下载期守卫取词(#1931):缺省 = 数据文件里的一行就是读循环
        拿去解析的词;格式化源(tor_exits 的「ip,ts」行)覆写换算成
        读循环解析的网段串。守卫只查这个词,不改 parse_raw 产出(落盘
        字节不变)。"""
        return entry

    def _guard_entries(self, entries) -> None:
        """下载期守卫的入口(#1931,review-1944 P0-1):缺省 = 每一项经
        _guard_token 取词后过 _reject_non_ip_tokens,词必须全部是
        IP/网段。覆写分两类(review-1957 P3-4 口径):entry 本身不是
        一个 IP 词的源才覆写——声明带键名单的 entry 是域名 / URL /
        哈希原词,覆写为不查;CsvSource 的 entry 是整份文件文本,缺省
        覆写为 #1954 抽样行级校验(声明式 csv 编译分支再覆写回不查,
        它的 parse_raw 已整份走查)。都不是开关:没有声明键、环境
        变量或运行期参数能改它。错误页谁拦:声明式 csv 有行级校验 /
        表头核对 / 零行门槛(#1925、#1859),声明带键名单有零键拒
        落盘,手写 CsvSource 子类由 #1954 抽样在下载期拦。"""
        _reject_non_ip_tokens(
            self.name, [self._guard_token(e) for e in entries])

    def download(self, token=None) -> None:
        """Fetch the raw list to a scratch path, parse, then install entries.

        Token-aware: pass a CancelToken to allow cooperative cancellation
        between chunk reads. Subclasses may override for bespoke fetch logic.

        Failure contract (A1/Task 3 except-unlink restructure): the raw lands
        on ``<path>.dl`` scratch and ``self._path`` is only touched after
        parse succeeds — any failure (network, empty body, zero entries)
        leaves the previous entries file byte-identical; only the scratch is
        cleaned, never the old evidence (旧实现 except 分支 unlink 会把刚
        顶掉旧文件的好证据一并删光). Empty/no-entries RuntimeError
        signals are preserved.

        #497 第二张:传输步(download_file)包 ``with_retries``(全部
        IpListSource 子类共用;判据/次数 3/退避 2s/4s/取消语义全用共
        享件,不另写)——原先
        网络类失败一次即抛,整个任务进失败退避。空体/零条目两个
        RuntimeError 在重试层之外,不重试(内容判断不是传输失败)。
        """
        from ._download import download_file, atomic_write_bytes, redact_url
        self._data_dir.mkdir(parents=True, exist_ok=True)
        logger.info(f"Downloading {self.name}...")
        scratch = self._path.with_name(self._path.name + ".dl")
        try:
            # #497:只包传输这一步;重试日志 what 用源名(不带完整地址,
            # 与 _http_get 的脱敏契约对齐——这里连 URL 都不进日志)。
            with_retries(
                lambda: download_file(
                    self.url, scratch, token=token,
                    headers={"User-Agent": DEFAULT_USER_AGENT}),
                what=self.name, token=token, log=logger)
            raw = scratch.read_bytes()
            if not raw.strip():
                raise RuntimeError(f"Empty response from {redact_url(self.url)}")
            entries = self.parse_raw(raw)
            # #1951 回修(review-1955 P1-1):零条目判 = 「没有一个非
            # 纯注释条目」。修前只数条目个数:声明式 ip_list 与 nordvpn
            # 的取词器把 ``; header`` 这类纯注释行当条目(entries 非空),
            # 守卫又跳过纯注释词,零数据响应会落盘顶掉好文件。一处改盖
            # 住全部走基类 download 的路径;共用尺 _reject_non_ip_tokens
            # 不动(坏词判归守卫,零数据判归 download)。纯注释判按行
            # (review-1957 合并期修正):CsvSource 的 entry 是整份文件
            # 文本,只要文本里任何一处有 ``#``/``;`` 就会在首个注释符
            # 处被截成「纯注释」,带真数据行的 CSV 会被误判零条目——
            # 所以按 splitlines 逐行判,行状条目(单行 = 一行)结果不变。
            if not any(
                any(not _pure_comment_line(line) for line in e.splitlines())
                for e in entries):
                raise RuntimeError(f"No entries parsed from {self.name} response")
            # #1931 下载期守卫(#1925 同一把尺,零阈值):取出的词必须
            # 全部是 IP 或网段,否则整份不落盘、旧文件一字不动、这份
            # 下载算失败。与空体/零条目同一层:内容判断不重试,在
            # with_retries 之外;抛错在 atomic_write_bytes 之前,旧文件
            # 由失败契约保住。无开关(声明键/环境变量都不设)。entry
            # 不是 IP 词的源经 _guard_entries 覆写分类:声明带键名单
            # 声明不查(review-1944 P0-1);CsvSource 缺省走 #1954 抽样
            # 行级校验(声明式 csv 编译分支覆写回不查,已整份走查)。
            self._guard_entries(entries)
        finally:
            scratch.unlink(missing_ok=True)
        atomic_write_bytes(
            self._path, ("\n".join(entries) + "\n").encode("utf-8"))
        logger.info(f"Downloaded {self.name} ({len(entries)} entries)")

    def rebuild(self, progress=None) -> int:
        """重建 LMDB(唯一入口,经 manager 队列调用)。新 epoch + ptr swap。"""
        from ._lmdb import commit_dual_family
        if not self._path.exists():
            return 0
        # #684:本基类先把整份文件逐行读进 records 再调提交,#675 同款
        # 读窗口缺口——签名一取若留在 rebuild_lmdb 入口就发生在读完之后,
        # 读途中被换看不见。读循环之前预取签名经 raw_sig0 传下去。
        raw_sig0 = raw_signature(self._path, self._data_files)
        insert_data = self.get_insert_data()
        records = []
        covered = []
        # #1670:读循环收进 member_networks()(design-1506 §5.2),重建与
        # 采样共用同一份「谁是成员」事实;本方法只剩证据装配与提交。
        for net_str in self.member_networks():
            # 每条记录独立浅拷贝:共享同一 dict 会让任一记录的 extra
            # 变更泄漏给同源全部记录(历史动因:build 期写入钩子按记录
            # 挂 extra 键,该机制 2026-10-07 裁决 #5 删除;拷贝保留为
            # 防御)。注意是浅拷贝:get_insert_data 覆写方不得返回嵌套
            # extra 已填充且共享的 dict——浅拷贝只隔离外层 dict,嵌套
            # extra 仍被共享。
            records.append((net_str, [dict(insert_data)]))
            covered.append(net_str)   # .cov 含重复行 = 原口径,逐字保持
        cov4, cov6 = covered_counts(covered)
        return commit_dual_family(
            self, records, cov4=cov4, cov6=cov6, progress=progress,
            raw_sig0=raw_sig0)   # #684:读前预取签名透传


class CsvSource(IpListSource):
    """Base for CSV-format sources (proxyscrape, ip2proxy, threatfox).

    Subclasses must implement: parse_row(row: list[str]) -> dict | None.
    Optionally override: skip_lines, delimiter.
    """

    skip_lines: int = 0
    delimiter: str = ","

    def parse_raw(self, raw: bytes) -> list[str]:
        """CSV sources store raw bytes (not parsed here)."""
        return [raw.decode(errors="ignore")]

    def _guard_entries(self, entries) -> None:
        """#1954 下载期抽样行级校验(review-1944-r2 N-2):修前本槽
        是 no-op,200-OK 错误页会顶掉数据文件,LMDB 由重建期零记录
        守卫保住,之后每轮重建都失败。缺省 = 整份文本取前 1000 行 →
        过 skip_lines → 逐行 parse_row,数「IP 可解析」的行:判定与
        _member_rows 同口径(_ip/_cidr 过 ipaddress)。数的是可解析行,
        不是「parse_row 非 None」——turris_greylist 的列头会被
        parse_row 收下、靠 _member_rows 才丢(facts-1954 §0-5);
        parse_row 抛异常按未解析计,不透出。可解析行 < 1(N=1,真
        文件前 1000 行好行密度 99.9%–100%,千倍余量,facts-1954 §4)
        → RuntimeError,旧数据文件由基类 download 失败契约保住。
        只读抽样:不整份逐行物化,尾部整块拷一次,内存约等于文件
        大小(split 带 maxsplit,前 K 行之外不展开);成功路径落盘
        字节不变。抽样而非整份:守卫只回答「是不是错误页」,整份
        行级判定是读循环的活(与 #1951 的守卫/读循环分工一致)。
        声明式 csv 在 _declarations 编译分支显式覆写回不查(它的
        parse_raw 已整份走查:表头核对 + 零行门槛),不在这里重复
        校验。缺省校验,不是开关:无声明键、无环境变量、无运行期
        参数。"""
        if not entries:
            return
        k = 1000
        import csv as _csv
        import ipaddress as _ipa
        # split 带 maxsplit:只物化前 K 个切点,尾部大块不逐行展开。
        lines = entries[0].split("\n", self.skip_lines + k)
        sample = lines[self.skip_lines:self.skip_lines + k]
        for row in _csv.reader(sample, delimiter=self.delimiter):
            if not row:
                continue
            try:
                rec = self.parse_row(row)
            except Exception:       # noqa: BLE001 — 坏行按未解析计,不炸守卫
                continue
            if rec is None:
                continue
            ip_str = rec.get("_ip", row[0].strip())
            cidr_str = rec.get("_cidr")
            try:
                if cidr_str:
                    _ipa.ip_network(cidr_str, strict=False)
                elif "/" in ip_str:
                    _ipa.ip_network(ip_str, strict=False)
                else:
                    _ipa.ip_address(ip_str)
            except (ValueError, _ipa.AddressValueError,
                    _ipa.NetmaskValueError):
                continue
            return   # 有一行可解析即放行(N=1)
        raise RuntimeError(
            f"{self.name}: 0 of first {min(k, len(sample))} rows parse as IP/CIDR; "
            f"likely an error page, existing data file kept")

    def parse_row(self, row: list[str]) -> dict | None:
        """Parse one CSV row → {field: value} dict. Return None to skip."""
        raise NotImplementedError("CsvSource subclasses must implement parse_row()")

    def member_networks(self) -> Iterator[str]:
        """CSV 行路径成员网段生成器(#1670, design-1506 §5.2):过
        parse_row、补 /32(原 rebuild 读循环逐字抽出)、过噪声闸。底是
        _member_rows() 行级流(网段串, 证据 dict)——rebuild 需要证据做
        全证据去重(field-loss fix #6),采样面(T5)只要网段串;网段串
        由本方法投影,读循环只存在一份。行为口径同 IpListSource:
        成功路径零变化,失败/提前止住路径多一次排除留痕(finally flush)。"""
        from contextlib import closing
        # closing:外层 member_networks 被 close 时显式关掉内层
        # _member_rows(),不靠帧释放(review-1708 P2)。
        with closing(self._member_rows()) as rows:
            for net_str, _parsed in rows:
                yield net_str

    def _member_rows(self) -> Iterator[tuple[str, dict]]:
        """行级成员流:member_networks 的共同底(见上注,#1670)。"""
        import csv as _csv
        import ipaddress as _ipa
        gate = InfraNoiseGate(self.name, self.infra_noise_filter)
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                for _ in range(self.skip_lines):
                    next(f, None)
                reader = _csv.reader(f, delimiter=self.delimiter)
                for row in reader:
                    if not row:
                        continue
                    parsed = self.parse_row(row)
                    if parsed is None:
                        continue
                    ip_str = parsed.pop("_ip", row[0].strip())
                    cidr_str = parsed.pop("_cidr", None)
                    try:
                        if cidr_str:
                            net = _ipa.ip_network(cidr_str, strict=False)
                        elif "/" in ip_str:
                            net = _ipa.ip_network(ip_str, strict=False)
                        else:
                            _ipa.ip_address(ip_str)
                            net = _ipa.ip_network(
                                f"{ip_str}/{'128' if ':' in ip_str else '32'}",
                                strict=False)
                    except (ValueError, _ipa.AddressValueError,
                            _ipa.NetmaskValueError):
                        continue
                    # 载入期 infra 噪声排除(数据文件零改写,仅挡投影;issue #183;
                    # 过滤+记账收共享 #291)
                    if gate.blocks(net):
                        continue
                    yield str(net), parsed
        finally:
            gate.flush()

    def rebuild(self, progress=None) -> int:
        """重建 LMDB(唯一入口,经 manager 队列调用)。新 epoch + ptr swap。"""
        from ._lmdb import commit_dual_family
        if not self._path.exists():
            return 0
        # #684:先整读进 acc 再提交(同 IpListSource,读前预取签名)。
        raw_sig0 = raw_signature(self._path, self._data_files)
        # cidr_str -> list[evidence dict], deduped by full-evidence equality
        acc: dict[str, list[dict]] = {}
        # #1670:读循环收进 _member_rows()(经 member_networks 同一底,
        # design-1506 §5.2);本方法只剩全证据去重与提交。
        for key, parsed in self._member_rows():
            bucket = acc.setdefault(key, [])
            # Dedup on the FULL evidence (not just 4-tuple): two rows
            # with same classification/verdict/malware but different
            # native_categories/confidence/first_seen/comment are distinct
            # evidence and must both survive (field-loss fix #6).
            if any(parsed == o for o in bucket):
                continue
            bucket.append(parsed)
        cov4, cov6 = covered_counts(acc)
        # DQ-2:.count 语义 = LMDB 主库键数(rebuild_lmdb commit 时从 env
        # 回写);旧「count=证据数」覆写已删——同 CIDR 多证据并单键,计数
        # 不再随证据数虚增,record_count 恒等于 env 键数。
        return commit_dual_family(
            self, acc.items(), cov4=cov4, cov6=cov6, progress=progress,
            raw_sig0=raw_sig0)   # #684:读前预取签名透传
