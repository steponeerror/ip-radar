"""RIR 注册库 abuse contact(类 3 所有权与联系;2026-10-18 重扫批第 1 名,
docs/research/2026-10-18-rdns-abuse-contact-rescan.md)。

RIPE NCC / AFRINIC 注册库全量 dump(RPSL 文本 gz,夜更免费免登录):
    ripe    https://ftp.ripe.net/ripe/dbase/ripe.db.gz       377MB(2026-12-05
            实测 377,330,027B;重扫档 352MB 系 10-18 旧值),22:19 UTC
    afrinic https://ftp.afrinic.net/pub/dbase/afrinic.db.gz  10.5MB,00:05 UTC
字段链(一遍流式解压,#902 合一原两遍):inetnum/inet6num(网段→CIDR 键:v4 范围形 +
v6 前缀形 RFC 4012)→ abuse-c →
role → abuse-mailbox(邮箱本体);country 弃(caida_asorg 判例:注册属性
≠ IP 属性)。
License:注册局 whois 数据使用姿态见 ADR 0026(所有者 2026-12-06 裁:以项目
功能为主,条款事实记录在案;旧「署名义务」在现行条款里无出处)。
非扩展边界:APNIC 公开镜像的 abuse-mailbox 全量打码(2026-12-06 实测
role.gz 18,692 条、irt.gz 34,916 条无一真邮箱,并入即往单证人权威槽灌
假值,C7 撤回)、ARIN 正牌 Bulk Whois 禁再分发且匿名 networks.csv 无
联系人、LACNIC 404——
两 dump 已覆盖约全球 v4 四成;同机构不同数据集于 rir_delegated(delegated
分配台账),不并入:后者 fields=() 零投票纪律与单证人语义不同,混库即
回声。纯信息位:verdict="" 弃权(R17A-1 同款,永不进观测/指控)。
占位 role 实测存在("Placeholder Role Object",重扫报告 quality 扣 1)
→ reliability 0.85 而非官方发布档。
org_name 扩展(rir-abuse-org,2026-10-18):同 dump 增收 inetnum org:
→ organisation.org-name(Evidence.org_name 槽)+ descr(extra 无损随
行,不设槽)。边界:organisation 对象仅存在于全量 dump——NRTM 镜像/
增量文件剥除之,勿换 feed;org: 悬空引用只丢 org_name 不丢行(宁少算),
键空间准入仍由 abuse-c 解析驱动(descr/org 不独立产键)。
登记属性增收(abuse-context 批,2026-10-18,词汇表 CONTEXT.md「登记
声明/登记新鲜度/下挂行」):notify/created/last-modified/mnt-by 自
inetnum、contact_name 自 role 对象名,均入 extra 乘客(投诉工作流用
料);融合层 abuse_contact 下挂行白名单透传 contact_name/notify/
created/last_modified,mnt_by 留 evidence extra(存储/证据层,不进下挂行)。
"""
import gzip
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Iterator, Mapping

import ipaddress

from .._evidence import Evidence
from .._source_base import Source, error_tail
from ._base import DEFAULT_USER_AGENT
from ._download import CancelledError, download_file
# dbip_city 的整数解析/格式化助手(差分实测过,tests/sources/test_dbip_fastpath
# 钉死):本源 range→CIDR 与之同构(对齐位运算快速路),复用不另抄一份
from .dbip_city import _v4_int, _v6_int, _fmt_v4, _fmt_v6

logger = logging.getLogger(__name__)

_BASE = {
    "ripe": "https://ftp.ripe.net/ripe/dbase/ripe.db.gz",
    "afrinic": "https://ftp.afrinic.net/pub/dbase/afrinic.db.gz",
}
# fail-closed 下限(重扫报告实测口径,余量 ≥2×;AFRINIC 最小实测全库)
# 口径:_count_objects 数的是「net 对象」= inetnum + inet6num 两种对象
# 合计(#949 热修 2026-12-07 注明;与 rir_org.MIN_NET_OBJECTS 逐腿单类
# (inetnum 或 inet6num)计数口径不同,别混用)
_MIN_NET_OBJECTS = {"ripe": 100_000, "afrinic": 1_000}

# 缓冲绊线(#902 修批 P2-2):ripe 现状带 abuse-c 网段 723,305(2026-12-05
# 实测),缓冲随该行数线性增长(约 450–520B/行)。超线说明行数大涨,缓冲
# 内存随之超出既测档,fail-loud 留一条 warning 供运维复核,不阻断产键。
_MAX_NET_BUFFER = 1_500_000

# 本源消费的 RPSL 属性;过滤后对象 dict 有界(其余属性首值丢弃即足)。
# org_name 扩展(rir-abuse-org,2026-10-18):org/inetnum 侧引用,
# organisation/org-name 组织对象侧锚(全量 dump 专有,见模块 docstring)
# 登记属性增收(abuse-context 批,2026-10-18):notify/created/
# last-modified 单值首见非空;mnt-by 多值属性全收为 list(无损红线)
_KEY_ATTRS = frozenset({
    "inetnum", "inet6num", "netname", "abuse-c",
    "role", "nic-hdl", "abuse-mailbox",
    "org", "descr", "organisation", "org-name",
    "notify", "created", "last-modified", "mnt-by",
})


def iter_objects(f) -> Iterator[dict[str, Any]]:
    """RPSL 流 → 逐对象 attr dict(对象以空行分隔;%/# 注释行与续行首字符
    空白/+/`)跳过——关心的属性都是单行值,宁少算;多值取首见非空,
    唯一例外 mnt-by 全值累积为 list(多值属性,无损红线)。"""
    obj: dict[str, Any] = {}
    # shortcut: 仅空行分对象,两对象只隔 % 注释行(无空行)会并卷(首值胜保网段但可吸收对侧 abuse-c),RIPE/AFRINIC 官方 dump 恒空行分隔;真源出现注释分隔再升结构
    for line in f:
        line = line.rstrip("\n")
        if not line.strip():
            if obj:
                yield obj
                obj = {}
            continue
        c = line[0]
        if c in "%#" or c in " \t+*" or ":" not in line:
            continue
        attr, _, val = line.partition(":")
        if attr in _KEY_ATTRS:
            val = val.strip()
            if not val:
                continue
            if attr == "mnt-by":
                obj.setdefault("mnt-by", []).append(val)
            elif attr not in obj:
                obj[attr] = val
    if obj:
        yield obj


def range_to_cidrs(range_str: str) -> list[str]:
    """RPSL 网段值 → CIDR 列表。前缀形(RFC 4012/RPSLng,现行 inet6num
    标准形如 `inet6num: 2001:db8::/32`)直取 ip_network;范围形 "a - b"
    (inetnum 传统形)对齐位运算快速路 + stdlib summarize 兜底(dbip_city
    同款;非 2 幂长范围可能展开多网,全返回防覆盖缺口);解不出 →
    [](丢该对象,不造槽)。v6 地址不含 '-',split 安全。"""
    if "/" in range_str and "-" not in range_str:
        # 前缀形(RFC 4012):真实 inet6num dump 的现行标准形;走范围
        # split 会把 "2001:db8::/32" 当单地址解析失败静默丢——v6 全族
        # 零键(评审 F1,2026-10-18)
        try:
            return [str(ipaddress.ip_network(range_str, strict=False))]
        except ValueError:
            return []
    parts = [p.strip() for p in range_str.split("-")]
    if len(parts) == 1:        # 旧式单地址 inetnum(a==b → /32 或 /128)
        parts = [parts[0], parts[0]]
    if len(parts) != 2:
        return []
    start, end = parts
    v6 = ":" in start or ":" in end
    if v6:
        a, b, bits = _v6_int(start), _v6_int(end), 128
    else:
        a, b, bits = _v4_int(start), _v4_int(end), 32
    if a is None or b is None or a > b:
        return []
    span = b - a + 1
    if span & (span - 1) == 0 and a & (span - 1) == 0:
        # exact aligned CIDR — integer bit-math, no ipaddress objects
        plen = (bits + 1) - span.bit_length()
        return [_fmt_v6(a, plen) if v6 else _fmt_v4(a, plen)]
    cls = ipaddress.IPv6Address if v6 else ipaddress.IPv4Address
    return [str(n) for n in ipaddress.summarize_address_range(cls(a), cls(b))]


# 旧名别名(#949 票 2+3 起 rir_org 跨源 import 公有名;仓内无他处用私名)
_iter_objects = iter_objects
_range_to_cidrs = range_to_cidrs


def _mailbox_masked(mbox: str) -> bool:
    """滥用邮箱是不是打码占位:无 @(解不出邮箱,本就不是可投递地址),
    或 local-part 全由 "*" 组成(#953,2026-12-07 收紧——原「含 * 即打码」
    误杀带引号 local-part 的真邮箱:RIPE role AR19875-RIPE 的
    `"r:[/r/]*4;e'*&m'"@fenix.international`,#949 票 1 字节级一致门发现)。
    无 @ 仍判打码是 APNIC 读数的依据:公开镜像 2026-12-07 实测
    apnic.db.role.gz 18,692 条 abuse-mailbox 全是无 @ 的字面 "********"
    (dev/c7/data/rir_abuse/ 留存件,只读复测)。"""
    m = mbox.strip()
    return ("@" not in m) or bool(re.fullmatch(r"\*+@[^@]+", m, re.I))


def admit_abuse_row(*, abuse_c: str | None,
                    roles: Mapping[str, tuple[str, str | None]]) -> str | None:
    """网段行的 abuse-c 准入判断(#949 票 1,自 harvest 扫描结束后的
    判定原样抽出;纯函数无 IO):abuse-c 引用能在 roles(nic-hdl →
    (abuse-mailbox, role 名))里解出一个非空邮箱 → 返回邮箱,否则
    None(宁少算:缺失/悬空丢对象不造槽)。抽出成模块级公开函数是
    设计稿 §3 的互补规则要求(docs/reports/2026-12-06-day-batch/
    data-sources/rir-org-design.md):rir_org 只收「带组织名且本函数
    说解不出」的行,两源必须共用同一段判断,否则任何一方改准入都会
    出现回声(两边都收)或空白(两边都不收)且无测试变红。
    打码判定有意不在本函数(#949 票 1 裁 A,字节级一致硬门):打码
    守卫只在 download 侧(#944,半数以上打码 → 整家保留旧文件);
    实测 RIPE role AR19875-RIPE 的 abuse-mailbox 是带引号 local-part
    (含字面 * 字符)的真邮箱,"含 * 即打码"的 _mailbox_masked 会把
    它误杀——准入层若加打码判定,193.150.79.255 段 1 键会掉(2026-12-06
    隔离重建实测);收紧启发式另开票,不搭车。"""
    if not abuse_c:
        return None
    mbox, _ = roles.get(abuse_c, (None, None))
    if not mbox:
        return None
    return mbox


def _count_objects(p: Path) -> tuple[int, int, int]:
    """流式解压计数(不整文件进内存,377MB gz,2026-12-05 实测):
    (inetnum/inet6num 对象数,带 abuse-mailbox 的 role 数,其中邮箱打码的
    role 数)。守卫与 harvest 同解析结构。

    打码判据(C7 撤回后立,2026-12-06;#953 收紧,2026-12-07):APNIC
    公开镜像的 abuse-mailbox 全量是字面 "********"(无 @)——属性在
    场但内容是假值,只数「属性在场」会把它当真数据放行(第一份事实
    包就是这么错的)。打码 = 值里没有 "@",或有 @ 但 local-part 全由
    "*" 组成(带引号 local-part 含 * 的真邮箱不算,#949 票 1 误判案)。"""
    nets = roles = masked = 0
    with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
        for obj in iter_objects(f):
            if "inetnum" in obj or "inet6num" in obj:
                nets += 1
            elif obj.get("nic-hdl") and obj.get("abuse-mailbox"):
                roles += 1
                if _mailbox_masked(obj["abuse-mailbox"]):
                    masked += 1
    return nets, roles, masked


class RirAbuseSource(Source):
    name = "rir_abuse"
    # #1622 数据许可声明(注册局 whois 数据使用姿态见 docs/adr/0026(2026-12-06 所有者裁);各 RIR 条款不一故用 LicenseRef)
    data_license = "LicenseRef-RIR-Whois-Terms"
    attribution = {"name": "RIPE NCC / AFRINIC", "url": "https://www.ripe.net"}
    category = "geo_asn"          # 路由与分配族(类 3 槽位挂 geo_asn 族,caida_asorg 同例)
    filename = "rir_abuse"        # 目录名;基类靠 filename 推 _lmdb_base(P1 热修教训,rir_delegated 同款声明)
    fields = ("abuse_contact", "org_name")
    authoritative_for = ("abuse_contact", "org_name")   # 双槽单证人(NamingAuthority conf=r 公理,as_org 同族);descr 只随 extra 不入槽
    url = None                    # 双 host(ripe/afrinic),目录形,rir_delegated 同款
    stale_days = 7                # 夜更,一周余量(重扫档案)
    reliability = 0.85            # 注册局一手,但占位 role 实测存在(重扫 quality 扣 1)
    single_evidence = True        # 数 M CIDR → stream load(OOM 守卫)
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)

    def download(self, token=None) -> None:
        """两家逐个:fetch → scratch → 流式解压守卫 → os.replace 原子落地
        (rir_delegated 同款)。部分失败:保留旧文件记 last_partial_failure;
        全败 raise。守卫 fail-closed:对象计数不足 → RuntimeError 保留旧文件
        (200-OK 坏载荷不清源)。"""
        self._path.mkdir(parents=True, exist_ok=True)
        self.last_partial_failure = []
        self.last_partial_errors = {}   # #880 修批 P2-1:同轮覆写(同轮语义)
        for reg, url in _BASE.items():
            dest = self._path / f"{reg}.db.gz"
            scratch = dest.with_name(dest.name + ".dl")
            try:
                download_file(url, scratch, token=token, timeout=300,
                              headers={"User-Agent": DEFAULT_USER_AGENT})
                nets, roles, masked = _count_objects(scratch)
                if nets < _MIN_NET_OBJECTS[reg] or roles < 1:
                    raise RuntimeError(
                        f"rir_abuse/{reg}: only {nets} net objects / "
                        f"{roles} abuse roles "
                        f"(<{_MIN_NET_OBJECTS[reg]}/1) — existing file kept")
                # 打码守卫(2026-12-06):带 abuse-mailbox 的 role 里打码占多数
                # → 镜像打了码,产出的 abuse_contact 全是假值(无证据即无话),
                # 宁少算:这家按失败处理、保留旧文件。半数以下容忍(个别
                # 占位 role 实测存在于真 dump,重扫报告 quality 扣 1 的那条)。
                if masked > roles // 2:
                    raise RuntimeError(
                        f"rir_abuse/{reg}: {masked}/{roles} abuse-mailbox "
                        f"values masked (no '@' or all-star local-part) "
                        f"— mirror redacted, "
                        f"existing file kept")
                os.replace(scratch, dest)
                logger.info(f"rir_abuse/{reg}: ok "
                            f"({nets} net objects, {roles} abuse roles, "
                            f"{masked} masked)")
            except CancelledError:
                # #923:取消不是 feed 失败——cancel 必须原样传播给任务面,
                # 否则被 except Exception 吃进 last_partial_failure 后,
                # 单家取消变成「部分失败退避」,全停取消变成全败 RuntimeError
                # (cn_isp.py:99-100 同款)
                raise
            except Exception as e:
                scratch.unlink(missing_ok=True)
                self.last_partial_failure.append(reg)
                self.last_partial_errors[reg] = error_tail(e)   # #880 修批 P2-1
                logger.warning(f"rir_abuse/{reg} download failed: {e}")
        if len(self.last_partial_failure) == len(_BASE):
            raise RuntimeError(
                f"all rir_abuse feeds failed: {self.last_partial_failure}")

    def _data_files(self) -> list[Path]:
        # #465 卡16 返工(主会话改判任务书第 6 条):数据文件清单 = 五个
        # RIR 档案;health() 逐家循环与 /api/sources content_age_h 同走
        # 本清单,目录型源「数据文件清单」入口统一(调度器 _read_mtime
        # 对目录早是这么做的)。
        return [self._path / f"{reg}.db.gz" for reg in _BASE]

    def health(self):
        """目录形覆写(rir_delegated 同式):逐 RIR mtime → FeedHealth。
        #465 卡16:逐家新鲜度收 _freshness.feed_health 单源点;源级规则
        不变(last_updated = 最新文件;任一家过期或无任何文件 → 源级
        过期);文件清单走 _data_files() 返工入口。"""
        from . import _freshness
        from .._types import SourceHealth
        paths = self._data_files()
        specs = [(reg, p, self.stale_days) for reg, p in zip(_BASE, paths)]
        feeds = _freshness.feed_health(specs)
        file_mtime = _freshness.newest_mtime(paths)
        return SourceHealth(
            name=self.name,
            loaded=self._reader is not None,
            record_count=self._count,
            last_updated=(time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                        time.gmtime(file_mtime))
                          if file_mtime else None),
            is_stale=file_mtime is None or any(f.is_stale for f in feeds),
            covered_ips=self._covered_ips,
            covered_v6_nets=self._covered_v6_nets,
            feeds=feeds,
        )

    def harvest(self):
        """目录内两文件 × 一遍流式 gzip(#902 合一,原两遍)→ (cidr, Evidence)。
        单遍双产物:①解析表 {nic-hdl: (abuse-mailbox, role-name)}(nic-hdl+
        abuse-mailbox 双非空即收,role 对象名缺席为 None——真实 dump 存在
        无名 role;irt/person 不带 abuse-mailbox 自然不收,宁少算)与
        {organisation: org-name}(organisation 对象,org-name 非空才收);
        ②inetnum/inet6num 且带 abuse-c 的行先缓冲(#902:role/organisation
        在 dump 内可在网段任意位置之后,nic-hdl 未读到时解不出邮箱,故
        网段只缓存登记属性、扫完再产键,行为同改前两遍制),准入判断
        走模块级 admit_abuse_row(#949 票 1 抽出:解不出丢对象不造槽;
        打码判定不在准入层,见函数 docstring)→ 网段值 → CIDR(范围
        形/前缀形两路)。
        缓冲内存实测(2026-12-05,ripe.db.gz 377MB gz → 6.23GB 文本,带
        abuse-c 网段 723,305 个):去重池后 tracemalloc 峰值 276MB(rng
        值逐行唯一、池命中率 0.000,修批 S-5 实测读数后不池;全量池化
        形态 325MB RSS / 不池化 532MB)——换掉的是每周期整整一遍 62s
        解压+解析,生产机 avail 63% 档位下可容纳;重建子进程独占期短。
        缓冲随 abuse-c 行数线性增长(约 450–520B/行,超 1,500,000 行有
        warning 绊线);重建内存阀门不覆盖扫描段,写库段检查点读数含
        缓冲,起跑 avail 12%–27% 时可能压到 8% 线等窗口(修批 P2-2)。
        org: 解析成功 → Evidence.org_name,悬空引用只丢 org_name 不丢行
        (宁少算);descr 非空 → extra["descr"] 原样无损(不设槽);登记
        属性增收(abuse-context 批,2026-10-18):contact_name(role 名)/
        notify(首个非空)/created/last_modified(原样 ISO 串,展示截断归
        前端)/mnt_by(全值列表)均入 extra 乘客,不设槽不进融合数学;
        键空间准入不变——仍由 abuse-c 解析驱动(宁少算/no-bloat)。v6 由
        写入侧按 ':' 双族分派。"""
        if not self._path.exists():
            return
        for reg in _BASE:
            p = self._path / f"{reg}.db.gz"
            if not p.exists():
                logger.warning(f"rir_abuse: missing {reg} file — skipped")
                continue
            handles: dict[str, tuple[str, str | None]] = {}
            orgs: dict[str, str] = {}    # {organisation-id: org-name}(org: 引用解析表)
            # #902 单遍合一的字符串去重池(池存活一个文件,nets 缓冲引用它;
            # created/last-modified/notify/abuse-c/org/netname/descr 重复度
            # 高,池化实测命中 0.71–0.99;rng 逐行唯一、命中 0.000(修批
            # S-5 实测读数,dev/902/pool_hit.py),独值入池只添 dict 条目
            # 开销不省字节,不池;全量池化形态峰值 325MB→不池化 532MB)
            pool: dict[str, str] = {}

            def _sh(v: str | None) -> str | None:
                return None if v is None else pool.setdefault(v, v)

            # 带 abuse-c 的网段行缓冲(9 元组,恰为产键所需字段;文件序 =
            # 改前第 2 遍产出序,重复 nic-hdl 后写覆盖语义也与改前一致——
            # 缓冲行在扫描完成后才解析邮箱,用的必是全表终值)
            nets: list[tuple[str, str, str | None, str | None, str | None,
                             str | None, list[str] | None, str | None,
                             str | None]] = []
            with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
                for obj in iter_objects(f):
                    hdl, mbox = obj.get("nic-hdl"), obj.get("abuse-mailbox")
                    if hdl and mbox:
                        # 名缺席 None:contact_name 透传层不造名(宁少算)
                        handles[hdl] = (mbox, obj.get("role"))
                    else:
                        org_id, oname = (obj.get("organisation"),
                                         obj.get("org-name"))
                        if org_id and oname:
                            orgs[org_id] = oname
                    rng = obj.get("inetnum") or obj.get("inet6num")
                    if rng and obj.get("abuse-c"):
                        nets.append((rng, _sh(obj["abuse-c"]),
                                     _sh(obj.get("org")), _sh(obj.get("notify")),
                                     _sh(obj.get("created")),
                                     _sh(obj.get("last-modified")),
                                     obj.get("mnt-by"), _sh(obj.get("netname")),
                                     _sh(obj.get("descr"))))
            if len(nets) > _MAX_NET_BUFFER:
                logger.warning(
                    f"rir_abuse/{reg}: buffered {len(nets)} abuse-c rows "
                    f"(>{_MAX_NET_BUFFER}) — buffer memory grows linearly "
                    f"(~0.5KB/row), re-check headroom before next refresh")
            for (rng, hdl, org, notify, created, last_mod, mnt_by,
                 netname, descr) in nets:
                mbox = admit_abuse_row(abuse_c=hdl, roles=handles)
                if not mbox:
                    continue
                # hdl 必在 handles(解出邮箱才放行);role 名缺席 None
                # (宁少算,不造名)
                cname = handles[hdl][1]
                extra = {"registry": reg, "abuse_c": hdl}
                if cname:
                    extra["contact_name"] = cname
                if notify:
                    extra["notify"] = notify
                if created:
                    # 登记声明原样 ISO 串入库,展示截断归前端(无损)
                    extra["created"] = created
                if last_mod:
                    extra["last_modified"] = last_mod
                if mnt_by:
                    # 多值属性全值列表(无损红线:不截断不取首)
                    extra["mnt_by"] = list(mnt_by)
                if netname:
                    extra["netname"] = netname
                if descr:
                    # descr 无损随行(红线:超长原样不截断,展示层自理)
                    extra["descr"] = descr
                # 宁少算:org: 悬空引用只丢 org_name(None 槽被 to_dict
                # 丢),行内 abuse_contact/descr 不受牵连
                org_name = orgs.get(org) if org else None
                for cidr in range_to_cidrs(rng):
                    yield cidr, Evidence(
                        verdict="",       # 弃权拼写(R17A-1):信息位不指控
                        abuse_contact=mbox,
                        org_name=org_name,
                        extra=dict(extra),
                    )
