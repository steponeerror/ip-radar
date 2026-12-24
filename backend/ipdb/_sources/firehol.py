"""Firehol blocklist source — IpListSource subclass with multi-list download.

子列表拆分(2026-08-30):level1/2 之外订阅 firehol 自有的两个语义净新增
列表,per-list 分类(verdict 与同轴直接源对齐,详见 _LIST_SPEC 注释):
- abusers_30d(7/7 上游为 spam 族追踪器)→ spam/informational(对齐 sfs,
  ffae4caf 的 off-threat-axis 裁决);
- proxies(iblocklist/socks/sslproxies 三个无直接源的代理上游)→
  proxy/suspicious + is_proxy(对齐 proxyscrape/ip2proxy)。
firehol_webserver 已退订(2026-10-19 矩阵案一裁决:8.8.8.8 权威 DNS 经
其残差标签显形 spam 的事故执法,ADR 0003;退订回归测试钉死不回流)。
重叠部分由谱系去重兜底(derived=True);同 CIDR 异分类共存(convention 3)。
"""
import logging
import os
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlparse

from ._base import DEFAULT_USER_AGENT, IpListSource, error_tail
from ._download import download_file, CancelToken, CancelledError

_BASE_URL = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master"

logger = logging.getLogger(__name__)

# 列表 → (classification, verdict, Evidence 附加槽)。
# 未列出的列表回退类属性 blacklist/malicious(兼容任意 selected_lists)。
_LIST_SPEC = {
    "firehol_level1":      ("blacklist", "malicious", {}),
    "firehol_level2":      ("blacklist", "malicious", {}),
    "firehol_abusers_30d": ("spam", "informational", {}),
    "firehol_proxies":     ("proxy", "suspicious", {"is_proxy": True}),
}

# 超大列表(2.8M 行)流式直读不落 acc:内存上界由非流式列表总量决定,
# proxies 增长只影响重建时长。撞 acc 就地合并(实测跨列表同 CIDR ≈8.3k)。
_STREAMED = frozenset({"firehol_proxies"})


class FireholBlocklistSource(IpListSource):
    name = "firehol"
    # #1622 数据许可声明(FireHOL blocklist-ipsets 聚合 342 feed,各上游条款不一,无单一许可(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "FireHOL blocklist-ipsets", "url": "https://github.com/firehol/blocklist-ipsets"}
    category = "threat"
    url = ""  # unused — custom download() handles multiple URLs
    url_exempt = True  # #253:url 有意空串(多端点走 _BASE_URL),护栏豁免
    filename = "firehol"  # directory name
    fields = ("is_malicious",)
    classification_type = "blacklist"   # 类级回退(未列入 _LIST_SPEC 的列表)
    verdict = "malicious"
    stale_days = 1
    # #1614:refresh_period_h = 24(#1169 旋钮)——上游 blocklist-ipsets 仓
    # 小时级再生,旧档 12h 一天两拉;更新账本 12h 档 50%(46 可比事件,~90 天)
    # 拉回内容没变,每轮白付 ~254s 重建 + ~46MB 下载(explore-51,
    # 2026-12-20 rebuild_cost.json 实测;204 事件/90 天 ≈ 2.27 轮/天,
    # 白付 ≈ 46MB/天 ≈ ~17GB/年)。stale_days=1 不动作断供告警线
    # (声明周期下超龄线 = 2×24h = 48h,_freshness 口径;Lark 停更线
    # = 2×声明周期,改前 48h → 改后 ~96h,#1169 机制共性)。
    refresh_period_h = 24
    reliability = 0.50
    derived = True                        # 聚合器:谱系去重用(spec 2026-08-29 §3.3)
    provenance_tier = "C"                 # C=聚合派生(S21):多社区黑名单再聚合
    authoritative_for = ()
    # 转载声明(卡2上半,#464):⊇ greensnow。两组实测、口径各记
    # (评审 A4:旧注释只写旧数且「不构成反证」无据,已弃):
    # ① 2026-09-01 eval 谱系簇判例,文件级块清单口径:OC=1.0、包含度
    #   ≥0.9(grill Q2 2026-10-11 镜像对);
    # ② 2026-11-26 生产镜像全库扫描,归档读数 docs/reports/2026-11-26-arch-r4-landing/#451-卡2-转载关系/verify/
    #   scan_step3_summary.txt(曾为 untracked 本地件,已归档文档仓):
    #   共同地址 2,674 ÷ greensnow 3,239 = 0.8256——镜像内 IPv4 单地址
    #   单元口径,低于 0.9;两组数不互斥,口径不同所致(①块清单含
    #   CIDR 面,②只数 v4 单地址)。
    # 保留理由照实:firehol 是派生源(derived=True)且系数 =
    # logit(.5)·decay ≡ 0,评测里两源本就同簇(eval 谱系簇
    # aggregated-threat),这条声明今天不动任何分数,留着为声明面完整;
    # _calibrated.json 把 firehol r 抬离 0.5 时须重验 C2 恒等(剔它即
    # 动分数)。
    # #665(2026-12-01,主人裁)扩四锚补 spamhaus / emerging_threats /
    # ustc_blackip(production 镜像 .eval-prod-data 实测,读数
    # docs/reports/2026-11-29-add-sources/665-firehol-republish/
    # fact-pack.md):level1 对链并集面库内覆盖 92.31%(DROP 面 97.65%,
    # §3.1;条目级 level1 ⊇ spamhaus 99.94% / ET 99.77% / ustc 45.22%
    # ——ustc 大网段聚合行拉低条目级,地址级 99.91%,§2);生产计分
    # 模拟 conf 直方图逐桶相同、corroborated 翻转 0、DROP 上 k 变化
    # 0(§3.2/§3.3),回放门改前改后 diff 逐位相同(§4)——链同场单元
    # 里现行派生抑制判式(_logodds.py dedup_lineage,149-151 行)今天就已把 firehol 剔
    # 掉,新锚边是冗余保险,声明不动分数,只动评测独立性与可疑对披露
    # 面;firehol r 抬离 0.5 时须重验(§3.4 同口径)。
    republishes = ("greensnow", "spamhaus", "emerging_threats",
                   "ustc_blackip")   # #464/#665(2026-12-01)
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)

    def __init__(self, data_dir: Path, selected_lists: list[str] | None = None):
        self._lists = selected_lists or list(_LIST_SPEC)
        super().__init__(data_dir=data_dir)
        self._path = data_dir / "firehol"  # directory, not file
        self._files = [self._path / f"{name}.netset" for name in self._lists]

    @property
    def download_host(self) -> str | None:
        # url class attr is "" but downloads actually come from _BASE_URL.
        return urlparse(_BASE_URL).hostname

    def download(self, token: CancelToken | None = None) -> None:
        """逐列表下载(SA-F1,cloud_ranges 模式):raw 先落 `<name>.netset.dl`
        scratch,非空才 os.replace 落地 — 单列表失败/空响应保留旧 netset
        (rebuild 对缺列表本就容忍),失败列表名记 self.last_partial_failure
        (scheduler 对 done-但-部分失败走 backoff 封顶重试);全挂才 raise。"""
        self._path.mkdir(parents=True, exist_ok=True)
        failed: list[str] = []
        errors: dict[str, str] = {}   # #880 修批 P2-1:家名 → 错误尾摘(同轮语义)
        for list_name in self._lists:
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            url = f"{_BASE_URL}/{list_name}.netset"
            dest = self._path / f"{list_name}.netset"
            scratch = dest.with_name(dest.name + ".dl")
            logger.info(f"Downloading {list_name}...")
            try:
                download_file(url, scratch, token=token,
                              headers={"User-Agent": DEFAULT_USER_AGENT})
                # review-1944 P2-3:一次 read_bytes,空判断与守卫共用,
                # 不再读两遍 scratch。
                raw = scratch.read_bytes()
                if not raw.strip():
                    failed.append(list_name)
                    errors[list_name] = "empty response"   # #880 修批 P2-1(malicious_ip 同式)
                    logger.warning(f"Empty response for {list_name}")
                    continue
                # #1931 下载期守卫(#1925 同一把尺):非空但数据行不全为
                # IP/网段 = 200-OK 报错页,这份按抓取失败走下面的 except
                # 分支(记 failed/errors、旧 netset 保留)。头部化 netset
                # 的「非空才落」语义不动。无开关。守卫逐词惰性消费,
                # firehol_proxies 约 280 万行不收成 list(review-1944 P2-3)。
                from ._base import (
                    _ip_list_tokens, _pure_comment_line, _reject_non_ip_tokens)

                def _guard_tokens(text):
                    # #1956(review-1955 P1-1 盘点):单列表只有注释行 =
                    # 这一份抓取失败(#1931 目录型口径:该列表不落、走
                    # 下面 except 记 failed/errors,其余列表照常)。守卫
                    # 对纯注释零词即过,这里在同一个惰性通道里数非纯注释
                    # 词,一遍扫完、不收成 list(firehol_proxies 约 280 万
                    # 行,review-1944 P2-3),与基类 download 的零条目判
                    # (#1951 回修)同一把尺 _pure_comment_line。无开关。
                    seen_data = 0
                    for t in _ip_list_tokens(text):
                        if not _pure_comment_line(t):
                            seen_data += 1
                        yield t
                    if not seen_data:
                        raise RuntimeError(
                            f"{self.name}/{list_name}: no entries parsed; "
                            "likely an error page, existing data file kept")
                _reject_non_ip_tokens(
                    f"{self.name}/{list_name}",
                    _guard_tokens(raw.decode(errors="ignore")))
                os.replace(scratch, dest)
            except Exception as e:
                failed.append(list_name)
                errors[list_name] = error_tail(e)   # #880 修批 P2-1
                logger.warning(
                    f"Failed to download {list_name}: {e} — keeping existing file")
            finally:
                scratch.unlink(missing_ok=True)
        self.last_partial_failure = failed
        self.last_partial_errors = errors   # #880 修批 P2-1:同轮覆写
        if len(failed) == len(self._lists):
            raise RuntimeError(
                f"all firehol lists failed to download: {self._lists}")

    def _ordered_lists(self) -> list[str]:
        """消费顺序:非流式列表先、流式列表后的固定序。先物化后流式
        是 rebuild 的正确性要求(acc 先收齐再放行直吐),_member_rows 的
        读取序与 rebuild._factory 的桶序/直吐判据共用这一份,不各算各的
        (#1672 回修 P2-6)。"""
        return ([n for n in self._lists if n not in _STREAMED]
                + [n for n in self._lists if n in _STREAMED])

    def _member_rows(self) -> Iterator[tuple[object, str]]:
        """行级成员流:(已解析网络对象, 列表名)(#1672,design-1506 §5.2):
        原 rebuild 读循环逐字抽出(按 _ordered_lists 固定序,
        ip_network → 噪声闸);rebuild 消费它做 acc 位掩码累积与流式直吐。
        网络对象不转串(#658 PR3c 同由:rebuild 以对象为键,别解析完又
        转回字符串);member_networks 投影 str(net)。噪声闸记账
        (gate.flush)挂在生成器 finally。#1672 回修 P2-1 订正:该留痕
        现在发生在提交之前(工厂被消费完即触发,先于 commit_dual_family
        返回)——与改前「提交后 flush」不同;可接受的原因:留痕只多不丢,
        提交中途崩溃时排除记账反而多记一条,证据面无缺口。"""
        import ipaddress as _ipa
        from ._rebuild_tail import InfraNoiseGate
        gate = InfraNoiseGate(self.name, self.infra_noise_filter)
        try:
            ordered = self._ordered_lists()
            for list_name in ordered:
                p = self._path / f"{list_name}.netset"
                if not p.exists():
                    continue
                with open(p, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        try:
                            parsed = _ipa.ip_network(line, strict=False)
                        except (ValueError, _ipa.AddressValueError,
                                _ipa.NetmaskValueError):
                            continue
                        # 载入期基础设施过滤(#183/#291;#567 覆写 rebuild 接线);
                        # 一遍分流后工厂只过一遍(#658 PR3c),重复命中由
                        # log 端 set 去重吸收
                        if gate.blocks(parsed):
                            continue
                        yield parsed, list_name
        finally:
            gate.flush()   # 排除留痕(#183;先于提交,见方法说明)

    def member_networks(self) -> Iterator[str]:
        """成员网段生成器(#1672,design-1506 §5.2):_member_rows 的
        网段串投影(跨列表重复行按文件序重复出现);rebuild 与采样共用
        同一份「谁是成员」事实。"""
        for net, _list_name in self._member_rows():
            yield str(net)

    def rebuild(self, progress=None) -> int:
        """重建 LMDB(唯一重建入口)。新 epoch + ptr swap reader。

        Per-list classification(2026-08-30):每列表按 _LIST_SPEC 各投分类;
        同 CIDR 同模板(cls/verdict/extras 相同)命中合并 tags(2026-08-15
        语义推广),异模板各成一条证据(convention 3)。流式双族
        (ipinfo_lite 惯例):非流式列表先 build acc(位掩码),流式列表
        行级直吐、撞 acc 就地置位——保证同 CIDR 跨列表证据零丢失
        (先物化后流式的顺序是正确性要求)。
        同起止不同长度 CIDR 仍依赖同起点审计零冲突
        (scripts/audit_same_start.py,拦截 records 流;#476 起唯一审计)。

        #1672:读循环收进 _member_rows()(经 member_networks 同一底);
        本方法只剩 acc 累积、证据模板与提交。"""
        import ipaddress as _ipa
        from ._lmdb import Auto, commit_dual_family
        from .._evidence import Evidence
        if not self._path.exists():
            return 0

        def _ev(list_name: str) -> dict:
            cls, verdict, extras = _LIST_SPEC.get(
                list_name, (self.classification_type, self.verdict, {}))
            return Evidence(
                classification_type=cls,
                verdict=verdict,
                reliability=self.reliability,
                tags=[list_name],
                **extras,
            ).to_dict()

        def _factory():
            # acc 位掩码压缩(Task 2,fix/rebuild-time-for-space):值只记
            # "哪些列表命中该 CIDR"(bit i = self._lists[i];Python int 宽
            # 度随列表数动态,无 8 桶假设)。旧实现逐行物化证据 dict
            # (~230k CIDR ≈ 150–250MB 驻留),信息量却只有命中列表集合 →
            # 压成 dict[str,int],230k 量级实测 ~18MB;证据推迟到吐出时按模板重建。
            # 964MB 机子进程车道(interp ~70MB + acc ~18MB)+ Task 1
            # stall 窗口后可过 8% 水线。
            bit_of = {name: 1 << i for i, name in enumerate(self._lists)}
            # 键 = 已解析网络对象(#658 PR3c 起;改前是 str(net))
            acc: dict[_ipa.IPv4Network | _ipa.IPv6Network, int] = {}
            ordered = self._ordered_lists()
            # 名字 → 模板 (cls, verdict, extras);未列入 _LIST_SPEC 的
            # 列表回退类属性(兼容任意 selected_lists,与 _ev 同口径)。
            spec = {n: _LIST_SPEC.get(
                n, (self.classification_type, self.verdict, {}))
                for n in ordered}

            def _evidence(mask: int) -> list[dict]:
                """吐出时按模板分桶重建证据:同模板命中合并 tags
                (sorted 并集),异模板各成一条(convention 3)——与旧
                _merge(sans-tags 等价→tags 并集,否则共存)逐位一致;
                reliability 为类常量全列表同值,不入桶键。桶序 = 首个
                命中列表在 ordered 的位置(= 旧共存追加序)。"""
                buckets: dict[tuple, list[str]] = {}
                for name in ordered:
                    if not mask & bit_of[name]:
                        continue
                    cls, verdict, extras = spec[name]
                    buckets.setdefault(
                        (cls, verdict, tuple(sorted(extras.items()))),
                        []).append(name)
                return [
                    Evidence(
                        classification_type=cls, verdict=verdict,
                        reliability=self.reliability,
                        tags=sorted(set(names)), **dict(extra_items),
                    ).to_dict()
                    for (cls, verdict, extra_items), names in buckets.items()
                ]

            # #1672:读循环收进 _member_rows()(design-1506 §5.2);
            # 流式直吐与 acc 就地置位的顺序保持原样——先物化后流式是
            # 正确性要求(见方法 docstring)。
            for parsed, list_name in self._member_rows():
                bit, streamed = bit_of[list_name], list_name in _STREAMED
                # #658 PR3c:交出已解析的网络对象(本就在解析,别
                # 解析完又转回字符串);acc 以网络对象为键 —— dict
                # 迭代序 = 首次插入序、与键的哈希无关,插入序不变,
                # 产物不变(评审二-6:「同散列同序」说法不对,已改)。
                if streamed and parsed not in acc:
                    yield parsed, [_ev(list_name)]   # 流式直吐,不落 acc
                else:
                    # 同列表重复行 |= 幂等(internal dup=0 天花板不变)
                    acc[parsed] = acc.get(parsed, 0) | bit
            # ponytail: 两个已知天花板(均为保守方向,审计脚本可观测):
            # ① 流式文件内部重复行未设防(实测 5 文件 internal dup=0;非流
            #    式侧 |= 幂等,掩码不会重复置位);
            # ② 同起点不同长度 CIDR 对(实测 1,948/3M≈0.065%,LMDB 键=start
            #    只存其一):跨列表对中 acc 后 yield 恒胜 → 粒度粗化、无假
            #    阳性。要无损消除需 start 集合(~200MB)或排序合并,不值;
            #    升级路径 = _lmdb 键改 (start,prefixlen) 双分量。
            for net, mask in acc.items():
                yield net, _evidence(mask)

        # 六态回写收口 commit_dual_family(#656);cov=Auto 循环内统计,
        # 族级增量 raw=owner._path(列表目录,与 _needs_rebuild_of 同基准)。
        n4 = commit_dual_family(
            self, _factory, cov4=Auto, cov6=Auto,
            progress=progress,
            total_est=self._count + self._count6)
        # raw / raw_files(目录签名之尺)由 commit_dual_family 从 owner 取(#675)
        # (#1672 回修 P2-1:排除留痕 flush 在 _member_rows 的 finally,即
        # 工厂消费完时、先于本方法返回/提交完成——非改前的「提交后」;
        # 崩溃时多一条留痕、不丢,见 _member_rows docstring)
        return n4

    def _data_files(self) -> list[Path]:
        # #465 卡16:目录型源只声明数据文件清单,新鲜度算法统一走基类
        # health() → _freshness(本类旧 health() 覆写与基类算法逐字段
        # 等价,已删;工单验收含改前改后 health() 逐字段比对)。
        return list(self._files)
