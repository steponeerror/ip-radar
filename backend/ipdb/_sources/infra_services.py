"""Curated well-known public infrastructure IPs — static Source subclass.

Stable, canonical IPs operated by well-known public services: DNS resolvers
— international providers plus Chinese public DNS (AliDNS/DNSPod/114DNS/
Baidu Public DNS) with IPv6 companions for the major resolvers — and public
NTP servers. The 13 DNS root servers moved out to the dedicated root_servers
fetched source (2026-10-10 batch, asset/IANA-endorsement face, verdict ""
abstention); the root letter addresses re-enter this curated face 2026-10-28
(#233, ADR 0013) as benign② assertions — the two observation lines are
deliberately independent legal votes (label spelling shared: "<letter> root
server"). Data is
hardcoded (no remote download; root rows sourced from internic root.zone
2026-10-28); the service role rides the `service` asset
slot and the provider/identity rides `native_types`
(→ AssetStatement.native_type), so a lookup of e.g. 8.8.8.8 surfaces
`attributes["service"] = (dns, "Google Public DNS")` alongside the
existing is_proxy/is_hosting asset statements.

#188 升格(2026-10-24):除资产面外同 payload 还产 benign② 良性断言
(classification_type=服务角色, verdict="benign")——公共基础设施单址
的良性判定面输入;与指控同场 → verdict_conflict=True(真对立出海),
不自动压制指控(宁少算)。见 GLOSSARY「benign(两层,勿混)」②。

Why a source (not a lookup table): multiple infra sources emit `service`
(curated-static here; scanner_egress / cdn_edges feeds later) and the asset
channel auto-merges their statements into `attributes["service"]`. `download()`
is a local materialize (writes the embedded CSV) so the file-based lifecycle
(health mtime, load convert-trigger) works unchanged.

Since #466 (arch-review round 4, card 15) the list text itself lives in
`ipdb._curated_infra.CURATED_CSV` — imported below as `_DATA`, the same
single object, not a copy — so the load-time noise filter
(`_sources/_infra_filter.py`) reads it from there instead of reaching back
into this source module.
"""
import csv
import io
import logging

from ._download import atomic_write_bytes
# 名单真源在 ipdb._curated_infra(#466 卡 15:原文从本模块搬出,载入期过
# 滤层不再反向 import 源模块);as _DATA 保住 _sync_projection 读的模块
# 全局名与测试的 infra_mod._DATA monkeypatch 缝——同一对象,不是第二份。
from .._curated_infra import CURATED_CSV as _DATA
from .._source_base import Source
from .._evidence import Evidence

logger = logging.getLogger(__name__)


class InfraServicesSource(Source):
    name = "infra_services"
    # #1622 数据许可声明(项目策展静态表(各服务商公开文档汇编,#1622 录))
    data_license = "LicenseRef-IPRadar-Curated"
    attribution = {"name": "IP Radar curated", "url": "https://github.com/steponeerror/ip-radar"}
    category = "asset"
    filename = "infra_services.csv"
    fields = ("service",)
    authoritative_for = ("service",)
    stale_days = 36500            # curated static; never stale
    # 显式声明「永不按内容年龄告警」(design-1747-blindspot §3.2(c)):表即
    # 代码(_curated_infra.CURATED_CSV),内容只在改码时变,停更告警本就
    # 不适用;写明后缺省公式怎么改都不受影响。内容复查节拍 = 季度留存
    # 复查固定条目(doc/SOURCE-ADMISSION.md §3.4),不靠告警线。
    content_stall_days = 36500
    reliability = 0.95
    infra_noise_filter = False         # 名单源自己:数据就是 curated 名单,开着会被全滤空,必须关;显式声明是 #531 契约
    # no `url` — download() materializes the embedded CSV locally, not a fetch

    def download(self, token=None) -> None:
        """Materialize the embedded curated CSV (no remote fetch)."""
        self._data_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(self._path, _DATA.encode("utf-8"))

    def _sync_projection(self) -> None:
        """投影同步(grill Q6 裁决 2026-10-11):_DATA 是 `_curated_infra.
        CURATED_CSV` 在本模块的别名,真相在那边(#466 卡 15);data/
        下 csv 是物化投影——文件缺失或内容与 _DATA 不一致 → 重物化。修
        2026-10-10 生产挂账:旧码只在文件缺失时物化,代码改 _DATA 后卷上
        旧 csv mtime 不动 → needs_convert 恒 False → 旧纪元永不重建(生产
        曾靠 docker rm csv+restart 外科治愈)。风险锚点(评审 a–e):
        (a) load 写副作用:load() 会写盘,但仅内容不一致时一次;同内容零写
        (零变化契约),KB 级 _DATA 一次 read+memcmp 毫秒级。
        (b) pool 子进程并发写:批池 worker 的 load_db 可与本进程并发重物化;
        双方字节恒同,atomic_write_bytes 走 .tmp+os.replace 原子换入,读者
        永不见半写;极端时序下落后者的 .tmp 已被前者换走 → 其 load 报错,
        经 load_db OL-4 路径可见,下轮 load 收敛(幂等),不污染 epoch。
        (c) 覆写语义:手工改过的 data/ csv 会被覆写——特性,_DATA 是真相。
        (d) mtime 收敛:重物化 bump csv mtime → needs_convert True → 一次
        rebuild 后 ptr 更新即收敛;同内容不再写,无循环。epoch 损坏遇内容
        变更亦借此自愈(bump 直接入重建队列,不再 load_error 永久瘫痪)。
        (e) 零记录守卫交互:_DATA 若退化到零行,_lmdb 零记录守卫拒提交保旧
        epoch,needs_convert 维持 True 走退避重试——可见失败非静默。
        (f) C2 后(ADR 0009,issue #192)harvest 代码演进已由 .rev 版本戳腿
        统一触发重建,本投影同步机制保留:职责是 _DATA→csv 真相源一致性,
        与版本戳正交。"""
        if not self._path.exists() or self._path.read_text() != _DATA:
            self.download()

    def load(self) -> int:
        # Self-heal: a cold start without a prior download still loads;
        # content drift re-materializes (projection semantics, see above).
        self._sync_projection()
        return super().load()

    def rebuild(self, progress=None) -> int:
        # Self-heal: same as load() — cold start without prior download;
        # 直入 rebuild(未经 load)也不采到旧 csv。
        self._sync_projection()
        return super().rebuild(progress=progress)

    def harvest(self):
        # 良性断言(benign②,#188,2026-10-24):公共基础设施单址产良性断言
        # ——同一 payload 双面:service 资产槽/native_types 照旧(资产面),
        # classification_type=服务角色(dns/ntp)+ verdict="benign" 进
        # 分类面。真对立(良性断言×指控同场=verdict_conflict)在
        # _registry.lookup 分组注入面接线;宁少算不变式(良性不投票/不
        # 压制指控)由 _merge._assess_classification 既有 _ACCUSING 池逻辑
        # 承担。占位期(verdict="" 弃权拼写)已随本升格作废。
        for row in csv.reader(io.StringIO(self._path.read_text())):
            if not row:
                continue
            ip, svc, provider = row
            yield ip, Evidence(
                service=svc,
                native_types={"service": provider},
                classification_type=svc,
                verdict="benign",
            )
