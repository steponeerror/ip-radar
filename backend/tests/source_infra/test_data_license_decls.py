"""Contract tests for machine-readable per-source data-license declarations
(#1510 切片 1, design-1510 §5 切片 1 / §6 问题 3+4).

Contract:
- ``data_license`` is either ``None`` (not yet recorded in this field —
  the first batch covers only the declared set; may mean the upstream states no
  license, or simply has not been checked) or an SPDX license
  expression identifier: a standard SPDX id (CC-BY-4.0, CC-BY-NC-4.0, …) or
  a custom ``LicenseRef-<name>`` term (SPDX allows LicenseRef- for licenses
  that have no standard id).
- The restricted set (design-1510 §1.1: 明文限商用 / 禁商售 / 只给非营利 /
  没有授权文字) must all carry a NON-open declaration — a source must never
  be silently restricted-by-terms while declaring nothing.
- ``attribution``, when present, is a dict with at least ``name`` and
  ``url``; ``text`` (optional) carries the verbatim attribution string the
  terms demand.
"""
import re

import ipdb._registry as _registry
from ipdb._sources._base import SourceBase

# #1510 design-1510 §1.1 的十二家受限源(明文限商用 / 禁商售 / 只给非营利 /
# 没有授权文字)+ §5 切片 1 点名的五家(CC BY 四家 + 有署名要求的 spamhaus)。
RESTRICTED_SOURCES = {
    "dataplane", "binarydefense", "turris_greylist", "dshield", "drb_ra",
    "stopforumspam", "threatfox", "urlhaus", "malwarebazaar", "myip_ms",
    "echelon",
    "threatcluster", "artex_ioc_feed",
}
OPEN_CC_SOURCES = {"netapi", "reportedip", "mirage_feed", "offensive_agency"}
ATTRIBUTION_ONLY_SOURCES = {"spamhaus"}

DECLARED_SOURCES = RESTRICTED_SOURCES | OPEN_CC_SOURCES | ATTRIBUTION_ONLY_SOURCES

# 许可值闭集(#1510 任务书:每家的值钉死)。 LicenseRef-* = 自拟非标准条款;
# 开放许可走标准 SPDX 标识。「能否进公开导出」由导出仓切片 4 的函数从此
# 处取值推导,规则只写一处 —— 本闭集就是那处事实的钉子。
EXPECTED_LICENSES = {
    "dataplane": "LicenseRef-Dataplane-NC-Only",
    "binarydefense": "LicenseRef-BinaryDefense-Banlist-NC",
    "turris_greylist": "CC-BY-NC-SA-4.0",
    "dshield": "CC-BY-NC-SA-2.5",
    "drb_ra": "CC-BY-NC-SA-4.0",
    "stopforumspam": "LicenseRef-StopForumSpam-NC",
    "threatfox": "LicenseRef-Abusech-Nonprofit",
    "malwarebazaar": "LicenseRef-Abusech-Nonprofit",  # 同 threatfox 口径(非营利免费,无 CC0;#1461,四声明值待人裁)
    "urlhaus": "LicenseRef-Abusech-Nonprofit",
    "myip_ms": "LicenseRef-MyipMs-Copyright-Only",
    "echelon": "LicenseRef-EchelonLabs-ResearchFree",
    "threatcluster": "LicenseRef-ThreatCluster-Community",
    "artex_ioc_feed": "CC-BY-NC-4.0",
    "netapi": "CC-BY-4.0",
    "reportedip": "CC-BY-4.0",
    "mirage_feed": "CC-BY-4.0",
    "offensive_agency": "CC-BY-4.0",
    "spamhaus": "LicenseRef-Spamhaus-Drop",
    # #1741 第二组(Q26,待人裁「加」;证据 facts-1741-licenses.md,
    # 2026-12-21 查证)
    "emerging_threats": "BSD-3-Clause",
    "loldrivers": "Apache-2.0",
    "misakaio_chnroutes2": "CC-BY-SA-4.0",
    # #1791(draft 待人裁):x4bnet_vpn MIT → CC-BY-SA-4.0;证据 = facts-q28-x4bnet.md
    # (上游 CI 每天 --database-source iplocate,v4 96.9% / v6 100% 来自 IPLocate
    # IP-to-ASN 数据库,CC BY-SA 4.0)
    "x4bnet_vpn": "CC-BY-SA-4.0",
}

# 开放许可闭集(CC BY 4.0,允许商用):导出侧「可进公开导出」的事实基础。
OPEN_LICENSES = {"CC-BY-4.0"}

_SPDX_RE = re.compile(r"^(LicenseRef-[A-Za-z0-9.-]+|[A-Za-z0-9][A-Za-z0-9.-]*)$")


def _all_source_classes() -> dict:
    # 共享预建注册表(build_default_registry 的 docstring:只在模块 import
    # 末尾调一次;#1520 评审 P3-1)。
    return {s.name: s for s in _registry.default.sources()}


class TestDataLicenseDecls:
    def test_values_pinned_per_source(self):
        """每家的声明值钉死;改值必须改这里(变异证红锚)。"""
        sources = _all_source_classes()
        for name, lic in EXPECTED_LICENSES.items():
            assert name in sources, f"source {name} missing from registry"
            assert sources[name].data_license == lic, (
                f"{name}: data_license drifted to "
                f"{sources[name].data_license!r}, expected {lic!r} (#1510)")

    def test_values_are_spdx_or_none(self):
        """全部源类的 data_license 只许 SPDX 标识或 None。"""
        for src in _registry.default.sources():
            lic = getattr(src, "data_license", None)
            assert lic is None or _SPDX_RE.match(lic), (
                f"{src.name}: data_license {lic!r} is neither None nor an "
                f"SPDX identifier (#1510)")

    def test_restricted_sources_all_declared(self):
        """受限十二家必须带非 None 声明 —— 限商用条款不允许静默无声明。"""
        sources = _all_source_classes()
        for name in RESTRICTED_SOURCES:
            assert sources[name].data_license is not None, (
                f"{name}: restricted by upstream terms but declares "
                f"data_license=None (#1510)")

    def test_open_sources_declared_open(self):
        """§5 切片 1 点名的 CC BY 四家 = 开放许可,值必须在开放闭集里。"""
        sources = _all_source_classes()
        for name in OPEN_CC_SOURCES:
            assert sources[name].data_license in OPEN_LICENSES, (
                f"{name}: expected an open CC BY identifier, got "
                f"{sources[name].data_license!r} (#1510)")

    def test_attribution_shape(self):
        """attribution 存在时必含 name + url;text 只在条款给逐字串时出现。"""
        sources = _all_source_classes()
        for name in DECLARED_SOURCES:
            attr = sources[name].attribution
            assert isinstance(attr, dict), f"{name}: attribution must be a dict"
            assert attr.get("name") and attr.get("url"), (
                f"{name}: attribution requires non-empty name and url (#1510)")
            if "text" in attr:
                assert attr["text"], f"{name}: empty attribution text (#1510)"
        # 条款原文逐字署名串的三家必须带 text(mirage / offensive_agency
        # 条款明文给串;artex LICENSE-DATA.md 逐字要求)。threatcluster 不在
        # 名单:条款只要 "with attribution",没给逐字串(#1520 评审 P2-1)。
        for name in ("mirage_feed", "offensive_agency", "artex_ioc_feed"):
            assert sources[name].attribution.get("text"), (
                f"{name}: upstream terms require a verbatim attribution "
                f"string (#1510)")

    def test_base_default_undeclared(self):
        """基类缺省 = 未登记的新源没声明;#1622 起现役源 95/95 全录 ——

        #1510 时代「DECLARED_SOURCES 之外必须 None」的契约被 #1622 取代:
        所有现役源都必须带声明(非空防漏登腿在 tests/sources/
        test_data_license.py),这里只钉基类缺省(未登记新源在声明前
        保持 None = 未录入 ≠ 清白)。"""
        assert SourceBase.data_license is None
        assert SourceBase.attribution is None
