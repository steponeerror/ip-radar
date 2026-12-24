"""gaoyifan/china-operator-ip — 中国运营商聚合 CIDR 清单(A 家族 Source,
iptoasn 同款:harvest 逐行 CIDR → Evidence)。

数据面:GitHub Actions 每日自 ip-lists 分支发布,无鉴权直下。
china.txt(IPv4,实抓 2026-11-18:6,221 行)与 china6.txt(IPv6,3,444 行)
各为纯 CIDR 行式清单——无表头/无注释/无脏行/无裸 IP 记法,download()
按 x4bnet_vpn 双 URL 拼接模式合落单文件,v6 兄弟失败保旧件记
last_partial_failure(["china6.txt"]),v4 失败记 ["china.txt"] 并 raise。

语义:「可信国内 BGP 分类 + 未宣告 RIR-CN 登记兜底」的中国地址聚合
(china.txt 为运营商超集)。信息位不指控:verdict="" 弃权拼写
(rir_delegated R17A-1 同款),classification_type=None,唯一结构化
证据=country_code="CN"(SCALAR_SLOTS)+ ip_range(canonical 槽,iptoasn
同款查询期直接落,不走路由)。文件无内部时间戳,新鲜度信号=ip-lists
分支提交日期(publisher-liveness 通道),本地数据 mtime 走 health 缺省。
"""
import logging

from ._download import (CancelledError, CancelToken, atomic_write_bytes,
                        redact_url, redact_url_in_text)
from .._evidence import Evidence
from .._source_base import Source, error_tail
from ._base import _pure_comment_line

logger = logging.getLogger(__name__)

_V4_URL = ("https://raw.githubusercontent.com/gaoyifan/"
           "china-operator-ip/ip-lists/china.txt")
_V6_URL = ("https://raw.githubusercontent.com/gaoyifan/"
           "china-operator-ip/ip-lists/china6.txt")


def _count_cidr_lines(data: bytes) -> int:
    """#1964:一段 CIDR 列表体里 harvest 收得下的行数(非纯注释、
    ip_network(strict=False) 可解析);守卫与 harvest 同一解析器。"""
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


class GaoyifanChinaOperatorIPSource(Source):
    name = "gaoyifan_china_operator_ip"
    # #1741 数据许可声明(MIT;证据 = gaoyifan/china-operator-ip 仓 license=MIT(gh api
    # repos/gaoyifan/china-operator-ip/license 实核;数据由 Actions 发布于同仓 ip-lists
    # 分支,repo 许可覆盖;facts-1741,#1622 时的「从严取 unknown」自此有原文),查证 2026-12-21)
    data_license = "MIT"
    attribution = {"name": "gaoyifan/china-operator-ip", "url": "https://github.com/gaoyifan/china-operator-ip"}
    category = "geo_asn"           # 路由与分配族(cn_isp/iptoasn 同档)
    url = _V4_URL
    filename = "gaoyifan_china_operator_ip.txt"
    fields = ("country_code", "ip_range")   # 不投任何指控字段
    stale_days = 7                  # 上游 Actions 日更;7d silence = feed dead
    # #1612:refresh_period_h = 24(#1169 旋钮)——上游 Actions 日更而旧档 7 天,
    # 数据最老 ~7 天;账本 unchanged 0/4(explore-51,2026-12-20),提档代价 ~0.61s 重建/天。
    refresh_period_h = 24
    reliability = 0.85              # BGP+RIR 派生社区发布(cn_isp 同档)
    provenance_tier = "B"           # 社区
    authoritative_for = ()          # corroboration only(country_code 投票)
    single_evidence = True          # ~10k CIDR 单证据流式,OOM 守卫
    # #1443:去重率 1.000(键/载荷 4,131/4,131);两臂同输入实测纪元 v4
    # 557,056→413,696 字节(−25.7%)、v6 319,488→200,704(−37.2%)。
    # 读数:docs/reports/2026-12-19-1443-dedup-roster/readings.md
    intern_payloads = False
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)
    # 可推导字段(#1866 PR-3 I-P3):证据里 ip_range = 网段串,写库剥成
    # None、原串进行值尾部,读侧按键算回(ADR 0031 决策二)。
    derivable_fields = ("ip_range",)

    def download(self, token: CancelToken | None = None) -> None:
        """v4+v6 双 URL 拼接单文件(x4bnet_vpn 同型):v6 失败保旧不覆写,
        记 last_partial_failure=["china6.txt"];v4 失败记 ["china.txt"]
        并 raise(退避重试);全绿清空信号。"""
        self._data_dir.mkdir(parents=True, exist_ok=True)
        if token is not None and token.is_cancelled():
            raise CancelledError(f"{self.name} download cancelled")
        # #850:token 传进两路 _http_get(#835 同款);CancelledError 不折进
        # 部分失败记账(折进去 = 吞取消/误记信号,cn_isp 同判例)。
        try:
            v4 = self._http_get(self.url, token=token)
            if not v4.strip():
                raise RuntimeError(f"empty response from {redact_url(self.url)}")
            # #1964:200-OK 非空体也可能是纯注释/错误页;0 条可解析行 =
            # 这一路抓取失败,走既有 v4 失败路径(记账 + raise)。无
            # 「china.txt 合法为空」依据(facts-1964 §3)。
            if _count_cidr_lines(v4) == 0:
                raise RuntimeError(
                    f"no entries parsed from {redact_url(self.url)}; "
                    "likely an error page")
        except CancelledError:
            raise
        except Exception as e:
            # #922(票 S2-v4-failure-cause):v4 尾摘也随家名记入。旧注释
            # 理由「v4 挂走 raise,任务面不吃 partial」自 #916/#920 起不
            # 成立——任务面对部分失败逐家落卷,全挂时单家行 error_tail
            # 不再是 None。整字典覆写与 v6 分支同式(每轮新字典,不吃上
            # 一轮残键);URL 先自脱敏再截 200(redact_url 同红线,
            # 2026-10-08 C 批;完整 URL 不落卷)。
            self.last_partial_errors = {
                "china.txt": error_tail(redact_url_in_text(str(e)))}
            self.last_partial_failure = ["china.txt"]
            raise
        try:
            v6 = self._http_get(_V6_URL, token=token)
            if not v6.strip():
                raise RuntimeError(
                    f"empty v6 sibling from {redact_url(_V6_URL)}")
            # #1964:同 v4 路口径;走既有 v6 失败路径(保旧不覆写)。
            # v6 旧文案「empty v6 sibling」归类面归 other(facts-1964 §3
            # 实测);新文案带 no entries parsed,归 parse。
            if _count_cidr_lines(v6) == 0:
                raise RuntimeError(
                    f"no entries parsed from v6 sibling "
                    f"{redact_url(_V6_URL)}; likely an error page")
        except CancelledError:
            raise
        except Exception as e:
            logger.warning(
                f"{self.name}: china6 fetch failed: {e} — keeping existing file")
            # #880 修批 P2-1:尾摘随家名记入(x4bnet_vpn 同式)。v4
            # 分支自 #922 起同样记入(旧注「任务面不吃 partial,故只记
            # v6 这路」的口径已随 #916/#920 逐家落卷过时)。#927:与 v4
            # 分支同口径先过 redact_url_in_text(消费端再脱敏一遍,幂等)。
            self.last_partial_errors = {
                "china6.txt": error_tail(redact_url_in_text(str(e)))}
            self.last_partial_failure = ["china6.txt"]
            return
        self.last_partial_failure = []
        self.last_partial_errors = {}
        if v4 and not v4.endswith(b"\n"):
            v4 += b"\n"
        if v6 and not v6.endswith(b"\n"):
            v6 += b"\n"
        atomic_write_bytes(self._path, v4 + v6)
        logger.info(f"Downloaded {self.name} "
                    f"({v4.count(b'\\n') + v6.count(b'\\n')} lines)")

    def harvest(self):
        import ipaddress as _ipa
        if not self._path.exists():
            return
        with open(self._path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    net = _ipa.ip_network(line, strict=False)
                except (ValueError, _ipa.AddressValueError,
                        _ipa.NetmaskValueError):
                    continue
                yield str(net), Evidence(
                    country_code="CN",
                    ip_range=str(net),
                    verdict="",        # 弃权拼写(R17A-1):信息位不指控
                )


# ── PEP 562 装载别名:三种规范拼法可导入,不进 dir()(防 roster 双注册)──
_IMPORT_ALIASES = {
    "GaoyifanchinaoperatoripSource": "GaoyifanChinaOperatorIPSource",
    "GaoyifanChinaOperatorIpSource": "GaoyifanChinaOperatorIPSource",
    "GAOYIFANChinaOperatorIPSource": "GaoyifanChinaOperatorIPSource",
}


def __getattr__(name):
    if name in _IMPORT_ALIASES:
        return globals()[_IMPORT_ALIASES[name]]
    raise AttributeError(
        f"module {__name__!r} has no attribute {name!r}")
