"""X4BNet VPN list source — IpListSource subclass."""
from ._base import IpListSource, error_tail
from ._download import (
    CancelToken, CancelledError, atomic_write_bytes, redact_url,
    redact_url_in_text)


class X4BNetVPNSource(IpListSource):
    name = "x4bnet_vpn"
    # #1791 数据许可声明(MIT → CC-BY-SA-4.0,draft 待人裁;证据 = docs 仓
    # reports/2026-12-20-batch-1200/facts-q28-x4bnet.md,2026-12-21 查证):上游 CI
    # 每天 08:45 UTC 显式 --database-source iplocate,现役 output/vpn/ipv4.txt
    # 96.9% / ipv6.txt 100% 的地址来自 IPLocate IP-to-ASN 数据库(CC BY-SA 4.0,
    # 有「相同方式共享」义务);X4BNet README 明文「Upstream sources retain their
    # own licenses」——镜像仓 MIT 不洗掉上游许可。原 MIT 标注对多数内容失真。
    # license_note 现役消费出口(r3 更正:声明不会「自动」进输出面):
    # 三条 bundle 路径的 identity x_ipradar_attribution,同一个出口
    # _stix_export._identity_attribution_kw —— ①老 IP 路 to_stix_bundle
    # ②键路 to_stix_bundle_for_key ③界面实际走的 GET /api/stix/bundle
    # (新模型 bundle_for → _stix_build._identity,#1792 评审 P1-1 接上);
    # indicates 关系 external_references(_stix_export._source_attribution,
    # #1742)只覆盖 has_related_objects 源,x4bnet_vpn 无相关对象,不经此路。
    data_license = "CC-BY-SA-4.0"
    attribution = {
        "name": "X4BNet/lists_vpn",
        "url": "https://github.com/X4BNet/lists_vpn",
        # #1791:许可限制句(STIX 导出「我们产的 indicates」关系的
        # external_references.description 组成部分,前缀 "Source: <name>" 由
        # 导出侧拼)。
        # #1792 评审 P1-2:署名要求给 IPLocate 链接,CC deed 要求给许可
        # 链接——note 里两链接都带。P2-1:README 的 MIT 覆盖自有脚本与
        # 人工策展输入,不是「镜像仓代码」。
        "license_note": ("data derived from the IPLocate IP-to-ASN database "
                         "(CC BY-SA 4.0, share-alike applies to redistributed "
                         "derivatives; https://iplocate.io/ "
                         "https://creativecommons.org/licenses/by-sa/4.0/) "
                         "via X4BNet/lists_vpn daily builds; X4BNet's own "
                         "scripts and curated inputs are MIT"),
    }
    category = "asset"
    url = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt"
    filename = "x4bnet_vpn.txt"
    fields = ("is_vpn",)
    classification_type = "proxy"
    verdict = "suspicious"
    stale_days = 7
    reliability = 0.70
    authoritative_for = ("is_vpn",)
    # 转载声明(卡2上半,#464;实测 2026-11-26 生产镜像全库扫描,归档
    # docs/reports/2026-11-26-arch-r4-landing/#451-卡2-转载关系/verify/scan_step3.json(A5:曾为 untracked 本地件
    # dev/arch-r4-scan/,已归档文档仓)):⊇ protonvpn 2,875/2,875(100%)。
    # 口径:镜像内 IPv4 单地址单元——分母 = 被 protonvpn 覆盖且作 IPv4
    # 单地址单元出现的地址(扫描只数 v4 单地址 5,341,414 个;v4 网段 177,090 与 v6 不计)。「同场共现」非逐字照搬之证(评审
    # B3)。原创 protonvpn r=.75 强于转载者 .70,同场即剔。
    republishes = ("protonvpn",)

    _V6_URL = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt"
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)

    def download(self, token: CancelToken | None = None) -> None:
        """双 URL 拼接单文件(spamhaus 同型,F-4):v6 兄弟失败 → 不写
        v4-only 覆盖,旧 join 文件字节级保留 + 记 ["v6"];v4 失败记
        ["v4"] 并 raise;两路全挂随 v4 raise 走既有退避。"""
        import logging
        self._data_dir.mkdir(parents=True, exist_ok=True)
        if token is not None and token.is_cancelled():
            raise CancelledError(f"{self.name} download cancelled")
        # #850:token 传进两路 _http_get(#835 同款);CancelledError 不折进
        # 部分失败记账(折进去 = 吞取消/误记信号,cn_isp 同判例)。
        try:
            v4 = self._http_get(self.url, token=token)
            if not v4.strip():
                raise RuntimeError(f"empty response from {redact_url(self.url)}")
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
                "v4": error_tail(redact_url_in_text(str(e)))}
            self.last_partial_failure = ["v4"]
            raise
        try:
            v6 = self._http_get(self._V6_URL, token=token)
            if not v6.strip():
                raise RuntimeError(f"empty v6 sibling from {redact_url(self._V6_URL)}")
        except CancelledError:
            raise
        except Exception as e:
            logging.getLogger(__name__).warning(
                f"x4bnet ipv6 fetch failed: {e} — keeping existing join file")
            # #880:尾摘随家名记入(last_partial_errors 每轮覆写)。v4
            # 分支自 #922 起同样记入(旧注「任务面不吃 partial,故只记
            # v6 这路」的口径已随 #916/#920 逐家落卷过时)。#927:尾摘
            # 与 v4 分支同口径先过 redact_url_in_text(异常串可能带完整
            # 下载 URL;消费端再脱敏一遍,幂等,无副作用)。
            self.last_partial_errors = {
                "v6": error_tail(redact_url_in_text(str(e)))}
            self.last_partial_failure = ["v6"]
            return
        self.last_partial_failure = []
        self.last_partial_errors = {}
        if v4 and not v4.endswith(b"\n"):
            v4 += b"\n"
        atomic_write_bytes(self._path, v4 + v6)

    def get_insert_data(self) -> dict:
        from .._evidence import Evidence
        return Evidence(
            classification_type=self.classification_type,
            verdict=self.verdict,
            reliability=self.reliability,
            is_vpn=True,
            native_types={"is_vpn": "VPN"},
        ).to_dict()
