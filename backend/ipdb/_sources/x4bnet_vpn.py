"""X4BNet VPN list source — IpListSource subclass.

#1791 许可裁决(2026-12-22 所有者裁):数据源自 IPLocate 的 IP-to-ASN 库经
X4BNet/lists_vpn 每日构建(v4 96.9% / v6 100%,facts-q28-x4bnet.md);按
2026-12-22 所有者裁决,许可只看直接上游 X4BNet 的声明,data_license 维持 MIT。
"""
from ._base import IpListSource, error_tail
from ._download import (
    CancelToken, CancelledError, atomic_write_bytes, redact_url,
    redact_url_in_text)


class X4BNetVPNSource(IpListSource):
    name = "x4bnet_vpn"
    # #1741 数据许可声明(MIT;证据 = X4BNet/lists_vpn README 明文「scripts, curated
    # inputs, and generated lists are licensed under MIT」;caveat:同 README 披露部分构建
    # 混入 IPLocate 上游(CC BY-SA 4.0),现用 output/vpn/ipv4.txt 是否混入已裁,见上句;
    # 第二上游许可不拦收、不触发撤源(facts-1741),查证 2026-12-21)
    data_license = "MIT"
    attribution = {"name": "X4BNet/lists_vpn", "url": "https://github.com/X4BNet/lists_vpn"}
    category = "asset"
    url = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt"
    filename = "x4bnet_vpn.txt"
    fields = ("is_vpn",)
    classification_type = "proxy"
    verdict = "suspicious"
    stale_days = 7
    reliability = 0.70
    authoritative_for = ("is_vpn",)
    # 转载声明(卡2上半,#464):曾声明 republishes = ("protonvpn",)
    # (2026-11-26 实测 ⊇ protonvpn 2,875/2,875(100%),归档 docs/reports/
    # 2026-11-26-arch-r4-landing/#451-卡2-转载关系/verify/scan_step3.json);
    # protonvpn 2026-12-22 撤源(#1768,doc/SOURCE-ADMISSION.md §3.3:
    # 锚源名必须是已登记源名,_apply_lineage_anchors 对未登记锚 fail-loud),
    # 声明随之删除——x4bnet_vpn 自此无转载锚,is_vpn 覆盖仍由它权威。

    _V6_URL = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt"
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)

    def download(self, token: CancelToken | None = None, *,
                 http_get=None) -> None:
        """双 URL 拼接单文件(spamhaus 同型,F-4):v6 兄弟失败 → 不写
        v4-only 覆盖,旧 join 文件字节级保留 + 记 ["v6"];v4 失败记
        ["v4"] 并 raise;两路全挂随 v4 raise 走既有退避。

        http_get 参数只给测试用(review-1944 P3-2;缺省 None = 生产行为
        self._http_get,#1754 参数缝先例),测试不再直接赋值类的
        _http_get。"""
        import logging
        # 测试缝(review-1944 P3-2):缺省走生产通道 self._http_get。
        get = http_get if http_get is not None else self._http_get
        self._data_dir.mkdir(parents=True, exist_ok=True)
        if token is not None and token.is_cancelled():
            raise CancelledError(f"{self.name} download cancelled")
        # #850:token 传进两路 _http_get(#835 同款);CancelledError 不折进
        # 部分失败记账(折进去 = 吞取消/误记信号,cn_isp 同判例)。
        try:
            v4 = get(self.url, token=token)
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
            v6 = get(self._V6_URL, token=token)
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
        # #1931 下载期守卫(#1925 同一把尺):两路都拿到之后、写盘之前,
        # 对「将要落盘的字节」守卫(换行补齐之后),数据行必须全部是
        # IP/网段,否则整份不落盘、旧 join 文件一字不动(v6 失败分支
        # 本就不写,无需另查)。无开关。
        # #1956(review-1955 P1-1 盘点)零数据门槛;#1962(review-1958
        # P2-2)改逐路判:修前只判拼接后,单路纯注释(另一路正常)拼
        # 接后有数据词,门槛放行,该路条目全没还照常落盘且零失败信号。
        # 口径与既有抓取失败分支一致——v4 路纯注释 = v4 抓取失败(记
        # ["v4"]、raise、不写盘),v6 路纯注释 = v6 抓取失败(warning
        # + 记 ["v6"]、return 不写盘)。同一把尺 _pure_comment_line,
        # 不另写剥注释逻辑。原始文件历史核过(本机生产快照
        # x4bnet_vpn.txt 12,175 行,v4/v6 两路均有真数据;facts-q28
        # 记 v4 96.9% / v6 100% 覆盖,ipv6 空体本就按失败计),没有
        # 「一路合法为空」的情形,取整次不写盘口径。无开关。
        from ._base import (
            _ip_list_tokens, _pure_comment_line, _reject_non_ip_tokens)
        v4_tokens = list(_ip_list_tokens(v4.decode(errors="ignore")))
        if not any(not _pure_comment_line(t) for t in v4_tokens):
            # 「no entries parsed」必须留在文案里:_fail_classify 的 parse
            # 类认这个词(#1962 review-1963 P1;写「has no entries」会掉
            # 进 other,污染 other 占比读数)。
            msg = (f"{self.name}: v4 response: no entries parsed; likely an "
                   "error page, existing data file kept")
            self.last_partial_errors = {"v4": error_tail(msg)}
            self.last_partial_failure = ["v4"]
            raise RuntimeError(msg)
        v6_tokens = list(_ip_list_tokens(v6.decode(errors="ignore")))
        if not any(not _pure_comment_line(t) for t in v6_tokens):
            msg = (f"{self.name}: v6 response has no entries; likely an "
                   "error page, existing data file kept")
            logging.getLogger(__name__).warning(
                f"x4bnet ipv6 comment-only: {msg} — keeping existing join file")
            self.last_partial_errors = {"v6": error_tail(msg)}
            self.last_partial_failure = ["v6"]
            return
        _reject_non_ip_tokens(self.name, v4_tokens + v6_tokens)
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
