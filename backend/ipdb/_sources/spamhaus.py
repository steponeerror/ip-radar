"""Spamhaus DROP list — IpListSource subclass.

License: free for any use, but credit to The Spamhaus Project required and
date/© text must stay with the data (DROP page; see class-body note for
the not-yet-implemented part).
"""
from collections.abc import Iterator

from ._base import IpListSource, error_tail
from ._download import (
    CancelToken, CancelledError, atomic_write_bytes, redact_url,
    redact_url_in_text)


class SpamhausSource(IpListSource):
    name = "spamhaus"
    # #1510 切片 1:DROP 页 https://www.spamhaus.org/drop/ 条款:free for
    # any use, credit to The Spamhaus Project required and date/© text must
    # stay with the data(export-repo PR #12 记录 verified 2026-12-19)。
    # 残余风险(#1520 评审 P3-6):「date/© 须随数据」尚未落地 —— attribution
    # 未填 text,导出侧(切片 2/4)消费本声明时必须把 DROP 文件自带的日期与
    # © 行随行带出,或在此之前把 © 串补进 text;现在两处都没做。
    data_license = "LicenseRef-Spamhaus-Drop"
    attribution = {"name": "The Spamhaus Project", "url": "https://www.spamhaus.org/drop/"}
    category = "threat"
    url = "https://www.spamhaus.org/drop/drop.txt"
    filename = "spamhaus_drop.txt"
    fields = ("is_malicious",)
    classification_type = "blacklist"
    verdict = "malicious"
    stale_days = 1
    reliability = 0.90
    authoritative_for = ()               # SM-F1:is_malicious 无证据键生产者(幻影轴),不声明
    provenance_tier = "A"                 # A=官方一手(S21):Spamhaus DROP 官方发布

    _V6_URL = "https://www.spamhaus.org/drop/dropv6.txt"
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    # #1443:去重率 1.001(键/载荷 1,762/1,763),sbl_id 结构性唯一;两臂
    # 同输入实测纪元 v4 327,680→266,240 字节(−18.8%)、v6
    # 40,960→32,768(−20.0%)。覆写 rebuild 尾部走 commit_dual_family 从
    # owner 读本属性,翻属性即生效。读数:docs/reports/2026-12-19-1443-dedup-roster/readings.md
    intern_payloads = False

    def download(self, token: CancelToken | None = None, *,
                 http_get=None) -> None:
        """双 URL 拉取拼接单文件(spec §5.1)。F-4:任一兄弟失败 → 不写
        缺半边的覆盖(旧 join 文件字节级保留),失败侧记
        self.last_partial_failure(["v4"]/["v6"],scheduler 对 v6 走 done-但-
        部分失败 backoff);v4 失败/两路全挂 raise 走既有退避。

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
                f"spamhaus dropv6 fetch failed: {e} — keeping existing join file")
            # #880 修批 P2-1:尾摘随家名记入(与 x4bnet_vpn 同式)。v4
            # 分支自 #922 起同样记入(旧注「任务面不吃 partial,故只记
            # v6 这路」的口径已随 #916/#920 逐家落卷过时)。#927:与 v4
            # 分支同口径先过 redact_url_in_text(消费端再脱敏一遍,幂等)。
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
        # spamhaus_drop.txt 1,870 行,含 dropv6 段;dropv6 空体本就按
        # 失败计),没有「一路合法为空」的情形,取整次不写盘口径。
        # 无开关。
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
                f"spamhaus dropv6 comment-only: {msg} — keeping existing join file")
            self.last_partial_errors = {"v6": error_tail(msg)}
            self.last_partial_failure = ["v6"]
            return
        _reject_non_ip_tokens(self.name, v4_tokens + v6_tokens)
        atomic_write_bytes(self._path, v4 + v6)

    def _member_rows(self) -> Iterator[tuple[str, str]]:
        """行级成员流:(网段串, sbl_id)(#1672,design-1506 §5.2):原
        rebuild 读循环逐字抽出(剥 `;` 尾取 SBL 案号 → ip_network → 噪声
        闸),rebuild 消费它装配 Evidence;member_networks 投影网段串。
        噪声闸记账(gate.flush)挂在生成器 finally(同 #1670 基类抽法)。"""
        import ipaddress as _ipa
        from ._rebuild_tail import InfraNoiseGate
        gate = InfraNoiseGate(self.name, self.infra_noise_filter)
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    sbl_id = ""
                    if ";" in line:
                        line, _, tail = line.partition(";")
                        line = line.strip()
                        tail = tail.strip()
                        if tail.startswith("SBL"):
                            sbl_id = tail.split()[0]
                    if not line:
                        continue
                    try:
                        net = _ipa.ip_network(line, strict=False)
                    except (ValueError, _ipa.AddressValueError,
                            _ipa.NetmaskValueError):
                        continue
                    # 载入期基础设施过滤(#183/#291;#567 覆写 rebuild 接线)
                    if gate.blocks(net):
                        continue
                    yield str(net), sbl_id
        finally:
            gate.flush()   # 排除留痕(#183;B/C 车道同位:提交前)

    def member_networks(self) -> Iterator[str]:
        """成员网段生成器(#1672,design-1506 §5.2):_member_rows 的
        网段串投影;rebuild 与采样共用同一份「谁是成员」事实。"""
        for net_str, _sbl_id in self._member_rows():
            yield net_str

    def rebuild(self, progress=None) -> int:
        """重建 LMDB。覆写基类：保留 `;` 后的 SBL 案件编号 → extra.sbl_id
        （基类直接截断丢弃）。

        #1672:读循环收进 _member_rows()(经 member_networks 同一底);
        本方法只剩证据装配与提交。"""
        from ._lmdb import commit_dual_family, raw_signature
        from ._rebuild_tail import covered_counts
        from .._evidence import Evidence
        if not self._path.exists():
            return 0
        # #684:先整读进 records 再提交(#675 同款读窗口缺口),读循环
        # 之前预取签名经 raw_sig0 传下去。
        raw_sig0 = raw_signature(self._path, self._data_files)
        records = []
        covered = []
        for net_str, sbl_id in self._member_rows():
            ev = Evidence(
                classification_type=self.classification_type,
                verdict=self.verdict,
                reliability=self.reliability,
                extra={"sbl_id": sbl_id} if sbl_id else None,
            ).to_dict()
            records.append((net_str, [ev]))
            covered.append(net_str)
        cov4, cov6 = covered_counts(covered)
        return commit_dual_family(
            self, records, cov4=cov4, cov6=cov6, progress=progress,
            raw_sig0=raw_sig0)   # #684:读前预取签名透传
