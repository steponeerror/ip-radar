"""Tor exit addresses source — IpListSource with custom parse_raw.

归一化文件行形态：`ip[,ts]`（ts 为 ExitAddress 行内时间戳，空格已转 T）；
无 ts 行兼容（仅 ip）。
"""
import ipaddress
import re
from collections.abc import Iterator

from ._base import IpListSource


_EXIT_ADDR_RE = re.compile(r"^ExitAddress\s+(\S+)(?:\s+(\S+ \S+))?")


class TorExitSource(IpListSource):
    name = "tor_exits"
    # #1622 数据许可声明(Tor exit list 公开发布,分发条款未入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "The Tor Project", "url": "https://www.torproject.org"}
    # 上游唯一时间 = 最近一次出现在出口列表(#523 裁决 Q27):只写
    # last_seen,不写 first_seen(旧行为同值双填,分数不变)。
    single_timestamp_means = "last_seen"
    category = "asset"
    url = "https://check.torproject.org/exit-addresses"
    filename = "tor-exit-addresses.txt"
    fields = ("is_tor",)
    classification_type = "tor"
    verdict = "suspicious"
    stale_days = 1
    reliability = 0.95
    authoritative_for = ("is_tor",)
    provenance_tier = "A"                 # A=官方一手(S21):Tor Project 官方出口列表
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测

    @staticmethod
    def _net_str(line: str):
        """数据行「ip[,ts]」→ 网段串(v4 补 /32、v6 补 /128,strict=False);
        解析不了返回 None。原 _member_rows 读循环逐字抽出(#1931):
        _member_rows 与 _guard_token 共用这个小助手,守卫取词与重建
        读循环不可能漂移。"""
        import ipaddress as _ipa
        ip, _, _ts = line.partition(",")
        try:
            net = _ipa.ip_network(
                f"{ip.strip()}/{'128' if ':' in ip else '32'}",
                strict=False)
        except (ValueError, _ipa.AddressValueError,
                _ipa.NetmaskValueError):
            return None
        return str(net)

    def _guard_token(self, entry: str) -> str:
        """下载期守卫取词(#1931):数据行是「ip[,ts]」归一化形,守卫取的
        词换算成网段串(与 _member_rows 同一助手);解析不了原样返回,
        由 _list_line_is_ip 拒掉。"""
        net_str = self._net_str(entry)
        return net_str if net_str is not None else entry

    def parse_raw(self, raw: bytes) -> list[str]:
        ips = []
        for line in raw.decode(errors="ignore").splitlines():
            m = _EXIT_ADDR_RE.match(line)
            if m:
                try:
                    ipaddress.ip_address(m.group(1))   # 版本感知(v6 ExitAddress 也收)
                except (ipaddress.AddressValueError, ValueError):
                    continue
                ts = m.group(2).replace(" ", "T") if m.group(2) else ""
                ips.append(f"{m.group(1)},{ts}" if ts else m.group(1))
        return ips

    def _member_rows(self) -> Iterator[tuple[str, str]]:
        """行级成员流:(网段串, ts)(#1672,design-1506 §5.2):原 rebuild
        读循环逐字抽出(剥 ts → 补 /32 → 噪声闸),rebuild 消费它装配
        per-row Evidence;member_networks 投影网段串。噪声闸记账
        (gate.flush)挂在生成器 finally(同 #1670 基类抽法)。"""
        import ipaddress as _ipa
        from ._rebuild_tail import InfraNoiseGate
        gate = InfraNoiseGate(self.name, self.infra_noise_filter)
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    ip, _, ts = line.partition(",")
                    net_str = self._net_str(line)
                    if net_str is None:
                        continue
                    net = _ipa.ip_network(net_str)   # str(net) == net_str
                    # 载入期基础设施过滤(#183/#291;#567 覆写 rebuild 接线)
                    if gate.blocks(net):
                        continue
                    yield str(net), ts.strip()
        finally:
            gate.flush()   # 排除留痕(#183;B/C 车道同位:提交前)

    def member_networks(self) -> Iterator[str]:
        """成员网段生成器(#1672,design-1506 §5.2):_member_rows 的
        网段串投影;rebuild 与采样共用同一份「谁是成员」事实。"""
        for net_str, _ts in self._member_rows():
            yield net_str

    def rebuild(self, progress=None) -> int:
        """重建 LMDB。覆写基类：文件行为 `ip[,ts]`（parse_raw 归一化产物），
        ts → last_seen（per-row，基类单一 insert_data 不支持）。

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
        for net_str, ts in self._member_rows():
            ev = Evidence(
                classification_type=self.classification_type,
                verdict=self.verdict,
                reliability=self.reliability,
                is_tor=True,
                native_types={"is_tor": "TOR"},
                last_seen=ts or None,   # 单时间源只写 last_seen(#523)
            ).to_dict()
            records.append((net_str, [ev]))
            covered.append(net_str)
        cov4, cov6 = covered_counts(covered)
        return commit_dual_family(
            self, records, cov4=cov4, cov6=cov6, progress=progress,
            raw_sig0=raw_sig0)   # #684:读前预取签名透传
    def get_insert_data(self) -> dict:
        from .._evidence import Evidence
        return Evidence(
            classification_type=self.classification_type,
            verdict=self.verdict,
            reliability=self.reliability,
            is_tor=True,
            native_types={"is_tor": "TOR"},
        ).to_dict()
