"""Tor exit addresses source — IpListSource with custom parse_raw.

归一化文件行形态：`ip[,ts]`（ts 为 ExitAddress 行内时间戳，空格已转 T）；
无 ts 行兼容（仅 ip）。
"""
import ipaddress
import re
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

    def rebuild(self, progress=None) -> int:
        """重建 LMDB。覆写基类：文件行为 `ip[,ts]`（parse_raw 归一化产物），
        ts → last_seen（per-row，基类单一 insert_data 不支持）。"""
        import ipaddress as _ipa
        from ._lmdb import commit_dual_family, raw_signature
        from ._rebuild_tail import InfraNoiseGate, covered_counts
        from .._evidence import Evidence
        if not self._path.exists():
            return 0
        # #684:先整读进 records 再提交(#675 同款读窗口缺口),读循环
        # 之前预取签名经 raw_sig0 传下去。
        raw_sig0 = raw_signature(self._path, self._data_files)
        # 载入期基础设施过滤(语义与接线要求见 _rebuild_tail.InfraNoiseGate docstring;#567 覆写 rebuild 接线,今天显式 False,行为不变)。
        gate = InfraNoiseGate(self.name, self.infra_noise_filter)
        records = []
        covered = []
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                ip, _, ts = line.partition(",")
                try:
                    net = _ipa.ip_network(
                        f"{ip.strip()}/{'128' if ':' in ip else '32'}",
                        strict=False)
                except (ValueError, _ipa.AddressValueError,
                        _ipa.NetmaskValueError):
                    continue
                # 载入期基础设施过滤(#183/#291;#567 覆写 rebuild 接线)
                if gate.blocks(net):
                    continue
                ev = Evidence(
                    classification_type=self.classification_type,
                    verdict=self.verdict,
                    reliability=self.reliability,
                    is_tor=True,
                    native_types={"is_tor": "TOR"},
                    last_seen=ts.strip() or None,   # 单时间源只写 last_seen(#523)
                ).to_dict()
                records.append((str(net), [ev]))
                covered.append(str(net))
        cov4, cov6 = covered_counts(covered)
        gate.flush()   # 排除留痕(#183;B/C 车道同位:提交前)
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
