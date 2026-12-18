"""Lazy CIDR / bare-IP expansion for the stream query path.

The expansion is lazy: ``total`` is computed by summing ``num_addresses``
(O(num_lines), never materialized), and iteration yields ``(idx, ip_str)``
pairs on demand. This keeps backend memory constant regardless of how large
a CIDR the user queries — a /14 (262,144 addresses) costs the same as a /24.

CIDR iteration uses ``for ip in network:`` (ALL num_addresses, including the
network and broadcast addresses), NOT ``.hosts()`` which silently drops them.
"""
import ipaddress
from typing import Iterator

from ipdb import _keys   # B3(#983):非 IP 行识别(纯库,无环)


class LazyExpansion:
    """Lazy view over expanded IP inputs.

    Attributes:
        total: total address count (sum of CIDR num_addresses + bare IPs
            + recognized non-IP key lines, #678 B3).
        invalid: count of lines that are neither valid IPv4/IPv6/CIDR nor
            a recognized key (domain / URL / hash).
        ipv6: 恒 0；保留为 SSE done 事件 `ipv6_unsupported` 字段的兼容来源
            （Q4，spec 2026-08-23 §4.1）——v6 行现已进展开计划。
        recognized: 非 IP 键行数（域名 / URL / 哈希，#678 B3 契约 §2 done
            事件的 `recognized` 键来源）。
        key_type_disabled: 按类型总开关关掉的键行数（#1371，decisions.md
            D8：不发 row、不计 total、不占序号，口径同 invalid；done 事件
            的 `key_type_disabled` 键来源，>0 才出现）。
    """

    __slots__ = ("total", "invalid", "ipv6", "recognized",
                 "key_type_disabled", "_plan")

    def __init__(self, lines):
        self.total = 0
        self.invalid = 0
        self.ipv6 = 0
        self.recognized = 0
        self.key_type_disabled = 0
        self._plan = []  # list of ("ip", str) | ("cidr", net) | ("key", _keys.Key)
        for raw in lines:
            line = raw.strip()
            if not line:
                continue
            if ":" in line:  # IPv6 hint — parse v6 ip / cidr
                try:
                    if "/" in line:
                        net = ipaddress.IPv6Network(line, strict=False)
                        self.total += net.num_addresses
                        self._plan.append(("cidr", net))
                    else:
                        addr = ipaddress.IPv6Address(line)
                        self.total += 1
                        self._plan.append(("ip", str(addr)))
                except (ipaddress.AddressValueError,
                        ipaddress.NetmaskValueError, ValueError):
                    self._recognize_or_invalid(line)
                continue
            try:
                if "/" in line:
                    net = ipaddress.IPv4Network(line, strict=False)
                    self.total += net.num_addresses
                    self._plan.append(("cidr", net))
                else:
                    addr = ipaddress.IPv4Address(line)
                    self.total += 1
                    self._plan.append(("ip", str(addr)))
            except (ipaddress.AddressValueError,
                    ipaddress.NetmaskValueError, ValueError):
                self._recognize_or_invalid(line)

    def _recognize_or_invalid(self, line: str) -> None:
        """IP 解析失败的行先试键识别（#678 设计稿 A.2），认不出才进
        invalid_lines（契约 §2：认不出的行不占序号）。能被 ipaddress
        解析的行走不到这里——IP 路径字节不变。"""
        key = _keys.recognize(line)  # line 已 strip（__init__ 入口）
        if key is not None:
            # 按类型总开关拦截(#1371,decisions.md D8):认出但该类型关着
            # → 不进 plan / total、不占 idx,只计数(与 invalid 同口径)。
            # 拦截面在父进程展开计划(内存态是唯一真源,拨动即生效);惰性
            # import(#1371 评审 P3 实写原因):LazyExpansion(lines) 没有
            # 注册表参数,读模块级缺省注册表;顶层引 _registry 会让 _cidr
            # 在 import 期依赖 _registry,故留到调用点(每次一次
            # sys.modules 查找,量级可忽略)。IP 行走不到这里,ipv4/ipv6
            # 永不被拦。
            from ipdb import _registry
            if not _registry.is_key_type_enabled(key.type):
                self.key_type_disabled += 1
            else:
                self.recognized += 1
                self.total += 1
                self._plan.append(("key", key))
        else:
            self.invalid += 1

    def __iter__(self) -> Iterator[tuple[int, str]]:
        idx = 0
        for kind, val in self._plan:
            if kind == "ip":
                yield idx, val
                idx += 1
            elif kind == "key":
                idx += 1  # 键行占一个输入序号但不产出——IP 行 idx 仍是输入行号
            else:  # cidr — iterate ALL addresses incl network + broadcast
                for ip in val:
                    yield idx, str(ip)
                    idx += 1

    def iter_keys(self) -> Iterator[tuple[int, "_keys.Key"]]:
        """非 IP 键行的 (输入序号, 键)。序号口径与 __iter__ 一致(CIDR 按
        地址数展开占号)。(#983 时键查找只在主进程做;#1197 起大片也可
        交键行池的子进程,子进程 _init_worker 自己发现键库。)"""
        idx = 0
        for kind, val in self._plan:
            if kind == "key":
                yield idx, val
                idx += 1
            elif kind == "ip":
                idx += 1
            else:  # cidr
                idx += val.num_addresses


def expand_inputs(lines: list[str]) -> LazyExpansion:
    """Expand a list of raw input lines into a lazy IP stream."""
    return LazyExpansion(lines)
