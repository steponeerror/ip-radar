"""ProtonVPN server list — IpListSource subclass.

Proton-published VPN server IPs (entry + exit columns), mirrored by
github.com/mthcht/awesome-lists. parse_raw flattens the CSV into a deduped
bare-IP list at download time; server country columns are left to the
authoritative geo axis. ``is_vpn`` asset statement with "ProtonVPN" native
label (x4bnet_vpn precedent); is_vpn authority stays with x4bnet. Second
independent vpn witness → breaks the vpn corroboration monopoly without
touching the axis authority.

#1677 撤源第一步(2026-12-21 所有者裁 Q19;处置口径 =
doc/SOURCE-ADMISSION.md §3,只做可逆登记,不删代码、不改源数):
上游镜像 mthcht/awesome-lists 的 ProtonVPN 名单 2025-04-10 起停更
(gh api 实测最后一次提交 2025-04-10T00:18:12Z),根因 = Proton 给
api.protonmail.ch/vpn/logicals 加了客户端头校验(无头 400
"Missing x-pm-appversion header",版本校验 5003,2026-12-21 实测,
调查全文见 docs 仓 research-1677-causes.md §2.3)——本源 2026-09
收录时的「updated daily」声明自收录第一天起就不成立,拉进来的一直
是静态快照。2026-12-21 所有者裁按 §3 停用 / 撤源;is_vpn 覆盖由 x4bnet_vpn(权威)
/ az0_vpn_ip / nordvpn 顶着,protonvpn 只占第二证人位,撤源风险低。
撤源五步(删代码 → 清盘 ipdb._purge_removed_source → 重冻评估考题
→ 同步源数字与手册 → CHANGELOG 死因条)在 #1677 工单与 docs 仓
research-1677-causes.md §2.3 逐条列为后续;保留四样(哈希留档 / alerts.db 流水 / 死因条 / 事实包)
按 §3.3 不受撤源影响。
"""
from ._base import IpListSource


class ProtonVPNSource(IpListSource):
    name = "protonvpn"
    # #1741 数据许可声明(MIT,镜像面;证据 = mthcht/awesome-lists 仓 license=MIT(gh api
    # repos/mthcht/awesome-lists/license 实核;本源数据面 = 该仓 mirror,2025-04-10 起停更(#1677),
    # 查证 2026-12-21)
    data_license = "MIT"
    attribution = {"name": "mthcht/awesome-lists", "url": "https://github.com/mthcht/awesome-lists"}
    category = "asset"
    url = ("https://raw.githubusercontent.com/mthcht/awesome-lists/main/"
           "Lists/VPN/ProtonVPN/protonvpn_ip_list.csv")
    filename = "protonvpn.csv"
    fields = ("is_vpn",)
    classification_type = "proxy"        # no vpn vocab slot; x4bnet_vpn precedent
    verdict = "suspicious"
    stale_days = 7
    reliability = 0.75                   # provider-official data via mirror; mirror stalled since 2025-04-10 (#1677, module docstring)
    authoritative_for = ()
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)

    def parse_raw(self, raw: bytes) -> list[str]:
        """CSV ``src_ip_entry,src_ip_exit,cc,cc`` → deduped bare IPs."""
        out: list[str] = []
        seen: set[str] = set()
        for line in raw.decode(errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith(("src_ip", "#")):
                continue                 # header / comments
            cols = line.split(",")
            for col in cols[:2]:         # entry + exit IPs
                ip = col.strip()
                if ip and ip not in seen:
                    seen.add(ip)
                    out.append(ip)
        return out

    def get_insert_data(self) -> dict:
        from .._evidence import Evidence
        return Evidence(
            classification_type=self.classification_type,
            verdict=self.verdict,
            reliability=self.reliability,
            is_vpn=True,
            native_types={"is_vpn": "ProtonVPN"},
        ).to_dict()
