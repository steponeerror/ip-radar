"""Echelon Labs per-tag blocklists — 多子表目录源(blocklist_de 模式).

echelonlabs.co(Echelon Labs 蜜罐传感网联盟)61 个行为分标签端点,每标签
``https://echelonlabs.co/api/tag/block/<slug>`` 返回纯文本一行一 IPv4(免
认证,Vercel CDN;2026-11-22 实测)。每标签一文件目录布局,per-tag 分类
(ECHELON_MAP);同 IP 命中多标签按
exploit > brute-force > infected-system > scanner > other > blacklist
裁决 classification_type,全部认领标签名保留在 native_categories
(blocklist_de 先例)。

slug 清单(权威,2026-11-22 实测核对):站方 /tags 页 50 标签(slug 化 =
lowercase、非字母数字串折单连字符)+ 11 个遗留仍供数标签;排除上游拼写
死标签 ``web-commad-injection``。41+ 标签当日有数据(活性锚:首页 30 分钟
级条目);连接尝试类标签混大量 VPN 出口噪音(实测 x4bnet 覆盖全集合 56%),
reliability 0.70 而非更高。

许可 FLAG(2026-11-22 发现轮,用户裁定立项接受):站点只写 R&E 社区免费
层,未标注数据再分发许可——按非商用本地情报用途收。

下载契约:61 个 GET 串行(小文件走 CDN,礼貌不并发);空标签文件 = 当日
无该类攻击(合法空,blocklist_de 判例 ircbot);但**全部文件都空/失败** =
上游断供 → RuntimeError + 零替换(fail-closed 防灾难性全空清库——本源无
blocklist_de 式聚合锚列表,活性判据 = 全量非空集)。
"""
import logging
import os
from collections.abc import Iterator
from pathlib import Path

from ._base import DEFAULT_USER_AGENT, IpListSource, error_tail
from ._download import download_file, CancelToken, CancelledError
from ._rebuild_tail import covered_counts
from .._evidence import Evidence

_BASE_URL = "https://echelonlabs.co/api/tag/block"

logger = logging.getLogger(__name__)

# Echelon Labs 行为分标签 slug → IntelMQ(2026-11-22 三源批)。谱系 =
# 站方 /tags 页 50 标签 + 11 个遗留仍供数标签(见 _sources/echelon.py
# _SLUGS 注释),61 slug 闭集;站方八大类(Recon/Web-attack/Brute-force/
# Botnet/Exploit/Cve/Activity/Tooling)作参考,按行为语义映射:
# - probe/hunt/enumeration/crawl/「connection-attempt」(Activity TCP 连接
#   尝试,非凭证攻击)→ scanner;「login-attempt」/auth-attempt/
#   bruteforcer/credential-spray → brute-force(connection/login 二分 =
#   连接层 vs 凭证层,rsync smtp-auth-attempt 入 brute 系依 blocklist_de
#   "mail" 先例);
# - Outlaw/P2Pinfect/Mirai 族(botnet 类)= 已感染 drone 宿主 →
#   infected-system(URLHAUS_MAP "mirai" 先例;mirai-scanner 的宿主在跑
#   mirai 扫描,感染事实优先于当次行为);
# - exploit/Cve/Web-attack 类(RCE/auth-bypass/traversal/toolshell/
#   php2shell-tooling=webshell 工具化利用)→ exploit;
# - tls(无差别 TLS 活动遗留标签)无净槽 → other(原值由
#   native_categories 保存,SW_THREATS_MAP "abuse" 先例)。
# 测试 test_echelon.test_map_covers_all_slugs 钉 map 键 == _SLUGS(上游
# 改名/新增标签当天绊线,不静默落 other)。
ECHELON_MAP = {
    # scanner 系(Recon 探测 / 爬取 / 通用 hunt / 连接尝试)
    "admin-panel-hunt": "scanner",
    "cgi-script-hunt": "scanner",
    "cisco-asa-probe": "scanner",
    "cisco-ucm-probe": "scanner",
    "citrix-adc-gateway-probe": "scanner",
    "cms-enumeration": "scanner",
    "config-file-hunt": "scanner",
    "cpanel-probe": "scanner",
    "database-admin-hunt": "scanner",
    "enterprise-software-probe": "scanner",
    "exchange-probe": "scanner",
    "fortios-api-probe": "scanner",
    "fortios-ssl-vpn-probe": "scanner",
    "globalprotect-probe": "scanner",
    "ivanti-connect-secure-probe": "scanner",
    "mcp-server-scan": "scanner",
    "port-scan": "scanner",
    "rdp-connection-attempt": "scanner",      # Activity:TCP 连接尝试,非凭证
    "redis-connection-attempt": "scanner",
    "sharepoint-webshell-scanning": "scanner",  # 寻找已植 webshell = 探测
    "sip-register-scanner": "scanner",
    "solarwinds-probe": "scanner",
    "sonicwall-ngfw-probe": "scanner",
    "ssh-connection-attempt": "scanner",      # connection ≠ login(见上)
    "telnet-connection-attempt": "scanner",
    "tls-ssl-crawler": "scanner",
    "web-crawler": "scanner",
    "web-shell-hunt": "scanner",
    "wordpress-enumeration": "scanner",
    # brute-force 系(凭证/协议爆破)
    "iot-default-credential-attempt": "brute-force",
    "mirai-credential-spray": "brute-force",
    "mirai-default-credential-spray": "brute-force",
    "smtp-auth-attempt": "brute-force",       # SMTP 认证尝试=凭证攻击
    "smtp-bruteforcer": "brute-force",
    "ssh-bruteforcer": "brute-force",
    "ssh-login-attempt": "brute-force",       # login=凭证层,connection 异
    "telnet-bruteforcer": "brute-force",
    "telnet-login-attempt": "brute-force",
    "vnc-login-attempt": "brute-force",
    # infected-system 系(Botnet 族宿主)
    "mirai-scanner": "infected-system",
    "outlaw-botnet": "infected-system",
    "p2pinfect-botnet": "infected-system",
    # exploit 系(Web-attack/Exploit/Cve/Tooling)
    "cisco-ucm-exploit": "exploit",
    "cpanel-auth-bypass-cve-2026-41940": "exploit",
    "directory-traversal-attempt": "exploit",
    "file-upload-attempt": "exploit",
    "fortios-authentication-bypass-attempt": "exploit",
    "fortios-ssl-vpn-pre-auth-path-traversal": "exploit",
    "ivanti-epmm-exploit": "exploit",
    "path-traversal-attempt": "exploit",
    "php2shell-tooling": "exploit",           # Tooling:webshell 工具化利用
    "phpunit-rce-scan": "exploit",            # PHPUnit RCE 打点(eval-stdin)
    "router-exploit": "exploit",
    "sharepoint-active-exploitation": "exploit",
    "sharepoint-toolshell-exploit": "exploit",
    "sql-injection-attempt": "exploit",
    "thinkphp-rce": "exploit",
    "uri-parsing-exploit": "exploit",
    "web-vulnerability-exploit": "exploit",
    "wordpress-auth-bypass": "exploit",
    # other(无净槽,原值留 native_categories)
    "tls": "other",
}

# 61 slug = /tags 页 50(slug 化规则见模块 docstring)+ 11 遗留:
# web-crawler/vnc-login-attempt/uri-parsing-exploit/path-traversal-attempt/
# sharepoint-toolshell-exploit/wordpress-auth-bypass/wordpress-enumeration/
# web-shell-hunt/web-vulnerability-exploit/mirai-default-credential-spray/tls。
# 排除 web-commad-injection(上游拼写死标签)。排序 = 迭代序 =
# native_categories 记录序(确定性);测试钉 set(_SLUGS) == set(ECHELON_MAP)。
_SLUGS = [
    "admin-panel-hunt", "cgi-script-hunt", "cisco-asa-probe",
    "cisco-ucm-exploit", "cisco-ucm-probe", "citrix-adc-gateway-probe",
    "cms-enumeration", "config-file-hunt", "cpanel-auth-bypass-cve-2026-41940",
    "cpanel-probe", "database-admin-hunt", "directory-traversal-attempt",
    "enterprise-software-probe", "exchange-probe", "file-upload-attempt",
    "fortios-api-probe", "fortios-authentication-bypass-attempt",
    "fortios-ssl-vpn-pre-auth-path-traversal", "fortios-ssl-vpn-probe",
    "globalprotect-probe", "iot-default-credential-attempt",
    "ivanti-connect-secure-probe", "ivanti-epmm-exploit", "mcp-server-scan",
    "mirai-credential-spray", "mirai-default-credential-spray",
    "mirai-scanner", "outlaw-botnet", "p2pinfect-botnet",
    "path-traversal-attempt", "php2shell-tooling", "phpunit-rce-scan",
    "port-scan", "rdp-connection-attempt", "redis-connection-attempt",
    "router-exploit", "sharepoint-active-exploitation",
    "sharepoint-toolshell-exploit", "sharepoint-webshell-scanning",
    "sip-register-scanner", "smtp-auth-attempt", "smtp-bruteforcer",
    "solarwinds-probe", "sonicwall-ngfw-probe", "sql-injection-attempt",
    "ssh-bruteforcer", "ssh-connection-attempt", "ssh-login-attempt",
    "telnet-bruteforcer", "telnet-connection-attempt", "telnet-login-attempt",
    "thinkphp-rce", "tls", "tls-ssl-crawler", "uri-parsing-exploit",
    "vnc-login-attempt", "web-crawler", "web-shell-hunt",
    "web-vulnerability-exploit", "wordpress-auth-bypass",
    "wordpress-enumeration",
]

# 同 IP 多标签裁决优先级:具体攻击行为 > 泛行为 > 兜底(blocklist_de
# _PRIORITY 先例;数值小者胜)
_PRIORITY = {"exploit": 0, "brute-force": 1, "infected-system": 2,
             "scanner": 3, "other": 4, "blacklist": 5}


class EchelonSource(IpListSource):
    name = "echelon"
    # #1510 切片 1:R&E free tier only, no redistribution license stated (module FLAG 2026-11-22)
    data_license = "LicenseRef-EchelonLabs-ResearchFree"
    attribution = {"name": "Echelon Labs", "url": "https://echelonlabs.co"}
    category = "threat"
    url = ""  # unused — custom download() handles 61 tag endpoints
    url_exempt = True  # #253:url 有意空串(多端点走 _BASE_URL),护栏豁免
    filename = "echelon"  # directory name
    fields = ("is_malicious",)
    classification_type = "blacklist"   # 兜底(映射外 slug,当前 61 全覆盖)
    verdict = "malicious"
    stale_days = 3     # 持续滚动无内部 ts;活性证据 = 首页 30 分钟级条目
    reliability = 0.70  # 第一方传感网;连接尝试类混 VPN 出口噪音(见 docstring)
    authoritative_for = ()
    provenance_tier = "A"     # A=官方一手(S21):Echelon Labs 官方 API 直接发布
    honeypot_methodology = True   # 蜜罐传感网采集(S33;k_nonhoneypot 剔除)
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)

    def __init__(self, data_dir: Path, selected_tags: list[str] | None = None):
        self._tags = selected_tags or list(_SLUGS)
        super().__init__(data_dir=data_dir)
        self._path = data_dir / "echelon"   # directory, not file
        self._files = [self._path / f"{slug}.txt" for slug in self._tags]

    @property
    def download_host(self) -> str | None:
        return "echelonlabs.co"

    def download(self, token: CancelToken | None = None) -> None:
        """两阶段批量下载(blocklist_de 模式):逐标签抓 ``<slug>.txt.dl``
        scratch → 全量空门裁决后统一 os.replace 落地(空文件照落)。

        空文件语义(bare-IP 列表,blocklist_de 判例):单标签 200 空 = 当日
        无该类攻击,合法空。fail-closed 判据(本源无聚合锚):**全部标签**
        空或失败 = 上游断供 → scratch 全清、零替换、RuntimeError(防下轮
        rebuild 静默清库)。单标签抓取异常容忍:旧文件保留、记名
        last_partial_failure(SA-F1 部分失败梯),cancel 直 raise。"""
        self._path.mkdir(parents=True, exist_ok=True)
        landed: list[tuple[Path, Path]] = []   # (scratch, dest) 待裁决
        failed: list[str] = []
        errors: dict[str, str] = {}   # #880 修批 P2-1:家名 → 错误尾摘(同轮语义)
        try:
            for slug in self._tags:
                if token is not None and token.is_cancelled():
                    raise CancelledError(f"{self.name} download cancelled")
                dest = self._path / f"{slug}.txt"
                scratch = dest.with_name(dest.name + ".dl")
                logger.info(f"Downloading echelon/{slug}...")
                try:
                    download_file(f"{_BASE_URL}/{slug}", scratch, token=token,
                                  headers={"User-Agent": DEFAULT_USER_AGENT})
                    # #1931 下载期守卫(#1925 同一把尺):scratch 非空但
                    # 数据行不全为 IP/网段 = 200-OK 报错页,这份按「抓取
                    # 异常的子标签」同一处置(走 except 分支记 failed/
                    # errors、旧文件保留);合法空(0 字节)语义与全空
                    # fail-closed 判据不动。无开关。
                    raw = scratch.read_bytes()
                    if raw.strip():
                        # #1956(review-1955 P1-1 盘点):单标签只有注释
                        # 行 = 这一份抓取异常的子标签同一处置(走 except
                        # 记 failed/errors、旧文件保留、不进 landed):守卫
                        # 对纯注释零词即过,这里在同一个惰性通道里数非纯
                        # 注释词,一遍扫完,与基类 download 的零条目判
                        # (#1951 回修)同一把尺 _pure_comment_line。合法空
                        # (0 字节)语义不动。无开关。
                        from ._base import (
                            _ip_list_tokens, _pure_comment_line,
                            _reject_non_ip_tokens)

                        def _guard_tokens(text):
                            seen_data = 0
                            for t in _ip_list_tokens(text):
                                if not _pure_comment_line(t):
                                    seen_data += 1
                                yield t
                            if not seen_data:
                                raise RuntimeError(
                                    f"{self.name}/{slug}: no entries "
                                    "parsed; likely an error page, existing "
                                    "data file kept")
                        _reject_non_ip_tokens(
                            f"{self.name}/{slug}",
                            _guard_tokens(raw.decode(errors="ignore")))
                    landed.append((scratch, dest))
                except CancelledError:      # 取消不折进 failed(#1022,#835 判例):原样上抛、清 scratch,旧文件不动
                    scratch.unlink(missing_ok=True)
                    raise
                except Exception as e:
                    failed.append(slug)
                    errors[slug] = error_tail(e)   # #880 修批 P2-1
                    logger.warning(
                        f"Failed to download echelon/{slug}: {e} "
                        f"— keeping existing file")
                    scratch.unlink(missing_ok=True)
            # #920 修批 P1-1(2026-12-06):清单覆写从 try 尾(raise 之
            # 后)上移到 fail-closed 判空之前 —— 原来全挂/全空 raise 路
            # 径跳过赋值,读端拿到的是上一轮残留(回声不是印证)。空
            # 200 的家也计入本轮失败(所有者裁:本轮真失败要留痕):
            # fail-closed 分支里补进 failed、尾摘记 "empty response";
            # 单标签合法空(其余家有货,不进 fail-closed 分支)仍不计
            # (宁少算)。绑的是同一个列表对象,分支里的 append 对读端
            # 可见。
            self.last_partial_failure = failed
            self.last_partial_errors = errors   # #880 修批 P2-1:同轮覆写
            if not any(s.read_bytes().strip() for s, _ in landed):
                for scratch, dest in landed:
                    scratch.unlink(missing_ok=True)
                    failed.append(dest.stem)            # 空 200 也算本轮真失败
                    errors[dest.stem] = "empty response"
                raise RuntimeError(
                    f"echelon: all {len(self._tags)} tag files empty or "
                    f"failed — upstream appears dead, keeping existing data "
                    f"(fail-closed)")
            for scratch, dest in landed:
                os.replace(scratch, dest)      # 合法空 0 字节照落
        except CancelledError:
            for scratch, _ in landed:          # 已抓未裁决 scratch 不残留
                scratch.unlink(missing_ok=True)
            raise

    def _member_rows(self) -> Iterator[tuple[str, str, str]]:
        """行级成员流:(网段串, classification_type, 标签 slug)(#1672,
        design-1506 §5.2):原 rebuild 读循环逐字抽出(ip_network → 噪声
        闸),rebuild 消费它做优先级裁决与累积;member_networks 投影网段
        串。噪声闸记账(gate.flush)挂在生成器 finally(同 #1670 基类
        抽法)。"""
        import ipaddress as _ipa
        from ._rebuild_tail import InfraNoiseGate
        gate = InfraNoiseGate(self.name, self.infra_noise_filter)
        try:
            for slug in self._tags:
                p = self._path / f"{slug}.txt"
                if not p.exists():
                    continue
                cls = ECHELON_MAP.get(slug, "blacklist")
                with open(p, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        try:
                            parsed = _ipa.ip_network(line, strict=False)
                        except (ValueError, _ipa.AddressValueError,
                                _ipa.NetmaskValueError):
                            continue
                        # 载入期基础设施过滤(#183/#291;#567 覆写 rebuild 接线)
                        if gate.blocks(parsed):
                            continue
                        yield str(parsed), cls, slug
        finally:
            gate.flush()   # 排除留痕(#183;B/C 车道同位:提交前)

    def member_networks(self) -> Iterator[str]:
        """成员网段生成器(#1672,design-1506 §5.2):_member_rows 的
        网段串投影(跨标签重复行按文件序重复出现);rebuild 与采样共用
        同一份「谁是成员」事实。"""
        for net_str, _cls, _slug in self._member_rows():
            yield net_str

    def rebuild(self, progress=None) -> int:
        """重建 LMDB(唯一重建入口)。多标签累积(blocklist_de 模式):同
        CIDR 按优先级裁决 classification_type,全部认领标签名进
        native_categories(_SLUGS 序)。

        #1672:读循环收进 _member_rows()(经 member_networks 同一底);
        本方法只剩优先级裁决、累积与提交。commit_dual_family 沿旧代码
        在函数体内延迟 import(#1672:模块级绑定会逃过提交期 spy 与
        单测 monkeypatch——字节级一致门实测 records=0 假象,2026-12-20)。"""
        from ._lmdb import commit_dual_family, raw_signature
        if not self._path.exists():
            return 0
        # #675 返工必改 1:先读后提交(同 blocklist_de),签名在读循环
        # 之前预取,读窗口纳入守卫。
        raw_sig0 = raw_signature(self._path, self._data_files)

        # cidr -> {"classification_type": ..., "native_categories": [...]}
        acc: dict[str, dict] = {}
        for net, cls, slug in self._member_rows():
            if net in acc:
                cur = acc[net]
                if _PRIORITY[cls] < _PRIORITY[cur["classification_type"]]:
                    cur["classification_type"] = cls
                if slug not in cur["native_categories"]:
                    cur["native_categories"].append(slug)
            else:
                acc[net] = {"classification_type": cls,
                            "native_categories": [slug]}

        records = [
            (cidr, [Evidence(
                classification_type=info["classification_type"],
                verdict=self.verdict,
                reliability=self.reliability,
                native_categories=info["native_categories"],
            ).to_dict()])
            for cidr, info in acc.items()
        ]

        cov4, cov6 = covered_counts(acc)
        return commit_dual_family(
            self, records, cov4=cov4, cov6=cov6, progress=progress,
            raw_sig0=raw_sig0)   # #675 返工必改 1:读前预取签名透传

    def _data_files(self) -> list[Path]:
        # #465 卡16:目录型源只声明数据文件清单,新鲜度算法统一走基类
        # health() → _freshness(本类旧 health() 覆写与基类算法逐字段
        # 等价,已删;工单验收含改前改后 health() 逐字段比对)。
        return list(self._files)
