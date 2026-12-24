"""Dataplane.org sensor signals — Source subclass (multi-signal, per-row class).

dataplane.org (an NFP) publishes per-signal rolling 7-day lists of source IPs
that contacted its sensors. This source merges six of them into one feed (eight since 2026-09-05,
eleven since 2026-11-30):

  sshpwauth    — IPs attempting SSH password auth        → brute-force
  telnetlogin  — IPs attempting Telnet login             → brute-force
  dnsrd        — IPs sending recursive DNS queries       → scanner
  sipquery     — SIP probe / enumeration attempts        → brute-force
  sipregistration — SIP registration attempts            → brute-force
  smtpgreet    — IPs greeting SMTP servers (connection)  → scanner
  smtpdata     — SMTP clients sending DATA (actual payload    → spam
                 delivery, spam-cannon signature; deliberate
                 divergence from IntelMQ parser's scanner)
  ntpmode7     — source IPs SENDING monlist requests        → scanner
                 (probers scanning for DDoS amplifiers, per the file
                 header's own wording — NOT the probed open NTP servers,
                 which dataplane does not list; 2026-09-05 fix, was
                 misread victim-side as vulnerable-system)
  dnsrdany     — IPs sending recursive DNS IN ANY queries   → scanner
                 (DNS enumeration / probing, dnsrd 的子类;#686。注意:dnsrdany
                 全量 99.4% 的条目来自一个云上 AS——AS396982 GOOGLE-CLOUD-PLATFORM
                 36,574/36,812(2026-11-30 全量实测),与 dnsrd 的 k.root 误列判例
                 同类画像:云上的 DNS ANY 扫描源和「伪造源反射打传感器」难分。
                 数据如实入库,不按 AS 过滤;infra_noise_filter 照既有开关)
  sshclient    — IPs performing SSH client protocol negotiations → scanner
                 (只到协议协商/版本横幅,没到试密码;smtpgreet 档,不是
                 sshpwauth 档,#686 主人裁)
  vncrfb       — IPs initiating VNC remote frame buffer sessions → scanner
                 (主动发起 VNC/RFB 会话,探测行为;排他率仅 ~17%,回声为主,
                 #686 主人令「都做」顺手带上)

Each file is pipe-delimited with a fixed shape:

    ASN | ASname | IP | lastseen | category

`download()` fetches every signal and concatenates them into one file (the
`category` column carries the signal, so per-row classification survives the
merge). `harvest()` splits on `|`, validates the IP, normalizes the category via
`DATAPLANE_MAP`, and yields one Evidence per row carrying ASN / AS-name /
last-seen — metadata the existing brute-force/scanner sources don't provide.

Free for non-commercial use only (per the file header); the tool downloads at
runtime and does not redistribute the data.
"""
import ipaddress
import logging

from .._source_base import Source, error_tail
from ._base import _pure_comment_line
from .._evidence import Evidence
from .._classification import normalize
from ._download import CancelToken, CancelledError, atomic_write_bytes

logger = logging.getLogger(__name__)


# dataplane.org signal → IntelMQ. sshpwauth/telnetlogin are credential
# brute-force against the sensor; dnsrd = source IPs sending recursive DNS
# queries (probing), not open resolvers — scanner, not misconfiguration.
DATAPLANE_MAP = {
    "sshpwauth": "brute-force",
    "telnetlogin": "brute-force",
    "dnsrd": "scanner",
    "sipquery": "brute-force",          # SIP 探测(telnetlogin 先例)
    "sipregistration": "brute-force",   # SIP 注册尝试
    "smtpgreet": "scanner",             # SMTP 问候连接(dnsrd 先例)
    "smtpdata": "spam",                 # DATA = 实际投递报文体(非 EXPN/RCPT
                                        # 探测)。与 IntelMQ 官方 parser 的
                                        # scanner 是有意分歧:文件头实测
                                        # "SMTP clients sending DATA commands",
                                        # 垃圾邮件大炮特征,RSIT spam 定义
                                        # (spam infrastructure)更贴合。
    "ntpmode7": "scanner",              # 文件头实测:"source IP addresses
                                        # ... sending NTP mode 7 requests"
                                        # ——探测方(扫 monlist 找放大器),
                                        # 非被探测的开放 NTP。RSIT DDoS
                                        # Amplifier 定义对象是被探测服务,
                                        # dataplane 不列它们(2026-09-05 修正,
                                        # 曾误读 victim 侧归 vulnerable-system)
    "dnsrdany": "scanner",              # 文件头实测 "sending recursive DNS IN ANY
                                        # queries"——dnsrd 的子类(ANY 类型递归
                                        # 查询,DNS 枚举/探测手法),照 dnsrd 归
                                        # scanner。#686
    "sshclient": "scanner",             # 文件头实测 "performing SSH client
                                        # protocol negotiations"——只到协议协商
                                        # (版本横幅),没到试密码;smtpgreet 档,
                                        # 不是 sshpwauth 档(#686 主人定)
    "vncrfb": "scanner",                # 文件头实测 "initiating VNC remote frame
                                        # buffer sessions"——主动发起 VNC/RFB
                                        # 会话,探测行为照 dnsrd/smtpgreet 档
                                        # 归 scanner。#686
}


def _count_signal_entries(data: bytes) -> int:
    """#1964:一段 signal 体里 harvest 收得下的行数(非纯注释、≥5 个
    | 分列、第 3 列可解析 IP);守卫与 harvest 同一解析器,不另写一套。"""
    n = 0
    for line in data.decode("utf-8", errors="ignore").splitlines():
        if not line.strip() or _pure_comment_line(line):
            continue
        cols = [p.strip() for p in line.split("|")]
        if len(cols) < 5:
            continue
        try:
            ipaddress.ip_address(cols[2])
        except ValueError:
            continue
        n += 1
    return n


class DataplaneSource(Source):
    name = "dataplane"
    # #1510 切片 1:signal file header: "free for non-commercial use ONLY"; no redistribution (module note 2026-12-20; export-repo PR #12 verified 2026-12-19)
    data_license = "LicenseRef-Dataplane-NC-Only"
    attribution = {"name": "Dataplane", "url": "https://dataplane.org"}
    # 上游唯一时间 = 最近一次出现(#523 裁决 Q27):只写 last_seen,不写 first_seen。
    single_timestamp_means = "last_seen"
    category = "threat"
    url = "https://dataplane.org/"
    filename = "dataplane.txt"
    fields = ("is_malicious",)
    classification_type = "brute-force"   # default; harvest overrides per row
    verdict = "malicious"
    stale_days = 1                        # hourly refresh
    reliability = 0.70
    authoritative_for = ()
    # 载入期排除 infra_services curated 单址集(issue #183/ADR 0008 同族;
    # 判例 2026-10-29-ruling-kroot-dataplane-dnsrd(docs/ops/precedents/,
    # 2026-10-29 人裁):k.root 193.0.14.129 被 dnsrd 信号指控——根服不
    # 主动扫描,系伪造源反射假象打传感器的典型画像,真误列,与 cps/
    # tweetfeed 同律;实测刷新后 dataplane.txt 全量 curated 命中恰此
    # 1 行(dnsrd)。数据文件零改写,关 IP_RADAR_INFRA_NOISE_FILTER
    # 重建即复原。
    infra_noise_filter = True
    # #667:载荷去重率 0.935/0.952(v4/v6,2026-11-30 主检出真纪元量得,
    # 文档仓 docs/reports/2026-11-29-lookup-parallel/658/dev/ 下的 dedup_table.py
    # 同口径)≥ 0.9 → 证据内联,不字典化;读数出处(文档仓,不入主仓;数字记在工单 #667)
    # docs/reports/2026-11-29-lookup-parallel/667/work-log.md。
    intern_payloads = False
    # #704 PR3b':批量写法。内联源无描述符键,翻了安全:乱序(v4 82.9%
    # / v6 94.4% 有序,fact-pack-pr3bprime.md §2.1)→ 追加条件「新键 >
    # 库中最大键」只在新最大键处成功;乱序源不开 records_sorted(开了
    # 也只有新最大键处尝试,无收益,徒增回退计数)。本票读数(提交
    # 配置,不开 sorted):时间 1.10×(3.35→3.67s)、产物 ±0、逐键 SAME
    # (704-pr3bprime/work-log-impl.md 对拍表);pr3bprime §2.2 的
    # 0.88×/+0.2% 是 records_sorted=True 配置的读数,不是本配置。
    rebuild_write_mode = "batched"

    SIGNALS = {
        "sshpwauth": "https://dataplane.org/signals/sshpwauth.txt",
        "telnetlogin": "https://dataplane.org/signals/telnetlogin.txt",
        "dnsrd": "https://dataplane.org/signals/dnsrd.txt",
        "sipquery": "https://dataplane.org/signals/sipquery.txt",
        "sipregistration": "https://dataplane.org/signals/sipregistration.txt",
        "smtpgreet": "https://dataplane.org/signals/smtpgreet.txt",
        "smtpdata": "https://dataplane.org/signals/smtpdata.txt",
        "ntpmode7": "https://dataplane.org/signals/ntpmode7.txt",
        # 新信号放表尾:顺序就是下载顺序,旧 8 份的拼接顺序不变(#686)
        "dnsrdany": "https://dataplane.org/signals/dnsrdany.txt",
        "sshclient": "https://dataplane.org/signals/sshclient.txt",
        "vncrfb": "https://dataplane.org/signals/vncrfb.txt",
    }

    def download(self, token: CancelToken | None = None) -> None:
        """逐信号拉取 join 单文件(SA-F1):成功 parts join 原子写 + 失败信号
        记 self.last_partial_failure;全挂 raise。join 文件无法新旧混合,
        部分失败的缩水窗口由 scheduler 的 done-但-部分失败 backoff 封顶
        (1h→2h→4h→8h→12h 逐次翻倍退避梯,封顶 12h,非整个 stale 周期;
        计划已裁)。"""
        self._data_dir.mkdir(parents=True, exist_ok=True)
        parts: list[bytes] = []
        failed: list[str] = []
        errors: dict[str, str] = {}   # #880 修批 P2-1:家名 → 错误尾摘(同轮语义)
        zero_entry: list[str] = []    # #1964:200-OK 但零条目的路
        for name, url in self.SIGNALS.items():
            # #850:每家开抓前查一次令牌并传进 _http_get(#835 同款);
            # CancelledError 不折进 failed(折进去 = 吞取消,cn_isp 同判例)。
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            try:
                data = self._http_get(url, token=token)
            except CancelledError:
                raise
            except Exception as e:
                logger.warning(f"dataplane {name} fetch failed: {e}")
                failed.append(name)
                errors[name] = error_tail(e)   # #880 修批 P2-1
                continue
            if not data.strip():
                logger.warning(f"dataplane {name}: empty response")
                failed.append(name)
                errors[name] = "empty response"   # #880 修批 P2-1(malicious_ip 同式)
                continue
            # #1964:200-OK 非空体也可能是纯注释/错误页;0 条可解析行 =
            # 这一路抓取失败(#1956/#1962 同一口径,同一把尺
            # _pure_comment_line)。11 路均无「合法为空」记载(facts-1964
            # §3:快照 join 件 118,465 行,窄信号无独立旁证)。
            if _count_signal_entries(data) == 0:
                logger.warning(f"dataplane {name}: no entries parsed")
                failed.append(name)
                errors[name] = "no entries parsed; likely an error page"
                zero_entry.append(name)
                continue
            parts.append(data)
        self.last_partial_failure = failed
        self.last_partial_errors = errors   # #880 修批 P2-1:同轮覆写
        if not parts:
            if len(zero_entry) == len(self.SIGNALS):
                # #1964:全部路 200-OK 零条目 = 整次失败,文案带
                # no entries parsed(归 parse);混合网络失败走旧文案。
                raise RuntimeError(
                    "dataplane: no entries parsed; likely an error page, "
                    "existing data file kept")
            raise RuntimeError(
                f"dataplane: all signals failed to download ({list(self.SIGNALS)})")
        atomic_write_bytes(self._path, b"\n".join(parts))

    def harvest(self):
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\n")
                if not line or line.lstrip().startswith("#"):
                    continue
                parts = [p.strip() for p in line.split("|")]
                if len(parts) < 5:
                    continue
                asn_raw, as_name, ip, last_seen, category = (
                    parts[0], parts[1], parts[2], parts[3], parts[4])
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    continue
                try:
                    asn = int(asn_raw)
                except ValueError:
                    asn = None
                ctype = normalize(category, DATAPLANE_MAP)
                yield f"{ip}/{128 if ':' in ip else 32}", Evidence(
                    classification_type=ctype,
                    verdict=self.verdict,
                    last_seen=last_seen,   # 单时间源只写 last_seen(#523;时钟按它)
                    asn=asn,
                    as_name=as_name or None,
                    native_categories=[category],
                )
