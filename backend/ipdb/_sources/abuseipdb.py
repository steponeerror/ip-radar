"""AbuseIPDB blacklist — IpListSource subclass.

AbuseIPDB's `/api/v2/blacklist` endpoint (https://docs.abuseipdb.com/) returns
the most-reported IPs. With `Accept: application/json` it yields
`{"data": [{"ipAddress": ..., "lastReportedAt": ..., "totalReports": ...}, ...]}`, filtered to
`abuseConfidenceScore >= confidenceMinimum` (default 100, i.e. confirmed
abusers). Requires an API key — register at abuseipdb.com and set
ABUSEIPDB_API_KEY in .env.

Refreshed every 48h (stale_days=2 — F-1 quota adjudication, 2026-10-07; the
old stale_days=1 claimed 24h but the 12h slot grid made it twice a day,
burning 2 of the free tier's 5 daily requests on the baseline alone). One pull
per 48h keeps the day budget at 0.5 of the 5/day quota, leaving headroom for
retry rounds — and is why the source is a download+load (offline) source, not
a query-on-demand API. The scheduler is deliberately untouched: the 12h slot
grid stays for every other source, and a per-source min_refresh knob is
deferred to a later batch.

Auth: the API key is sent in the `Key` header (recommended over the query-string
form to keep it out of server logs). download() is overridden solely to add that
header and the confidenceMinimum/limit params; the fetch itself routes through
the shared `download_file` helper (token-aware, atomic) and validates the
response parses as JSON before committing the file. rebuild() is overridden to
parse the JSON rows and carry each row's `lastReportedAt` into the stored
Evidence's `last_seen` (per-row values — the base class's single shared
insert_data cannot express this).
"""
import json
from collections.abc import Iterator
import logging
import os

from ._base import DEFAULT_USER_AGENT, IpListSource
from ._download import download_file, CancelToken, redact_url

logger = logging.getLogger(__name__)

_API_BASE = "https://api.abuseipdb.com/api/v2/blacklist"


class AbuseIPDBSource(IpListSource):
    # ── required for discovery + lifecycle ──
    name = "abuseipdb"
    # #1622 数据许可声明(黑名单端点无公开数据许可条款(仓内无证据;#1622 工作日志待所有者补证))
    data_license = "unknown"
    attribution = {"name": "AbuseIPDB", "url": "https://www.abuseipdb.com"}
    # 上游唯一时间 = 最近一次报告(lastReportedAt,#523 裁决 Q27):
    # 只写 last_seen,不写 first_seen(旧行为同值双填,分数不变)。
    single_timestamp_means = "last_seen"
    category = "threat"
    url = _API_BASE                 # informational; download() builds the real URL
    filename = "abuseipdb.txt"
    fields = ("is_malicious",)

    # ── threat semantics (base get_insert_data emits the evidence dict) ──
    classification_type = "abuse-reports"
    verdict = "malicious"

    # ── tuning ──
    stale_days = 2                  # 48h refresh (F-1, 2026-10-07); day budget 0.5/5
    reliability = 0.65
    authoritative_for = ()               # SM-F1:is_malicious 幻影轴已删(threatfox/emerging_threats/spamhaus 原声明同样删除)
    provenance_tier = "A"                 # A=官方一手(S21):AbuseIPDB 官方 API 数据
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测

    def __init__(self, data_dir, confidence_minimum=None, limit=10000):
        # convention: a source reads its OWN env vars; the registry passes only data_dir
        self._confidence_minimum = (
            confidence_minimum
            if confidence_minimum is not None
            else int(os.environ.get("ABUSEIPDB_CONFIDENCE_MIN", "100"))
        )
        self._limit = int(os.environ.get("ABUSEIPDB_LIMIT", str(limit)))
        super().__init__(data_dir=data_dir)

    def download(self, token: CancelToken | None = None) -> None:
        # key 使用点读取(sources-redesign T1 2026-10-17):admin API 热改 env
        # 即时生效,__init__ 捕获会错过;启动时已设的行为逐字节等价。
        key = os.environ.get("ABUSEIPDB_API_KEY", "")
        if not key:
            raise RuntimeError(
                "ABUSEIPDB_API_KEY not set — register at "
                "https://www.abuseipdb.com/account and add the key to .env")
        self._data_dir.mkdir(parents=True, exist_ok=True)
        url = (
            f"{_API_BASE}?confidenceMinimum={self._confidence_minimum}"
            f"&limit={self._limit}&fields=lastReportedAt,totalReports"
        )
        logger.info(
            f"Downloading {self.name} (confidenceMinimum>={self._confidence_minimum})...")
        # 先落 scratch、校验通过才提交(生产 P1 回归 2026-09-28):旧实现
        # 直写 self._path 且 except 分支 unlink —— 配额 429 重试烧穿后,每次
        # 失败都删掉既有好文件 → raw 永久缺失、LMDB 冻结。scratch 模式下失败
        # 永不触碰数据文件(danmeuk 同款)。免费层配额 5 次/天,重试轮每烧一次
        # 就少一次;成功一轮后 48h 内不再重试(stale_days=2,F-1 2026-10-07
        # 配额修复:槽位下基线 2/5 → 0.5/5 每天,失败重试由 1h→12h 退避梯限速)。
        scratch = self._path.with_name(self._path.name + ".dl")
        try:
            download_file(url, scratch, token=token, headers={
                "Key": key,
                "Accept": "application/json",
                "User-Agent": DEFAULT_USER_AGENT,
            })
            raw = scratch.read_bytes()
            if not raw.strip():
                raise RuntimeError(f"Empty response from {redact_url(self.url)}")
            try:
                payload = json.loads(raw)
            except ValueError as e:
                raise RuntimeError(f"Malformed JSON from {self.name}: {e}")
            if not (isinstance(payload, dict) and payload.get("data")):
                raise RuntimeError(
                    f"{self.name}: empty or missing 'data' in response "
                    "(likely a 429 rate-limit or error envelope; existing "
                    "data file kept)")
            # #1931 下载期守卫(#1925 同一把尺):JSON 三连闸只验「是
            # JSON」,不验「是名单」;取出的词 = data[*].ipAddress 每一个,
            # 有一个不是 IP/网段就整份不落盘、旧文件不动。无开关。
            # #1950(review-1944 P2-2):旧写法「取不出词就跳过」让三种
            # 200-OK 坏载荷照常顶掉好文件——data 是字符串时逐字符迭代
            # 全跳过、行里没有 ipAddress 全跳过、零词也不抛。按「宁少
            # 算」改成取不出词 = 拒:data 不是 list / 行不是 dict / 行里
            # 取不出 ipAddress,把该项 repr 截断 48 字符当坏词交给
            # _reject_non_ip_tokens(「N of M lines are not IP/CIDR」
            # 文案体系不变)。坏词传原始 str、由 _reject_non_ip_tokens
            # 自己 repr 一次,不在这里 repr(避免消息里双重引号,
            # review-1953 P3-5)。零词不需要单独分支:走到取词段时 data
            # 必是非空 list(空/缺已被上面的第三道形状闸抛),每个循环
            # 分支必 append 一条,ips 恒非空——原「no ipAddress entries」
            # RuntimeError 不可达,review-1953 P3-5 后删除。成功路径落盘
            # 字节不变(scratch 原字节 os.replace)。
            from ._base import _reject_non_ip_tokens
            data = payload.get("data")
            ips = []
            if not isinstance(data, list):
                ips.append(str(data)[:48])
            else:
                for item in data:
                    ip = (item.get("ipAddress").strip()
                          if isinstance(item, dict)
                          and isinstance(item.get("ipAddress"), str)
                          else "")
                    if ip:
                        ips.append(ip)
                    else:
                        # 取不出词 = 拒(#1950):原始 str 交给守卫 repr
                        ips.append(str(item)[:48])
            _reject_non_ip_tokens(self.name, ips)
            # commit = rename:scratch 本就是完整校验过的字节,不再重写一遍
            os.replace(scratch, self._path)
            logger.info(f"Downloaded {self.name}")
        finally:
            scratch.unlink(missing_ok=True)

    def _load_payload(self):
        """JSON 载荷容错读(#1672 抽面拆出;原 rebuild 前置逐字):解析失败
        / 顶层非 dict → None(download 已校验,此处容错)。"""
        try:
            data = json.loads(self._path.read_bytes())
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    def _member_rows(self, data) -> Iterator[tuple[str, dict]]:
        """行级成员流:(网段串, 原始 item)(#1672,design-1506 §5.2):
        原 rebuild 读循环逐字抽出(补 /32 → 噪声闸),rebuild 消费它装配
        per-row Evidence;member_networks 投影网段串,读循环只存在一份。
        data 入参 = 已容错解析的载荷(rebuild 与 member_networks 各自解析
        一次,不双读)。噪声闸记账(gate.flush)挂在生成器 finally(同
        #1670 基类抽法,消费方提前止住也不丢排除留痕)。"""
        import ipaddress as _ipa
        from ._rebuild_tail import InfraNoiseGate
        gate = InfraNoiseGate(self.name, self.infra_noise_filter)
        try:
            for item in (data.get("data") or []):
                ip = (item.get("ipAddress") or "").strip()
                if not ip:
                    continue
                try:
                    net = _ipa.ip_network(
                        f"{ip}/{'128' if ':' in ip else '32'}", strict=False)
                except (ValueError, _ipa.AddressValueError,
                        _ipa.NetmaskValueError):
                    continue
                # 载入期基础设施过滤(#183/#291;#567 覆写 rebuild 接线)
                if gate.blocks(net):
                    continue
                yield str(net), item
        finally:
            gate.flush()   # 排除留痕(#183;B/C 车道同位:提交前)

    def member_networks(self) -> Iterator[str]:
        """成员网段生成器(#1672,design-1506 §5.2):_member_rows 的
        网段串投影;rebuild 与采样共用同一份「谁是成员」事实。"""
        for net_str, _item in self._member_rows(self._load_payload() or {}):
            yield net_str

    def rebuild(self, progress=None) -> int:
        """重建 LMDB。JSON 内容 → per-row Evidence（last_seen 逐 IP 不同，
        基类单一 insert_data 不支持，故覆写）。

        #1672:读循环收进 _member_rows()(经 member_networks 同一底);
        坏载荷早退 return 0 的容错语义保留在 _load_payload 判 None 上
        (旧行为:空 records 不进提交)。"""
        from ._lmdb import commit_dual_family, raw_signature
        from ._rebuild_tail import covered_counts
        from .._evidence import Evidence
        if not self._path.exists():
            return 0
        # #684:先整读(read_bytes → json.loads)后提交,#675 同款读窗口
        # 缺口——读之前预取签名经 raw_sig0 传下去。
        raw_sig0 = raw_signature(self._path, self._data_files)
        data = self._load_payload()
        if data is None:
            return 0                      # download 已校验；此处容错
        records = []
        covered = []
        for net_str, item in self._member_rows(data):
            last = (item.get("lastReportedAt") or "").strip()
            total = item.get("totalReports")
            ev = Evidence(
                classification_type=self.classification_type,
                verdict=self.verdict,
                reliability=self.reliability,
                last_seen=last or None,   # 单时间源只写 last_seen(#523;时钟按它)
                reporter_count=total or None,
            ).to_dict()
            records.append((net_str, [ev]))
            covered.append(net_str)
        cov4, cov6 = covered_counts(covered)
        return commit_dual_family(
            self, records, cov4=cov4, cov6=cov6, progress=progress,
            raw_sig0=raw_sig0)   # #684:读前预取签名透传
