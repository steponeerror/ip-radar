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
            # commit = rename:scratch 本就是完整校验过的字节,不再重写一遍
            os.replace(scratch, self._path)
            logger.info(f"Downloaded {self.name}")
        finally:
            scratch.unlink(missing_ok=True)

    def rebuild(self, progress=None) -> int:
        """重建 LMDB。JSON 内容 → per-row Evidence（last_seen 逐 IP 不同，
        基类单一 insert_data 不支持，故覆写）。"""
        import ipaddress as _ipa
        from ._lmdb import commit_dual_family, raw_signature
        from ._rebuild_tail import InfraNoiseGate, covered_counts
        from .._evidence import Evidence
        if not self._path.exists():
            return 0
        # #684:先整读(read_bytes → json.loads)后提交,#675 同款读窗口
        # 缺口——读之前预取签名经 raw_sig0 传下去。
        raw_sig0 = raw_signature(self._path, self._data_files)
        # 载入期基础设施过滤(语义与接线要求见 _rebuild_tail.InfraNoiseGate docstring;#567 覆写 rebuild 接线,今天显式 False,行为不变)。
        gate = InfraNoiseGate(self.name, self.infra_noise_filter)
        try:
            data = json.loads(self._path.read_bytes())
        except ValueError:
            return 0                      # download 已校验；此处容错
        if not isinstance(data, dict):
            return 0                      # 顶层非 dict（错误 envelope 等）: 同样容错
        records = []
        covered = []
        for item in (data.get("data") or []):
            ip = (item.get("ipAddress") or "").strip()
            last = (item.get("lastReportedAt") or "").strip()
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
            total = item.get("totalReports")
            ev = Evidence(
                classification_type=self.classification_type,
                verdict=self.verdict,
                reliability=self.reliability,
                last_seen=last or None,   # 单时间源只写 last_seen(#523;时钟按它)
                reporter_count=total or None,
            ).to_dict()
            records.append((str(net), [ev]))
            covered.append(str(net))
        cov4, cov6 = covered_counts(covered)
        gate.flush()   # 排除留痕(#183;B/C 车道同位:提交前)
        return commit_dual_family(
            self, records, cov4=cov4, cov6=cov6, progress=progress,
            raw_sig0=raw_sig0)   # #684:读前预取签名透传
