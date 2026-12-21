"""ThreatFox IOC feed — Source subclass (ZIP download + per-row classification).

abuse.ch v2 认证导出端点(票 #159,2026-10-23)经
`https://threatfox-api.abuse.ch/v2/files/exports/<KEY>/full.csv.zip` 服务
内含 `full.csv` 的 ZIP;旧匿名出口 `/export/csv/full/` 已 410(2026-10-22)。
Auth-Key 在 URL 路径段,由 env `ABUSECH_AUTH_KEY` 注入,keyed URL 只在
download() 内拼、不入 self.url——注册表 roster/日志/测试断言面只见
占位。新端点列序/9 行注释头与旧解析器逐字节同构(票 #159 实测),
解析面零改动。The real column order (per abuse.ch header) is:

    first_seen_utc, ioc_id, ioc_value, ioc_type, threat_type, fk_malware,
    malware_alias, malware_printable, last_seen_utc, confidence_level, ...

Migrated from CsvSource onto the unified Source base (Task 3.2): download()
streams the ZIP atomically to a sibling .zip via the shared `download_file`
helper (token-aware, mid-stream cancel), then extracts the inner CSV onto
`self._path`. `harvest()` yields `(ip, Evidence)` per row with per-row
classification via `normalize(raw_type, THREATFOX_MAP)`. `parse_row()` is
retained as a legacy helper because existing column-mapping tests depend
on it.

New field routing (source-info-exhaustion P0): `last_seen_utc` (col 8) →
canonical `last_seen` when non-empty; tags (col 12, comma-separated) →
canonical `tags` filtered of empties/"None"; the port suffix of `ioc_value`
and `malware_printable` (col 7) ride in `extra` as `port` /
`malware_printable`. `threat_type` stays routed to `native_categories`
unchanged.

Overlap note (#1036, 2026-12-17 owner ruling): 与 urlhaus 的同型键交集按
事实包口径 = url 键 1,169 + 域名键 79;按 url 键口径约占本源非哈希键
5.5–8.5%(单日漂),按合计口径约 2.5%;量小且漂,不声明转载关系(读数:
docs 仓 docs/reports/2026-12-17-1036-overlap/facts.md)。

AI 行(#1349,2026-12-18 所有者裁决 Q6/Q7/Q10/Q20/R6):tags 含字面
`aof` 或 `offensive-agency`(不分大小写)的行改判 offensive-ai-agent
(词表值由 #1348 登记),confidence 取行内可靠度 × 100,带
offensive-agency 标签的行 reliability 压 0.50(转载,系数 0 不计分),
其余 AI 行 0.60(独立证人)——整源表 0.85 被 per_row_reliability 开关
让位;tags 统一追加 exposed-instance;智能体名标签(artex / modat /
hermes-agent / cyberstrikeai / pentagi)按行内序去重后追加到
native_categories 原文。只带智能体名、无标记标签的行不改类型,由
harvest / harvest_keys 尾部的 `threatfox ai rows:` INFO 行计数。非
AI 行路径字节不变(摘要比对 F1)。

License: abuse.ch Terms of Use — not-for-profit use; commercial use may
require a paid subscription (see class-body note).
"""
import csv
import io
import logging
import os
import zipfile
from collections import Counter

from .._source_base import Source, harvest_quiet
from .._keys import normalize_domain, normalize_hash, normalize_url
from ._base import DEFAULT_USER_AGENT
from .._evidence import Evidence
from .._classification import normalize
from ._download import download_file, CancelToken, atomic_write_bytes, redact_url

logger = logging.getLogger(__name__)


# ── AI 行(offensive-ai-agent)常量(票 #1349,裁决 Q6/Q7/Q10/Q20,
# 2026-12-18 所有者)── 只认 AOF 与 offensive-agency 两个标记标签
# (字面、不分大小写;只带智能体名的行不改类型,由日志计数,R6/Q20)。
# 按行可靠度:带 offensive-agency 标签的行是 offensive.agency 的转载,
# ThreatFox 整源 0.85 高于 offensive_agency 0.70,源级转载去重剔不掉,
# 压到 0.50(系数 0,详情照显示、不计分,Q7);其余 AI 行 0.60 当
# 独立证人。两档常数不随整源校准调整——per_row_reliability 开关让
# 行内值优先于 SOURCE_RELIABILITY 表。
_AI_CLASSIFICATION_TYPE = "offensive-ai-agent"   # 词表登记由 #1348 完成
_AI_MARKER_TAGS = frozenset({"aof", "offensive-agency"})
_AI_ECHO_TAG = "offensive-agency"
# 智能体名闭集(R6/Q20:按主会话 2026-12-17 生产读数起步;不在清单里的
# 标签原样留在 tags 里不丢)。判定用小写,原生类别里保留标签原文。
_AI_AGENT_NAME_TAGS = frozenset(
    {"artex", "modat", "hermes-agent", "cyberstrikeai", "pentagi"})
_AI_ECHO_RELIABILITY = 0.50
_AI_RELIABILITY = 0.60
# Evidence.confidence = int(行内 r × 100):实现选择,与行内 r 同值
# (评审 P2-3:Q7/Q21 裁的是 reliability,不裁 confidence;单源 conf = r
# 公理下融合置信度由 r 驱动,这里只是 Evidence 自带的同值展示)。
_EXPOSED_INSTANCE_TAG = "exposed-instance"

THREATFOX_MAP = {
    "botnet_cc": "c2-server",
    "payload_delivery": "malware-distribution",
    "payload": "malware",
    "cc_skimming": "phishing",
    "url": "malware-distribution",
}


def _clean(cell: str) -> str:
    """Strip whitespace and surrounding quotes from an abuse.ch CSV field."""
    return cell.strip().strip('"').strip()


class ThreatFoxSource(Source):
    name = "threatfox"
    # #1510 切片 1:abuse.ch Terms of Use: free for not-for-profit purposes;
    # commercial use may require paid subscription(export-repo PR #12 记录
    # verified 2026-12-19,写 "terms page";条款专页 URL 该记录没钉,没核到)
    data_license = "LicenseRef-Abusech-Nonprofit"
    attribution = {"name": "abuse.ch ThreatFox", "url": "https://threatfox.abuse.ch"}
    category = "threat"
    # 无 key 占位形状(票 #159):v2 真实端点把 Auth-Key 作路径段插在文件名前
    # (…/v2/files/exports/<KEY>/full.csv.zip),keyed URL 只在 download() 内拼。
    url = "https://threatfox-api.abuse.ch/v2/files/exports/full.csv.zip"
    filename = "threatfox.csv"
    fields = ("is_malicious",)
    classification_type = "c2-server"
    verdict = "malicious"
    stale_days = 1
    reliability = 0.85
    # #1349(Q15):AI 行按行可靠度覆盖整源表,基础开关在 SourceBase
    # (缺省关);只对本源打开。
    per_row_reliability = True
    authoritative_for = ()               # SM-F1:is_malicious 无证据键生产者(幻影轴),不声明
    provenance_tier = "A"                 # A=官方一手(S21):abuse.ch 运营方直接发布
    skip_lines = 9
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    # B2b(#982,#678 切法一):domain / url / hash 行不再丢,harvest_keys()
    # 经 _strkeys 键库存证;IP 行路径(harvest / parse_row)零变化。
    has_keys = True
    # #1371(decisions.md D2):harvest_keys 经 _DOMAIN_NORMS 产域名 /
    # URL、_HASH_ALGOS 与字面 hash 分支产哈希,三类都产。
    key_types = ("domain", "url", "hash")
    # 与 urlhaus 同一把密钥(_tokens.py ABUSECH_AUTH_KEY)、同一运营方:
    # 键侧打分算一个证人(#1059)。
    publisher = "abuse.ch"

    # 键遍类型表(评审 P2-5:类属性,与 tweetfeed._HASH_TYPES 同款写法,
    # 不落函数局部)。_DOMAIN_NORMS:ioc_type → 归一函数;_HASH_ALGOS:
    # ioc_type → 声明算法前缀(声明与值长度不符即拒,宁少算)。
    _DOMAIN_NORMS = {"domain": normalize_domain, "url": normalize_url}
    _HASH_ALGOS = {"md5_hash": "md5", "sha1_hash": "sha1",
                   "sha256_hash": "sha256"}

    def _keyed_url(self, auth_key: str) -> str:
        # url attr 是无 key 占位(…/exports/full.csv.zip);v2 端点把 Auth-Key
        # 作为路径段插在文件名前(票 #159 实测)。keyed URL 只在此拼,不入
        # self.url——注册表 roster/日志/测试断言面只见占位。
        prefix, _, fname = self.url.rpartition("/")
        return f"{prefix}/{auth_key}/{fname}"

    # 留后(#1281 第二批):带鉴权、下完还要解 zip,post-fetch 变换
    # 装不进基类单文件骨架;守卫收口见 #1281 后续票。
    def download(self, token: CancelToken | None = None) -> None:
        # 使用点读取(T1 裁决基线「源侧一律使用点读取」;票 #276 B 裁决
        # 2026-11-02:__init__ 期捕获使 web 面填值到不了 download()——实例
        # 先于 _tokens.load() 构造,热更即断,重启也救不回)。未配置在
        # download() 报错(票 #159:不在 import/注册时炸,源仍可离线加载旧证据)。
        # 对齐 otx/ip2proxy 多数模式:粘贴尾空白不再拼进 keyed URL;
        # 纯空白视同未设 → 走「须设」报错(更对)。
        auth_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
        if not auth_key:
            raise RuntimeError(
                "threatfox: abuse.ch 已迁 Auth-Key(旧匿名出口 410,票 #159)"
                "——须设 ABUSECH_AUTH_KEY 环境变量")
        self._data_dir.mkdir(parents=True, exist_ok=True)
        zip_path = self._data_dir / "threatfox.zip"
        try:
            download_file(self._keyed_url(auth_key), zip_path, token=token,
                          headers={"User-Agent": DEFAULT_USER_AGENT},
                          secret=auth_key)
            data = zip_path.read_bytes()
            if not data.strip():
                raise RuntimeError(f"Empty response from {redact_url(self.url)}")
            # 200-OK-坏体守卫(票 #159;Phase 3 step 8 惯例):v2 错误页也回
            # 200,坏体不得替换旧证据——须 PK zip 头或含 first_seen_utc 列头。
            if not (data[:4] == b"PK\x03\x04" or b"first_seen_utc" in data):
                raise RuntimeError(
                    f"unexpected threatfox payload (not a zip, no first_seen_utc "
                    f"header) from {redact_url(self.url)}")
            if data[:4] == b"PK\x03\x04":           # abuse.ch serves a ZIP
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    name = next((n for n in z.namelist() if n.endswith(".csv")), None)
                    if name is None:
                        raise RuntimeError("no .csv inside threatfox zip")
                    data = z.read(name)
            atomic_write_bytes(self._path, data)
        finally:
            zip_path.unlink(missing_ok=True)

    def harvest(self):
        """Yield (ip, Evidence) per row by delegating to parse_row (the single
        abuse.ch column parser), so the load path and the column-mapping tests
        share one parsing path."""
        with open(self._path, "r", encoding="utf-8") as f:
            for _ in range(self.skip_lines):
                next(f, None)
            # #571(2026-11-28 实测生产镜像 threatfox.csv,2026-08-31 快照):
            # abuse.ch 用 `", "`(逗号+空格)分隔且全字段带引号——引号前
            # 有空格,naive csv.reader 把它当字面字符(该字段引号失活),
            # 字段内含逗号的 malware_alias(如 "Agentemis,BEACON,Cobalt
            # Strike,cobeacon")与 tags 被拆成多列,右移 last_seen_utc /
            # confidence_level 等列:9,136 条 ip:port 行(全量 26,737 条)的
            # last_seen 槽是恶意软件别名、8,216 条 confidence 槽非整数。
            # skipinitialspace 让引号重新生效:同一文件 103,465 行数据全部回到
            # 表头 15 列(镜像实测:受影响 58,576 行,其中 ip:port 21,892 条,
            # 12,417 条真实 last_seen 非空;44,889 条正常行新旧读法清洗后逐字段
            # 相同),last_seen/confidence 错位行归 0。列号不变
            # (表头序 0-14 与既取列号一致),_clean 对已解引字段为恒等。
            # #993:ip:port 短行(<6 列)parse_row 返回 None 跳过,这里
            # 计数;跑完发一条聚合 INFO(格式对齐 harvest_keys 尾部)。
            reasons: Counter[str] = Counter()
            rows = accepted = 0
            ai = echo = agent_only = 0   # #1349:AI 行分类计数(只数 accepted)
            for row in csv.reader(f, skipinitialspace=True):
                rows += 1
                if len(row) >= 4 and _clean(row[3]) == "ip:port" \
                        and len(row) < 6:
                    reasons["short-row"] += 1
                parsed = self.parse_row(row)
                if parsed is None:
                    continue
                accepted += 1
                tags_low = [t.lower() for t in parsed.get("tags", [])]
                if parsed["classification_type"] == _AI_CLASSIFICATION_TYPE:
                    ai += 1
                    if _AI_ECHO_TAG in tags_low:
                        echo += 1
                elif any(t in _AI_AGENT_NAME_TAGS for t in tags_low):
                    agent_only += 1
                yield parsed["_ip"], self._evidence(parsed)
        # #1192(终审 P2-4):rejected 只数短行一种会误导(域名/hash 走
        # parse_row 返回 None 的行既不算 accepted 也不算 rejected),改成
        # dropped = rows - accepted 全量丢弃数 + short-row 分项。
        if not harvest_quiet():   # 采样面静音(#1671,design-1506 §7)
            logger.info(
                "threatfox ip harvest: rows=%d accepted=%d dropped=%d short-row=%d",
                rows, accepted, rows - accepted, reasons.get("short-row", 0))
            # #1349(R6):AI 行另起一行计数,不混入上面的源级丢弃口径。
            logger.info("threatfox ai rows: ai=%d echo=%d agent-name-only=%d",
                        ai, echo, agent_only)

    def _evidence(self, parsed: dict) -> Evidence:
        """parsed dict → Evidence(评审 P2-5:harvest / harvest_keys 两处
        Evidence(...) 抄本提成一件)。与 urlhaus / tweetfeed 的 _evidence
        名同实异是本源形状使然:它们直接吃 CSV 行,本源先经 parse_row /
        _fields 出 dict——parse_row 的返回契约(列映射测试面)就是 dict,
        拼装再从 dict 走一步。"""
        return Evidence(
            classification_type=parsed["classification_type"],
            verdict=parsed["verdict"],
            malware_name=parsed["malware_name"],
            confidence=parsed["confidence"],
            first_seen=parsed["first_seen"],
            last_seen=parsed.get("last_seen"),
            native_categories=parsed.get("native_categories", []),
            tags=parsed.get("tags", []),
            extra=parsed["extra"],
            reliability=parsed.get("reliability"),
        )

    # ── legacy helper (column-mapping tests depend on this shape) ──
    def parse_row(self, row: list[str]) -> dict | None:
        if len(row) < 4:
            return None
        if _clean(row[3]) != "ip:port":   # ioc_type
            return None
        # #993:守卫线与 harvest_keys 的 <6 对齐——_fields 直接下标
        # row[0..5](评审 P2-1,#678 切法一),恰 4–5 列的 ip:port 行漏过
        # <4 守卫后在 _fields IndexError,异常上抛带掉整个 IP 重建;
        # 短行跳过返回 None(harvest 侧计数,格式对齐键侧)。
        if len(row) < 6:
            return None
        # B2b(#982):公共字段走 _fields 单源点(IP 行与键行共用,不许抄
        # 第二份)。字节纪律只涉 extra 的键插入序(保持改前原样 port,
        # malware_printable, threatfox_ioc):库值 = Evidence.to_dict →
        # orjson.dumps 按插入序落盘,顶层键序由 _evidence.py 的字段定义
        # 固定,本方法摆的只有 extra(评审 P2-5:注释只说这一份)——字节
        # 不变证明(任务书 §5)靠它。
        ioc_value = _clean(row[2])
        out = {"_ip": ioc_value.split(":")[0].strip(), **self._fields(row)}
        parts = ioc_value.split(":")
        port = parts[1].strip() if len(parts) > 1 else ""
        if port:
            out["extra"] = {"port": port, **out["extra"]}
        return out

    def _fields(self, row: list[str]) -> dict:
        """一行 → Evidence 关键字字段 dict(B2b #982 从 parse_row 提取;
        不含 _ip / port——那是 ip:port 行专属,parse_row 自己补)。列映射
        单源点:IP 行(parse_row)与键行(harvest_keys)共用这一段。
        """

        def _cell(i: int) -> str:
            return _clean(row[i]) if len(row) > i else ""

        # AI 行识别(#1349):两个字面标记标签任一命中即视为 AI 行,
        # 不再走 THREATFOX_MAP 归一;智能体名标签按行内序去重后追加到
        # native_categories(原文);非 AI 行路径字节不变(F1 基线)。
        # 评审 P1-1:AI 行不提前 return——只覆写 classification_type /
        # native_categories / tags / reliability / confidence 五项,
        # last_seen 与 extra(port、malware_printable、threatfox_ioc)
        # 与非 AI 行共用后半段原样走到(证据永不灭失,#1349 返工)。
        row_tags = [t.strip() for t in _cell(12).split(",")
                    if t.strip() and t.strip().lower() != "none"]
        lower_tags = [t.lower() for t in row_tags]
        is_ai_row = bool(_AI_MARKER_TAGS & set(lower_tags))
        try:
            confidence_pct = int(_clean(row[9]))   # confidence_level
        except (ValueError, IndexError):
            confidence_pct = 50
        out = {
            "classification_type": normalize(_clean(row[4]), THREATFOX_MAP),
            "verdict": "malicious",
            "malware_name": _clean(row[5]),       # fk_malware, e.g. win.vidar
            "confidence": confidence_pct,
            "first_seen": _clean(row[0]),         # first_seen_utc
            "native_categories": [_clean(row[4])],   # raw threat_type promoted
        }
        if is_ai_row:
            row_r = (_AI_ECHO_RELIABILITY
                     if _AI_ECHO_TAG in lower_tags else _AI_RELIABILITY)
            out["classification_type"] = _AI_CLASSIFICATION_TYPE
            out["confidence"] = int(row_r * 100)
            out["reliability"] = row_r
            agent_names = []
            for t, low in zip(row_tags, lower_tags):
                if low in _AI_AGENT_NAME_TAGS and t not in agent_names:
                    agent_names.append(t)
            if agent_names:
                out["native_categories"] = out["native_categories"] + agent_names
        last_seen = _cell(8)
        if last_seen:
            out["last_seen"] = last_seen
        if is_ai_row:
            ai_tags = list(row_tags)
            if _EXPOSED_INSTANCE_TAG not in lower_tags:
                ai_tags.append(_EXPOSED_INSTANCE_TAG)
            out["tags"] = ai_tags
        elif row_tags:
            out["tags"] = row_tags
        extra: dict = {}
        printable = _cell(7)
        if printable and printable.lower() != "none":
            extra["malware_printable"] = printable
        ioc_id = _clean(row[1])
        if ioc_id:
            extra["threatfox_ioc"] = ioc_id
        out["extra"] = extra
        return out

    def harvest_keys(self):
        """B2b(#982):yield (规范键, Evidence) per domain/url/hash 行。
        ioc_type(row[3])∈ {domain, url, sha256_hash, md5_hash, sha1_hash,
        hash} 的行:公共字段走 _fields(与 IP 行同一段列映射),规范键用
        _keys 对应归一函数,None 的行跳过并计数(ip:port 及其余类型照旧
        丢弃)。哈希型用「声明算法与值长度对不上就跳过」同一规则(任务书
        补充,2026-12-08 主会话裁:镜像实测 row[3] 是 sha256_hash /
        md5_hash / sha1_hash,无字面 hash;宁少算同 tweetfeed);字面
        hash 按长度定算法。读法与 harvest() 同款(skip_lines +
        skipinitialspace,#571 注释同因)。跑完发一条聚合 INFO(行数 /
        接受 / 拒绝 / 前三名原因)。

        已知限制(评审 P2-5):键库不代戳代码版本(证据值无代码 commit
        代戳,谱系靠 LMDB epoch);新拒绝原因只打本模块 INFO 聚合行,
        无独立指标面。
        """
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        ai = echo = agent_only = 0   # #1349:AI 行分类计数(只数 accepted)
        with open(self._path, "r", encoding="utf-8") as f:
            for _ in range(self.skip_lines):
                next(f, None)
            for row in csv.reader(f, skipinitialspace=True):
                rows += 1
                # 守卫 < 6 而非 < 4:_fields 直接下标 row[0..5](评审 P2-1,
                # #678 切法一),恰 4–5 列的键行会 IndexError——stage_keys
                # 先于 IP 重建执行,异常上抛会带掉整轮 IP 刷新;短行计入
                # 计数不抛。IP 遍 parse_row 对 4–5 列 ip:port 行是改前就
                # 有的旧问题,另开 #993,此处不碰。
                if len(row) < 6:
                    reasons["short-row"] += 1
                    continue
                ioc_type = _clean(row[3])
                value = _clean(row[2])
                if ioc_type in self._DOMAIN_NORMS:
                    canonical = self._DOMAIN_NORMS[ioc_type](value)
                elif ioc_type in self._HASH_ALGOS:
                    canonical = normalize_hash(value)
                    # 声明与长度对不上 = 算法前缀不符 → 跳过(宁少算)
                    if canonical is not None and not canonical.startswith(
                            f"{self._HASH_ALGOS[ioc_type]}:"):
                        reasons["hash-algo-mismatch"] += 1
                        continue
                elif ioc_type == "hash":      # 上游将来若出现:按长度定算法
                    canonical = normalize_hash(value)
                else:
                    reasons[f"ioc_type:{ioc_type or 'empty'}"] += 1
                    continue
                if canonical is None:
                    reasons[f"{ioc_type}-rejected"] += 1
                    continue
                accepted += 1
                parsed = self._fields(row)
                tags_low = [t.lower() for t in parsed.get("tags", [])]
                if parsed["classification_type"] == _AI_CLASSIFICATION_TYPE:
                    ai += 1
                    if _AI_ECHO_TAG in tags_low:
                        echo += 1
                elif any(t in _AI_AGENT_NAME_TAGS for t in tags_low):
                    agent_only += 1
                yield canonical, self._evidence(parsed)
        logger.info(
            # #1198 E:丢弃字段名与 ip 遍统一叫 dropped(原先叫 rejected)
            "threatfox keys harvest: rows=%d accepted=%d dropped=%d top=%s",
            rows, accepted, sum(reasons.values()),
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
        # #1349(R6):AI 行另起一行计数,不混入上面的源级丢弃口径。
        logger.info("threatfox ai rows: ai=%d echo=%d agent-name-only=%d",
                    ai, echo, agent_only)
