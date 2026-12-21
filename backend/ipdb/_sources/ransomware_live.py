"""Ransomware.live TAXII 2.1 订阅源(#1017)。

数据是什么:Ransomware.live 把各勒索软件团伙的指标(文件哈希、C2 地址、
投放 URL、域名)连同「这条指标属于哪个团伙、团伙用哪些攻击技术和工具」
的 STIX 2.1 关系,经 TAXII 2.1 接口按页发布。本源把整份订阅拉成一个本地
JSON Lines 文件(一行一个 STIX 对象,原始文件即存储),IP 行与哈希 /
URL / 域名键行都从它解析;团伙归属与关系供 related_objects / stix_objects
(B2 的查询接口与 STIX 导出)查询。

许可四条(发布者条款):
- 非商用:商用部署者须自行取得 Ransomware.live 书面批准;
- 署名:使用时注明「Source: Ransomware.live」并链回
  https://www.ransomware.live ;
- 拉取间隔不少于 30 分钟(本源 stale_days=1:日更档走 12 小时槽位,
  每 12 小时拉一次;失败按 1 小时到 12 小时的退避梯重试);
- 只收 TLP:CLEAR / WHITE。GREEN 也不收——公开演示站是公开渠道,而
  GREEN 的本意是限安全社区内共享(2026-12-09 主会话裁定,代价 = 少
  12 条哈希、4 条 IPv4 指标和 2 个团伙;design.md 裁定 2)。

公平使用里与本源有关的两条(条款 §4 第③⑤条,不计入上面四条):
- 不做按源批量导出、不发布原始数据(条款 §4 第③⑤条):原始文件没有
  任何对外接口;将来加「按源导出」一类功能前先对照条款;

密钥:RANSOMWARE_LIVE_API_KEY(免费申请 https://www.ransomware.live/my/),
只放 X-API-Key 请求头,不进网址——网址会进日志,请求头不会。

页数帽(20 页)或时间预算(缺省 300 秒,RANSOMWARE_LIVE_BUDGET_SECONDS
可覆盖)触发时整次失败、不写文件:这份订阅的 relationship 靠
source_ref / target_ref 互相引用,半份文件会让一批指标找不到团伙,详情
里少一半归属还看不出来——存半份比存旧份更糟(design.md §2.2;对比
otx_subscribed 允许存半份,是它按时间滚动、观测互相独立的性质使然)。

指标缩水守卫:这份订阅的指标只增不减(建源日一次灌入,之后陆续加),
新指标数比旧文件少一半以上 = 上游给了半份,拒绝写入保留旧文件;真遇到
上游主动清理时,运营者删掉旧原始文件即可放行,下一轮自动重建。

出处:工单 #1017;设计取舍 docs/reports/2026-12-09-678-map/
add-ransomwarelive/design.md(文首「主会话裁定」节优先)。
"""
import ipaddress
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import quote

from .._classification import normalize
from .._source_base import Source, harvest_quiet
from .._evidence import Evidence
from .._keys import normalize_domain, normalize_hash, normalize_url
from ._base import raw_signature
from ._download import CancelToken, CancelledError, atomic_write_bytes
from ._retry import sleep_backoff

logger = logging.getLogger(__name__)

# 入口与 collection id 写死留 env 覆盖,不打 Discovery(design.md §2.1:
# 实测该账号只有一个 collection,Discovery 的问题今天没有答案)。
_DEFAULT_TAXII_ROOT = "https://api-pro.ransomware.live/taxii2/intel/"
_DEFAULT_COLLECTION = "6d1c4c3e-6a4f-5d6b-9a63-1f0f5c1e7a01"
_PAGE_LIMIT = 5000            # 实测服务端单页上限就是 5000
_MAX_PAGES = 20               # 今天 2 页;20 页 = 10 万对象,十倍余量
_DEFAULT_BUDGET_SECONDS = 300
_PAGE_PAUSE_SECONDS = 2       # 页间停顿(探测时用的间隔)
_PAGE_RETRY_PAUSE_SECONDS = 8  # 非首页失败的重试退避
_TIMEOUT = 90                 # 与 otx_subscribed 同款超时
_TLP_ALLOW = frozenset({"white", "clear"})   # GREEN 也不收,见模块 docstring

# 分类只看 pattern 的对象类型(design.md §3.3:indicator_types 只有
# malicious-activity / attribution 两个词,区分不了恶意软件与基础设施)。
RANSOMWARE_LIVE_MAP = {
    "file": "malware",
    "ipv4-addr": "blacklist",
    "network-traffic": "blacklist",
    "url": "blacklist",
    "domain-name": "blacklist",
}

# pattern 里声明算法 → normalize_hash 前缀(前缀与值长度互证,声明
# MD5、值 64 位这类矛盾声明宁少算,#979 评审 P1-2 同规)。
_HASH_ALGOS = {"MD5": "md5", "SHA-1": "sha1", "SHA-256": "sha256",
               "SHA-512": "sha512"}

# 五种形状各一条完整匹配的正则,严格到大小写与空格,其余一律跳过并计数
# (design.md §3.1:上游换写法的结果是「跳过」,不会是「解析出半个东西」)。
_HASH_RE = re.compile(r"\[file:hashes\.'(MD5|SHA-1|SHA-256|SHA-512)'"
                      r" = '([0-9A-Fa-f]+)'\]")
_NETWORK_TRAFFIC_RE = re.compile(
    r"\[network-traffic:dst_ref\.type = 'ipv4-addr' AND "
    r"network-traffic:dst_ref\.value = '([^']+)' AND "
    r"network-traffic:dst_port = (\d+)\]")
# 注意第三段是 network-traffic:dst_port,不是 dst_ref.port(镜像实测)。
_IPV4_RE = re.compile(r"\[ipv4-addr:value = '([^']+)'\]")
_URL_RE = re.compile(r"\[url:value = '([^']+)'\]")
_DOMAIN_RE = re.compile(r"\[domain-name:value = '([^']+)'\]")


@dataclass
class ParsedPattern:
    """parse_pattern 的返回:认出的形状 → 字段;认不出 → None。

    root_type = pattern 的 STIX 对象类型(分类与 infra 车道都靠它);
    key_type / key 只在键空间形状(hash / url / domain)有值;
    ip / port 只在 IP 形状(ipv4-addr / network-traffic)有值,网段
    形的 ip 是 `a.b.c.0/24` 写法。
    """
    root_type: str
    key_type: Optional[str] = None
    key: Optional[str] = None
    ip: Optional[str] = None
    port: Optional[int] = None


def parse_pattern(pattern) -> Optional[ParsedPattern]:
    """严格认五种 pattern 形状,认不出返回 None(#1017 任务书 §4.3)。"""
    if not isinstance(pattern, str):
        return None
    m = _HASH_RE.fullmatch(pattern)
    if m is not None:
        # 必须带算法前缀调 normalize_hash——它靠前缀和长度互相比对,
        # 长度对不上返回 None(裸 hex 会被按长度定算法,矛盾声明漏过)。
        key = normalize_hash(f"{_HASH_ALGOS[m.group(1)]}:{m.group(2)}")
        if key is None:
            return None
        return ParsedPattern(root_type="file", key_type="hash", key=key)
    m = _NETWORK_TRAFFIC_RE.fullmatch(pattern)
    if m is not None:
        try:
            ipaddress.IPv4Address(m.group(1))
        except ValueError:
            return None
        return ParsedPattern(root_type="network-traffic", ip=m.group(1),
                             port=int(m.group(2)))
    m = _IPV4_RE.fullmatch(pattern)
    if m is not None:
        value = m.group(1)
        try:
            addr = ipaddress.IPv4Address(value)
        except ValueError:
            # 严格模式:主机位没清零的网段写法抛错 → 整条跳过
            try:
                net = ipaddress.IPv4Network(value)
            except ValueError:
                return None
            return ParsedPattern(root_type="ipv4-addr", ip=str(net))
        return ParsedPattern(root_type="ipv4-addr", ip=addr.compressed)
    m = _URL_RE.fullmatch(pattern)
    if m is not None:
        key = normalize_url(m.group(1))   # ftp:// 会被它拒掉,这是对的
        if key is None:
            return None
        return ParsedPattern(root_type="url", key_type="url", key=key)
    m = _DOMAIN_RE.fullmatch(pattern)
    if m is not None:
        key = normalize_domain(m.group(1))
        if key is None:
            return None
        return ParsedPattern(root_type="domain-name", key_type="domain",
                             key=key)
    return None


class _Index:
    """内存关系索引(design.md §4 选甲:原始文件即存储,查询时建索引,
    按文件签名缓存)。objects = 放行对象原字典(id → 原始 dict,含
    marking-definition 与放行对象经 created_by_ref 用到的 identity)。"""

    __slots__ = ("objects", "indicators", "ind_group", "groups", "techs",
                 "uses", "derived_from", "group_indicates_rel", "bad_lines")

    def __init__(self):
        self.objects: dict[str, dict] = {}
        # 坏行合计 = json.loads 失败的行 + 解析出来不是对象的行(fix-B1 ④:
        # 单个坏行只计数不抛,汇总日志以 bad_json_lines=N 可见,为 0 也打)
        self.bad_lines = 0
        # 指标 id → (indicates 的团伙 id 或 None,那条 indicates 关系 id 或 None)
        self.ind_group: dict[str, tuple] = {}
        self.groups: dict[str, dict] = {}      # intrusion-set id → 原对象
        self.techs: dict[str, dict] = {}       # attack-pattern / tool id → 原对象
        # 团伙 id → [(技术/工具 id, relationship id), …](原始文件顺序)
        self.uses: dict[str, list] = {}
        # 团伙 id → {"out": [(对方团伙 id, rel id), …], "in": […]}
        # out = 本团伙承继自对方;in = 对方承继自本团伙。
        self.derived_from: dict[str, dict] = {}
        # 团伙 id → 第一条指向它的 indicates 关系 id(related_objects 的
        # relationship_id 兜底:证据行没带 indicator_stix_id 时用)
        self.group_indicates_rel: dict[str, str] = {}


def _empty_index() -> _Index:
    return _Index()


def _index_from_file(path: Path) -> _Index:
    """读 jsonl 逐行解析 + TLP/revoked 过滤 + 建索引(#1017 任务书 §4.4)。

    放行条件:不是 revoked,且 object_marking_refs 里至少有一个标记的
    definition.tlp 在 {white, clear} 里。AMBER / GREEN / RED、不认识的
    标记、一个标记都没挂的都丢;marking-definition 是标记的定义
    (STIX 导出要用),不受这条管,一律进索引。
    """
    idx = _empty_index()
    raw: list[dict] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                idx.bad_lines += 1             # 单个坏行只计数,不抛(§4.6)
                continue
            if isinstance(obj, dict):
                raw.append(obj)
            else:
                idx.bad_lines += 1             # 合法 JSON 但不是对象,同计坏行
    by_id: dict[str, dict] = {}
    tlp_by_ref: dict[str, str] = {}
    for obj in raw:
        oid = obj.get("id")
        if isinstance(oid, str):
            by_id[oid] = obj
        if obj.get("type") == "marking-definition":
            # definition 不是对象(文件被手工改过)按「没有 tlp」处理:
            # 这个标记不被 _TLP_ALLOW 放行,宁少算,不抛 AttributeError(fix-B1 ⑦)
            definition = obj.get("definition")
            tlp = definition.get("tlp", "") if isinstance(definition, dict) \
                else ""
            tlp_by_ref[oid] = str(tlp).lower()

    def passes(obj: dict) -> bool:
        if obj.get("revoked") is True:
            return False
        refs = obj.get("object_marking_refs") or []
        return any(tlp_by_ref.get(r) in _TLP_ALLOW for r in refs)

    kept: dict[str, dict] = {}
    passing_rels: list[dict] = []
    for obj in raw:
        if obj.get("type") == "marking-definition":
            kept[obj.get("id")] = obj          # 标记定义一律进索引
        elif obj.get("type") == "relationship":
            if passes(obj):
                passing_rels.append(obj)       # 端点核验后见下
        elif passes(obj):
            kept[obj.get("id")] = obj
    # 放行对象经 created_by_ref 用到的 identity 也要在索引里(B2 的
    # STIX 导出要发布者身份;identity 自己可能没挂标记)。
    for obj in list(kept.values()):
        ref = obj.get("created_by_ref")
        if isinstance(ref, str) and ref not in kept and ref in by_id:
            kept[ref] = by_id[ref]

    # 关系对象:自己放行,并且 source_ref / target_ref 指向的对象也都
    # 放行,才留(指向被丢团伙的 derived-from 同步丢)。
    for rel in passing_rels:
        if rel.get("source_ref") in kept and rel.get("target_ref") in kept:
            kept[rel.get("id")] = rel

    idx.objects = kept
    indicator_ids = {oid for oid, obj in kept.items()
                     if obj.get("type") == "indicator"}
    for rid, rel in kept.items():
        if rel.get("type") != "relationship":
            continue
        rtype = rel.get("relationship_type")
        src_ref, tgt_ref = rel.get("source_ref"), rel.get("target_ref")
        if src_ref not in kept or tgt_ref not in kept:
            continue
        if rtype == "indicates":
            if src_ref in indicator_ids:
                gid = tgt_ref if tgt_ref in kept and kept[tgt_ref].get(
                    "type") == "intrusion-set" else None
                idx.ind_group.setdefault(src_ref, (gid, rid))
                if gid is not None:
                    idx.group_indicates_rel.setdefault(tgt_ref, rid)
        elif rtype == "uses":
            if (src_ref in kept and kept[src_ref].get("type")
                    == "intrusion-set"
                    and tgt_ref in kept and kept[tgt_ref].get("type")
                    in ("attack-pattern", "tool")):
                idx.uses.setdefault(src_ref, []).append((tgt_ref, rid))
        elif rtype == "derived-from":
            if (src_ref in kept and kept[src_ref].get("type")
                    == "intrusion-set"
                    and tgt_ref in kept and kept[tgt_ref].get("type")
                    == "intrusion-set"):
                idx.derived_from.setdefault(src_ref, {"out": [], "in": []})
                idx.derived_from.setdefault(tgt_ref, {"out": [], "in": []})
                idx.derived_from[src_ref]["out"].append((tgt_ref, rid))
                idx.derived_from[tgt_ref]["in"].append((src_ref, rid))
    for oid, obj in kept.items():
        t = obj.get("type")
        if t == "intrusion-set":
            idx.groups[oid] = obj
        elif t in ("attack-pattern", "tool"):
            idx.techs[oid] = obj
    return idx


# 模块级缓存 + 锁:签名相同直接复用,不同重建;并发时只建一次(design.md §4)。
_INDEX_CACHE: dict = {}
_INDEX_LOCK = threading.Lock()


class RansomwareLiveSource(Source):
    """Ransomware.live 勒索团伙归属源(TAXII 2.1,带密钥,#1017)。

    IP 行与键行共用同一个索引的同一次过滤结果(§4.4 第 5 条:归属一致
    ——重建的 IP 遍 / 键遍与 related_objects 读的是同一份文件、同一套
    过滤,归属不可能对不上)。
    """

    name = "ransomware_live"
    # #1622 数据许可声明(已有 i18n 文案 sources.detail.attributionLicense(ransomware_live 落此键)=「CC BY 4.0(要求署名)」)
    data_license = "CC-BY-4.0"
    # license_note(#1742):许可限制句,STIX 导出「我们产的 indicates」关系
    # 的 external_references.description 组成部分(前缀 "Source: <name>" 由
    # 导出侧拼;署名单一出处 = 本声明,#1742 后导出侧不再有第二份署名表)。
    attribution = {
        "name": "Ransomware.live",
        "url": "https://www.ransomware.live",
        "license_note": ("non-commercial use only; commercial deployments "
                         "need written permission from Ransomware.live"),
    }
    category = "threat"
    fields = ("is_malicious",)
    verdict = "malicious"
    # 注册表 / 日志 / 测试只看这个写死的值;env 覆盖只影响 download() 的
    # 实际请求地址(同 threatfox._keyed_url 的占位思路)。
    url = ("https://api-pro.ransomware.live/taxii2/intel/collections/"
           "6d1c4c3e-6a4f-5d6b-9a63-1f0f5c1e7a01/objects/")
    filename = "ransomware_live.jsonl"
    stale_days = 1
    # 人工策展清单:哈希带团伙归属、384 条指标给出处文章;一个人维护、
    # 无 SLA。放在 dshield / dataplane / echelon 的 0.70 档(design.md
    # §2.6);接入关与矩阵闸跑过之后校准(测量建言,人裁终局)。
    reliability = 0.70
    infra_noise_filter = True   # #531 契约:新威胁源显式声明
    has_keys = True
    # #1371(decisions.md D2):parse_pattern 五分支认哈希 / URL / 域名
    # 三种形状(事实包核实,不按当前 feed 构成只写域名)。
    key_types = ("domain", "url", "hash")
    provenance_tier = "A"       # 发布者自采策展,非聚合(design.md §2.6)
    authoritative_for = ()
    has_related_objects = True

    # ── 下载 ─────────────────────────────────────────────────────

    def download(self, token: CancelToken | None = None) -> None:
        """整份 TAXII 订阅拉成一个 jsonl 文件;任何一步失败不写、不删、
        不改旧文件。骨架照 otx_subscribed 的分页双闸,差异:页数帽或
        预算触发是整次失败(半份会让关系悬空),不是停早存半份。"""
        # 使用点读取(T1 裁决基线,threatfox.py:94 同款):实例先于
        # _tokens.load() 构造,热更即断——__init__ 期捕获读不到新值。
        key = os.environ.get("RANSOMWARE_LIVE_API_KEY", "").strip()
        if not key:
            raise RuntimeError(
                "ransomware_live: RANSOMWARE_LIVE_API_KEY not set; "
                "free key at https://www.ransomware.live/my/")
        headers = {"X-API-Key": key,
                   "Accept": "application/taxii+json;version=2.1"}
        root = os.environ.get("RANSOMWARE_LIVE_TAXII_ROOT",
                              _DEFAULT_TAXII_ROOT).rstrip("/") + "/"
        collection = os.environ.get("RANSOMWARE_LIVE_TAXII_COLLECTION",
                                    _DEFAULT_COLLECTION)
        base_url = f"{root}collections/{collection}/objects/"
        budget = int(os.environ.get("RANSOMWARE_LIVE_BUDGET_SECONDS",
                                    _DEFAULT_BUDGET_SECONDS))
        t0 = time.time()
        # 单位照实写(fix-B1 ⑥):_PAGE_LIMIT 是每页对象数,页数帽另给
        logger.info("Downloading %s (TAXII 2.1, per-page limit=%d objects, "
                    "page cap=%d)", self.name, _PAGE_LIMIT, _MAX_PAGES)

        objects: list[dict] = []
        page_url = f"{base_url}?limit={_PAGE_LIMIT}"
        fetched = 0
        while True:
            # 每页开头:取消原样上抛(折成别的异常 = 吞取消,otx 同判例);
            # 预算只在已取过至少一页之后查(budget=0 也要让第一页发出去,
            # 测试契约:第 2 页开头抛)。
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            if fetched and time.time() - t0 > budget:
                raise RuntimeError(
                    f"{self.name}: reached {budget}s budget at page "
                    f"{fetched + 1} — keeping previous file")
            fetched += 1
            data = self._fetch_page(page_url, headers, token,
                                    first_page=fetched == 1)
            page_objects = self._validate_page(data)
            if fetched == 1 and not page_objects:
                # 首页 objects 为空 = 拿到的不是这份订阅,不继续翻页
                # (任务书 §4.2 第 9 条;design.md §2.4 第 2 道守卫,fix-B1 ②)
                raise RuntimeError(f"{self.name}: first page has no objects")
            objects.extend(page_objects)
            more = data.get("more")
            if not more:
                break
            if fetched >= _MAX_PAGES:
                raise RuntimeError(
                    f"{self.name}: page cap reached ({_MAX_PAGES} pages, "
                    f"{len(objects)} objects, more=true) — keeping "
                    f"previous file")
            sleep_backoff(_PAGE_PAUSE_SECONDS, token)
            next_token = data.get("next")
            if not isinstance(next_token, str) or not next_token:
                raise RuntimeError(
                    f"{self.name}: more=true but no next cursor at page "
                    f"{fetched}")
            page_url = f"{base_url}?limit={_PAGE_LIMIT}&next={quote(next_token)}"

        # 内容闸(design.md §2.4 第 3 道):这不是我们要的那份订阅就拒。
        counts: dict[str, int] = {"intrusion-set": 0, "indicator": 0,
                                  "indicates": 0}
        for obj in objects:
            t = obj.get("type")
            if t in ("intrusion-set", "indicator"):
                counts[t] += 1
            elif (t == "relationship"
                  and obj.get("relationship_type") == "indicates"):
                counts["indicates"] += 1
        missing = [k for k, v in counts.items() if v < 1]
        if missing:
            raise RuntimeError(
                f"{self.name}: unexpected payload — missing {', '.join(missing)}"
                f" (got {counts})")

        # 缩水守卫(design.md §2.4 第 4 道):新 < 旧÷2 = 上游半份,保留旧文件。
        old_n = self._count_old_indicators()
        new_n = sum(1 for o in objects if o.get("type") == "indicator")
        if old_n is not None and new_n * 2 < old_n:
            raise RuntimeError(
                f"{self.name}: indicator count shrank from {old_n} to "
                f"{new_n}, keeping previous file (delete the old raw file "
                f"to accept an intentional purge)")

        # 全部页取完、全部闸通过之后才写盘(行序 = 服务端返回顺序,不排序;
        # 一行一个对象 json.dumps,ensure_ascii=False 原样保留非 ASCII)。
        payload = "".join(
            json.dumps(obj, ensure_ascii=False) + "\n" for obj in objects)
        atomic_write_bytes(self._path, payload.encode("utf-8"))
        logger.info("Downloaded %s (%d objects, %d indicators, %d pages)",
                    self.name, len(objects), new_n, fetched)

    def _fetch_page(self, url: str, headers: dict, token, *,
                    first_page: bool):
        """取一页并解析。第一页失败直接抛(快败镜像 otx 首页语义:密钥错 /
        WAF / 断供不该烧满预算);后面的页失败退避 8 秒重试一次,再失败
        就抛。CancelledError 永远原样上抛。异常一律包成 RuntimeError
        (401 的文字里没有密钥:密钥只进请求头,不在 url 里)。"""
        attempt_deadline = 2 if not first_page else 1
        last_exc: Exception | None = None
        for attempt in range(attempt_deadline):
            try:
                body = self._http_get(url, headers=headers,
                                      timeout=_TIMEOUT, retries=2,
                                      token=token)
                data = json.loads(body)
                if not isinstance(data, dict):
                    raise ValueError("payload is not a JSON object")
                return data
            except CancelledError:
                raise
            except Exception as e:
                last_exc = e
                if first_page:
                    break                     # 第一页失败直接抛,不重试
                sleep_backoff(_PAGE_RETRY_PAUSE_SECONDS, token)
        raise RuntimeError(
            f"{self.name}: page fetch failed: {type(last_exc).__name__}: "
            f"{last_exc}") from last_exc

    @staticmethod
    def _validate_page(data: dict) -> list:
        """每一页取回后立刻校验:objects 列表、每个元素是对象且 type / id
        都是字符串,否则 RuntimeError(200 但不可用的形态不进落盘)。"""
        objs = data.get("objects")
        if not isinstance(objs, list):
            raise RuntimeError("payload lacks an 'objects' list")
        more = data.get("more")
        if not isinstance(more, bool):
            raise RuntimeError("payload lacks a boolean 'more'")
        for obj in objs:
            if not isinstance(obj, dict) or not isinstance(
                    obj.get("type"), str) or not isinstance(obj.get("id"),
                                                            str):
                raise RuntimeError(
                    "payload has an object without string type/id")
        return objs

    def _count_old_indicators(self) -> int | None:
        """旧文件里 type: indicator 的对象数;文件不存在返回 None(跳过
        缩水守卫)。逐行 json.loads 数,坏行不计。"""
        if not self._path.exists():
            return None
        n = 0
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                # 行是合法 JSON 但不是对象时按坏行不计(fix-B1 ⑦:
                # .get 抛 AttributeError 不在 except ValueError 里)
                if isinstance(obj, dict) and obj.get("type") == "indicator":
                    n += 1
        return n

    # ── 索引(读文件一次,IP 行 / 键行 / 关系查询共用)──────────────

    def _index(self) -> _Index:
        """按文件签名缓存的关系索引;文件不存在(还没下载过)返回空索引,
        查询不该在下载之前报错。"""
        if not self._path.exists():
            return _empty_index()
        sig = raw_signature(self._path, self._data_files)
        cache_key = (str(self._path), sig)
        with _INDEX_LOCK:
            hit = _INDEX_CACHE.get(cache_key)
            if hit is not None:
                return hit
            idx = _index_from_file(self._path)
            # 只留同一路径的最新签名:旧纪元条目没有回访者,不占着内存
            for k in [k for k in _INDEX_CACHE if k[0] == str(self._path)]:
                del _INDEX_CACHE[k]
            _INDEX_CACHE[cache_key] = idx
            return idx

    # ── 证据拼装(harvest / harvest_keys 单源点)───────────────────

    def _evidence(self, ind: dict, parsed: ParsedPattern,
                  group: dict | None) -> Evidence:
        """指标 + 解析结果 + 团伙 → Evidence。extra 的键插入序固定
        (端口在最前,和 threatfox 一致;其余按任务书测试 22 的顺序),
        库里的字节序靠它。"""
        extra: dict = {}
        if parsed.port is not None:
            extra["port"] = parsed.port
        extra["indicator_stix_id"] = ind.get("id")
        for ref in ind.get("external_references") or []:
            if ref.get("source_name") == "source" and ref.get("url"):
                extra["source_url"] = ref["url"]
                break
        if group is not None:
            extra["group_name"] = group.get("name")
            extra["group_stix_id"] = group.get("id")
            for ref in group.get("external_references") or []:
                if ref.get("source_name") == "ransomware.live" \
                        and ref.get("url"):
                    extra["group_url"] = ref["url"]
                    break
            if group.get("first_seen"):
                extra["group_first_seen"] = group["first_seen"]
            aliases = [a for a in (group.get("aliases") or []) if a]
            if aliases:
                extra["group_aliases"] = aliases
        return Evidence(
            classification_type=normalize(parsed.root_type,
                                          RANSOMWARE_LIVE_MAP),
            verdict="malicious",
            # first_seen = valid_from 原文(裁定 1:发布者给的时间就是证据
            # 的时钟;指标的 modified 不是「最后见到」,不填 last_seen)。
            first_seen=ind.get("valid_from"),
            # malware_name 不填(团伙名不是家族名)、confidence 不填
            # (发布者没给)、reliability 从类属性来(design.md §3.3)。
            comment=ind.get("description") or None,
            native_categories=list(ind.get("indicator_types") or []),
            tags=[t for t in (ind.get("labels") or []) if t],
            extra=extra,
        )

    def _log_summary(self, label: str, indicators: int, ip_rows: int,
                     key_rows: int, skipped: int, reasons: dict[str, int],
                     bad_lines: int = 0) -> None:
        """聚合 INFO(threatfox.py harvest_keys 同款):读了多少指标、
        IP 行多少、键行多少、跳过多少、跳过原因前三名;bad_json_lines =
        原始文件坏行合计(json.loads 失败 + 非对象行),为 0 也打,
        读的人才知道有这道计数(fix-B1 ④)。"""
        top = ", ".join(f"{k}={v}" for k, v in sorted(
            reasons.items(), key=lambda kv: -kv[1])[:3]) or "-"
        if not harvest_quiet():   # 采样面静音(#1671;名单出处 review-1723:
            # harvest 路径 logger.info 清点,harvest()/harvest_keys() 尾部
            # 各经本方法发一条)
            logger.info(
            "ransomware_live %s harvest: indicators=%d ip_rows=%d "
            "key_rows=%d skipped=%d bad_json_lines=%d top=%s",
            label, indicators, ip_rows, key_rows, skipped, bad_lines, top)

    def _iter_parsed_evidence(self, idx: _Index, indicators: dict,
                              reasons: dict[str, int]):
        """两个入库钩子共用的生成器(fix-B1 ③:循环只写一遍,IP 行与
        键行的跳过原因、团伙归属不会改一边漏一边)。遍历放行指标 →
        解析 → 记跳过原因 → 找团伙 → 拼证据,yield (parsed, Evidence);
        解析失败的行只记 reasons、不 yield。两个钩子各剩几行过滤。"""
        for iid, ind in indicators.items():
            parsed = parse_pattern(ind.get("pattern"))
            if parsed is None:
                reason = ("pattern-not-string"
                          if not isinstance(ind.get("pattern"), str)
                          else "pattern-unrecognized")
                reasons[reason] = reasons.get(reason, 0) + 1
                continue
            gid = idx.ind_group.get(iid, (None, None))[0]
            group_obj = idx.groups.get(gid) if gid else None
            yield parsed, self._evidence(ind, parsed, group_obj)

    # ── 入库钩子 ─────────────────────────────────────────────────

    def harvest(self):
        """Yield (ip, Evidence) per 放行指标的 IP 形状(纯地址形与带端口
        形都产 IP 行)。同一个文件一次重建会被读两遍(IP 遍 + 键遍),
        每遍实测 0.05–0.3 秒,不优化(design.md §4:索引代价已量过)。"""
        idx = self._index()
        indicators = {oid: obj for oid, obj in idx.objects.items()
                      if obj.get("type") == "indicator"}
        n_ind = len(indicators)
        ip_rows = key_rows = 0
        reasons: dict[str, int] = {}
        n_parsed = 0
        for parsed, ev in self._iter_parsed_evidence(idx, indicators, reasons):
            n_parsed += 1
            if parsed.ip is not None:
                ip_rows += 1
                yield parsed.ip, ev
            if parsed.key is not None:
                key_rows += 1                # 两钩子的两类行数都是真实数(fix-B1 ③)
        self._log_summary("ip", n_ind, ip_rows, key_rows, n_ind - n_parsed,
                          reasons, idx.bad_lines)

    def harvest_keys(self):
        """Yield (规范键, Evidence) per 放行指标的键形状(哈希 / URL /
        域名);与 harvest() 同一次过滤结果(§4.4 第 5 条),归属一致。
        跑完发一条聚合 INFO(指标数 / IP 行 / 键行 / 跳过 / 前三名原因);
        单个坏行只计数不抛。"""
        idx = self._index()
        indicators = {oid: obj for oid, obj in idx.objects.items()
                      if obj.get("type") == "indicator"}
        n_ind = len(indicators)
        ip_rows = key_rows = 0
        reasons: dict[str, int] = {}
        n_parsed = 0
        for parsed, ev in self._iter_parsed_evidence(idx, indicators, reasons):
            n_parsed += 1
            if parsed.key is not None:
                key_rows += 1
                yield parsed.key, ev
            if parsed.ip is not None:
                ip_rows += 1
        self._log_summary("keys", n_ind, ip_rows, key_rows, n_ind - n_parsed,
                          reasons, idx.bad_lines)

    # ── 关系查询(B2 契约)────────────────────────────────────────

    @staticmethod
    def _object_view(obj: dict) -> dict:
        """STIX 对象 → related 项的 object 形状(八个键恒在;描述等缺位
        用 null,external_references 只留字典元素(形状加固,P2-5a),
        没有就 [])。name 恒为字符串:
        没有 name(或不是字符串)时回退成 STIX id,不编造名字(fix-B1
        ⑩:查询接口的响应模型把 name 定成必填字符串,真数据有放行对象
        缺 name 时不能回 null,否则单键查询回 500)。

        形状加固(#1017 终审 P2-5a):响应模型 StixObjectOut
        (_api_models.py)对 description / first_seen 是 Optional[str],对
        aliases / tool_types / external_references 三个列表只校验是 list;
        发布者哪天给出别的形状,原样透传会让 /api/lookup?q= 在响应序列化
        时回 500、连带主查询失败,而 _registry.py 的 try/except 只管取数、
        管不到这一层——所以标量非字符串降成 None,列表只留合规元素
        (字符串 / 字典),顺序不变。"""
        name = obj.get("name")
        description = obj.get("description")
        first_seen = obj.get("first_seen")
        aliases = obj.get("aliases")
        tool_types = obj.get("tool_types")
        extrefs = obj.get("external_references")
        return {
            "stix_type": obj.get("type"),
            "stix_id": obj.get("id"),
            "name": name if isinstance(name, str) else obj.get("id"),
            "description": description if isinstance(description, str) else None,
            "first_seen": first_seen if isinstance(first_seen, str) else None,
            "aliases": [a for a in (aliases or []) if isinstance(a, str)],
            "tool_types": [t for t in (tool_types or []) if isinstance(t, str)],
            "external_references": [r for r in (extrefs or []) if isinstance(r, dict)],
        }

    def related_objects(self, details) -> list[dict]:
        """给一批本源证据行(to_dict 形状,带 source / extra),返回这些
        证据指向的团伙、团伙用的攻击技术和工具。

        契约(#1017 任务书 §4.7,B2 消费):每项形如
        {"source": "ransomware_live", "relationship_type":
         "indicates"|"uses"|"derived-from", "direction": "out"|"in",
         "relationship_id": <发布者 relationship 对象 id,恒有>,
         "object": {八键恒在的 STIX 对象视图}}。
        顺序:先各团伙的 indicates(direction="out",按 details 首现顺序
        去重;键 → 团伙的关系词用发布者自己的 indicates,不另造词),
        再逐团伙 uses(out,原始文件顺序,团伙内去重),最后逐团伙
        derived-from(out = 本团伙承继自对方,in = 对方承继自本团伙)。
        没有额外 group_stix_id 的行跳过;团伙不在索引里(文件换了、团伙
        被 TLP 丢了)跳过不抛;空列表返回 []。
        """
        if not details:
            return []
        idx = self._index()
        wanted: list[str] = []
        rel_of_group: dict[str, str] = {}
        for d in details:
            if not isinstance(d, dict):
                continue
            gid = (d.get("extra") or {}).get("group_stix_id")
            if not isinstance(gid, str) or not gid or gid in rel_of_group:
                continue
            # relationship_id 首选证据行自己的指标那条 indicates;行里没带
            # indicator_stix_id 或对不上时,退该团伙第一条 indicates。
            rel_id = None
            iid = (d.get("extra") or {}).get("indicator_stix_id")
            if isinstance(iid, str):
                pair = idx.ind_group.get(iid)
                if pair and pair[0] == gid:
                    rel_id = pair[1]
            if rel_id is None:
                rel_id = idx.group_indicates_rel.get(gid)
            if rel_id is None:
                # 证据行指向的团伙在新文件里已没有任何指标(fix-B1 裁定
                # ① P2-1:文件换版窗口)。整组跳过,与「团伙不在索引里就
                # 跳过」同判——这行证据的归属在当前文件里没有发布者关系
                # 支撑,宁少算;relationship_id 契约恒有不为 null
                # (_base.py related_objects docstring)。
                continue
            wanted.append(gid)
            rel_of_group[gid] = rel_id

        out: list[dict] = []
        # 第一段:indicates 团伙
        for gid in wanted:
            g = idx.groups.get(gid)
            if g is None:
                continue                     # 团伙不在索引里,跳过不抛
            out.append({"source": self.name, "relationship_type": "indicates",
                        "direction": "out",
                        "relationship_id": rel_of_group[gid],
                        "object": self._object_view(g)})
        # 第二段:每个团伙依次出它的 uses(原始文件顺序,团伙内去重)
        for gid in wanted:
            if gid not in idx.groups:
                continue
            seen: set[str] = set()
            for tid, rid in idx.uses.get(gid, []):
                if tid in seen:
                    continue
                seen.add(tid)
                tech = idx.techs.get(tid)
                if tech is None:
                    continue
                out.append({"source": self.name, "relationship_type": "uses",
                            "direction": "out", "relationship_id": rid,
                            "object": self._object_view(tech)})
        # 第三段:derived-from(先 out 后 in)
        for gid in wanted:
            if gid not in idx.groups:
                continue
            for direction in ("out", "in"):
                for other, rid in idx.derived_from.get(gid, {}).get(
                        direction, []):
                    other_obj = idx.groups.get(other)
                    if other_obj is None:
                        continue
                    out.append({"source": self.name,
                                "relationship_type": "derived-from",
                                "direction": direction,
                                "relationship_id": rid,
                                "object": self._object_view(other_obj)})
        return out

    def stix_objects(self, ids) -> dict[str, dict]:
        """给一批 STIX id,返回索引里对应的原对象(id → 原始字典,字段
        一个不改;含 identity 和 marking-definition);不在索引里的 id
        不出现在结果里。"""
        idx = self._index()
        out: dict[str, dict] = {}
        for oid in ids:
            obj = idx.objects.get(oid)
            if obj is not None:
                out[oid] = dict(obj)
        return out
