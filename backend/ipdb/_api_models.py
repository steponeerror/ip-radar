"""PR③ T11: 全部 REST 端点的 Pydantic 响应模型(OpenAPI 契约)。

原则:模型描述现状,不重新设计 —— 字段 = backend/main.py(db 路由)与 backend/routers/ 各路由文件
return 的真实键(_types.py to_dict / _tasks.py to_dict / registry source_info /
_eval_reader 等)。所有模型 extra="allow":dynamic 内层(current layout、
STIX bundle、eval latest 原始报告)保持 dict/Any,漏建模的键也不丢,
response_model 不会静默过滤掉未声明字段。
"""
from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_serializer

from ._task_state import BatchState, TaskState


class _Out(BaseModel):
    # 契约声明器,不是过滤器:多余键原样透传
    model_config = ConfigDict(extra="allow")


# ── 查询 ──
class AttributionOut(_Out):
    source: str
    value: Any
    reliability: float
    authoritative: bool


class FieldOut(_Out):
    value: Any = None
    confidence: Any = None   # 0-100;0 = 无源命中(无证据,非清白)
    algorithm: Optional[str] = None
    sources: list[AttributionOut] = []
    # alternatives([{value, probability 0-100}] 后验降序, spec 2026-08-29 §6)
    # 不声明字段:_field_to_dict 仅非空才写,声明默认值会给每个标量字段
    # 恒补空数组(GET 与 NDJSON 流同形红线);真值经 extra=allow 透传。


class ThreatSummaryOut(_Out):
    verdict: str
    confidence: Any
    types: list[str]
    is_cdn: bool
    # 第一手指控源数(#521 出海数字统一,裁决 2026-11-28):指控组里去
    # DERIVED_SOURCES 后的去重源数(声明了 republishes 的非派生源各算
    # 一票,与印证旗的谱系去重不同底,见 #522);网页徽标和黑名单导出
    # 读这个源数,CSV、fail2ban 读的是同一个置信度。ge=0:无指控证据时
    # 为 0(无证据即 0,非清白声明)。
    first_hand_source_count: int = Field(ge=0)


class ClassificationOut(_Out):
    type: str
    verdict: str
    detected: bool
    confidence: Any
    algorithm: Optional[str] = None
    corroborated: bool = False
    reporter_total: int = 0
    verdict_conflict: bool = False  # 真对立(benign × 指控同场,spec 2026-09-06;benign②源接入 #188 起真实产出)
    has_archive: bool = False   # 存档章在场(spec 2026-09-06;黄灯数据源)
    malware_names: list[str] = []
    detail_families: list[str] = []   # 详情归一汇总三键(ADR 0027 决策 2;_types.to_dict 恒出)
    detail_first_seen: Optional[str] = None
    detail_last_seen: Optional[str] = None
    details: list[dict] = []   # per-source 富信息(_types.to_dict 产 list;#41 曾误声明 dict → GET 单查 500)
    sources: list[AttributionOut] = []


class AssetStatementOut(_Out):
    source: str
    value: Any
    native_type: Any = None


# ── #678 B3 单键查询 GET /api/lookup?q=(契约 cut1/api-contract.md §3)──
class KeyRefOut(_Out):
    """key 引用:type ∈ domain|url|hash|ipv4|ipv6;value = 规范键,
    raw = 用户原串。"""
    type: str
    value: str
    raw: str


class RelationRefOut(_Out):
    """related 关系条目(切法一只有 subdomain-of 一种,0 或 1 条);
    时间/观察数/触发器字段切法一恒 null,声明 Any 不锁形状。"""
    type: str
    value: str
    relation: str
    first_seen: Any = None
    last_seen: Any = None
    observations: Any = None
    trigger: Any = None


class ResolverIndexOut(_Out):
    """#1048 D2:/api/db-status 的 resolver.index 块(折索引 O(1) 快照)。
    (#1048 D4 起挪到 LookupKeyOut.resolver 之前:ResolverOut 七键里
    直接复用这两个类型,Pydantic 建模时不许前向引用。)"""
    state: str
    window_days: int
    names: int
    entries: int


class ResolverLastRoundOut(_Out):
    """#1048 D2:resolver.last_round(记账文件最后一行的 12 键投影)。"""
    round_id: str
    state: str
    finished_at: str
    names_total: int
    names_reached: int
    answered: int
    nxdomain: int
    nodata: int
    servfail: int
    timeout: int
    rows: int
    duration_s: float | int


class ResolverOut(_Out):
    """GET /api/lookup?q= 的 resolver 块(#1048 D4,主会话裁定①):
    切法一占位的旧两键 configured / reachable 保留(外部调用方在读),
    由真实状态快照推出——configured = state 不属 {off, invalid};
    reachable 仅 state==ok 时 true、state==unreachable 时 false,其余
    null。后五键与 /api/db-status 的 ResolverStatusOut 同源(去掉前两
    键后与那边逐键相等,同源校验钉在 test_dns_round)。"""
    configured: bool
    reachable: Optional[bool] = None
    state: str
    checked_at: Optional[str] = None
    next_round_at: Optional[str] = None
    index: ResolverIndexOut
    last_round: Optional[ResolverLastRoundOut] = None


class ResolutionRecordOut(_Out):
    """resolutions.records[](#1048 D4):与 DnsObsIndex.query_name 的
    单条记录同形同序(任务书 §3.1);value / ttl 合法取值就是 null
    (NXDOMAIN / NODATA),路由绝不许开 exclude_none。"""
    rtype: str
    value: Optional[str] = None
    rcode: int
    ttl: Optional[int] = None
    first_seen: str
    last_seen: str
    observations: int
    current: bool


class ResolutionsOut(_Out):
    """GET /api/lookup?q= 的 resolutions 块(#1048 D4):直接透传
    DnsObsIndex.query_name 的七态结果,next_round_at 由请求层从解析器
    状态快照补进、resolver 由 query_name 按名带出(#1051 D5;定死九
    键序;域名 / URL 才有,IP / 文件哈希不带这个键)。"""
    name: str
    state: str
    last_round_at: Optional[str] = None
    next_round_at: Optional[str] = None
    window_days: int
    total: int
    history_total: int
    records: list[ResolutionRecordOut] = []
    resolver: Optional[str] = None


class StixObjectOut(_Out):
    """related_objects[].object:发布者原始 STIX 对象的八键视图
    (#1017 B2;B1 契约 §4.7,external_references 源侧已只留字典元素
    (ransomware_live._object_view 形状加固,P2-5a);B1 修批保证
    name 恒为字符串——缺失时回退对象 id——所以这里保持必填)。
    契约(D4 修批 P2-1):/api/lookup?q= 路由开着
    response_model_exclude_unset=True,它递归作用到本模型——提供关联
    对象的源必须把全部八个对象键显式传齐(缺省键会被当「未赋值」
    静默省掉,响应就少键);钉住这条的契约测试在
    tests/core/test_related_objects.py。"""
    stix_type: str
    stix_id: str
    name: str
    description: Optional[str] = None
    first_seen: Optional[str] = None
    aliases: list = []
    tool_types: list = []
    external_references: list = []


class RelatedObjectOut(_Out):
    """related_objects[]:被查键的关联对象(团伙 / 它用的技术与工具,
    #1017 B2;关系词用发布者自己的 indicates/uses/derived-from)。
    契约(D4 修批 P2-1):路由的 response_model_exclude_unset=True
    递归生效——relationship_id 必须由源显式传入(含 None 也要显式传),
    否则响应静默少键;见 tests/core/test_related_objects.py 的契约测试。"""
    source: str
    relationship_type: str
    direction: str
    relationship_id: Optional[str] = None
    object: StixObjectOut


class LookupKeyOut(_Out):
    """GET /api/lookup?q= 响应。result 声明成 dict(不过滤、不重排):
    IP 键 = LookupResult 字形、其他键 = ObservableResult 字形,保证与
    流里 row.result 同字节(契约 §2/§3)。related_objects 恒在(#1017
    B2),没有就是空列表;它只展示、不参与判定,批查流行不带。
    resolutions(#1048 D4)只对域名 / URL 构造(传了才在,路由开
    response_model_exclude_unset;IP / 哈希与老后端不带键,绝不传
    None 占位);checked_at / next_round_at / records[].value / ttl
    合法取值就是 null,路由绝不开 exclude_none。"""
    key: KeyRefOut
    result: dict
    related: list[RelationRefOut]
    related_objects: list[RelatedObjectOut] = []
    resolver: ResolverOut
    resolutions: Optional[ResolutionsOut] = None


# ── 反查(#1032 K2):GET /api/lookup/by-family、/api/lookup/by-domain ──
# 「没有的键不出现」由路由上的 response_model_exclude_none 实现(先例
# backend/routers/ops.py ops/lark/callback),不在模型内另写包装序列化器。

class ReverseGroupOut(_Out):
    name: Optional[str] = None


class ReverseItemOut(_Out):
    key_type: str            # "domain" | "url" | "hash"
    key: str                 # 规范键,原样放进 /api/lookup?q= 就能查
    source: str
    last_seen: str           # 证据行 last_seen 的原串;没有就是 ""


class ReverseSourceOut(_Out):
    source: str
    indexed: bool
    count: Optional[int] = None      # indexed 为真时才有
    reason: Optional[str] = None     # indexed 为假时才有:"not_built"
    psl_version: Optional[str] = None  # 主域名模式、已建且建时留了记录的源才有


class PslVersionOut(_Out):
    current: str                      # _psl.PSL_VERSION
    index_matches_current: Optional[bool] = None  # 见 #1032 任务书 §4.4


class ReverseLookupOut(_Out):
    """反查响应。键序定死 = 字段声明顺序;dropped 只写日志不进回应;
    status ∈ ok / partial / not_built / blocked / excluded / no_domain。"""
    mode: str                 # "family" | "registrable_domain"
    group: ReverseGroupOut
    status: str
    total: int
    offset: int
    limit: int
    returned: int
    items: list[ReverseItemOut]
    sources: list[ReverseSourceOut]
    psl_version: Optional[PslVersionOut] = None   # 只有主域名模式有


# 统一关系端点(#678 R2,#1054;查询层 ipdb/_related.py,路由 routers/query.py
# lookup_related)。键序定死 = 字段声明顺序;「没有的键不出现」由路由
# response_model_exclude_none 实现(先例同上)。

class RelatedTargetOut(_Out):
    """关系另一头的查询对象:type ∈ ipv4|ipv6|domain|url|hash;value =
    规范键,原样放进 /api/lookup?q= 就能查(设计稿 §4.2;发布者团伙 /
    技术对象不可点,不进本端点)。"""
    type: str
    value: str


class RelatedItemOut(_Out):
    direction: str            # "out" = 从被查对象指出去,"in" = 指向它
    relation: str             # 动词,与 STIX 出口同名
    target: RelatedTargetOut
    source: str               # 源名,或 ip-radar:psl / ip-radar:url / ip-radar:resolver
    first_seen: Optional[str] = None    # 写法现算与反查条目恒缺省省略
    last_seen: Optional[str] = None     # 证据行 last_seen 原串;没有就省略
    observations: Optional[int] = None  # 解析组(R1b)才带
    current: Optional[bool] = None      # 解析组(R1b)才带


class RelatedGroupOut(_Out):
    kind: str                 # VALID_KINDS 之一
    status: str               # ok/partial/not_built/blocked/off/invalid/loading/pending/not_applicable
    source_kind: str          # "derived" | "revindex" | "dns"
    total: Optional[int] = None
    offset: Optional[int] = None
    limit: Optional[int] = None
    returned: int = 0
    window_days: Optional[int] = None   # 解析组(R1b)才带
    items: list[RelatedItemOut] = []


class RelatedLookupOut(_Out):
    """统一关系回应:顶层只有 key 与 groups 两组(不设自己的 resolver
    块——解析器状态只通过解析组的 status 体现,R2 任务书 §0 已定事项 5)。"""
    key: KeyRefOut
    groups: list[RelatedGroupOut]


class LookupResultOut(_Out):
    """GET /api/lookup/{ip} — 与 POST /api/query/stream 每行同构。"""
    ip: str
    country: FieldOut
    city: FieldOut
    city_zh: Optional[str] = None
    location: Optional[dict] = None
    registration: Optional[dict] = None   # 单证人注册元数据块(信息维度批)
    asn: FieldOut
    as_name: FieldOut
    ip_range: FieldOut
    is_isp: bool
    threat: ThreatSummaryOut
    classifications: dict[str, ClassificationOut]
    attributes: dict[str, list[AssetStatementOut]]
    error: Optional[str] = None
    is_reserved: bool

    @model_serializer(mode="wrap")
    def _omit_null_error(self, handler):
        # to_dict 只在出错时写 error 键;模型默认值不得把它补成 null
        # (响应形状零变化红线)。其余键照常。
        out = handler(self)
        if out.get("error") is None:
            out.pop("error", None)
        return out


# ── 源目录 ──
class FeedHealthOut(_Out):
    name: str
    last_updated: Optional[str]
    is_stale: bool


class SourceHealthOut(_Out):
    name: str
    loaded: bool
    record_count: int
    last_updated: Optional[str]
    is_stale: bool
    covered_ips: int = 0
    covered_v6_nets: int = 0
    error: Optional[str] = None
    feeds: Optional[list[FeedHealthOut]] = None   # 多 feed 源(如 cloud_ranges);单 feed 源不填
    # #1677:内容未变三键(设计件 §4;None/False = 未知或未过线,
    # 缺省默认保旧 payload 形状兼容——旧前端按可选键读)。
    content_unchanged_h: Optional[float] = None
    content_same_fetches: Optional[int] = None
    content_stalled: Optional[bool] = None

    @model_serializer(mode="wrap")
    def _omit_null_feeds(self, handler):
        # feeds 只在多 feed 源出现;模型默认值不得给单 feed 源补成 null
        # (响应形状零变化红线,同 _omit_null_error)。其余键照常。
        out = handler(self)
        if out.get("feeds") is None:
            out.pop("feeds", None)
        return out


class EvalBadgeOut(_Out):
    verdict: str
    at: Optional[str] = None


class SourceKeyCountsOut(_Out):
    """证据索引三型条数(#1002):域名 / URL / 文件哈希各多少行。"""
    domain: int
    url: int
    hash: int


class SourceKeysOut(_Out):
    """证据索引状态块(#1002):仅带证据索引的源出现(keys_status 五格)。"""
    status: str
    epoch: Optional[int] = None
    built_at: Optional[str] = None
    total: Optional[int] = None
    counts: Optional[SourceKeyCountsOut] = None


class RetentionLagOut(_Out):
    """#1999:/api/sources 单行上的留档状态。state 五值(R1 裁决通过,
    2026-12-26:anomaly 作为第五种可见状态);age_s 的含义随
    state:interrupted / long_running = 这一轮归档开始至今的秒数;
    其余 = 键库纪元提交至今的秒数。"""
    state: Literal["ok", "behind", "interrupted", "long_running", "anomaly"]
    archived_epoch: Optional[int] = None
    keys_epoch: int
    age_s: Optional[float] = None


class SourceInfoOut(_Out):
    """GET /api/sources 单项;PATCH 返回同构(T7 后含 eval=null)。"""
    name: str
    enabled: bool
    private: bool  # #1857:私源标记(env 私源 ∪ 数据目录声明源,注册表 _PRIVATE 同集)
    category: str
    archetype: str
    fields: list[str]
    reliability: float
    authoritative_for: list[str]
    classification_type: Optional[str] = None
    url: Optional[str] = None
    stale_days: Optional[int] = None
    health: SourceHealthOut
    eval: Optional[EvalBadgeOut] = None
    reverse_index: Optional[str] = None   # #1032:仅带证据索引的源有("built"/"not_built")
    keys: Optional[SourceKeysOut] = None  # #1002:仅带证据索引的源有(证据索引状态)
    key_types: Optional[list[str]] = None  # #1371:仅带证据索引的源有(键类型声明,顺序 domain→url→hash)
    data_license: Optional[str] = None     # #1622:数据许可声明(unknown ≠ 清白)
    attribution: Optional[dict[str, str]] = None  # #1622:署名声明 {name,url[,text]}
    disabled_reason: Optional[str] = None  # #1747:停用原因(代码钉死的许可停用源才有)
    # #1797 T4a-4:声明出处(声明来源与文件路径);只在数据目录声明源上
    # 出现(Registry.source_info 只对 declared_in == "data" 的源写这两个
    # 键),其余源响应一字节不变(缺席纪律同 _omit_null_feeds)。
    declared_in: Optional[str] = None
    declaration_path: Optional[str] = None
    # #1999:哈希留档状态(四键或 null;没有留档关系的源写 null 不删键,
    # 同行上 eval 字段的先例)。
    retention_lag: Optional[RetentionLagOut] = None

    @model_serializer(mode="wrap")
    def _omit_null_reverse_index(self, handler):
        # reverse_index / keys / key_types 只在带证据索引的源出现;模型默认值不得给其余源补成 null
        # (响应形状零变化红线,同 _omit_null_feeds 先例)。其余键照常。
        out = handler(self)
        for _k in ("reverse_index", "keys", "key_types",
                   "data_license", "attribution", "disabled_reason",
                   "declared_in", "declaration_path"):
            # #1622:data_license/attribution 同款缺席纪律(None 不补键,
            # 保持「其余源回应形状不变」的分寸;全量补齐后 data_license
            # 恒非 None,attribution 全源也有)。
            if out.get(_k) is None:
                out.pop(_k, None)
        return out


# ── 运行期加减源(#1797 T4a-4;名字 T4a/T4b 共用,前端照此契约接页)──
class ScannedFileOut(_Out):
    """数据目录里每个扫描对象一条;skipped/error 也各一条(status 与
    reason 说明),不另开清单。"""
    file: str                      # 相对数据目录,如 sources.d/foo.yaml
    kind: str                      # yaml / py
    name: Optional[str] = None     # 源名;无(坏文件/跳过)为 null
    status: str                    # added/updated/unchanged/error/removed/superseded/skipped
    line: Optional[int] = None
    reason: Optional[str] = None


class PoolRecycleOut(_Out):
    """换池结果(有池可换才尝试——attempted 反映这一点,不是「名单变
    了」);attempted=False 或 rebuilt=False 时 mode 是当前池形态。"""
    attempted: bool
    rebuilt: bool
    mode: str                      # shared / key / none
    reason: Optional[str] = None


class RescanResultOut(_Out):
    """POST /api/sources/rescan 与 DELETE /api/sources/{name} 同构回应:
    即使有文件出错也回 200(错误是结果的一部分,不是请求失败)。"""
    applied: bool
    changed: list[str]
    not_applied_reason: Optional[str] = None
    files: list[ScannedFileOut]
    pool: PoolRecycleOut


# ── 已移除源的残留清单与清盘(#1799 T5;形状与 _purge_removed_source.
#    residue_items / purge_residue 的返回一致,path 相对数据目录)──
class ResidueEntryOut(_Out):
    """将要删的一个条目;kind 是 file / dir / link。"""
    path: str
    kind: str
    bytes: int


class ResidueItemOut(_Out):
    """一个源文件名下的全部条目与合计字节。"""
    name: str
    entries: list[ResidueEntryOut]
    total_bytes: int


class ResidueListOut(_Out):
    """GET /api/sources/residue;enabled 为假时 residue 恒空(不扫盘)。"""
    enabled: bool
    residue: list[ResidueItemOut]


class PurgeIn(_Out):
    """清盘请求体;缺省(无体)= 只列不删,apply=true 才删。"""
    apply: bool = False


class PurgeOut(_Out):
    """清盘回应;applied 只在真删了时为真(幂等空转回假)。"""
    name: str
    applied: bool
    entries: list[ResidueEntryOut]
    total_bytes: int


class KeyTypesStateOut(_Out):
    """按类型总开关状态(#1371,decisions.md 接口约定 3):GET/PATCH
    /api/sources/key-types 同构回应;三键齐全、bool,缺块 = 全开。"""
    enabled: dict[str, bool]


# ── 更新任务链 ──
class TaskOut(_Out):
    id: str
    source: str
    host: Optional[str] = None  # 实测可为 None(本地/无 host 任务)
    # 闭集(#484):八个状态,词表与合法转移表在 _task_state.py;OpenAPI 出枚举。
    state: TaskState
    error: Optional[str] = None
    batch_id: Optional[str] = None
    received: int
    total: int
    # #880:聚合源部分失败快照(_tasks.Task.to_dict 出海;探测器内部键,
    # 前端不消费)——S4 修批:声明进契约只为 OpenAPI/SSE 文档可查,
    # extra="allow" 本就透传,声明不改变行为。
    partial_failure: Optional[list] = None
    partial_errors: dict = Field(default_factory=dict)


class BatchOut(_Out):
    id: str
    state: BatchState   # 闭集(#484):running|paused|done
    done: int
    total: int


class TasksSnapshotOut(_Out):
    tasks: list[TaskOut]
    batch: Optional[BatchOut] = None


class TaskAcceptedOut(_Out):
    task_id: str


class AckOut(_Out):
    ok: bool


class UpdateDbOut(_Out):
    batch_id: Optional[str] = None
    refreshed: int


class AutoRefreshOut(_Out):
    """#478:「会不会自动刷新」四项查询口。interval/last_scan 在调度器未
    装配(IPRADAR_AUTO_REFRESH=0)时为 null。scheduler_age_s(#890):
    扫描循环 start() 起跑至今秒数;未装配或未起跑(直接调 scan() 的
    测试路径)→ null —— 前端靠它与 last_scan_age_s=null 联动区分
    「重启后首扫未到」与「调度器没跑」。"""
    enabled: bool
    running: bool
    interval_s: Optional[int] = None
    last_scan_age_s: Optional[float] = None
    scheduler_age_s: Optional[float] = None


class ResolverStatusOut(_Out):
    """#1048 D2:/api/db-status 的 resolver 块(键名逐字对齐
design.md §4.3);纯读内存,请求线程不扫盘不发包。"""
    state: str
    checked_at: Optional[str] = None
    next_round_at: Optional[str] = None
    index: ResolverIndexOut
    last_round: Optional[ResolverLastRoundOut] = None


class RecentFailureOut(_Out):
    """#1564:近 7 天失败面单行(source, stage, category 聚合)。时间戳
    为 epoch 秒;last_error 为入库前已脱敏的尾摘(截 200 字)。"""
    source: str
    stage: str
    category: str
    count_7d: int
    first_failed_at: float
    last_failed_at: float
    last_error: str = ""


class DbStatusOut(_Out):
    last_updated: str
    total_records: int
    scalar_records: int
    threat_records: int
    asset_records: int
    is_stale: bool
    # #860:过期源名单(与 is_stale 同谓词、同收窄面;只回前 5 个,源目录
    # 序)+ 总数。契约只加键不减键;老前端忽略新键不受影响。
    stale_sources: list[str]
    stale_source_count: int
    # #1985:物化落后源数(enabled ∩ scope 中 needs_convert 谓词命中的
    # 数目:ptr 缺失 / .rev 过代 / 数据变;四个读数口径都不一样 —— ≠
    # stale_source_count 的原始件鲜度,≠ warming_up 的冷启动旗,≠ 任务
    # done 计数)。按调用者 scope 收窄 —— 私源计数不向未点名者泄露
    # (review-1990 P1-1);读侧出错回 null,前端按「不显」处理(P2-2:
    # 本端点同时是容器健康检查地址)。只回计数不回名单;契约只加键不减
    # 键,老前端忽略。
    rebuild_pending_count: int | None = None
    # #1564:近 7 天失败面(硬失败,soft=0)。与 stale_sources 同一道软收窄
    # (私源失败不向未点名者泄露);名单只回前 20 条(按 count_7d 降序),
    # 源总数单列不截断。契约只加键不减键。
    recent_failures: list[RecentFailureOut] = []
    failure_source_count_7d: int = 0
    # #1564 评审 P2-4,#1714 裁②:账的起点(建表时刻,ledger_meta 一次
    # 写入;存量库首次打开补记,取补记时刻)——零失败也是时刻,读面拿
    # 它和 now 一比就知道 7 天窗口满没满;不再是首条失败行时刻(prune
    # 会后移、无行与真零同形)。
    failure_ledger_since: float | None = None
    covered_v6_nets: int
    warming_up: bool
    auto_refresh: AutoRefreshOut
    # #1048 D2:解析器与折索引状态块(老前端忽略新键不受影响;
    # GET /api/lookup 的 ResolverOut 占位归 D4,不在此动)
    resolver: ResolverStatusOut
    # #1043 H2:哈希留档落后警告(与 stale_sources 同一道 allowed 收窄;
    # 空列表 = 无警告,老前端忽略新键不受影响)
    warnings: list[str] = Field(default_factory=list)


# ── eval 成绩单 ──
class EvalJobOut(_Out):
    job_id: str
    source: str
    state: str
    started_at: str
    error: Optional[str] = None


class EvalVerdictOut(_Out):
    source: str
    verdict: str
    at: Optional[str] = None
    mc: Optional[float] = None
    cg: Optional[float] = None
    oc: Optional[float] = None


class EvalOverviewOut(_Out):
    current_job: Optional[EvalJobOut] = None
    verdicts: list[EvalVerdictOut]


class EvalHistoryItemOut(_Out):
    at: Optional[str] = None
    verdict: str


class EvalJobAcceptedOut(_Out):
    """POST /api/eval/{source}/run 202 —— job_id 是 eval 单槽语义。"""
    job_id: str


class EvalDetailOut(_Out):
    """latest = eval CLI 原始报告(动态 schema,宽松 dict)。"""
    latest: Optional[dict] = None
    history: list[EvalHistoryItemOut]


class EvalModelOut(_Out):
    """GET /api/eval/model —— 最新源池 corroboration-contrast 报告(advisory,
    宽松 dict:kind/w/checks/scores/…,layout 见 _eval.suite.write_model_report)。"""
    latest: Optional[dict] = None


# ── 系统 ──
# ── admin API key 管理(spec 2026-09-21 §7;契约对 Task 9 前端 FROZEN)──
class ApiKeyCreateIn(BaseModel):
    """POST /api/admin/keys 入参(严格模型:多余输入字段 422,非 _Out 透传)。"""
    name: str = Field(min_length=1)
    expires_days: Optional[int] = Field(default=None, ge=1)
    sources: Optional[list[str]] = None   # None=全部公开源;[] 拒绝(main 校验 422)


class ApiKeyPatchIn(BaseModel):
    """PATCH /api/admin/keys/{sub} 入参:省略=不改;sources 显式 null=重置
    (路由按 model_fields_set 区分省略与 null)。"""
    disabled: Optional[bool] = None
    sources: Optional[list[str]] = None


# ── token 界面配置（sources-redesign T1；契约对 Task 3 前端 FROZEN）──
class TokenStatusOut(_Out):
    """GET /api/admin/tokens 出参行。硬约束：完整 token 值永不回显，
    仅 configured + tail4（≤4 字符）。"""
    env_var: str
    sources: list[str]
    configured: bool
    tail4: Optional[str] = None


class TokenSetIn(BaseModel):
    """PUT /api/admin/tokens/{env_var} 入参。长度上限不在此声明：pydantic 422
    detail 会回带 input 原值，违反「永不回显」；≤512 在 _tokens.set_token 校验
    （HTTPException 信封不带值）。"""
    value: str = Field(min_length=1)


# ── 通知渠道列表（#741；照 token 面形态：UI 优先/write-only/尾 4 回显）──
# 行字段名 = "from"（#743 前端 api.ts 契约，修批裁决 D1：两端形状以前端为准；
# python 保留字故属性名 configured_from + alias="from"，序列化/校验都走 "from"）。
class AlertChannelIn(BaseModel):
    """PUT /api/admin/alert-channels 行：id 缺 = 新增（id 服务端生成，value
    必填）；id 有 = 改该行 value，**value 缺省 = 保持现值**（前端只回尾 4
    不可能重填原值，#743 评审必改①硬约束 —— 故 Optional，给字串时仍 ≥1）；
    scheme 白名单/长度 ≤512 在 _alert_channels 校验（write-only 同律：
    长度错误信封不带值）。"""
    id: Optional[str] = None
    value: Optional[str] = Field(default=None, min_length=1)
    # 显示名(#814):缺省 = 保持该行现名(路由用 model_dump(exclude_unset=True)
    # 保住「键缺省」与「显式 null」的区分——未动行只回 {id} 不能被顺手清名);
    # None/空串 = 清名;非空 strip 后 ≤40 字,校验在 _alert_channels.set_all)
    name: Optional[str] = None


class LarkAppCredentialsIn(BaseModel):
    """lark_app 五凭据入参：五值全必填（write-only，长度校验在
    _alert_channels.set_lark_app，信封不带值）。走 PUT /alert-channels 同
    body 的 lark_app 键（#743 前端同 PUT 携带）；/lark-app 独立路由保留。"""
    app_id: str = Field(min_length=1)
    app_secret: str = Field(min_length=1)
    verification_token: str = Field(min_length=1)
    encrypt_key: str = Field(min_length=1)
    chat_id: str = Field(min_length=1)


class AlertChannelPutIn(BaseModel):
    """PUT /api/admin/alert-channels 入参：channels 整表替换（design §4 裁：
    与设置页「保存全部」同习惯，少一个路由）+ lark_app 五凭据同一 PUT。
    **省略 channels = 整表替换成空 = 清空 UI 列表、回落 env 兜底**（与前端
    「uiRows 空就省略键」写法同语义，#743 契约）。"""
    channels: list[AlertChannelIn] = []
    lark_app: Optional[LarkAppCredentialsIn] = None


class AlertChannelOut(_Out):
    """渠道行出参：完整值永不回显，只 kind/scheme/tail4 + 来源面。
    configured_from 序列化名 = "from"（#743 前端契约，D1 裁决）。"""
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    id: str
    kind: str
    scheme: str
    tail4: Optional[str] = None
    configured_from: str = Field(alias="from")   # "ui" | "env"
    # name 刻意不声明(#816 评审 S-8,同 FieldOut 理由):status() 只对有名行
    # 写键,声明 default=None 会给每行恒补 name:null(老文件形状红线);
    # 无名行靠 extra=allow 透传时自然不带键,HTTP 层有断言钉住。
    # lark_app 合成行专有：五凭据逐字段 {configured, tail4}（write-only）
    fields: Optional[dict[str, dict]] = None


class AlertChannelsOut(_Out):
    """GET/PUT /api/admin/alert-channels 出参。channels 含三类行：UI 行、
    lark_app 合成行（kind=lark_app，fields 逐字段）、env 兜底行（from=env
    只读不可删）；effective_env/lark_app 顶层键保留（回调/测试消费）。"""
    channels: list[AlertChannelOut]
    effective_env: Optional[str] = None
    lark_app: dict[str, dict]


class OpsRoundIn(BaseModel):
    """POST /api/ops/rounds 入参（P2，票 #134）。type 闭集 {health, discover}
    在 handler 校验（422；闭集真源 = agent.mjs KWS，桥不复制
    九词/轮次闭集常量，防双源漂移）。#558 切桥：input 转可选并忽略——新引擎
    提示词自含基准面，不收输入文本，发现轮输入框已下线；字段保留（接口形状
    不变，旧前端先发/新前端不发都不报错）。"""
    type: str
    input: str | None = None


class OpsPackageOut(_Out):
    """GET /api/ops/packages 列表项（P3，票 #135）。modified = ISO-UTC。"""
    name: str
    size: int
    modified: str


class OpsPackagesOut(_Out):
    packages: list[OpsPackageOut]


class OpsFileTextOut(_Out):
    """包/台账/判例全文（逐字；渲染归 P4 前端）。"""
    text: str


class OpsLedgerRecordOut(_Out):
    """台账一行结构化记录(档案页历史执行 T1;词面单源
    = _ops_read.parse_ledger_records,设计 ledger-design.md §2.1 字段表)。"""
    line_no: int
    raw: str
    date: str
    kind: str
    event: str
    round_type: str
    round_id: str
    start_hhmm: str
    model_label: str
    usage: Optional[dict] = None
    note_raw: str
    error_code: str = ""
    channel: str = ""
    breaker_code: str = ""
    consec: Optional[int] = None
    threshold: Optional[int] = None
    malformed: bool = False
    extra_note: str = ""


class OpsRoundStepOut(_Out):
    """单步时序(修批评审 S-9(#969):state.json stages 逐步出海给 T4 详情;
    dur_ms 缺证据 = None 不编,如 discover 旧形 stages 是名字串)。"""
    name: Optional[str] = None
    dur_ms: Optional[float] = None


class OpsRoundSummaryOut(_Out):
    """GET /api/ops/rounds/summary 单轮项(档案页历史执行 T2;设计 §2.3 形)。

    steps_s = state.json 各步 dur_ms 之和(裁决 1:耗时列口径,与报告
    round-report.mjs 一致);steps = 逐步 [{name, dur_ms}](修批评审
    S-9(#969),T4 详情用);monthly = {spend, cap} 取自 state.json
    monthly_admission(本月花费/上限);wall_s / model_calls / cost =
    09-budget.json readings(墙钟/调用量/花费)。缺目录 / 缺文件 /
    坏 JSON / 无 dur_ms 证据 = 对应键 None;has_budget 只在 budget 文件
    缺失/坏时 false(state.json 坏不改它,修批评审 S-8),不编不 404。"""
    steps_s: Optional[float] = None
    steps: Optional[list[OpsRoundStepOut]] = None
    monthly: Optional[dict] = None
    wall_s: Optional[float] = None
    model_calls: Optional[int] = None
    cost: Optional[float] = None
    status: Optional[str] = None
    stage: Optional[str] = None
    error_code: Optional[str] = None
    started_at: Optional[str] = None
    updated_at: Optional[str] = None
    has_budget: bool = False


class OpsRoundsSummaryOut(_Out):
    """GET /api/ops/rounds/summary(T2;键 = 轮次 ID,逐 ID 对应)。"""
    rounds: dict[str, OpsRoundSummaryOut]


class OpsLedgerFoldGroupOut(_Out):
    """fold_groups 单组(设计 §2.2:同日同型启动失败 ≥2 折 1 组;S-13(#969)
    补模型防形状漂移)。line_nos 指进 records 取被折原文。"""
    date: str
    round_type: str
    count: int
    codes: dict[str, int]
    line_nos: list[int]


class OpsLedgerAggregateScopeOut(_Out):
    """aggregates 单范围块(按月 / 按天 / total 同形;S-13(#969) 补模型);
    字段语义单源 = _ops_read._aggregate_scope docstring。"""
    ok_by_type: dict[str, int]
    failed_by_code: dict[str, int]
    spawn_failed_by_code: dict[str, int]
    cancelled: int
    breaker_events: int
    cost_ok: Optional[float] = None
    cost_failed: Optional[float] = None
    cost_other: Optional[float] = None
    cost_total: Optional[float] = None
    cost_missing_rows: int
    usage_totals: dict[str, Optional[int]]


class OpsLedgerAggregatesOut(_Out):
    """aggregates(按月/按天/总计;月份/日期键排序出海)。"""
    by_month: dict[str, OpsLedgerAggregateScopeOut]
    by_day: dict[str, OpsLedgerAggregateScopeOut]
    total: OpsLedgerAggregateScopeOut


class OpsLedgerRecordsOut(_Out):
    """台账结构化接口(T1 解析 + T2 聚合/折叠填实;设计 §2.1/§2.2)。

    records = 主表记录(不含 other_records;被折明细仍在,fold_groups.line_nos
    指进 records 取原文);other_records =
    内存峰值/早期直跑(裁决 3,表尾开关缺省不显);fold_groups = 启动失败
    同日同型 ≥2 折叠(裁决 2);n = 缺省筛选行数(裁决 4,样本 = 148)。
    """
    records: list[OpsLedgerRecordOut]
    other_records: list[OpsLedgerRecordOut] = []
    fold_groups: list[OpsLedgerFoldGroupOut] = []
    aggregates: OpsLedgerAggregatesOut
    n: int = 0


class OpsPrecedentsOut(_Out):
    """判例名列表（无 kws = 全量倒序；kws = rg 命中面，_schema.md 排除）。"""
    precedents: list[str]


class OpsRulingIn(BaseModel):
    """POST /api/ops/ruling 入参（P3，票 #135）。verdict 闭集
    {agreed, overruled, amended}（T1 ruling_agreement 去 pending）与 amendment
    存在性约束（仅 amended 带）在 handler 校验（422；闭集真源 = 判例
    _schema.md，路由不复制常量防双源漂移——P2 同惯例）。"""
    package: str
    suggestion: str
    verdict: str
    amendment: Optional[str] = None


class OpsRulingOut(_Out):
    """人裁写回结果：created=False = 幂等零副作用（重复同裁）；superseded =
    被取代的旧条目文件名（原条目永不删）；queue_appended = 裁⑦清单是否新入行。"""
    created: bool
    precedent: str
    superseded: Optional[str] = None
    queue_appended: bool


class OpsItemOut(_Out):
    """GET /api/ops/items 列表项（P1 §1，票 #153）。十字段冻结（spec #152）；
    supersedes = 复开链指的旧条目 id（仅复开条目携带，原条目永不删）；
    modified = ISO-UTC。审阅四键写面 = T3，不在 T1 契约内。"""
    id: str
    action: str
    args: dict
    evidence: dict
    impact: str
    rollback: str
    dedup_key: dict
    severity: str
    cause_group: str
    status: str
    supersedes: Optional[str] = None
    modified: str


class OpsItemsOut(_Out):
    items: list[OpsItemOut]


class OpsItemReviewIn(BaseModel):
    """POST /api/ops/items/{id}/review 入参(P1 §3,票 #155)。verdict 闭集
    {agree, modify, ignore, snooze} 与分键参数存在性/互斥(modify 只带 args、
    ignore 只带 reason、snooze 只带 wake_at、agree 零参数)在 handler 校验
    (422;闭集真源 = spec #152 §3,路由不复制常量防双源漂移 ——
    OpsRulingIn 同惯例)。"""
    verdict: str
    args: Optional[dict] = None      # modify:新 args(必填,映射)
    reason: Optional[str] = None     # ignore:必填(非空,判例输入)
    wake_at: Optional[str] = None    # snooze:必填(ISO 8601,带时区,未来时)


class OpsItemReviewOut(_Out):
    """四键审阅结果(P1 §3,票 #155)。executed = 可逆闭集动作是否直接
    执行;proposal_only = 集外动作「仅立项」恒标(队列面零写,判例-only,
    T4 渲染不再推导闭集);precedent/created/superseded/queue_appended =
    判例落盘面(write_ruling 语义,created=False = 幂等零副作用);snooze
    键不落判例 → 判例三字段 None,wake_at = 归一 UTC 唤醒时刻。"""
    item: str
    verdict: str
    status: str
    executed: bool
    proposal_only: bool
    precedent: Optional[str] = None
    created: Optional[bool] = None
    superseded: Optional[str] = None
    queue_appended: Optional[bool] = None
    wake_at: Optional[str] = None


class OpsItemDecideIn(BaseModel):
    """POST /api/ops/items/{id}/decide 入参(#741 二键直裁)。decision 闭集
    {disable, watch} 在 handler 校验(422;真源 = _ops_review.DECIDE_DECISIONS);
    origin = 溯源面("lark:<open_id>"|"web"),逐字进判例修正案。"""
    decision: str
    days: int = 7                   # watch 睡眠天数(闭集 1–90)
    # origin 已删(S-3,修批裁决):HTTP 侧溯源固定 "web",不收客户端自报;
    # 卡片回调侧仍由路由写 lark:<open_id>。


class OpsItemDecideOut(_Out):
    """二键直裁结果(design §10 接口形状)。already_done = 条目已终态的
    语义幂等回执(200,不在 4xx/5xx 上让 Lark 反复重试);related_closed =
    停源连带关同源条目数(分叉 F)。"""
    item: str
    decision: str
    status: str
    executed: bool
    already_done: bool
    precedent: Optional[str] = None
    wake_at: Optional[str] = None
    related_closed: int = 0


class OpsClosedItemOut(_Out):
    """#1218 ①一键关已恢复项单条回执(POST /api/ops/items/close-recovered)。"""
    item: str
    source: str



class OpsSourceGroupOut(_Out):
    """#1218 ③按源聚合组行(GET /api/ops/items/by-source)。status 取组内
    最高级(active 压 snoozed),severity 组内最凶;items = 组内条目 id
    (新在前);真源 = _ops_items.aggregate_by_source(只读面,不动写面
    dedup_key 三元组)。"""
    source: str
    status: str
    severity: str
    cause_groups: list[str]
    open_count: int
    items: list[str]


class OpsSourceGroupsOut(_Out):
    groups: list[OpsSourceGroupOut]


class OpsCloseRecoveredOut(_Out):
    """checked = 本次在飞 active 总数;closed = 实际关掉清单(判例+done)。"""
    checked: int
    closed: list[OpsClosedItemOut]


# ── ops agent 配置面（票 #140 立；票 #143 多供应商扩面；永不回显约束同
# token 面 sources-redesign T1）──
class OpsAgentKeyStatusOut(_Out):
    """key 状态：configured + tail4（≤4 字符）。硬约束：完整 key 永不回显
    （沿 TokenStatusOut 先例）；空串/缺省 = 保持不改（无清除面）。

    from(#815 PR②,设计稿 §E 所有者裁选项 1):key 来源面 —— "env" = env 兜底
    链兑入(页面只读,不给清除),"config" = 盘上 agent-config.json(页面可
    更换/清除)。纯加法:老前端忽略即可;只作用于 api_keys(zai 兜底是唯一
    env 通道,tool_keys env 不入状态面,_ops_config.status 同律不标)。"""
    configured: bool
    tail4: Optional[str] = None
    # python 保留字故属性名 key_from + alias="from"(AlertChannelOut 同款,
    # #743 D1 裁决先例);缺省 None 兼老调用面构造,status() 恒显式标两值
    key_from: Optional[Literal["config", "env"]] = Field(default=None, alias="from")


class OpsModelCostOut(_Out):
    """pi-ai Model.cost 原样（单位 $/1M tokens；catalog.mjs dump 逐字）。"""
    input: Optional[float] = None
    output: Optional[float] = None
    cacheRead: Optional[float] = None
    cacheWrite: Optional[float] = None


class OpsCatalogModelOut(_Out):
    """目录单项（catalog.mjs dump 形状）；cost=None → UI 成本提示隐去。"""
    id: str
    name: str
    cost: Optional[OpsModelCostOut] = None


class OpsToolKeyStatusOut(_Out):
    """tool_keys 行(#815 PR② 拆出):同 configured+tail4 但**无 from** —— 工具
    密钥的 env 通道不入状态面(_ops_config 既有口径),api_keys 的 from 标注
    (§E 选项 1)只属于供应商 key;复用同模型会让 tool_keys 恒补 from:null
    (声明 default 会恒补键的同款红线)。"""
    configured: bool
    tail4: Optional[str] = None


class OpsAgentConfigOut(_Out):
    """GET/PUT /api/ops/agent-config 出参（票 #143 多供应商形状）。model_* =
    有效值（配置 > env > models.mjs 缺省，qualified "provider/model" 归一，
    优先级链见 _ops_config 模块头）；api_keys = 逐 provider key 状态；catalog =
    动态目录（node 子调用 dump，TTL 缓存，失败兜底闭集），catalog_source 显式
    动态/兜底；兜底结果也缓存 30 秒（#1789），这期间 PUT 的模型校验用兜底闭集
    dynamic|fallback；前端双下拉单一真相源（裁决 2026-10-20）。"""
    model_health: str
    model_discover: str
    api_keys: dict[str, OpsAgentKeyStatusOut]
    tool_keys: dict[str, OpsToolKeyStatusOut]  # 发现通道工具 key(PR3a):同型遮蔽 configured+tail4;无 from(#815 PR②)
    catalog: dict[str, list[OpsCatalogModelOut]]
    catalog_source: str


class OpsAgentConfigIn(BaseModel):
    """PUT 入参：字段全可省（缺省 = 保持不改）；api_keys 值空串 = 该家保持
    不改；tool_keys 值非空校验（槽闭集 {jina}）。api_keys/tool_keys 故意不声明
    dict[str,str]（pydantic 422 detail 回带 input
    原值，非 str 值会被回显——违「永不回显」）；类型/长度/形状校验全在
    _ops_config.update（HTTPException 信封不带值）。"""
    model_health: Optional[str] = None
    model_discover: Optional[str] = None
    api_keys: Optional[dict] = None
    tool_keys: Optional[dict] = None


class ApiKeyOut(_Out):
    """密钥元数据 —— 绝不含 JWT 本体(list 单项 / PATCH 返回形状)。"""
    sub: str
    name: str
    created_at: Optional[datetime] = None   # legacy NULL 行合法(迁移锚点,spec §9)
    last_used_at: Optional[datetime] = None
    disabled: bool
    sources: Optional[list[str]] = None
    web: bool = False                     # 种子行徽章(仅展示)


class ApiKeyCreatedOut(_Out):
    """POST /api/admin/keys 201 —— 完整 key 仅此一次出现。"""
    key: str
    meta: ApiKeyOut


class VersionOut(_Out):
    current: str
    latest: Optional[str] = None
    update_available: bool
    summary: Optional[str] = None
    release_url: str
    self_update_enabled: bool
    public_demo: bool = False   # 公开演示守卫开启且请求方非维护者(demo 探测字段)


class UpdateStateOut(_Out):
    state: str
    error: Optional[str] = None
    at: Optional[str] = None


class UpdateAcceptedOut(_Out):
    status: str


# ── 错误信封(所有 4xx/5xx 的统一 schema)──
class ErrorBody(_Out):
    code: str
    message: str
    detail: Any = None
    retry_after: Optional[int] = None


class LarkCallbackOut(_Out):
    """Lark 回调响应(#741):url_verification 回 challenge;卡片动作回
    toast + card(Lark 原位回写两键换一行结果文案)。"""
    challenge: Optional[str] = None
    toast: Optional[dict] = None
    card: Optional[dict] = None


class AlertChannelTestOut(_Out):
    """单渠道测试发送回执(#741):card_sent True/False/None——None = 非卡片
    腿(纯文本 webhook),False = 卡片腿在场但发送失败(文本腿已发)。"""
    ok: bool
    card_sent: Optional[bool] = None
    detail: str = ""


class LarkAppTestOut(_Out):
    """POST /api/admin/alert-channels/lark-app/test 回执(#768 §4.2):
    sent = 应用机器人测试卡片发送成功(send_card 拿到 message_id);
    五凭据未配置 = 422(路由层)。"""
    sent: bool


class ErrorEnvelope(_Out):
    error: ErrorBody


class ExportStatusOut(_Out):
    """GET /api/admin/export/status(#2135 U2):扫描表可用面。
    status.json 原样透传(last_attempt / table / counts 等),加上
    retained(目录里留着的表日期,新的在前)。"""
    available: bool
    schema: int = 1
    error: Optional[str] = None
    last_attempt: Optional[dict] = None
    table: Optional[dict] = None
    retained: list[str] = Field(default_factory=list)
    retained_bytes: Optional[int] = None
    keep_days: Optional[int] = None
    max_bytes: Optional[int] = None
    retention_over_cap: bool = False
    counts: Optional[dict] = None


class ExportCountOut(_Out):
    """GET /api/admin/export/ips/count:当前表日期 + 当前筛选下的恶意行数。"""
    table_date: str
    rows: int
