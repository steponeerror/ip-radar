"""运营通知编排(#741;设计 = docs/reports/2026-12-01-ops-cockpit-ui/
design.md §1/§2/§3)。只编排不碰协议:状态机在 _alerts.evaluate_ops,
Lark 细节在 _lark,条目读面在 _ops_items,推送文本腿在 _alerts.push。

事件面(design §1.2 四类 + 恢复):
- after_round(round_id, round_type):健康轮 ITEMIZE 收口后读 manifest,
  echo 行(replay 回声)不喂状态机(design「replay 不重推」);deduped =
  连续第 2 轮起推卡,reopened = 裁过又坏直接推;本轮缺席键推「已恢复」。
- item_created(res, fm):后端探测器产条挂点。error_signature ∈
  {http_401, http_403} = 缺 key 即时文本(不带按钮,分叉 D;每次非 deduped
  事件 1 次);其余连续 ≥2(created/deduped 状态机上第 2 见)推「要裁」卡。
- source_recovered(source):下载 done 终态 → 该源 detector 键全关 + 合并
  「已恢复」一条。
- round_failed / round_ok:轮次失败即时推,同轮型下次 ok 推「已恢复」。
- daily_digest_tick(now):已过 09:00 Europe/Berlin 且今天未发 → 摘要一条
  (昨日轮次数/花费、当前坏源数、等你裁数);digest_state 防重发。

故障隔离:全部公开函数吞异常 log warning(挂点在轮次收口/下载终态/调度
扫描线程,通知面故障不得反噬主链路;_ops_detectors 模块头同律)。
跨产源抑制(同一病因不因两探测器都看见就推两张卡)与「要裁不重发」
由 _alerts.evaluate_ops 状态机承担。测试缝:各公开函数 deliver= 关键字
注入(显式参数,免私有名 patch;#615 纪律)/ _now 可 monkeypatch。
"""
import json
import logging
import os
import time
from pathlib import Path

from . import _alerts, _lark, _ops_autoclose, _ops_items, _ops_read, _ops_store
from ._alert_channels import lark_app_credentials

logger = logging.getLogger(__name__)

DETECTOR_SCOPE = "detector"
ROUND_FAIL_SCOPE_PREFIX = "round_fail"
ITEMIZE_SCOPE_PREFIX = "itemize:"
KEY_FAMILIES = ("http_401", "http_403")   # 缺 key 族(_error_family 单列同口径)
_ITEMIZE_MANIFEST = "06-itemize-manifest.json"   # ops/pipeline-core/artifacts.mjs A.ITEMIZE_MANIFEST
_VERIFY_SUPPRESSED = "02-verify-suppressed.json"   # ops/pipeline-core/artifacts.mjs A.VERIFY_SUPPRESSED
_ITEMIZE_ALERT_MARKER = "itemize-alert.json"   # 与 _ops_cron_feed 同名常量(#1580)
# #1580 C3 幂等闸标记(轮目录内;命名同 round-fail-alert 的 fail-alert.json
# 不占工件编号位——它是告警自有去重标记,不是管线工件)。after_round 每轮只
# 喂一次:backend 车道 round_ok 与 cron 尾步补喂(_ops_cron_feed,生产定时轮
# 不经 backend)共用同一闸,防重喂把 autoclose streak 双计、状态机重复评估。


def _now() -> float:
    return time.time()


def _deliver(dedup_key: str, kind: str, msg: dict) -> str | None | bool:
    """双腿出口(design §12):文本走既有 webhook(apprise,零改动);
    带按钮卡片走应用机器人(_lark_app 凭据,未配置 None = 单文本腿)。
    卡片发送失败 → None(状态面照记已通知,文本腿已在场,design §3.5)。
    #1579:文本腿失败 → False(evaluate_ops 据此不刷 last_notified,
    保留挂起态退避重发)。
    #1604 ④:文本腿 False = 这条告警实际没出声,静默丢证据违反
    「无证据即无话」,打 warning 留痕;未配置(无 URL)是另一条 warning,
    返回值语义不同(未配置 = None,不触发退避)。不落 URL(约束 5)。"""
    if not _alerts.push(msg["title"], msg["body"]):
        if _alerts.split_urls(os.environ.get("IP_RADAR_ALERT_URLS", "")):
            logger.warning("ops notify 文本腿发送失败(key=%s kind=%s)",
                           dedup_key, kind)
            return False   # 已配置仍 False = 发送失败(#1579)
        logger.warning("ops notify 未配置推送地址,跳过(key=%s kind=%s)",
                       dedup_key, kind)
        return None   # 未配置通道 ≠ 发送失败,不进退避(#1604 契约)
    card = msg.get("card")
    if card is None:
        return None
    cfg = lark_app_credentials()
    if cfg is None:
        return None
    return _lark.send_card(cfg, card)


def _render_any(key: str, kind: str, outcome) -> dict:
    # evaluate_ops 恢复分支也走同一 render;kind=recovered 分流到恢复文案
    if kind == "recovered":
        return _render_recovered(key, kind, outcome)
    return _render_event(key, kind, outcome)


def _source_of(key: str) -> str:
    return key.split("|", 1)[0]


def _item_of_key(key: str) -> dict | None:
    """dedup_key → 在飞条目 frontmatter(卡片文案/按钮 value 用;缺席 None)。"""
    source, probe_class, error_signature = key.split("|", 2)
    for it in _ops_items.list_items():
        if it["status"] in ("active", "snoozed") \
                and it["dedup_key"]["source"] == source \
                and it["dedup_key"]["probe_class"] == probe_class \
                and it["dedup_key"]["error_signature"] == error_signature:
            return it
    return None


def _render_event(key: str, kind: str, outcome: str | None) -> dict:
    """「要裁」事件文案:一句问式待办 + 后果随键 + 卡片两键(ui-guidelines
    §四 文案规则;design §3.7 固定形)。缺 key 族走纯文本指路(分叉 D)。
    #880 修批(P1-1):partial 条目沿用 http_403 等现成签名,会落 KEY
    分支——但「源要 key」方向说错(partial 不缺令牌,vps_geofeeds 等源
    根本没有 token 槽)也不带坏家名。先查条目 evidence.partial_feeds,
    命中走 partial 专属文案(标题带家名 +「整源没挂,只是这几家证据
    停更」),照附 decide_card;条目不在飞(查无)才落 KEY 分支。
    #1604 ③:卡片腿在不在场分叉文案——「 或 Lark 卡片上裁」只在卡真
    发得出去时说(partial 与通用两处一起改)。"""
    source = _source_of(key)
    item = _item_of_key(key)
    probe_class, sig = key.split("|")[1:3]
    card = _lark.decide_card(item) if item is not None else None
    # #1604 ③:卡片腿真在场 = 条目在飞 且 飞书应用凭据齐(缺凭据
    # _deliver 发不出卡,文案不能再承诺「Lark 卡片上裁」——文本里
    # 承诺一张不存在的卡,design §2.5);card 本体照附,_deliver 会裁。
    leg = card is not None and lark_app_credentials() is not None
    tail = ":停用 / 继续观察。" if not leg else \
        " 或 Lark 卡片上裁:停用 / 继续观察。"
    if item is not None and (item.get("evidence") or {}).get("partial_feeds"):
        feeds = ", ".join(str(f) for f in item["evidence"]["partial_feeds"])
        return {
            "title": f"ipradar: {source} 部分 feed 停更({feeds})",
            "body": (f"{source} 整源没挂,只是这几家证据停更({sig}):"
                     f"{feeds}。去运营页→待处理{tail}"),
            "card": card,
        }
    if outcome is not None and sig in KEY_FAMILIES:
        return {
            "title": f"ipradar: {source} 源要 key",
            "body": (f"{source} 源连续返回 401/403(缺令牌)。"
                     "去设置→源 填 token。"),
        }
    if probe_class == "disk_usage":
        # PR #2321 评审 OCR-2321-3(按 #2178 R3 先例,本 PR 同理由修):
        # 盘账本条目不是「源持续异常」,停用/继续观察的按钮语义不成立
        # (机器只报不删,测量建言人裁终局)。文案单独分支;卡照附——
        # _lark.decide_card 对这类条目只陈述不带两键(r2 OCR-2321-1:
        # 不附卡则那条分支在生产不可达,两处注释也对不上)。
        # 越线/预警分叉(PR #2321 二审 P2 = OCR-2321-2):over 档不再
        # 低报成「到预警档」。
        occupied = ("已超 60 GB 线" if sig == "data_over_limit"
                    else "到预警档(60 GB 线的 80%)")
        return {
            "title": f"ipradar: 待裁 {source}(数据目录对 60 GB 线)",
            "body": (f"数据目录占用{occupied}({sig})。"
                     "机器不自动删,去运营页看类别表再定。"),
            "card": card,
        }
    if sig == "exclusive_rate_low":
        # PR #2178 二轮评审 R3:exclusive_rate_low 不走「停用 / 继续观察」
        # 通用兜底(与裁决 R1「机器不停源」不贴),文案单独分支。
        return {
            "title": f"ipradar: 待裁 {source}(独占率偏低)",
            "body": (f"{source} 独占率连续偏低,机器只记条目不停源,"
                     "去运营页看读数再定。"),
            "card": card,
        }
    return {
        "title": f"ipradar: 待裁 {source}({sig})",
        "body": (f"{source} 源持续异常({sig}),第 2 次以上见到。"
                 f"去运营页→待处理{tail}"),
        "card": card,
    }


def _render_recovered(key: str, kind: str, outcome: None = None) -> dict:
    return {"title": f"ipradar: {_source_of(key)} 已恢复",
            "body": f"{key} 的异常已消失,本轮起不再提醒。"}


def _in_flight_keys(round_dir: Path) -> set[str] | None:
    """抑制工件 02-verify-suppressed.json 里 rule_id == "in_flight" 的
    全签去重键集合(source|probe_class|sig;#1604 ①喂状态机用)。
    工件读不到/不可解析 → None(调用方不喂不计数,无证据不计数)。"""
    try:
        data = json.loads(
            (round_dir / _VERIFY_SUPPRESSED).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    out: set[str] = set()
    for row in data.get("suppressed") or []:
        if not isinstance(row, dict) or row.get("rule_id") != "in_flight":
            continue
        dk = row.get("dedup_key") or ""
        if isinstance(dk, str) and dk.count("|") == 2:
            out.add(dk)
    return out


def _in_flight_sources(round_dir: Path) -> set[str] | None:
    """抑制工件 in_flight 行的源名集合(#1243 乙案:在飞源当坏键归零;
    规则命中的行不算坏键,不计入)。工件读不到/不可解析 → None。"""
    keys = _in_flight_keys(round_dir)
    if keys is None:
        return None
    return {k.split("|", 1)[0] for k in keys if k}


def _mark_itemize_fed(round_dir: Path, note: str) -> None:
    """落 itemize-alert.json 标记(emitted 相;原子写,#1712 评审 P2:cron
    补喂与 backend 车道可并发读同一标记,防读侧见半截 JSON;写败随外层
    try 吞,不反噬轮次)。"""
    _ops_store.atomic_write_text(
        round_dir / _ITEMIZE_ALERT_MARKER,
        json.dumps({"phase": "emitted", "note": note}) + "\n")


def after_round(round_id: str, round_type: str, *, deliver=None) -> list[dict]:
    """健康轮收口后(design §2.1 推荐接线:后端读 manifest,node 侧零改动)。
    echo 行(replay 回声)不喂(design「replay 不重推」;#1604 ②收紧为
    清单含回声行 → 整轮不喂:回声轮的坏键集不是本轮证据,空集喂进
    evaluate_ops 等于「全体缺席」,会把挂起键当恢复证据静默删掉)。
    #1604 ①:VERIFY 压掉的 in_flight 行也是坏信号(同签条目在飞还有
    未决问题,#1243 乙案同口径),喂状态机——snoozed/无条目按 created
    (挂起键保留、观察期内不推),active 条目按 deduped(第 2 见推,
design §3.3);缺席时也不被当恢复删掉。"""
    try:
        path = Path(_ops_store.ops_root()) / "rounds" / round_id / _ITEMIZE_MANIFEST
        # #1580 幂等闸:标记在场 = 本轮已喂过(任何相,含回声轮),零喂。
        # 标记在喂入口径各终态分支统一落(回声轮也落:cron 补喂面不每窗重解析
        # 同一回声轮;清单缺席不落——清单可能晚到,晚到仍可喂)。
        if (path.parent / _ITEMIZE_ALERT_MARKER).exists():
            return []
        if not path.is_file():
            return []
        manifest = (json.loads(path.read_text(encoding="utf-8")) or {})
        rows = manifest.get("rows") or []
        has_echo = any(r.get("echo") is True for r in rows)
        if has_echo:
            _mark_itemize_fed(path.parent, "echo")   # #1604 ② 零喂,但记已处理
            return []   # #1604 ②:回放回声轮零喂(推与恢复分支都不走)
        bad = {}
        for r in rows:
            dk = r.get("dedup_key") or {}
            # steps.mjs rows 的 dedup_key 是串(source|probe_class|sig);
            # 容结构体形态(dedup_key_struct 三元)兜底
            key = dk if isinstance(dk, str) else "|".join((
                dk.get("source", ""), dk.get("probe_class", ""),
                dk.get("error_signature", "")))
            if not key.startswith("|"):
                bad[key] = r.get("outcome", "created")
        in_flight = _in_flight_keys(path.parent)
        for kf in in_flight or ():
            if kf not in bad:
                # #1604 ① 回修(评审 P1;design §3.3):snoozed / 无条目按
                # created 喂(挂起不推,缺席不删);观察期到条目成 active
                # 后按 deduped 喂(要裁类第 2 见 = 推)——否则 active 条目
                # 永远落「不在 push_on」分支,观察期结束也推不出。
                it = _item_of_key(kf)
                bad[kf] = "created" if (
                    it is None or it["status"] == "snoozed") else "deduped"
        # bad 为空(本轮零坏键)= 全体缺席 → evaluate_ops 恢复分支接管
        pushed = _alerts.evaluate_ops(
            f"{ITEMIZE_SCOPE_PREFIX}{round_type}", bad, _now(),
            _render_any, deliver=_deliver if deliver is None else deliver)
        # #1218 ②B:状态件轮转挂点——连续 N 轮无坏键的源自动关单(窄口径
        # 见 _ops_autoclose 模块头;故障随外层 try 吞,通知/关单面不反噬轮次)。
        # 只在 health 轮计数(评审修批 P2):health/discover 轮共用一张
        # ops_health_streak 会把「连续 3 轮」稀释成混轮(2 健康轮 + 1 发现轮)。
        # 空清单≠健康(二轮修批 P1-B;#1243 乙案精确版):echo 行 = replay 轮
        # 回声,非健康证据,整轮不调 tick(不 +1 也不归零)。suppressed>0 不再
        # 整轮一刀切:读同目录抑制工件(VERIFY 把 in_flight 与规则命中旗标
        # 踢出幸存集在出行之前,steps.mjs:262-270,清单恒缺这两类源;
        # 工件名/形状 = steps.mjs VERIFY 写 02-verify-suppressed.json,
        # {suppressed: [{dedup_key: "source|probe_class|sig", rule_id}]}),
        # rule_id == "in_flight" 的源当坏键喂 tick 归零(实情 = 同签条目
        # 在飞还有未决问题,不是健康);规则命中(rule 压制)的行不算坏键,
        # 照常计健康;工件读不到/不可解析时退回整轮不计数(无证据不计数)。
        if round_type == "health":
            bad_sources = {key.split("|", 1)[0] for key in bad if key}
            if manifest.get("suppressed", 0) and in_flight is None:
                _mark_itemize_fed(path.parent, "suppressed_artifact_absent")
                return pushed   # 抑制工件缺席:退回不计数(无证据不计数)
            _ops_autoclose.round_health_tick(bad_sources, _now())
        _mark_itemize_fed(path.parent, f"fed:{len(pushed)}")
        return pushed
    except Exception:
        logger.warning("ops notify after_round 失败(round %s)", round_id,
                       exc_info=True)
        return []


def item_created(res: dict, fm: dict, *, deliver=None) -> list[dict]:
    """后端探测器产条挂点(create_item 返回值 + 条目字段面)。outcome 映射:
    created∧supersedes = reopened(裁过又坏);created = 首见;其余 = deduped。
    缺 key 族即时类(design §1.2):首见即推、同族在飞不重推(push_first),
    不带按钮(分叉 D);其余要裁类第 2 见才推(缺省 push_on)。"""
    try:
        key = "|".join((fm["dedup_key"]["source"], fm["dedup_key"]["probe_class"],
                        fm["dedup_key"]["error_signature"]))
        # #1606(design-1580 §8 同族风险实测):snoozed 观察期内(wake_at
        # 未到,_item_of_key 呈现 snoozed)同键事件不推、不建状态行——人
        # snooze 时 close_ops_state 已删状态行,不拦则即时类首见即推、要裁
        # 类第二见重发。观察期结束 list_items 惰性唤醒成 active,恢复正常
        # 口径(与运营轮 ITEMIZE 腿 design §观察期保护同口径)。
        item = _item_of_key(key)
        if item is not None and item["status"] == "snoozed":
            return []
        if res.get("created"):
            outcome = "reopened" if res.get("supersedes") else "created"
        else:
            outcome = "deduped"
        immediate = fm["dedup_key"]["error_signature"] in KEY_FAMILIES
        return _alerts.evaluate_ops(
            DETECTOR_SCOPE, {key: outcome}, _now(),
            _render_event, deliver=_deliver if deliver is None else deliver, push_first=immediate,
            recover_absent=False)   # 单键事件:他键缺席不是恢复证据
    except Exception:
        logger.warning("ops notify item_created 失败", exc_info=True)
        return []


def source_recovered(source: str, *, keep_keys: set[str] | None = None,
                     deliver=None) -> list[dict]:
    """下载 done 终态挂点(design §2.4):该源名下 detector 键全部按「已恢复」
    关掉(推过才推恢复,挂起未推的静默删;定点恢复不碰他源键)。
    #880 修批(P2-3):keep_keys 给定时只关不属于这些错误族的键——
    done-但-部分失败把本轮错误族传进来:本轮坏家对应的键不关(坏家
    还挂着不是恢复),同源其它族整源失败旧键照常「已恢复」,每日摘要
    「当前异常键」不长期虚高。"""
    try:
        keys = _alerts.list_ops_keys(DETECTOR_SCOPE, source)
        if keep_keys:
            keys = [k for k in keys if k.split("|")[2] not in keep_keys]
        if not keys:
            return []
        return _alerts.recover_ops_keys(
            DETECTOR_SCOPE, keys, _now(), _render_recovered,
            deliver=_deliver if deliver is None else deliver)
    except Exception:
        logger.warning("ops notify source_recovered 失败(%s)", source,
                       exc_info=True)
        return []


def round_failed(round_type: str, code: str, *, deliver=None) -> list[dict]:
    """轮次收口失败挂点(design §1.2:每个 (轮型,错误码) 事件 1 次)。"""
    try:
        key = f"{round_type}|{code or 'infra'}"
        return _alerts.evaluate_ops(
            f"{ROUND_FAIL_SCOPE_PREFIX}:{round_type}", {key: "reopened"},
            _now(),
            lambda key, kind, outcome: {
                "title": f"ipradar: {round_type} 轮失败(code={code or 'infra'})",
                "body": f"运营{round_type}轮收口失败(code={code or 'infra'})。"
                        "去运营页→过去轮次 看。",
            },
            deliver=_deliver if deliver is None else deliver, push_on=("created", "reopened"),
            recover_absent=False)   # 单键事件:他键缺席不是恢复证据
    except Exception:
        logger.warning("ops notify round_failed 失败(%s)", round_type,
                       exc_info=True)
        return []


def round_ok(round_type: str, *, deliver=None) -> list[dict]:
    """轮次 ok 挂点:该轮型失败键全部推「已恢复」后关(design §1.2)。"""
    try:
        return _alerts.evaluate_ops(
            f"{ROUND_FAIL_SCOPE_PREFIX}:{round_type}", {}, _now(),
            lambda key, kind, outcome: {
                "title": f"ipradar: {round_type} 轮已恢复",
                "body": f"运营{round_type}轮本轮成功,失败(code=键后段)不再提醒。",
            },
            deliver=_deliver if deliver is None else deliver)
    except Exception:
        logger.warning("ops notify round_ok 失败(%s)", round_type,
                       exc_info=True)
        return []


# ── #1562 轮事实驱动恢复扫:round_fail 告警两条车道都能清 ─────────────────
# 根因(#744 第 23 题发现 2):恢复钩子 round_ok 只接在 backend 车道
# run_round(#1562 前的调用点),而生产 cron 是 deploy/ops-cron-v2.sh 用
# node 直跑运营轮,不经 backend——done 轮再多也不清行。
# 方案裁(#1562 票面二选一):选 (b) backend 侧按上一轮工件自行判定并清,
# 不依赖调用方;否 (a) node 收口调 backend 内部端点——cron 容器侧要新增
# 鉴权/网络面,而镜像件 rounds/<id>/state.json 两条车道本来就都写
# (round-state.mjs 终态回写单源),backend 调度扫描既有挂点旁读件即可,
# node 侧零改动。只清不创建:失败告警的创建条件不动(开工声明)。

_ROUND_STATE_NAME = "state.json"
# 终态词表 = round-state.mjs 状态流注释(done/failed + #415 aborted);
# 在飞镜像(running/无 status)不判——在飞不是恢复证据(宁少算)。
_ROUND_TERMINAL_STATUS = frozenset({"done", "failed", "aborted"})
# 进程内 marker:round_type -> 已扫过的最新终态轮号。同一终态轮只判一次;
# 重启后首次扫重判(round_ok 空 bad_set 幂等,已推过的键照旧不重发——
# evaluate_ops 分叉 C),卡住的旧告警重启后仍能清。
_swept_terminal: dict[str, str] = {}


def _round_type_of(round_id: str, state: dict) -> str:
    """轮型:镜像件 type 字段优先(health-round.mjs bootstrap schema 形);
    缺字段回退轮号尾段(行类 v1 件无 type;#558 撞号弃跑的 -r<nn> 后缀剥掉)。"""
    t = state.get("type")
    if isinstance(t, str) and t:
        return t
    tail = round_id.rsplit("-", 1)[-1]
    if tail.startswith("r") and tail[1:].isdigit():
        tail = round_id.rsplit("-", 2)[-2]
    return tail


def sweep_round_recovery(*, deliver=None) -> list[dict]:
    """扫 rounds/*/state.json,每轮型取最新终态轮;done 即走 round_ok 等价
    清理(#1562)。两条车道共用同一段恢复逻辑:backend 车道 run_round 本就
    直调 round_ok(扫再判一次 = 空 bad_set 零操作),cron node 直跑车道由
    调度扫描尾挂点(_scheduler.scan 的 daily_digest_tick 旁)调本函数。
    只清不创建:最新终态 failed/aborted 不动任何键(创建走既有 round_failed
    路径,不在本面)。轮号字典序即时间序(new_round_id 同律)。故障随外层
    try 吞:挂点在调度扫描线程,通知面故障不得反噬主链(模块头同律)。
    测试缝:deliver= 注入(同各公开函数);marker 经 _swept_terminal 重置。"""
    try:
        rounds_dir = Path(_ops_store.ops_root()) / "rounds"
        if not rounds_dir.is_dir():
            return []
        latest: dict[str, tuple[str, str]] = {}   # round_type -> (round_id, status)
        for d in rounds_dir.iterdir():
            if not d.is_dir():
                continue
            f = d / _ROUND_STATE_NAME
            if not f.is_file():
                continue
            try:
                state = json.loads(f.read_text(encoding="utf-8") or "{}")
            except (OSError, ValueError):
                continue   # 坏件不判(无证据不动键)
            if not isinstance(state, dict):
                continue
            status = state.get("status")
            if status not in _ROUND_TERMINAL_STATUS:
                continue
            rid = state.get("round_id") if isinstance(
                state.get("round_id"), str) else d.name
            rt = _round_type_of(d.name, state)
            cur = latest.get(rt)
            if cur is None or rid > cur[0]:
                latest[rt] = (rid, status)
        pushed: list[dict] = []
        for rt, (rid, status) in sorted(latest.items()):
            if _swept_terminal.get(rt) == rid:
                continue   # 同一终态轮已判过
            _swept_terminal[rt] = rid
            if status == "done":
                pushed.extend(round_ok(rt, deliver=deliver))
        return pushed
    except Exception:
        logger.warning("ops round_fail 恢复扫失败", exc_info=True)
        return []


# 「真轮次」行类闭集(裁决点 6,2026-12-07;词面单源 = _ops_read.parse_ledger_records)
_DIGEST_ROUND_KINDS = frozenset({"round_ok", "round_failed", "spawn_failed", "cancelled"})
# 「真跑」排除名单(修批 steering ③,#969 评审带出):kind 是轮类但没真跑的行,
# 按 event 排除——月帽拒跑留痕(budget_refused)、spawn 拒跑占号(spawn_rejected)。
_DIGEST_NON_RUN_EVENTS = frozenset({"budget_refused", "spawn_rejected"})

# #1605(design-1580 §4.1 变体):摘要键清单每作用域行数上限——宁少算,
# 不往 Lark 里倒几百行;超出行写「还有 N 个」。
_DIGEST_KEY_CAP = 10


def _digest_scope_label(scope: str) -> str:
    """#1605:ops_alert_state 的 scope → 摘要分组名(design §4.1 三组)。"""
    if scope == DETECTOR_SCOPE:
        return "源探测器"
    if scope.startswith(ITEMIZE_SCOPE_PREFIX):
        return f"健康轮条目({scope[len(ITEMIZE_SCOPE_PREFIX):]})"
    if scope.startswith(ROUND_FAIL_SCOPE_PREFIX):
        return f"轮次失败({scope.split(':', 1)[1]})"
    return scope


def _render_digest(now: float) -> dict:
    """每日摘要文案(design §1.2:昨日轮次 N 及结果/花费/坏源数/等你裁数)。
    now 由调用方注入(P1-3 修批:不摸真实墙钟,测试可钉任意日期)。"""
    from datetime import datetime, timedelta
    from zoneinfo import ZoneInfo
    local_now = datetime.fromtimestamp(now, tz=ZoneInfo("Europe/Berlin"))
    yesterday = (local_now - timedelta(days=1)).strftime("%Y-%m-%d")
    rounds, cost = 0, 0.0
    try:
        # 裁决点 6(2026-12-07,ledger-rulings.md):「昨日轮次 N 轮」只数真轮次
        # (round_ok/round_failed/spawn_failed/cancelled)——内存峰值行、早期直跑
        # 行等非轮次记录不再算轮。花费仍按当日全部有 cost 的行合计(口径不变)。
        for rec in _ops_read.parse_ledger_records(_ops_read.read_ledger() or ""):
            if rec["date"] != yesterday:
                continue
            usage = rec["usage"] or {}
            if usage.get("cost"):
                cost += float(usage["cost"])
            if (rec["kind"] in _DIGEST_ROUND_KINDS
                    and rec["event"] not in _DIGEST_NON_RUN_EVENTS):
                rounds += 1
    except Exception:
        logger.warning("ops digest 台账读面失败", exc_info=True)
    # #1564(design-1564 §4.3):摘要多半句失败面 —— 近 7 天硬失败 N 源
    # (最多 <源> <类别> M 次)。读数来自 failure_events 持久账;读失败
    # 兑成「(失败面读数不可用)」,不编数字(无证据即无话)。
    try:
        fs = _alerts.failure_summary(now)
        n = fs["failure_source_count_7d"]
        if n:
            top = fs["recent_failures"][0] if fs["recent_failures"] else None
            fail_line = (f"近 7 天刷新失败 {n} 源"
                         + (f"(最多 {top['source']} {top['category']} "
                            f"{top['count_7d']} 次)" if top else "") + ";")
        else:
            fail_line = ""
    except Exception:
        logger.warning("ops digest 失败账读面失败", exc_info=True)
        fail_line = "(失败面读数不可用);"
    # #1605:「异常键 N 个」计数升格成按键清单(design-1580 §4.1 变体)。
    # 数据 = ops_alert_state 快照(此刻在挂的),每行带挂起时长与推没推过;
    # 无行 = 无在挂告警(无证据即无话)。
    from collections import defaultdict
    groups: dict[str, list[dict]] = defaultdict(list)
    for row in _alerts.list_ops_state():
        groups[row["scope"]].append(row)
    if not groups:
        alert_line = "无在挂告警"
    else:
        lines: list[str] = []
        for scope, rows_ in sorted(groups.items()):
            label = _digest_scope_label(scope)
            for row in rows_[:_DIGEST_KEY_CAP]:
                hours = max(0, int((now - row["active_since"]) / 3600))
                dur = "不足 1 小时" if hours == 0 else f"{hours} 小时"
                # #1658(review-1607 P3):last_notified IS NULL 在 #1589 后是两态
                # ——首见挂起 / 发送失败退避中(后者记 meta_json.send_fail);读口
                # 带出 send_fail_count + send_fail_at。评审 P1-A:退避只是「重发
                # 门」不是定时器(_alerts #1579 头注),日报 09:00 发时多数行的窗
                # 已过期——now < _send_retry_at 才称「退避中」,过期称「待重发」;
                # 拿不到失败时刻用中性措辞,不声称在退避。措辞与 _log_send_fail
                # 状态行同族(发送失败…退避重发)。
                if row["last_notified"]:
                    notified = "已推送"
                elif row.get("send_fail_count"):
                    fail_at = row.get("send_fail_at")
                    retry_at = (_alerts._send_retry_at(
                        {"at": fail_at, "count": row["send_fail_count"]})
                        if fail_at is not None else None)
                    if retry_at is None:
                        notified = f"发送失败 {row['send_fail_count']} 次"
                    elif now < retry_at:
                        until = datetime.fromtimestamp(
                            retry_at, tz=ZoneInfo("Europe/Berlin")).strftime("%H:%M")
                        notified = (f"发送失败 {row['send_fail_count']} 次,"
                                    f"退避中(至 {until})")
                    else:
                        notified = f"发送失败 {row['send_fail_count']} 次,待重发"
                else:
                    notified = "未推送"
                lines.append(
                    f"- [{label}] {row['dedup_key']}(挂起 {dur},{notified})")
            if len(rows_) > _DIGEST_KEY_CAP:
                lines.append(
                    f"- [{label}] 还有 {len(rows_) - _DIGEST_KEY_CAP} 个")
        alert_line = "当前在挂告警:\n" + "\n".join(lines)
    pending = sum(1 for it in _ops_items.list_items() if it["status"] == "active")
    return {
        "title": f"ipradar: 每日摘要 {local_now.strftime('%m-%d')}",
        # 评审 review-1607 P3-1:「等你裁 N 条」放在清单前,免得粘在末行
        # 清单条目后面(每天 Lark 可见)。
        "body": (f"昨日轮次 {rounds} 轮,花费 ¥{cost:.4f};{fail_line}等你裁 {pending} 条;"
                 f"{alert_line}。"),
    }


def daily_digest_tick(now: float | None = None) -> bool:
    """调度扫描尾挂点(design §1.2:_alerts.prune 旁惰性判到)。"""
    try:
        digest_id = _alerts.digest_due(now if now is not None else _now())
        if digest_id is None:
            return False
        msg = _render_digest(now if now is not None else _now())
        _alerts.push(msg["title"], msg["body"])
        _alerts.digest_mark(digest_id, now if now is not None else _now())
        return True
    except Exception:
        logger.warning("ops daily digest 失败", exc_info=True)
        return False
