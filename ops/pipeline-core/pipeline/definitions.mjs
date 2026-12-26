// definitions.mjs — 轮次定义表与 ctx 形状单源(纯数据,零编排)。#559 票 C 从旧引擎入口
// pipeline.mjs:22-135 逐字搬出(表内容一个字不改;git diff 可验),STEP_ROUND 自 pipeline/faux.mjs
// 随迁(faux.mjs 其余半边是 v1 编排,随旧引擎退役整件删)。消费方:v2 生产(run-discover/tasks 三件)、
// v2 测试(rounds/gate-contract)。加状态须过 spec 变更+三元组铁律:无工件/无门/无失败语义=不配当状态。
// 加相位还要动的手抄表(文案、实现)由 agent-v2/tests/phase-roster.test.mjs 对拍本表,漏一处 CI 红。
import path from "node:path";
import { DOCS_ROOT } from "../tools.mjs";

const AGENT_DIR = path.resolve(import.meta.dirname, "..");
export const DEFAULT_FIXTURES_DIR = path.join(AGENT_DIR, "fixtures", "pipeline"); // 缺省 fixtures 路径(自测显式引用=同路径显式面,#170)
// ctx 派生路径单一形状源(mkCtx 与崩溃恢复重建共用;终审 smell 收口:加字段不再两处改)
const ctxPaths = (OPS_ROOT, roundId) => ({
  rulesFile: path.join(OPS_ROOT, "rules", "suppressions.json"),
  itemsDir: path.join(OPS_ROOT, "items"), // 在飞条目面真源(_ops_items 树,P2 #164;P4 起兼 ITEMIZE 落笔面)
  retroFile: path.join(OPS_ROOT, "retro", `${roundId}.json`), retroAuditKey: roundId,
});

// ctx 形状唯一真源(#204 C3):mkCtx(校验后的新值)与 runResume(state 复原+缺旋钮补 env)
// 共用本构造——此前 runResume 手工重建 ctx 与 mkCtx 形状漂移靠人记(终审 smell:加字段两处改)。
// 职责边界:旋钮值校验留 mkCtx 进本函数前(不放松不前移);本函数零校验零补齐——resume 的
// state.budget_cny 可为 undefined(旧轮)须原样过。state 传引用不克隆;modelCalls/dupRegistry/
// usage 每次新建(resume 重开=usage 从零计,断点前已花量不可回收,宁少算口径)。
export const ctxShape = ({ type, roundId, opsRoot, env, log, fixturesDir, modelFace, budgetCny, budgetKnobs, breakerKnobs, state }) => ({
  type, roundId,
  dir: path.join(opsRoot, "rounds", String(roundId)), // String():resume argv 面与 mkCtx 字符串面同算
  env, log, fixturesDir, modelFace, budgetCny, budgetKnobs, breakerKnobs,
  modelCalls: 0, dupRegistry: new Map(), opsRoot,
  ...ctxPaths(opsRoot, roundId), // 派生路径单源(含 retroAuditKey;replay 面事后覆写不受影响)
  ledgerFile: env.LEDGER_FILE ?? process.env.LEDGER_FILE ?? path.join(DOCS_ROOT, "ops", "ledger.md"),
  pkg: null, verify: null, envelope: null,
  discoverHost: null, // #217 T3.5:ctx 级发现宿主惰性单例位(SHORTLIST 直装/MEASURE 补发共用;v2 每相位各建一份帽各计,#734 B;discover 轮专用,health 恒 null)
  usage: { input: 0, output: 0, totalTokens: 0, cost: 0 },
  state,
});

// ── 轮次定义表(数据非代码;C稿 §2.2 十状态;加状态须过 spec 变更+三元组铁律:无工件/无门/无失败语义=不配当状态)──
// 每态:name/kind(script|model|bookend|terminal)/model(提示词键;v2 执行面选择=model-round/faux-face)/工件清单(out)/门/失败语义三元组
// fail={retry,terminal,degrade?,perItem?}(重试上限/终态错误码∈ERROR_CODES 闭集/降级路径);skipWhen=命名谓词闭集。
// 注:IDLE 准入门(车道/预算/同型在飞,C稿 §2.2 十态之一)不在此表——属宿主接线,落 P5(#167);
// 本表=跑步态集+CLOSE+FAILED,防误读十状态缺一(审后注 reviewer P2-1)。
export const HEALTH_PIPELINE = [
  { name: "PROBE", kind: "script", model: null,
    out: ["01-probe-freshness.tsv", "01-probe-matrix.json", "01-probe-summary.json"],
    gate: "G_PROBE", artifact: "01-probe-summary.json",
    fail: { retry: 2, terminal: "infra" } }, // 暂态(超时/网络)重试≤2;门败=终态 infra(工件保留)
  { name: "VERIFY", kind: "script", model: null,
    out: ["02-verify-survivors.json", "02-verify-suppressed.json", "02-verify-rules.json"],
    gate: "G_VERIFY", artifact: "02-verify-survivors.json",
    fail: { retry: 0, terminal: "infra" } }, // 规则文件坏=终态 infra;规则零命中=空集照常通过(降级直通);02-verify-rules.json=轮次时点版快照(#164 审 P2-6,#167)
  { name: "TRIAGE", kind: "model", model: "health/triage", skipWhen: "no_survivors",
    out: ["03-triage-hypotheses.json", "03-triage-transcript.jsonl"],
    gate: "G_TRIAGE", artifact: "03-triage-hypotheses.json",
    fail: { retry: 1, terminal: "model_face" } }, // schema 违例重试≤1;幸存集空=门直过(零假设合法);#1631 空轮短路:幸存集空=canned 直落零模型调用(steps.triageCanned,health-round 派发面;非空轮字节不变)
  { name: "DISPATCH", kind: "script", model: null, skipWhen: "no_need_deep",
    out: ["04-dispatch-bundles.json"], gate: "G_DISPATCH", artifact: "04-dispatch-bundles.json",
    fail: { retry: 0, degrade: "budget_truncate", terminal: "infra" } }, // 预算不够=降级截尾(非失败);bug=infra
  { name: "DEEP", kind: "model", model: "health/deep", forEach: "bundles",
    out: ["05-deep-verdicts.json"], gate: "G_DEEP", artifact: "05-deep-verdicts.json",
    fail: { retry: 1, perItem: "unresolved", terminal: "model_face" } }, // 真开启 P4 #166:逐假设单发新上下文(独立轮窗),
  // 微探针闭集 ≤3/假设,evidence=A 一律选择对(宿主回填值,G_DEEP 写前语义门逐字回引);单假设败=降级 unresolved;全败=终态 model_face。
  // 不设 skipWhen——零 need_deep 轮仍跑空转金轨迹 canned 回路(#162 审 P2-2,裁定①)。
  { name: "ITEMIZE", kind: "script", model: null,
    out: ["06-itemize-manifest.json"], gate: "G_ITEMIZE", artifact: "06-itemize-manifest.json",
    fail: { retry: 0, terminal: "verify_failed" } }, // 条目写败=可重入终态(条目库幂等兜底)
  { name: "SYNTH", kind: "model", model: "health/synth", skipWhen: "no_survivors",
    out: ["07-synth-report.md", "07-synth-transcript.jsonl"], gate: "G_SYNTH", artifact: "07-synth-report.md",
    fail: { retry: 1, terminal: "empty_text" } }, // 契约违例重试≤1;条目已落库不回滚(证据不灭失);#1631 空轮短路:hypotheses 空∧条目空=canned 报告直落(steps.synthCanned,同票面口径)
  { name: "ANCHOR_SWEEP", kind: "script", model: null,
    out: ["08-anchor-sweep.json", "08-anchor-sweep-exits.json"], gate: "G_ANCHOR_SWEEP", artifact: "08-anchor-sweep.json",
    fail: { retry: 0, degrade: "anchor_finding", terminal: "infra" } }, // #182(#180 首批租户,加状态经 spec 授权):
  // 生产查询路径锚巡检(ANCHORS 全集,锚集真源=backend/ipdb/_eval/anchors.py);锚 finding 不持门
  // (失败=工件 finding 面,轮照常成功);求值面死=RETRO 同款降级旁路(失败信封落件证据不灭失);
  // 内部 bug=infra 终态。位置=SYNTH 后 RETRO 前(finding 先于台账收口,勘察件 §2.1)。
  { name: "RETRO", kind: "script", model: null,
    out: ["../retro/<round_id>.json"], gate: "G_RETRO", artifact: "retro/<round_id>.json",
    fail: { retry: 0, degrade: "skip_retro", terminal: "ledger_failed" } }, // 候选失败=降级;台账/sandbox=终态
  { name: "SAME_START_AUDIT", kind: "script", model: null,
    out: ["08b-same-start-audit.json", "08b-same-start-audit-exits.json"], gate: "G_SAME_START_AUDIT", artifact: "08b-same-start-audit.json",
    fail: { retry: 0, degrade: "same_start_audit_degraded", terminal: "infra" } }, // #479 乙(2026-11-28 裁决,乙为辅):
  // 同起点审计(#479 乙,缺省关:env IP_RADAR_SAME_START_AUDIT=1 临时排查才开,零模型零网络——
  // 测试/golden/本地零成本零意外;盘点职责在开发机月轮腿按月跑,#755/#1333)。审计判断面=开票出口(fail-soft:碰撞/审计错
  // → gh issue needs-triage 一张,超阈值(--skip-large)只落工件不开票),不持门;门只防
  // 工件漂移(同 ANCHOR_SWEEP 谱系)。步内全捕异常降级旁路,永不败轮。位置=RETRO 后 CLOSE 前
  // (RETRO「台账收口」断言面冻结,审计不接台账,排在台账后;08b 序号=08 族尾,09 归 CLOSE)。
  { name: "CLOSE", kind: "bookend", model: null, out: [], gate: "G_CLOSE", artifact: "(envelope)",
    fail: { retry: 0, terminal: "infra" } }, // 信封写失败=infra;重放不入 CLOSE(原轮次时序)
  { name: "FAILED", kind: "terminal", model: null, out: [], gate: null, artifact: null,
    fail: { retry: 0, terminal: null } }, // 终态书挡:工件全保留,replay 可救
];
// 发现轮管线定义表(#207 T1;spec /tmp/discover-pipeline-spec.md T1 节;ADR 0010 六步骨架):
// SCAN(确定性候选宇宙快照,零模型零网络)→SHORTLIST(模型结构化候选,解析失败=降级空清单
// 留痕不炸轮,spec T1)→MEASURE(确定性存在性测量,超时/未测=uncertainty hold 行,不炸轮)→
// ENQUEUE(只写不动作:#139 flock 路径写 queue.md,入队判据=代码常量模型无权改)→
// RETRO/CLOSE(同 health 律:台账幂等/sandbox 红线/09-budget.json 同形快照;月帽共享同门)。
// T2 #208 强化四门(span 逐字回引/数字复算/对账);T3 #209 接模型调用与工具注入面(本票只留接线点)。
export const DISCOVER_PIPELINE = [
  { name: "SCAN", kind: "script", model: null,
    out: ["d1-scan.json"], gate: "G_SCAN", artifact: "d1-scan.json",
    fail: { retry: 0, terminal: "infra" } }, // 候选宇宙=registry+needs 两面(web=T3 占位);读败=infra
  { name: "SHORTLIST", kind: "model", model: "discover/shortlist",
    out: ["d2-shortlist.json", "d2-shortlist-transcript.jsonl"], gate: "G_SHORTLIST", artifact: "d2-shortlist.json",
    fail: { retry: 1, terminal: "model_face" } }, // 面级失败重试≤1;JSON 解析失败=consume 内降级空清单(步 done,零候选合法);span 逐字回引=T2 #208
  { name: "MEASURE", kind: "script", model: null,
    out: ["d3-measure.json"], gate: "G_MEASURE", artifact: "d3-measure.json",
    fail: { retry: 0, terminal: "infra" } }, // T1 本地存在性面(测量面死/超时=uncertainty hold 留痕);探针接线=T3 #209
  { name: "ENQUEUE", kind: "script", model: null,
    out: ["d4-enqueue.json"], gate: "G_ENQUEUE", artifact: "d4-enqueue.json",
    fail: { retry: 0, terminal: "infra" } }, // 只写不动作(#139);queue 写败=fail-closed infra(证据不灭失)
  { name: "RETRO", kind: "script", model: null,
    out: ["../retro/<round_id>.json"], gate: "G_RETRO", artifact: "retro/<round_id>.json",
    fail: { retry: 0, degrade: "skip_retro", terminal: "ledger_failed" } }, // 同 health 律:候选写败=降级;台账/sandbox=终态;台账标签 pipeline-discover(LEDGER_TAGS 单源)
  { name: "CLOSE", kind: "bookend", model: null, out: [], gate: "G_CLOSE", artifact: "(envelope)",
    fail: { retry: 0, terminal: "infra" } }, // 09-budget.json 同形快照(env 面 per-type=三旋钮+est+共享月帽)
  { name: "FAILED", kind: "terminal", model: null, out: [], gate: null, artifact: null,
    fail: { retry: 0, terminal: null } }, // 终态书挡:工件全保留,replay 可救
];
export const PIPELINES = { health: HEALTH_PIPELINE, discover: DISCOVER_PIPELINE }; // 轮型→定义表(#207 T1);byName/RUNNABLE/STAGE_PREFIX 一律 per-type 派生
export const typeOfRoundId = (id) => /-discover(-r\d+)?$/.test(String(id)) ? "discover" : "health"; // 后缀集=轮型集(#207 T1);round-id 后缀即轮型声明面

// 步→models.mjs 轮键映射(#170):TRIAGE/SYNTH=health 轻模型(flash),DEEP=discover 重模型(glm-5.3);
// env 旋钮 OPS_MODEL_HEALTH/OPS_MODEL_DISCOVER 同一拼写(models.mjs resolve 闭集 health|discover)。
// 自旧 faux.mjs 随迁(#559 票 C):v2 唯一读点=tasks/health-round.mjs。
export const STEP_ROUND = { TRIAGE: "health", SYNTH: "health", DEEP: "discover", SHORTLIST: "discover" }; // #207 T1:发现轮 SHORTLIST 同 OPS_MODEL_DISCOVER 键
