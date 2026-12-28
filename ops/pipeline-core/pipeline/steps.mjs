// pipeline/steps.mjs — 脚本步实现 + 模型步装配/收编(C 稿 §1 层一;P0,spec #161)。
// 职责线(DESIGN.md §2):脚本步只测量不判断——分区/装配/收编全是确定性数据变换,判断只在上游模型步与门。
//   PROBE = lib.sh 真执行(extract_feed_urls 只读扫描 + feed_freshness;curl 传输层=PATH 解析,
//           测试以 stub 替身零网络——golden curl_age_days 判例)+ matrix 真扫描(tools.mjs
//           matrixScanCli 单源,OPS_EVAL_PY 求值 CLI,stub 判例同 golden stubs.matrix;P1,#163)。
//   VERIFY = 抑制规则库纯函数分区(留痕抑制:压掉的信号进 suppressed 工件,证据降权不灭失)。
//   RETRO = 台账(lib.sh)+ sandbox_assert 真执行 + retro 候选 JSON(候选只产件,永不自动生效)。
// 模型步装配:modelInput(上下文构造)/modelConsume(收编工件)供 faux.mjs 真 Agent 循环调用;
//   DEEP 逐假设循环是引擎数据循环(本文件只供 items 枚举与收编尾,C 稿 §2.1 注)。
import fs from "node:fs";
import path from "node:path";
import { execFile as execFileCb } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { FROZEN_DAYS, matrixScanCli, matrixArtifactText, resolveField, anchorSweepCli, retentionStatusCli, sameStartAuditCli, sourceCategoriesCli } from "../tools.mjs";
import { loadAnchors, anchorSelect, HIT_CAP } from "./anchors.mjs"; // 锚域词表×旗标选锚(B 三件②;DISPATCH 逐假设判例命中 ≤3,P4 #166)
import { runFindingExits } from "./finding-exit.mjs"; // #184 finding 出口三件套(gh issue+webhook;RETRO 摘要行在本文件 RETRO)
import { runSameStartExits, parseAuditStdout } from "./same-start-exit.mjs"; // #479 乙:同起点审计开票出口+stdout 解析单源(步写面/出口同源禁手抄;超阈只落日志不开票)
import * as budget from "./budget.mjs"; // #199 A5:09-budget.json 读数面(零环:budget 只依赖 node 内置)
import { readJsonl as jsonl } from "./jsonl.mjs"; // JSONL 读面单源(#562 收尾二:原本文件内联 jsonl 拷贝收一份,行为逐字节一致)
import { mkBreaker, readBreakerKnobs } from "../tools/breaker.mjs"; // #199 B:breaker 观察快照(只读零写;零环:breaker 只依赖 node 内置+lib.sh)
import { itemSignature, fullDedupKey, createOpsItem, parseItemsTree, CAUSE_GROUP_BY_BUCKET, syncAnchorConflictItems } from "./ops-items.mjs"; // 条目库桥(P4 #166:接 _ops_items 同空间;#1593 锚冲突待办同步)
import { ARTIFACTS as A, SYNTH_TRIM, deepArtifactName, deepTranscriptName, DEEP_TRANSCRIPT_RE, DISCOVER_SHORTLIST_TRANSCRIPT, SANDBOX_BASELINE_ART } from "../artifacts.mjs"; // 工件名表单源(#202 C1):步写出/读面禁手抄工件名(磁盘名字节冻结,位等价判例)
import { appendQueueRowLocked } from "../tools/queue-lock.mjs"; // #139 flock 互锁队列写口(#207 T1 ENQUEUE 消费;与 python 侧 append_queue 同构互锁)
import { writeJsonAtomic, writeFileAtomic, readJsonLenient } from "../artifact-write.mjs"; // #1341:原子写/宽容读单源(tmp+fsync+rename;坏件不静默)
import { B } from "../tools/shared.mjs"; // #528 记一笔(评审):发现通道每轮帽生效值随 CLOSE 落盘(import 期值与宿主执法面同源同读数)
import { CANDIDATE_ACTION } from "./discover-candidate.mjs"; // #210 T4:action 词单源 PROPOSE(一词一拼,与 T3 appendCandidateCard 同源;#217 T3.5 接线后 MEASURE 可出 control_executable:true——三判据活路,候选行真写入)
import { evidenceFace, callIdBody } from "./citation.mjs"; // #208 T2 证据面解析唯一入口(#562 步 2:转录指针面真轮同路)→span 级存在性;callIdBody=#722 DEEP 面重复检测同口径(call_/c- 两面体等效单一实现)
import { ensureDiscoverHost, fixtureDiscoveryMethods, discoverChannelReadings, aggregateChannelCalls, replayDiscoverSeeds, breakerFileOf, DISCOVERY_TOOLS } from "./discovery-host.mjs"; // #217 T3.5:MEASURE 宿主补发/faux 罐装方法面/CLOSE 读数构造+回放重算/breaker 文件名单源

const execFileP = promisify(execFileCb);
const AGENT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const LIBSH = path.join(AGENT_DIR, "lib.sh");
const promptFile = (key) => path.join(AGENT_DIR, "prompts", `${key}.md`); // 提示词层真源(P3,#165;C稿 §3.1)
// DEEP 真提示词 = prompts/health/deep.md(P4 #166,C稿 §3.3 草案+A 一律收窄;装配见 deepInput)
const EST_PER_HYP_CNY = 0.016; // C稿 §7 成本模型上限(每假设 ~0.008-0.016;预算估取上限,宁紧勿松)
const MAX_DEEP_HYPOTHESES = 3; // 深验假设数上限(C稿 §7「上限 3 假设」;超即 severity 截尾留痕,P4 #166)
const SEV_RANK = { high: 0, medium: 1, low: 2 }; // DISPATCH 截尾序:低 severity 先丢
export const RULE_PREDICATES = ["bucket", "url_shape", "source", "error_family"]; // 匹配谓词闭集(C稿 §4.2;新增谓词=spec 变更)
export const RULE_ACTIONS = ["suppress", "annotate"]; // 规则动作闭集(C稿 §4.2)
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const RETENTION_LAG_OVER_H = 24; // #1046 H5:留档失败登记超 24 小时写进轮报告(无证据不装清白)
// #1892 API key 功能探针(2026-12-23 事故:部署子代理显式 -f 丢 override,容器丢
// IP_RADAR_API_JWT_SECRET,/api/keys 回 503 停 2 小时 17 分无自动面报出)。探针只读:
// 匿名打站点 /api/keys,404=管理门正常,503=功能被关;其余状态/网络失败不判关(宁少算)。
const API_KEYS_PROBE_TIMEOUT_MS = 10_000;
const JWT_ENV_KEY = "IP_RADAR_API_JWT_SECRET";
const infra = (msg) => Object.assign(new Error(msg), { code: "infra" });
// 台账行标签单源(#207 T1):steps RETRO 写面与 gates G_RETRO 读回检查同源,禁各自手抄
// (health=pipeline 历史名字节冻结;discover=pipeline-discover,票面铸词)。
export const LEDGER_TAGS = { health: "pipeline", discover: "pipeline-discover" };
// #355 失败轮台账补行:终态失败(model_face 类)此前零台账行(成功轮才有 RETRO 行),4 起影子
// 废轮即从该盲区溜过。行形=ledger_append 同表(tag=pipeline-failed:<roundId>,幂等防 resume 双记);
// 写败只注记不抛——本行是可见性补丁,不得掩盖原失败信封。消费方=v1 pipeline.mjs 收尾处与
// v2 health-round.mjs 终态面(共用单源,零复制律)。
export async function appendFailureLedger(ctx, { code }) {
  const tag = `${LEDGER_TAGS[ctx.type ?? "health"]}-failed:${ctx.roundId}`;
  let ledgerNow = null;
  try { ledgerNow = fs.readFileSync(ctx.ledgerFile, "utf8"); } catch { /* 无台账文件=首轮 */ }
  if ((ledgerNow ?? "").includes(tag)) return;
  const u = ctx.usage ?? {};
  const usage = `in=${u.input ?? 0} out=${u.output ?? 0} total=${u.totalTokens ?? 0} cost=${(u.cost ?? 0).toFixed(8)}`;
  try {
    await sh("ledger_append", [ctx.type ?? "health", ctx.state?.model_face === "real" ? "pipeline-real" : "faux-pipeline", usage, `${tag} error_code=${code}`], 120_000, ctx.env);
  } catch (e) { ctx.log?.(`[ledger] 失败轮台账补行写败(${e.message};失败面以结果单为准)`); }
}
// review_at 缺省 = 采纳日 +90 天(C稿 §4.2:防规则磨烂成新噪音;RETRO P5 到点报人复审)
const addDaysIso = (iso, n) => { const d = new Date(`${iso}T00:00:00Z`); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };

const sh = (fn, args = [], timeoutMs = 600_000, env = process.env) => execFileP("bash",
  ["-c", `. "$0"; ${fn} "$@"`, LIBSH, ...args], { timeout: timeoutMs, maxBuffer: 32 * 1024 * 1024, env: { ...env } });

const j = (p) => readJsonLenient(p); // #1341:坏 JSON 打一行 stderr 再回 null(返回值同旧)
// #562 步 2 CLOSE 读数合并面:d2 transcript 里宿主没记过的 SHORTLIST 种子行(工具闭集内,
// 宁少算同回放判)+逐通道求和(host 面 {executed,ok,failed,blocked};回放面 {calls,ok,failed};
// discoverChannelReadings 两形皆收)。真面行 host.seeds 已含(call_id 去重=零重算,两面不重不漏)。
const shortlistSeedRowsNotInHost = (ctx) => {
  const seen = new Set((ctx.discoverHost?.seeds ?? []).map((s) => s.call_id));
  return jsonl(path.join(ctx.dir, DISCOVER_SHORTLIST_TRANSCRIPT))
    .filter((o) => o?.type === "registry_seed" && DISCOVERY_TOOLS.includes(o.tool) && o.sc && typeof o.sc.ok === "boolean" && !seen.has(o.call_id))
    .map((o) => ({ tool: o.tool, ok: o.sc.ok }));
};
const mergeChannelCounts = (hostCounts, replayCounts) => {
  const out = {};
  for (const [tool, c] of Object.entries({ ...hostCounts, ...replayCounts })) {
    const h = hostCounts?.[tool] ?? {}, r = replayCounts?.[tool] ?? {};
    out[tool] = { executed: (h.executed ?? h.calls ?? 0) + (r.executed ?? r.calls ?? 0),
      ok: (h.ok ?? 0) + (r.ok ?? 0), failed: (h.failed ?? 0) + (r.failed ?? 0), blocked: (h.blocked ?? 0) + (r.blocked ?? 0) };
  }
  return out;
};
const writeJson = (p, obj) => writeJsonAtomic(p, obj); // #1341:原子写(tmp+fsync+rename;旧「打开、写、关」撕口面收口)
const host = (u) => { try { return new URL(u).hostname; } catch { return u; } };
export const hidSlug = (hid) => String(hid).replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^-+|-+$/g, "");
// dedup 全签 = (source, probe_class, error_signature),与 P1 探测器同空间(_ops_items.dedup_key 语义键);
// 折叠族映射与查表真源 = ops-items.mjs itemSignature(#164 偏离①②收口,P4 #166)。
const dedupKey = (f) => fullDedupKey(f);

// ── 抑制规则库(闭集 schema;C稿 §4.2)──────────────────────────────────────
// 真源 = DOCS_ROOT/ops/rules/suppressions.json(人裁采纳才写入,adopt_rule 四键通道 P5);
// 本函数 = 加载→闭集校验→规范化(review_at 缺省补采纳+90天)的纯函数;坏文件=infra 终态,
// 规则零命中=空集照常过(降级直通)。谓词求值见 ruleMatch(纯函数,规则序即优先级)。
export function normalizeRules(raw) {
  if (!raw || typeof raw !== "object" || !Array.isArray(raw.rules)) throw infra("抑制规则库不可解析:rules 数组缺");
  const seen = new Set();
  const rules = [];
  for (const r of raw.rules) {
    if (!r || typeof r !== "object") throw infra("规则项非对象");
    for (const k of ["id", "adopted", "adopted_via", "action", "note"])
      if (typeof r[k] !== "string" || !r[k].trim()) throw infra(`规则 ${r.id ?? "?"} 缺字符串字段 ${k}`);
    if (!r.match || typeof r.match !== "object" || Array.isArray(r.match)) throw infra(`规则 ${r.id ?? "?"} match 非对象`);
    if (seen.has(r.id)) throw infra(`规则 id 重复:${r.id}`);
    seen.add(r.id);
    if (!RULE_ACTIONS.includes(r.action)) throw infra(`规则动作闭集外:${r.action}(${r.id})`);
    if (!DATE_RE.test(r.adopted)) throw infra(`规则 adopted 形状非法(YYYY-MM-DD):${r.adopted}(${r.id})`);
    const keys = Object.keys(r.match);
    if (!keys.length) throw infra(`规则 match 空(${r.id};谓词闭集 ${RULE_PREDICATES.join("/")})`);
    for (const k of keys) if (!RULE_PREDICATES.includes(k)) throw infra(`抑制规则谓词闭集外:${k}(${r.id})`);
    if (r.review_at !== undefined && !DATE_RE.test(r.review_at)) throw infra(`规则 review_at 形状非法(YYYY-MM-DD):${r.review_at}(${r.id})`);
    rules.push({ id: r.id, adopted: r.adopted, adopted_via: r.adopted_via, match: r.match, action: r.action, note: r.note,
      review_at: r.review_at ?? addDaysIso(r.adopted, 90) });
  }
  return { version: typeof raw.version === "number" ? raw.version : 0, rules };
}

export function readInFlightItems(itemsDir, excludeRoundId = null) {
  return parseItemsTree(itemsDir)
    .filter((it) => !excludeRoundId || it.round_id !== excludeRoundId) // 无 replay 面不过滤(backend 产件无 round_id,不能被 null==null 误杀)
    .filter((it) => it.status === "active" || it.status === "snoozed")
    .map(({ id, status, dedup_key }) => ({ item_id: id, status, ...dedup_key }));
}
// 在飞全签索引:dedup 全签 → 在飞条目 id 列表(VERIFY 抑制溯源 + 门重算共用)
export const inFlightKeys = (items) => {
  const m = new Map();
  for (const i of items) {
    const key = `${i.source}|${i.probe_class}|${i.error_signature}`;
    if (!m.has(key)) m.set(key, []);
    m.get(key).push(i.item_id);
  }
  return m;
};

// ── 脚本步 ─────────────────────────────────────────────────────────────────
// #1046 H5:哈希留档归档失败登记读数(只读)。_lag.json = 源名 → {epoch, at, error},
// _layout.record_lag 写、at = "YYYY-MM-DDTHH:MM:SSZ"(fmt_round 产物,
// Date.parse 直接解析)。文件缺/解不开/顶层不是对象一律 = 无失败登记,
// PROBE 照常绿——文件缺是正常态(最后一个失败源恢复后 clear_lag 删文件);
// at 解析不了的项按「超时」计——证明不了它新,就当它老。不进 flags/
// 开票出口(工单口径:写进报告;自动开票另立票)。
// #1193 终审 P2:文件缺/解不开/顶层不是对象的提前返回统一成一个常量,
// 形状与正常态同形(sources/oldest_at 恒在,下游不用 rl?.over_24h);
// 读文件的异常带 read_error:true——权限错不许和「没有登记」长得一样
// (无证据即无话);JSON 解不开/顶层不是对象仍是「无登记」(内容坏 ≠ 读不了)。
const RETENTION_NO_LAG = { file_present: false, sources: [], over_24h: [], oldest_at: null };
export function retentionLagReading(dataDir, nowMs = Date.now()) {
  if (!dataDir) return { ...RETENTION_NO_LAG };
  let raw;
  try {
    raw = fs.readFileSync(path.join(dataDir, "hash-retention", "_lag.json"), "utf8");
  } catch (e) {
    // 文件缺是正常态;其余读错(权限等)带 read_error,不伪装成「无登记」
    if (e?.code === "ENOENT") return { ...RETENTION_NO_LAG };
    return { ...RETENTION_NO_LAG, read_error: true };
  }
  let obj;
  try { obj = JSON.parse(raw); } catch { return { ...RETENTION_NO_LAG }; }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return { ...RETENTION_NO_LAG };
  const limit = nowMs - RETENTION_LAG_OVER_H * 3600_000;
  // #1141:报出条件 = 连着失败(fails ≥ 2)或首败时刻(since)超 24 小时;
  // 只看 at 会让天天失败的日更源永远新鲜(at 每次失败刷新)。旧格式项缺
  // since/fails → 兜底回现行 at 规则(at 缺/解不了 = 按超时,证明不了它新
  // 就当它老);since 在场但 fails 缺 = 只按 since 24 小时线。
  const sources = Object.entries(obj)
    .filter(([, v]) => v && typeof v === "object")
    .map(([source, v]) => ({
      source, at: v.at ?? null, epoch: v.epoch ?? null,
      since: typeof v.since === "string" ? v.since : null,
      fails: typeof v.fails === "number" && Number.isFinite(v.fails) && v.fails >= 0 ? v.fails : null,
    }));
  const over = sources
    .filter((s) => {
      const sinceOk = s.since != null && Number.isFinite(Date.parse(s.since));
      if (s.fails != null && s.fails >= 2) return true;
      if (sinceOk) return Date.parse(s.since) <= limit;
      // 兜底:since 与 fails 都缺的旧格式项(以及 since 解析不了又无有效
      // fails 的项)按现行规则(at 缺/解不了 = 按超时,at 超 24h = 报)
      return s.at == null || !Number.isFinite(Date.parse(s.at)) || Date.parse(s.at) <= limit;
    })
    .map((s) => s.source);
  // oldest_at:#1193 终审 P2 二选一选了「取 since 的最小值」——报告行
  // 「最老登记」量的是「落后了多久」,at 每次失败都刷新,连败源会显示
  // 最近一次失败时刻,和「落后」对不上;旧格式项没有 since 才退回 at。
  const oldests = sources
    .map((s) => Date.parse(s.since ?? s.at))
    .filter(Number.isFinite);
  return { file_present: true, sources, over_24h: over,
    oldest_at: oldests.length
      ? new Date(Math.min(...oldests)).toISOString().replace(/\.\d+Z$/, "Z") : null };
}

// #2000:留档状态读数(命令行 status --json;判据与 db-status warnings、源状态页同一个后端函数)。
// 未设 OPS_DATA_DIR = 数据目录未知 → ran:false(不调命令);读不了 → ok:false,报告里写一行
// 「读不了」,不改结论档(无证据即无话)。只报不处置。
export async function retentionStatusReading({ env = process.env } = {}) {
  const dataDir = env?.OPS_DATA_DIR;
  if (!dataDir) return { ran: false, reason: "no_data_dir" };
  const r = await retentionStatusCli({ dataDir });
  if (!r.ok) return { ran: true, ok: false, rc: r.rc ?? null, reason: r.reason, detail: r.detail ?? null };
  return { ran: true, ok: true, rc: r.rc, report: r.report };
}

// ── 脚本步 ─────────────────────────────────────────────────────────────────
// #1892:容器 JWT 密钥计数(只数不读值)。健康轮经 docker exec 在容器内跑,PID 1 的
// environ = 容器真 env(cron 白名单故意 unset 管理密钥,故 process.env 数不到);
// 非同 uid/读不了 → read_error,不伪装成「不在」(无证据即无话)。
export function jwtSecretCount(readFile = (p) => fs.readFileSync(p), pid1 = "/proc/1/environ") {
  let raw;
  try { raw = readFile(pid1); }
  catch { return { count: null, read_error: true }; }
  const s = Buffer.isBuffer(raw) ? raw.toString("latin1") : String(raw);
  return { count: s.split("\0").filter((e) => e.startsWith(`${JWT_ENV_KEY}=`)).length, read_error: false };
}

// #1892:API key 功能探针读数(纯注入面,fetchImpl 可换桩)。#1897 回修(P0-1):
// /api/keys 根本不是路由(管理路由是 /api/admin/keys,匿名恒 404),旧 503 判法
// 永远触发不了。改打 GET /api/lookup/1.1.1.1,带 web 客户口头 + junk Bearer key
// (2026-12-23 生产实读:密钥在 = 401 unauthorized/DecodeError;密钥丢时依赖层
// api_key_dep 回 503 admin_disabled)。disabled 仅当 HTTP 503;401 = 鉴权门正常,
// 其余状态码与网络失败不判关(宁少算)。
export async function apiKeyProbeReading({ env = process.env, fetchImpl = fetch,
  timeoutMs = API_KEYS_PROBE_TIMEOUT_MS } = {}) {
  // 未设 OPS_HEALTH_SITE_URL = 探针关闭(cron 侧设缺省域名;测试面不设即零网络)
  if (!env?.OPS_HEALTH_SITE_URL) return null;
  const url = String(env.OPS_HEALTH_SITE_URL).replace(/\/+$/, "");
  const base = { url, jwt_p1: jwtSecretCount(), reachable: false, http_status: null, disabled: false };
  try {
    const res = await fetchImpl(`${url}/api/lookup/1.1.1.1`, { redirect: "manual",
      headers: { "x-ipradar-client": "web", authorization: "Bearer deploy-verify" },
      signal: AbortSignal.timeout(timeoutMs) });
    const http_status = res.status;
    return { ...base, reachable: true, http_status, disabled: http_status === 503 };
  } catch { return base; } // 网络失败 ≠ 功能被关(宁少算),读数留 reachable:false
}

async function PROBE(def, ctx) {
  // 标源对模式(P2,#164):URL+标源名(feeds.txt 行内 # 首词)——flags.source 从 host 改为
  // 标源名,对齐 _ops_items.dedup_key.source(在飞不重问同因判定面);无注解行回落 host。
  // URL 集与排序与缺省模式同源同序,位等价面(#163 TSV 逐字节同文)不受影响。
  const pairs = (await sh("extract_feed_urls", ["-t"], 120_000, ctx.env)).stdout.split("\n").map((s) => s.trim()).filter(Boolean)
    .map((l) => { const i = l.indexOf("\t"); return [l.slice(0, i), l.slice(i + 1)]; });
  const srcOf = new Map(pairs);
  const urls = [...new Set(pairs.map(([u]) => u))].sort();
  const tsv = (await sh("feed_freshness", urls, 1200_000, ctx.env)).stdout;
  // #1364:PROBE 两处直写收编 writeFileAtomic 文本形(写入表达式一字不改,字节不变优先——
  // writeJsonAtomic 是 2 空格+尾换行,与本步工件的 1 空格/无尾换行/TSV 原文不同字节面)。
  writeFileAtomic(path.join(ctx.dir, A.PROBE_FRESHNESS_TSV), tsv);
  // matrix(P1,#163)=真扫描单源 tools.mjs matrixScanCli(legacy health_snapshot 同路径同解析;位等价门=同 stub
  // 下两腿产物逐字节同文——位等价例随 legacy 腿退役,PROBE 产物形状由 health-probe-chain.test 钉,#559 票 C)。
  // 产物路径对照:legacy=<ts>-matrix-scan.json
  // (artifactPath ts-slug 族,ops/artifacts/);管线=01-probe-matrix.json(§4.1 序号前缀族)。
  // 失败=嵌套信封不阻轮(C稿 §2.2,legacy 同语义);差异仅落盘面:legacy 失败不落件只回 sc 嵌套信封,
  // 管线按 §4.1 工件契约落信封进件(证据不灭失)。
  const m = await matrixScanCli();
  writeFileAtomic(path.join(ctx.dir, A.PROBE_MATRIX), m.ok ? matrixArtifactText(m.d) : JSON.stringify(m.env, null, 1));
  const matrix = m.ok ? { ok: true, exit_code: m.d.exit_code, counts: m.d.counts, empty_scan: m.d.empty_scan === true } : m.env;
  const buckets = { fresh: 0, frozen: 0, unreachable: 0, token_required: 0, no_lm: 0 };
  const flags = [];
  for (const line of tsv.split("\n").filter(Boolean)) {
    const [url, lm, age, fam] = line.split("\t");
    const bucket = age === "UNREACHABLE" ? "unreachable" : age === "TOKEN_REQUIRED" ? "token_required"
      : age === "NO-LM" ? "no_lm" : (/^\d+$/.test(age) && +age >= FROZEN_DAYS ? "frozen" : "fresh"); // 门线常量同源 tools.mjs
    buckets[bucket] += 1;
    if (bucket === "frozen" || bucket === "unreachable") { // freshness_flags 同口径:仅冻结/不可达进旗标(TOKEN_REQUIRED/NO-LM 读数不旗)
      const name = srcOf.get(url);
      flags.push({ signal_id: url, url, bucket,
        source: name && name !== "-" ? name : host(url), // 标源名(_ops_items 同形;缺注解回落 host)
        ...(bucket === "frozen" ? { age_days: +age, last_modified: lm } : {}),
        ...(bucket === "unreachable" && fam ? { error_family: fam } : {}) }); // http_<code>/net_fail(lib.sh _ff_probe 四列,P2 消费)
    }
  }
  // #1046 H5:留档失败登记读数(只读;OPS_DATA_DIR cron 侧已设 deploy/ops-cron-v2.sh:80;
  // 未设 = 数据目录未知,同无登记)。
  const retention_lag = retentionLagReading(ctx.env?.OPS_DATA_DIR);
  // #2000:留档状态读数(命令行 status --json;判据与 db-status warnings、源状态页同一个后端函数)。
  // 未设 OPS_DATA_DIR = 数据目录未知 → ran:false(不调命令);读不了 → ok:false,报告里写一行
  // 「读不了」,不改结论档(无证据即无话)。只报不处置。
  const retention_status = await retentionStatusReading({ env: ctx.env });
  // #1892:API key 功能探针(只读;未设站点不探零网络;网络失败/非 503 都不判关,宁少算;报告行由 round-report 装配)
  const api_keys = await apiKeyProbeReading({ env: ctx.env });
  writeJson(path.join(ctx.dir, A.PROBE_SUMMARY), { ok: true, round_id: ctx.roundId, urls_n: urls.length,
    attempted_n: tsv.split("\n").filter(Boolean).length, buckets, flags, retention_lag, ...(retention_status.ran ? { retention_status } : {}),
    ...(api_keys ? { api_keys } : {}),
    matrix: { ok: matrix.ok === true, exit_code: matrix.exit_code ?? null, violation_n: matrix.counts?.violation ?? null, empty_scan: matrix.empty_scan === true } });
}

// 抑制规则谓词求值(纯函数,闭集键在 normalizeRules 入口拦截;首命中即停,规则序=优先级)
function ruleMatch(match, f) {
  const shape = (pat, s) => new RegExp(`^${String(pat).split("*").map((x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`).test(s);
  for (const [k, v] of Object.entries(match ?? {})) {
    if (k === "bucket" && f.bucket !== v) return false;
    else if (k === "url_shape" && !shape(v, f.url)) return false;
    else if (k === "source" && f.source !== v) return false;
    else if (k === "error_family" && (f.error_family ?? null) !== v) return false;
  }
  return true;
}
async function VERIFY(def, ctx) {
  const summary = j(path.join(ctx.dir, A.PROBE_SUMMARY));
  if (!summary) throw infra(`${A.PROBE_SUMMARY} 不可解析`);
  const rulesExists = fs.existsSync(ctx.rulesFile);
  const raw = rulesExists ? j(ctx.rulesFile) : null;
  if (rulesExists && !raw) throw infra(`抑制规则库不可解析:${ctx.rulesFile}(规则零命中=空集照常过;文件坏=终态)`);
  const rules = raw ? normalizeRules(raw) : { version: 0, rules: [] }; // 缺席=合法零规则态(与 _ops_review 零规则起步同口径;审后修 P1:缺席 infra 会致生产 bootstrap 死锁——init_ops_tree 不建此文件,首轮 VERIFY 必死则 adopt_rule 永不可达)
  // 轮次时点版规则快照(#164 审 P2-6 收口,#167):replay --dry 审计读快照而非现行文件
  // ——规则库事后演进(采纳/删除)不得改写历史轮的门判定;快照=工件面证据不灭失。
  if (rulesExists) fs.copyFileSync(ctx.rulesFile, path.join(ctx.dir, A.VERIFY_RULES));
  else writeJson(path.join(ctx.dir, A.VERIFY_RULES), { version: 0, rules: [] }); // 缺席时快照仍落空库形(门读快照单一口径,不留「快照缺席」分叉)
  const flight = inFlightKeys(readInFlightItems(ctx.itemsDir, ctx.state?.replay_of)); // 同因在飞不重问:全签(source|probe_class|error_signature,P4 #166);replay 排除原轮自己的产物(回声防线)
  const survivors = [], suppressed = [];
  for (const f of summary.flags) {
    const rule = rules.rules.find((r) => ruleMatch(r.match, f)); // 首命中,规则序即优先级
    const key = dedupKey(f);
    if (rule?.action === "suppress") { suppressed.push({ ...f, dedup_key: key, rule_id: rule.id }); continue; } // 留痕抑制
    if (flight.has(key)) { // 同因(全签)在飞不重问:证据不灭失,压掉的进留痕工件可翻案
      suppressed.push({ ...f, dedup_key: key, rule_id: "in_flight", in_flight_items: flight.get(key) });
      continue;
    }
    survivors.push(rule?.action === "annotate" ? { ...f, dedup_key: key, annotated_rule: rule.id } : { ...f, dedup_key: key });
  }
  // known_noise_digest:已知误判模式机器格式(C稿 §3.5——TRIAGE 不注入判例全文,只吃本 digest;
  // 含 review_at 供 RETRO P5 到点复审)。
  writeJson(path.join(ctx.dir, A.VERIFY_SURVIVORS), { survivors,
    known_noise_digest: rules.rules.map(({ id, action, match, note, review_at }) => ({ id, action, match, note, review_at })),
    rules_version: rules.version, in_flight_n: flight.size });
  writeJson(path.join(ctx.dir, A.VERIFY_SUPPRESSED), { suppressed, rules_version: rules.version });
}

async function DISPATCH(def, ctx) {
  const h = j(path.join(ctx.dir, A.TRIAGE_HYPOTHESES)) ?? { hypotheses: [] };
  const sorted = [...(h.hypotheses ?? []).filter((x) => x.need_deep)]
    .sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));
  // 每假设新上下文的 bundle 装配面(C稿 §2.4-1):hid/假设全文/≤3 相关判例命中(锚域词表×该
  // 假设旗标确定性选锚,缺件锄宁少算不注入)/预算余额;TRIAGE→DEEP 隔真脚本步,门永远有件可查。
  const surv = new Map((j(path.join(ctx.dir, A.VERIFY_SURVIVORS))?.survivors ?? []).map((s) => [s.signal_id, s]));
  const anchors = loadAnchors();
  const precDir = ctx.env.PRECEDENTS_DIR ?? path.join(ctx.env.DOCS_ROOT ?? process.env.DOCS_ROOT ?? AGENT_DIR, "ops", "precedents");
  const hitsOf = (x) => {
    const f = surv.get(x.signal_id);
    if (!f) return []; // 旗标缺席=零注入(宁少算;G_TRIAGE 穷尽性另拦)
    return [...new Set(anchorSelect(anchors.anchors, [f]))].filter((n) => fs.existsSync(path.join(precDir, n))).slice(0, 3); // ≤3(C稿 §3.5)
  };
  const truncated = [];
  while (sorted.length && (sorted.length > MAX_DEEP_HYPOTHESES || sorted.length * EST_PER_HYP_CNY > ctx.budgetCny + 1e-9)) {
    const L = sorted.length; // 被截项在截前所处队列长度
    truncated.push({ x: sorted.pop(), reason: L > MAX_DEEP_HYPOTHESES ? "unresolved(dispatch_cap)" : "unresolved(budget)" }); // 截尾降级非终态:假设数上限(#166)优先归因,其次轮预算门 OPS_PIPELINE_BUDGET_CNY;低 severity 先丢
  }
  const bundles = sorted.map((x) => ({ hid: x.signal_id, budget_cny: Math.floor((ctx.budgetCny / sorted.length) * 1e4) / 1e4, // 审后修 P1-1:toFixed 四舍五入 n=3 时各 0.0167 合计 0.0501>0.05 必砸 G_DISPATCH;改 floor 下取
    prompt_pkg: { hypothesis: x.hypothesis, cause_class: x.cause_class, severity: x.severity, probe_hint: x.probe_hint, url: x.signal_id, precedent_hits: hitsOf(x) } }));
  writeJson(path.join(ctx.dir, A.DISPATCH_BUNDLES), { budget_cny: ctx.budgetCny, est_per_hyp_cny: EST_PER_HYP_CNY, max_hypotheses: MAX_DEEP_HYPOTHESES,
    bundles, truncated: truncated.map(({ x, reason }) => ({ hid: x.signal_id, severity: x.severity, reason })),
    degraded: truncated.length > 0 });
  return truncated.length ? { degraded: `dispatch_truncate:${truncated.length} 条按 severity 截尾(${truncated.filter((t) => t.reason === "unresolved(budget)").length} 预算/${truncated.filter((t) => t.reason === "unresolved(dispatch_cap)").length} 上限;预算 ${ctx.budgetCny}¥/上限 ${MAX_DEEP_HYPOTHESES})` } : undefined;
}

// verdict → 建议动作查表闭集(P4 #166 裁:confirmed→human_ruling 建议复核——人裁终局,永不
// 自动执行;refuted→digest_ignore 低危消化条目 severity=low 默认折叠(附带三小裁②);
// unresolved→human_ruling 交人裁;watch→观察名单)。
const ACTION_BY = { confirmed: "human_ruling", refuted: "digest_ignore", unresolved: "human_ruling", watch: "watch" };
// #1487(2026-12-19 所有者裁):尾巴在生成条目时按源分类选,半句不动。文案表
// 与 backend `_ops_detectors.STOP_UPDATE_TAILS` 同一套逐字文案(rulings-2026-12-19);
// 分类经 sourceCategoriesCli(后端注册表只读命令)取,不得在本文件或任何清单手抄分类表;
// 表里没有的分类 / Map 里没有的源名一律按 other(中性尾巴)。geo_asn 例:caida_asorg
// 只提供 ASN→组织名,不投威胁票,旧固定尾巴「威胁覆盖面收缩」名不副实。
const IMPACT_TAILS = {
  frozen: { threat: "威胁情报新鲜度受损", geo_asn: "归属与路由信息可能过期", asset: "基础设施角色信息可能过期", other: "该源提供的信息可能过期" },
  unreachable: { threat: "威胁覆盖面收缩", geo_asn: "归属与路由信息可能缺失", asset: "基础设施角色信息可能缺失", other: "该源提供的信息可能缺失" },
};
export function impactTail(bucket, source, catMap) { // 导出供 steps-units 单测(#1487);认不出的分类/源名 → other
  const tails = IMPACT_TAILS[bucket];
  if (!tails) return "";
  const cat = catMap?.get(source);
  // Object.hasOwn 而非真值查找(评审 P3-2,#1533):分类名撞 Object.prototype 键
  // (如 "toString"、"constructor")时真值查找会取到继承函数;现状分类闭集不可达,防后续开类。
  return tails[Object.hasOwn(tails, cat) ? cat : "other"];
}
const IMPACT_BY_BUCKET = {
  frozen: (f, cats) => `${f.source} 情报源冻结(Last-Modified ${f.age_days} 天无更新),${impactTail("frozen", f.source, cats)}`,
  unreachable: (f, cats) => `${f.source} 情报源不可达(${f.error_family ?? "未知族"}),${impactTail("unreachable", f.source, cats)}` };
async function ITEMIZE(def, ctx) {
  const hyps = j(path.join(ctx.dir, A.TRIAGE_HYPOTHESES))?.hypotheses ?? [];
  const verdictsFile = j(path.join(ctx.dir, A.DEEP_VERDICTS)) ?? { verdicts: [], degraded: [] };
  const verdicts = verdictsFile.verdicts, degradedVerdicts = verdictsFile.degraded;
  const truncated = j(path.join(ctx.dir, A.DISPATCH_BUNDLES))?.truncated ?? [];
  const surv = new Map((j(path.join(ctx.dir, A.VERIFY_SURVIVORS))?.survivors ?? []).map((s) => [s.signal_id, s]));
  const rows = [];
  for (const v of verdicts) rows.push({ hid: v.hid, hyp: hyps.find((h) => h.signal_id === v.hid) ?? {}, outcome: v.verdict, one_line: v.one_line, deep_evidence: v.evidence ?? [] });
  for (const v of degradedVerdicts) rows.push({ hid: v.hid, hyp: hyps.find((h) => h.signal_id === v.hid) ?? {}, outcome: "unresolved", one_line: v.one_line, deep_evidence: [] }); // 重试尽降级 unresolved 同入清单(证据不灭失)
  for (const t of truncated) rows.push({ hid: t.hid, hyp: hyps.find((h) => h.signal_id === t.hid) ?? {}, outcome: "unresolved", one_line: `截尾交人裁(${t.reason})`, deep_evidence: [] });
  for (const h of hyps.filter((x) => !x.need_deep)) rows.push({ hid: h.signal_id, hyp: h, outcome: "watch", one_line: h.one_line, deep_evidence: [] }); // 未深验假设直入清单
  // replay 确定性:原轮 manifest 在场时逐 hid 回声原 outcome(审计重放不改生产条目面);
  // 缺席(原轮 ITEMIZE 半程崩溃重放)走桥内文件回声救回部分写入。
  const origByHid = new Map((ctx.state?.replay_of ? j(path.join(ctx.opsRoot, "rounds", ctx.state.replay_of, A.ITEMIZE_MANIFEST))?.rows ?? [] : []).map((r) => [r.hid, r]));
  // #1487:分类表每轮一次(后端注册表只读命令;同 anchorSweepCli 的 OPS_EVAL_PY 桥)。
  // 失败/空输出 → 全部按 other(中性尾巴)+ 一行 warning,健康轮不因分类命令失败而失败。
  const catsCli = await sourceCategoriesCli();
  const cats = catsCli.ok ? catsCli.map : null;
  if (!catsCli.ok) ctx.log?.(`[itemize] 源分类命令失败,尾巴全部按 other:${catsCli.err ?? catsCli.cmd}`);
  let created = 0, reopened = 0, deduped = 0;
  const out = [];
  for (const r of rows) {
    const f = surv.get(r.hid);
    if (!f) throw infra(`条目行旗标缺席:${r.hid}(幸存面与假设面漂移)`); // 宁响亮:G_TRIAGE 穷尽性前置,此为防御面
    const sig = itemSignature(f); // 查表零模型(与 P1 探测器同空间;折叠族映射=#164 偏离①钉死在 ops-items.mjs)
    const severity = r.outcome === "refuted" ? "low" : (r.hyp.severity ?? "low"); // refuted 恒 low 消化条目(附带三小裁②)
    const action = ACTION_BY[r.outcome] ?? "human_ruling";
    const echoRow = origByHid.get(r.hid);
    const res = echoRow && fs.existsSync(path.join(ctx.itemsDir, `${echoRow.item_id}.md`))
      ? { outcome: echoRow.outcome, item: echoRow.item_id, supersedes: echoRow.supersedes ?? null, echo: true }
      : createOpsItem(ctx.itemsDir, { source: f.source, ...sig, action, args: { source: f.source },
        evidence: { signal_id: r.hid, bucket: f.bucket, verdict: r.outcome, hypothesis: r.hyp.hypothesis ?? "",
          ...(f.age_days != null ? { age_days: f.age_days } : {}), ...(f.error_family ? { error_family: f.error_family } : {}),
          ...(f.annotated_rule ? { annotated_rule: f.annotated_rule } : {}), ...(r.deep_evidence.length ? { deep_evidence: r.deep_evidence } : {}) },
        impact: (IMPACT_BY_BUCKET[f.bucket] ?? (() => `${f.source} 信号异常(${f.bucket})`))(f, cats),
        rollback: "复核读数后按四键处置;健康轮探测只读无副作用,无不可逆变更",
        severity, cause_group: CAUSE_GROUP_BY_BUCKET[f.bucket], round_id: ctx.roundId,
        summary: `# 待审:源 ${f.source} ${f.bucket === "frozen" ? `冻结读数 ${f.age_days} 天` : `不可达(${f.error_family ?? "?"})`} 深验 ${r.outcome}\n\n${r.one_line ?? ""};可证伪假设与深验证据见 evidence 字段;建议 ${action}(永不自动执行)。\n` },
        { echoRoundId: ctx.state?.replay_of ?? null, dayIso: ctx.roundId.slice(0, 10) });
    if (res.outcome === "created") created += 1; else if (res.outcome === "reopened") reopened += 1; else deduped += 1;
    out.push({ hid: r.hid, signal_id: r.hid, source: f.source, bucket: f.bucket, verdict: r.outcome, severity, suggested_action: action,
      one_line: r.one_line ?? r.hyp.one_line ?? "", dedup_key: { source: f.source, ...sig },
      item_id: res.item, outcome: res.outcome, supersedes: res.supersedes, ...(res.echo ? { echo: true } : {}) });
  }
  const suppressed = j(path.join(ctx.dir, A.VERIFY_SUPPRESSED))?.suppressed?.length ?? 0;
  writeJson(path.join(ctx.dir, A.ITEMIZE_MANIFEST), { created, reopened, deduped, suppressed, rows: out });
}

// ── RETRO 候选推导(P5 #167;C稿 §2.2/§6-6)─────────────────────────────────
// 机械误判→确定性检查候选:diff 本轮幸存旗标 vs 四键处置(items 树 dismissed 终态)
// vs P1 探测器独立通道(被抑制信号对照在飞条目)——全部确定性查表,零模型。
// 候选只产 adopt_rule 待审条目(经四键人裁采纳才进 rules/suppressions.json,
// 写口=backend _ops_review 人裁面;永不自动生效=责任线铁律,DESIGN.md §3)。
export const RETRO_ITEM_CAP = 1; // 每轮至多立一条待审条目(C稿 §2.2「可选一条 adopt_rule 待审条目」;候选清单全量入 retro JSON,宁少算)
const dayIso = () => new Date().toISOString().slice(0, 10);
const keyTriple = (dk) => `${dk.source}|${dk.probe_class}|${dk.error_signature}`;
// 候选 match 草案:旗标 → 谓词闭集内最窄匹配(source+bucket+精确 error_family;
// 宁少算:先窄后人裁可 modify 放宽;url_shape 归纳不在确定性面,不自动造)。
const matchOf = (f) => ({ ...(f.source ? { source: f.source } : {}), bucket: f.bucket, ...(f.error_family ? { error_family: f.error_family } : {}) });
const matchKey = (m) => Object.keys(m).sort().map((k) => `${k}=${m[k]}`).join("&");
export function retroDiff({ survivors, suppressed, items, rules, today }) {
  // ① 规则命中统计(replay 审计面同源数据):suppress 计入 suppressed,annotate 计入幸存 annotated_rule
  const hits = new Map();
  for (const x of suppressed ?? []) if (x.rule_id && x.rule_id !== "in_flight") hits.set(x.rule_id, (hits.get(x.rule_id) ?? 0) + 1);
  for (const s of survivors ?? []) if (s.annotated_rule) hits.set(s.annotated_rule, (hits.get(s.annotated_rule) ?? 0) + 1);
  const rule_hits = rules.rules.map((r) => ({ id: r.id, action: r.action, hits_n: hits.get(r.id) ?? 0, review_at: r.review_at }));
  // ② review_at 到点报复审(C稿 §4.2:防规则腐烂;零命中/高命中均交人看)
  const rules_due_review = rule_hits.filter((r) => r.review_at <= today);
  // ③ 机械误判:同签信号被四键 ignore 过(dismissed=人判误报)而本轮仍幸存 → 候选 suppress 草案
  const dismissedByKey = new Map();
  for (const it of items ?? []) if (it.status === "dismissed") {
    const k = keyTriple(it.dedup_key);
    if (!dismissedByKey.has(k)) dismissedByKey.set(k, []);
    dismissedByKey.get(k).push(it.id);
  }
  const seen = new Set();
  const candidates = [];
  for (const s of survivors ?? []) {
    const ids = dismissedByKey.get(s.dedup_key);
    if (!ids?.length) continue;
    const m = matchOf(s), mk = matchKey(m);
    if (seen.has(mk)) continue; // 同 match 形状去重(同源同族多条旗标=一条候选)
    seen.add(mk);
    candidates.push({ match: m, action: "suppress",
      note: `同签信号已被四键 ignore ${ids.length} 次(条目 ${ids.join(",")})而本轮仍幸存——机械误判候选,建议采纳为抑制规则`,
      evidence: { signal_id: s.signal_id, dedup_key: s.dedup_key, dismissed_items: ids } });
  }
  candidates.sort((a, b) => matchKey(a.match) < matchKey(b.match) ? -1 : 1); // 确定性序
  // ④ 两通道矛盾(C稿 §4.6 风险 2):规则抑制的信号在 P1 探测器通道仍有在飞条目
  //   (探测器不经过规则库)=规则可能压真信号——仅报复审,不产候选(建言不裁决)。
  const channel_conflicts = [];
  for (const x of suppressed ?? []) {
    if (!x.rule_id || x.rule_id === "in_flight") continue;
    const live = (items ?? []).filter((it) => (it.status === "active" || it.status === "snoozed")
      && keyTriple(it.dedup_key) === x.dedup_key).map((it) => it.id);
    if (live.length) channel_conflicts.push({ dedup_key: x.dedup_key, rule_id: x.rule_id, in_flight_items: live });
  }
  return { candidates, rules_due_review, rule_hits, channel_conflicts };
}
// 候选 → adopt_rule 待审条目(dedup:source=retro|probe_class=adopt_rule|error_signature=match 规范键)。
// 立项节流(RETRO_ITEM_CAP):每轮至多一次立项尝试;已被裁(done=采纳/dismissed=否决)的
// 候选键不再立项(已否决不重复打扰人裁),队位让给下一条未裁候选(确定性序,防饿死)。
function adoptRuleItem(ctx, cand) {
  const mk = matchKey(cand.match);
  const res = createOpsItem(ctx.itemsDir, { source: "retro", probe_class: "adopt_rule", error_signature: mk,
    action: "adopt_rule", // 四键面识别词:agree/modify → _ops_review 采纳写规则(唯一写口);ignore → 否决
    args: { match: cand.match, action: cand.action, note: cand.note },
    evidence: { round_id: ctx.roundId, ...cand.evidence },
    impact: `采纳后同形信号(${mk})将被 VERIFY 抑制规则压掉(留痕进 suppressed 工件,证据降权不灭失)`,
    rollback: "删除 rules/suppressions.json 中对应规则行即恢复(规则库人裁可逆;review_at 90 天到点强制复审)",
    severity: "low", cause_group: "rule_proposal",
    summary: `# 待审(adopt_rule):抑制规则候选 ${mk}\n\n${cand.note};证据见 evidence 字段(dismissed 条目链)。\n四键:agree/modify=采纳进规则库(下一轮 VERIFY 生效);ignore=否决本候选。永不自动生效。\n` },
    { dayIso: ctx.roundId.slice(0, 10) });
  return { outcome: res.outcome, item_id: res.item, supersedes: res.supersedes ?? null, ...(res.echo ? { echo: true } : {}) };
}
async function RETRO(def, ctx) {
  const usage = `in=${ctx.usage.input} out=${ctx.usage.output} total=${ctx.usage.totalTokens} cost=${ctx.usage.cost.toFixed(8)}`;
  // 幂等重入(resume #167):台账已有本轮行则零追加(crash 后恢复不双记账——回声防线)
  const ledgerTag = LEDGER_TAGS[ctx.type ?? "health"]; // #207 T1:轮型→标签单源
  // #1631 空轮短路:台账行形状不变(review-1645 P1:行尾尾注会被 daily-digest parseLedgerRows
  // 与后端 _ops_read._parse_ledger_line 判 unknown;canned 显形只走工件/转录/state/轮报告/gates 五处)。
  let ledgerNow = null;
  try { ledgerNow = fs.readFileSync(ctx.ledgerFile, "utf8"); } catch { /* 首轮无台账文件=正常 */ }
  if (!(ledgerNow ?? "").includes(`${ledgerTag}:${ctx.roundId}`))
    try { await sh("ledger_append", [ctx.type ?? "health", ctx.state?.model_face === "real" ? "pipeline-real" : "faux-pipeline", usage, `${ledgerTag}:${ctx.roundId}`], 120_000, ctx.env); } catch (e) { throw Object.assign(new Error(`台账写败:${e.message}`), { code: "ledger_failed" }); } // 台账先记(#170 起真面记 pipeline-real;faux 面标签不变向后兼容;轮次列=轮型)
  // 沙箱红线真执行:轮内新增改动对拍(相对轮始基线,#1783;轮前已有脏不算轮的账)。
  // RETRO 只读(review-1793 P1-2):基线件缺失即红不补拍——补拍会把崩溃前半程 / replay 轮
  // (runStage 对 replay_of 在场跳过拍基线,此处无 replay 守卫)的逃逸洗成基线;「无基线宁可
  // 红不可静默洗白」由此才可达。基线由 runStage 在首相位入口拍(非 replay 轮必在)。
  {
    const baseline = path.join(ctx.dir, SANDBOX_BASELINE_ART);
    if (!fs.existsSync(baseline))
      throw Object.assign(new Error("sandbox 基线件缺失(轮始首相位必拍;缺失=半程逃逸不可判,宁红不补拍洗白)"), { code: "sandbox_violation" });
    try { await sh("sandbox_assert", [baseline], 60_000, ctx.env); }
    catch (e) { throw Object.assign(new Error(`sandbox_assert rc≠0(轮内新增改动):${e.message}`), { code: "sandbox_violation" }); }
  }
  let degraded;
  try { // 候选产出失败=降级(跳过 retro,轮仍成功);台账/sandbox 失败已先行终态(C稿 §2.2 语义序)
    fs.mkdirSync(path.dirname(ctx.retroFile), { recursive: true });
    if (ctx.type === "discover") { // 发现轮 retro 体(#207 T1):计数面=d1-d4 工件回算;无规则/条目 diff 面(健康轮律不适用)
      const scan = j(path.join(ctx.dir, A.DISCOVER_SCAN));
      const shortlist = j(path.join(ctx.dir, A.DISCOVER_SHORTLIST));
      const measure = j(path.join(ctx.dir, A.DISCOVER_MEASURE));
      const enqueue = j(path.join(ctx.dir, A.DISCOVER_ENQUEUE));
      writeJson(ctx.retroFile, { round_id: ctx.roundId, type: "discover", generated_at: new Date().toISOString(),
        counts: { scan_n: scan?.candidates?.length ?? 0, shortlist_n: shortlist?.candidates?.length ?? 0,
          measure_hold_n: measure?.hold_n ?? 0, enqueue_n: enqueue?.n_enqueued ?? 0 },
        degraded_traces: [shortlist?.degraded].filter(Boolean), // 降级留痕集中面(SHORTLIST 解析失败等)
        candidates: [], // T1 无 retro 候选(T2 #208 强化门时随面扩展)
        sandbox_assert_pass: true, sandbox_assert_rc: 0, degraded: false });
      return undefined;
    }
    const s = j(path.join(ctx.dir, A.PROBE_SUMMARY));
    const survivors = j(path.join(ctx.dir, A.VERIFY_SURVIVORS))?.survivors ?? [];
    const suppressedF = j(path.join(ctx.dir, A.VERIFY_SUPPRESSED));
    const rawRules = j(ctx.rulesFile);
    const rules = rawRules ? normalizeRules(rawRules) : { version: 0, rules: [] }; // 步侧已过门,坏文件不会到这;缺席=零规则照常
    const items = parseItemsTree(ctx.itemsDir);
    // #184 出口③:finding 计入 RETRO 摘要工件(读 08 工件只计数零出口动作;G_RETRO 机检与工件回算一致)。
    // 降级轮(08=失败信封)记 status=degraded(诚实面:求值面死非零 finding);resume 旧轮防御:出口记录缺席则补初始化。
    const sweepArt = j(path.join(ctx.dir, A.ANCHOR_SWEEP));
    const anchorSweep = sweepArt && Array.isArray(sweepArt.results)
      ? { status: "ok", n_total: sweepArt.results.length, n_fail: sweepArt.n_fail,
          findings: sweepArt.results.filter((x) => !x.ok).map(({ ip, expect, verdict, confidence, accusers }) => ({ ip, expect, verdict, confidence, accusers })) }
      : { status: "degraded" };
    if (!ctx.state.finding_exits)
      ctx.state.finding_exits = { triggered: false, findings_n: 0, dry_run: false, reason: "resume_legacy_round(#184 前状态文件无出口记录)", gh_issue: { status: "skip", reason: "legacy" }, webhook: { status: "skip", reason: "legacy" } };
    ctx.state.finding_exits.retrospective_summary = { status: anchorSweep.status === "ok" ? "counted" : anchorSweep.status, n_fail: anchorSweep.n_fail ?? null };
    const diff = retroDiff({ survivors, suppressed: suppressedF?.suppressed ?? [], items, rules, today: dayIso() });
    // 待审条目:首条未裁候选立项(RETRO_ITEM_CAP=一次尝试/轮);replay 恒零写
    // (审计重放不改生产条目面,同 ITEMIZE 回声律)。
    let placed = false;
    for (const c of diff.candidates) {
      if (ctx.state?.replay_of) { c.item = { skipped: "replay" }; continue; }
      if (placed) { c.item = { skipped: "cap" }; continue; }
      const mk = matchKey(c.match);
      const ruled = items.some((it) => it.dedup_key.source === "retro" && it.dedup_key.probe_class === "adopt_rule"
        && it.dedup_key.error_signature === mk && (it.status === "done" || it.status === "dismissed"));
      if (ruled) { c.item = { skipped: "already_ruled" }; continue; }
      c.item = adoptRuleItem(ctx, c);
      placed = true;
    }
    fs.mkdirSync(path.dirname(ctx.retroFile), { recursive: true });
    writeJson(ctx.retroFile, { round_id: ctx.roundId, generated_at: new Date().toISOString(),
      flags_n: (s?.flags ?? []).length, survivors_n: survivors.length, suppressed_n: suppressedF?.suppressed?.length ?? 0,
      verdicts_n: j(path.join(ctx.dir, A.DEEP_VERDICTS))?.verdicts?.length ?? 0,
      anchor_sweep: anchorSweep, // #184 出口③:巡检 finding 摘要行(G_RETRO 机检:与 08 工件回算一致)
      rules_version: rules.version,
      ...diff, // candidates(P5 #167:机械误判→adopt_rule 候选,仅产条目永不自动生效)/rules_due_review/rule_hits/channel_conflicts
      sandbox_assert_pass: true, sandbox_assert_rc: 0, degraded: false });
  } catch (e) {
    degraded = { degraded: `skip_retro:retro 候选写败(${e.message})——轮仍成功`, skipGate: true };
  }
  return degraded;
}

async function CLOSE(def, ctx) { // 书挡步:存在性校验(闭合双层的外层)+ 信封原料
  // #199 A5:预算四界读数工件(09-budget.json)。先于 pkg 存在性早退——预算面必落:
  // 报告缺席轮的谱系/审计面不随早退丢。读数=环内执法同一 ctx 计数面(usage 快照/调用数/
  // 墙钟/dup_top3 观察+月度准入投影);门面 G_CLOSE 做回声哨对拍(环内已执法,门只防工件漂移)。
  const isDiscover = ctx.type === "discover";
  const knobs = ctx.budgetKnobs ?? (isDiscover ? budget.readDiscoverKnobs(ctx.env ?? {}) : budget.readBudgetKnobs(ctx.env ?? {})); // #207 T1:发现轮旋钮族同面(轮始已校验,此为回退面)
  // #199 B:breaker 快照只读观察面(回声律:不造文件——状态文件仅在通道面首次结算时创建,
  // 生产首轮自动建 CHANGELOG 注记);旋钮生效值随快照落盘=可证伪。轮始校验同 budget 判例
  // (mkCtx 读一次,非法=用法错 exit 2 不带病跑轮)。
  const breakerFace = mkBreaker({
    file: breakerFileOf(ctx), // #217 T3.5:与发现宿主同文件名单源(discovery-host.mjs breakerFileOf;原步内手拼表达式同形收口)
    env: ctx.env ?? {}, round: ctx.roundId ?? "health", knobs: ctx.breakerKnobs ?? readBreakerKnobs(ctx.env ?? {}),
  });
  writeJson(path.join(ctx.dir, A.BUDGET), {
    round_id: ctx.roundId,
    generated_at: new Date().toISOString(),
    env: isDiscover // 生效值 per-type(#207 T1):发现轮=三旋钮+est+共享月帽(无 token 界——发现轮不预设轨迹预算)+每轮帽三件(#528 记一笔,评审:帽调过以后工件可证伪,breaker 旋钮同律);健康轮 7 键面字节不变(位等价)
      ? { OPS_PIPELINE_BUDGET_CNY: ctx.budgetCny, OPS_DISCOVER_MAX_MODEL_CALLS: knobs.maxModelCalls,
          OPS_DISCOVER_WALL_CLOCK_S: knobs.wallClockS, OPS_DISCOVER_SPEND_CAP_CNY: knobs.spendCapCny,
          OPS_PIPELINE_MONTHLY_CAP_CNY: knobs.monthlyCapCny,
          OPS_DISCOVER_WEB_SEARCH_PER_ROUND: B.webSearchPerRound,
          OPS_DISCOVER_WEB_READ_PER_ROUND: B.webReadPerRound,
          OPS_DISCOVER_RSS_PARSE_PER_ROUND: B.rssParsePerRound }
      : { // 生效值(含 OPS_PIPELINE_BUDGET_CNY:语义=DISPATCH 准告警线,真执法=A1 四界)
        OPS_PIPELINE_BUDGET_CNY: ctx.budgetCny,
        OPS_PIPELINE_MAX_MODEL_CALLS: knobs.maxModelCalls,
        OPS_PIPELINE_TOKEN_BUDGET: knobs.tokenBudget,
        OPS_PIPELINE_WALL_CLOCK_S: knobs.wallClockS,
        OPS_PIPELINE_SPEND_CAP_CNY: knobs.spendCapCny,
        OPS_PIPELINE_MONTHLY_CAP_CNY: knobs.monthlyCapCny,
        OPS_PIPELINE_DUP_CALL_LIMIT: knobs.dupCallLimit,
      },
    readings: {
      usage: { ...ctx.usage },
      model_calls: ctx.modelCalls ?? 0,
      wall_s: Number(budget.elapsedWallS(ctx.state?.started_at).toFixed(1)),
      dup_top3: budget.dupTop(ctx.dupRegistry ?? new Map(), 3),
      monthly: ctx.state?.monthly_admission ?? null, // A2 准入留痕(replay 面无准入=null)
      breaker: breakerFace.snapshot(), // #199 B:五通道闭集态+生效旋钮(观察不裁决,G_CLOSE 不对拍帽——无帽可拍)
      // #217 T3.5:发现轮配额第三读数键(纯增量;健康轮不展开=字节不变位等价)。活宿主优先
      // (含 blocked 观察面);宿主缺席(resume 后 MEASURE 已录跳过)=工件回放重算(d2 transcript
      // registry_seed+d3 tool_seeds;被拒不入种子=回放面恒宁少算;证据永不灭失:读数可回算)。
      // #562 步 2:faux 面 SHORTLIST 罐装工具调用不走宿主(faux.mjs tools=[],seeds 脚本化直入
      // transcript),活宿主面只含 MEASURE 补发——合并 d2 transcript 里宿主没记过的行(call_id
      // 去重;真面行 host.seeds 已含=零重算,两面不重不漏)。
      ...(isDiscover ? { discover_channels: discoverChannelReadings(ctx.discoverHost
        ? mergeChannelCounts(ctx.discoverHost.channelCounts, aggregateChannelCalls(shortlistSeedRowsNotInHost(ctx)))
        : aggregateChannelCalls(replayDiscoverSeeds(ctx))) } : {}),
    },
  });
  if (isDiscover) { ctx.pkg = null; return; } // 发现轮无报告步/无判例校验面(#207 T1;信封 pkg=null 恒)
  const report = path.join(ctx.dir, A.SYNTH_REPORT);
  ctx.pkg = fs.existsSync(report) ? report : null;
  if (!ctx.pkg) return;
  try {
    const v = await sh("verify_cited_precedents", [ctx.pkg], 120_000, ctx.env);
    ctx.verify = { ok: true, cited: Number((v.stdout.match(/(\d+) 条判例路径全部存在/) ?? [])[1] ?? 0) };
  } catch (e) { throw Object.assign(new Error(`判例存在性校验败:${e.message}`), { code: "verify_failed" }); }
}

// ── ANCHOR_SWEEP(#182):生产查询路径锚巡检(只测量不判断;判断在门/finding 面)──
// 求值=tools.mjs anchorSweepCli(python -m ipdb._eval --anchor-sweep --json;OPS_EVAL_PY/OPS_DATA_DIR
// 桥=backend _round_env 注入,容器内解释器与数据面=后端查询进程同一套——读数即生产读数,
// 零认证零网络,matrixScanCli 同型先例)。锚 finding=读数非故障(工件原样落盘交 G_ANCHOR_SWEEP
// 验形状,不持门);求值面死=RETRO 同款降级旁路(失败信封四码/infra 落件证据不灭失,轮仍成功);
// #184 finding 出口三件套接线:gh issue+webhook 在本步触发(finding>0;只写不动作,出口永不败轮;
// replay 恒零外发),RETRO 摘要行由 RETRO 步读本工件计数(出口③)。
async function ANCHOR_SWEEP(def, ctx) {
  const r = await anchorSweepCli();
  // #1341 返工 P2-1:原子写收编(文本形保字节:锚巡检工件历史缩进=1 空格,writeJsonAtomic 是 2 空格,不能换)
  writeFileAtomic(path.join(ctx.dir, A.ANCHOR_SWEEP),
    r.ok ? `${JSON.stringify(r.d, null, 1)}\n` : `${JSON.stringify(r.env, null, 1)}\n`);
  ctx.state.finding_exits = await runFindingExits({ roundId: ctx.roundId, sweepD: r.ok ? r.d : null, dir: ctx.dir,
    env: ctx.env, replayOf: ctx.state?.replay_of ?? null }); // #184:信封 pipeline.finding_exits 留痕(skip/failed 同合法态)
  // 锚冲突待办同步(#1593):conflict=true 逐 IP 产待人裁条目/恢复标 done;
  // 写面失败不炸轮(降级留痕,08 工件里冲突证据不灭失)
  if (r.ok && Array.isArray(r.d?.results)) {
    try {
      ctx.state.anchor_conflict_items = syncAnchorConflictItems(
        ctx.itemsDir, r.d.results, ctx.roundId, { replayOf: ctx.state?.replay_of ?? null,
          dayIso: ctx.roundId.slice(0, 10) }); // 条目日期跟轮日(评审 P3-1:回放/补跑不落墙钟文件名;ITEMIZE/RETRO 先例)
    } catch (e) {
      ctx.state.anchor_conflict_items = { degraded: `anchor_conflict_item_failed:${e.message}` };
    }
  }
  if (r.ok) return undefined; // finding 在场=读数面照常评门(不持门=门验形状不验 finding 数)
  return { degraded: `anchor_sweep_degraded:${r.env.code}(巡检面死,失败信封落件;出口三件套零触发)`, skipGate: true };
}

// ── SAME_START_AUDIT(#479 乙):生产数据目录定时同起点审计(零模型零网络,只读)──
// 求值=tools.mjs sameStartAuditCli(scripts/audit_same_start.py 全量模式 + --skip-large;nice
// 后台活;数据目录只读三重保证见脚本头)。判断面=开票出口 runSameStartExits(有碰撞源或
// rc≠0 → gh issue needs-triage 一张;超阈降级 SKIP 只落工件不开票;emit 守卫防 resume 重发;
// fail-soft 永不败轮,replay 零外发)。env IP_RADAR_SAME_START_AUDIT=1 显式开,缺省关:
// 测试/golden/本地零成本零意外(工件 status=skip 留痕 + 门旁路);盘点职责在开发机
// 月轮腿按月跑(#755/#1333,#479 乙 12-02 裁决:生产机不开定时审计)。
// 工件拼装纯函数(修批评审必改 1 抽出;测试直钉「开启路径产物 → evalStageGate 必过」+计数回算):
// 门验 rc/dur_ms 数字、n_collision_sources/n_oversize 回算自洽——拼装与门同字面,单点漂移即测试红。
export function sameStartAuditArtifact({ roundId, rc, cmd, durMs, sources, parseReason = null, generatedAt = new Date().toISOString() }) {
  return {
    status: "ok", round_id: roundId, generated_at: generatedAt,
    rc, cmd, dur_ms: durMs,
    n_collision_sources: sources.filter((s) => (s.same_start_groups ?? 0) > 0).length,
    n_oversize: sources.filter((s) => s.status === "oversize").length, sources,
    ...(parseReason ? { parse_reason: parseReason } : {}),
  };
}

async function SAME_START_AUDIT(def, ctx) {
  const auditEnv = ctx.env ?? {};
  const enabled = String(auditEnv.IP_RADAR_SAME_START_AUDIT ?? process.env.IP_RADAR_SAME_START_AUDIT ?? "") === "1";
  if (!enabled) { // 缺省关:双工件 skip 留痕(无证据即无话;名表闭包面两件都在)+ 门旁路(零成本轮不背审计面)
    // emit 守卫同律:同轮出口工件已记 emitting/emitted → 不重写(中途关开关的 resume 窗,宁少算交人工)
    const exitsPath = path.join(ctx.dir, A.SAME_START_AUDIT_EXITS);
    let prevPhase = null;
    try { prevPhase = JSON.parse(fs.readFileSync(exitsPath, "utf8"))?.phase ?? null; } catch { /* 无工件=首程 */ }
    if (prevPhase !== "emitting" && prevPhase !== "emitted")
      writeJsonAtomic(exitsPath, { phase: "skip", round_id: ctx.roundId,
        reason: "IP_RADAR_SAME_START_AUDIT 未设(缺省关;同起点盘点在开发机月轮腿按月跑,#1333)" }); // #1341 返工 P2-1:原子写收编(2 空格缩进同形)
    writeJsonAtomic(path.join(ctx.dir, A.SAME_START_AUDIT), {
      status: "skip", round_id: ctx.roundId, generated_at: new Date().toISOString(),
      reason: "IP_RADAR_SAME_START_AUDIT 未设(缺省关;同起点盘点在开发机月轮腿按月跑,#1333)",
    });
    // #1127:开关未设=有意关,不是坏——返回中性 skipped(health-round 记 stage status
    // "skipped",同 DISPATCH skipWhen 既有词;轮报经 NOT_DONE_HUMAN 出 warning 行),
    // 不再冒充 degraded。reason 带数字可回算(门留痕哨,selftest 钉面)。
    return { skipped: "same_start_audit_disabled(IP_RADAR_SAME_START_AUDIT 未设,缺省关,双工件 skip 留痕;同起点盘点在开发机月轮腿按月跑,#1333)", skipGate: true };
  }
  // 阈值旋钮(修批评审建议 7):OPS_SAME_START_MAX_RAW_BYTES,缺省 1 GiB 与 Python --max-raw-bytes
  // 缺省同值(保持现状;临时排查前调小可按需自定,如 64 MiB 跳过 ipinfo_lite——非碰撞源)。
  const maxRawBytes = Number(auditEnv.OPS_SAME_START_MAX_RAW_BYTES ?? process.env.OPS_SAME_START_MAX_RAW_BYTES ?? 1 << 30);
  const auditT0 = Date.now();
  const r = await sameStartAuditCli({ maxRawBytes }); // rc 0/1/2 都是读数(round.sh T3 判例);到帽杀/spawn 死=审计面死(信封 reason 分话并带 stderr 尾,#1330)
  const durMs = Date.now() - auditT0; // 修批评审必改 1:门 G_SAME_START_AUDIT 验 dur_ms,步侧必须真写(开启路径不再恒红)
  if (!r.ok) {
    writeJsonAtomic(path.join(ctx.dir, A.SAME_START_AUDIT), r.env); // #1341 返工 P2-1:原子写收编
    return { degraded: `same_start_audit_degraded:${r.env.code}(审计面死,失败信封落件;出口零触发)`, skipGate: true };
  }
  const parsed = parseAuditStdout(r.stdout);
  const sources = parsed.ok ? parsed.sources : [];
  writeJsonAtomic(path.join(ctx.dir, A.SAME_START_AUDIT),
    sameStartAuditArtifact({ roundId: ctx.roundId, rc: r.rc, cmd: r.cmd, durMs, sources, parseReason: parsed.ok ? null : parsed.reason })); // #1341 返工 P2-1:原子写收编
  ctx.state.same_start_audit_exits = await runSameStartExits({ roundId: ctx.roundId,
    audit: parsed.ok ? { ok: true, rc: r.rc, stdout: r.stdout } : null,
    dir: ctx.dir, env: ctx.env, replayOf: ctx.state?.replay_of ?? null }); // 信封留痕(skip/failed 同合法态)
  return undefined; // 读数面照常评门(门验形状+计数自洽,不持碰撞)
}

// ── 模型步装配/收编(faux.mjs 真 Agent 循环的上下文与落盘;判断仍全在模型步+门)────────
// 空转金轨迹(#162 审 P2-2,2026-10-23 裁定①):零 need_deep 轮 DEEP 仍跑一条 canned-假设 faux 回路,
// 零成本保模型步回路活性;金轨迹 hid 不入 verdicts(不污染条目),由 deepFinalize 收编为 golden_track。
const GOLDEN_BUNDLE = { hid: "golden-track-canned", golden: true, budget_cny: 0,
  prompt_pkg: { hypothesis: "金轨迹保活 canned 假设:若冻结读数为真,HEAD 复测 age_days 应保持不变", cause_class: "frozen_feed", severity: "low", probe_hint: "reprobe_get", url: "(canned)", precedent_hits: [] } };
function triageInput(ctx) {
  const sv = j(path.join(ctx.dir, A.VERIFY_SURVIVORS));
  const rows = (sv?.survivors ?? []).map(({ signal_id, source, bucket, age_days, url, error_family, annotated_rule }) =>
    ({ signal_id, source, bucket, ...(age_days != null ? { age_days } : {}), url,
      ...(error_family ? { error_family } : {}), ...(annotated_rule ? { annotated_rule } : {}) }));
  // 已知误判模式 digest 同入(C稿 §3.5:TRIAGE 只吃机器 digest,不注入判例全文;闭集校验面不膨胀)
  return { systemPrompt: fs.readFileSync(promptFile("health/triage"), "utf8"),
    userMsg: JSON.stringify({ survivors: rows, known_noise_digest: sv?.known_noise_digest ?? [] }) };
}
// ── #355 终答尾注容忍解析:模型(GLM 方差)会在合法 JSON 判决后追加中文说明散文(「补记:/
// 说明:/失败腿留痕:」),consume 对整段严格 JSON.parse 即 model_face 误杀——18 天 4 轮如此废掉
// 而判决本身全部正确(2026-11-02-1140 真实假设腿尾注还含 too_large≠超时的探针发现,回归夹具=
// fixtures/pipeline/tail-note/)。修法=提取文本中首个花括号配平的 JSON 对象再 parse(容忍对象前
// 任意文本与后随尾注);尾随散文降级为 transcript tail_note 事件留痕(证据不灭失)不阻轮;
// 提取不到平衡对象=真坏答案不是尾注,保持 model_face。判决字段校验(verdict/evidence 形状)不变。
export function firstBalancedJson(text) {
  const s = String(text);
  const start = s.indexOf("{");
  if (start < 0) return null;
  let depth = 0, inStr = false, esc = false;
  for (let i = start; i < s.length; i++) {
    const c = s[i];
    if (inStr) { // JSON 字符串内的花括号/引号不参与配平(尾注里嵌 {ok:false} 同理由此不干扰首对象)
      if (esc) esc = false;
      else if (c === "\\") esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') inStr = true;
    else if (c === "{") depth += 1;
    else if (c === "}") {
      depth -= 1;
      if (depth === 0) {
        const body = s.slice(start, i + 1);
        try { return { obj: JSON.parse(body), tail: s.slice(i + 1).trim() }; }
        catch { return null; } // 配平但非法 JSON=真坏答案,归 model_face
      }
    }
  }
  return null; // 无花括号/不平衡
}
// 尾注留痕:向该步 transcript 追加 tail_note 事件(不发明新工件名;deepSeeds/G_DEEP 只认
// registry_seed 行,零干扰;重试每 attempt transcript 整体重写,本行随 attempt 更新不累积)。
const appendTailNote = (ctx, transcriptFile, stage, hid, note) => {
  fs.appendFileSync(path.join(ctx.dir, transcriptFile),
    JSON.stringify({ type: "tail_note", stage, ...(hid != null ? { hid } : {}), note }) + "\n");
};
function triageConsume(ctx, _item, { text }) {
  const x = firstBalancedJson(text); // #355 尾注容忍(见 firstBalancedJson 头注;synthConsume 收 markdown 全文无 parse 天然容忍)
  if (!x) throw Object.assign(new Error("TRIAGE 输出非 JSON(schema 违例)"), { code: "model_face" });
  const h = x.obj;
  if (!h || !Array.isArray(h.hypotheses)) throw Object.assign(new Error("TRIAGE 输出缺 hypotheses 数组"), { code: "model_face" });
  if (x.tail) appendTailNote(ctx, A.TRIAGE_TRANSCRIPT, "TRIAGE", null, x.tail);
  writeJson(path.join(ctx.dir, A.TRIAGE_HYPOTHESES), h);
}
const deepItems = (ctx) => {
  const bundles = j(path.join(ctx.dir, A.DISPATCH_BUNDLES))?.bundles ?? [];
  return bundles.length ? bundles : [GOLDEN_BUNDLE]; // 零 bundle=金轨迹回路(#162 审 P2-2,裁定①)
};
// DEEP 登记表重建(P4 #166):逐假设 transcript 的 registry_seed 行 → Map(call_id → {tool, sc});
// 宿主回填(G_DEEP 写前语义门同源重算)与门重算共用本面(单一解析语义,不另起炉灶)。
// 重复 call_id 拒(#722,#719 SHORTLIST 面 transcriptFace 同口径):同一文件内同 call_id(两面体
// 等效,call_/c- 同 hex 体算同一调用)出现两行时旧 m.set 后写覆盖先写=登记表取行取决于行序而非
// 证据;fail-loud 掷错,错误信息带重复 call_id 与两行下标(文件内过滤空行后的行下标,空行已滤、
// 坏行占位)。重复=同一份登记表内两行,检测半径收在文件内(#722 评审建议改 1):跨文件同 id 各
// 一行合法——各假设登记表是独立 Map,没有「行序决定取行」的歧义,不该由面判重。G_DEEP 捕错
// 转门败;deepConsume 直调路径=步面 fail-loud。
export function deepSeeds(dir, hid = null) {
  const m = new Map(); // 跨文件合并面(last-wins,既有):只喂 reg.size(pass 文案)与工具闭集巡检;逐假设回引用 regH
  const files = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => DEEP_TRANSCRIPT_RE.test(f)
    && (hid === null || f === deepTranscriptName(hidSlug(hid)))) : [];
  for (const f of files) {
    const firstIdx = new Map(); // callIdBody → 首见行下标;每文件重置=「重复」只在同一份登记表内判(#722 评审建议改 1)
    for (const [i, line] of fs.readFileSync(path.join(dir, f), "utf8").split("\n").filter(Boolean).entries()) {
      let r; try { r = JSON.parse(line); } catch { continue; }
      if (r?.type !== "registry_seed") continue;
      const body = callIdBody(r.call_id);
      const prev = firstIdx.get(body);
      if (prev !== undefined) throw new Error(`DEEP 转录面 call_id 重复:${r.call_id}(${f} 行 ${prev} 与行 ${i};同 call_id 两行=登记表取行取决于行序,面损坏)`);
      firstIdx.set(body, i);
      m.set(r.call_id, { tool: r.tool, sc: r.sc });
    }
  }
  return m;
}
function deepInput(ctx, item) {
  return { systemPrompt: fs.readFileSync(promptFile("health/deep"), "utf8"), // 真提示词 P4 #166(C稿 §3.3+A 一律)
    userMsg: JSON.stringify({ hypothesis_bundle: item.prompt_pkg, budget_cny: item.budget_cny, ...(item.golden ? { golden: true } : {}) }) };
}
function deepConsume(ctx, item, { text }) {
  const x = firstBalancedJson(text); // #355 尾注容忍(见 firstBalancedJson 头注)
  if (!x) throw Object.assign(new Error(`DEEP 输出非 JSON(${item.hid})`), { code: "model_face" });
  const v = x.obj;
  if (x.tail) appendTailNote(ctx, deepTranscriptName(hidSlug(item.hid)), "DEEP", item.hid, x.tail);
  if (!v || typeof v.verdict !== "string") throw Object.assign(new Error(`DEEP 输出缺 verdict(${item.hid})`), { code: "model_face" });
  if (v.evidence !== undefined && !Array.isArray(v.evidence)) throw Object.assign(new Error(`DEEP 输出 evidence 非数组(${item.hid})`), { code: "model_face" });
  for (const e of v.evidence ?? [])
    if (!e || typeof e !== "object" || typeof e.call_id !== "string" || typeof e.field !== "string")
      throw Object.assign(new Error(`DEEP evidence 非选择对 {call_id,field}(${item.hid};A 一律:值由宿主回填)`, { code: "model_face" }));
  // A 一律宿主回填(P4 #166):模型只交 call_id+field 选择对,值从登记表(本假设 transcript 的
  // registry_seed 结构化返回)回填;模型复述的 value 原样透传——不符由 G_DEEP 写前语义门拒(复述
  // 不符即门败,不在此静默纠正——静默改写会把复述漂移藏成门永远看不见的面)。
  const seeds = deepSeeds(ctx.dir, item.hid);
  const evidence = (v.evidence ?? []).map((e) => ({ call_id: e.call_id, field: e.field,
    value: e.value !== undefined ? e.value : resolveField(seeds.get(e.call_id)?.sc, e.field) }));
  writeJson(path.join(ctx.dir, deepArtifactName(hidSlug(item.hid))), { hid: item.hid, ...(item.golden ? { golden: true } : {}), ...v, evidence });
}
function deepFinalize(ctx, { degradedItems }) { // 收编尾:逐假设工件 → 单 verdicts 集(降级项入 degraded;金轨迹单收 golden_track)
  const verdicts = [], golden = [];
  for (const b of deepItems(ctx)) {
    const f = j(path.join(ctx.dir, deepArtifactName(hidSlug(b.hid))));
    if (!f) continue;
    const row = { hid: f.hid, verdict: f.verdict, evidence: f.evidence ?? [], one_line: f.one_line ?? "" };
    (f.golden || b.golden ? golden : verdicts).push(row);
  }
  writeJson(path.join(ctx.dir, A.DEEP_VERDICTS), { verdicts, degraded: degradedItems, golden_track: golden });
}
async function synthInput(ctx) {
  // 判例注入只在 SYNTH(闭合校验面集中,C稿 §3.5);检索词=锚域词表(B 三件②,P3 接线:
  // agent.mjs KWS.health 硬编码退役,词表单一真源=anchors-health.json)+ 锚词表×幸存旗标确定性选锚。
  const anchors = loadAnchors();
  const flags = j(path.join(ctx.dir, A.VERIFY_SURVIVORS))?.survivors ?? [];
  const docsRoot = ctx.env.DOCS_ROOT ?? path.resolve(AGENT_DIR, "..", "..", "docs"); // 同 lib.sh 派生链
  const precDir = ctx.env.PRECEDENTS_DIR ?? path.join(docsRoot, "ops", "precedents");
  const onDisk = (n) => fs.existsSync(path.join(precDir, n)); // 锚选目标须在真源判例库在场(缺件锚宁少算不注入)
  const anchored = [...new Set(anchorSelect(anchors.anchors, flags))].filter(onDisk);
  const kws = [...new Set(anchors.anchors.flatMap((a) => a.keywords))];
  const inj = await sh("inject_precedents", kws, 120_000, ctx.env);
  const hitNames = [...inj.stdout.matchAll(/^- ([0-9]{4}-[0-9]{2}-[0-9]{2}-[^\s]+\.md)\s*$/gm)].map((m) => m[1]);
  const injected = [...new Set([...anchored, ...hitNames])].slice(0, HIT_CAP);
  // 条目明细(ADR 0006:报告=条目集只读渲染;异常清单每行对应真实条目)——直读本轮 manifest rows
  // (P4 #166:真条目在 ops/items 树,轮内产物面=manifest 行,item_id 供四键走查对号)
  const rows = j(path.join(ctx.dir, A.ITEMIZE_MANIFEST))?.rows ?? [];
  const itemsDetail = rows.map(({ source, verdict, severity, suggested_action, one_line, item_id }) => ({ source, verdict, severity, suggested_action, one_line, item_id }));
  const input = { injected, manifest: j(path.join(ctx.dir, A.ITEMIZE_MANIFEST)), items: itemsDetail,
    verdicts_digest: (j(path.join(ctx.dir, A.DEEP_VERDICTS))?.verdicts ?? []).map(({ hid, verdict }) => ({ hid, verdict })),
    probe: (({ urls_n, buckets, matrix, retention_lag }) => ({ urls_n, buckets, matrix, retention_lag }))(j(path.join(ctx.dir, A.PROBE_SUMMARY)) ?? {}) };
  // 锚选不在检索命中内的,以锚域 note 补一行 gist(具名引用禁裸 id,研究 #71);超帽沿铁律⑦截前 8
  const anchoredExtra = anchored.filter((n) => !hitNames.includes(n)).map((n) => {
    const a = anchors.anchors.find((x) => x.precedents.includes(n));
    return `- ${n}\n  - 锚域 ${a?.domain ?? "?"}: ${a?.note ?? ""}`;
  });
  // 展示面=闭合集(审后修 P1):注入块里出现的命中行必须 ∈ injected(G_SYNTH 的 allowed 集为同源),
  // 否则模型诚实引用注入块内文件名也会被 closure_check 误杀成轮终态——过滤无条件化,不分命中多寡。
  const injectedHitN = hitNames.filter((n) => injected.includes(n)).length;
  const block = synthInjectionBlock(inj.stdout, anchoredExtra, hitNames, injected)
    + (hitNames.length > injectedHitN ? `\n(命中 ${hitNames.length} 条,注入 ${injectedHitN} 条——铁律⑦)` : "");
  return { systemPrompt: fs.readFileSync(promptFile("health/synth"), "utf8"), userMsg: `${block.trim()}\n\n# 本轮输入\n${JSON.stringify(input)}`, meta: { injected } };
}

// 注入块构造(纯函数,审后修 P1 抽出钉负例):命中行仅当 ∈ injected 才展示;锚补行(锚选⊆injected 恒成立)直出。
export function synthInjectionBlock(injStdout, anchoredExtra, hitNames, injected) {
  const lines = injStdout.split("\n").filter((l) => {
    const m = l.match(/^- ([0-9]{4}-[0-9]{2}-[0-9]{2}-[^\s]+\.md)\s*$/);
    return !m || injected.includes(m[1]);
  });
  return `${lines.join("\n")}${anchoredExtra.length ? `\n${anchoredExtra.join("\n")}` : ""}`;
}
function synthConsume(ctx, _item, { text }) {
  if (!text.trim()) throw Object.assign(new Error("SYNTH 最终文本为空"), { code: "empty_text" });
  fs.writeFileSync(path.join(ctx.dir, A.SYNTH_REPORT), text);
}

// —— #1631 空轮短路:零幸存信号的 canned 直落面(v2 模型相位放子任务前调用,health-round.mjs)——
// 票面(#1631,源 #744 探索 42 30 天读数:99/99 健康轮幸存为零,SYNTH 占健康轮花费 70%):
// 空轮 TRIAGE/SYNTH 输出确定(hypotheses=[];报告=计数回算样板),不再花模型钱——直落 canned
// 工件 + 转录标记件(审计痕迹不丢),门照评照过(gates.json 留痕),台账行形状不变(canned 不进台账行);
// DEEP 金轨迹保活回路不动(#162 裁定①)。幸存非空的轮不走本面 = 行为逐字节不变。
export const emptyRoundSurvivors = (ctx) => { // TRIAGE canned 前置谓词:02 工件在场 ∧ 幸存集空(review-1645 P2:工件缺席=非空,不判真)
  const sv = j(path.join(ctx.dir, A.VERIFY_SURVIVORS));
  return sv != null && Array.isArray(sv.survivors) && sv.survivors.length === 0;
};
export function triageCanned(ctx) { // 前置:emptyRoundSurvivors(ctx)(调用方守卫;resume 重入同内容重写=幂等)
  writeJson(path.join(ctx.dir, A.TRIAGE_HYPOTHESES), { hypotheses: [], digest: "本轮零筛后信号", canned: "empty_round" });
  cannedTranscript(ctx.dir, A.TRIAGE_TRANSCRIPT, "TRIAGE", '{"hypotheses":[],"digest":"本轮零筛后信号"}');
}
export const synthCannedEligible = (ctx) => { // 票面口径:TRIAGE hypotheses 空 ∧ 条目(manifest rows)空(review-1645 P2:与 emptyRoundSurvivors 同口径——工件缺席/坏件按非空处理,不判真)
  const h = j(path.join(ctx.dir, A.TRIAGE_HYPOTHESES));
  const m = j(path.join(ctx.dir, A.ITEMIZE_MANIFEST));
  return h != null && Array.isArray(h.hypotheses) && h.hypotheses.length === 0
    && m != null && Array.isArray(m.rows) && m.rows.length === 0;
};
export function synthCanned(ctx) { // 前置:synthCannedEligible(ctx);文本 = G_SYNTH 契约同款(三节/四计数/深验三计数/摘要 ≤10 行)
  const suppressed = (j(path.join(ctx.dir, A.VERIFY_SUPPRESSED))?.suppressed ?? []).length;
  const text = `## 注入判例\n- 无判例(#1631 空轮短路:本轮幸存信号 0 条,TRIAGE/SYNTH 未调用模型,判例未注入)\n\n## 异常清单\n- 本轮幸存信号 0 条,无异常条目。\n抑制 ${suppressed} 条(明细见工件 02-verify-suppressed.json)。\n\n## 摘要\n- 计数: created=0 reopened=0 deduped=0 suppressed=${suppressed}\n- 深验: confirmed=0 refuted=0 unresolved=0(#1631 空轮短路,零模型调用)\n`;
  fs.writeFileSync(path.join(ctx.dir, A.SYNTH_REPORT), text);
  cannedTranscript(ctx.dir, A.SYNTH_TRANSCRIPT, "SYNTH", text); // input 行 meta.injected=[] 供 G_SYNTH 闭合集读面
}
function cannedTranscript(dir, name, stage, outputText) { // 转录标记件(input 行 type=meta 面,审计痕迹不丢)
  fs.writeFileSync(path.join(dir, name),
    JSON.stringify({ type: "input", stage, canned: "empty_round(#1631)", meta: { injected: [], note: "#1631 空轮短路:幸存信号 0 条,本步未调用模型,canned 直落" } }) + "\n"
    + JSON.stringify({ type: "output", stage, canned: "empty_round(#1631)", text: outputText }) + "\n");
}

// #1563 SYNTH 摘要行数契约(= G_SYNTH 行数门同一数,提示词「≤10 行(门机检)」同源;改一须三处同改)
export const SYNTH_SUMMARY_MAX_LINES = 10;
// #1563 摘要超行降级裁剪(重试尽仍超行时由 model-round 调;轮不失败):
// 「## 摘要」节裁到前 SYNTH_SUMMARY_MAX_LINES 行;#1573 评审 P2-1:constrained 入参选留痕措辞——
// 真走过带约束重试 =「带约束重试仍超」,通用重试(attempt 0 模型面败)后首遇超行 =「通用重试后
// 仍超行,直接降级」。计数行裁后由 model-round 的 evalStageGate 裁后复核兜底(缺计数行=显式败,
// 不静默;#1573 评审 P1-2,复核留痕 reason 前缀「裁后复核」);原稿全文仍在
// 07-synth-transcript.jsonl message 行(证据不灭失),标记件 SYNTH_TRIM 出
// trimmed/original_lines/kept_lines/reason(轮报告「没做的检查」段读 reason 人读面同源)。
export function trimSynthSummary(ctx, constrained = true) {
  const f = path.join(ctx.dir, A.SYNTH_REPORT);
  const text = fs.readFileSync(f, "utf8");
  const idx = text.indexOf("## 摘要");
  if (idx < 0) throw Object.assign(new Error("SYNTH 裁剪:报告缺「## 摘要」节"), { code: "infra" });
  const originalLines = text.slice(idx).trim().split("\n").length - 1; // 与 G_SYNTH 行数门同一算式
  const sectionLines = text.slice(idx).split("\n");
  const kept = sectionLines.slice(0, 1 + SYNTH_SUMMARY_MAX_LINES); // 节标题行 + 前 10 行
  fs.writeFileSync(f, text.slice(0, idx) + kept.join("\n").replace(/\n*$/, "\n"));
  // #1573 评审 P2-3:kept_lines 实测(第 10 行恰为空行时旧写死 10 会多报一行)——写盘后按门同式回算。
  const keptLines = fs.readFileSync(f, "utf8").slice(idx).trim().split("\n").length - 1;
  const info = { trimmed: true, original_lines: originalLines, kept_lines: keptLines,
    reason: `摘要被裁:${constrained ? "带约束重试仍超" : "通用重试后仍超行,直接降级"}(原 ${originalLines} 行),裁到前 ${keptLines} 行,轮继续(#1563)` };
  writeJson(path.join(ctx.dir, SYNTH_TRIM), info);
  return info;
}

// 发现轮 SHORTLIST(#207 T1):输入=SCAN 候选宇宙;输出=结构化候选(JSON,span 级引用=T2 #208 强化)。
// 解析失败=降级空清单留痕不炸轮(spec T1 明律:零候选合法面,同 TRIAGE 零假设;不重试不 model_face)。
function shortlistInput(ctx) {
  const scan = j(path.join(ctx.dir, A.DISCOVER_SCAN)) ?? { candidates: [] };
  return { systemPrompt: fs.readFileSync(promptFile("discover/shortlist"), "utf8"),
    userMsg: JSON.stringify({ candidates: scan.candidates, note: "候选宇宙=registry+needs 两面快照;web 渠道=#562 步 2 真面接线(搜索框定见系统提示);产出结构化候选 JSON" }) };
}
function shortlistConsume(ctx, _item, { text }) {
  let out;
  try {
    const body = (text.match(/\{[\s\S]*\}/) ?? [])[0]; // 散文/围栏包裹的 JSON 体宽容提取(提取不出仍走降级)
    if (!body) throw new Error("无 JSON 体");
    const parsed = JSON.parse(body);
    if (!Array.isArray(parsed?.candidates)) throw new Error("candidates 非数组");
    out = { round_id: ctx.roundId, candidates: parsed.candidates };
  } catch (e) {
    out = { round_id: ctx.roundId, candidates: [], degraded: `shortlist_parse:${e.message}(降级空清单留痕,轮不炸;spec T1)` };
  }
  writeJson(path.join(ctx.dir, A.DISCOVER_SHORTLIST), out);
}

// 模型步工件完备判定(#167 resume 三规则②):「有 transcript(=本步工件集齐)→ 只补门
// 评估,不重花 token」。单发步=def.out 全在场;逐假设步(DEEP)=该假设 05-deep-<hid>.json
// + transcript 在场(聚合 verdicts 由 finalize 从逐假设工件重建,不算完备判据)。
export function modelItemComplete(def, ctx, item) {
  if (def.forEach) { // forEach 今日仅 DEEP;命名面=deepConsume 同源(05-deep-<slug> 族,名表参数族工厂)
    return fs.existsSync(path.join(ctx.dir, deepArtifactName(hidSlug(item.hid))))
      && fs.existsSync(path.join(ctx.dir, deepTranscriptName(hidSlug(item.hid))));
  }
  return def.out.every((f) => fs.existsSync(path.join(ctx.dir, f)));
}

// ── 发现轮四步(#207 T1;spec /tmp/discover-pipeline-spec.md T1 节;ADR 0010 六步骨架)──────────
// SCAN:确定性候选宇宙快照(零模型零网络):两面=已接源注册表(backend/ipdb/_sources/*.py
// + sources.d/*.yaml 声明源,#1798 T2 评审 P1-1;下划线前缀=内部模块非源)+ NEEDS.md 缺口行(AGENTS.md:NEEDS=「想问而无槽」index;状态 open/候选=缺口)。
// web 渠道=T3 #209 接线占位(留痕不炸轮)。证据永不灭失:registry 面指针=repo 相对模块路径,
// needs 面=NEEDS.md 行锚——候选可原样回算。同 commit 重扫逐字节同(确定性,无网络无时钟入候选面)。
const NEEDS_STATUS = ["open", "候选"]; // 缺口行状态闭集(已立项/已闭不入候选宇宙)

// #584:已接源注册表面判法单源(真实 SCAN 与 bench SCAN 同判;#318 时代 bench 逐形重实现的
// 私有段自此可 import 共用)。目录读不到 → { rows: [], missing: "missing (<绝对路径>)" }——
// 渠道记 status=missing 不记 ok/0(#528 needs 面同判:候选宇宙缺一块与真零注册表面不可分,
// 「无证据≠清白」)。目录在场时 rows=已接源注册表行(与 #207 T1 形逐字节同)。
export function scanRegistryFace(repoRoot) {
  const dir = path.join(repoRoot, "backend", "ipdb", "_sources");
  if (!fs.existsSync(dir)) return { rows: [], missing: `missing (${dir})` };
  const rows = fs.readdirSync(dir).filter((f) => f.endsWith(".py") && !f.startsWith("_")).sort()
    .map((f) => ({ name: f.replace(/\.py$/, ""), url: null, evidence_ptr: `backend/ipdb/_sources/${f}`, source_channel: "source_registry", status: "integrated" }));
  // #1798 T2 批 1 评审 P1-1:sources.d/*.yaml 声明源也是已接注册表面(候选
  // 宇宙少 10 条 = 同名候选被当新源)。声明名在 YAML 体里,evidence_ptr 写
  // YAML 路径;与 Python 面合流后按源名排序(与后端注册表同律)。
  const declDir = path.join(repoRoot, "backend", "ipdb", "sources.d");
  if (fs.existsSync(declDir)) {
    for (const f of fs.readdirSync(declDir).filter((f) => f.endsWith(".yaml")).sort()) {
      const m = /^name:\s*(\S+)/m.exec(fs.readFileSync(path.join(declDir, f), "utf8"));
      if (m) rows.push({ name: m[1], url: null, evidence_ptr: `backend/ipdb/sources.d/${f}`, source_channel: "source_registry", status: "integrated" });
    }
  }
  rows.sort((a, b) => (a.name < b.name ? -1 : 1));
  return { rows, missing: null };
}

// #584:NEEDS.md 缺口面判法单源(#528 留痕形状:步产物顶层 needs_file: missing (<路径>)
// + 渠道 status=missing,键与渠道 note 同串)。文件在场时 rows=缺口行(#208 T2 行锚+text 原文面)。
export function scanNeedsFace(repoRoot) {
  const needsFile = path.join(repoRoot, "doc", "NEEDS.md"); // 2026-12-08 公开文档收进 doc/;evidence_ptr 逻辑编号 NEEDS.md:L<n> 不变
  // RRSI 考题沙箱=仓根镜像,冻结面钉在 harness/NEEDS.md(bootstrap-rrsi.sh 落点 + adapter.py NEEDS_GATE_PATHS):
  // 镜像里没有 doc/ 时读根那份。容器和开发检出的根下已无 NEEDS.md,兜底只在沙箱可达;
  // harness 改落 doc/ 后删此兜底。读不到时 missing 仍报 doc/ 路径(那是正式位置)。
  const file = fs.existsSync(needsFile) ? needsFile : path.join(repoRoot, "NEEDS.md");
  if (!fs.existsSync(file)) return { rows: [], missing: `missing (${needsFile})` };
  const rows = [];
  const lines = fs.readFileSync(file, "utf8").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const cells = lines[i].split("|").map((c) => c.trim());
    if (cells.length < 5 || !NEEDS_STATUS.includes(cells[3])) continue;
    const url = (cells[1].match(/https?:\/\/\S+/) ?? [null])[0];
    rows.push({ name: cells[1].replace(/https?:\/\/\S+/g, "").replace(/\s+/g, " ").trim() || url,
      url, evidence_ptr: `NEEDS.md:L${i + 1}`, source_channel: "needs", status: cells[3],
      text: lines[i].trim() }); // #208 T2:原文行快照入工件——span 门(逐字回引)对账面在轮工件内,回放可回算;registry 面结构性(canonicalJson 面),不带 text
  }
  return { rows, missing: null };
}

async function SCAN(def, ctx) {
  // #208 T2 faux 缝:显式 faux 面(缺省真面)且 fixture 在场→候选宇宙=罐装钉死。理由:
  // span 门使罐装 quote 与 NEEDS.md 原文耦合,真仓演进会破门(ops CI 随文案红);
  // faux=罐装 I/O 是仓律(#170 面选择);真轮(缺省)不受影响。证据永不灭失不破:
  // 罐装宇宙自带 text 面,span 回引在轮工件内可回算。
  if (ctx.modelFace === "faux" && typeof ctx.fixturesDir === "string") {
    const fxPath = path.join(ctx.fixturesDir, A.DISCOVER_SCAN);
    if (fs.existsSync(fxPath)) {
      const fx = JSON.parse(fs.readFileSync(fxPath, "utf8"));
      writeJson(path.join(ctx.dir, A.DISCOVER_SCAN), { round_id: ctx.roundId, generated_at: new Date().toISOString(),
        candidates: fx.candidates, channels: fx.channels });
      return;
    }
  }
  // #528:repoRoot 测试缝(生产 ctx 恒无此键=路径不变;selftest 用 tmp 树钉 needs_file 留痕)
  const repoRoot = typeof ctx.repoRoot === "string" ? path.resolve(ctx.repoRoot) : path.resolve(AGENT_DIR, "..", "..");
  // #584:两面判法单源(scanRegistryFace/scanNeedsFace,bench SCAN 共用;读不到→missing+路径
  // 留痕,不静默 ok/0——#528 needs 面同病同治:候选宇宙缺一块与真零不可分)。
  const regFace = scanRegistryFace(repoRoot);
  const registry = regFace.rows;
  const needsFace = scanNeedsFace(repoRoot);
  const needsRows = needsFace.rows;
  // #528:读不到显式留痕(原静默记 0=「无证据≠清白」破口:缺文件与真零缺口不可分);
  // 步产物顶层 needs_file/sources_dir: missing (<路径>) + channels.*.status=missing——日报
  // discoverConversion 消费(scan.needs_file/scan.sources_dir 前缀 missing 面)。面在场时不写此键(字节不变)。
  const needsMissing = needsFace.missing;
  writeJson(path.join(ctx.dir, A.DISCOVER_SCAN), { round_id: ctx.roundId, generated_at: new Date().toISOString(),
    ...(needsMissing ? { needs_file: needsMissing } : {}),
    ...(regFace.missing ? { sources_dir: regFace.missing } : {}),
    candidates: [...registry, ...needsRows],
    channels: { registry: regFace.missing ? { status: "missing", n: 0, note: regFace.missing } : { status: "ok", n: registry.length },
      needs: needsMissing ? { status: "missing", n: 0, note: needsMissing } : { status: "ok", n: needsRows.length },
      web: { status: "session", n: 0, note: "#562 步 2:web 渠道=SHORTLIST 会话真面工具(web_search/web_read/rss_parse);调用留痕=d2-shortlist-transcript.jsonl registry_seed 行,计数=09-budget.json readings.discover_channels(SCAN 零网络不计数,n=候选宇宙内 web 渠道条目数)" } } });
}

// MEASURE(#217 T3.5 真接线):确定性测量步(零模型),两测量面:
//   ①证据存在性:evidenceFace 本地重算(转录指针候选=转录行面,#562 步 2;其余三形=d1 工件零网络;#208 T2);
//   ②URL 探测:发现宿主 host.call("web_read") 真证据面补发(有 url 候选;faux 面=measure.json
//     罐装读数零网络,未罐装=io_error 诚实面,永不真联网)。
// 排他率=SHORTLIST 估值透传(G_MEASURE 钉:测量面无改估权——勿虚构);control_executable=
// 该候选自身探测的阳性对照:web_read 执行且 ok=true→true;执行且 ok=false(死链/鉴权/4xx)
// →false(实测量非不可算);宿主拒绝(dup/breaker/cap)或无 url→null=不可算。三面全可算才
// status=measured;任一不可算=uncertainty hold+显式原因(无证据即无话:不入队也不除名,
// 被拒≠清白),不炸轮。tool_seeds=宿主种子快照(CLOSE 回放重算面;被拒不入种子=宁少算)。
const MEASURE_GUARD_CODES = new Set(["repeat_storm", "channel_open", "budget"]); // 宿主拒绝码(ERROR_CODES 三员);执行失败面另有分类码(channel_missing/channel_auth/io_error 等)
async function MEASURE(def, ctx) {
  const scan = j(path.join(ctx.dir, A.DISCOVER_SCAN)) ?? { candidates: [] };
  const shortlist = j(path.join(ctx.dir, A.DISCOVER_SHORTLIST)) ?? { candidates: [] };
  const transcriptRows = jsonl(path.join(ctx.dir, DISCOVER_SHORTLIST_TRANSCRIPT)); // 转录行(转录面候选复算;缺席=[]→转录指针恒 not ok,宁拒勿假)
  // faux 面方法恒罐装(零网络律:fixture 缺 measure.json=全 io_error 未罐装,不落真网络);
  // 真面=discoveryMethods 真网络(spawn/fetch)。
  const fauxFace = ctx.modelFace === "faux" && typeof ctx.fixturesDir === "string";
  const host = ensureDiscoverHost(ctx, fauxFace
    ? { methods: fixtureDiscoveryMethods(j(path.join(ctx.fixturesDir, "measure.json")) ?? {}) } : {});
  const results = [];
  for (const c of shortlist.candidates) {
    const evidence_local_ok = evidenceFace(scan, transcriptRows, c.evidence_ptr).ok; // ①本地重算(幽灵指针/幽灵 URL/未知 call_id=not ok)
    let url_read_ok = null, url_read_code = null; // ②探测三态:true/false=实测量,null=不可算(无 url/被拒/无结构面)
    if (c.url) {
      const sc = (await host.call("web_read", { url: c.url }))?.structuredContent;
      if (sc?.ok === true) url_read_ok = true;
      else if (sc && !MEASURE_GUARD_CODES.has(sc.code)) { url_read_ok = false; url_read_code = sc.code ?? null; }
      else url_read_code = sc?.code ?? "no_structured"; // 守卫拒绝/无结构面=不可算非清白
    }
    const unresolved = [];
    if (!c.url) unresolved.push("无 URL 候选:控制面不可算(不发探测)");
    else if (url_read_ok === null) unresolved.push(`URL 探测不可算(宿主拒绝/无结构面 code=${url_read_code};被拒≠清白)`);
    if (c.exclusivity_estimate == null) unresolved.push("独占率缺 SHORTLIST 估值(测量面无改估权,勿虚构)");
    results.push({ candidate: candidateSlug(c.name), name: c.name, evidence_local_ok,
      url_read_ok, url_read_code, control_executable: url_read_ok,
      status: unresolved.length ? "uncertainty" : "measured",
      uncertainty_reason: unresolved.length ? unresolved.join(";") : null,
      exclusivity_estimate: c.exclusivity_estimate ?? null });
  }
  writeJson(path.join(ctx.dir, A.DISCOVER_MEASURE), { round_id: ctx.roundId, generated_at: new Date().toISOString(),
    results, n: results.length, hold_n: results.filter((r) => r.status === "uncertainty").length,
    tool_seeds: [...host.seeds] });
}

// ENQUEUE:只写不动作(#139):过三判据(证据存在性全过+排他率≥0.25+阳性对照可执行)的候选
// 经 queue-lock(#139 flock 路径,与 python append_queue 同构互锁)写 queue.md 一行候选卡;
// #358 同维度不拒收律:仅排他率单项不过且 notes 声明质量案的候选改写 FLAG 行人裁(见
// ENQUEUE_QUALITY_FLAG),不进 skipped。不开票不接源。判据=常量(spec:判据在代码不在
// prompt,模型无权改)。写败=fail-closed infra(证据不灭失优先于轮成功)。
export const ENQUEUE_EXCLUSIVITY_GATE = 0.25; // spec T1:排他率预估门槛(常量,步/门同源导出;模型无权改判据——判据在代码不在 prompt;T4 北星校准走旋钮前不动)
// #562 步 3:提示词「候选攒到 10 条先停」(prompts/discover/shortlist.md 停条件第四条)的
// 裸数字单源——对拍测试把 shortlist.md 里的数字与本常量比对,漂移即红。停条件≠入队判据:
// 入队判据仍是上面的代码常量(排他率门等),本值不被任何门消费,不新增门(步 2 评审记一笔
// 的处理;数值=2026-12-01 提示词现值,改数须提示词与本常量同 PR)。
export const SHORTLIST_CANDIDATE_SOFT_CAP = 10;
// #358 同维度不拒收律:FLAG 行标记(非判据常量——0.25 主门槛不动,只改「排他率单项不过」
// 候选的处置面:notes 声明质量案(机械判定=非空)→ 不静默 skipped,改 FLAG 行人裁,与
// 运营轮 tools.mjs overlap-REJECT「无实测不得拒,最多 FLAG」同精神;行带排他率读数=人裁可原样回算)。
export const ENQUEUE_QUALITY_FLAG = "flag=dimension-overlap-quality-case";
const qualityCaseDeclared = (c) => typeof c?.notes === "string" && c.notes.trim() !== ""; // #358:SHORTLIST notes 非空=质量案声明(从简判定;接不接全人裁)
const candidateSlug = (name) => String(name).toLowerCase().replace(/[^a-z0-9_]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 32) || "cand"; // queue source 面 ^[a-z0-9_]{1,32}$ 适配
// 分类纯函数(#384 提取:三判据分类单源——v1 ENQUEUE 步与 v2 issue 出口
// ops/agent-v2/tools/enqueue-issues.mjs 同源消费;循环体自原 ENQUEUE 逐字搬移,行为零变化,
// 钉字节不变=#559 票 C:旧 selftest-pipeline 两例已退役,单元钉已补(steps-units.test.mjs ⑥,#772))。判据仍=常量在代码:模型无权改。
export function classifyEnqueue(shortlist, measure) {
  const byCand = new Map((measure?.results ?? []).map((r) => [r.candidate, r]));
  const enqueued = []; const skipped = []; const flagged = []; // #358:flagged=排他率单项不过+质量案声明的 FLAG 面(不进 skipped——证据永不灭失:不静默丢)
  for (const c of shortlist?.candidates ?? []) {
    const m = byCand.get(candidateSlug(c.name));
    const reasons = [];
    if (!m || m.evidence_local_ok !== true) reasons.push("evidence");
    if (!m || !((m.exclusivity_estimate ?? -1) >= ENQUEUE_EXCLUSIVITY_GATE)) reasons.push("exclusivity");
    if (!m || m.control_executable !== true) reasons.push("control");
    // #358 同维度不拒收律:仅排他率一项不过(证据+对照全过)且 notes 声明质量案 → FLAG 行;
    // 其余跳过路径(证据/对照不过、排他率不过且无质量案)行为不变——不加判据、不动 0.25。
    if (reasons.length === 1 && reasons[0] === "exclusivity" && qualityCaseDeclared(c))
      flagged.push({ candidate: candidateSlug(c.name), name: c.name, reasons, exclusivity_estimate: m.exclusivity_estimate ?? null });
    else
      (reasons.length ? skipped : enqueued).push({ candidate: candidateSlug(c.name), name: c.name, reasons });
  }
  return { enqueued, skipped, flagged };
}
async function ENQUEUE(def, ctx) {
  const shortlist = j(path.join(ctx.dir, A.DISCOVER_SHORTLIST)) ?? { candidates: [] };
  const measure = j(path.join(ctx.dir, A.DISCOVER_MEASURE)) ?? { results: [] };
  const { enqueued, skipped, flagged } = classifyEnqueue(shortlist, measure);
  const byCand = new Map(measure.results.map((r) => [r.candidate, r]));
  const queueFile = path.join(ctx.opsRoot, "queue.md");
  // 行写入器(入队/FLAG 同形制,唯一差面=predicate):#210 T4 action 词统一 PROPOSE——运营轮
  // ENQUEUE/REJECT 闭集是 python 写面(_ops_store.QUEUE_ACTIONS)的人裁动作词;发现轮候选行=
  // 提案非动作,与 T3 appendCandidateCard 一词一拼,python 读面无程序解析行消费方(PROPOSE 行无破坏)。
  const writeRow = (row, predicate) => appendQueueRowLocked({ queueFile, round: ctx.roundId, action: CANDIDATE_ACTION, source: row.candidate, predicate,
    evidence: [
      { call_id: "d3-measure", field: "evidence_local_ok", value: true },
      { call_id: "d3-measure", field: "exclusivity_estimate", value: byCand.get(row.candidate)?.exclusivity_estimate ?? null },
      { call_id: "d3-measure", field: "control_executable", value: true }] }, { env: ctx.env ?? {} })
    .then((r) => { if (!r.ok) throw infra(`queue 写败(${row.candidate}):${r.code ?? "io_error"}`); return r; }); // fail-closed:写败=证据不灭失优先于轮成功
  for (const row of enqueued) await writeRow(row, null); // 主路径:predicate=—(原样)
  for (const row of flagged) { // #358:FLAG 行=predicate 显式标记+排他率读数入 evidence(人裁原样回算)
    const r = await writeRow(row, ENQUEUE_QUALITY_FLAG);
    // #358 P2-1:判重留痕入工件——queue.md 判重键=action+source 不含 predicate(#139 appendQueueRowCore),
    // 历史轮旧 PROPOSE 行在场时 FLAG 行 appended:false 不双写,工件行记 queue_dedup=true
    // (人裁可分辨「旧提案行已在队列」与「FLAG 行新落」;留痕键非判据,门面容缺)。
    if (r.appended === false) row.queue_dedup = true;
  }
  writeJson(path.join(ctx.dir, A.DISCOVER_ENQUEUE), { round_id: ctx.roundId, generated_at: new Date().toISOString(),
    gate_exclusivity: ENQUEUE_EXCLUSIVITY_GATE, enqueued, skipped, flagged, n_enqueued: enqueued.length, n_skipped: skipped.length, n_flagged: flagged.length });
}

const SCRIPT = { PROBE, VERIFY, DISPATCH, ITEMIZE, RETRO, ANCHOR_SWEEP, SAME_START_AUDIT, CLOSE, SCAN, MEASURE, ENQUEUE };
// #1783(draft 待人裁;review-1793 P2-5:件名单源迁 artifacts.mjs,此处 re-export 兼容既有 import 面)
export { SANDBOX_BASELINE_ART };
export async function ensureSandboxBaseline(ctx) {
  const f = path.join(ctx.dir, SANDBOX_BASELINE_ART);
  if (fs.existsSync(f)) return f; // resume/重入:复用轮始基线,不重拍
  await sh("sandbox_baseline", [f], 60_000, ctx.env); // 失败=infra 终态(fail loud:无基线宁可红不可静默洗白)
  return f;
}
export async function runStage(def, ctx) {
  const fn = SCRIPT[def.name];
  if (!fn) throw Object.assign(new Error(`脚本步未实现:${def.name}(定义表与实现漂移)`), { code: "infra" });
  if (!ctx.state?.replay_of) await ensureSandboxBaseline(ctx); // 轮始(ctx 建好后首相位入口)拍基线;幂等,只有首相位真拍
  return fn(def, ctx);
}
const MODEL_IO = {
  TRIAGE: { input: triageInput, consume: triageConsume, finalize: null },
  DEEP: { input: deepInput, consume: deepConsume, finalize: deepFinalize, items: deepItems },
  SYNTH: { input: synthInput, consume: synthConsume, finalize: null },
  SHORTLIST: { input: shortlistInput, consume: shortlistConsume, finalize: null }, // #207 T1:发现轮唯一模型步;#217 T3.5 真面工具注入=发现宿主(faux.mjs runRealStep 直装,与 MEASURE 同单例)
};
export const modelIO = (def) => {
  const io = MODEL_IO[def.name];
  if (!io) throw Object.assign(new Error(`模型步未装配:${def.name}`), { code: "infra" });
  return io;
};
export function forEachItems(def, ctx) { return modelIO(def).items?.(ctx) ?? [null]; }
