// round-report.mjs — 运营轮报告件(packages/*.md)渲染+落盘单源(工单 #403)。
// Why:pipeline v1/v2 轮 CLOSE 从不写 $DOCS_ROOT/ops/packages/,而 UI「查看报告」链
// (OpsPage.tsx 档案子 tab → OpsPackagesSection → GET /api/ops/packages →
// backend/ipdb/_ops_read.py list_packages 只列该目录 *.md)停更在 2026-10-24 legacy 轮
// ——用户点开看不到本轮报告(断供)。本模块在 CLOSE 收口处把轮的确定性读数渲染成
// markdown 落 packages/,断供修复。
// Why(#420 人读面重构,用户判例「报告可读性太差,人要自己从表里挖这轮有没有事」):
// 首屏=结论先行——**结论:一句话**置顶(推导规则见 conclusionOf,全部读盘上工件,
// 缺席工件不写该分句=宁少算);旧头部 bullet 列表折入「## 概览」表;相位表用人读用时
// (0.1s 精度/≥60s 走 1m06s 形,毫秒精确值在信封 JSON,证据不灭失)。门/分型读数/
// 信封三节照旧。前端配套受控 markdown 渲染(frontend/src/components/MarkdownDoc.tsx)。
// 命名 `${date}-${type}-${HHMM}[-rN].md`:保持 frontend/src/pages/opsLedger.ts
// pkgMatchesRow 的「日期+轮型前缀」关联(改向即与台账行失联);backend
// _ops_store.validate_ops_filename 纯文件名形状兼容。
// 消费方向:三处接线零复制 import 本模块——agent-v2 两任务(tasks/health-round.mjs、tasks/discover-round.mjs,各在 CLOSE 相位)+ v1 宿主 pipeline.mjs(CLOSE;#412 后=UI 健康轮缺省宿主,backend/ipdb/_ops_rounds.py _DEFAULT_HEALTH_CMD)。仓内单向依赖惯例 v2→v1,方向勿反。
// 纪律:内容全部确定性读盘上工件(缺件跳节不掷错,宁少算;不造无证据数字;无时钟
// 入文=幂等重写逐字节同);落盘原子写(tmp+rename,沿 _ops_store.atomic_write_text
// 判例);写败掷 {code:"infra"} 由调用面按既有失败路径收口(fail loud:静默=用户
// 再次看不到报告)。
import fs from "node:fs";
import path from "node:path";
import { writeFileAtomic, readJsonLenient } from "../artifact-write.mjs"; // #1341:原子写/宽容读单源
import { ARTIFACTS as A, SYNTH_TRIM } from "../artifacts.mjs"; // #1563:SYNTH 摘要被裁标记件名(单源,不手抄磁盘名);卡 8:「没做的检查」取原因的工件名同走名表

const j = (p) => readJsonLenient(p); // #1341:坏 JSON 打一行 stderr 再回 null(返回值同旧)
// 概览金额(#420):有限数→toFixed(8) 台账同口径(0.10520580999999996 → 0.10520581);
// 非数/缺席→—(宁少算不造数字)
const cny8 = (x) => (typeof x === "number" && Number.isFinite(x)) ? x.toFixed(8) : "—";

// 报告一行一条:原因串里的换行/制表符压成空格(只压进正文的那一份,工件原文不动;卡 8 R1c)。
const oneLine = (s) => (typeof s === "string" ? s.replace(/[\r\n\t]+/g, " ") : s);
// 概览表人读用量形(#420):数字用 · 分隔,金额走 cny8(有限数守卫,NaN/Infinity→—);
// 台账原始同形串(in=… out=…)仍在轮台账行。
const usageHuman = (u) => u == null ? "—" : `in ${u.input ?? 0} · out ${u.output ?? 0} · total ${u.totalTokens ?? 0} · ¥${cny8(u.cost ?? 0)}`;
// 人读用时(#420 起人读面不重复高精度,毫秒精确值在信封 JSON 相位记录 dur_ms;
// 2026-12-07 所有者对稿修批 #961 第 6 条:1m01s → 「1 分 01 秒」,不满一分钟
// 「42 秒」,满一小时「1 小时 03 分」;前端 OpsReportView fmtDur 同一套格式)。
// 0 → 0 秒(确定值,非缺席)。
const humanDur = (ms) => {
  const totalS = Math.round((ms ?? 0) / 1000);
  if (totalS < 60) return `${totalS} 秒`;
  if (totalS < 3600) return `${Math.floor(totalS / 60)} 分 ${String(totalS % 60).padStart(2, "0")} 秒`;
  return `${Math.floor(totalS / 3600)} 小时 ${String(Math.floor((totalS % 3600) / 60)).padStart(2, "0")} 分`;
};

const ROUND_ID_RE = /^(\d{4}-\d{2}-\d{2})-(\d{4})-(health|discover)(-r\d+)?$/; // 旧 pipeline.mjs mkCtx 轮 id 律同形(后缀集=轮型集;-rN=replay 派生轮)

// ── 人话化(档案页改造第 1 步,spec = docs/reports/2026-12-07-day-batch/
// ops-archive-redesign/report-content-spec.md,所有者 2026-12-07 对稿定稿):
// 三档结论常量 + 探测桶中文对照(措辞单源:报告与页面共用同一份逻辑)。数字全部
// 来自同轮工件,缺席不写=宁少算;措辞只解释不改数。

// 结论三档 + 失败(spec §1.1,#961 评审 P1-3 改法 A,2026-12-07 所有者定稿):
// 失败 = 轮本身没跑成(门红/相位异常/取消/判定面工件缺席——判不了不出三档);
// 看一眼 = 有新信号幸存/假设/锚巡检不一致(新事,值得人过目);不用管 = 只有
// 老问题被规则压下(已在工单/规则留痕)或无事发生。发现轮所有者裁(spec §3):
// 有排队候选 = 要你裁,一个都没有 = 不用管。
const TIER_FAILED = "失败";
const TIER_RULING = "要你裁";
const TIER_LOOK = "看一眼";
const TIER_IGNORE = "不用管";

// #2000:留档状态里要人看的三个细分状态(词 = 后端 lag_kind;in_flight / grace /
// anomaly 不算红。anomaly 自 R1 裁决(#1999,2026-12-26)起进计数行但不算红)
export const RETENTION_ALERT_STATES = new Set(["behind", "interrupted", "long_running"]);
const retentionStatus = (dir) => j(path.join(dir, "01-probe-summary.json"))?.retention_status ?? null;
const retentionAlerts = (dir) =>
  (retentionStatus(dir)?.report?.sources ?? []).filter((s) => RETENTION_ALERT_STATES.has(s?.state));

// #2101:两处留档读数交叉核对。一边 = 命令行 status --json 的逐源行(report.sources),
// 一边 = 同一次命令里顺带读的 /api/db-status 那条路(report.db_status,后端
// _db_status_block 按该路调用形状算的告警句 + 逐源行表)。逐源只看盘上事实(R1 裁决):
// 留档纪元不一样、或一边要人看一边不用管 → 标;两条时间线豁免(命令行 grace 对那边
// behind、命令行 in_flight 对那边 long_running = 30 分钟 / 2 小时两条线附近的取样差)、
// unknown、单边缺席、键库纪元不同 → 不标只计数。只读 01-probe-summary.json,不读时钟
// (渲染确定性规矩)。改命令行那边的判定算法前先看这个函数——豁免两条在 retentionCrosscheck 里的 timeLine。
const XC_HOT = new Set(["behind", "interrupted", "long_running", "anomaly"]);
// 命令行那边细分状态 → 中文(词 = 后端 lag_kind;与「要你看的事」三态行的用词同表)
const XC_CLI_CN = { synced: "已同步", grace: "宽限期内", in_flight: "归档在途", behind: "落后",
  interrupted: "归档中断", long_running: "归档进行过久", anomaly: "纪元异常" };
// db-status 那边粗态词 → 中文(词 = 后端 _COARSE;in_flight/grace 那边归 ok)
const XC_DB_CN = { ok: "正常", behind: "落后", interrupted: "归档中断",
  long_running: "归档进行过久", anomaly: "纪元异常" };
const xcCn = (table, st) => table[st] ?? st ?? "?";

export function retentionCrosscheck(dir) {
  const rs = retentionStatus(dir);
  const dbRaw = rs?.ok ? rs.report?.db_status : null;
  if (!dbRaw || typeof dbRaw !== "object") return { ran: false };            // 旧工件:没带这块
  if (dbRaw.unavailable) return { ran: true, unavailable: String(dbRaw.unavailable) };
  const rows = dbRaw.rows && typeof dbRaw.rows === "object" ? dbRaw.rows : {};
  const cliRows = rs.report?.sources ?? [];
  const mismatches = [];
  let compared = 0;
  let skipped = 0;
  for (const s of cliRows) {
    const r = s?.name ? rows[s.name] : null;
    // 没法比的三种:命令行键库定位不到 / 那边看不到这个源 / 两边键库纪元不同
    if (!s?.name || s.state === "unknown" || !r || s.keys_epoch !== r.keys_epoch) { skipped += 1; continue; }
    compared += 1;
    const sameEpoch = (s.archived_epoch ?? null) === (r.archived_epoch ?? null);
    // 两条时间线豁免:同一份盘上事实,30 分钟宽限线 / 2 小时进行线附近的取样差不算
    const timeLine = (s.state === "grace" && r.state === "behind")
      || (s.state === "in_flight" && r.state === "long_running");
    if (!sameEpoch || (XC_HOT.has(s.state) !== XC_HOT.has(r.state) && !timeLine)) {
      mismatches.push({ name: s.name, cli: s, db: r });
    }
  }
  for (const [n, r] of Object.entries(rows)) {
    if (r && !cliRows.some((s) => s?.name === n)) skipped += 1;         // 只在那边名单里的
  }
  return { ran: true, mismatches, compared, skipped,
    warnings: typeof dbRaw.warnings === "string" && dbRaw.warnings ? dbRaw.warnings : null };
}
const hoursOf = (s) => (typeof s === "number" && Number.isFinite(s) ? (s / 3600).toFixed(1) : "—");

// 失败档人话名小表(S-1 修批 2026-12-07):门名 = 前端 HEALTH/DISCOVER_GATE_EXPLAINERS
// step 名(去括号),相位名 = 前端 zh-CN 词条 ops.phase.*;单一名单落本 JSON,
// 前端 opsReport.test.ts 读同一份文件钉「与对照表同一份名单」(roster 同律)。
const FAILURE_NAMES = j(new URL("./failure-names.json", import.meta.url).pathname)
  ?? { gates: {}, phases: {} };

// 报告行伪相位:发现轮没自动开工单时,discoverNotDone 合成的行键。它不是相位——
// 不进阶段记录,定义表里没有,只出现在报告可见的名单里。phase-roster.test.mjs 用它拼
// 「报告可见名单」去对拍 failure-names.json。
export const AUTO_EMIT_PSEUDO_PHASE = "AUTO_EMIT";

// 探测桶中文对照(spec §2「这轮查了什么」;桶名真源 = 01-probe-summary.json.buckets,
// 未列出的桶用原名直出=不编译名)。
const PROBE_BUCKET_CN = {
  fresh: "有更新",
  no_lm: "不带更新时间(判不了新旧)",
  token_required: "要密钥",
  frozen: "长期没更新",
  unreachable: "打不开",
};
const PROBE_BUCKET_ORDER = ["fresh", "no_lm", "token_required", "frozen", "unreachable"];

// 抑制信号的自动处置人话(#961 修批第 3 条,2026-12-07 所有者对稿:每条 = 主机名
// 的 文件名 + 现象(人话)+ (最后更新日期)→ 已挂在工单;页面侧 ticket id 显后
// 8 位)。bucket/error_family 人话映射表(闭集,缺省 = 原码直出/进括号):
// frozen 走「N 天没更新」,age_days 缺席回落桶名「长期没更新」;last_modified
// (HTTP 日期)格式化成 YYYY-MM-DD,解析不出不写(宁少算)。
const ERROR_FAMILY_CN = { http_503: "503" };
const errorFamilyHuman = (fam) => {
  if (fam == null) return null;
  if (ERROR_FAMILY_CN[fam]) return ERROR_FAMILY_CN[fam];
  const m = /^http_(\d{3})$/.exec(fam);
  return m ? m[1] : fam;
};
const HTTP_MONTH = { Jan: "01", Feb: "02", Mar: "03", Apr: "04", May: "05", Jun: "06", Jul: "07", Aug: "08", Sep: "09", Oct: "10", Nov: "11", Dec: "12" };
const lastModifiedDay = (s) => {
  const m = s == null ? null : /(\d{1,2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4})/.exec(s);
  return m ? `${m[3]}-${HTTP_MONTH[m[2]]}-${String(Number(m[1])).padStart(2, "0")}` : null;
};
const hostOf = (url) => { try { return new URL(url).host; } catch { return null; } };
const fileOf = (url) => { try { return new URL(url).pathname.split("/").filter(Boolean).pop() ?? null; } catch { return null; } };
const suppressedPhenomenon = (s) => {
  const parts = [];
  if (s.bucket === "frozen") {
    parts.push(s.age_days != null ? `${s.age_days} 天没更新` : PROBE_BUCKET_CN.frozen);
  } else if (s.bucket === "unreachable") {
    const fam = errorFamilyHuman(s.error_family);
    parts.push(fam != null ? `${PROBE_BUCKET_CN.unreachable}(${fam})` : PROBE_BUCKET_CN.unreachable);
  } else if (s.bucket != null && PROBE_BUCKET_CN[s.bucket]) {
    parts.push(PROBE_BUCKET_CN[s.bucket]);
  } else if (s.bucket) {
    parts.push(s.bucket); // 未列桶名直出=不编译名(探针分布同律)
  }
  const day = lastModifiedDay(s.last_modified);
  if (day) parts.push(`(最后 ${day})`);
  return parts.join("") || "—";
};

// 「没做的检查」:相位 skipped/degraded → 从哪个工件取原因(表里没有,或工件没有 reason = 写「原因工件缺席」,不造)。
// 该有哪些键由 agent-v2/tests/phase-roster.test.mjs 对拍定义表的 fail.degrade:可降级的相位 − RETRO + SYNTH。
//  RETRO 不在:降级时 retro 文件根本没写,原因串只进 gates.json(appendGateBypass)。
//  SYNTH 在:摘要超行的标记件,不是失败后的降级(定义表的 fail.degrade 不管这件事)。
//  ANCHOR_SWEEP:降级时工件写的是失败信封 {ok:false, code, reason}(steps.mjs),reason 从信封取。
//  工件名一律走 artifacts.mjs 名表,不手抄磁盘名。
const STAGE_NOT_DONE_SOURCE = {
  SAME_START_AUDIT: A.SAME_START_AUDIT, DISPATCH: A.DISPATCH_BUNDLES,
  ANCHOR_SWEEP: A.ANCHOR_SWEEP, SYNTH: SYNTH_TRIM,
};

// 「没做的检查」原因人话对照(#961 评审 P2-6,spec §2 示范句):映射不出的
// 原样直出(不编译码);人话句进正文,原始原因串经「(原因原文:…)」尾注保留
// (证据不灭失;页面侧把尾注挪进 title)。
const NOT_DONE_HUMAN = {
  // #1127:审计开关未设=轮报「没做的检查」出明确 warning 行,点名开关(此前只在
  // degraded 态下含糊说「没开」)。#1333(2026-12-19 裁 A1):方向改按 12-02 #479
  // 裁决——生产不开定时审计,盘点在开发机月轮腿按月跑(#755),话术照此。
  SAME_START_AUDIT: (reason) => (reason != null && /缺省关|disabled|未开|未设/i.test(reason)
    ? "同起点审计未开:IP_RADAR_SAME_START_AUDIT 未设;同起点盘点在开发机月轮腿按月跑,#1333"
    : null),
  // #961 复审 P1-1(第三轮修批):DISPATCH 分状态出话——skipped=真没有要深查的
  // 判断才写「跳过不影响」;degraded(#166 截尾,steps.mjs 上限 3/预算超)=有判断
  // 没深查,数字全取 04-dispatch-bundles.json 工件(bundles=安排了的,truncated=
  // 没深查的),不写「不影响本轮结论」的假话;其余(工件缺席等)回落 null →
  // healthNotDone 回落 reason 原文(删旧死代码兜底)。
  DISPATCH: (reason, r, dir) => {
    if (r.status === "skipped") return "没有需要深入查的判断,这轮跳过。不影响本轮结论。";
    const d = dir == null ? null : j(path.join(dir, A.DISPATCH_BUNDLES));
    if (r.status === "degraded" && d?.degraded) {
      const kept = (d.bundles ?? []).length, cut = (d.truncated ?? []).length;
      return `有 ${kept + cut} 条判断需要深入查,按预算/上限只安排了 ${kept} 条,${cut} 条这轮没深查`;
    }
    return null;
  },
  // 卡 8 R1c:锚巡检降级 = 工件是失败信封 {ok:false, code, reason}(steps.mjs),reason 从信封取。
  // 人话进正文,信封里的 reason 进「(原因原文:…)」尾注(#961 规矩)。
  ANCHOR_SWEEP: (reason, r) => (r?.status === "degraded" && reason != null
    ? "锚巡检这轮没跑成(巡检命令失败):没有锚巡检读数,门按旁路记,巡检的出口也没触发。"
    : null),
};
// 自动开工单出口 reason 码人话(#961 评审 P2-6;码面 = enqueue-issues.mjs skip 原因集)。
const AUTO_EMIT_REASON_CN = (reason) => {
  if (reason == null) return null;
  if (/^no_auto_emit\b/.test(reason)) return "出口改成候选清单件,等你在候选里点头后才开票";
  if (/^no_token\b|^token/.test(reason)) return "没配开工单的令牌";
  return null;
};
// 工单动作 outcome 人话(#961 评审 P1-2;码面 = steps.mjs ITEMIZE rows[].outcome 集合)。
const OUTCOME_CN = { created: "开新工单", reopened: "复开工单", deduped: "并入已有工单" };
// 发现轮「怎么找的」通道键人话(#961 评审 P2-7a;键面 = d1-scan.json channels 闭集)。
const CHANNEL_CN = { registry: "已登记的源", needs: "需求台账", web: "网上搜索" };

// 排队/记下候选的一句话说明:取 d2-shortlist notes 首句(; 前),过长截 60 字。
// #961 评审 P2-7e:首句去尾部「。」(后面接「独有比例…」不出现「。。」);
// 截断不加「…」(截断处不是原文,加点=造形)。
const shortNotes = (notes) => {
  const s = String(notes ?? "").split(";")[0].trim().replace(/。+$/, "");
  return s.length > 60 ? s.slice(0, 60) : s;
};
const pct = (x) => (typeof x === "number" && Number.isFinite(x) ? `${Math.round(x * 100)}%` : null);
// 人话金额:单轮 4 位小数(spec §2 示范 ¥0.0017)、月累计 3 位(¥0.037);精确值仍在概览表(cny8)。
const cnyHuman = (x, dp) => (typeof x === "number" && Number.isFinite(x) ? `¥${x.toFixed(dp)}` : null);

// 轮 id → 报告件名(#741 包名统一轮号:2026-11-22-0500-discover →
// 2026-11-22-0500-discover.md,轮 id 原样即件名;回放 -rN 后缀自然保留)。
// 旧名 <date>-<type>-<HHMM>.md 读取面零改动,前端 pkgMatchesRow 双认。
// 形状不合掷错(宁响不猜:名字是 pkgMatchesRow 关联面,猜一个=失联)。
export function reportNameOf(roundId) {
  const m = ROUND_ID_RE.exec(String(roundId));
  if (!m) throw Object.assign(new Error(`round_id 形状须 YYYY-MM-DD-HHMM-(health|discover):${roundId}`), { code: "bad_round" });
  return `${roundId}.md`;
}

// ── 分型读数(现读轮目录工件;缺席条目跳过=宁少算,缺席≠零 ──
// 导出(#528 返工评审建议 3 同批):不为测试走完整 writeRoundReport 装配;#559 票 C:随旧引擎退役后
// discoverReadings 渲染面单元钉已补(round-report.test.mjs,#772);writeRoundReport 装配面由 health-e2e 轮次对拍守。
export function discoverReadings(dir) {
  const out = [];
  const d1 = j(path.join(dir, "d1-scan.json"));
  if (d1) {
    const ch = d1.channels ?? {};
    // #528 返工(评审建议 3)+ #584:渠道缺文件/缺目录留痕显形——人看报告不再只见 =0 与真零不可分
    // (needs 缺 NEEDS.md;registry 缺 backend/ipdb/_sources 目录,即已接源注册表整面缺席)
    const MISSING_LABEL = { needs: "缺 NEEDS.md", registry: "缺 backend/ipdb/_sources" };
    const cell = (k) => (ch[k]?.status === "missing" && MISSING_LABEL[k]
      ? `${k}=${ch[k]?.n ?? 0}(${MISSING_LABEL[k]})`
      : `${k}=${ch[k]?.n ?? 0}`);
    const parts = ["registry", "needs", "web"].filter((k) => ch[k]).map(cell);
    out.push(`- 候选宇宙:${(d1.candidates ?? []).length}${parts.length ? `(${parts.join(" ")})` : ""} — d1-scan.json`);
  }
  const d2 = j(path.join(dir, "d2-shortlist.json"));
  if (d2) out.push(`- 入围:${(d2.candidates ?? []).length}${d2.degraded ? `(降级:${d2.degraded})` : ""} — d2-shortlist.json`);
  const d3 = j(path.join(dir, "d3-measure.json"));
  if (d3) out.push(`- 测量:${d3.n ?? (d3.results ?? []).length}${typeof d3.hold_n === "number" ? `(hold=${d3.hold_n})` : ""} — d3-measure.json`);
  // 通道计数真源=09-budget.json readings.discover_channels(CLOSE 步先于报告落盘;
  // d3 自身只有逐候选结果,无聚合面)
  const channels = j(path.join(dir, "09-budget.json"))?.readings?.discover_channels?.channels;
  if (channels) {
    const cells = Object.entries(channels).map(([t, c]) => `${t} calls=${c.calls} ok=${c.ok} failed=${c.failed}${c.blocked ? ` blocked=${c.blocked}` : ""}`);
    if (cells.length) out.push(`- 通道:${cells.join(";")} — 09-budget.json readings.discover_channels`);
  }
  const d4 = j(path.join(dir, "d4-enqueue.json"));
  if (d4) out.push(`- 入队:enqueued=${d4.n_enqueued ?? (d4.enqueued ?? []).length} skipped=${d4.n_skipped ?? (d4.skipped ?? []).length} flagged=${d4.n_flagged ?? (d4.flagged ?? []).length} — d4-enqueue.json`);
  const ei = j(path.join(dir, "enqueue-issues.json")); // v2 issue 出口工件(#384;v1 轮缺席=跳过)
  if (ei) {
    out.push(`- issue 出口:status=${ei.status ?? "?"}${ei.reason ? `(${ei.reason})` : ""} issues_opened=${ei.issues_opened ?? 0} issues_failed=${ei.issues_failed ?? 0} — enqueue-issues.json`);
    for (const it of ei.issues ?? []) out.push(`  - ${it.status ?? "?"}:${it.candidate ?? it.title ?? "?"}${it.issue_url ? ` → ${it.issue_url}` : ""}${it.status === "failed" ? `(code=${it.code ?? "?"})` : ""}`);
  }
  return out;
}

function healthReadings(dir, opsRoot) {
  const out = [];
  const surv = j(path.join(dir, "02-verify-survivors.json"));
  if (surv) out.push(`- 幸存信号:${(surv.survivors ?? []).length} — 02-verify-survivors.json`);
  const sup = j(path.join(dir, "02-verify-suppressed.json"));
  if (sup) out.push(`- 抑制信号:${(sup.suppressed ?? []).length}(留痕降权,证据不灭失) — 02-verify-suppressed.json`);
  const h3 = j(path.join(dir, "03-triage-hypotheses.json"));
  if (h3) out.push(`- 假设:${(h3.hypotheses ?? []).length} — 03-triage-hypotheses.json`);
  if (h3?.canned === "empty_round") out.push("- 空轮短路:幸存信号 0 条,TRIAGE/SYNTH canned 直落,零模型调用(#1631) — 03-triage-hypotheses.json");
  const exits = j(path.join(dir, "08-anchor-sweep-exits.json"));
  if (exits) {
    out.push(`- 锚巡检 finding:${exits.findings_n ?? 0}(triggered=${String(exits.triggered)}${exits.reason ? `;${exits.reason}` : ""}) — 08-anchor-sweep-exits.json`);
    const gh = exits.gh_issue, wh = exits.webhook;
    if (gh || wh) out.push(`- 出口:gh_issue=${gh?.status ?? "—"}${gh?.issue_url ? ` ${gh.issue_url}` : ""}${exits.dedupe?.status ? `;dedupe=${exits.dedupe.status}${exits.dedupe.truncated ? "(truncated)" : ""}` : ""};webhook=${wh?.status ?? "—"} — 08-anchor-sweep-exits.json`);
  }
  // #1564:引擎侧失败面(后端写进 ops 根的派生件,账一变下一轮扫描重写)。
  // 缺席不写该行(与现有读数行同一规矩:缺席不写,不编数字)。
  const fsum = opsRoot ? j(path.join(String(opsRoot), "failure-summary.json")) : null;
  if (fsum) {
    const nSrc = fsum.failure_source_count_7d ?? 0;
    const rows = fsum.recent_failures ?? [];
    const nEv = rows.reduce((a, r) => a + (r.count_7d ?? 0), 0);
    if (nSrc > 0 && rows.length) {
      const top = rows[0];
      out.push(`- 引擎侧近 7 天刷新失败:${nSrc} 源 / ${nEv} 次,最多 ${top.source}(${top.category},${top.count_7d} 次) — failure-summary.json`);
    } else {
      out.push("- 引擎侧近 7 天刷新失败:0 源 — failure-summary.json");
    }
  }
  return out;
}

// ── 结论三档推导(spec §1.1;数据源同 #420 conclusionOf,全部读盘上工件,
// 缺席工件不写该分句=宁少算)。取代 #420 单句版(旧形「有信号待看:…」):
// 要你裁 > 看一眼 > 不用管。导出 = 测试接缝(discoverReadings 同判例)。
export function conclusion3Tier({ type, dir, stages }) {
  const gates = j(path.join(dir, "gates.json"));
  // #1573 评审 P1-1:同一道门重试后常一败一过(#1563 超行重试、TRIAGE 通用重试同面),
  // 按门名取最后一条记录判(后面过了就算过);旧全量 filter 会把重试成功轮误判失败档
  // (共有面行为变化:TRIAGE 重试成功轮的标题同步修正,PR 正文已声明)。
  const lastByGate = new Map();
  for (const r of gates?.records ?? []) lastByGate.set(r.name, r);
  const failedGates = [...lastByGate.values()].filter((r) => !r.pass).map((r) => r.name);
  // #961 评审 P2-1:cancelled 同入相位异常口径(spec §1.1 失败档含「取消」)。
  const badStages = (stages ?? []).filter((r) => r.status === "failed" || r.status === "crashed" || r.status === "cancelled").map((r) => r.name);
  if (failedGates.length || badStages.length) {
    const parts = [];
    // 失败档 why 人话化(S-1 修批 2026-12-07:门/相位出人话名,不再出海 G_x/大写相位)
    if (failedGates.length) parts.push(`有 ${failedGates.length} 道门没过(${failedGates.map((g) => FAILURE_NAMES.gates[g] ?? g).join("、")})`);
    if (badStages.length) parts.push(`有一段没跑完(${badStages.map((st) => FAILURE_NAMES.phases[st] ?? st).join("、")})`);
    return { tier: TIER_FAILED, why: `${parts.join(";")}。` };
  }
  if (type === "health") {
    const surv = j(path.join(dir, "02-verify-survivors.json"));
    const h3 = j(path.join(dir, "03-triage-hypotheses.json"));
    const anchor = j(path.join(dir, "08-anchor-sweep.json"));
    // #961 评审 P2-1:判定面工件缺席 → 判不了(失败档),不出「没有信号」
    // (哲学②无证据即无话;缺席≠零)。
    const CONCLUSION_SOURCES = {
      "02-verify-survivors.json": surv,
      "02-verify-suppressed.json": j(path.join(dir, "02-verify-suppressed.json")),
      "03-triage-hypotheses.json": h3,
      "08-anchor-sweep.json": anchor,
    };
    const missing = Object.keys(CONCLUSION_SOURCES).filter((k) => CONCLUSION_SOURCES[k] == null);
    if (missing.length) return { tier: TIER_FAILED, why: `关键记录文件缺席(${missing.join("、")}),这轮判不了。` };
    const nSurv = (surv.survivors ?? []).length;
    const nHyp = h3 ? (h3.hypotheses ?? []).length : 0;
    const nFail = anchor?.n_fail ?? 0;
    if (nSurv > 0 || nHyp > 0 || nFail > 0) {
      const parts = [];
      if (nSurv > 0) parts.push(`幸存信号 ${nSurv} 条`);
      if (nHyp > 0) parts.push(`假设 ${nHyp} 个`);
      if (nFail > 0) parts.push(`锚巡检 ${nFail} 个不一致`);
      return { tier: TIER_LOOK, why: `有新事等你过目:${parts.join("、")}。` };
    }
    const rows = CONCLUSION_SOURCES["02-verify-suppressed.json"].suppressed ?? [];
    // #1897 回修(P2-5):API key 功能被关(#1892 事故面)在手上就是新事,结论档
    // 至少降「看一眼」,不随空信号面落「不用管」。
    // #2000:哈希留档状态(落后/中断/进行过久)同判:任一要人看的源在,结论档
    // 至少「看一眼」;在途/宽限/纪元异常不算红(纪元异常 R1 已裁,#1999:只计数不升档);读不了(ok:false)不改结论档,
    // 只在「这轮查了什么」多一行。两个判定面共用一句(parts 拼接;只有 API key
    // 一个面时句子与改前逐字相同)。
    const akDisabled = j(path.join(dir, "01-probe-summary.json"))?.api_keys?.disabled === true;
    const allInFlight = rows.length > 0 && rows.every((s) => (s.in_flight_items ?? []).length > 0);
    const lagAlerts = retentionAlerts(dir).length;
    // #2101:两处留档读数不一致(db_status 块在场且核对到)同判:结论档至少「看一眼」;
    // 退出码不变(报告内容进不了终态,health-e2e #408 钉的是这个)。
    const xc = retentionCrosscheck(dir);
    const xcBad = xc.ran && !xc.unavailable && xc.mismatches.length > 0;
    if (akDisabled || lagAlerts > 0 || xcBad) {
      const parts = [];
      if (akDisabled) parts.push("API key 功能被关(鉴权探针 503)");
      // 措辞约定(check_source_counts.py 通扫层):「N 个源」会被当源总数比对,
      // 这里数的是要人看的留档源个数,写「…的源有 N 个」绕开该字面量形状(#2043)。
      if (lagAlerts > 0) parts.push(`哈希留档落后 / 中断 / 进行过久的源有 ${lagAlerts} 个`);
      if (xcBad) parts.push(`两处留档读数不一致的源有 ${xc.mismatches.length} 个`);
      return { tier: TIER_LOOK, why: `${parts.join(";")},详见「要你看的事」。` };
    }
    const tail = rows.length > 0
      ? `这轮没有需要你看的新事;${rows.length} 条信号都是老问题,${allInFlight ? "已挂在处理中的工单里" : "已按规则降权留痕"}`
      : "这轮没有信号";
    return { tier: TIER_IGNORE, why: `${tail}。` };
  }
  // discover(spec §3 所有者裁:有排队候选 = 要你裁,一个都没有 = 不用管)
  const d4 = j(path.join(dir, "d4-enqueue.json"));
  // #961 评审 P2-1:入队判定面工件缺席 → 判不了,不出「不用管」。
  if (d4 == null) return { tier: TIER_FAILED, why: "关键记录文件缺席(d4-enqueue.json),这轮判不了。" };
  const nEnq = (d4.enqueued ?? []).length;
  const nFlag = (d4.flagged ?? []).length;
  if (nEnq > 0) {
    const ei = j(path.join(dir, "enqueue-issues.json"));
    // #961 评审 P1-4:issues_opened 只数 created;#958 起 exists/exists_closed 行
    // 同入 issues[](候选已有工单/已被裁过),判定看 status 集不是 opened 计数。
    // #961 复审 P1-2(第三轮修批,主会话裁):exists_closed = 所有者裁过并关掉
    // 的票,没有事在等他——结论档降「不用管」,不再写「已开成工单等你处理」。
    // #1527 评审 P1-1:rejected_roster(#1478 名册命中)= 所有者已拒过,#1478 前这些候选
    // 经 #958 记 exists_closed 是「不用管」——名册拦下后不能反过来升「要你裁」。
    const eiIssues = ei?.issues ?? [];
    const nRej = eiIssues.filter((it) => it?.status === "rejected_roster").length;
    const sts = new Set(eiIssues.map((it) => it.status));
    if (sts.has("created") || sts.has("exists")) {
      // #1527 评审 P2-6:混合轮计数用 created 行数,不用 nEnq - nRej——nEnq 只数
      // enqueued,名册命中行也可能来自 flagged,相减会多扣或少报;created 行数直接准。
      const nNew = eiIssues.filter((it) => it?.status === "created").length;
      return { tier: TIER_RULING, why: `这轮找到 ${nNew} 个值得加的数据源,已开成工单等你处理${nFlag > 0 ? `;另有 ${nFlag} 个先记下不加` : ""}。` };
    }
    if (sts.has("exists_closed")) {
      return { tier: TIER_IGNORE, why: `这轮找到的 ${nEnq} 个候选都是你以前裁过并关掉票的,没有新事。` };
    }
    // #1527 评审 P2-2:「不用管」只许全行都是名册命中——混着 failed(开票失败,
    // 事情没落地)的轮不能说「都是你以前拒过的」。
    if (sts.has("rejected_roster") && nRej === eiIssues.length) {
      return { tier: TIER_IGNORE, why: `这轮找到的 ${nRej} 个候选都是你以前拒过的,没有新事。` };
    }
    return { tier: TIER_RULING, why: `这轮找到 ${nEnq} 个值得加的数据源,已写进候选清单等你点头${nFlag > 0 ? `;另有 ${nFlag} 个先记下不加` : ""}。` };
  }
  return { tier: TIER_IGNORE, why: `这轮没有值得加的数据源${nFlag > 0 ? `;${nFlag} 个候选先记下不加` : ""}。` };
}

// 「要你看的事」(健康;有才写=spec §1.2)。#961 评审 P1-2:四种行按真实工件
// 字段出人话——幸存 = host 的 file + 现象(自动处理同套);假设 = 模型 one_line;
// 锚 = ip(期望 expect:reason)+ 出口状态(08-anchor-sweep-exits.json);工单 =
// source:one_line → outcome 人话 + item_id(字段真源 steps.mjs rows[])。
function healthToLookAt(dir) {
  const lines = [];
  const surv = j(path.join(dir, "02-verify-survivors.json"));
  for (const s of surv?.survivors ?? []) {
    const host = hostOf(s.url) ?? s.signal_id ?? s.source ?? "?";
    const file = fileOf(s.url) ?? s.source ?? "?";
    lines.push(`- 幸存:${host} 的 ${file} ${suppressedPhenomenon(s)} — 02-verify-survivors.json`);
  }
  const h3 = j(path.join(dir, "03-triage-hypotheses.json"));
  for (const h of h3?.hypotheses ?? []) lines.push(`- 假设:${h.one_line ?? h.summary ?? h.hid ?? "?"} — 03-triage-hypotheses.json`);
  const anchor = j(path.join(dir, "08-anchor-sweep.json"));
  const exits = j(path.join(dir, "08-anchor-sweep-exits.json"));
  for (const f of anchor?.failures ?? []) {
    // #961 评审 P2-7d:出口状态读出口件(不推断);缺席工件不写(宁少算)。
    // #1522 回修 P3-2 + #1547 CI 实红:skip 覆写只在 triggered=true(查重命中)时生效,
    // 全绿轮 triggered=false 照写未触发,不冒充「已有同标题票」(review-1543-r2 P1)。
    const exitTxt = exits == null ? "" : exits.triggered && exits.gh_issue?.status === "skip" ? ";出口已触发但已有同标题票,未重复外发" : `;出口${exits.triggered ? "已触发" : "未触发"}`;
    lines.push(`- 锚巡检不一致:${f.ip ?? "?"}(期望 ${f.expect ?? "?"}:${f.reason ?? "?"})${exitTxt} — 08-anchor-sweep.json`);
  }
  // #2000:哈希留档状态要人看的源逐条一行(三种状态三种写法;archived_epoch null
  // 写 —,round_at 缺写 ?;顺序照命令行给的,后端按源名排好。在途/宽限不进)。
  for (const s of retentionAlerts(dir)) {
    if (s?.state === "behind")
      lines.push(`- 哈希留档落后:${s.name}(键库纪元 ${s.keys_epoch ?? "—"},留档纪元 ${s.archived_epoch ?? "—"},已落后 ${hoursOf(s.lag_age_s)} 小时) — 01-probe-summary.json`);
    else if (s?.state === "interrupted")
      lines.push(`- 哈希留档归档中断:${s.name}(上一轮始于 ${s.round_at ?? "?"},归档进程已不在) — 01-probe-summary.json`);
    else if (s?.state === "long_running")
      lines.push(`- 哈希留档归档进行过久:${s.name}(这一轮已进行 ${hoursOf(s.round_age_s)} 小时) — 01-probe-summary.json`);
  }
  // #2101:两处留档读数不一致的源逐条一行 + 告警句原话一行(句子为空时不写);
  // 放在留档三态行之后,两边原话都带上。
  const xc = retentionCrosscheck(dir);
  if (xc.ran && !xc.unavailable) {
    for (const m of xc.mismatches) {
      lines.push(`- 两处读数不一致：${m.name}(命令行 status 说${xcCn(XC_CLI_CN, m.cli.state)},键库纪元 ${m.cli.keys_epoch ?? "—"},留档纪元 ${m.cli.archived_epoch ?? "None"};/api/db-status 那边说${xcCn(XC_DB_CN, m.db.state)},键库纪元 ${m.db.keys_epoch ?? "—"},留档纪元 ${m.db.archived_epoch ?? "None"}) — 01-probe-summary.json`);
    }
    if (xc.warnings) lines.push(`- /api/db-status 的告警句原话:${xc.warnings} — 01-probe-summary.json`);
  }
  const man = j(path.join(dir, "06-itemize-manifest.json"));
  for (const r of man?.rows ?? []) {
    const outcome = OUTCOME_CN[r.outcome] ?? r.outcome ?? "?";
    // S-5:one_line 用 ||(steps.mjs 兜底是空串,?? 接不住 → 出「source: → 开新工单」)
    lines.push(`- 工单动作:${r.source ?? "?"}:${r.one_line || "?"} → ${outcome} ${r.item_id ?? "?"} — 06-itemize-manifest.json`);
  }
  // #1892:API key 功能被关(鉴权探针 503 = 2026-12-23 事故形态)要人当场看,进首段清单。
  // #1897 回修(P2-4 + P0-1):探针换 /api/lookup/1.1.1.1 + junk key(/api/keys 不是路由);
  // JWT 密钥句按手上的 jwt_p1 实况写,不再固定写「很可能没进容器」。
  const ak = j(path.join(dir, "01-probe-summary.json"))?.api_keys;
  if (ak?.disabled) {
    const jc = ak.jwt_p1?.read_error ? "JWT 密钥计数读不了" : `容器 JWT 密钥计数 ${ak.jwt_p1?.count ?? "—"}`;
    lines.push(`- API key 功能被关:/api/lookup 鉴权探针回 503(${jc};部署 override 丢失事故面)。 — 01-probe-summary.json`);
  }
  return lines;
}

// 「自动处理了什么」(健康;压下的老问题逐条,#961 修批第 3 条:主机名 的 文件名
// + 现象人话 + 最后更新日期 → 已挂在工单;报告文件里工单 id 写完整,页面显后 8 位)。
function healthAutoHandled(dir) {
  const sup = j(path.join(dir, "02-verify-suppressed.json"));
  const out = [];
  for (const s of sup?.suppressed ?? []) {
    const dest = (s.in_flight_items ?? []).length
      ? `已挂在工单 ${s.in_flight_items.join("、")}`
      : `按规则 ${s.rule_id ?? "?"} 降权留痕`;
    const host = hostOf(s.url) ?? s.signal_id ?? s.source ?? "?";
    const file = fileOf(s.url) ?? s.source ?? "?";
    out.push(`- ${host} 的 ${file} ${suppressedPhenomenon(s)} → ${dest} — 02-verify-suppressed.json`);
  }
  return out;
}

// 「这轮查了什么」(健康;探测分布 + 锚巡检,spec §2)。
function healthWhatChecked(dir) {
  const p = j(path.join(dir, "01-probe-summary.json"));
  const lines = [];
  if (p) {
    const b = p.buckets ?? {};
    const cells = PROBE_BUCKET_ORDER.filter((k) => (b[k] ?? 0) > 0).map((k) => `${b[k]} 个${PROBE_BUCKET_CN[k]}`);
    for (const k of Object.keys(b)) {
      if (!(k in PROBE_BUCKET_CN) && (b[k] ?? 0) > 0) cells.push(`${b[k]} 个${k}`); // 未列桶名直出=不编译名
    }
    if (cells.length) lines.push(`- ${p.urls_n ?? p.attempted_n ?? "—"} 个订阅地址:${cells.join(",")}。 — 01-probe-summary.json`);
    const rl = p.retention_lag;
    if (rl?.read_error) {
      // #1198 C:读不了(权限等)与「没有登记」在报告里分开显示——
      // read_error 只进 01-probe-summary.json 时轮报告两种态长得一样。
      lines.push("- 哈希留档登记读不了(权限等),这轮没有读到登记内容。 — 01-probe-summary.json");
    } else if (rl?.over_24h?.length) { // #1046 H5:留档落后写一行;空=不加行(别刷屏)
      // #1193 终审 P2:「最老登记」的取值在 steps.mjs 改为 since(首败)的
      // 最小值(旧格式项退回 at)——标签不用改,量的是「落后了多久」。
      const old = rl.oldest_at ? `(最老登记 ${rl.oldest_at})` : "";
      // #1141 措辞:判法已改「连着失败或首败超 24 小时」(键名 over_24h 不动,工单裁决 3)
      // #2128:这一行读的也是 _lag.json 的归档失败登记,开头跟 /api/db-status 的失败登记句
      // 同词;按纪元算的「哈希留档落后」行(上面)开头不变,两句挨着读才分得开。
      lines.push(`- 哈希留档上次归档失败(连着失败或超过 24 小时):${rl.over_24h.join("、")}${old}。 — 01-probe-summary.json`);
    }
    // #2000:哈希留档状态(retention_status)一行;读不了只多一行,不改结论档。
    // 工件里没有 retention_status 键(旧工件,或那轮没设数据目录)→ 不加行。
    const rs = p.retention_status;
    if (rs?.ran && rs.ok === false) {
      lines.push(`- 哈希留档状态读不了(${rs.reason ?? "原因不明"}),这轮没有读到留档状态。 — 01-probe-summary.json`);
    } else if (rs?.ran && rs.ok && rs.report?.unavailable) {
      lines.push(`- 哈希留档状态读不了(${rs.report.unavailable}),这轮没有读到留档状态。 — 01-probe-summary.json`);
    } else if (rs?.ran && rs.ok && Array.isArray(rs.report?.sources)) {
      const srcs = rs.report.sources;
      const c = {};
      for (const s of srcs) c[s?.state] = (c[s?.state] ?? 0) + 1;
      const cnt = (k) => c[k] ?? 0;
      // R1 已裁(#1999,所有者 2026-12-26 Q4):anomaly 是第五种可见状态,
      // 计数行恢复「纪元异常」桶(不算红,只计数);同步改
      // round-report.test.mjs / health-probe-chain.test.mjs 的计数行断言。
      // 同上:「读到 N 个源」会撞通扫层,写「读到源 N 个」(#2043)。
      lines.push(`- 哈希留档状态:命令行 status 读到源 ${srcs.length} 个(落后 ${cnt("behind")}、中断 ${cnt("interrupted")}、进行过久 ${cnt("long_running")}、归档在途 ${cnt("in_flight")}、宽限 ${cnt("grace")}、纪元异常 ${cnt("anomaly")}、键库定位不到 ${cnt("unknown")})。 — 01-probe-summary.json`);
      // #2043 回修 P2-1:命令行退 1 但没有要人看的源(条数核对未通过或 _lag.json 在)
      // 时,不能与退 0 一字不差地只写全零计数行;多一行写明退 1,只进「这轮查了什么」,
      // 不改结论档(无证据的原因写「原因不明」,不编)。
      if (rs.rc === 1 && retentionAlerts(dir).length === 0) {
        const why1 = rs.report.stats_match === false ? "条数核对未通过"
          : rs.report.lag_file ? "_lag.json 在(登记着上次归档失败)" : "原因不明";
        lines.push(`- 哈希留档状态:命令行退 1:${why1},没有要人看的源。 — 01-probe-summary.json`);
      }
      // #2101:两处留档读数核对结果(同一次命令里顺带读的 db_status 块);
      // 一致也写一行,证明核对真的跑了(R4 裁决)。词序用「源 N 个」绕通扫层(#2043)。
      const xc = retentionCrosscheck(dir);
      const skipTxt = xc.skipped > 0 ? `(另有 ${xc.skipped} 个没法比)` : "";
      if (xc.ran && xc.unavailable) {
        lines.push(`- /api/db-status 那条路的留档读数没读到(${xc.unavailable}),这轮没有核对两处读数。 — 01-probe-summary.json`);
      } else if (xc.ran && xc.mismatches.length > 0) {
        lines.push(`- 两处留档读数核对:逐源对过 ${xc.compared} 个${skipTxt},不一致的源有 ${xc.mismatches.length} 个,见「要你看的事」。 — 01-probe-summary.json`);
      } else if (xc.ran && xc.compared > 0) {
        lines.push(`- 两处留档读数一致：逐源对过 ${xc.compared} 个${skipTxt}。 — 01-probe-summary.json`);
      } else if (xc.ran) {
        lines.push(`- 两处留档读数核对:这轮没有能逐源对的(命令行读到源 ${srcs.length} 个)。 — 01-probe-summary.json`);
      }
    }
    // #1892:API key 功能探针行(缺席工件不写 = 宁少算;disabled 的详情在「要你看的事」)
    // #1897 回修(P0-1):探针已换 /api/lookup 鉴权面,措辞同步(401 = 鉴权门正常)
    const ak = p.api_keys;
    if (ak?.disabled) {
      const jc = ak.jwt_p1?.read_error ? "JWT 密钥计数读不了" : `容器 JWT 密钥计数 ${ak.jwt_p1?.count ?? "—"}`;
      lines.push(`- API key 功能被关:/api/lookup 鉴权探针回 503(${jc})。 — 01-probe-summary.json`);
    } else if (ak && !ak.reachable) {
      lines.push("- API key 探针没探到(站点不可达/超时),这轮不判关。 — 01-probe-summary.json");
    } else if (ak) {
      const jc = ak.jwt_p1?.read_error ? "JWT 密钥计数读不了" : `JWT 密钥计数 ${ak.jwt_p1?.count ?? "—"}`;
      lines.push(`- API key 探针:/api/lookup 鉴权探针回 ${ak.http_status ?? "—"}(401 = 鉴权门正常),${jc}。 — 01-probe-summary.json`);
    }
  }
  const a = j(path.join(dir, "08-anchor-sweep.json"));
  const exits = j(path.join(dir, "08-anchor-sweep-exits.json"));
  if (a && typeof a.n_total === "number") {
    // #961 评审 P2-7d:出口状态读出口件(triggered 字段),不推断;缺席不写该分句。
    // #1522 回修 P3-2:skip 命中时(triggered=true 但没外发)人读面补一句防误读;
    // skip 覆写只在 triggered=true 时生效——全绿轮(triggered=false,gh_issue skip=
    // findings=0)不是查重命中,不得写「已有同标题票」(review-1543-r2 P1,#1547 CI 实红)。
    const exitTxt = exits == null ? "" : exits.triggered ? (exits.gh_issue?.status === "skip" ? ",出口已触发但已有同标题票,未重复外发" : ",出口已触发") : ",没有触发出口";
    lines.push(a.n_fail > 0
      ? `- 锚巡检(${a.n_total} 个答案已知的地段):${a.n_fail} 个不一致,见「要你看的事」${exitTxt}。 — 08-anchor-sweep.json`
      : `- 锚巡检(${a.n_total} 个答案已知的地段):全部正常${exitTxt}。 — 08-anchor-sweep.json`);
  }
  return lines;
}

// 「没做的检查」(健康):相位 skipped/degraded 行 + 对应工件 reason(spec §2)。
// #961 评审 P2-6:原因人话进正文(NOT_DONE_HUMAN 对照,映射不出原样),原始
// reason 串进「(原因原文:…)」尾注(页面挪 title)。
function healthNotDone(dir, stages) {
  const recs = (stages ?? []).filter((r) => r.status === "skipped" || r.status === "degraded");
  const lines = recs.map((r) => {
    const src = STAGE_NOT_DONE_SOURCE[r.name];
    const reason = src ? oneLine(j(path.join(dir, src))?.reason) : null;
    const human = NOT_DONE_HUMAN[r.name]?.(reason, r, dir) ?? reason ?? null;
    // 空串 / 纯空白 reason 不拼尾注:前端摘尾注的正则至少要一个字符,空尾注「(原因原文:)」会留在正文里(review-2092 P3-1)。
    const rawTxt = human != null && reason != null && String(reason).trim() !== "" && human !== reason ? `(原因原文:${reason})` : "";
    return `- ${r.name}:${human ?? `状态 ${r.status}(原因工件缺席)`}${rawTxt}${src ? ` — ${src}` : ""}`;
  });
  // #961 修批第 5 条:「门全过,不影响本轮结论。」不再挂在本段(挪 ## 门 首行)。
  return lines;
}

// 「要你裁的事 / 先记下不加的」(发现;spec §3 所有者裁①–⑤)。
function discoverEnqueueSections(dir) {
  const d4 = j(path.join(dir, "d4-enqueue.json"));
  if (!d4) return { enqueued: [], flagged: [] };
  const d2 = j(path.join(dir, "d2-shortlist.json"));
  const d3 = j(path.join(dir, "d3-measure.json"));
  const candByName = new Map();
  for (const c of d2?.candidates ?? []) {
    if (c.candidate) candByName.set(c.candidate, c);
    candByName.set(c.name, c); // d4 用 id、展示用 name,两键都收
  }
  const exclByName = new Map((d3?.results ?? []).map((r) => [r.candidate, r.exclusivity_estimate]));
  const exclOf = (id) => exclByName.get(id) ?? candByName.get(id)?.exclusivity_estimate;
  const ei = j(path.join(dir, "enqueue-issues.json"));
  let first = true; // 「独有比例」首次出现带解释(spec §3 所有者裁③)
  const enqueued = (d4.enqueued ?? []).map((e) => {
    const id = e.candidate;
    const ex = pct(exclOf(id));
    const exTxt = ex != null
      ? `独有比例${first ? "(内容里现有源没有的部分)" : ""}估计 ${ex}`
      : "独有比例没估出来";
    first = false;
    const issue = (ei?.issues ?? []).find((it) => it.candidate === id);
    return `- ${e.name ?? id}:${shortNotes((candByName.get(id) ?? candByName.get(e.name))?.notes)}。${exTxt}${issue?.issue_url ? ` → 工单 ${issue.issue_url}` : ""} — d4-enqueue.json`;
  });
  const thr = pct(d4.gate_exclusivity) ?? "25%";
  const flagged = (d4.flagged ?? []).map((f) => {
    const ex = pct(f.exclusivity_estimate ?? exclOf(f.candidate));
    const why = (f.reasons ?? []).includes("exclusivity")
      ? (ex != null ? `独有比例只有 ${ex},不到 ${thr} 的线` : "这次没估出独有比例,先搁置")
      : ((f.reasons ?? []).join("、") || "—");
    return `- ${f.name ?? f.candidate}:${why} — d4-enqueue.json`;
  });
  return { enqueued, flagged };
}

// 「这轮怎么找的」(发现;搜索读数只在 failed>0 写,spec §3 所有者裁④)。
// #961 评审 P2-7a/b:通道键人话、零值不写;hold 改「拿不到数」。
// #961 复审 P2-A:缺件渠道(steps.mjs status:"missing" 形态,缺 NEEDS.md 等)
// 不按零值吞——读不到也显形(缺席≠零)。
// #961 复审 P2-B:搜索工具读数按 t 取人话名(web_read 失败不再标成搜索)。
const CHANNEL_MISSING_CN = { registry: "已登记的源读不到(缺 backend/ipdb/_sources)", needs: "需求台账读不到(缺 NEEDS.md)" };
const TOOL_CN = { web_search: "网上搜索", web_read: "打开网页", rss_parse: "读订阅源" };
function discoverHowFound(dir) {
  const d1 = j(path.join(dir, "d1-scan.json"));
  const d2 = j(path.join(dir, "d2-shortlist.json"));
  const d3 = j(path.join(dir, "d3-measure.json"));
  const lines = [];
  if (d1) {
    const ch = d1.channels ?? {};
    const cells = ["registry", "needs", "web"].filter((k) => ch[k] && ((ch[k].n ?? 0) > 0 || ch[k].status === "missing"))
      .map((k) => (ch[k].status === "missing"
        ? (CHANNEL_MISSING_CN[k] ?? `${CHANNEL_CN[k] ?? k} 读不到`)
        : `${CHANNEL_CN[k] ?? k} ${ch[k].n ?? 0}`));
    lines.push(`- 范围 ${(d1.candidates ?? []).length} 个候选${cells.length ? `(${cells.join(" + ")})` : ""} — d1-scan.json`);
  }
  if (d2) lines.push(`- 模型挑了 ${(d2.candidates ?? []).length} 个,每个附一句原话引用,程序核对过与原文一字不差 — d2-shortlist.json`);
  if (d3) {
    const res = d3.results ?? [];
    const ok = res.filter((r) => r.status === "measured").length;
    lines.push(`- 逐个实测 ${res.length} 个,${ok} 个能拿到${d3.hold_n ? `(${d3.hold_n} 个拿不到数)` : ""} — d3-measure.json`);
  }
  const channels = j(path.join(dir, "09-budget.json"))?.readings?.discover_channels?.channels;
  for (const [t, c] of Object.entries(channels ?? {})) {
    if ((c.failed ?? 0) > 0) lines.push(`- ${TOOL_CN[t] ?? t}:${c.calls ?? 0} 次,成 ${c.ok ?? 0} 败 ${c.failed} — 09-budget.json`);
  }
  return lines;
}

// 「没做的」(发现):自动开工单缺席/失败(spec §3)。#961 评审 P2-6:人话句
// 进正文,原始 reason 进「(原因原文:…)」尾注(页面挪 title);行键 AUTO_EMIT_PSEUDO_PHASE
// 与健康轮 SAME_START_AUDIT 同律(页面按 ops.phase.<行键> 词条出中文名,title 留原码)。
function discoverNotDone(dir) {
  const ei = j(path.join(dir, "enqueue-issues.json"));
  if (!ei) return [];
  if (ei.status === "skip" && ei.reason) {
    // #961 复审 P2-D(#958 之后形态):零候选安静轮(status:"skip"、reason
    // candidates=0/faux_zero_emit)不是「没做」——没东西可做,不写行
    // (spec §3:仅真缺口如没填 token 时写),机器串不回正文。
    if (/^candidates=0|^faux_zero_emit/.test(ei.reason)) return [];
    const human = AUTO_EMIT_REASON_CN(ei.reason) ?? ei.reason;
    const rawTxt = human !== ei.reason ? `(原因原文:${ei.reason})` : "";
    return [`- ${AUTO_EMIT_PSEUDO_PHASE}:这轮没做(${human})。${rawTxt} — enqueue-issues.json`];
  }
  if ((ei.issues_failed ?? 0) > 0) return [`- ${AUTO_EMIT_PSEUDO_PHASE}:开工单失败 ${ei.issues_failed} 张 — enqueue-issues.json`];
  return [];
}

// 「成本」一行(spec §1.5):耗时 + 单轮金额 + 本月累计/上限。
function costLine({ stages, usage, state }) {
  const dur = (stages ?? []).reduce((a, r) => a + (r.dur_ms ?? 0), 0);
  const parts = [];
  if (stages?.length) parts.push(`耗时 ${humanDur(dur)}`);
  const c = cnyHuman(usage?.cost, 4);
  if (c) parts.push(c);
  const m = state?.monthly_admission;
  if (m != null) parts.push(`本月已花 ${cnyHuman(m.spend, 3) ?? "—"}(上限 ¥${m.cap ?? "—"})`);
  return parts.length ? `${parts.join(";")}。` : null;
}

// 渲染 markdown(确定性:读盘上工件+信封,无时钟入文)。档案页改造第 1 步
// (spec = docs/reports/2026-12-07-day-batch/ops-archive-redesign/
// report-content-spec.md,所有者 2026-12-07 对稿定稿)新段序:
// 结论(三档)→ 要你看/要你裁的事 → 自动处理 → 这轮查了什么 → 没做的 →
// 成本 → 门 → 原始记录(概览/相位/分型读数/信封原样沉底,证据不灭失);
// 门表说明列 = gates.json reason 本轮实测(旧「全过显 —」退役)+ 读取列 =
// records[].inputs(页面门点开「读了哪些文件」的出处)。导出 = 测试接缝
// (discoverReadings 同判例)。相位表前两列形「| NAME | status |」冻结
// (v2/selftest 断言依赖,不变)。
export function renderRoundReport({ roundId, type, engine, ctx, stages, opsRoot }) {
  const st = ctx.state ?? {};
  const recs = stages ?? st.stages ?? [];
  const { tier, why } = conclusion3Tier({ type, dir: ctx.dir, stages: recs });
  // #741 标题带结论(首屏即「这轮要不要管」):三档词在标题里(列表行状态推桶
  // 读 headline 即得档位);正文首段完整结论。轮型中文对照 health=健康轮/
  // discover=发现轮;钟面取 round_id 前段(YYYY-MM-DD-HHMM)。
  const idm = ROUND_ID_RE.exec(String(roundId));
  const typeCn = type === "health" ? "健康轮" : type === "discover" ? "发现轮" : type;
  const clock = idm ? `${idm[1].slice(5)} ${idm[2].slice(0, 2)}:${idm[2].slice(2)}` : "";
  const L = [
    `# ${typeCn} ${clock} — ${tier}。${why}`, "",
    `**结论:${tier}。** ${why}`, "",
  ];
  if (type === "health") {
    const look = healthToLookAt(ctx.dir);
    if (look.length) L.push("## 要你看的事", "", ...look, "");
    const auto = healthAutoHandled(ctx.dir);
    // #961 评审 P2-7c:段头带条数(spec §2 示范「自动处理了什么(3 条…)」)。
    if (auto.length) L.push(`## 自动处理了什么(${auto.length} 条)`, "", ...auto, "");
    const checked = healthWhatChecked(ctx.dir);
    if (checked.length) L.push("## 这轮查了什么", "", ...checked, "");
    const notDone = healthNotDone(ctx.dir, recs);
    if (notDone.length) L.push("## 没做的检查", "", ...notDone, "");
  } else {
    const { enqueued, flagged } = discoverEnqueueSections(ctx.dir);
    // #961 评审 P2-7c:段头带条数(spec §3 示范「排进队列的 3 个」「先记下不加的 2 个」)。
    if (enqueued.length) L.push(`## 排进队列的 ${enqueued.length} 个`, "", ...enqueued, "");
    if (flagged.length) L.push(`## 先记下不加的 ${flagged.length} 个`, "", ...flagged, "");
    const how = discoverHowFound(ctx.dir);
    if (how.length) L.push("## 这轮怎么找的", "", ...how, "");
    const notDone = discoverNotDone(ctx.dir);
    if (notDone.length) L.push("## 没做的", "", ...notDone, "");
  }
  const cost = costLine({ stages: recs, usage: ctx.usage, state: st });
  if (cost) L.push("## 成本", "", `- ${cost}`, "");
  const gates = j(path.join(ctx.dir, "gates.json"));
  if (gates?.records?.length) {
    // 首行总评(#961 修批第 5 条:「门全过,不影响本轮结论。」从「没做的检查」
    // 挪来;有没过的写「N 道门里 M 道没过」)。
    const nFail = gates.records.filter((g) => !g.pass).length;
    L.push("## 门", "", nFail > 0 ? `${gates.records.length} 道门里 ${nFail} 道没过。` : "门全过,不影响本轮结论。", "",
      "| 门 | 相位 | 结果 | 这轮实测 | 读取 |", "|---|---|---|---|---|");
    for (const g of gates.records) {
      L.push(`| ${g.name} | ${g.stage} | ${g.pass ? "PASS" : "FAIL"} | ${g.reason ?? "—"} | ${(g.inputs ?? []).join("、") || "—"} |`);
    }
    L.push("");
  }
  // 机器细节(spec §1.6):概览/相位/分型读数/信封原样进「原始记录」,正文不放。
  L.push("## 原始记录", "");
  L.push("## 概览", "",
    "| 项 | 值 |", "|---|---|",
    `| 类型 | ${type}(引擎 ${engine} · 模型面 ${st.model_face ?? "—"}) |`,
    `| 开始 | ${st.started_at ?? "—"} |`,
    `| 用量 | ${usageHuman(ctx.usage)} |`,
  );
  if (st.monthly_admission != null) { // A2 准入读数(月帽投影;缺席轮不写=不造数字)
    const m = st.monthly_admission;
    // 帽=旋钮原值(整数字面 ¥30);已花/投影=浮点噪声金额,toFixed(8) 台账同口径。
    // #961 修批第 6 条:「帽」→「上限」。
    L.push(`| 月度准入 | ${m.month ?? "—"} 已花 ¥${cny8(m.spend)} / 上限 ¥${m.cap ?? "—"} / 投影 ¥${cny8(m.projected)} |`);
  }
  if (recs.length) {
    L.push("", "## 相位", "", "| 相位 | 状态 | 用时 |", "|---|---|---|");
    for (const r of recs) L.push(`| ${r.name} | ${r.status} | ${humanDur(r.dur_ms)} |`);
  }
  const readings = type === "discover" ? discoverReadings(ctx.dir) : healthReadings(ctx.dir, opsRoot);
  if (readings.length) L.push("", "## 分型读数", "", ...readings);
  if (ctx.envelope != null) L.push("", "## 信封", "", "```json", JSON.stringify(ctx.envelope, null, 2), "```", "");
  return L.join("\n");
}

// 渲染+落盘 <opsRoot>/packages/<name>.md(mkdir -p;幂等重写;原子写)。
// 写败掷 {code:"infra"}(调用面收口:旧引擎 finishClose→failStage 终态;v2 discover
// scriptPhase→finishFailed;v2 health runClose→既有 catch——三面同律 fail loud)。
export function writeRoundReport({ roundId, type, engine, ctx, stages, opsRoot }) {
  const name = reportNameOf(roundId); // 形状律先行(名字=关联面,宁响不猜)
  const text = renderRoundReport({ roundId, type, engine, ctx, stages, opsRoot: String(opsRoot) });
  let p;
  try {
    const dir = path.join(String(opsRoot), "packages");
    fs.mkdirSync(dir, { recursive: true });
    p = path.join(dir, name);
    writeFileAtomic(p, text); // #1341:tmp+fsync+rename 单源(原自有 tmp+rename 同形收编)
  } catch (e) {
    throw Object.assign(new Error(`轮报告件写败(packages/${name}):${e.message}`), { code: "infra" });
  }
  return p;
}
