#!/usr/bin/env node
// daily-digest.mjs — 每日 lark 日报(#368;2026-11-20 用户裁 Q4=每天 21:00 一份摘要,
// Q6=免正式观察期、日报即观察——连续 14 天全绿→旧管线退役 PR,2026-12-04 核)。
// 连续全绿的口径(票 #445 第 3 项,2026-11-24 用户裁定):中止的轮不算绿,和失败同样断签。
// 实况注记(#475 已收口):summarizeServerRound 读轮目录 state.json 终态 status——中止/failed
// 终态不算绿,缺状态文件且门全绿=ok:null 不猜绿也不猜红(健康/发现行以 ? 显形)。
// 零依赖(node 内建 + ssh 免密),汇总两面当日信号:
//   服务器面(ssh root@203.88.116.84 → docker exec ip-lookup-tool-ipradar-1):
//     /app/data/ops/rounds/ 当日健康轮+发现轮信封(gates.json 全 records pass=ok;
//     08-anchor-sweep-exits.json findings/triggered;发现轮 enqueue-issues.json 候选
//     开票读数 issues_opened/issues_failed——#384 出口改 GH issue,queue.md PROPOSE 行
//     停写后候选面唯一活口)、ledger.md 当日 cost 行与
//     budget_monthly 拒跑留痕行、/app/data/ops-shadow
//     零增轮断言(切流后影子 cron 已停,增轮=回退不彻底,SHADOW-RUNBOOK §已切流)。
//   本机面(主检出):dev/evolution/state.json(halted/stall)+当日轮 envelope.json、
//     dev/evolution/spend.json 对月帽(缺省 ¥200,env EVOLVE_SPEND_CAP_CNY 同键)、
//     docs/ops/rounds/*-add/ 当日 fleet 轮(state.json status+gates.json+monthly_admission)。
// 红项(标题 ⚠;票面:任一信封 !ok / findings>0 / halted / 拒启触帽):另计影子增轮、
//   服务器读取失败(失败可见优于静默空面——无证据≠清白)。
// 窗口口径:滚动 24h(跑时 now-24h < 轮起 ≤ now)。轮 id 钟面:服务器=UTC
//   (宿主 04/12/20 本地=容器 03/11/19 UTC);本机演化/fleet=CST(+08:00)。21:00 CST 跑
//   时 24h 窗恰好覆盖本 CST 日全部自动轮:健康 03xx/11xx UTC(11/19 时 CST)、发现轮
//   前日 22:00 UTC(06:00 CST)、本机当日轮。台账行无钟面只有日期列,按窗跨到的
//   两个 UTC 日期取(粒度差 ≤24h,日报观察面可容;对账面仍以台账细胞为准,ENVELOPE.md)。
//   终局补报带(#368 评审 P1-3):扫描放宽 48h——21:00 前起跑、窗后收口的轮,其终局
//   按轮 id 钟面任何常规 24h 窗都读不到(窗按起跑钟面过滤);旧带(24h<龄≤48h)轮仅当
//   ok:false(红)或无信封(注记行;在跑/未收口不猜红)时补报终局,ok:true 静默(绿不入补报)。
// 落盘:dev/ops-digest/<YYYY-MM-DD>.md(不 commit,放置规范 dev/ 律;证据永不灭失)。
//   三面(#383 大白话化):落盘版=技术面全量(push 摘要+全量红项附录,字节不变——证据面
//   不漂移);lark 推送版=renderDigestPush 大白话(≤30 行,单行可变长;红项带「发生了什么+
//   下一步怎么办」两件套,处置方向来自 RED_ADVICE 对照表,不含具体命令)。
// 推送:--push 时 apprise --title --body(execFile 参数数组直传,无 shell 免转义;
//   装机目标 apprise v2.2.0 无 --body-file 旗标,2026-11-20 实测订正)读 env IP_RADAR_ALERT_URLS
//   (逗号/空白分隔多 URL;未配置=静音跳过——evolution exits.mjs pushAnomalyLark 同律)。
// 用法:node scripts/daily-digest.mjs [--dry-run] [--push] [--root <repo根>]
//   缺省=dry-run(汇总+落盘+stdout,不推送);--dry-run 显式同义;--push 才真发。
//   --root 缺省=脚本上溯仓根(生产 timer 在主检出跑;worktree 冒烟用 --root 指主检出)。
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { execFile as execFileCb } from "node:child_process";
import { fileURLToPath } from "node:url";

const execFileP = (cmd, args, opts) =>
  new Promise((resolve) => {
    execFileCb(cmd, args, opts, (error, stdout, stderr) =>
      resolve({ ok: !error, stdout: String(stdout ?? ""), stderr: String(stderr ?? ""), error }));
  });

// —— 常量(生产面;env 可换腿=测试/迁移面)——
const SSH_HOST = process.env.DIGEST_SSH_HOST || "root@203.88.116.84";
const SSH_CONTAINER = process.env.DIGEST_SSH_CONTAINER || "ip-lookup-tool-ipradar-1";
const OPS_ROUNDS = "/app/data/ops/rounds";
const OPS_LEDGER = "/app/data/ops/ledger.md";
const OPS_GATE_FAIL_LEDGER = "/app/data/ops/gate-fail-ledger.json"; // #1632 评审 P2:NO-SEARCH 连续轮数汇总真源(与轮写侧 gate-fail-ledger.mjs 同文件)
const SHADOW_ROUNDS = "/app/data/ops-shadow/docs/ops/rounds";
// 切流后影子树最后合法轮(#364 切流 2026-11-20 晚,末影子轮 1140 早于切流点;
// 此后任何字典序更大的影子轮=影子 cron 复活,SHADOW-RUNBOOK §已切流「影子残件」清单)。
const SHADOW_CUTOFF_ROUND = "2026-11-20-1140-health";
const CST_OFFSET_MIN = 480; // 本机轮 id 钟面=CST;UTC = id 钟面 -8h
const WINDOW_MS = 24 * 3600 * 1000;
const SCAN_MS = 48 * 3600 * 1000; // 终局补报带扫描窗(P1-3);分带见 splitScanBands
const EVOLVE_CAP_CNY = Number(process.env.EVOLVE_SPEND_CAP_CNY || 200);
const MAX_LINES = 30; // 票面:markdown ≤30 行

// —— #550 节拍读数阈(日报是人的通道,阈值独立于机器告警)——
// 月轮心跳:生产机器告警阈 35 天(backend/ipdb/_alerts/__init__.py _EVAL_ROUND_THRESHOLD_H);
// 日报 30 天提前喊人。质量契约(变异自检+事故回放,--quality-contract 报告
// quality-report-*.json 的 mtime):没有机器告警(_alerts/__init__.py 只有月轮心跳告警),
// 日报是唯一通道;阈值取同一个数 35 天(#550 评审建议改6 措辞订正)。
export const HEARTBEAT_RED_H = 30 * 24;
export const QUALITY_RED_H = 35 * 24;

// 节拍两行(#550):月轮心跳龄 + 质量契约上次运行。小时数;超阈标红;
// 读不到不算绿:心跳读不到=红(生产侧 35 天告警是机器兜底,日报提前喊人);
// 质量契约没文件=「从没跑过」红;目录读不了=「读不到」红(与「从没跑过」
// 分开显形——无证据≠清白)。heartbeatReadError=true(ssh 整体失败)时只出注记
// 行不出红(读取失败已另有红项,不双计同一证据,哲学 3)。
export function summarizeCadence({ heartbeatMtimeMs, heartbeatReadError = false,
                                   qualityMtimeMs, qualityUnreadable = false,
                                   nowMs }) {
  const lines = [];
  const reds = [];
  const ageH = (t) => Math.max(0, Math.floor((nowMs - t) / 3_600_000));
  if (heartbeatReadError) lines.push("- 月轮心跳:读不到(服务器读取失败,见红项)");
  else if (heartbeatMtimeMs == null) {
    lines.push("- ⚠ 月轮心跳:读不到");
    reds.push("月轮心跳读不到(服务器 eval-heartbeat 缺席)");
  } else {
    const h = ageH(heartbeatMtimeMs);
    if (h > HEARTBEAT_RED_H) {
      lines.push(`- ⚠ 月轮心跳龄 ${h}h(超 ${Math.round(HEARTBEAT_RED_H / 24)} 天)`);
      reds.push(`月轮心跳龄 ${h}h 超 30 天`);
    } else lines.push(`- 月轮心跳龄 ${h}h`);
  }
  if (qualityUnreadable) {
    lines.push("- ⚠ 质量契约:读不到");
    reds.push("质量契约上次运行读不到");
  } else if (qualityMtimeMs == null) {
    lines.push("- ⚠ 质量契约:从没跑过");
    reds.push("质量契约从没跑过(变异自检+事故回放无基线)");
  } else {
    const h = ageH(qualityMtimeMs);
    if (h > QUALITY_RED_H) {
      lines.push(`- ⚠ 质量契约上次运行 ${h}h 前(超 ${Math.round(QUALITY_RED_H / 24)} 天)`);
      reds.push(`质量契约上次运行 ${h}h 前(超 35 天)`);
    } else lines.push(`- 质量契约上次运行 ${h}h 前`);
  }
  return { lines, reds };
}

// —— 纯函数面(scripts/test_daily_digest.mjs 钉)——

// 轮 id `YYYY-MM-DD-HHMM-<kind>` → epoch ms;utcOffsetMin=id 钟面对 UTC 的偏移量
// (服务器轮 0;本机轮 CST=480 → UTC=id 钟面 -8h)。形状不匹配 → null(不猜,无证据即无话)。
export function roundIdMs(roundId, utcOffsetMin = 0) {
  const m = /^(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})-/.exec(String(roundId || ""));
  if (!m) return null;
  return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]) - utcOffsetMin * 60_000;
}

export function inWindow(roundId, nowMs, { utcOffsetMin = 0, windowMs = WINDOW_MS } = {}) {
  const t = roundIdMs(roundId, utcOffsetMin);
  return t !== null && nowMs - windowMs < t && t <= nowMs;
}

// 48h 扫描带分带(P1-3):窗内(龄≤24h)轮正常入日报;旧带(24h<龄≤48h)轮只走
// 终局补报(overdueRoundLines);>48h/未来轮/坏形状丢弃(坏形状不猜,无证据即无话)。
export function splitScanBands(roundIds, nowMs, { utcOffsetMin = 0, windowMs = WINDOW_MS, scanMs = SCAN_MS } = {}) {
  const window = [];
  const overdue = [];
  for (const id of roundIds ?? []) {
    const t = roundIdMs(id, utcOffsetMin);
    if (t === null || t > nowMs || t <= nowMs - scanMs) continue;
    (t > nowMs - windowMs ? window : overdue).push(id);
  }
  return { window, overdue };
}

// #475:两脸共用的绿判据(fleet add 轮 summarizeAddRound 与服务器轮 summarizeServerRound
// 同一份,不抄两份)。gates 缺(红门名单=null)=无证据 → ok:null(不猜红也不猜绿);
// 有红门=false(红门是失败证据,不因中止灭失,#430);门全绿时看终态 status:
// failed/aborted 都不算绿(#430 中止=人为停未跑完,断签同失败;#475 服务器面同律)。
const gateStatusOk = (failed, status) =>
  failed === null ? null : failed.length === 0 && status !== "failed" && status !== "aborted";

// 服务器轮信封:gates.json(全 records pass=ok)+ 08-anchor-sweep-exits.json(finding 出口)
// + enqueue-issues.json(发现轮候选开票读数;字段名 issues_opened 与轮信封同名直读,
// #384)。缺 gates=无信封面 → ok:null(不猜红也不猜绿,无证据即无话)。
// #528:第 5 参 discovery={scan,shortlist,d4,budget}=发现轮工件解析面(ssh 面新增四个
// cat;健康轮/旧发现轮缺工件= discoverConversion 全零 fail-soft 面,不猜),仅发现轮
// 挂 discover_conv 键(健康轮不挂,渲染面不消费零噪音)。
// #475:第 6 参 state=轮目录 state.json(SSH_INNER 同批 cat;缺文件/坏 JSON=parseJsonOrNull
// 返 null)。绿判据与 fleet add 轮同一份(gateStatusOk)。缺状态文件=无证据,不猜绿也不猜红:
// 仅当门全绿且无状态文件时 ok=null(改前会算绿,票面病);红门照旧 false(失败证据不灭失);
// 缺 gates 照旧 null(gateStatusOk 返 null,与改前一致)。呈现面:中止且门全绿=注记行
// 不入绿账(renderDigest/renderDigestPush/collectRedItems,与 #430 fleet 同律)。
export function summarizeServerRound(roundId, gates, exits, enqueue, discovery = {}, state = null) {
  const failed = Array.isArray(gates?.records)
    ? gates.records.filter((r) => r && r.pass === false).map((r) => r.name || r.stage || "?")
    : null;
  const status = state?.status ?? null;
  const ok = failed?.length ? false : state == null ? null : gateStatusOk(failed, status);
  return {
    round_id: roundId,
    ok,
    status,
    // #475 返工(评审必须改 1):「缺 gates」与「门全绿但缺 state」摘要层同为 ok:null,
    // 红项层不可分就会把后者当「gates.json 缺」出红(文案失实)。gates_missing 区分两形:
    // 红项只收缺 gates 形(P2-1 流产轮不允静默);门全绿缺 state=无证据,不进红项,? 显形。
    gates_missing: failed === null,
    failed_gates: failed ?? [],
    exits_triggered: exits ? Boolean(exits.triggered) : false,
    findings_n: exits ? Number(exits.findings_n ?? 0) : 0,
    issues_opened: typeof enqueue?.issues_opened === "number" ? enqueue.issues_opened : 0, // #384:与轮信封字段同名直读;缺工件(健康轮/旧发现轮)=0
    issues_failed: typeof enqueue?.issues_failed === "number" ? enqueue.issues_failed : 0,
    issue_candidates: Array.isArray(enqueue?.issues) ? enqueue.issues.filter((x) => x?.status === "created").map((x) => x.candidate) : [],
    // #960 修批 P1-3:issues[] 全行透传(候选节逐条状态真源:created/exists/exists_closed/failed
    // 带 issue_url/matched_title/reason;健康轮/旧发现轮缺工件=空数组)
    issue_rows: Array.isArray(enqueue?.issues) ? enqueue.issues : [],
    // #1653:清单分页截断告警透传(enqueue-issues.json list_truncated;日报同行 ⚠)
    list_truncated: Boolean(enqueue?.list_truncated),
    // #563 修批评审 #17:点空名留痕透传(sweep 落盘该轮工件;旧轮无此键=空数组不猜)
    unmatched_selections: Array.isArray(enqueue?.unmatched_selections) ? enqueue.unmatched_selections : [],
    ...(String(roundId).endsWith("-discover") ? { discover_conv: discoverConversion(discovery),
      // #563:发现轮候选清单件直读(机读形;健康轮/旧发现轮缺工件=空数组如实「本轮无候选」)
      discover_candidates: Array.isArray(discovery?.cands?.candidates) ? discovery.cands.candidates : [] } : {}),
  };
}

// #528:发现轮转化四数(搜几次/读几页/候选几条/入队几条)+ needs 面留痕透传。
// 真源与 ops/pipeline-core/pipeline/round-report.mjs discoverReadings 同源:通道计数=
// 09-budget.json readings.discover_channels(CLOSE 步先落的通道计数真源)、候选=
// d2-shortlist.json candidates(入围)、入队=d4-enqueue.json n_enqueued、needs 留痕=
// d1-scan.json needs_file(SCAN 步缺文件留痕面)。#528 返工(评审建议 1):缺工件不再
// 记 0 假读数——missing 名单透传,渲染面改「⚠ 转化读数读不到(轮没跑完或采集出错)」。
export function discoverConversion({ scan, shortlist, d4, budget } = {}) {
  // 三件缺一=四数不可信(通道面缺席含旧轮无 discover_channels 形;fail-soft 不猜测回退)
  const missing = [];
  if (!budget?.readings?.discover_channels?.channels) missing.push("09-budget.json");
  if (!shortlist) missing.push("d2-shortlist.json");
  if (!d4) missing.push("d4-enqueue.json");
  const ch = budget?.readings?.discover_channels?.channels ?? {};
  return {
    search: ch.web_search?.calls ?? 0,
    reads: ch.web_read?.calls ?? 0,
    candidates: Array.isArray(shortlist?.candidates) ? shortlist.candidates.length : 0,
    enqueued: typeof d4?.n_enqueued === "number" ? d4.n_enqueued : Array.isArray(d4?.enqueued) ? d4.enqueued.length : 0,
    missing,
    needs_file_missing: typeof scan?.needs_file === "string" && scan.needs_file.startsWith("missing") ? scan.needs_file : null,
    // #584:已接源目录缺(d1-scan.json sources_dir 留痕,SCAN 步同 #528 needs_file 形;叫法 2026-11-28 返工评审建议 1 统一「已接源目录」)
    sources_dir_missing: typeof scan?.sources_dir === "string" && scan.sources_dir.startsWith("missing") ? scan.sources_dir : null,
    // #1632:NO-SEARCH 轮家族标记(d2-shortlist.json degraded 前缀=search_unavailable,即该轮
    // 搜索全败在案、短路跳过 SHORTLIST 模型调用;false 不出键=字段集稳定律,非短路轮逐字节不变)
    ...(typeof shortlist?.degraded === "string" && shortlist.degraded.startsWith("search_unavailable") ? { search_unavailable: true } : {}),
  };
}

// #1632 评审 P2:连续 NO-SEARCH 轮数(纯函数;与轮写侧 gate-fail-ledger.mjs tailStreak 同口径:
// 账本尾部同族连续行数;发现轮每日一跑,连续 N 轮≈连续 N 天)。空账本/无行=0。
export function searchUnavailableStreak(rows) {
  let n = 0;
  for (let i = (rows?.length ?? 0) - 1; i >= 0 && rows[i]?.family === "search_unavailable"; i--) n++;
  return n;
}

// #528:转化行文本(非发现轮/无读数=null;零候选轮照实出「候选 0」,不再纯绿;
// #528 返工评审建议 4:留痕只露路径,去「missing 」前缀不括号套括号;needs 面缺文件
// ⚠ 同行留痕——镜像缺 COPY /部署残缺当场可见;#584:registry 面缺目录同行留痕)。
// #584 返工(评审建议 2):原 needsMissingPath 名不副实——本函数做的是「剥 missing 壳只留路径」,needs/registry 两面留痕共用
export const missingFacePath = (s) => String(s ?? "").replace(/^missing\s+\(?/, "").replace(/\)$/, ""); // 「missing (/app/doc/NEEDS.md)」→「/app/doc/NEEDS.md」
export function discoverConversionLine(r) {
  if (!r || r.round_id?.endsWith("-discover") !== true || !r.discover_conv) return null;
  const c = r.discover_conv;
  const head = c.missing?.length
    ? `⚠ 转化读数读不到(缺 ${c.missing.join("、")};轮没跑完或采集出错)` // 评审建议 1:缺工件≠四个 0 假读数
    : `搜 ${c.search} 次,读 ${c.reads} 页,候选 ${c.candidates} 条,入队 ${c.enqueued} 条`;
  const miss = c.needs_file_missing ? `;⚠ NEEDS.md 读不到(${missingFacePath(c.needs_file_missing)})` : "";
  const regMiss = c.sources_dir_missing ? `;⚠ 已接源目录读不到(${missingFacePath(c.sources_dir_missing)})` : ""; // #584
  const noSearch = c.search_unavailable ? ";⚠ 搜索全败(NO-SEARCH,跳过 shortlist 模型调用)" : ""; // #1632;评审 P2:⚠ 与同类留痕(needs/sources_dir)同款醒目度
  return `${head}${miss}${regMiss}${noSearch}`;
}

// #563:发现轮候选节(读清单件 candidates.json 直传面;#528/#563 所有者筛选用)。
// 每行名称+链接+排他率+四道门门果,末行点头办法(选中文件=轮目录 selected.txt,
// #562 七件之 3 推荐入口;路径=SSH_INNER 同款容器路径 /app/data/ops/rounds/<id>)。
// 健康轮/无发现轮=空数组(不出节);旧发现轮缺清单件=「本轮无候选」(旧轮无此工件,如实措辞)。
// 候选逐条状态(#960 修批 P1-3:#958 起入队即自动开票,清单不再「待筛」——按该轮
// enqueue-issues.json 的 issues[] 逐条写:已开工单/已有未关票/此前裁过(已关票)带链接,
// 开败带原因;无对应行=旧轮(自动开票前)或工件缺,不编状态)
export function candidateIssueFace(rows, candidate) {
  const x = (Array.isArray(rows) ? rows : []).find((y) => String(y?.candidate ?? "") === String(candidate ?? ""));
  if (!x) return null;
  if (x.status === "created") return `已开工单 ${x.issue_url ?? "(无链接)"}`;
  if (x.status === "exists") return `已有未关票 ${x.issue_url ?? "(无链接)"}`;
  if (x.status === "exists_closed") return `此前裁过(已关票)${x.issue_url ?? "(无链接)"}`;
  if (x.status === "failed") return `开败(原因:${String(x.reason ?? x.code ?? "").slice(0, 60) || "见该轮 enqueue-issues.json"})`;
  return null;
}
// 未处理候选数(#960 修批 P1-3:「待筛」口径真源=无 created/exists/exists_closed 行的候选数
// ——已开票/已有票/已裁过都不算待处理;failed 算待处理,下轮补开)
export function discoverUnhandledCount(r) {
  const cands = Array.isArray(r?.discover_candidates) ? r.discover_candidates : [];
  if (!cands.length) return 0;
  const handled = new Set((Array.isArray(r?.issue_rows) ? r.issue_rows : [])
    .filter((x) => x?.status === "created" || x?.status === "exists" || x?.status === "exists_closed")
    .map((x) => String(x?.candidate)));
  return cands.filter((c) => !handled.has(String(c?.candidate))).length;
}
export function discoverCandidatesLines(r) {
  if (!r || r.round_id?.endsWith("-discover") !== true || !Array.isArray(r.discover_candidates)) return [];
  const cands = r.discover_candidates;
  const gv = (g, k) => {
    const x = g?.[k];
    if (!x) return "未量";
    if (x.verdict === "pass") return "PASS";
    if (x.verdict === "flag") return `FLAG(${String(x.detail ?? "").slice(0, 60)})`;
    return "未量";
  };
  const lines = [];
  if (!cands.length) {
    lines.push(`- 发现轮候选(最近一轮 ${shortId(r.round_id)}):本轮无候选`);
    return lines;
  }
  lines.push(`- 发现轮候选(最近一轮 ${shortId(r.round_id)}):${cands.length} 条(#958 起入队即自动开工单,状态逐条见下)`);
  for (const c of cands) {
    const face = candidateIssueFace(r.issue_rows, c.candidate);
    lines.push(`  - ${c.name ?? c.candidate ?? "?"} ${c.url ?? "(无链接)"};独占率 ${c.exclusivity_estimate ?? "?"};门:独占率 ${gv(c.gates, "exclusivity")} 停更 ${gv(c.gates, "stale")} 同发布者 ${gv(c.gates, "publisher")} 回声 ${gv(c.gates, "echo")}${c.classification === "flagged" ? "(FLAG 面)" : ""}${face ? `;${face}` : ""}`);
  }
  // #960 修批 P1-3:点头办法只对「旧轮补开」与「开关关闭」两种情况成立(自动开票缺省开,
  // 常驻候选当轮就开票,selected.txt 不再是现行入口)
  lines.push(`  - 点头办法(只为旧轮补开/开关 OPS_DISCOVER_AUTO_ISSUE=0 关闭时):在轮目录 selected.txt 写候选名(/app/data/ops/rounds/${r.round_id}/selected.txt,一行一个,# 注释,名称与清单「名称」列逐字相同或完整 URL);格式见 ops/agent-v2/SHADOW-RUNBOOK.md`);
  if (Array.isArray(r.unmatched_selections) && r.unmatched_selections.length) // #563 修批评审 #17:点空名透一行(明细只能读该轮 enqueue-issues.json)
    lines.push(`  - ⚠ 点空名 ${r.unmatched_selections.length} 条未开票(留痕 unmatched_selections,明细见该轮 enqueue-issues.json):${r.unmatched_selections.slice(0, 5).join("、")}${r.unmatched_selections.length > 5 ? " …" : ""}`);
  return lines;
}

// 台账行解析:`| 日期 | 轮型 | model | 用量(…cost=x) | 备注(pipeline:<round_id>) |`
// memory_peak 行无 cost/round_id → 两字段 null(只作行存在,不计花费)。
export function parseLedgerRows(text) {
  return String(text || "")
    .split("\n")
    .filter((l) => l.trim().startsWith("|"))
    .map((l) => l.split("|").map((c) => c.trim()))
    // 数据行判定=日期列形状(表头/分隔行无日期形状,滤掉不猜)
    .filter((cells) => /^\d{4}-\d{2}-\d{2}$/.test(cells[1] || ""))
    .map((cells) => {
      const joined = cells.join("|");
      const cost = /cost=([0-9.]+)/.exec(joined);
      const rid = /pipeline:([0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{4}-(?:health|discover))\|/.exec(
        `${joined}|`,
      );
      return {
        date: cells[1] || "",
        kind: cells[2] || "",
        cost_cny: cost ? Number(cost[1]) : null,
        round_id: rid ? rid[1] : null,
        refused: joined.includes("budget_monthly refused"),
        raw: cells.join("|"),
      };
    });
}

// 台账读数:窗内(按 round_id ∈ 窗内轮集;台账行自带轮 id 细胞,不靠日期列猜)+
// 当月(cost 行按日期列月份合计,monthSpendOfLedgerText 同口径消费面)。
// 拒跑留痕行无 round_id,按日期列 ∈ 窗跨到的 UTC 日期计(文件头已声明粒度差)。
export function ledgerReadings(rows, { windowRoundIds, windowDates, month }) {
  const inWin = rows.filter((r) => r.round_id && windowRoundIds.has(r.round_id));
  const monthRows = rows.filter((r) => r.cost_cny !== null && r.date.startsWith(month));
  return {
    window_cost_cny: inWin.reduce((s, r) => s + (r.cost_cny ?? 0), 0),
    window_rows_n: inWin.length,
    month_cost_cny: monthRows.reduce((s, r) => s + r.cost_cny, 0),
    month_counted: monthRows.length,
    refusals: rows.filter((r) => r.refused && windowDates.includes(r.date)),
  };
}

// 影子零增轮断言:id > cutoff(同形定宽 id,字典序=时间序)。
export function shadowNewRounds(shadowRoundIds, cutoff = SHADOW_CUTOFF_ROUND) {
  return shadowRoundIds.filter((id) => id > cutoff);
}

// 演化轮:run-round 收口才写 envelope.json;在跑轮无信封(或无 ok 键)→ ok:null
// (未收口不算红;调用方可用无 ok 键的占位对象携带 round_id——「有信封」看 ok 键存在,
// 不看对象 truthy,防在跑轮误判 !ok)。
export function summarizeEvolveRound(envelope) {
  const has = envelope != null && typeof envelope === "object" && "ok" in envelope;
  return {
    round_id: envelope?.round_id ?? null,
    ok: has ? Boolean(envelope.ok) : null,
    code: envelope?.error?.code ?? null,
  };
}

// fleet add 轮:state.json status + gates.json。ok = 非 failed 且 gates 全过;gates 缺
// → ok:null。running 态如实报,不算红(在跑/跨窗轮由 48h 终局补报带收口,P1-3)。
// #430(监督者定口径,用户可推翻):aborted 也不算 ok——门全绿的中止轮此前被算绿(票面病);
// 呈现面:renderDigest/collectRedItems 把中止轮单列「中止」行(不判红:中止=人为停,非失败
// 证据);败闸照旧红(闸红是失败证据,不因中止灭失);跨窗旧带同律(overdueRoundLines)。
// #475:绿判据抽 gateStatusOk 与服务器轮共用(判法逐字同,行为不变)。
export function summarizeAddRound(roundId, state, gates) {
  const failed = Array.isArray(gates?.records)
    ? gates.records.filter((r) => r && r.pass === false).map((r) => r.name || r.stage || "?")
    : null;
  const status = state?.status ?? null;
  const ok = gateStatusOk(failed, status);
  return {
    round_id: roundId,
    ok,
    status,
    failed_gates: failed ?? [],
    monthly_admission: state?.monthly_admission ?? null,
  };
}

// 跨窗旧轮(24h<龄≤48h,splitScanBands 旧带)终局补报(P1-3):昨窗在跑、窗后
// 收口的轮,终局信封任何常规 24h 窗都读不到。ok:false=红(确定性失败,截窗不灭失);
// 无信封/缺 gates=注记行(在跑或未收口,无证据≠清白但不猜红);门全绿的中止轮=注记行(#430,与窗内同律);ok:true=静默(绿不入
// 补报,行数帽留给红面)。face=红项前缀(服务器=""/演化轮/fleet,同 collectRedItems 律)。
export function overdueRoundLines(face, rounds) {
  const reds = [];
  const notes = [];
  for (const r of rounds ?? []) {
    const why =
      r.code ??
      (r.failed_gates?.length ? r.failed_gates.join("、") : null) ??
      (r.status ? `status=${r.status}` : null) ??
      "?";
    // #430(评审 P1-1):门全绿的中止轮与窗内同律——进注记行,不进红项(改前旧带按 ok:false 出红,
    // 推送文案还会说成「失败」);有没过的门的中止轮照旧红。
    if (r.ok === false && r.status === "aborted" && !(r.failed_gates?.length))
      notes.push(`${face ? `${face} ` : ""}${r.round_id} 已中止(没跑完,不算失败;要不要重跑请人工确认)(跨窗补报)`);
    else if (r.ok === false) reds.push(`${face ? `${face} ` : ""}${r.round_id} 终局 !ok(${why})(跨窗补报)`);
    else if (r.ok === null) notes.push(`${face ? `${face} ` : ""}${r.round_id} 跨窗无信封(在跑或未收口,不判红)`);
  }
  return { reds, notes };
}

// 红项判定(票面四类 + 影子增轮 + 读取失败 + 跨窗终局;每条自带轮 id 定位,人裁入口)。
export function collectRedItems({ server, local }) {
  const reds = [];
  if (server.error) reds.push(`服务器面读取失败:${server.error}`);
  for (const r of server.rounds ?? []) {
    // #475:门全绿的中止轮不入红项——摘要里单列「中止」注记行(不判红:中止=人为停,
    // 非失败证据);败闸照旧红(闸红是失败证据,不因中止灭失)。同 #430 fleet 律。
    if (r.ok === false && !(r.status === "aborted" && (r.failed_gates?.length ?? 0) === 0))
      // #475 返工(评审建议 4):failed 终态可门全绿(发现轮报告写败等),闸败面空时不再
      // 出失实的「闸败:?」——照实写终态(推送面大白话在 RED_PLAIN_RULES 对应规则)。
      reds.push(`${r.round_id} 信封 !ok(${r.failed_gates?.length ? `闸败:${r.failed_gates.join("、")}` : `终态 ${r.status ?? "?"},门全绿`})`);
    // P2-1:窗内轮缺 gates.json=红——cron 轮墙钟帽≤35min,21:00 时窗内轮龄>1h,
    // 无「在跑」解释;流产轮不允静默("?" 面已够,红项才入 ⚠ 计数)。
    // #475 返工(主会话裁,按任务书口径):门全绿但缺 state.json=无证据,不猜红——与缺 gates
    // 以 gates_missing 区分;后者不进红项,健康/发现行以 ? 显形(mark)。
    else if (r.ok === null && r.gates_missing) reds.push(`${r.round_id} gates.json 缺(窗内龄>1h,无在跑解释)`);
    if (r.exits_triggered || r.findings_n > 0)
      reds.push(`${r.round_id} finding 出口触发(findings=${r.findings_n})`);
    // #528 返工(评审建议 2,主会话裁):needs 面缺文件=红——不会自愈的部署残缺,
    // 恒绿会把它藏进「连续全绿」数里;留痕串在转化行,红项才进 push 版两件套。
    if (r.discover_conv?.needs_file_missing)
      reds.push(`${r.round_id} NEEDS.md 读不到(${missingFacePath(r.discover_conv.needs_file_missing)})`);
    // #584:registry 面缺目录=红——同 needs(不会自愈的部署残缺,恒绿会藏进「连续全绿」数里);
    // 大白话下一步(查容器里 /app/backend/ipdb/_sources 在不在)在 RED_PLAIN_RULES 两件套。
    if (r.discover_conv?.sources_dir_missing)
      reds.push(`${r.round_id} 已接源目录读不到(${missingFacePath(r.discover_conv.sources_dir_missing)})`);
  }
  // P1-3:旧带终局红(注记行走 renderDigest,不计数)
  reds.push(...overdueRoundLines("", server.overdue_rounds).reds);
  reds.push(...overdueRoundLines("演化轮", local.evolve?.overdue_rounds).reds);
  reds.push(...overdueRoundLines("fleet", local.overdue_add_rounds).reds);
  for (const r of server.refusals ?? [])
    reds.push(`拒启触帽留痕(${r.date}):${r.raw.slice(0, 80)}`);
  for (const id of server.shadow_new ?? []) reds.push(`影子树增轮:${id}(影子 cron 应已停)`);
  const ev = local.evolve ?? {};
  if (ev.halted) reds.push(`演化已熄火(halted;上轮 ${ev.last_round_id ?? "?"})`);
  for (const r of ev.rounds ?? [])
    if (r.ok === false) reds.push(`演化轮 ${r.round_id} !ok(${r.code ?? "?"})`);
  if (typeof ev.spend_total_cny === "number" && ev.spend_total_cny > EVOLVE_CAP_CNY)
    reds.push(`演化花费 ¥${ev.spend_total_cny.toFixed(2)} 超月帽 ¥${EVOLVE_CAP_CNY}`);
  for (const r of local.add_rounds ?? []) {
    // #430:中止轮(gates 全绿)不入红项——摘要里单列「中止」行呈现(不判红不判绿);
    // 败闸照旧红(闸红是失败证据,不因中止灭失)。
    if (r.ok === false && !(r.status === "aborted" && (r.failed_gates?.length ?? 0) === 0))
      reds.push(`fleet ${r.round_id} !ok(status=${r.status ?? "?"};闸败:${r.failed_gates.join("、") || "?"})`);
    if (r.monthly_admission && r.monthly_admission.ok === false)
      reds.push(
        `fleet 月帽拒启(${r.round_id}:spend ¥${r.monthly_admission.spend} + est ¥${r.monthly_admission.est} > 帽 ¥${r.monthly_admission.cap})`,
      );
  }
  return reds;
}

const fmtCny = (n) => `¥${Number(n).toFixed(2)}`;
const shortId = (id) => String(id).replace(/^\d{4}-\d{2}-\d{2}-(\d{4})-.*$/, "$1");
const mark = (r) => (r.ok === true ? "✓" : r.ok === false ? "✗" : "?");

// 渲染:markdown ≤30 行(票面);无轮日=「当日无轮」一行(验收:全空也发一行)。
// 红项列表超帽时截断,余量指落盘件(证据永不灭失,推送面保行数帽)。
// cadence(#550 节拍两行):由 main 用 summarizeCadence 产物传入;缺省(旧测试
// 直接调 renderDigest 不带节拍)不出「节拍」节,字节不变。
export function renderDigest({ dateLabel, server, local, reds, cadence }) {
  const lines = [];
  lines.push(`# ip-radar 日报 ${dateLabel}${reds.length ? ` ⚠(${reds.length} 红项)` : ""}`);
  lines.push("");
  lines.push("## 服务器(健康+发现,24h 窗)");
  if (server.error) lines.push(`- ⚠ 读取失败:${server.error}`);
  // #475:中止轮单列注记行,不入绿账(分母同步排除,#430 fleet 同律);败闸照旧红项。
  const srvAborted = (server.rounds ?? []).filter((r) => r.status === "aborted");
  const health = (server.rounds ?? []).filter((r) => r.round_id.endsWith("-health") && r.status !== "aborted");
  const discover = (server.rounds ?? []).filter((r) => r.round_id.endsWith("-discover") && r.status !== "aborted");
  // #475 返工(评审必须改 2):「无轮」判在未过滤集合上——窗内轮全中止时滤后空集不再是
  // 「当日无轮」,否则与紧随的中止行自相矛盾(对照 #430 fleet:分母判在未过滤 adds 上)。
  if (!(server.rounds ?? []).length && !server.error) lines.push("- 当日无轮");
  if (health.length)
    lines.push(`- 健康 ${health.filter((r) => r.ok === true).length}/${health.length} 绿:${health.map((r) => shortId(r.round_id) + mark(r)).join(" ")}`);
  if (discover.length)
    lines.push(`- 发现 ${discover.filter((r) => r.ok === true).length}/${discover.length} 绿:${discover.map((r) => shortId(r.round_id) + mark(r)).join(" ")}`);
  // #430 同律(#475):中止轮单列一行(不判红:人为停非失败证据;不算绿:未跑完)。
  if (srvAborted.length)
    lines.push(`- 服务器中止 ${srvAborted.length} 轮:${srvAborted.map((r) => shortId(r.round_id)).join(" ")}(没跑完就被停了;不算绿;有没过的门的话另在红项里)`);
  // #384:候选面改 issue 口径(轮目录 enqueue-issues.json 直读,与信封字段 issues_opened 同名;
  // queue.md PROPOSE 行已停写——旧口径只剩历史行,不再入日报)。开票失败同面显形(fail-soft
  // 留痕可见,不猜红:详情看轮目录工件)。
  const issuesOpened = (server.rounds ?? []).reduce((s, r) => s + (r.issues_opened ?? 0), 0);
  const issuesFailed = (server.rounds ?? []).reduce((s, r) => s + (r.issues_failed ?? 0), 0);
  const issueCands = (server.rounds ?? []).flatMap((r) => r.issue_candidates ?? []);
  // #1653:①查重命中与「没开票」区分(issue_rows 里 exists/exists_closed 计数——零外发
  // 的查重轮不再和零候选轮同词面);②清单截断 ⚠ 同行透出(enqueue-issues.json list_truncated)
  const dedupHits = (server.rounds ?? []).reduce((s, r) => s + (Array.isArray(r.issue_rows)
    ? r.issue_rows.filter((x) => x?.status === "exists" || x?.status === "exists_closed").length : 0), 0);
  const truncNote = (server.rounds ?? []).some((r) => r.list_truncated)
    ? ";⚠ 查重清单分页到上限被截断,可能漏更早票(list_truncated)" : "";
  lines.push(issuesOpened
    ? `- 发现轮 issue ${issuesOpened} 张(needs-triage):${issueCands.join("、")}${issuesFailed ? `;⚠ 开票失败 ${issuesFailed} 条(fail-soft 留痕)` : ""}${truncNote}`
    : `- 发现轮 issue 0 张${dedupHits ? `(查重命中 ${dedupHits} 条:已有票/此前裁过,未重开)` : ""}${issuesFailed ? `(⚠ 开票失败 ${issuesFailed} 条,fail-soft 留痕)` : ""}${truncNote}`);
  // #528:发现轮转化行(最近一轮;四个数=搜/读/候选/入队;零候选照实出「候选 0」;
  // needs 面缺文件 ⚠ 同行留痕,镜像缺 COPY/部署残缺当场可见)
  const latestDiscover = [...discover].sort((a, b) => (a.round_id < b.round_id ? -1 : a.round_id > b.round_id ? 1 : 0)).at(-1);
  const convLine = discoverConversionLine(latestDiscover);
  // #1632 评审 P2:连续 NO-SEARCH 汇总(≥2 轮才显形——单轮短线已是 ⚠ 行尾标记,不重复报数)
  const noSearchStreak = (latestDiscover?.discover_conv?.search_unavailable && (server.no_search_streak ?? 0) >= 2)
    ? `;⚠ 已连续 ${server.no_search_streak} 轮 NO-SEARCH(发现轮每日一跑≈连续 ${server.no_search_streak} 天)` : "";
  if (convLine) lines.push(`- 发现轮转化(最近一轮 ${shortId(latestDiscover.round_id)}):${convLine}${noSearchStreak}`);
  // #563:发现轮候选节(最近一轮清单件;状态逐条见下,#958 起入队即自动开工单)
  // #563 修批评审 #18:隔天没处理的前轮候选不从日报消失——多轮有候选清单时先报轮数+最早轮
  // #960 修批 P1-3:「待筛」口径改按 issues[] 真数=有未处理候选(created/exists/exists_closed
  // 均算已处理,failed 算待处理)的轮数——不再「每天 +1 不归零」
  const pendingDiscover = [...discover].filter((r) => discoverUnhandledCount(r) > 0)
    .sort((a, b) => (a.round_id < b.round_id ? -1 : 1));
  if (pendingDiscover.length > 1)
    lines.push(`- 发现轮有未处理候选 ${pendingDiscover.length} 轮(最早 ${shortId(pendingDiscover[0].round_id)};清单在各轮 candidates.md,下方只列最近一轮)`);
  lines.push(...discoverCandidatesLines(latestDiscover));
  lines.push(
    `- cost(窗)${fmtCny(server.ledger?.window_cost_cny ?? 0)};当月 ${fmtCny(server.ledger?.month_cost_cny ?? 0)}${server.refusals?.length ? `;⚠ 拒启 ×${server.refusals.length}` : ""}`,
  );
  lines.push((server.shadow_new ?? []).length ? `- ⚠ 影子树增轮:${server.shadow_new.join("、")}` : "- 影子树零增轮 ✓");
  if (server.missed_note) lines.push(`- ⚠ ${server.missed_note}`);
  const srvOd = overdueRoundLines("", server.overdue_rounds).notes;
  if (srvOd.length) lines.push(`- 终局补报:${srvOd.join("、")}`);
  lines.push("");
  lines.push("## 本机(演化+fleet)");
  const ev = local.evolve ?? {};
  const evRounds = ev.rounds ?? [];
  const r0 = evRounds[0];
  lines.push(
    `- 演化:${ev.halted ? "⚠ halted" : `未熄火(stall=${ev.stall_rounds ?? 0})`}` +
      `${r0 ? `,当日轮 ${shortId(r0.round_id)}${r0.ok === true ? "✓" : r0.ok === false ? `✗(${r0.code})` : "(无信封,未收口)"}` : ",当日无轮"}` +
      (typeof ev.spend_total_cny === "number" ? `;花费 ${fmtCny(ev.spend_total_cny)}/${fmtCny(EVOLVE_CAP_CNY)}` : ""),
  );
  const adds = local.add_rounds ?? [];
  if (!adds.length) lines.push("- fleet add 当日无轮");
  else {
    const adm = adds.find((r) => r.monthly_admission)?.monthly_admission;
    const run = adds.filter((r) => r.status !== "aborted"); // #430:中止单列一行,不入绿账(分母同步排除)
    const aborted = adds.filter((r) => r.status === "aborted");
    lines.push(
      `- fleet add ${run.filter((r) => r.ok === true).length}/${run.length} 绿:` +
        run.map((r) => `${shortId(r.round_id)}${r.ok === true ? "✓" : r.ok === false ? `✗(${r.failed_gates[0] ?? r.status})` : "?"}`).join(" ") +
        (adm ? `;月帽 ${fmtCny(adm.spend)}/${fmtCny(adm.cap)}` : ""),
    );
    // #430:中止轮单列一行(不判红:人为停非失败证据;不算绿:未跑完)。
    if (aborted.length)
      lines.push(`- fleet add 中止 ${aborted.length} 轮:${aborted.map((r) => shortId(r.round_id)).join(" ")}(没跑完就被停了;不算绿;有没过的门的话另在红项里)`);
  }
  const localOd = [
    ...overdueRoundLines("演化轮", local.evolve?.overdue_rounds).notes,
    ...overdueRoundLines("fleet", local.overdue_add_rounds).notes,
  ];
  if (localOd.length) lines.push(`- 终局补报:${localOd.join("、")}`);
  if (cadence?.lines?.length) {
    lines.push("");
    lines.push("## 节拍");
    lines.push(...cadence.lines);
  }
  if (reds.length) {
    lines.push("");
    lines.push("## 红项");
    const shown = reds.slice(0, MAX_LINES - lines.length - 2);
    for (const r of shown) lines.push(`- ⚠ ${r}`);
    if (reds.length > shown.length)
      lines.push(`- …另 ${reds.length - shown.length} 条见 dev/ops-digest/${dateLabel}.md`);
  }
  const body = lines.join("\n");
  // 技术摘要面+落盘全量面(P1-2 双渲染;#383 后 lark 推送另走 renderDigestPush,本函数面不变):
  // 落盘版追加全量红项附录——摘要截断的余量只在档上,不灭失。
  const fileBody = reds.length
    ? `${body}\n\n## 红项附录(全量 ${reds.length} 条;push 版仅截断列表)\n\n${reds.map((r) => `- ⚠ ${r}`).join("\n")}`
    : body;
  return { title: `ip-radar 日报 ${dateLabel}${reds.length ? " ⚠" : ""}`, body, fileBody };
}

// ── #383 lark 推送面大白话渲染(定案 2 双面律:本区段只新增,renderDigest/fileBody 字节不变)──
// 每条红项两件套:发生了什么(大白话重述)+ 下一步怎么办(方向级处置,不含具体命令,
// 用户裁定 Q9)。红项归类按 collectRedItems 的技术字符串正则匹配——新增红项形状未归类时
// 走兜底话术(老实说无现成建议并指路,不编造处置,定案 6)。

// 轮 id `YYYY-MM-DD-HHMM-<kind>` → 「11-21 凌晨 01:00」(钟面=轮 id 自带钟:服务器轮=UTC
// 由调用方标注「服务器时间」,本机轮=CST——不在此换算,保持与轮 id/工件可对回)。
export function plainClock(roundId) {
  const m = /^(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})-/.exec(String(roundId || ""));
  if (!m) return String(roundId || "?");
  const hh = +m[4];
  const tod = hh < 5 ? "凌晨" : hh < 8 ? "早上" : hh < 11 ? "上午" : hh < 13 ? "中午" : hh < 17 ? "下午" : hh < 19 ? "傍晚" : "晚上";
  return `${m[2]}-${m[3]} ${tod} ${m[4]}:${m[5]}`;
}

// 闸名 → 中文(定案 3:中文说清,代号括号留——G_* 是回查工单的检索键)
const PLAIN_GATE = Object.freeze({
  G_VERIFY: "验证门", G_DOSSIER: "交接单门", G_IMPLEMENT: "实现门",
  G_GATE: "终门", G_REPORT: "报告门", G_CLOSE: "收口门", G_ANCHOR_SWEEP: "金标巡检门",
});
const plainGate = (g) => `${PLAIN_GATE[g] ?? "关卡"}(${g})`;
const plainKind = (id) => (id.endsWith("-health") ? "健康轮" : id.endsWith("-discover") ? "发现轮" : id.endsWith("-evolve") ? "演化轮" : id.endsWith("-add") ? "加源轮" : "轮");

// 「失败类型→建议动作」对照表(定案 6:每条带票号出处;只给方向,不写具体命令)。
export const RED_ADVICE = Object.freeze({
  serverGate: "等下一轮自动重跑;同一道门连续两天红再人工查,单次偶发不用动", // #368 日报观察面;服务器 cron 每日自动重跑
  serverNoGates: "等下一轮自动重跑;第二天同一时间还缺再登服务器看容器日志", // #368 P2-1:窗内龄>1h 缺 gates=流产轮不允静默
  findingExit: "巡检异常已自动开 GitHub 工单并另推一条告警,按那条告警的三选一处置即可,日报里不用重复动作", // #184 出口只写不动作
  budgetRefused: "不用动,这是预算护栏在正常工作;要继续跑须人裁抬月帽,或等下月自动恢复", // #356/#366 拒启双面:留痕未起跑零花费
  shadowNew: "需要人工处理:登服务器检查影子定时任务有没有清干净(切流清单见 SHADOW-RUNBOOK),不清会一直误报", // #364 切流:影子 cron 应已停,增轮=回退不彻底
  needsMissing: "登服务器看 /app/doc/NEEDS.md 在不在:不在就是镜像没带进去,查部署构建日志里 COPY doc/NEEDS.md 那一步;在就是容器内路径变了", // #528 返工(评审建议 2)
  sourcesDirMissing: "登服务器查容器里 /app/backend/ipdb/_sources 在不在:不在就是镜像没带进去(查部署构建日志里 COPY backend 那一步);在就是容器内路径变了", // #584:已接源目录缺的下一步(票面大白话;叫法 2026-11-28 返工统一「已接源目录」)
  evolveHalted: "这是设计内的自动停机,不用动;要不要重启演化由人裁(重启须人面改 dev/evolution/state.json),不重启只是不再自动试新方案", // #356:连续 3 轮带内零增益自停
  evolveOverCap: "后续演化轮会被拒启(拒启会留痕);要继续跑须人裁抬帽(env EVOLVE_SPEND_CAP_CNY)或等下月", // #356 月帽拒启面
  fleetVerifyClock: "多半是本机时钟抖动,重放一次通常就过;同一源连败 2 次会自动跳过并另行告警", // #377 时钟步进判例(验证门偶发红=时钟族 flake,重试即过)+ #366 连败 2 跳过
  fleetGate: "等下一拍自动重试;同一源连败 2 次会自动跳过并另行告警,那时再人工复盘", // #366:失败不重试同轮,下一拍另起
  fleetMonthly: "不用动,预算护栏正常工作;想继续跑由人裁抬帽(env OPS_PIPELINE_MONTHLY_CAP_CNY)或等下月", // #366:月帽拒启未起跑不计失败
  monthlyHeartbeat: "先查本机月轮定时器(systemctl --user status ipradar-monthly-eval,journalctl --user -u ipradar-monthly-eval);跑不动就手动跑一次 scripts/monthly_eval.sh,别等服务器 35 天告警", // #550:月轮心跳 35 天阈值告警是机器兜底,日报 30 天提前喊人
  qualityContract: "在开发机主检出跑一次质量契约留基线(cd backend && IP_RADAR_EVAL_ENV=monthly .venv/bin/python -m ipdb._eval --quality-contract,变异自检+事故回放;不带 IP_RADAR_EVAL_ENV=monthly 会落 dev/,日报只读 monthly,#550 评审必须改3);月轮里已有 quality-contract 腿(#550),连着两月没跑就是月轮腿坏了查 monthly/logs/ 腿日志", // #550
  qualityContractUnreadable: "大概率是文件被挪走或权限变了(目录不存在已归入「从没跑过」,#550 评审建议改6):去 backend/data/eval/monthly/model/ 看 quality-report-* 还在不在、读不读得了", // #550
  sshFail: "偶发网络问题等明天自动恢复;连续几天失败再人工登服务器排查 ssh 和容器", // #368:失败可见优于静默空面
  missedNote: "等下一轮;连续出现再人工查服务器轮目录", // #368 两日 glob 兜底注记
});

// 演化失败码 → (发生了什么 / 下一步)(#356 骨架错误面;未知码走 unknown 兜底不缩造)
export const EVOLVE_CODE_PLAIN = Object.freeze({
  cards_missing: ["考题卡文件缺失,轮没法考试", "这是配置面问题不会自愈:按轮报告核对考题卡目录(env EVOLVE_CARDS_DIR;生成入口 gen-exam-cards.mjs),交人工或代理处理"], // #356
  guardrail_red: ["提案改动碰到了受保护文件,被护栏拦下、候选作废", "护栏正常工作,下一轮会自动再试;连续多轮都这样再交代理分诊"], // #356 保护名单闸
  model_face: ["提案者 AI 会话没正常收尾,轮失败收口", "偶发面,下一轮自动重试;同一失败码连续出现再人工查模型配置"], // #356
  judge_insufficient: ["考试成对数据不足,判不出输赢,轮按失败收口(不计熄火)", "多为考试偶发崩溃,下一轮自动重试;连续出现再人工查"], // #356 判定面
  trial_spend_cap: ["考试花费到了单轮帽,停批收口", "预算护栏正常工作,已跑部分已入账;下一轮/下月自动恢复"], // #356+#337 花费帽
  orphan_reconciled: ["上次运行被击杀或崩溃,这轮启动时已自动补账收口", "对账已自动完成,不用动;这台机器频繁非正常停机才值得查原因"], // #356 启动对账 P2-4②
  orphan_pre_flush: ["上次运行崩得太早,断点文件没写下来,花费追不回(按零费留痕收口)", "已自动收口留档,不用动;频繁出现再查运行环境的超时帽/内存"], // #356 pre-flush 孤儿 P2-②
  bad_round: ["轮次编号形状不对,轮没起跑", "调度参数面问题,人工核对定时器/脚本传入的轮 id"], // #356/#366 形状律
});

// 跨窗终局补报的 why(code/闸名/status)分流在 RED_PLAIN_RULES 的跨窗规则内联(按 face 取表)

// 红项技术字符串 → 大白话两件套(规则序=先具体后宽泛;未命中走兜底)
const RED_PLAIN_RULES = [
  [/^fleet 月帽拒启\((\S+):spend ¥([\d.]+) \+ est ¥([\d.]+) > 帽 ¥([\d.]+)\)$/,
    (m) => `fleet:${plainClock(m[1])} 想给源跑加源轮,但本月加源花费到帽被拒启(已花 ¥${m[2]}+这轮预估 ¥${m[3]}>月帽 ¥${m[4]},未起跑零花费)。下一步:${RED_ADVICE.fleetMonthly}。`],
  [/^fleet (\S+) !ok\(status=(\S+);闸败:(.*)\)$/,
    (m) => {
      const gates = m[3].split("、");
      if (gates.includes("G_VERIFY"))
        return `fleet:${plainClock(m[1])} 的加源轮失败——没跑完就断在验证门(G_VERIFY)。下一步:${RED_ADVICE.fleetVerifyClock}。`;
      return `fleet:${plainClock(m[1])} 的加源轮失败(状态 ${m[2]})——没过 ${gates.map(plainGate).join("、")}。下一步:${RED_ADVICE.fleetGate}。`;
    }],
  [/^(演化轮|fleet|) ?(\S+) 终局 !ok\((.+?)\)\(跨窗补报\)$/,
    (m) => {
      const face = m[1] || "服务器";
      const clock = `${plainClock(m[2])}${m[1] ? "" : "(服务器时间)"}的${plainKind(m[2])}`;
      if (m[1] === "fleet")
        return `fleet:${plainClock(m[2])}的加源轮 昨天还在跑,现在收口了:失败,${/^G_/.test(m[3]) ? `没过 ${plainGate(m[3])}` : `状态 ${m[3].replace(/^status=/, "")}`}(跨窗补报)。下一步:${m[3] === "G_VERIFY" ? RED_ADVICE.fleetVerifyClock : RED_ADVICE.fleetGate}。`;
      if (m[1] === "演化轮") {
        const known = EVOLVE_CODE_PLAIN[m[3]];
        return `演化:${plainClock(m[2])}的演化轮 昨天还在跑,现在收口了:失败——${known ? known[0] : `失败码 ${m[3]}`}(${m[3]})(跨窗补报)。下一步:${known ? known[1] : `无现成建议——看 dev/evolution/rounds/${m[2]}/report.md,交代理分诊`}。`;
      }
      // #475 返工(评审建议 4):status= 字段名不漏用户面(fleet 分支同律,剥前缀)
      return `服务器:${clock} 昨天还在跑,现在收口了:失败,${/^G_/.test(m[3]) ? `没过 ${plainGate(m[3])}` : `原因 ${m[3].replace(/^status=/, "")}`}(跨窗补报)。下一步:${RED_ADVICE.serverGate}。`;
    }],
  [/^演化轮 (\S+) !ok\((\S+)\)$/,
    (m) => {
      const known = EVOLVE_CODE_PLAIN[m[2]];
      return `演化:${plainClock(m[1])} 的演化轮失败——${known ? known[0] : `失败码 ${m[2]}`}(${m[2]})。下一步:${known ? known[1] : `无现成建议——看 dev/evolution/rounds/${m[1]}/report.md,交代理分诊`}。`;
    }],
  [/^演化已熄火\(halted;上轮 (\S+)\)$/,
    (m) => `演化:循环已自停(连续 3 轮没赚头,halted;上轮 ${m[1]})。下一步:${RED_ADVICE.evolveHalted}。`],
  [/^演化花费 ¥([\d.]+) 超月帽 ¥([\d.]+)$/,
    (m) => `演化:本月花费 ¥${m[1]} 已超自设月帽 ¥${m[2]}。下一步:${RED_ADVICE.evolveOverCap}。`],
  [/^拒启触帽留痕\((\d{4}-\d{2}-\d{2})\):(.*)$/,
    (m) => `服务器:${m[1]} 的轮因当月花费到帽被拒启动(拒启留痕,未花钱)。下一步:${RED_ADVICE.budgetRefused}。`],
  [/^(\S+) NEEDS\.md 读不到\((.*)\)$/,
    (m) => `服务器:${plainClock(m[1])}(服务器时间)的${plainKind(m[1])}里,需求清单 NEEDS.md 读不到(${m[2]})——发现轮的需求缺口面这轮是空的。下一步:${RED_ADVICE.needsMissing}。`], // #528 返工(评审建议 2)
  [/^(\S+) 已接源目录读不到\((.*)\)$/,
    (m) => `服务器:${plainClock(m[1])}(服务器时间)的${plainKind(m[1])}里,已接源目录读不到(${m[2]})——发现轮的「已接入源」面这轮是空的,候选宇宙少了一整块。下一步:${RED_ADVICE.sourcesDirMissing}。`], // #584;叫法统一「已接源目录」(2026-11-28 返工评审建议 1)
  [/^影子树增轮:(\S+)(\(影子 cron 应已停\))?$/,
    (m) => `服务器:影子目录冒出了新轮 ${m[1]}——切流后影子定时任务应该已停,增轮=还有东西在跑。下一步:${RED_ADVICE.shadowNew}。`],
  [/^(\S+) finding 出口触发\(findings=(\d+)\)$/,
    (m) => `服务器:${plainClock(m[1])}(服务器时间)的${plainKind(m[1])}里,金标巡检发现 ${m[2]} 个异常(finding)——有 IP 的查询结果和标准答案对不上。下一步:${RED_ADVICE.findingExit}。`],
  [/^(\S+) gates\.json 缺\(窗内龄>1h,无在跑解释\)$/,
    (m) => `服务器:${plainClock(m[1])}(服务器时间)的${plainKind(m[1])}跑了但没留下成绩单(gates.json 缺)——多半中途崩了。下一步:${RED_ADVICE.serverNoGates}。`],
  [/^(\S+) 信封 !ok\(闸败:(.*)\)$/,
    (m) => `服务器:${plainClock(m[1])}(服务器时间)的${plainKind(m[1])}失败——没过 ${m[2].split("、").map(plainGate).join("、")}。下一步:${RED_ADVICE.serverGate}。`],
  // #475 返工(评审建议 4):failed 终态+门全绿的信封红(改前形状「闸败:?」失实)
  [/^(\S+) 信封 !ok\(终态 (\S+),门全绿\)$/,
    (m) => `服务器:${plainClock(m[1])}(服务器时间)的${plainKind(m[1])}自己报了失败(终态 ${m[2]}),但所有门都过了——失败原因没落在门面上。下一步:${RED_ADVICE.serverGate}。`],
  [/^服务器面读取失败:(.*)$/,
    (m) => `服务器:日报连不上服务器,读不到今天的轮数据(${m[1]})——读不到不等于一切正常。下一步:${RED_ADVICE.sshFail}。`],
  [/^窗内轮未读到信封:(.*)$/,
    (m) => `服务器:窗内有轮但没读到它的信封(${m[1]})。下一步:${RED_ADVICE.missedNote}。`],
  [/^月轮心跳龄 (\d+)h 超 30 天$/,
    (m) => `月轮:全源评测已经 ${Math.round(Number(m[1]) / 24)} 天没有成功跑完一轮(心跳龄 ${m[1]} 小时,超 30 天)。下一步:${RED_ADVICE.monthlyHeartbeat}。`],
  [/^月轮心跳读不到.*/,
    () => `月轮:服务器数据卷上找不到月轮心跳文件——月轮从来没成功推过心跳,或文件被删了。下一步:${RED_ADVICE.monthlyHeartbeat}。`],
  [/^质量契约上次运行 (\d+)h 前\(超 35 天\)$/,
    (m) => `质量契约:变异自检+事故回放已经 ${Math.round(Number(m[1]) / 24)} 天没跑了(上次运行 ${m[1]} 小时前,超 35 天)。下一步:${RED_ADVICE.qualityContract}。`],
  [/^质量契约从没跑过.*/,
    () => `质量契约:变异自检+事故回放从来没有跑过(一份报告都没有),融合核心没有变异基线。下一步:${RED_ADVICE.qualityContract}。`],
  [/^质量契约上次运行读不到$/,
    () => `质量契约:上次运行的报告目录读不到(读不到不等于没跑过,也不等于正常)。下一步:${RED_ADVICE.qualityContractUnreadable}。`],
];

// 单条红项 → 大白话(未命中规则=未知失败类型,兜底指路不编造)
export function plainRedItem(red, dateLabel) {
  for (const [re, fn] of RED_PLAIN_RULES) {
    const m = re.exec(String(red));
    if (m) return fn(m);
  }
  return `${red}。下一步:无现成建议——看 dev/ops-digest/${dateLabel}.md 红项附录与对应轮工件,交代理分诊。`;
}

// lark 推送版渲染(#383:标题/三段骨架同技术面,行文案大白话;≤30 行帽保留,单行可变长)
export function renderDigestPush({ dateLabel, server, local, reds, cadence }) {
  const timeMark = (r) => {
    const m = /^(?:\d{4}-\d{2}-\d{2}-)(\d{2})(\d{2})-/.exec(String(r.round_id || ""));
    return m ? `${m[1]}:${m[2]}${mark(r)}` : `${shortId(r.round_id)}${mark(r)}`;
  };
  const lines = [];
  lines.push(`# ip-radar 日报 ${dateLabel}${reds.length ? ` ⚠(${reds.length} 红项)` : ""}`);
  lines.push("");
  lines.push("## 服务器(健康+发现,24h 窗)");
  if (server.error) lines.push(`- ⚠ 连不上服务器,今天读不到服务器数据:${server.error}`);
  // #475:中止轮单列大白话注记行,不入成功账(分母同步排除,#430 fleet 同律);败闸照旧红项。
  const srvAborted = (server.rounds ?? []).filter((r) => r.status === "aborted");
  const health = (server.rounds ?? []).filter((r) => r.round_id.endsWith("-health") && r.status !== "aborted");
  const discover = (server.rounds ?? []).filter((r) => r.round_id.endsWith("-discover") && r.status !== "aborted");
  // #475 返工(评审必须改 2):「无轮」判在未过滤集合上(技术面同律,窗内轮全中止≠没轮跑)。
  if (!(server.rounds ?? []).length && !server.error) lines.push("- 今天没有轮跑");
  if (health.length)
    lines.push(`- 健康轮 ${health.filter((r) => r.ok === true).length}/${health.length} 正常:${health.map(timeMark).join("、")}(服务器时间)`);
  if (discover.length)
    lines.push(`- 发现轮 ${discover.filter((r) => r.ok === true).length}/${discover.length} 正常:${discover.map(timeMark).join("、")}(服务器时间)`);
  // #430 同律(#475):中止轮大白话单列一行(不判红不判绿,重跑与否交人裁)。
  if (srvAborted.length)
    lines.push(`- 服务器有 ${srvAborted.length} 轮没跑完就被停了(${srvAborted.map((r) => plainClock(r.round_id)).join("、")}(服务器时间);不算正常;有没过的门的话已经列进红项;要不要重跑请人工确认)`); // #475 返工(评审建议 3):轮 id 钟面=UTC,与技术面健康/发现行同标「(服务器时间)」
  // #383 大白话 + #384 issue 口径:候选提案已开 GitHub 工单(needs-triage)等人工裁决
  const issuesOpened = (server.rounds ?? []).reduce((s, r) => s + (r.issues_opened ?? 0), 0);
  const issuesFailed = (server.rounds ?? []).reduce((s, r) => s + (r.issues_failed ?? 0), 0);
  const issueCands = (server.rounds ?? []).flatMap((r) => r.issue_candidates ?? []);
  // #1653:同技术面——查重命中区分 + 清单截断 ⚠(大白话措辞)
  const dedupHits = (server.rounds ?? []).reduce((s, r) => s + (Array.isArray(r.issue_rows)
    ? r.issue_rows.filter((x) => x?.status === "exists" || x?.status === "exists_closed").length : 0), 0);
  const truncNote = (server.rounds ?? []).some((r) => r.list_truncated)
    ? ";⚠ 查重时票清单被截断,可能漏看更早的票" : "";
  lines.push(
    issuesOpened
      ? `- ${issuesOpened} 个候选源提案已开 GitHub 工单等人裁决:${issueCands.join("、")}${issuesFailed ? `;另有 ${issuesFailed} 条开票失败(见技术面留痕)` : ""}${truncNote}`
      : `- 没有新的候选源提案(issue 0 张${dedupHits ? `,查重命中 ${dedupHits} 条:这些候选已有票或此前裁过,没有重开` : ""}${issuesFailed ? `,但有 ${issuesFailed} 条开票失败` : ""})${truncNote}`,
  );
  // #528:转化行大白话面(与技术面同源同轮;needs 缺文件同行 ⚠;#584:registry 缺目录同行 ⚠)
  const latestD = [...discover].sort((a, b) => (a.round_id < b.round_id ? -1 : a.round_id > b.round_id ? 1 : 0)).at(-1);
  if (latestD?.discover_conv) {
    const c = latestD.discover_conv;
    lines.push(
      `- 发现轮转化(最近一轮 ${timeMark(latestD)}):搜了 ${c.search} 次网、读了 ${c.reads} 页,选出候选 ${c.candidates} 条、入队 ${c.enqueued} 条` +
        (c.needs_file_missing ? `;⚠ 需求清单(NEEDS.md)读不到(${missingFacePath(c.needs_file_missing)})` : "") +
        (c.sources_dir_missing ? `;⚠ 已接源目录读不到(${missingFacePath(c.sources_dir_missing)})` : ""), // 叫法统一「已接源目录」(2026-11-28 返工评审建议 1)
    );
  }
  // #563:候选大白话一行(有候选才出;零候选转化行已显「候选 0」,不重复;清单全文在落盘日报)
  // #960 修批 P1-3:入队即自动开工票;selected.txt 点头只为旧轮补开/开关关闭时有效
  const dCands = Array.isArray(latestD?.discover_candidates) ? latestD.discover_candidates : [];
  if (dCands.length)
    lines.push(
      `- 发现轮有 ${dCands.length} 条候选,入队即自动开工单:${dCands.map((c) => c.name ?? c.candidate).join("、")};selected.txt 点头只为旧轮补开或关闭自动开票时有效(详见落盘日报)`,
    );
  lines.push(
    `- 花费:近 24h ${fmtCny(server.ledger?.window_cost_cny ?? 0)},本月累计 ${fmtCny(server.ledger?.month_cost_cny ?? 0)}` +
      (server.refusals?.length ? `;另有 ${server.refusals.length} 次到帽拒启(见红项)` : ""),
  );
  lines.push((server.shadow_new ?? []).length ? `- ⚠ 影子目录出现新轮(见红项)` : "- 影子目录没有新轮,切流干净 ✓");
  if (server.missed_note) lines.push(`- ⚠ ${server.missed_note}(见红项)`);
  const srvOd = (server.overdue_rounds ?? []).filter((r) => r.ok === null).map((r) => plainClock(r.round_id));
  if (srvOd.length) lines.push(`- 昨天的轮还没收口(在跑或没成绩单,不算红):${srvOd.join("、")}`);
  lines.push("");
  lines.push("## 本机(演化+fleet)");
  const ev = local.evolve ?? {};
  const evRounds = ev.rounds ?? [];
  const r0 = evRounds[0];
  lines.push(
    `- 演化:${ev.halted ? "⚠ 已自停(见红项)" : `还在跑(连续没赚头 ${ev.stall_rounds ?? 0}/3)`}` +
      `${r0 ? `,今天 ${plainClock(r0.round_id)} 的轮${r0.ok === true ? "跑完 ✓" : r0.ok === false ? `失败(${r0.code ?? "?"},见红项)` : "还没收口"}` : ",今天没有轮"}` +
      (typeof ev.spend_total_cny === "number" ? `;本月花费 ${fmtCny(ev.spend_total_cny)}/帽 ${fmtCny(EVOLVE_CAP_CNY)}` : ""),
  );
  const adds = local.add_rounds ?? [];
  if (!adds.length) lines.push("- 自动加源:今天没有轮");
  else {
    const adm = adds.find((r) => r.monthly_admission)?.monthly_admission;
    const run = adds.filter((r) => r.status !== "aborted"); // #430:中止单列一行,不入成功账(分母同步排除)
    const aborted = adds.filter((r) => r.status === "aborted");
    lines.push(
      `- 自动加源 ${run.filter((r) => r.ok === true).length}/${run.length} 成功:${run.map(timeMark).join("、")}` +
        (adm ? `;本月加源花费 ${fmtCny(adm.spend)}/帽 ${fmtCny(adm.cap)}` : ""),
    );
    // #430:中止轮单列一行(大白话面;不判红不判绿,重跑与否交人裁)。
    if (aborted.length)
      lines.push(`- 自动加源:有 ${aborted.length} 轮没跑完就被停了(${aborted.map((r) => plainClock(r.round_id)).join("、")};不算成功;有没过的门的话已经列进红项;要不要重跑请人工确认)`);
  }
  const localOd = [
    ...(local.evolve?.overdue_rounds ?? []).filter((r) => r.ok === null).map((r) => `${plainClock(r.round_id)}(演化)`),
    ...(local.overdue_add_rounds ?? []).filter((r) => r.ok === null).map((r) => `${plainClock(r.round_id)}(fleet)`),
  ];
  if (localOd.length) lines.push(`- 昨天的轮还没收口(在跑或没成绩单,不算红):${localOd.join("、")}`);
  if (cadence?.lines?.length) {
    lines.push("");
    lines.push("## 节拍");
    lines.push(...cadence.lines);
  }
  if (reds.length) {
    lines.push("");
    lines.push("## 红项");
    const shown = reds.slice(0, MAX_LINES - lines.length - 2);
    for (const r of shown) lines.push(`- ⚠ ${plainRedItem(r, dateLabel)}`);
    if (reds.length > shown.length)
      lines.push(`- …另 ${reds.length - shown.length} 条见 dev/ops-digest/${dateLabel}.md`);
  }
  return { title: `ip-radar 日报 ${dateLabel}${reds.length ? " ⚠" : ""}`, body: lines.join("\n") };
}

// P2-3:push 失败要显形——apprise 失败/缺席 → exitCode=1(oneshot 不自动重试语义
// 不变,失败显形为 failed unit 交人看 journal);skip=静音律(env 未配置)不算失败。
export function pushExitCode(status) {
  return status === "failed" || status === "channel_missing" ? 1 : 0;
}

// —— IO 面 ——

// 单次 ssh 拉全量(限流友好):轮目录三日 glob(48h 扫描带跨到的 UTC 日期,P1-3)+
// 逐轮 gates/exits/enqueue + 发现轮四件(d1/d2/d4/09-budget,#528 转化四数真源)+
// 台账 + queue + 影子树清单。行标记协议:标记行 `__XXX__` 起节;
// 轮体八行(逐轮 gates/state(#475 终态真源)/exits/enqueue + #528 发现轮四件 d1/d2/d4/09-budget;tr -d "\n" 压单行——pretty JSON
// 的换行是排版字节,压掉不伤语义,字符串值内换行本就是 \n 转义)。内层 sh 单引号律:
// 脚本体只含双引号。
const SSH_INNER = [
  "echo __ROUNDS__; ls /app/data/ops/rounds 2>/dev/null;",
  'for p in /app/data/ops/rounds/"$(date -u +%Y-%m-%d)"-* /app/data/ops/rounds/"$(date -u -d @"$(( $(date -u +%s) - 86400 ))" +%Y-%m-%d)"-* /app/data/ops/rounds/"$(date -u -d @"$(( $(date -u +%s) - 172800 ))" +%Y-%m-%d)"-*; do',
  '  [ -d "$p" ] || continue; echo "__ROUND__${p##*/}";',
  '  echo "__GATES__$(cat "$p/gates.json" 2>/dev/null | tr -d "\\n")";',
  '  echo "__STATE__$(cat "$p/state.json" 2>/dev/null | tr -d "\\n")";', // #475:终态 status(抓取面同批,缺文件=空串→null 不猜)
  '  echo "__EXITS__$(cat "$p/08-anchor-sweep-exits.json" 2>/dev/null | tr -d "\\n")";',
  '  echo "__ENQUEUE__$(cat "$p/enqueue-issues.json" 2>/dev/null | tr -d "\\n")";',
  // #528:发现轮转化四数真源四件(健康轮缺文件=空串,解析面 null 不猜)
  '  echo "__D1__$(cat "$p/d1-scan.json" 2>/dev/null | tr -d "\\n")";',
  '  echo "__D2__$(cat "$p/d2-shortlist.json" 2>/dev/null | tr -d "\\n")";',
  '  echo "__D4__$(cat "$p/d4-enqueue.json" 2>/dev/null | tr -d "\\n")";',
  '  echo "__CANDS__$(cat "$p/candidates.json" 2>/dev/null | tr -d "\\n")";', // #563:发现轮候选清单件(健康轮/旧轮缺文件=空串,null 不猜)
  '  echo "__BUDGET__$(cat "$p/09-budget.json" 2>/dev/null | tr -d "\\n")";',
  "done;",
  `echo __LEDGER__; cat ${OPS_LEDGER} 2>/dev/null;`,
  `echo __GFLEDGER__; cat ${OPS_GATE_FAIL_LEDGER} 2>/dev/null;`,
  `echo __SHADOW__; ls ${SHADOW_ROUNDS} 2>/dev/null;`,
  // #550:月轮心跳 mtime(容器 /app/data/eval-heartbeat;月轮 scripts/monthly_eval.sh 写,
  // 生产 _alerts 只认 mtime 同一文件)。stat 失败=空值(读不到,不算绿)
  `echo "__HEARTBEAT__$(stat -c %Y /app/data/eval-heartbeat 2>/dev/null)";`,
].join("\n");

// 导出(#528 返工评审建议 7):八标记解析是纯文本逻辑,单测可钉(标记名写错一个字符
// 生产上就会显 0 且与真 0 不可分);样本测试在 scripts/test_daily_digest.mjs。
export function parseSshSections(text) {
  const sections = new Map();
  let cur = null;
  for (const line of String(text).split("\n")) {
    if (line.startsWith("__ROUND__")) {
      cur = `ROUND:${line.slice("__ROUND__".length).trim()}`;
      sections.set(cur, { gates: null, state: null, exits: null, enqueue: null, d1: null, d2: null, d4: null, budget: null, cands: null });
    } else if (line.startsWith("__GATES__")) {
      if (cur?.startsWith("ROUND:")) sections.get(cur).gates = line.slice("__GATES__".length);
    } else if (line.startsWith("__STATE__")) { // #475
      if (cur?.startsWith("ROUND:")) sections.get(cur).state = line.slice("__STATE__".length);
    } else if (line.startsWith("__EXITS__")) {
      if (cur?.startsWith("ROUND:")) sections.get(cur).exits = line.slice("__EXITS__".length);
    } else if (line.startsWith("__ENQUEUE__")) {
      if (cur?.startsWith("ROUND:")) sections.get(cur).enqueue = line.slice("__ENQUEUE__".length);
    } else if (line.startsWith("__D1__")) {
      if (cur?.startsWith("ROUND:")) sections.get(cur).d1 = line.slice("__D1__".length);
    } else if (line.startsWith("__D2__")) {
      if (cur?.startsWith("ROUND:")) sections.get(cur).d2 = line.slice("__D2__".length);
    } else if (line.startsWith("__D4__")) {
      if (cur?.startsWith("ROUND:")) sections.get(cur).d4 = line.slice("__D4__".length);
    } else if (line.startsWith("__CANDS__")) { // #563:发现轮候选清单件
      if (cur?.startsWith("ROUND:")) sections.get(cur).cands = line.slice("__CANDS__".length);
    } else if (line.startsWith("__BUDGET__")) {
      if (cur?.startsWith("ROUND:")) sections.get(cur).budget = line.slice("__BUDGET__".length);
    } else if (line.startsWith("__HEARTBEAT__")) {
      sections.set("HEARTBEAT", [line.slice("__HEARTBEAT__".length)]); // #550 单行标记:值同行
    } else if (/^__(ROUNDS|LEDGER|SHADOW|GFLEDGER)__\s*$/.test(line)) {
      cur = line.slice(2, -2);
      sections.set(cur, []);
    } else if (cur && sections.has(cur) && !cur.startsWith("ROUND:")) {
      sections.get(cur).push(line);
    }
  }
  return sections;
}

const parseJsonOrNull = (s) => {
  if (!s) return null;
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
};

async function readServerFace(nowMs) {
  const remote = `docker exec ${SSH_CONTAINER} sh -c '${SSH_INNER.replace(/'/g, "")}'`;
  const res = await execFileP("ssh", [SSH_HOST, remote], { timeout: 60_000, maxBuffer: 16 * 1024 * 1024 });
  if (!res.ok)
    return { error: (res.stderr || res.error?.message || "ssh 非零退出").split("\n")[0].slice(0, 120) };

  const sec = parseSshSections(res.stdout);
  const allRoundIds = (sec.get("ROUNDS") ?? []).map((s) => s.trim()).filter(Boolean);
  // P1-3:48h 扫描带分带——窗内正常入 rounds,旧带入 overdue_rounds(终局补报)。
  const { window: winIds, overdue: odIds } = splitScanBands(allRoundIds, nowMs);
  const rounds = [];
  const overdue_rounds = [];
  for (const [key, body] of sec) {
    if (!key.startsWith("ROUND:")) continue;
    const id = key.slice("ROUND:".length);
    const disc = { scan: parseJsonOrNull(body.d1), shortlist: parseJsonOrNull(body.d2), d4: parseJsonOrNull(body.d4), budget: parseJsonOrNull(body.budget), cands: parseJsonOrNull(body.cands) }; // #563:候选清单件同批 cat
    if (winIds.includes(id)) rounds.push(summarizeServerRound(id, parseJsonOrNull(body.gates), parseJsonOrNull(body.exits), parseJsonOrNull(body.enqueue), disc, parseJsonOrNull(body.state)));
    else if (odIds.includes(id)) overdue_rounds.push(summarizeServerRound(id, parseJsonOrNull(body.gates), parseJsonOrNull(body.exits), parseJsonOrNull(body.enqueue), disc, parseJsonOrNull(body.state)));
  }
  const ledgerRows = parseLedgerRows((sec.get("LEDGER") ?? []).join("\n"));
  // #1632 评审 P2:NO-SEARCH 连续轮数(账本尾部同族连续行,与轮写侧 tailStreak 同口径;缺文件/坏 JSON=0 不猜)
  const gfRows = parseJsonOrNull((sec.get("GFLEDGER") ?? []).join("\n"))?.rows;
  const no_search_streak = searchUnavailableStreak(Array.isArray(gfRows) ? gfRows : []);
  const shadowIds = (sec.get("SHADOW") ?? []).map((s) => s.trim()).filter(Boolean);
  const utcDate = (ms) => new Date(ms).toISOString().slice(0, 10);
  const windowDates = [utcDate(nowMs), utcDate(nowMs - WINDOW_MS)];
  const ledger = ledgerReadings(ledgerRows, {
    windowRoundIds: new Set(rounds.map((r) => r.round_id)),
    windowDates,
    month: utcDate(nowMs).slice(0, 7),
  });
  // 两日 glob 漏检兜底(容器 date 兼容性面):全量清单有窗内轮但没读到 → 注记(不猜红)。
  const missed = allRoundIds.filter(
    (id) => inWindow(id, nowMs, { utcOffsetMin: 0 }) && !rounds.some((r) => r.round_id === id),
  );
  return {
    rounds,
    overdue_rounds,
    ledger,
    refusals: ledger.refusals,
    no_search_streak, // #1632 评审 P2:连续 NO-SEARCH 轮数(renderDigest 转化行透出)
    shadow_new: shadowNewRounds(shadowIds),
    missed_note: missed.length ? `窗内轮未读到信封:${missed.join("、")}` : null,
    // #550 节拍:月轮心跳 mtime(秒→ms;读不到/非数字=null,不算绿)
    heartbeat_mtime_ms: (() => {
      const raw = (sec.get("HEARTBEAT") ?? [""])[0].trim();
      const s = Number(raw);
      return Number.isFinite(s) && raw !== "" ? s * 1000 : null;
    })(),
  };
}

function readJsonSafe(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function listRoundIds(dir, suffix) {
  try {
    return fs
      .readdirSync(dir)
      .filter((id) => id.endsWith(suffix))
      .sort();
  } catch {
    return [];
  }
}

// #752 ③ 修批评审建议6:月轮自 dispatch(#752)起在独立 worktree
// .worktrees/monthly-eval 里跑,质量件(quality-report-*.json)落 worktree;
// 主检出的 backend/data/eval/monthly 不再增长,只读它会 35 天后假红。
// 候选序:worktree 在场优先,缺席退主检出(旧检出/未建 worktree 不假红)。
export function qualityMonthlyDirs(root) {
  return [
    path.join(root, ".worktrees", "monthly-eval", "backend", "data", "eval", "monthly", "model"),
    path.join(root, "backend", "data", "eval", "monthly", "model"),
  ];
}

// 按候选序取第一个可读目录里的最新 quality-report-*.json mtime(#550 节拍
// 锚)。ENOENT 退下一个候选;最后一个也缺 = 「从没跑过」(never,合法);
// 其余读错(权限等)= 读不到(quality_unreadable,#550 评审建议改6:
// 无证据≠清白)。
export function readQualityFace(root, dirs = qualityMonthlyDirs(root)) {
  let quality_mtime_ms = null;
  let quality_unreadable = false;
  for (let i = 0; i < dirs.length; i++) {
    try {
      const qnames = fs.readdirSync(dirs[i])
        .filter((n) => /^quality-report-\d{8}-\d{6}\.(json|md)$/.test(n));
      for (const n of qnames) {
        const t = fs.statSync(path.join(dirs[i], n)).mtimeMs;
        if (t > (quality_mtime_ms ?? 0)) quality_mtime_ms = t;
      }
      break; // 第一个可读的候选定锚,不再往下混读(宁少算,勿多算)
    } catch (err) {
      if (err?.code !== "ENOENT") {
        quality_unreadable = true;
        break;
      }
    }
  }
  return { quality_mtime_ms, quality_unreadable };
}

function readLocalFace(root, nowMs) {
  const cst = { utcOffsetMin: CST_OFFSET_MIN };
  const evolveState = readJsonSafe(path.join(root, "dev/evolution/state.json"));
  const evolveSpend = readJsonSafe(path.join(root, "dev/evolution/spend.json"));
  const evolveRoundsDir = path.join(root, "dev/evolution/rounds");
  const domains = Object.values(evolveState?.domains ?? {});
  // P1-3:48h 扫描带分带——窗内正常入 rounds,旧带入 overdue_rounds(终局补报)。
  const { window: evolveWindowIds, overdue: evolveOverdueIds } = splitScanBands(
    listRoundIds(evolveRoundsDir, "-evolve"),
    nowMs,
    cst,
  );
  const evolve = {
    halted: domains.some((d) => d.halted),
    stall_rounds: Math.max(0, ...domains.map((d) => d.stall_rounds ?? 0)),
    last_round_id: domains.map((d) => d.last_round_id).find(Boolean) ?? null,
    spend_total_cny: typeof evolveSpend?.total_cny === "number" ? evolveSpend.total_cny : null,
    rounds: evolveWindowIds.reverse().map((id) => {
      const env = readJsonSafe(path.join(evolveRoundsDir, id, "envelope.json"));
      return summarizeEvolveRound(env ?? { round_id: id }); // 无信封=在跑轮,ok:null 不算红
    }),
    overdue_rounds: evolveOverdueIds.reverse().map((id) => {
      const env = readJsonSafe(path.join(evolveRoundsDir, id, "envelope.json"));
      return summarizeEvolveRound(env ?? { round_id: id });
    }),
  };
  const addRoundsDir = path.join(root, "docs/ops/rounds");
  const { window: addWindowIds, overdue: addOverdueIds } = splitScanBands(
    listRoundIds(addRoundsDir, "-add"),
    nowMs,
    cst,
  );
  const add_rounds = addWindowIds.map((id) =>
    summarizeAddRound(
      id,
      readJsonSafe(path.join(addRoundsDir, id, "state.json")),
      readJsonSafe(path.join(addRoundsDir, id, "gates.json")),
    ),
  );
  const overdue_add_rounds = addOverdueIds.map((id) =>
    summarizeAddRound(
      id,
      readJsonSafe(path.join(addRoundsDir, id, "state.json")),
      readJsonSafe(path.join(addRoundsDir, id, "gates.json")),
    ),
  );
  // #550 节拍:质量契约上次运行 = 最新 quality-report-*.json 的 mtime(--quality-contract
  // 落 backend/data/eval/monthly/model/,contract.py run_contract)。目录读不了与
  // 「没文件」分开显形(读不到≠从没跑过,无证据≠清白)。候选目录序见
  // qualityMonthlyDirs(#752 ③修批评审建议6:月轮改走独立 worktree 后
  // 质量件落 worktree,主检出台本变陈旧——否则 35 天后假红)。
  const { quality_mtime_ms, quality_unreadable } = readQualityFace(root);
  return { evolve, add_rounds, overdue_add_rounds,
           quality_mtime_ms, quality_unreadable };
}

// apprise 推送:--body 走 execFile 参数数组(无 shell,免转义;body ≤30 行远小于
// ARG_MAX)。装机目标 apprise v2.2.0 无 --body-file 旗标(2026-11-20 实测;原评审
// 「--body-file 免转义」判定据此订正)。exec 可注入=测试钉 argv 形状用。
export async function pushLark(title, body, log, exec = execFileP) {
  const urls = String(process.env.IP_RADAR_ALERT_URLS ?? "").split(/,\s*|\s+/).filter(Boolean);
  if (!urls.length) {
    log("推送跳过:IP_RADAR_ALERT_URLS 未配置(静音律,evolution exits 同律)");
    return { status: "skip" };
  }
  const candidates = ["apprise", path.join(os.homedir(), ".local/bin/apprise")];
  for (const cmd of candidates) {
    const res = await exec(cmd, ["--title", title, "--body", body, ...urls], {
      timeout: 30_000,
      maxBuffer: 1024 * 1024,
    });
    if (res.ok) {
      log(`已推送 lark(apprise=${cmd},URL ×${urls.length})`);
      return { status: "posted" };
    }
    if (res.error?.code !== "ENOENT") {
      log(`apprise 失败(rc=${res.error?.code ?? "?"}):${res.stderr.slice(0, 160)}`);
      return { status: "failed" };
    }
  }
  log("apprise 不在 PATH 也无 ~/.local/bin/apprise(ENOENT)");
  return { status: "channel_missing" };
}

async function main() {
  const args = process.argv.slice(2);
  const push = args.includes("--push");
  const rootIdx = args.indexOf("--root");
  const root =
    rootIdx >= 0 ? path.resolve(args[rootIdx + 1]) : path.resolve(fileURLToPath(import.meta.url), "..", "..");
  const nowMs = Date.now();
  const dateLabel = new Date(nowMs + CST_OFFSET_MIN * 60_000).toISOString().slice(0, 10);

  const server = await readServerFace(nowMs);
  const local = readLocalFace(root, nowMs);
  const reds = collectRedItems({ server, local });
  if (server.missed_note) reds.push(server.missed_note);
  // #550 节拍两行:红项入 reds(lark 推送面/红项计数同管道);ssh 整体失败时心跳
  // 只出注记不出红(读取失败已另有红项,同一证据不双计)。
  const cadence = summarizeCadence({
    heartbeatMtimeMs: server.heartbeat_mtime_ms,
    heartbeatReadError: Boolean(server.error),
    qualityMtimeMs: local.quality_mtime_ms,
    qualityUnreadable: local.quality_unreadable,
    nowMs,
  });
  reds.push(...cadence.reds);
  const { fileBody } = renderDigest({ dateLabel, server, local, reds, cadence });
  const pushFace = renderDigestPush({ dateLabel, server, local, reds, cadence }); // #383:lark 吃大白话版

  const digestDir = path.join(root, "dev/ops-digest");
  fs.mkdirSync(digestDir, { recursive: true });
  const outFile = path.join(digestDir, `${dateLabel}.md`);
  fs.writeFileSync(outFile, `${fileBody}\n`); // 落盘=技术面全量版(证据面不漂移,#383 双面律)
  console.log(pushFace.body);
  console.log(
    `\n[落盘] ${outFile}(lark 推送版 ${pushFace.body.split("\n").length}/${MAX_LINES} 行,技术面入档${reds.length ? `;附录全量 ${reds.length} 条红` : ""})`,
  );
  if (push) {
    // push 面吃大白话版(行数帽),不吃落盘技术全量版——两版本分开出(双面律)。
    const res = await pushLark(pushFace.title, pushFace.body, console.error);
    process.exitCode = pushExitCode(res.status); // P2-3:失败显形(oneshot 不自动重试)
  } else console.log("[模式] dry-run(未推送;推送=--push)");
  // 红项=日报内容而非脚本失败(票面:红项入标题交人裁)。退出码:红项恒 0;非零仅
  // 两处=脚本自身异常(exit 3)/推送失败(P2-3,apprise 失败或缺席显形 failed unit)。
}

// 测试 import 纯函数面;CLI 直跑才走 main(node --test 不触发 main)。
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(e);
    process.exit(3);
  });
}
