// tools/enqueue-issues.mjs — 发现轮 ENQUEUE 出口:先出候选清单件给所有者筛,选中的再开票
// (票 #563;#528 所有者裁决 2026-11-28「没点头不开票」)。
// 背景:#384 时代出口=达标候选自动开 needs-triage 工单;#563 起 ENQUEUE 相位改落
// **候选清单件两形**(轮目录 candidates.json 机读 + candidates.md 人读表:名称/链接/渠道/
// 排他率估值/四道门结果/证据指针/理由),**不再自动开票**;所有者在轮目录 selected.txt
// 点头(一行一个候选名或 URL,# 注释),下一轮发现轮 ENQUEUE 相位扫旧轮清单件,被选中
// 且未开过的才走 ghIssueCreate 开票。点头入口=「选中文件」是 #562 七件之 3 的推荐项,
// 所有者可改(操作三行见 ops/agent-v2/SHADOW-RUNBOOK.md §已切流)。
//
// 复用通道:ops/pipeline-core/tools/measurement.mjs ghIssueCreate(#184 出口件;#348 修法 A
// repo 定向)——gh CLI 面,GH_TOKEN 鉴权经容器 env 继承(v1 C4 白名单,#364 切流律),
// 目标仓=env OPS_GH_REPO(#348:容器快照仓无 remote 须显式定向;空=gh 从 cwd remote 推导)。
//
// 纪律(票面钉死;#384 三条全保留,#563 只改触发面):
//   · fail-soft:开票出口任何失败/异常(无 token、gh 缺席、gh 非零)**不得把轮打成
//     fail**——轮主体健康=ok;每条 rc+错误摘要落轮目录 enqueue-issues.json(成功也落,
//     审计面;原子写沿 _ops_store 判例)。d4-enqueue.json/清单件写败仍 fail-closed(证据
//     不灭失优先于轮成功,同 v1 ENQUEUE 旧律)。enqueue-issues.json 保留审计面:清单
//     时代 issues_opened 恒 0、加 candidates_file 字段指向清单件(#563)。
//   · faux 零外发:modelFace=faux(--fixtures 罐装轮)清单件照写(纯本地)但零 spawn
//     (faux provider 同律;OPS_SWEEP_DRY_RUN 影子零外发同精神)。
//   · emit 守卫(resume 防重开,finding-exit.mjs #184 同律):工件先记 phase=emitting
//     再外发、终记 emitted;同轮重入见 emitting/emitted 一律不重开(崩溃窗内外发状态
//     不可知,宁少算交人工核对——issue 重复开可人关,漏开可下轮补);守卫触发不重写
//     工件(已开全稿存活=证据不灭失)。
//   · 判据分类单源:classifyEnqueue 自 v1 steps.mjs import(三判据=代码常量,模型无权改;
//     d4-enqueue.json 写面与 v1 ENQUEUE 逐字段同形——golden 对拍核心工件面不变)。
//   · 无证据即无话:许可/更新频率/规模三栏在 SHORTLIST 七键(d2)里没有,发现轮不下载
//     量不出——清单件留空并注明「由加源轮实测填」,不让模型编(AGENTS 哲学 2)。
import fs from "node:fs";
import path from "node:path";
import { execFile as execFileCb } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { ghIssueCreate } from "../../pipeline-core/tools/measurement.mjs"; // #184/#348 既有 issue 通道(REST 新造面=禁)
import { ARTIFACTS as A } from "../../pipeline-core/artifacts.mjs"; // 工件名表单源(#202 C1:写出/读面禁手抄)
import { classifyEnqueue, ENQUEUE_EXCLUSIVITY_GATE } from "../../pipeline-core/pipeline/steps.mjs"; // #384 提取:三判据分类单源
import { parseRoster } from "../bench/roster.mjs"; // 名册 dump 行解析单源(#563 第 4 件同享;leak-check/score 同源)

const execFileP = promisify(execFileCb);
export const ENQUEUE_ISSUES_ARTIFACT = "enqueue-issues.json"; // v2 侧新工件名单源(本模块;daily-digest 经轮目录路径读)
export const SELECTED_FILE = "selected.txt"; // 点头文件名(#563;轮目录内;#562 七件之 3 推荐入口,所有者可改)
// 三栏留空注(#563:许可/更新频率/规模不在 SHORTLIST 七键,发现轮不下载量不出——无证据即无话)
export const UNMEASURED_NOTE = "发现轮不下载:许可/更新频率/规模由加源轮实测填";

const j = (p) => { try { return JSON.parse(fs.readFileSync(p, "utf8")); } catch { return null; } };
const writeJson = (p, obj) => fs.writeFileSync(p, JSON.stringify(obj, null, 2) + "\n"); // v1 steps.mjs writeJson 同形(pretty 2 空格+尾换行)
const writeAtomic = (p, obj) => { // 原子写(沿 _ops_store 判例;审计面 enqueue-issues.json 用)
  fs.writeFileSync(`${p}.tmp`, JSON.stringify(obj, null, 2) + "\n");
  fs.renameSync(`${p}.tmp`, p);
};
// markdown 表格单元格消毒(换行/竖线会断表;人读面排版字节,不伤语义)
const cell = (v) => String(v ?? "").replace(/\r?\n/g, " ").replace(/\|/g, "\\|").trim() || "—";

// issue 草稿(纯函数,测试直钉;finding-exit.mjs findingIssueDraft 同式)。字段只取
// d2/d3 工件实有面——无证据即无话,不虚构「预估行数」等管线不存在的读数。
// selectedFile(#563):点头清扫路径传入,正文加一行「所有者已在 <文件> 选中」。
export function candidateIssueDraft({ roundId, row, c = null, m = null, selectedFile = null } = {}) {
  const flagged = Array.isArray(row?.reasons) && row.reasons.length === 1 && row.reasons[0] === "exclusivity"; // #358 FLAG 面(排他率单项不过+质量案声明)
  const title = `[source] ${row?.candidate ?? "?"} 发现轮候选(${roundId})`;
  const body = [
    "## 来源步",
    `ENQUEUE(发现轮候选出口;#563 起=所有者在 selected.txt 点头后才开票,未选中不开;判据=证据存在性/排他率≥${ENQUEUE_EXCLUSIVITY_GATE}/阳性对照可执行三过${flagged ? "——本条为 FLAG 面:排他率单项不过但 notes 声明同维度质量案(#358 同维度不拒收律,人裁终局)" : ""};判据在代码不在 prompt,模型无权改)`,
    ...(selectedFile ? [`- 选中:所有者已在 ${selectedFile} 点头(#562 七件之 3 推荐入口;#563/#528 没点头不开票)`] : []),
    "",
    "## 候选",
    `- 名称:${c?.name ?? row?.name ?? "?"}`,
    `- URL:${c?.url ?? "(无)"}`,
    `- 渠道:${c?.source_channel ?? "?"}`,
    `- 排他率估值:${m?.exclusivity_estimate ?? c?.exclusivity_estimate ?? "?"}(SHORTLIST 估值,MEASURE 无改估权;门槛≥${ENQUEUE_EXCLUSIVITY_GATE})`,
    `- 逐字引用:${c?.quote ?? "(无)"}`,
    `- 证据指针:${c?.evidence_ptr ?? "?"}`,
    `- 理由:${c?.notes ?? "(无)"}`,
    "",
    "## 证据指针",
    `- 短表工件:ops/rounds/${roundId}/${A.DISCOVER_SHORTLIST}`,
    `- 测量工件:ops/rounds/${roundId}/${A.DISCOVER_MEASURE}(证据存在性=${m?.evidence_local_ok ?? "?"};阳性对照=${m?.control_executable ?? "?"})`,
    `- 候选清单件:ops/rounds/${roundId}/${A.DISCOVER_CANDIDATES_JSON}(#563 机读形;人读表=${A.DISCOVER_CANDIDATES_MD})`,
    `- 入队工件:ops/rounds/${roundId}/${A.DISCOVER_ENQUEUE}`,
    `- 出口记录:ops/rounds/${roundId}/${ENQUEUE_ISSUES_ARTIFACT}`,
    "",
    "处置:needs-triage 人裁终局;通过后人手走加源流程(ops/agent-v2 add 轮 + add-lift.mjs 手动 lift)。出口面禁自动接源。",
  ].join("\n");
  return { title, body, labels: ["needs-triage"] };
}

// ── 候选清单件(#563 核心;单独可合)─────────────────────────────────────────
// rows = classifyEnqueue 的 enqueued+flagged(PROPOSE 行的全部面);字段只取 d2/d3 实有面。
// gatesByCand:Map<slug, {exclusivity,stale,publisher,echo}> —— #563 第 4 件机械化产物;
// 缺(机械化未接/名册不可得)时四道门栏如实「未量」。
const FLAGGED = (row) => Array.isArray(row?.reasons) && row.reasons.length === 1 && row.reasons[0] === "exclusivity";
export function buildCandidatesJson({ roundId, rows = [], shBy, mBy, gatesByCand = null, generatedAt = new Date().toISOString() }) {
  return {
    round_id: roundId,
    generated_at: generatedAt,
    selected_file: SELECTED_FILE, // 点头文件(轮目录相对;digest/RUNBOOK 同名引用)
    note: UNMEASURED_NOTE, // 三栏留空注(表头同文)
    n: rows.length,
    candidates: rows.map((row) => {
      const c = shBy.get(String(row?.name ?? "").toLowerCase());
      const m = mBy.get(String(row?.candidate ?? ""));
      return {
        candidate: row.candidate,
        name: row.name,
        url: c?.url ?? null,
        source_channel: c?.source_channel ?? null,
        quote: c?.quote ?? null,
        evidence_ptr: c?.evidence_ptr ?? null,
        exclusivity_estimate: m?.exclusivity_estimate ?? c?.exclusivity_estimate ?? null,
        notes: c?.notes ?? null,
        classification: FLAGGED(row) ? "flagged" : "enqueued", // #358 FLAG 面=排他率单项不过+质量案声明
        reasons: Array.isArray(row?.reasons) ? row.reasons : [],
        gates: gatesByCand?.get(String(row?.candidate ?? "")) ?? null, // #563 第 4 件;null=未量
      };
    }),
  };
}
// 四道门栏文本(JSON gates 缺=未量;#563 第 4 件接入后由 discoverGates 产物替换)
export function gateCellText(g, key) {
  if (!g || !g[key]) return `未量(理由:四道门机械化未接入或名册不可得,#563 第 4 件)`;
  const { verdict, detail } = g[key];
  return verdict === "pass" ? "PASS" : verdict === "flag" ? `FLAG(${cell(detail)})` : `未量(${cell(detail)})`;
}
export function renderCandidatesMd(doc) {
  const lines = [
    `# 发现轮候选清单(${doc.round_id})`,
    "",
    `> 所有者筛选用。点头办法:在本轮目录建 \`${doc.selected_file}\`,一行一个候选名(或 URL),\`#\` 开头为注释;下一轮发现轮 ENQUEUE 相位对被选中的开 needs-triage 工单,**没点头不开票**。格式见 ops/agent-v2/SHADOW-RUNBOOK.md(点头入口=#562 七件之 3 推荐项,所有者可改)。`,
    `> ${doc.note}。`,
    "",
    "| 名称 | 链接 | 渠道 | 排他率估值 | 四道门结果 | 证据指针 | 理由 |",
    "|---|---|---|---|---|---|---|",
  ];
  for (const c of doc.candidates) {
    const gates = c.gates;
    const gateCol = gates
      ? ["exclusivity", "stale", "publisher", "echo"].map((k) => `${k} ${gateCellText(gates, k)}`).join(";")
      : "未量(理由:四道门机械化未接入或名册不可得,#563 第 4 件)";
    lines.push(`| ${cell(c.name)} | ${cell(c.url)} | ${cell(c.source_channel)} | ${c.exclusivity_estimate ?? "—"} | ${gateCol} | ${cell(c.evidence_ptr)} | ${cell(c.notes)} |`);
  }
  lines.push("");
  return lines.join("\n");
}
export function writeCandidateList({ roundId, dir, rows, shBy, mBy, gatesByCand = null }) {
  const doc = buildCandidatesJson({ roundId, rows, shBy, mBy, gatesByCand });
  writeJson(path.join(dir, A.DISCOVER_CANDIDATES_JSON), doc); // 机读形(fail-closed:写败异常上传=证据不灭失)
  fs.writeFileSync(path.join(dir, A.DISCOVER_CANDIDATES_MD), renderCandidatesMd(doc)); // 人读表
  return { n: doc.n, candidates_file: A.DISCOVER_CANDIDATES_JSON, candidates_md: A.DISCOVER_CANDIDATES_MD };
}

// ── 四道硬门机械化(#563 第 4 件;判据锚 = .pi/skills/discover-intel-sources/SKILL.md
// 「Hard gates」表,对拍测试 discover-gates.test.mjs 把四行判据原文铸进夹具钉漂移)──
// 纪律:发现轮不下载,能算的才算(SKILL:无实测数字不得 REJECT);不能算如实「未量」,
// 实测归加源轮(`python -m ipdb._eval --exclusive`)。verdict ∈ pass|flag|unmeasured
// (机械化门永不 REJECT——REJECT 是人裁终局,#528「没点头不开票」)。
const GH_HOST_RE = /(^|\.)(github\.com|githubusercontent\.com|github\.io)$/; // github 族(发布者=owner 段;SKILL:裸 download_host 不算——raw.githubusercontent.com 12 行共享)
const normHost = (h) => String(h ?? "").toLowerCase().replace(/^www\./, "");
// 候选 URL(或名册裸 host)→ { host, segs };解析败返 null。裸 host(名册行)无路径。
const parseUrlish = (urlOrHost) => {
  const t = String(urlOrHost ?? "").trim();
  if (!t || t === "-") return null;
  if (/^https?:\/\//i.test(t)) {
    try { const u = new URL(t); return { host: normHost(u.hostname), segs: u.pathname.split("/").filter(Boolean) }; } catch { return null; }
  }
  return { host: normHost(t.split("/")[0]), segs: [] };
};
// 发布者(SKILL「Publisher already integrated」判据:repo owner/organization/project 相同才算
// 同发布者,**不是裸 download_host 相等**——raw.githubusercontent.com 被 12 名册行共享,主机
// 相等会假杀;github 族取 owner 段,专属主机取主机名本体)
export function publisherOf(urlOrHost) {
  const u = parseUrlish(urlOrHost);
  if (!u) return null;
  if (GH_HOST_RE.test(u.host)) return u.segs[0] ? u.segs[0].toLowerCase() : null;
  return u.host;
}
// 上游根(回声门的发现轮侧代理:名册 dump 无上游列/republishes 面——深度回声(独立发布者
// 转载同一上游)发现轮量不出,由加源轮排他率实测兜底(SKILL:无实测最多 FLAG)。
// 本函数=download_host 派生的「上游根」:github 族 host+owner/repo 两段(名册裸 host 无路径
// → null 不可比);专属主机归一 www. 后取主机名本体(名册行只有 host 列,路径段不可达)。
export function upstreamRootOf(urlOrHost) {
  const u = parseUrlish(urlOrHost);
  if (!u) return null;
  if (GH_HOST_RE.test(u.host)) return u.segs.length >= 2 ? `${u.host}/${u.segs[0].toLowerCase()}/${u.segs[1].toLowerCase()}` : null;
  return u.host;
}
export function discoverGates(candidate, m, rosterRows) {
  const gate = (verdict, detail) => ({ verdict, detail });
  // ① 排他率(ENQUEUE_EXCLUSIVITY_GATE ≥0.25 估值面;SKILL 同名门:无实测数字不得 REJECT,
  //    本门只 PASS/FLAG;实测=加源轮 `python -m ipdb._eval --exclusive`)
  const est = m?.exclusivity_estimate ?? candidate?.exclusivity_estimate ?? null;
  const exclusivity = typeof est === "number" && Number.isFinite(est)
    ? (est >= ENQUEUE_EXCLUSIVITY_GATE
      ? gate("pass", `估值 ${est} ≥ 门槛 ${ENQUEUE_EXCLUSIVITY_GATE}(SHORTLIST 估值面;实测由加源轮 python -m ipdb._eval --exclusive)`)
      : gate("flag", `估值 ${est} < 门槛 ${ENQUEUE_EXCLUSIVITY_GATE}(SHORTLIST 估值面;SKILL:无实测不得拒,最多 FLAG——实测由加源轮)`))
    : gate("unmeasured", "缺 SHORTLIST 排他率估值(测量面无改估权,勿虚构)");
  // ② 停更门(SKILL「Sunset/frozen feed」:数据内时间戳 >30 天,或发布面 30 天无提交/更新
  //    且跨日两次取数无变化)——判据全部要下载数据/看发布面,发现轮不下载,MEASURE 工件
  //    也无鲜活度字段(d3 results 实测只有 evidence/url_read/control/exclusivity)→ 恒未量
  const stale = gate("unmeasured", "发现轮不下载(无数据内时间戳/无跨日两次取数/无发布面提交),30 天判据不可算——由加源轮实测");
  // ③ 同发布者门
  const pub = publisherOf(candidate?.url);
  const rows = Array.isArray(rosterRows) ? rosterRows : null;
  let publisher;
  if (!rows || !rows.length) publisher = gate("unmeasured", "名册不可得(取数失败/faux 面/名册空)——无证据即无话,不装 PASS");
  else if (!pub) publisher = gate("unmeasured", "候选无 URL,发布者不可比");
  else {
    const hits = rows.filter((r) => publisherOf(r?.host) === pub).map((r) => r.name);
    const ghUnc = rows.filter((r) => publisherOf(r?.host) === null).length; // 名册 github 族行(裸 host 无 owner 路径)
    const candGh = GH_HOST_RE.test(parseUrlish(candidate?.url)?.host ?? "");
    publisher = hits.length
      ? gate("flag", `同发布者:名册源 ${hits.slice(0,5).join("、")}(SKILL「Publisher already integrated」:repo owner/organization 相同;是扩既有源 SIGNALS 候选,不是新源;裸 download_host 相等不算——raw.githubusercontent.com 共享主机已按 owner 段拆)`)
      : (candGh && ghUnc)
        ? gate("unmeasured", `候选是 github 族(owner=${pub});名册 github 族 ${ghUnc} 行无路径,owner 级同发布者比对不可达——由加源轮/人裁核(宁少算,不装 PASS)`)
        : gate("pass", `与名册 ${rows.length} 行发布者无重合(${pub}${ghUnc ? `;github 族 ${ghUnc} 行无路径不可比` : ""})`);
  }
  // ④ 回声门(同上游根;SKILL「~100% overlap」:无实测只能 FLAG)
  const root = upstreamRootOf(candidate?.url);
  let echo;
  if (!rows || !rows.length) echo = gate("unmeasured", "名册不可得(取数失败/faux 面/名册空)——无证据即无话,不装 PASS");
  else if (!root) echo = gate("unmeasured", "候选无 URL 或上游根不可派生,回声不可比");
  else {
    const hits = rows.map((r) => ({ name: r?.name, root: upstreamRootOf(r?.host) })).filter((x) => x.root && x.root === root).map((x) => x.name);
    echo = hits.length
      ? gate("flag", `同上游根 ${root}:名册源 ${hits.slice(0,5).join("、")}(深度回声=转载关系,发现轮量不出——由加源轮 python -m ipdb._eval --exclusive 排他率实测兜底;SKILL:无实测不得拒,最多 FLAG)`)
      : gate("pass", `与名册可派生上游根无重合(${root});深度回声(转载关系)仍由加源轮 python -m ipdb._eval --exclusive 实测兜底`);
  }
  return { exclusivity, stale, publisher, echo };
}
// 名册取数(#563 第 4 件;add-lift.mjs:295 判例同命令):python -m ipdb._registry --roster
// (OPS_EVAL_PY 缺省回退 python3——容器 PYTHONPATH=/app/backend 任意目录可跑,deploy cron
// 面已显式 export;解释器坏/超时/名册空 → null=两门如实「未量」,不炸轮)。bench/roster.mjs
// parseRoster 共享解析器(行形 name|category|download_host|fields[|sublists];无上游列)。
export async function loadRosterRows({ repoRoot, env = process.env, exec = execFileP, modelFace = "real" } = {}) {
  if (modelFace === "faux") return null; // faux 零 spawn 纪律(纯本地清单件照写)
  const here = path.dirname(fileURLToPath(import.meta.url));
  const root = typeof repoRoot === "string" ? path.resolve(repoRoot) : path.resolve(here, "..", "..", ".."); // 工具在 ops/agent-v2/tools/,仓根三级上
  const py = String(env.OPS_EVAL_PY ?? "python3").trim() || "python3"; // spawn-contract 表内键(名字沿用 eval 面)
  try {
    const r = await exec(py, ["-m", "ipdb._registry", "--roster"],
      { cwd: path.join(root, "backend"), timeout: 120_000, maxBuffer: 16 * 1024 * 1024 }); // add-lift 同参
    return parseRoster(r.stdout);
  } catch { return null; } // fail-soft:名册不可得 ≠ 轮炸;清单件如实「未量」
}

// ENQUEUE 相位步(v2 变体;benchScan 先例):分类(d4 与 v1 逐字段同形)→ **清单件出口
// (#563,不再自动开票)** → 旧轮点头清扫(fail-soft)。返回 { issues_opened, ... } 供
// scriptPhase 记 checkpoint(信封 issues_opened=本轮实际开票数,点扫产物)——开票出口
// 永不因外发失败炸轮;清单件写败 fail-closed(异常上传,discover-round handler 终态)。
export async function enqueueStageIssueExit(ctx) {
  const shortlist = j(path.join(ctx.dir, A.DISCOVER_SHORTLIST)) ?? { candidates: [] };
  const measure = j(path.join(ctx.dir, A.DISCOVER_MEASURE)) ?? { results: [] };
  const { enqueued, skipped, flagged } = classifyEnqueue(shortlist, measure);
  // d4 写面与 v1 ENQUEUE 逐字段同形(键序含;golden 对拍核心工件);写败=fail-closed infra
  writeJson(path.join(ctx.dir, A.DISCOVER_ENQUEUE), { round_id: ctx.roundId, generated_at: new Date().toISOString(),
    gate_exclusivity: ENQUEUE_EXCLUSIVITY_GATE, enqueued, skipped, flagged, n_enqueued: enqueued.length, n_skipped: skipped.length, n_flagged: flagged.length });
  const rows = [...enqueued, ...flagged]; // 清单件写全部面:主路径+#358 FLAG 面(证据永不灭失)
  const shBy = new Map((shortlist.candidates ?? []).map((c) => [String(c?.name ?? "").toLowerCase(), c]));
  const mBy = new Map((measure.results ?? []).map((r) => [String(r?.candidate ?? ""), r]));
  // #563 第 4 件:四道硬门机械化(SKILL Hard gates 表可算面;ctx.rosterRows=测试缝,同 repoRoot 先例)
  const rosterRows = ctx.rosterRows !== undefined
    ? ctx.rosterRows
    : await loadRosterRows({ repoRoot: ctx.repoRoot, env: ctx.env ?? process.env, exec: ctx.exec, modelFace: ctx.modelFace });
  const gatesByCand = new Map(rows.map((row) => [String(row?.candidate ?? ""),
    discoverGates(shBy.get(String(row?.name ?? "").toLowerCase()) ?? {}, mBy.get(String(row?.candidate ?? "")) ?? {}, rosterRows)]));
  const written = writeCandidateList({ roundId: ctx.roundId, dir: ctx.dir, rows, shBy, mBy, gatesByCand }); // #563 核心出口
  // 审计件:issues_opened 恒 0(清单时代),candidates_file 指向清单件(#563);原子写
  const faux = ctx.modelFace === "faux";
  const record = {
    round_id: ctx.roundId, model_face: ctx.modelFace ?? "real", status: "skip",
    reason: faux
      ? "faux_zero_emit(--fixtures 罐装轮零网络零外发;清单件照写纯本地,#563)"
      : "no_auto_emit(出口改候选清单件,所有者 selected.txt 点头后才开票,#563/#528)",
    issues_opened: 0, issues_failed: 0, issues: [],
    candidates_file: written.candidates_file, n_candidates: written.n,
  };
  writeAtomic(path.join(ctx.dir, ENQUEUE_ISSUES_ARTIFACT), { ...record, phase: "candidates" });
  // 点头清扫(#563 第 3 件):扫旧轮 selected.txt,被选中且未开过的开票(fail-soft:
  // 任何异常不炸轮;faux 面零 spawn)。信封 issues_opened=本轮实际开票数(点扫产物)。
  let sweep = { status: "skip", reason: "faux_zero_emit(点扫零外发;清单件/选中文件均纯本地,#563)", issues_opened: 0, issues_failed: 0, rounds: [] };
  if (!faux) {
    try {
      sweep = await sweepSelectedRounds({ opsRoot: ctx.opsRoot, currentRoundId: ctx.roundId, modelFace: ctx.modelFace ?? "real", env: ctx.env ?? process.env, exec: ctx.exec });
    } catch (e) { // 防御面(理论不可达=同旧 fail-soft 律)
      sweep = { status: "error", reason: String(e?.message ?? e).slice(0, 200), issues_opened: 0, issues_failed: 0, rounds: [] };
    }
  }
  return { ...record, issues_opened: sweep.issues_opened, issues_failed: sweep.issues_failed, issues: sweep.rounds, sweep_status: sweep.status, sweep_reason: sweep.reason }; // 清单时代出口本体 issues_opened=0,计数据点扫
}

// ── 点头清扫(#563;点头入口=轮目录 selected.txt,#562 七件之 3 推荐项,所有者可改)──
// 选中文件格式:一行一个候选名(或 URL),# 开头注释;所有者写入即点头,下一轮发现轮
// ENQUEUE 相位扫旧轮清单件:被选中且 enqueue-issues.json 未记 created 的 → 开
// needs-triage 工单(正文带「所有者已在 <文件> 选中」);没选中不开;已开不重开
// (宁少算;选中了清单里没有的名字 → unmatched_selections 留痕,不猜不弃)。
export function parseSelections(text) {
  return String(text ?? "").split("\n").map((l) => l.replace(/#.*$/, "").trim()).filter(Boolean);
}
const dedupe = (xs) => [...new Set(xs.map(String))];
export async function sweepSelectedRounds({ opsRoot, currentRoundId = null, modelFace = "real", env = process.env, exec = execFileP } = {}) {
  const zero = { status: "skip", reason: null, issues_opened: 0, issues_failed: 0, rounds: [] };
  if (modelFace === "faux") return { ...zero, reason: "faux_zero_emit(点扫零外发;清单件/选中文件均纯本地,#563)" };
  const roundsDir = path.join(opsRoot, "rounds");
  let entries;
  try { entries = fs.readdirSync(roundsDir, { withFileTypes: true }); }
  catch { return { ...zero, reason: "rounds_dir_missing(轮目录读不到=零旧轮可扫,不猜)" }; }
  let opened = 0, failed = 0;
  const rounds = [];
  for (const ent of [...entries].sort((a, b) => (a.name < b.name ? -1 : 1))) {
    if (!ent.isDirectory() || ent.name === currentRoundId) continue; // 本轮清单刚落,点扫只看旧轮
    const dir = path.join(roundsDir, ent.name);
    const cands = j(path.join(dir, A.DISCOVER_CANDIDATES_JSON)); // 无清单件轮(旧时代/健康轮)=跳过
    if (!cands || !Array.isArray(cands.candidates) || !cands.candidates.length) continue;
    const selPath = path.join(dir, SELECTED_FILE);
    let selText = null;
    try { selText = fs.readFileSync(selPath, "utf8"); } catch { continue; } // 无选中文件=没点头(#528:不开票)
    const selLines = parseSelections(selText);
    if (!selLines.length) continue; // 空文件/全注释=没点名
    const prev = j(path.join(dir, ENQUEUE_ISSUES_ARTIFACT));
    const done = new Set((Array.isArray(prev?.issues) ? prev.issues : []).filter((x) => x?.status === "created").map((x) => String(x.candidate))); // 重复运行不重开
    const byKey = new Map();
    for (const c of cands.candidates) {
      if (c?.name) byKey.set(String(c.name).toLowerCase(), c);
      if (c?.url) byKey.set(String(c.url), c);
    }
    const selRows = [], unmatched = [];
    for (const line of selLines) {
      const c = byKey.get(line) ?? byKey.get(line.toLowerCase());
      if (c && !done.has(String(c.candidate))) selRows.push(c);
      else if (!c) unmatched.push(line);
    }
    const mergedUnmatched = dedupe([...(Array.isArray(prev?.unmatched_selections) ? prev.unmatched_selections : []), ...unmatched]);
    if (!selRows.length) {
      if (unmatched.length) { // 只有点空名的轮:留痕不改其余面(证据不灭失),不开票
        writeAtomic(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), { ...prev, unmatched_selections: mergedUnmatched });
        rounds.push({ round_id: ent.name, opened: 0, failed: 0, unmatched: unmatched.length, status: "skip" });
      }
      continue;
    }
    const r = await runEnqueueIssueExit({ roundId: ent.name, dir, modelFace, env, exec,
      rows: selRows.map((c) => ({ candidate: c.candidate, name: c.name, reasons: Array.isArray(c.reasons) ? c.reasons : [] })),
      shortlist: { candidates: selRows }, // candidates.json 行带七键全集,issue 草稿直取
      measure: { results: selRows.map((c) => ({ candidate: c.candidate, exclusivity_estimate: c.exclusivity_estimate ?? null,
        evidence_local_ok: !(c.reasons ?? []).includes("evidence"), control_executable: !(c.reasons ?? []).includes("control") })) },
      selectedFile: selPath,
      extraArtifact: mergedUnmatched.length ? { unmatched_selections: mergedUnmatched } : {} });
    opened += r.issues_opened ?? 0;
    failed += r.issues_failed ?? 0;
    rounds.push({ round_id: ent.name, opened: r.issues_opened ?? 0, failed: r.issues_failed ?? 0, unmatched: unmatched.length, status: r.status });
  }
  return { status: "done", reason: null, issues_opened: opened, issues_failed: failed, rounds };
}

// issue 出口编排(永不抛;三 skip 面+emit 守卫+逐条外发)。#563 起唯一调用方=点头清扫
// (旧轮 selected.txt 被选中的行);「把全部达标候选开票」的旧用法已从出口拿掉。
// selectedFile:点头路径传入,正文加「所有者已在 <文件> 选中」行;extraArtifact:调用方
// 追加面(如 unmatched_selections 留痕),随每次工件写合入;同轮 prev 工件的 candidates_file/
// n_candidates 在重写时保留(清单件指向是审计面,不因点扫重写丢失)。
// 返回记录同时是 enqueue-issues.json 体。
export async function runEnqueueIssueExit({ roundId, dir, rows = [], shortlist = null, measure = null,
  modelFace = "real", env = process.env, exec = execFileP, selectedFile = null, extraArtifact = {} } = {}) {
  const artifactPath = dir ? path.join(dir, ENQUEUE_ISSUES_ARTIFACT) : null;
  const record = { round_id: roundId, model_face: modelFace, status: null, reason: null, issues_opened: 0, issues_failed: 0, issues: [] };
  let prevExtra = {};
  if (artifactPath) {
    try {
      const prev = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
      if (prev?.round_id === roundId) {
        if (prev.candidates_file) prevExtra.candidates_file = prev.candidates_file; // #563 清单件指向不丢
        if (Number.isFinite(prev.n_candidates)) prevExtra.n_candidates = prev.n_candidates;
        // emit 守卫:同轮出口工件已记 emitting/emitted → 不重开(崩溃窗内外发状态不可知,宁少算
        // 交人工核对);不重写工件(已开全稿存活=证据不灭失,finding-exit M4 同律)。
        if (prev.phase === "emitting" || prev.phase === "emitted")
          return { ...record, status: "skip", reason: `emit_guard(出口工件已记 phase=${prev.phase};resume 防重开,不自动重开——人工核对,漏开下轮补)`,
            issues_opened: prev.issues_opened ?? 0, issues_failed: prev.issues_failed ?? 0, issues: [] };
      }
    } catch { /* 无工件=首程,照发 */ }
  }
  const writeArtifact = (extra = {}) => { if (!artifactPath) return;
    fs.writeFileSync(`${artifactPath}.tmp`, JSON.stringify({ ...prevExtra, ...record, ...extraArtifact, ...extra }, null, 2) + "\n");
    fs.renameSync(`${artifactPath}.tmp`, artifactPath); }; // 原子写(沿 _ops_store 判例;extraArtifact=点扫追加入面)
  const skip = (reason) => { record.status = "skip"; record.reason = reason; writeArtifact({ phase: "skip" }); return record; };
  if (!rows.length) return skip("candidates=0(无达标候选,出口不触发)");
  if (modelFace === "faux") return skip("faux_zero_emit(--fixtures 罐装轮零网络零外发;real 面才开票,#384)");
  // emit 守卫:同轮出口工件已记 emitting/emitted → 不重开(崩溃窗内外发状态不可知,宁少算
  // 交人工核对);不重写工件(已开全稿存活=证据不灭失,finding-exit M4 同律)。
  if (artifactPath) {
    try {
      const prev = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
      if (prev?.round_id === roundId && (prev.phase === "emitting" || prev.phase === "emitted"))
        return { ...record, status: "skip", reason: `emit_guard(出口工件已记 phase=${prev.phase};resume 防重开,不自动重开——人工核对,漏开下轮补)`,
          issues_opened: prev.issues_opened ?? 0, issues_failed: prev.issues_failed ?? 0, issues: [] };
    } catch { /* 无工件=首程,照发 */ }
  }
  const token = String(env.GH_TOKEN ?? env.GITHUB_TOKEN ?? "").trim(); // gh 面两键同收(gh CLI 自身鉴权序);生产=GH_TOKEN 容器 env 继承
  if (!token) return skip("no_token(GH_TOKEN 缺席=降级留痕不炸轮;生产=容器 env 继承 v1 C4 白名单,#364 切流律)");
  record.status = "emit";
  const ghRepo = String(env.OPS_GH_REPO ?? "").trim(); // #348 修法 A:容器快照仓无 remote 须显式定向;空=gh 从 cwd remote 推导(本地开发零变化)
  writeArtifact({ phase: "emitting" }); // 先记意图再外发(emit 守卫的崩溃窗依据)
  const shBy = new Map((shortlist?.candidates ?? []).map((c) => [String(c?.name ?? "").toLowerCase(), c]));
  const mBy = new Map((measure?.results ?? []).map((r) => [String(r?.candidate ?? ""), r]));
  for (const row of rows) {
    const draft = candidateIssueDraft({ roundId, row, c: shBy.get(String(row?.name ?? "").toLowerCase()), m: mBy.get(String(row?.candidate ?? "")), selectedFile });
    const r = await ghIssueCreate(draft, { exec, repo: ghRepo }); // 分类信封,永不抛(#184 律)
    if (r.ok) {
      record.issues.push({ candidate: row.candidate, status: "created", title: draft.title, ...(r.issue_url ? { issue_url: r.issue_url } : {}) });
      record.issues_opened += 1;
    } else {
      record.issues.push({ candidate: row.candidate, status: "failed", title: draft.title, code: r.error?.code ?? "?", reason: String(r.error?.reason ?? "").slice(0, 200) });
      record.issues_failed += 1;
    }
  }
  record.status = record.issues_failed ? "partial" : "emitted";
  writeArtifact({ phase: "emitted" });
  return record;
}
