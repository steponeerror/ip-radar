// tools/enqueue-issues.mjs — 发现轮 ENQUEUE 出口:候选清单件照写(证据不灭失)+ 达标候选
// 入队即自动开 needs-triage 工单(票 #958,所有者 2026-12-07 令「排队不是直接回去 github
// 上开票嘛」——改回 #384 旧律,推翻 #563/#528 的「点头后才开票」;旧轮 selected.txt 点扫
// 补开路径保留不动)。
// 背景:#384 时代出口=达标候选自动开票;#563 起 ENQUEUE 相位改落**候选清单件两形**
// (轮目录 candidates.json 机读 + candidates.md 人读表),自动开票撤,所有者在轮目录
// selected.txt 点头、下一轮点扫才开;#958 起自动开票回场(环境开关 OPS_DISCOVER_AUTO_ISSUE,
// 缺省开,="0" 回 #563 旧行为),开票前先列目标仓全量票(ghIssueListTitles,#958 修批:
// 客户端按标题前缀精确匹配,不依赖 --search 分词)查同候选:命中未关票=exists 不开;
// 命中已关票=exists_closed 不开(所有者关过的候选不每天重开,「测量建言,人裁终局」);
// 列表败照开=宁开不漏,token 缺席=skip 人话留痕(token 在 设置 → 供应商 → 其他凭据 → github 填,
// 经 _ops_rounds 注入 GH_TOKEN;容器 env 兜底链不变)。
//
// 复用通道:ops/pipeline-core/tools/measurement.mjs ghIssueCreate(#184 出口件;#348 修法 A
// repo 定向)——gh CLI 面,GH_TOKEN 鉴权经容器 env 继承(v1 C4 白名单,#364 切流律),
// 目标仓=env OPS_GH_REPO(#348:容器快照仓无 remote 须显式定向;空=gh 从 cwd remote 推导)。
//
// 纪律(票面钉死;#384 三条全保留,#563 只改触发面):
//   · fail-soft:开票出口任何失败/异常(无 token、gh 缺席、gh 非零)**不得把轮打成
//     fail**——轮主体健康=ok;每条 rc+错误摘要落轮目录 enqueue-issues.json(成功也落,
//     审计面;原子写沿 _ops_store 判例)。d4-enqueue.json/清单件写败仍 fail-closed(证据
//     不灭失优先于轮成功,同 v1 ENQUEUE 旧律)。enqueue-issues.json=审计面:faux/开关关面
//     issues_opened 恒 0、candidates_file 指向清单件(#563);自动面由 runEnqueueIssueExit
//     写全稿(#958;exists/exists_closed 行同入 issues[] 审计)。
//   · faux 零外发:modelFace=faux(--fixtures 罐装轮)清单件照写(纯本地)但零 spawn
//     (faux provider 同律;OPS_SWEEP_DRY_RUN 影子零外发同精神)。
//   · emit 守卫(resume 防重开,finding-exit.mjs #184 同律;#563 修批收窄):工件先记
//     phase=emitting 再外发、终记 emitted;重入**只拦 emitting**(崩溃窗,外发状态
//     不可知,宁少算交人工核对);emitted 不拦——已开的由点扫 done 集(按 created)
//     跳过,未开的(增量点头/失败重试)下轮点扫自动补(#563 评审 P1-1:旧守卫把
//     emitted 也拦,增量点名与失败重试被整个吞掉);守卫触发不重写工件(已开全稿
//     存活=证据不灭失)。
//   · 判据分类单源:classifyEnqueue 自 v1 steps.mjs import(三判据=代码常量,模型无权改;
//     d4-enqueue.json 写面与 v1 ENQUEUE 逐字段同形——golden 对拍核心工件面不变)。
//   · 无证据即无话:许可/更新频率/规模三栏在 SHORTLIST 七键(d2)里没有,发现轮不下载
//     量不出——清单件留空并注明「由加源轮实测填」,不让模型编(AGENTS 哲学 2)。
import fs from "node:fs";
import path from "node:path";
import { execFile as execFileCb } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { ghIssueCreate, ghIssueListTitles } from "../../pipeline-core/tools/measurement.mjs"; // #184/#348 既有 issue 通道 + #958 修批全量票清单(纪律 = 不绕开 gh 直连 api.github.com;经 gh api 走 REST 端点不算越线)
import { ARTIFACTS as A } from "../../pipeline-core/artifacts.mjs"; // 工件名表单源(#202 C1:写出/读面禁手抄)
import { readJsonLenient, writeJsonAtomic } from "../../pipeline-core/artifact-write.mjs"; // #1341:宽容读+原子写单源(坏 JSON 打一行 stderr 再回 null)
import { classifyEnqueue, ENQUEUE_EXCLUSIVITY_GATE } from "../../pipeline-core/pipeline/steps.mjs"; // #384 提取:三判据分类单源
import { parseRoster } from "../bench/roster.mjs"; // 名册 dump 行解析单源(#563 第 4 件同享;leak-check/score 同源)

const execFileP = promisify(execFileCb);
export const ENQUEUE_ISSUES_ARTIFACT = "enqueue-issues.json"; // v2 侧新工件名单源(本模块;daily-digest 经轮目录路径读)
export const SELECTED_FILE = "selected.txt"; // 点头文件名(#563;轮目录内;#562 七件之 3 推荐入口,所有者可改)
export const REJECT_ROSTER_FILE = "reject-roster.json"; // #1478 拒收名册文件名(单源;位置=跨轮记录同一目录,见 loadRejectRoster)
// #1478 拒收名册(#1478 现象:票标题带轮号,人工发现轮的拒收只写在调研文档里没票,自动开票
// 面无从知道——monosans_proxy_list 11-30 拒过、12-19 又开 #1435;scans_io 12-18 拒过、次日
// 又开 #1436)。名册=人工拒收的机读留痕,位置沿用 sweepSelectedRounds 跨轮记录的读处
// (<opsRoot>/rounds/,轮工件 enqueue-issues.json 同目录),文件名 REJECT_ROSTER_FILE;格式:
// { "rejected": [{ "candidate": <候选 slug>, "date": "YYYY-MM-DD", "reason": <一句话>,
//   "source": <调研文档路径或票号出处>, "issue": <票号或 null> }, ...] }。人工拒收(调研文档
// REJECT / 带 wontfix 标签的 [source] 票)都记进去;命中=不开票,出口工件留「已拒过(票号)」行。
// 所有者翻案(要收某个候选)= 自动面从名册删该行;旧轮 selected.txt 点扫点名即裁
// (点名是比名册更新的人裁,#1527 评审 P2-5)——名册也是人裁面,不搞例外白名单。
// 三栏留空注(#563:许可/更新频率/规模不在 SHORTLIST 七键,发现轮不下载量不出——无证据即无话)
export const UNMEASURED_NOTE = "发现轮不下载:许可/更新频率/规模由加源轮实测填";

// #1478 拒收名册取数(fail-soft 同 loadRosterRows 律:读不到/坏 JSON = 空名册,不拦开票面
// 也不炸轮——名册缺位只是退回 #1478 前行为,不制造新故障面)。键=候选 slug 小写。
// 生产读的是数据卷 DOCS_ROOT/ops(ops-cron-v2-discover.sh 设 OPS_ROOT=/app/data/ops、
// DOCS_ROOT=父目录 → /app/data/ops/rounds/reject-roster.json),**不是开发机 docs 仓**——
// .dockerignore 含 docs,镜像里没有仓内副本,部署不自动带名册;缺位可见性靠出口工件
// reject_roster 读数(#1527 评审 P1-3),读数面与行面同源一个函数(readRejectRoster)。
export function readRejectRoster({ opsRoot } = {}) {
  const file = opsRoot ? path.join(opsRoot, "rounds", REJECT_ROSTER_FILE) : null;
  if (!file || !fs.existsSync(file)) return { file, status: "missing", rows_n: 0, rows: [] };
  const raw = readJsonLenient(file); // #1527 评审 P3-8:直呼单源,不再经下方 const 别名
  if (raw == null) return { file, status: "bad", rows_n: 0, rows: [] };
  const arr = Array.isArray(raw?.rejected) ? raw.rejected : [];
  const rows = arr.filter((r) => r?.candidate).map((r) => ({
    candidate: String(r.candidate).toLowerCase(),
    date: r.date ?? null, reason: r.reason ?? null, source: r.source ?? null,
    // #1527 评审 P3-7:先 Number 再判——手写 "1435" 字符串票号不再静默丢成 null(留痕掉票号)
    issue: Number.isFinite(Number(r.issue)) && r.issue !== null && r.issue !== "" && typeof r.issue !== "boolean" ? Number(r.issue) : null,
  }));
  return { file, status: "ok", rows_n: rows.length, rows };
}
export function loadRejectRoster(opts) { return readRejectRoster(opts).rows; }

const j = readJsonLenient; // #1341:坏 JSON 打一行 stderr 再回 null(返回值同旧;宽容读单源)
const writeJson = writeJsonAtomic; // #1341:原子写单源(v1 steps.mjs writeJson 同形:pretty 2 空格+尾换行)
const writeAtomic = writeJsonAtomic; // #1341:原子写单源(旧自有 tmp+rename 收编;审计面 enqueue-issues.json 用)
// markdown 表格单元格消毒(换行/竖线会断表;人读面排版字节,不伤语义)
const cell = (v) => String(v ?? "").replace(/\r?\n/g, " ").replace(/\|/g, "\\|").trim() || "—";
// 渠道列人话映射(#563 修批评审 #20:candidates.md 是主人读的面,原始枚举直出不友
// 好);未知值原样透传(不编,#563 无证据即无话同律)
export const CHANNEL_LABELS = { needs: "需求台账", source_registry: "已接源注册表", web_search: "网络搜索" };
const channelLabel = (v) => CHANNEL_LABELS[String(v ?? "")] ?? String(v ?? "");

// issue 草稿(纯函数,测试直钉;finding-exit.mjs findingIssueDraft 同式)。字段只取
// d2/d3 工件实有面——无证据即无话,不虚构「预估行数」等管线不存在的读数。
// selectedFile(#563):点头清扫路径传入,正文加一行「所有者已在 <文件> 选中」。
export function candidateIssueDraft({ roundId, row, c = null, m = null, selectedFile = null } = {}) {
  const flagged = Array.isArray(row?.reasons) && row.reasons.length === 1 && row.reasons[0] === "exclusivity"; // #358 FLAG 面(排他率单项不过+质量案声明)
  const title = `[source] ${row?.candidate ?? "?"} 发现轮候选(${roundId})`;
  const body = [
    "## 来源步",
    `ENQUEUE(发现轮候选出口;#958 起入队即自动开票(#563/#528 点头律改回;OPS_DISCOVER_AUTO_ISSUE=0 可关回点头清扫);判据=证据存在性/独占率≥${ENQUEUE_EXCLUSIVITY_GATE}/阳性对照可执行三过${flagged ? "——本条为 FLAG 面:独占率单项不过但 notes 声明同维度质量案(#358 同维度不拒收律,人裁终局)" : ""};判据在代码不在 prompt,模型无权改)`,
    ...(selectedFile ? [`- 选中:所有者已在 ${selectedFile} 点头(#562 七件之 3 推荐入口;旧轮 selected.txt 点扫补开路径,#563)`] : []),
    "",
    "## 候选",
    `- 名称:${c?.name ?? row?.name ?? "?"}`,
    `- URL:${c?.url ?? "(无)"}`,
    `- 渠道:${c?.source_channel ?? "?"}`,
    `- 独占率估值:${m?.exclusivity_estimate ?? c?.exclusivity_estimate ?? "?"}(SHORTLIST 估值,MEASURE 无改估权;门槛≥${ENQUEUE_EXCLUSIVITY_GATE})`,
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
    `> 达标候选入队即自动开 needs-triage 工单(#958;OPS_DISCOVER_AUTO_ISSUE=0 可关)。点头办法(只为旧轮补开/开关关闭时):在本轮目录建 \`${doc.selected_file}\`,一行一个候选名(或 URL),\`#\` 开头为注释;下一轮发现轮 ENQUEUE 相位对被选中的补开。格式见 ops/agent-v2/SHADOW-RUNBOOK.md。`,
    `> ${doc.note}。门①(独占率)为 SHORTLIST 估值面,与入队判据同源(非实测,勿读成重复印证;实测归加源轮 python -m ipdb._eval --exclusive,#563 修批评审 #14)。`,
    "",
    "| 名称 | 链接 | 渠道 | 独占率估值 | 四道门结果 | 证据指针 | 理由 |",
    "|---|---|---|---|---|---|---|",
  ];
  for (const c of doc.candidates) {
    const gates = c.gates;
    const gateCol = gates
      ? ["exclusivity", "stale", "publisher", "echo"].map((k) => `${k} ${gateCellText(gates, k)}`).join(";")
      : "未量(理由:四道门机械化未接入或名册不可得,#563 第 4 件)";
    lines.push(`| ${cell(c.name)} | ${cell(c.url)} | ${cell(channelLabel(c.source_channel))} | ${c.exclusivity_estimate ?? "—"} | ${gateCol} | ${cell(c.evidence_ptr)} | ${cell(c.notes)} |`);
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
// github 族(发布者=owner 段;SKILL:裸 download_host 不算——raw.githubusercontent.com
// 12 行共享)。#563 修批:门侧家族判定收口单源 ghFamilyOf(下);本 RE 只留家族两主域,
// github.io 子域与 jsdelivr /gh 镜像在 ghFamilyOf 单独判(github.io 的 owner 在子域,
// 按 segs[0] 取会取到文件名,评审 #12;jsdelivr /gh 与 github 族同一发布内容,名册
// 现成反例 proxyscrape:_sources/proxyscrape.py url 在 cdn.jsdelivr.net/gh/…)。
// 判例表与 tasks/add-round.mjs:148 GITHUB_FAMILY_HOSTS(#337 F4)同源,**不直接
// import**——enqueue-issues→add-round→run-add→entry→discover-round 会成环,且
// add-round 顶层有 defineTask 注册副作用(单元测不该触发);两处漂移靠注释互指+各自
// 对拍钉。
const GH_HOST_RE = /(^|\.)(github\.com|githubusercontent\.com)$/;
// github 族判定(#563 修批,门侧单源):URL(或名册裸 host)→ { owner, root } | null。
// owner=发布者段(无路径/无段=null——名册家族裸行与裸 jsdelivr 行同此,进 ghUnc);
// root=owner/repo 上游根(不可派生=null);非 github 族返 null。
export function ghFamilyOf(urlOrHost) {
  const u = parseUrlish(urlOrHost);
  if (!u) return null;
  const host = u.host.replace(/^www\./, "");
  if (host === "github.io" || host.endsWith(".github.io")) { // Pages:owner 在子域(SKILL 同判据 repo owner/organization/project)
    return { owner: host === "github.io" ? null : host.split(".")[0].toLowerCase(), root: host };
  }
  if (GH_HOST_RE.test(host)) {
    return u.segs.length >= 2
      ? { owner: u.segs[0].toLowerCase(), root: `${host}/${u.segs[0].toLowerCase()}/${u.segs[1].toLowerCase()}` }
      : { owner: u.segs[0] ? u.segs[0].toLowerCase() : null, root: null };
  }
  if (host === "cdn.jsdelivr.net") { // /gh/<owner>/<repo>@<ver>/… 镜像=github 族同一发布内容(#563 评审 P1-3;repo 段去 @版本后取——free-proxy-list@main 判例)
    if (u.segs[0] !== "gh") return { owner: null, root: null }; // 裸 host 行:无 owner 路径,同家族裸行(进 ghUnc,不按裸 host 判)
    const repo = (u.segs[2] ?? "").split("@")[0].toLowerCase();
    return u.segs.length >= 3 && repo
      ? { owner: u.segs[1].toLowerCase(), root: `cdn.jsdelivr.net/gh/${u.segs[1].toLowerCase()}/${repo}` }
      : { owner: u.segs[1] ? u.segs[1].toLowerCase() : null, root: null };
  }
  return null;
}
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
  const f = ghFamilyOf(urlOrHost);
  if (f) return f.owner;
  const u = parseUrlish(urlOrHost);
  return u ? u.host : null;
}
// 上游根(回声门的发现轮侧代理:名册 dump 无上游列/republishes 面——深度回声(独立发布者
// 转载同一上游)发现轮量不出,由加源轮排他率实测兜底(SKILL:无实测最多 FLAG)。
// 本函数=download_host 派生的「上游根」:github 族 host+owner/repo 两段(名册裸 host 无路径
// → null 不可比);专属主机归一 www. 后取主机名本体(名册行只有 host 列,路径段不可达)。
export function upstreamRootOf(urlOrHost) {
  const f = ghFamilyOf(urlOrHost);
  if (f) return f.root;
  const u = parseUrlish(urlOrHost);
  return u ? u.host : null;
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
    : gate("unmeasured", "缺 SHORTLIST 独占率估值(测量面无改估权,勿虚构)");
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
    // 名册 github 族不可比行(#563 修批评审 #10):家族 host(github 族+裸 jsdelivr)且
    // publisher 派生不出(download_host='-' 不在内——它连 host 都没有,不进家族面)
    const ghUnc = rows.filter((r) => ghFamilyOf(r?.host) !== null && publisherOf(r?.host) === null).length;
    const candFam = ghFamilyOf(candidate?.url);
    publisher = hits.length
      ? gate("flag", `同发布者:名册源 ${hits.slice(0,5).join("、")}(SKILL「Publisher already integrated」:repo owner/organization 相同;是扩既有源 SIGNALS 候选,不是新源;裸 download_host 相等不算——共享主机按 owner 段拆,SKILL 判据原文 NOT a bare download_host match)`)
      : (candFam && ghUnc)
        ? gate("unmeasured", `候选是 github 族(owner=${pub});名册家族 ${ghUnc} 行无路径,owner 级同发布者比对不可达——由加源轮/人裁核(宁少算,不装 PASS;加源轮 VERIFY 的 rosterCollisions 按 urls 面兜底)`)
        : gate("pass", `与名册 ${rows.length} 行发布者无重合(${pub}${ghUnc ? `;github 族 ${ghUnc} 行无路径不可比` : ""})`);
  }
  // ④ 回声门(同上游根;SKILL「~100% overlap」:无实测只能 FLAG)
  const root = upstreamRootOf(candidate?.url);
  let echo;
  if (!rows || !rows.length) echo = gate("unmeasured", "名册不可得(取数失败/faux 面/名册空)——无证据即无话,不装 PASS");
  else if (!root) echo = gate("unmeasured", "候选无 URL 或上游根不可派生,回声不可比");
  else {
    // #563 修批(评审 P1-2):github 族候选 + 名册存在家族根不可派生行 → unmeasured
    // (旧实现 hits 只比可派生根,名册家族裸行全被滤掉 → hits 恒空 → 假 PASS;无证据即无话)
    const candFam = ghFamilyOf(candidate?.url);
    const unreach = rows.filter((r) => ghFamilyOf(r?.host) !== null && upstreamRootOf(r?.host) === null).length;
    if (candFam && unreach) {
      echo = gate("unmeasured", `候选是 github 族(root=${candFam.root ?? "不可派生"});名册家族 ${unreach} 行无路径,owner/repo 级比对不可达——由加源轮/人裁核(宁少算,不装 PASS)`);
    } else {
      const hits = rows.map((r) => ({ name: r?.name, root: upstreamRootOf(r?.host) })).filter((x) => x.root && x.root === root).map((x) => x.name);
      echo = hits.length
        ? gate("flag", `同上游根 ${root}:名册源 ${hits.slice(0,5).join("、")}(深度回声=转载关系,发现轮量不出——由加源轮 python -m ipdb._eval --exclusive 独占率实测兜底;SKILL:无实测不得拒,最多 FLAG)`)
        : gate("pass", `与名册可派生上游根无重合(${root}${unreach ? `;github 族 ${unreach} 行无路径不可比` : ""});深度回声(转载关系)仍由加源轮 python -m ipdb._eval --exclusive 实测兜底`);
    }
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

// ENQUEUE 相位步(v2 变体;benchScan 先例):分类(d4 与 v1 逐字段同形)→ 清单件出口
// (照写,证据不灭失)+ 自动开票(#958 改回;缺省开,OPS_DISCOVER_AUTO_ISSUE="0" = 旧行为
// 只写清单件+点头清扫;faux 面恒零外发)→ 旧轮点头清扫(fail-soft)。返回 { issues_opened, ... } 供
// scriptPhase 记 checkpoint(信封 issues_opened=本轮实际开票数=自动面+点扫;清单件写败
// fail-closed(异常上传,discover-round handler 终态)。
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
  // #563 第 4 件:四道硬门机械化(SKILL Hard gates 表可算面;ctx.rosterRows=测试缝,同 repoRoot 先例)。
  // #563 修批(评审 #16):无候选轮不取名册(120s 超时白付)——gatesByCand 本就空。
  const rosterRows = !rows.length ? null
    : ctx.rosterRows !== undefined
      ? ctx.rosterRows
      : await loadRosterRows({ repoRoot: ctx.repoRoot, env: ctx.env ?? process.env, exec: ctx.exec, modelFace: ctx.modelFace });
  const gatesByCand = new Map(rows.map((row) => [String(row?.candidate ?? ""),
    discoverGates(shBy.get(String(row?.name ?? "").toLowerCase()) ?? {}, mBy.get(String(row?.candidate ?? "")) ?? {}, rosterRows)]));
  const written = writeCandidateList({ roundId: ctx.roundId, dir: ctx.dir, rows, shBy, mBy, gatesByCand }); // #563 核心出口(#958 起清单件照写不变——证据永不灭失)
  // 审计件:faux/开关关面 issues_opened 恒 0、candidates_file 指向清单件;自动开票面由
  // runEnqueueIssueExit 接管写面(emitting→emitted 全稿)。原子写
  const faux = ctx.modelFace === "faux";
  const env = ctx.env ?? process.env;
  // #958 自动开票开关:缺省开;"0" = #563 旧行为(只写清单件+点头清扫)。faux 面恒零外发
  // (开关开着也不发——faux_zero_emit 纪律,#384;bench/faux 面零外发不破)。
  const auto = !faux && String(env.OPS_DISCOVER_AUTO_ISSUE ?? "").trim() !== "0";
  const record = {
    round_id: ctx.roundId, model_face: ctx.modelFace ?? "real", status: "skip",
    reason: faux
      ? "faux_zero_emit(--fixtures 罐装轮零网络零外发;清单件照写纯本地,#563)"
      : "no_auto_emit(OPS_DISCOVER_AUTO_ISSUE=0:出口只写清单件,旧轮 selected.txt 点头清扫保留,#563/#528/#958)",
    issues_opened: 0, issues_failed: 0, issues: [],
    candidates_file: written.candidates_file, n_candidates: written.n,
  };
  // #958 自动开票:token 缺席=人话 skip(候选清单件已写,填好后下一轮补开;token=设置 →
  // 供应商 → 其他凭据 → github,经 _ops_rounds 注入 GH_TOKEN,容器 env 兜底链不变);
  // 有 token 才走 emit 出口(rows 空=出口自身 skip 面,candidates_file/n_candidates 经
  // extraArtifact 合入不丢;auto=true 逐行先列全量票按标题前缀匹配:命中未关=exists 不开、
  // 命中已关=exists_closed 不开,列表败=照开留痕)。
  // 不预写 base 记录:emit 守卫拦 emitting 时出口不重写工件(崩溃窗已开全稿存活=证据不灭失),
  // 预写会把全稿覆掉。candidates_file/n_candidates 走 extraArtifact 随每次出口写合入。
  // #1478 拒收名册:ctx.rejectRoster=测试/调用缝(loadRosterRows 同先例);缺省从跨轮记录
  // 同目录(<opsRoot>/rounds/)读,读不到=空(退回 #1478 前行为)。读数面(file/status/
  // rows_n)随每次工件写合入(#1527 评审 P1-3:缺位可见,不静默退回);注入缝无文件可指,
  // status=injected 记行数。
  const rejRead = ctx.rejectRoster !== undefined
    ? { file: null, status: "injected", rows_n: Array.isArray(ctx.rejectRoster) ? ctx.rejectRoster.length : 0 }
    : readRejectRoster({ opsRoot: ctx.opsRoot });
  const rejectRoster = rejRead.rows;
  let run = null;
  if (auto) {
    const token = String(env.GH_TOKEN ?? env.GITHUB_TOKEN ?? "").trim();
    if (!token) {
      record.reason = "no_token(设置 → 供应商 → 其他凭据 → github 未填;候选清单件已写,填好后下一轮补开)";
      writeAtomic(path.join(ctx.dir, ENQUEUE_ISSUES_ARTIFACT), { ...record, phase: "candidates" });
    } else {
      run = await runEnqueueIssueExit({ roundId: ctx.roundId, dir: ctx.dir, rows, shortlist, measure,
        modelFace: ctx.modelFace ?? "real", env, exec: ctx.exec, auto: true, // 永不抛(#184 律)
        rejectRoster,
        extraArtifact: { candidates_file: written.candidates_file, n_candidates: written.n } });
    }
  } else {
    writeAtomic(path.join(ctx.dir, ENQUEUE_ISSUES_ARTIFACT), { ...record, phase: "candidates" });
  }
  // 点头清扫(#563 第 3 件):扫旧轮 selected.txt,被选中且未开过的开票(fail-soft:
  // 任何异常不炸轮;faux 面零 spawn)。信封 issues_opened=本轮点扫为**旧轮**开的票数
  // (#958 起自动面下本轮工件含本轮 own issues,信封 issues_opened=自动面+点扫合计;
  // 开关关/faux/无 token 面仍恒 0——开票记录在目标轮工件;#563 修批评审 #9 语义注释,替换过时的
  // 「崩溃重入由 emit 守卫回补」:重入防重开现在靠点扫 done 集,不再靠守卫回灌计数)。
  let sweep = { status: "skip", reason: "faux_zero_emit(点扫零外发;清单件/选中文件均纯本地,#563)", issues_opened: 0, issues_failed: 0, rounds: [] };
  if (!faux) {
    try {
      // #1527 评审 P2-5:点扫面不查名册——selected.txt 点名是比名册更新的人裁(点名即裁);
      // 名册只拦自动面。翻案口径:自动面 = 从名册删行,点扫面 = 点名即裁。
      sweep = await sweepSelectedRounds({ opsRoot: ctx.opsRoot, currentRoundId: ctx.roundId, modelFace: ctx.modelFace ?? "real", env: ctx.env ?? process.env, exec: ctx.exec });
    } catch (e) { // 防御面(理论不可达=同旧 fail-soft 律);修批评审 #8:至少 stderr 进度行留痕
      const msg = String(e?.message ?? e).slice(0, 200);
      try { ctx.log?.(`[enqueue] 点扫失败(fail-soft 留痕):${msg}`); } catch { /* log 面坏不掩盖原异常 */ }
      sweep = { status: "error", reason: msg, issues_opened: 0, issues_failed: 0, rounds: [] };
    }
  }
  // #563 修批(评审 #8):sweep 结果落盘本轮工件(sweep:{status,reason,rounds,unmatched})
  // ——点扫面旧实现只进信封 issues_opened,sweep_status/rounds[]/unmatched 全丢,扫了
  // 什么、为什么没开,任何面无痕(证据不灭失)。issues_opened 本体仍恒 0(评审 #9)。
  const sweepFace = { status: sweep.status, reason: sweep.reason, rounds: sweep.rounds,
    unmatched: sweep.rounds.reduce((s, r) => s + (r.unmatched ?? 0), 0) };
  // sweep 三键并入**当前盘上工件**:自动面=出口写过的 emitted 全稿(issues 合并面保留);
  // emit 守卫触发时出口不重写,盘上还是崩溃窗全稿——两种面都只追 sweep 键不覆(证据不灭失)。
  const onDisk = j(path.join(ctx.dir, ENQUEUE_ISSUES_ARTIFACT)) ?? record;
  // #960 修批 S5:emit 守卫触发原因追加进合并写的工件(guard_reason 键;round-report 报
  // status=emit 时原因可从工件读;只追加键,不重写冻结件已有面=证据不灭失)。
  writeAtomic(path.join(ctx.dir, ENQUEUE_ISSUES_ARTIFACT),
    { ...onDisk, candidates_file: written.candidates_file, n_candidates: written.n,
      sweep_status: sweep.status, sweep_reason: sweep.reason, sweep: sweepFace,
      reject_roster: { file: rejRead.file, status: rejRead.status, rows_n: rejRead.rows_n }, // #1527 评审 P1-3:名册读数入工件(生产缺位可见)
      ...(run?.reason?.startsWith("emit_guard") ? { guard_reason: run.reason } : {}) });
  // 信封:自动面=出口记录(round_id/status/reason/issues 行),issues_opened=自动面+点扫合计
  // (本轮实际开票数);开关关/faux/无 token 面=skip record(issues_opened 只计点扫,#563 语义)。
  const own = run ?? record;
  return { ...own, candidates_file: written.candidates_file, n_candidates: written.n,
    issues_opened: (run?.issues_opened ?? 0) + sweep.issues_opened,
    issues_failed: (run?.issues_failed ?? 0) + sweep.issues_failed,
    issues: run ? [...(run.issues ?? []), ...sweep.rounds] : sweep.rounds,
    sweep_status: sweep.status, sweep_reason: sweep.reason };
}

// ── 点头清扫(#563;点头入口=轮目录 selected.txt,#562 七件之 3 推荐项,所有者可改)──
// 选中文件格式:一行一个候选名(或 URL),# 开头注释;所有者写入即点头,下一轮发现轮
// ENQUEUE 相位扫旧轮清单件:被选中且 enqueue-issues.json 未记 created 的 → 开
// needs-triage 工单(正文带「所有者已在 <文件> 选中」);没选中不开;已开不重开
// (宁少算;选中了清单里没有的名字 → unmatched_selections 留痕,不猜不弃)。
export function parseSelections(text) {
  // #563 修批(评审 #17):只把行首(去空白后)# 当注释——URL 里的 # fragment 是
  // 地址的一部分,不当注释截断(截了 = unmatched,证据面丢行)
  return String(text ?? "").split("\n").map((l) => { const t = l.trim(); return t.startsWith("#") ? "" : t; }).filter(Boolean);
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
  // 跨轮重复(#563 修批评审 #7;#960 修批 P2-1 扩面):同候选已开过就不再开(票标题带各自
  // roundId,重开=同一候选计两张票)。先扫**全部**轮工件的已开面(created/exists/exists_closed
  // ——含本轮:自动面刚开的候选,旧轮 selected.txt 又点名同候选时不重开,评审 P2-1;
  // exists/exists_closed 同计入已开:已有票/已裁过都不重开);本轮点扫新开的在循环尾部即时入集。
  const crossDone = new Set();
  for (const ent of entries) {
    if (!ent.isDirectory()) continue;
    const p = j(path.join(roundsDir, ent.name, ENQUEUE_ISSUES_ARTIFACT));
    for (const x of Array.isArray(p?.issues) ? p.issues : [])
      if ((x?.status === "created" || x?.status === "exists" || x?.status === "exists_closed") && x?.candidate)
        crossDone.add(String(x.candidate).toLowerCase());
  }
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
      if (c?.candidate) byKey.set(String(c.candidate).toLowerCase(), c); // slug 键(#563 修批评审 #6:issue 标题用的就是 slug,主人照标题写不该 unmatched)
      if (c?.url) byKey.set(String(c.url), c);
    }
    const selRows = [], unmatched = [];
    let dupSkips = 0; // 点中了但跨轮已开(他轮 created)——留痕不开
    for (const line of selLines) {
      const c = byKey.get(line) ?? byKey.get(line.toLowerCase());
      if (!c) { unmatched.push(line); continue; }
      if (done.has(String(c.candidate))) continue; // 本轮已开,不重开
      if (crossDone.has(String(c.candidate).toLowerCase())) { dupSkips += 1; continue; } // 他轮已开,不重开(#563 修批评审 #7)
      selRows.push(c);
    }
    const mergedUnmatched = dedupe([...(Array.isArray(prev?.unmatched_selections) ? prev.unmatched_selections : []), ...unmatched]);
    if (!selRows.length) {
      if (unmatched.length) { // 只有点空名的轮:留痕不改其余面(证据不灭失),不开票
        writeAtomic(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), { ...prev, unmatched_selections: mergedUnmatched });
        rounds.push({ round_id: ent.name, opened: 0, failed: 0, unmatched: unmatched.length, status: "skip",
          reason: "unmatched_only(点名无一在清单;unmatched_selections 留痕不开票)" });
      } else if (dupSkips) { // 全是跨轮重复:不重开,rounds[] 留痕(修批评审 #1:任何面不留痕=被吞)
        rounds.push({ round_id: ent.name, opened: 0, failed: 0, unmatched: 0, status: "skip",
          reason: `dup_across_rounds(${dupSkips} 条他轮已开同候选,不重开)` });
      } else if (selLines.length) { // 点名全在本轮已开:不重开,留痕
        rounds.push({ round_id: ent.name, opened: 0, failed: 0, unmatched: 0, status: "skip",
          reason: "all_created(点名均已开票,不重开)" });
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
    for (const x of Array.isArray(r.issues) ? r.issues : []) // 本轮点扫新开的即时入跨轮集(同 sweep 内后扫的轮不重开)
      if (x?.status === "created" && x?.candidate) crossDone.add(String(x.candidate).toLowerCase());
    rounds.push({ round_id: ent.name, opened: r.issues_opened ?? 0, failed: r.issues_failed ?? 0, unmatched: unmatched.length, status: r.status, reason: r.reason ?? null }); // rounds[] 带 reason(#563 修批评审 #1:skip 面不留原因=被吞无痕)
  }
  return { status: "done", reason: null, issues_opened: opened, issues_failed: failed, rounds };
}

// issue 出口编排(永不抛;三 skip 面+emit 守卫+逐条外发)。#563 起调用方=点头清扫
// (旧轮 selected.txt 被选中的行);#958 起再加自动开票面(enqueueStageIssueExit 传
// auto=true:本轮达标候选入队即开,逐行先查目标仓未关同候选)。
// selectedFile:点头路径传入,正文加「所有者已在 <文件> 选中」行;extraArtifact:调用方
// 追加面(如 unmatched_selections / 清单件指向),随每次工件写合入;同轮 prev 工件的
// candidates_file/n_candidates/先程 issues[] 在重写时保留(审计面不因点扫重写丢失;
// #563 修批:issues 合并后 issues_opened=合并 created 总数)。emit 守卫只拦 emitting
// (崩溃窗);emitted 放行——重开防护:auto 面靠 ghIssueListTitles 全量票+客户端标题前缀
// 精确匹配(#958 修批:不依耆 --search 分词;命中未关=exists/已关=exists_closed 不开),
// 点扫面靠 done 集(本函数按调用方传入的 rows 发,不再自判已开);同轮重入先看本工件已记
// 行(#960 修批 P2-2,created/exists/exists_closed 短路)。
// 返回记录同时是 enqueue-issues.json 体。
export async function runEnqueueIssueExit({ roundId, dir, rows = [], shortlist = null, measure = null,
  modelFace = "real", env = process.env, exec = execFileP, selectedFile = null, extraArtifact = {}, auto = false,
  rejectRoster = null } = {}) {
  const artifactPath = dir ? path.join(dir, ENQUEUE_ISSUES_ARTIFACT) : null;
  const record = { round_id: roundId, model_face: modelFace, status: null, reason: null, issues_opened: 0, issues_failed: 0, issues: [] };
  let prevExtra = {};
  let prevDone = null; // #960 修批 P2-2:同轮已记 created/exists/exists_closed/rejected_roster 的候选集(重入短路;#1527 评审 P2-4 收 rejected_roster:崩溃重入不再给名册命中的候选追加重复行;不入 prevExtra=Set 不可 JSON)
  if (artifactPath) {
    try {
      const prev = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
      if (prev?.round_id === roundId) {
        if (prev.candidates_file) prevExtra.candidates_file = prev.candidates_file; // #563 清单件指向不丢
        if (prev.list_truncated) prevExtra.list_truncated = true; // #1653 review-1681 P1:截断告警键带回——同轮重入/点扫重入不调 listOnce,重写工件若不带回会把上一程的 list_truncated 抹掉(已记 exists 行是按截断清单判的,证据永不灭失)
        if (Number.isFinite(prev.n_candidates)) prevExtra.n_candidates = prev.n_candidates;
        if (Array.isArray(prev.issues) && prev.issues.length) { // 先程 issues 记录保留(#563 修批:emitted 不拦后,重试/增量点扫会重写工件——不合并会把先程 created 行抹掉,下轮会重开=证据灭失)
          prevExtra.issues = prev.issues;
          prevDone = new Set(prev.issues
            .filter((x) => x?.status === "created" || x?.status === "exists" || x?.status === "exists_closed" || x?.status === "rejected_roster")
            .map((x) => String(x?.candidate))); // #960 修批 P2-2;#1527 评审 P2-4 收 rejected_roster
        }
        // emit 守卫(#563 修批收窄,评审 P1-1):同轮出口工件已记 **emitting**(上程在逐条
        // 外发中崩溃,哪些开了不可知)→ 不重开(宁少算交人工核对);emitted 不拦——已开的
        // 由点扫 done 集跳过,未开的(增量点头/失败重试)走正常路径补开;守卫触发不重写
        // 工件(已开全稿存活=证据不灭失,finding-exit M4 同律),计数也不回灌(回 0)。
        if (prev.phase === "emitting")
          return { ...record, status: "skip", reason: `emit_guard(出口工件已记 phase=emitting:上程外发中断,哪些已开不可知——不自动重开,人工核对后手工补)`,
            issues_opened: 0, issues_failed: 0, issues: [] };
      }
    } catch { /* 无工件=首程,照发 */ }
  }
  const writeArtifact = (extra = {}) => { if (!artifactPath) return;
    const mergedIssues = [...(prevExtra.issues ?? []), ...record.issues]; // 先程+本程 issues 合并(证据永不灭失;#563 修批)
    writeJsonAtomic(artifactPath, { ...prevExtra, ...record, ...extraArtifact, ...extra,
      issues: mergedIssues, issues_opened: mergedIssues.filter((x) => x?.status === "created").length }); }; // #1341:原子写单源(旧自有 tmp+rename 收编;extraArtifact=点扫追加入面);issues_opened=合并后 created 总数
  const skip = (reason) => { record.status = "skip"; record.reason = reason; writeArtifact({ phase: "skip" }); return record; };
  if (!rows.length) return skip("candidates=0(无达标候选,出口不触发)");
  if (modelFace === "faux") return skip("faux_zero_emit(--fixtures 罐装轮零网络零外发;real 面才开票,#384)");
  const token = String(env.GH_TOKEN ?? env.GITHUB_TOKEN ?? "").trim(); // gh 面两键同收(gh CLI 自身鉴权序);生产=GH_TOKEN 容器 env 继承
  if (!token) return skip("no_token(GH_TOKEN 缺席=降级留痕不炸轮;生产=容器 env 继承 v1 C4 白名单,#364 切流律)");
  record.status = "emit";
  const ghRepo = String(env.OPS_GH_REPO ?? "").trim(); // #348 修法 A:容器快照仓无 remote 须显式定向;空=gh 从 cwd remote 推导(本地开发零变化)
  writeArtifact({ phase: "emitting" }); // 先记意图再外发(emit 守卫的崩溃窗依据)
  const shBy = new Map((shortlist?.candidates ?? []).map((c) => [String(c?.name ?? "").toLowerCase(), c]));
  const mBy = new Map((measure?.results ?? []).map((r) => [String(r?.candidate ?? ""), r]));
  const rejBy = new Map((Array.isArray(rejectRoster) ? rejectRoster : []).map((r) => [String(r?.candidate ?? "").toLowerCase(), r]));
  // #1547 review-1550-r2 P2-2:清单与候选行无关,一轮只取一次(真仓实测一次 23.5 秒,逐行重拉
  // = N×23.5 秒)。惰性:同轮重入全短路的轮不发查询(测试钉「零清单查询」);列表败照开不变。
  let listP = null;
  const listOnce = () => (listP ??= ghIssueListTitles({}, { exec, repo: ghRepo }));
  // #1653(① 惰性缓存已由 #1550 落地并有测试钉「一轮只取一次」;② truncated 告警):
  // 清单分页到上限被截断时查重照旧当全量(宁开不漏,行为不变),但出口工件留
  // list_truncated 告警键——截断漏的是更早的票(REST /issues 按 created 倒序分页),
  // 查重可能漏已有票而重开,日报与人工核对要知道这轮的查重不是全量面。
  let listTruncated = false;
  for (const row of rows) {
    // #960 修批 P2-2:同轮重入短路——本工件已记 created/exists/exists_closed/rejected_roster
    // (#1527 评审 P2-4 收名册命中行:崩溃重入不再给名册命中候选追加重复 rejected 行)的候选不再发
    // 查询/开票(emitted 后、检查点提交前崩溃重入:重发遇索引滞后会重复开,exists 行每重入
    // 一次追加一条);failed 不在集,重试照发(#563 修批 P1-1 同面)。
    if (prevDone?.has(String(row?.candidate))) continue;
    // #1478 拒收名册命中:候选(不带轮号)人工拒过(调研文档 REJECT / wontfix 票)→ 不开票,
    // 出口工件留一行 rejected_roster(「已拒过(票号)」,票号来自名册 issue 面;无票=人工
    // 发现轮拒收,记名册出处)。放 emit 守卫/同轮短路之后:守卫/短路语义优先,名册只拦新开。
    const rej = rejBy.get(String(row?.candidate ?? "").toLowerCase());
    if (rej) {
      record.issues.push({ candidate: row.candidate, status: "rejected_roster", title: candidateIssueDraft({ roundId, row }).title,
        reason: rej.issue ? `已拒过(#${rej.issue})` : `已拒过(名册${rej.date ? ` ${rej.date}` : ""})`,
        ...(rej.date ? { roster_date: rej.date } : {}),
        ...(rej.reason ? { roster_reason: rej.reason } : {}),
        ...(rej.source ? { roster_source: rej.source } : {}),
        ...(rej.issue ? { issue_number: rej.issue } : {}) });
      continue;
    }
    const draft = candidateIssueDraft({ roundId, row, c: shBy.get(String(row?.name ?? "").toLowerCase()), m: mBy.get(String(row?.candidate ?? "")), selectedFile });
    // #958 修批(P1-1/P1-2/P2-4):重开防护不靠 --search——先列目标仓全量票,客户端按标题
    // 前缀 `[source] <candidate> 发现轮候选(` 精确匹配(slug 碰撞假命中、中文分词空命中
    // 两病同治);清单 state=all 含已关票(REST /issues,经 gh api 取,#1547 起分页):命中未关=exists
    // 不开,命中已关=exists_closed 不开
    // (所有者关过的候选不每天重开:「测量建言,人裁终局」);多条命中取编号最小未关,
    // 无未关取编号最小已关;列表败照开(宁开不漏,同 same-start-exit 律),败因留痕 created 行。
    let qFail = null;
    if (auto) {
      const f = await listOnce();
      if (f.ok) {
        if (f.truncated) listTruncated = true; // #1653:截断告警入工件(行为不变,查重照旧)
        const prefix = `[source] ${row.candidate} 发现轮候选(`;
        const byNum = (f.issues ?? []).filter((x) => String(x?.title ?? "").startsWith(prefix))
          .sort((a, b) => (a?.number ?? 0) - (b?.number ?? 0));
        const pick = byNum.find((x) => x?.state !== "closed") ?? byNum[0];
        if (pick) {
          record.issues.push({ candidate: row.candidate, status: pick.state === "closed" ? "exists_closed" : "exists",
            title: draft.title, matched_title: String(pick.title), issue_number: Number(pick.number),
            ...(pick.url ? { issue_url: String(pick.url) } : {}),
            ...(pick.state === "closed" ? { state: "closed" } : {}) }); // 关因不猜,只记 state
          continue;
        }
      } else {
        qFail = String(f.reason ?? "").trim() || "unknown"; // #960 修批 P2-3:败因空串兜 unknown
      }
    }
    const r = await ghIssueCreate(draft, { exec, repo: ghRepo }); // 分类信封,永不抛(#184 律)
    if (r.ok) {
      record.issues.push({ candidate: row.candidate, status: "created", title: draft.title,
        ...(r.issue_url ? { issue_url: r.issue_url } : {}),
        ...(qFail ? { exists_query_failed: qFail } : {}) }); // 查询败照开的留痕(#958)
      record.issues_opened += 1;
    } else {
      record.issues.push({ candidate: row.candidate, status: "failed", title: draft.title, code: r.error?.code ?? "?", reason: String(r.error?.reason ?? "").slice(0, 200) });
      record.issues_failed += 1;
    }
  }
  // #958:全 exists/exists_closed(一张没新开没败)= status exists(与 finding-exit 词表同源的
  // 新终态;exists_closed 行同计——候选已被所有者裁过,本轮零新开);有败=partial;否则=emitted。
  // 非 auto 面 rows 非空且逐行只产 created/failed,两分支字节级同旧(status 取值不变)。
  if (listTruncated) record.list_truncated = true; // #1653:截断轮的审计面告警键(writeArtifact 展开合入)
  const nCreated = record.issues.filter((x) => x?.status === "created").length;
  record.status = record.issues_failed ? "partial" : nCreated ? "emitted" : "exists";
  writeArtifact({ phase: "emitted" });
  return record;
}
