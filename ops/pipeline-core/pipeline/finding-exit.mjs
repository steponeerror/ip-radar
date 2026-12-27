// pipeline/finding-exit.mjs — finding 出口三件套:gh issue + 告警 webhook(票 #184;spec #180 首批租户 Q6)。
// 出口③(RETRO 摘要行)在 steps.mjs RETRO 步读 08 工件计数,不入本模块(步只测量不判断,摘要=零出口动作)。
// 出口只写不动作(结构性红线,票面钉死):从 finding 出发的代码路径仅两写口——
//   ①gh issue create(tools.mjs ghIssueCreate;gh 面唯一写面 GH_WRITE_SUBCOMMANDS,argv 头钉 [issue,create],
//     缺省标签 needs-triage=人裁终局;#348:env OPS_GH_REPO 非空→透传 --repo 显式定向,容器快照仓
//     无 remote 也不靠推导,空=行为不变);②apprise CLI 推送(与后端源活性告警 _alerts.push 同 env 同 URL 形:
//     IP_RADAR_ALERT_URLS 逗号/空白分隔多 URL,空=静音跳过)。
//   #383 双面律:webhook 推送面走 findingLarkDraft 大白话稿(发生了什么/怎么办三选一人裁/证据指针),
//   issue 面技术模板(findingIssueDraft)字节不变;两稿同源同轮,exits 工件记实际外发全稿。无任何调权/停源/写数据面/规则库写口可达
//   ——依赖面闭集由 ops/pipeline-core/tests/finding-exit.test.mjs 结构性断言钉死(argv 头钉 [issue,create];#559 票 C 承接;本模块 spawn 目标恰 apprise;gh 面在 tools.mjs 由
//   v2 注入 exec 捕获 argv 钉死;禁面符号零在场)。#1522 起新增 gh 票清单读面(外发前查重,
//   只读不写;#1547 起 ghIssueListTitles 分页取全量工单含已关)。
// 触发面:ANCHOR_SWEEP 读数 ok 且 finding>0(#184 要点);finding=0/求值面死/replay 重放 → 全 skip 留痕
//   (审计重放零外发,ITEMIZE 回声律同款;无证据即无话)。工件形状破(逐行/计数自洽)也=不动作,
//   交 G_ANCHOR_SWEEP 门拦(宁少算)。
// 出口永不败轮:任何出口失败=失败信封记入 08-anchor-sweep-exits.json 与 state.finding_exits,轮照常成功
//   (信封 pipeline.finding_exits 留痕;skip/failed 同为合法态——webhook 未配置=skip 痕即票面语义)。
// dry-run:OPS_SWEEP_DRY_RUN=1 时只记 cmd/payload 零外发(默认关=生产真发;测试恒 dry-run)。
// emit 守卫(resume 防重发):出口工件先记 phase=emitting 再外发、终记 emitted;同轮重入见 emitting/emitted
//   一律不重发(崩溃窗内外发状态不可知,宁少算交人工核对——issue 重复开可人关,漏发可下轮补)。
//   守卫触发不改写工件(终审修单 M4):emitted 全稿存活=证据永不灭失,且守卫幂等——写回 skip 会让
//   同窗二次崩溃的重入误判首程→重发→重复外发(issue+webhook 双重复)。
// URL 脱敏:webhook URL 含凭据(lark://<token> 等),记录面只存 scheme+尾4(_alerts._redact_url 同律)。
import fs from "node:fs";
import path from "node:path";
import { execFile as execFileCb } from "node:child_process";
import { promisify } from "node:util";
import { ghIssueCreate, ghIssueListTitles } from "../tools.mjs";
import { ARTIFACTS } from "../artifacts.mjs";
import { writeJsonAtomic } from "../artifact-write.mjs"; // #1352:轮工件原子写单源(tmp+rename 手写收编)

const execFileP = promisify(execFileCb);
const APPRISE_TIMEOUT_MS = 15_000; // apprise CLI 单批推送超时(防挂轮;库面 _alerts 无此面,CLI 面必须有)
const EXITS_ARTIFACT = ARTIFACTS.ANCHOR_SWEEP_EXITS; // 工件名表单源(#202 伞收口:第四写面并入;C1 merger 发现)

// URL 脱敏(_alerts._redact_url 同律):只留 scheme+尾 4 字符;余段 ≤8 只留 ***
const redactUrl = (u) => {
  const s = String(u), i = s.indexOf("://");
  if (i < 0) return "***";
  const rest = s.slice(i + 3);
  return `${s.slice(0, i)}://${rest.length > 8 ? `…${rest.slice(-4)}` : "***"}`;
};

// #1258:accusers 项形状(门与出口同源单点)。两面合法:新工件=归因对象
// {source, first_seen, ref}(缺字段=null 不猜);旧轮工件=纯源名字符串。
export function okAccuser(a) {
  if (typeof a === "string") return a.length > 0;
  return !!a && typeof a === "object" && typeof a.source === "string" && a.source.length > 0
    && (a.first_seen === null || typeof a.first_seen === "string")
    && (a.ref === null || typeof a.ref === "string");
}
// 展示名:归因对象=源名 + 可用归因尾注(pulse 名/首见随告警出海,人裁可回放);
// 旧轮字符串原样。
export function accuserLabel(a) {
  if (typeof a === "string") return a;
  const bits = [a.first_seen ? `first_seen=${a.first_seen}` : null,
    a.ref ? `ref=${a.ref}` : null].filter(Boolean);
  return bits.length ? `${a.source}[${bits.join("; ")}]` : a.source;
}

// 巡检读数 → finding 投影(纯函数):只取指控行(ok=false)且逐行形状自洽(ip/expect/verdict/confidence/
// accusers 与 G_ANCHOR_SWEEP 门同字段);conflict(#188 benign②)=良性断言×指控同场留痕标记,
// 容缺投影(r.conflict===true;旧工件无字段=false,严格形状校验归 G_ANCHOR_SWEEP 门)。
// 任何坏行或 n_fail≠回算 → {ok:false}(出口不动作,门接管)。
export function parseFindings(d) {
  const rows = Array.isArray(d?.results) ? d.results : [];
  const findings = [];
  for (const r of rows) {
    if (!r || r.ok !== false) continue;
    if (typeof r.ip !== "string" || typeof r.expect !== "string" || typeof r.verdict !== "string" || !r.verdict
      || typeof r.confidence !== "number" || !Array.isArray(r.accusers) || !r.accusers.every((a) => okAccuser(a)))
      return { ok: false, reason: `finding 行形状非法(ip=${r?.ip ?? "?"})——工件自洽交 G_ANCHOR_SWEEP 拦,出口不动作(宁少算)` };
    findings.push({ ip: r.ip, expect: r.expect, verdict: r.verdict, confidence: r.confidence, accusers: r.accusers,
      conflict: r.conflict === true });
  }
  if (d && typeof d.n_fail === "number" && d.n_fail !== findings.length)
    return { ok: false, reason: `n_fail=${d.n_fail}≠finding 回算 ${findings.length}——工件自洽交 G_ANCHOR_SWEEP 拦,出口不动作` };
  return { ok: true, findings };
}

// issue 模板(票面四件:来源步/锚:期望vs实得/证据指针/needs-triage 标签)。纯函数,测试直钉。
export function findingIssueDraft({ roundId, findings, nTotal }) {
  const title = `[anchor-sweep] ${findings.length} finding(${roundId})`;
  const body = [
    "## 来源步",
    "ANCHOR_SWEEP(ops 健康轮生产查询路径锚巡检,#182;锚 finding 不持门——本 issue 是 finding 出口,只写不动作,#180 首批租户 Q6)",
    "",
    "## 锚:期望 vs 实得",
    ...findings.map((f) => `- ${f.ip}(expect=${f.expect}):实得 verdict=${f.verdict} confidence=${f.confidence} 指控源=${f.accusers.map(accuserLabel).join(", ") || "(无)"}${f.conflict ? " 对立=verdict_conflict(良性断言×指控同场,#188 留痕人裁——宁少算不自动压制指控)" : ""}`),
    "",
    "## 证据指针",
    `- 巡检工件:ops/rounds/${roundId}/08-anchor-sweep.json(n_total=${nTotal},n_fail=${findings.length})`,
    "- 锚集与判定核真源:backend/ipdb/_eval/anchors.py",
    `- 出口记录:ops/rounds/${roundId}/08-anchor-sweep-exits.json`,
    "",
    "处置:needs-triage 人裁终局;出口面禁自动调权/停源/写数据(结构性钉死)。",
  ].join("\n");
  return { title, body, labels: ["needs-triage"] };
}

// lark 大白话草稿(#383:双面律——issue 面技术模板字节不变,lark 推送面单独出大白话版)。
// 三段骨架:发生了什么 / 怎么办(三选一,人裁终局) / 证据与工单指针;每行术语换中文
// (verdict→结论、confidence→置信度),代号括号留(verdict_conflict 等是回查工单的检索键,
// #383 定案 3);verdict_conflict 展开成整句说明(#188 良性断言×指控同场只留痕不自动压制)。
const PLAIN_EXPECT = Object.freeze({ clean: "应当是干净 IP", reserved: "应当是保留地址", tor: "应当是 Tor 出口", hosting: "应当是机房/托管 IP" });
const PLAIN_VERDICT = Object.freeze({ malicious: "恶意", benign: "良性" });

export function findingLarkDraft({ roundId, findings, nTotal }) {
  const m = /^(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})-(health|discover)$/.exec(String(roundId || ""));
  const kind = m ? (m[6] === "health" ? "健康轮" : "发现轮") : "轮";
  const when = m ? `${m[2]}-${m[3]} ${m[4]}:${m[5]}` : String(roundId ?? "?");
  const title = `【ip-radar 巡检异常】${when} ${kind}`;
  const rows = findings.map((f) => {
    const expect = PLAIN_EXPECT[f.expect] ?? `应当是 ${f.expect}`;
    const verdict = PLAIN_VERDICT[f.verdict] ?? f.verdict;
    const line = `- ${f.ip}:标准答案${expect},查出来的结论却是「${verdict}」(verdict=${f.verdict}),置信度 ${f.confidence},指控源:${f.accusers.map(accuserLabel).join("、") || "(无)"}`;
    return f.conflict
      ? `${line}。注意:这个 IP 同时有良性断言和恶意指控(verdict_conflict)——两说并存,只留痕不自动压制(宁少算:不把同一条证据自动算死,交人裁终局)`
      : line;
  });
  const body = [
    "【发生了什么】",
    `${when} 的${kind}里,金标锚巡检(把一批已知标准答案的 IP 查一遍、核对结果)发现 ${findings.length} 个异常(finding;共查 ${nTotal ?? "?"} 个锚):`,
    ...rows,
    "",
    "【怎么办】(三选一,人裁终局;本告警只报告,不自动做任何处置)",
    "① 若核实是上面指控的源在误报:人工核对该源最近的数据,确认后按源管理流程处置;",
    "② 若标准答案过期(该 IP 的真实性质变了):更新金标锚集(backend/ipdb/_eval/anchors.py)后重跑核验;",
    "③ 若怀疑是查询或融合代码的问题:开工单交代理分诊。",
    "",
    "【证据与工单指针】",
    `- 巡检工件:ops/rounds/${roundId}/08-anchor-sweep.json(共 ${nTotal ?? "?"} 个锚,异常 ${findings.length} 个)`,
    "- 已自动开 GitHub 工单(needs-triage 标签,等人裁);工单正文是技术细节版,与本告警同源同轮",
    `- 出口记录(含实际外发全稿):ops/rounds/${roundId}/08-anchor-sweep-exits.json`,
  ].join("\n");
  return { title, body };
}

// webhook 出口(apprise CLI;永不抛)。三态 + 失败分类:ENOENT→channel_missing/超时→transient/其余→webhook_failed。
export async function webhookExit({ title, body, urls, dryRun, exec = execFileP }) {  // #1590 P2-4:export 单源——round-fail-alert.mjs 直接 import,不再养复制品
  if (!urls.length)
    return { status: "skip", urls_n: 0, reason: "IP_RADAR_ALERT_URLS 未配置(降级跳过,轮仍成功;_alerts 同静音律)" };
  if (dryRun)
    return { status: "dry_run", urls_n: urls.length, urls_redacted: urls.map(redactUrl), payload_head: `${title} / ${body.slice(0, 80)}` };
  try {
    await exec("apprise", ["--title", title, "--body", body, ...urls], { timeout: APPRISE_TIMEOUT_MS, maxBuffer: 1024 * 1024 });
    return { status: "posted", urls_n: urls.length, urls_redacted: urls.map(redactUrl) };
  } catch (e) {
    const timedOut = e?.killed === true || e?.signal === "SIGTERM" || e?.code === "ETIMEDOUT";
    const rc = e?.code === "ENOENT" ? 127 : (typeof e?.code === "number" ? e.code : (timedOut ? 124 : 1));
    const code = rc === 127 ? "channel_missing" : (timedOut ? "transient" : "webhook_failed");
    let reason = String(e?.stderr ?? e?.message ?? e).slice(0, 200);
    for (const u of urls) reason = reason.split(u).join(redactUrl(u)); // stderr 回显 URL 也脱敏
    return { status: "failed", code, reason: `apprise 通道失败(rc=${rc}):${reason}` };
  }
}

// 出口编排(ANCHOR_SWEEP 步消费;永不抛永不败轮)。返回 lean 记录(入 state/信封);
// 全稿(issue 草稿/webhook payload)只落 08-anchor-sweep-exits.json 工件(证据不灭失,信封不膨胀)。
export async function runFindingExits({ roundId, sweepD, dir, env = process.env, replayOf = null, exec = execFileP } = {}) {
  const record = { triggered: false, findings_n: 0, dry_run: false, reason: null, gh_issue: null, webhook: null, retrospective_summary: null };
  const artifactPath = dir ? path.join(dir, EXITS_ARTIFACT) : null;
  const writeArtifact = (extra) => { if (!artifactPath) return;
    // #1352:手写 tmp+rename 收编进 writeJsonAtomic(#1341 起换后统一 fsync;旧件在场但坏时改名保留不静默覆盖)
    writeJsonAtomic(artifactPath, { ...record, round_id: roundId, ...extra }); }; // 原子写(沿 _ops_store 判例)
  const skipAll = (reason, { keepArtifact = false } = {}) => { record.reason = reason;
    record.gh_issue = { status: "skip", reason };
    record.webhook = { status: "skip", reason };
    if (!keepArtifact) writeArtifact({ phase: "skip" });
    return record; }; // keepArtifact=守卫分支专用:工件已记 emitting/emitted 全稿,重写 skip 灭失外发证据(哲学1)
  if (!sweepD) return skipAll("anchor_sweep_degraded(求值面死,无读数即无 finding;降级旁路工件另案留痕)");
  const parsed = parseFindings(sweepD);
  record.findings_n = parsed.ok ? parsed.findings.length : (typeof sweepD.n_fail === "number" ? sweepD.n_fail : 0);
  if (!parsed.ok) return skipAll(parsed.reason);
  if (replayOf) return skipAll(`replay_zero_emit(审计重放零外发,replay_of=${replayOf};ITEMIZE 回声律同款)`);
  const findings = parsed.findings;
  if (!findings.length) return skipAll("findings=0(金标巡检全绿,出口不触发)");
  // emit 守卫:同轮出口工件已记 emitting/emitted → 不重发(崩溃窗内外发状态不可知,宁少算交人工)
  if (artifactPath) {
    try {
      const prev = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
      if (prev?.round_id === roundId && (prev.phase === "emitted" || prev.phase === "emitting"))
        return skipAll(`emit_guard(出口工件已记 phase=${prev.phase};resume 防重发,不自动重发——人工核对,漏发下轮补)`,
          { keepArtifact: true }); // 不重写工件(终审修单 M4):issue 草稿/issue_url/webhook_payload 全稿存活;守卫幂等
    } catch { /* 无工件=首程,照发 */ }
  }
  record.triggered = true;
  const dryRun = String(env.OPS_SWEEP_DRY_RUN ?? process.env.OPS_SWEEP_DRY_RUN ?? "") === "1";
  const ghRepo = String(env.OPS_GH_REPO ?? process.env.OPS_GH_REPO ?? "").trim(); // #348:仓址定向透传(容器快照仓无 remote;空=remote 推导照旧,本地开发零变化)
  record.dry_run = dryRun;
  const draft = findingIssueDraft({ roundId, findings, nTotal: Array.isArray(sweepD.results) ? sweepD.results.length : null });
  const lark = findingLarkDraft({ roundId, findings, nTotal: Array.isArray(sweepD.results) ? sweepD.results.length : null }); // #383:lark 面与 issue 面分稿(双面律)
  // #1522:GitHub 侧外发前查重(enqueue #958 同法:ghIssueListTitles 分页取全量工单含已关(#1547)+ 客户端标题逐字
  // 精确匹配)。动因:#1217(CLOSED)与 #1464 同轮同内容重发——emit 守卫只认本地轮目录工件,
  // 跨 opsRoot/轮目录丢失重入全盲;finding 票会被分诊关票,查重必须含已关(open-only 拦不住
  // #1464 形态,与 same-start-exit 的常量碰撞场景本质不同)。dry-run 不查(同-start 律);
  // 清单取数失败 fail-open 照旧外发并记 WARNING(不因查重失败丢外发)。#1547 起 ghIssueListTitles 分页取全(gh api --paginate),只有到 50 页上限才 truncated 留痕 + WARNING。命中已关票也不重开
  // (「测量建言,人裁终局」):skip 是信封既有合法态,ENVELOPE 冻结表不动。
  if (!dryRun) {
    const f = await ghIssueListTitles({}, { exec, repo: ghRepo });
    if (f.ok) {
      if (f.truncated) { // #1522 回修 P1:截断不静默(无证据即无话)——no_hit/hit 两支都带痕;#1547 起截断=分页到 50 页上限
        console.warn("[finding-exit] WARNING(#1547):票清单分页到上限仍未取全,更早的同标题票可能查不到(本轮可能重复开票)");
      }
      const hit = (f.issues ?? []).filter((x) => String(x?.title ?? "") === draft.title)
        .sort((a, b) => (a?.number ?? 0) - (b?.number ?? 0))[0];
      if (hit) {
        const why = `exists_issue(GitHub 已有同标题票 #${hit.number}(state=${hit.state ?? "?"}),#1522 查重不重发——人裁过的票不重开)`;
        record.reason = why;
        record.dedupe = { status: "hit", issue_number: Number(hit.number), state: String(hit.state ?? "?"), ...(f.truncated ? { truncated: true } : {}) };
        record.gh_issue = { status: "skip", skip_reason: `exists:${hit.number}(${hit.state ?? "?"})`, title: draft.title };
        record.webhook = { status: "skip", reason: why };
        writeArtifact({ phase: "skip" });
        return record; // 零 spawn(gh create/apprise 都不碰),不计失败
      }
      record.dedupe = { status: "no_hit", ...(f.truncated ? { truncated: true } : {}) };
    } else {
      record.dedupe = { status: "query_failed", reason: String(f.reason ?? "").slice(0, 200) };
      console.warn(`[finding-exit] WARNING(#1522):gh 票清单取数失败,跳过查重照旧外发(宁开不漏,本轮可能重复开票):${record.dedupe.reason}`);
    }
  }
  writeArtifact({ phase: "emitting" }); // 先记意图再外发(emit 守卫的崩溃窗依据)
  const issue = await ghIssueCreate(draft, { dryRun, exec, repo: ghRepo });
  record.gh_issue = issue.ok
    ? { status: dryRun ? "dry_run" : "created", labels: draft.labels, cmd_head: issue.cmd.slice(0, 200),
        ...(issue.issue_url ? { issue_url: issue.issue_url } : {}) }
    : { status: "failed", labels: draft.labels, code: issue.error.code, reason: String(issue.error.reason).slice(0, 200) };
  const urls = String(env.IP_RADAR_ALERT_URLS ?? process.env.IP_RADAR_ALERT_URLS ?? "").split(/,\s*|\s+/).filter(Boolean);
  record.webhook = await webhookExit({ title: lark.title, body: lark.body, urls, dryRun, exec });
  writeArtifact({ phase: "emitted", issue: draft, webhook_payload: { title: lark.title, body: lark.body } });
  return record;
}
