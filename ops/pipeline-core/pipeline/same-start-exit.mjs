// pipeline/same-start-exit.mjs — 同起点审计开票出口(#479 乙;finding-exit.mjs 同谱系)。
// 判断面:定时健康腿审计读数 → 有碰撞源或审计面报错(rc≠0)→ gh issue 一张(needs-triage,
// 人裁终局);超阈值源(--skip-large 降级 SKIP)只落日志不开票(「明确说没审到」≠「审出问题」,
// 宁少算)。出口只写不动作(finding-exit 同结构性红线):唯一写口 ghIssueCreate(tools.mjs
// GH_WRITE_SUBCOMMANDS 钉死);无 webhook(审计是盘点不是告警,票面即人裁入口)。
// 出口永不败轮:任何失败=失败信封记入 08b-same-start-audit-exits.json 与 state,轮照常成功。
// dry-run:OPS_SWEEP_DRY_RUN=1 只记 cmd/payload 零外发(测试恒 dry-run)。
// emit 守卫(resume 防重发):同 finding-exit——先记 phase=emitting 再外发、终记 emitted;
// 同轮重入见 emitting/emitted 一律不重发(宁少算交人工,守卫幂等不重写工件)。
import fs from "node:fs";
import path from "node:path";
import { ghIssueCreate } from "../tools.mjs";
import { execFileP } from "../tools/shared.mjs";
import { writeJsonAtomic } from "../artifact-write.mjs"; // #1352:轮工件原子写单源(tmp+rename 手写收编)

const EXITS_ARTIFACT = "08b-same-start-audit-exits.json"; // 步侧同字面(pipeline.mjs out 单源)

// 审计 stdout → 结构化读数(纯函数,测试直钉)。行形=scripts/audit_same_start.py 打印面:
//   `<name>: rows=N keys=N SAME_START_GROUPS=M`(M>0=碰撞源;组明细行缩进 `    ` 不解析)
//   `<name>: rows=N keys=N NO_SAME_START_GROUPS`
//   `<name>: IMMUNE no records flow (no LMDB per-IP face)`(免疫源=无逐 IP 面)
//   `<name>: SKIPPED no raw file (<file>)` / `<name>: SKIPPED not audited: S > T bytes`(超阈降级)
//   `<name>: SKIPPED missing member (<file>,...)`(#986 目录型源缺成员;上面两个正则都不匹配 → 忽略不开票)
//   `<name>: ERROR no raw file (...)` / `ERROR no member file (...)`(#986)/ `ERROR not audited: ...` / `ERROR <Type>: ... FAIL`(rc 档)
// 解析不到 summary 行或逐源行零命中 → {ok:false}(工件/输出形状漂移,出口不动作宁少算)。
export function parseAuditStdout(stdout) {
  const sources = [];
  for (const line of String(stdout ?? "").split("\n")) {
    let m = /^(\S+): rows=(\d+) keys=(\d+) SAME_START_GROUPS=(\d+)$/.exec(line);
    if (m) { sources.push({ name: m[1], rows: +m[2], keys: +m[3], same_start_groups: +m[4], status: "audited" }); continue; }
    m = /^(\S+): rows=(\d+) keys=(\d+) NO_SAME_START_GROUPS$/.exec(line);
    if (m) { sources.push({ name: m[1], rows: +m[2], keys: +m[3], same_start_groups: 0, status: "audited" }); continue; }
    m = /^(\S+): IMMUNE no records flow/.exec(line);
    if (m) { sources.push({ name: m[1], status: "immune" }); continue; }
    m = /^(\S+): SKIPPED no raw file \((.+)\)$/.exec(line);
    if (m) { sources.push({ name: m[1], status: "no_raw", file: m[2] }); continue; }
    m = /^(\S+): SKIPPED not audited: (\d+) > (\d+) bytes$/.exec(line);
    if (m) { sources.push({ name: m[1], status: "oversize", bytes: +m[2], max: +m[3] }); continue; }
    m = /^(\S+): ERROR (.+)$/.exec(line);
    if (m) sources.push({ name: m[1], status: "error", detail: m[2].slice(0, 200) });
    // 其余行(header/summary/组明细缩进行)零消费——宁少算
  }
  if (!sources.length) return { ok: false, reason: "审计 stdout 零逐源行(形状漂移?),出口不动作" };
  return { ok: true, sources };
}

// 开票判据(纯函数,#479 乙票面:有碰撞→开票;rc≠0=审计面报错/意外档→同票分档):
// rc=0 且零碰撞 → 不开;rc=1/2(意外/半死)或任一源 same_start_groups>0 → 开。
export function auditNeedsTicket({ rc, sources }) {
  const collisions = sources.filter((s) => (s.same_start_groups ?? 0) > 0);
  return { need: rc !== 0 || collisions.length > 0, collisions };
}

// issue 模板(票面四件:来源步/碰撞源清单/证据指针/needs-triage)。纯函数,测试直钉。
export function auditIssueDraft({ roundId, rc, sources, collisions, oversizeN }) {
  const title = `[same-start-audit] ${collisions.length} 碰撞源(${roundId})`;
  const body = [
    "## 来源步",
    "SAME_START_AUDIT(ops 健康轮定时同起点审计,生产数据目录全量启用源,#479 乙;零模型零网络只读——判断面=本开票出口,只写不动作)",
    "",
    "## 同起点碰撞源(same_start_groups>0)",
    ...(collisions.length
      ? collisions.map((s) => `- ${s.name}: same_start_groups=${s.same_start_groups}(rows=${s.rows} keys=${s.keys})`)
      : ["(无碰撞源——本票由审计面报错档触发)"]),
    "",
    `## 审计面报错(rc=${rc})`,
    ...(rc !== 0
      ? sources.filter((s) => s.status === "error").map((s) => `- ${s.name}: ${s.detail}`)
      : ["(无——盘点 rc=0 完成)"]),
    "",
    "## 证据指针",
    `- 审计工件:ops/rounds/${roundId}/08b-same-start-audit.json(逐源读数;超阈只落日志不开票的有 ${oversizeN} 源)`,
    "- 盘点核真源:scripts/audit_same_start.py(spy 拦 rebuild_dual_family records 流,零写)",
    `- 出口记录:ops/rounds/${roundId}/08b-same-start-audit-exits.json`,
    "",
    "处置:needs-triage 人裁终局;同起点组是信息性盘点(#575 步 2),是否修数据/接重定向人定;出口面禁自动调权/停源/写数据(finding-exit 同结构性钉死)。",
  ].join("\n");
  return { title, body, labels: ["needs-triage"] };
}

// 跨轮开票去重(修批评审建议 2,主会话裁①):开票前 gh search(只读子命令,不入
// GH_WRITE_SUBCOMMANDS 写面)查同标题前缀 [same-start-audit] 的 open 工单——碰撞源是常量
// (8 源约 4,663 组,#480 已在落盘处置置),每天三轮各开一张同内容票是噪音;票面「有碰撞开工单」
// 语义不变,只是不重开。查询败/gh 缺席=不知有无 → 调用方照旧开(宁开不漏)。
export async function ghSearchOpenSameStartIssues({ repo = "", exec = execFileP, timeoutMs = 30_000 } = {}) {
  const argv = ["search", "issues", "[same-start-audit] in:title state:open",
    "--json", "number,title,url", "--limit", "10", ...(repo ? ["--repo", String(repo)] : [])];
  const cmd = `gh ${argv.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(" ")}`;
  const { stdout } = await exec("gh", argv, { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 });
  const rows = JSON.parse(String(stdout ?? "[]"));
  const hit = (Array.isArray(rows) ? rows : []).find((r) => String(r?.title ?? "").startsWith("[same-start-audit]"));
  return { ok: true, url: hit?.url ?? null, cmd };
}

// 出口编排(SAME_START_AUDIT 步消费;永不抛永不败轮)。返回 lean 记录(入 state/信封);
// 全稿(issue 草稿)只落 08b-same-start-audit-exits.json 工件(证据不灭失)。
export async function runSameStartExits({ roundId, audit, dir, env = process.env, replayOf = null, exec } = {}) {
  const record = { triggered: false, dry_run: false, reason: null, gh_issue: null, n_collision_sources: 0, n_oversize: 0 };
  const artifactPath = dir ? path.join(dir, EXITS_ARTIFACT) : null;
  const writeArtifact = (extra) => { if (!artifactPath) return;
    // #1352:手写 tmp+rename 收编进 writeJsonAtomic(#1341 起换后统一 fsync;旧件在场但坏时改名保留不静默覆盖)
    writeJsonAtomic(artifactPath, { ...record, round_id: roundId, ...extra }); }; // 原子写(沿 _ops_store 判例)
  const skipAll = (reason, { keepArtifact = false } = {}) => { record.reason = reason;
    record.gh_issue = { status: "skip", reason };
    if (!keepArtifact) writeArtifact({ phase: "skip" });
    return record; };
  if (!audit?.ok) return skipAll("same_start_audit_degraded(审计面死,无读数即无票;失败信封另案留痕)");
  const parsed = parseAuditStdout(audit.stdout);
  if (!parsed.ok) return skipAll(parsed.reason);
  const verdict = auditNeedsTicket({ rc: audit.rc, sources: parsed.sources });
  record.n_collision_sources = verdict.collisions.length;
  record.n_oversize = parsed.sources.filter((s) => s.status === "oversize").length;
  if (replayOf) return skipAll(`replay_zero_emit(审计重放零外发,replay_of=${replayOf})`);
  if (!verdict.need) return skipAll(`无碰撞 rc=${audit.rc}(盘点全绿/纯超阈降级,只落日志不开票;#479 乙)`);
  // emit 守卫(同 finding-exit):同轮出口工件已记 emitting/emitted → 不重发
  if (artifactPath) {
    try {
      const prev = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
      if (prev?.round_id === roundId && (prev.phase === "emitted" || prev.phase === "emitting"))
        return skipAll(`emit_guard(出口工件已记 phase=${prev.phase};resume 防重发——人工核对,漏发下轮补)`,
          { keepArtifact: true });
    } catch { /* 无工件=首程,照发 */ }
  }
  const dryRun = String(env.OPS_SWEEP_DRY_RUN ?? process.env.OPS_SWEEP_DRY_RUN ?? "") === "1";
  const ghRepo = String(env.OPS_GH_REPO ?? process.env.OPS_GH_REPO ?? "").trim(); // #348 同面:仓址定向透传
  record.dry_run = dryRun;
  if (!dryRun) { // 跨轮去重(修批评审建议 2 主裁①):dry-run 零 spawn 不查;查询败=不知有无照旧开
    try {
      const dup = await ghSearchOpenSameStartIssues({ repo: ghRepo, exec });
      if (dup.url) {
        record.dedup_against = dup.url;
        return skipAll(`dedup_against(已有 open 同题工单 ${dup.url},不重开;碰撞源是常量,#480 已处置)`);
      }
    } catch { /* 查询败=不知有无 → 照旧开(票面「有碰撞开工单」语义不破) */ }
  }
  record.triggered = true;
  const draft = auditIssueDraft({ roundId, rc: audit.rc, sources: parsed.sources, collisions: verdict.collisions, oversizeN: record.n_oversize });
  writeArtifact({ phase: "emitting" }); // 先记意图再外发(emit 守卫的崩溃窗依据)
  const issue = await ghIssueCreate(draft, { dryRun, exec, repo: ghRepo });
  record.gh_issue = issue.ok
    ? { status: dryRun ? "dry_run" : "created", labels: draft.labels, cmd_head: issue.cmd.slice(0, 200),
        ...(issue.issue_url ? { issue_url: issue.issue_url } : {}) }
    : { status: "failed", labels: draft.labels, code: issue.error.code, reason: String(issue.error.reason).slice(0, 200) };
  writeArtifact({ phase: "emitted", issue: draft });
  return record;
}
