// enqueue-issues.test.mjs — #384/#563 发现轮 ENQUEUE 出口测试面。
// 三态 stub 测试(票面验收:成功/fail-soft/无 token,零真网——exec 注入替身,不打 gh 二进制)
// + 纯函数 dry(issue 草稿 title/body/label 断言)+ faux 零外发 + emit 守卫 + 相位步集成
// (d4-enqueue.json 与 v1 同形、queue.md 零写口)+ #563 清单件两形(机读/人读)与
// 「真实面不再自动开票」断言。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { candidateIssueDraft, runEnqueueIssueExit, enqueueStageIssueExit, sweepSelectedRounds, ENQUEUE_ISSUES_ARTIFACT, SELECTED_FILE } from "../tools/enqueue-issues.mjs";
import { ARTIFACTS as A } from "../../pipeline-core/artifacts.mjs";

const ROUND = "2026-06-01-0400-discover";
// 夹具候选(ops/pipeline-core/fixtures/pipeline 全轮例同源形状:rDNS 过三判据;carrier 双面不可算)
const FX_SH = { candidates: [
  { name: "rDNS 主机名", url: "https://ip.thc.org", quote: "ip.thc.org 月度全量 parquet(49.5GB,HF+镜像双源实测活)", evidence_ptr: "NEEDS.md:L14", source_channel: "needs", exclusivity_estimate: 0.42, notes: "缺口:反解析维度无本地源" },
  { name: "carrier / is_isp 出中国段", url: null, quote: "IPinfo carrier 批量库", evidence_ptr: "NEEDS.md:L17", source_channel: "needs", exclusivity_estimate: null, notes: "无 URL" },
] };
const FX_ME = { results: [
  { candidate: "rdns", name: "rDNS 主机名", evidence_local_ok: true, url_read_ok: true, url_read_code: 200, control_executable: true, status: "measured", uncertainty_reason: null, exclusivity_estimate: 0.42 },
  { candidate: "carrier_is_isp", name: "carrier / is_isp 出中国段", evidence_local_ok: false, url_read_ok: null, url_read_code: null, control_executable: false, status: "uncertainty", uncertainty_reason: "无 URL 候选", exclusivity_estimate: null },
] };
const ROWS = [{ candidate: "rdns", name: "rDNS 主机名", reasons: [] }];

function tmpDir() { return fs.mkdtempSync(path.join(os.tmpdir(), "v2-enq-issues-")); }

test("纯函数 dry:夹具候选 → issue 草稿 title/body/label(票面验收「手动 dry」同面;零网络);#563 选中行", () => {
  const d = candidateIssueDraft({ roundId: ROUND, row: ROWS[0], c: FX_SH.candidates[0], m: FX_ME.results[0] });
  assert.equal(d.title, `[source] rdns 发现轮候选(${ROUND})`);
  assert.deepEqual(d.labels, ["needs-triage"]);
  assert.match(d.body, /## 来源步/, "来源步段");
  assert.match(d.body, /- 名称:rDNS 主机名/);
  assert.match(d.body, /- URL:https:\/\/ip\.thc\.org/);
  assert.match(d.body, /- 渠道:needs/);
  assert.match(d.body, /- 排他率估值:0\.42/);
  assert.match(d.body, /- 逐字引用:ip\.thc\.org 月度全量 parquet/);
  assert.match(d.body, /- 证据指针:NEEDS\.md:L14/);
  assert.match(d.body, /ops\/rounds\/2026-06-01-0400-discover\/d2-shortlist\.json/, "证据指针段带轮工件路径");
  assert.match(d.body, /ops\/rounds\/2026-06-01-0400-discover\/enqueue-issues\.json/);
  assert.match(d.body, /needs-triage 人裁终局/);
  assert.ok(!/预估行数/.test(d.body), "管线无此读数,不虚构(无证据即无话)");
  const dSel = candidateIssueDraft({ roundId: ROUND, row: ROWS[0], c: FX_SH.candidates[0], m: FX_ME.results[0], selectedFile: `ops/rounds/${ROUND}/selected.txt` });
  assert.match(dSel.body, /所有者已在 ops\/rounds\/.*selected\.txt 点头/, "#563 点头路径正文带选中行");
  assert.ok(!d.body.includes("所有者已在"), "非点扫路径不带选中行");
});

test("三态①成功:stub exec 零退出码 → created+issue_url 计数;工件 phase=emitted(审计面)", async () => {
  const dir = tmpDir();
  const calls = [];
  const exec = async (cmd, argv) => { calls.push([cmd, ...argv]); return { stdout: "https://github.com/steponeerror/ip-radar/issues/123\n" }; };
  const r = await runEnqueueIssueExit({ roundId: ROUND, dir, rows: ROWS, shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, exec });
  assert.equal(r.status, "emitted");
  assert.equal(r.issues_opened, 1);
  assert.equal(r.issues_failed, 0);
  assert.equal(r.issues[0].issue_url, "https://github.com/steponeerror/ip-radar/issues/123");
  assert.equal(r.issues[0].status, "created");
  assert.deepEqual(calls.map(([c]) => c), ["gh"], "恰一次 gh spawn");
  assert.match(calls[0].join(" "), /--label needs-triage/, "label 面经 gh argv");
  assert.match(calls[0].join(" "), /--repo steponeerror\/ip-radar/, "#348 repo 定向透传");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.phase, "emitted");
  assert.equal(art.issues_opened, 1);
  assert.ok(art.issues[0].title.includes("[source] rdns"), "全稿存活=证据不灭失");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("三态②fail-soft:gh 非零退出 → failed 留痕不抛(轮不得被打成 fail);分类码透传", async () => {
  const dir = tmpDir();
  const exec = async () => { const e = new Error("gh 失败"); e.code = 1; e.stderr = "gh: Not Found (HTTP 404)"; throw e; };
  const r = await runEnqueueIssueExit({ roundId: ROUND, dir, rows: ROWS, shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env: { GH_TOKEN: "ghp_test" }, exec });
  assert.equal(r.status, "partial");
  assert.equal(r.issues_opened, 0);
  assert.equal(r.issues_failed, 1);
  assert.equal(r.issues[0].status, "failed");
  assert.equal(r.issues[0].code, "gh_error", "classifyChannelError 兜底码透传");
  assert.match(r.issues[0].reason, /Not Found/);
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.phase, "emitted", "partial 也终记 emitted(留痕完整)");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("三态③无 token:GH_TOKEN/GITHUB_TOKEN 双缺 → skip 留痕零 spawn(降级不炸轮)", async () => {
  const dir = tmpDir();
  let spawned = 0;
  const exec = async () => { spawned += 1; return { stdout: "" }; };
  const r = await runEnqueueIssueExit({ roundId: ROUND, dir, rows: ROWS, shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env: {}, exec });
  assert.equal(r.status, "skip");
  assert.match(r.reason, /no_token/);
  assert.equal(r.issues_opened, 0);
  assert.equal(spawned, 0, "无 token 不 spawn(本地/缺配置轮零外发)");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.phase, "skip");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("faux 零外发:modelFace=faux 一律 skip 留痕(罐装轮零网络;token 在场也不 spawn)", async () => {
  const dir = tmpDir();
  let spawned = 0;
  const exec = async () => { spawned += 1; return { stdout: "" }; };
  const r = await runEnqueueIssueExit({ roundId: ROUND, dir, rows: ROWS, shortlist: FX_SH, measure: FX_ME,
    modelFace: "faux", env: { GH_TOKEN: "ghp_test" }, exec });
  assert.equal(r.status, "skip");
  assert.match(r.reason, /faux_zero_emit/);
  assert.equal(spawned, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("emit 守卫(#563 修批:只拦 emitting 崩溃窗;emitted 放行——增量点头/失败重试不吞)", async () => {
  // emitting(崩溃窗):上程外发中断,哪些已开不可知 → 不重开不重写,计数回 0(不回灌旧值)
  const dir = tmpDir();
  fs.writeFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), JSON.stringify({ round_id: ROUND, phase: "emitting",
    issues_opened: 1, issues_failed: 0, issues: [{ candidate: "rdns", status: "created", issue_url: "https://github.com/steponeerror/ip-radar/issues/1" }] }, null, 2) + "\n");
  let spawned = 0;
  const exec = async () => { spawned += 1; return { stdout: "" }; };
  const r = await runEnqueueIssueExit({ roundId: ROUND, dir, rows: ROWS, shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env: { GH_TOKEN: "ghp_test" }, exec });
  assert.equal(r.status, "skip");
  assert.match(r.reason, /emit_guard/);
  assert.equal(r.issues_opened, 0, "守卫计数回 0(#563 修批评审 P1-1:不回灌旧值伪装本轮开票)");
  assert.equal(spawned, 0, "不重开(issue 重复开可人关——宁少算)");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.issues[0].issue_url, "https://github.com/steponeerror/ip-radar/issues/1", "守卫不重写工件(全稿存活)");
  // emitted(#563 修批):不再拦——重开防护在点扫 done 集;直接调出口按传入 rows 发(增量点名/失败重试靠它补开)
  const dirE = tmpDir();
  fs.writeFileSync(path.join(dirE, ENQUEUE_ISSUES_ARTIFACT), JSON.stringify({ round_id: ROUND, phase: "emitted",
    issues_opened: 1, issues_failed: 0, issues: [{ candidate: "rdns", status: "created", issue_url: "https://github.com/steponeerror/ip-radar/issues/1" }] }, null, 2) + "\n");
  const calls = [];
  const execOk = async (cmd, argv) => { calls.push([cmd, ...argv]); return { stdout: "https://github.com/steponeerror/ip-radar/issues/2\n" }; };
  const rE = await runEnqueueIssueExit({ roundId: ROUND, dir: dirE, rows: [{ candidate: "carrier_is_isp", name: "carrier / is_isp 出中国段", reasons: [] }],
    shortlist: FX_SH, measure: FX_ME, modelFace: "real", env: { GH_TOKEN: "ghp_test" }, exec: execOk });
  assert.equal(rE.status, "emitted", "emitted 不拦:未开的行照发(#563 修批评审 P1-1)");
  assert.equal(rE.issues_opened, 1);
  const artE = JSON.parse(fs.readFileSync(path.join(dirE, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(artE.issues.length, 2, "先程 created 行保留(证据永不灭失;不合并=下轮重开)");
  assert.equal(artE.issues_opened, 2, "工件计数=合并后 created 总数");
  // 异轮工件不触发守卫(重放/异物面)
  const dir2 = tmpDir();
  fs.writeFileSync(path.join(dir2, ENQUEUE_ISSUES_ARTIFACT), JSON.stringify({ round_id: "2026-06-02-0400-discover", phase: "emitted", issues_opened: 9 }, null, 2) + "\n");
  const r2 = await runEnqueueIssueExit({ roundId: ROUND, dir: dir2, rows: [], shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env: {}, exec });
  assert.notEqual(r2.reason, undefined);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.rmSync(dirE, { recursive: true, force: true });
  fs.rmSync(dir2, { recursive: true, force: true });
});

test("相位步集成:enqueueStageIssueExit 写 d4-enqueue.json(v1 同形:计数+门槛常量+三数组)+零 queue.md 写口", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = path.join(opsRoot, "rounds", ROUND);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, A.DISCOVER_SHORTLIST), JSON.stringify(FX_SH, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, A.DISCOVER_MEASURE), JSON.stringify(FX_ME, null, 2) + "\n");
  let spawned = 0;
  const exec = async () => { spawned += 1; return { stdout: "" }; };
  const ctx = { dir, opsRoot, roundId: ROUND, env: {}, modelFace: "faux", exec };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.status, "skip", "faux 面(本集成测零网络)");
  assert.equal(r.issues_opened, 0, "#563 清单时代出口零开票(faux 同)");
  const d4 = JSON.parse(fs.readFileSync(path.join(dir, A.DISCOVER_ENQUEUE), "utf8"));
  assert.equal(d4.round_id, ROUND);
  assert.equal(d4.gate_exclusivity, 0.25, "门槛常量在场(G_ENQUEUE 判据单源)");
  assert.deepEqual(d4.enqueued.map((x) => x.candidate), ["rdns"]);
  assert.equal(d4.n_enqueued, 1);
  assert.equal(d4.n_skipped, 1);
  assert.equal(d4.n_flagged, 0);
  assert.deepEqual(Object.keys(d4), ["round_id", "generated_at", "gate_exclusivity", "enqueued", "skipped", "flagged", "n_enqueued", "n_skipped", "n_flagged"], "d4 键序与 v1 ENQUEUE 写面逐字段同形");
  assert.ok(!fs.existsSync(path.join(opsRoot, "queue.md")), "#384:PROPOSE 停写,queue.md 不建");
  // #563:清单件两形都在(机读+人读);审计件 issues_opened 恒 0、candidates_file 指向清单件
  const cands = JSON.parse(fs.readFileSync(path.join(dir, A.DISCOVER_CANDIDATES_JSON), "utf8"));
  assert.equal(cands.n, 1, "达标面行数=enqueued+flagged(faux 夹具 1 条)");
  assert.equal(cands.candidates[0].candidate, "rdns");
  assert.equal(cands.candidates[0].url, "https://ip.thc.org");
  assert.equal(cands.candidates[0].classification, "enqueued");
  assert.equal(cands.selected_file, SELECTED_FILE, "点头文件名单源(工具面 SELECTED_FILE)");
  assert.match(cands.note, /加源轮实测填/, "三栏留空注(无证据即无话)");
  const md = fs.readFileSync(path.join(dir, A.DISCOVER_CANDIDATES_MD), "utf8");
  assert.match(md, /^# 发现轮候选清单\(/m, "人读表标题");
  assert.match(md, /\| rDNS 主机名 \| https:\/\/ip\.thc\.org \|/, "表行:名称+链接");
  assert.match(md, /未量/, "faux 面名册不可得:停更/同发布者/回声三栏如实未量(第 4 件纪律:不能算不装 PASS)");
  assert.match(md, /selected\.txt/, "点头办法入表");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.status, "skip");
  assert.match(art.reason, /faux_zero_emit/);
  assert.equal(art.issues_opened, 0);
  assert.equal(art.candidates_file, A.DISCOVER_CANDIDATES_JSON, "#563:审计件指向清单件");
  assert.equal(art.n_candidates, 1);
  assert.equal(art.phase, "candidates", "清单时代 phase(emit 守卫只认 emitting/emitted,不误伤)");
  assert.equal(spawned, 0, "#958 faux 面零 spawn(自动开票开关缺省开也一样——faux_zero_emit 纪律)");
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#958 开关关(OPS_DISCOVER_AUTO_ISSUE=0):旧行为——清单件照写、零 spawn、reason=no_auto_emit", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = path.join(opsRoot, "rounds", ROUND);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, A.DISCOVER_SHORTLIST), JSON.stringify(FX_SH, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, A.DISCOVER_MEASURE), JSON.stringify(FX_ME, null, 2) + "\n");
  let spawned = 0;
  const exec = async () => { spawned += 1; return { stdout: "" }; };
  const ctx = { dir, opsRoot, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar", OPS_DISCOVER_AUTO_ISSUE: "0" }, modelFace: "real", exec, rosterRows: null };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.status, "skip");
  assert.match(r.reason, /no_auto_emit/, "开关关 = #563 旧行为(只写清单件+点头清扫)");
  assert.equal(spawned, 0, "gh 零 spawn(token 在场也不开——出口只剩清单件)");
  assert.ok(fs.existsSync(path.join(dir, A.DISCOVER_CANDIDATES_JSON)), "清单件机读形在场");
  assert.ok(fs.existsSync(path.join(dir, A.DISCOVER_CANDIDATES_MD)), "清单件人读表在场");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.phase, "candidates");
  assert.equal(art.issues_opened, 0);
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#958 无 token:人话 skip 留痕(清单件已写,填好后下一轮补开)+零 spawn", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = path.join(opsRoot, "rounds", ROUND);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, A.DISCOVER_SHORTLIST), JSON.stringify(FX_SH, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, A.DISCOVER_MEASURE), JSON.stringify(FX_ME, null, 2) + "\n");
  let spawned = 0;
  const exec = async () => { spawned += 1; return { stdout: "" }; };
  const ctx = { dir, opsRoot, roundId: ROUND, env: {}, modelFace: "real", exec, rosterRows: null };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.status, "skip");
  assert.match(r.reason, /no_token/, "无 token = skip 不炸轮");
  assert.match(r.reason, /工具密钥/, "人话指路:设置 → 供应商 → 工具密钥 → GitHub");
  assert.match(r.reason, /候选清单件已写/, "清单件已写、下一轮补开的留痕");
  assert.equal(spawned, 0);
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.candidates_file, A.DISCOVER_CANDIDATES_JSON, "候选清单件指向不丢");
  assert.equal(art.n_candidates, 1);
  fs.rmSync(tmp, { recursive: true, force: true });
});

// —— #958 自动开票(缺省开):入队即开 needs-triage 工单 ——

function seedCurrentRound(opsRoot, roundId = ROUND) {
  const dir = path.join(opsRoot, "rounds", roundId);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, A.DISCOVER_SHORTLIST), JSON.stringify(FX_SH, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, A.DISCOVER_MEASURE), JSON.stringify(FX_ME, null, 2) + "\n");
  return dir;
}

function ghExecStub(calls, { listJson = "[]", createUrl = "https://github.com/steponeerror/ip-radar/issues/11\n", listThrows = false } = {}) {
  return async (cmd, argv) => {
    calls.push([cmd, ...argv]);
    if (argv[0] === "issue" && argv[1] === "list") {
      if (listThrows) { const e = new Error("gh list 失败"); e.code = 1; e.stderr = "gh: network down"; throw e; }
      return { stdout: listJson };
    }
    return { stdout: createUrl };
  };
}

test("#958 自动开票:token 在场缺省开 → 逐行查未关+开工单;工件 phase=emitted;信封计数含点扫", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedCurrentRound(opsRoot);
  const calls = [];
  const exec = ghExecStub(calls);
  const ctx = { dir, opsRoot, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, modelFace: "real", exec, rosterRows: null };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.status, "emitted", "自动开票面出口本体=emitted(非 skip)");
  assert.equal(r.issues_opened, 1, "信封 issues_opened=自动面 1(空轮目录点扫 0,合计仍 1)");
  assert.equal(r.issues_failed, 0);
  const list = calls.find((c) => c[1] === "issue" && c[2] === "list");
  assert.ok(list, "开票前先查未关同候选");
  assert.match(list.join(" "), /--search rdns 发现轮候选 in:title/, "重开防护按标题搜(候选+发现轮候选)");
  assert.match(list.join(" "), /--repo steponeerror\/ip-radar/, "查询同 ghIssueCreate 的 #348 repo 定向");
  const create = calls.find((c) => c[1] === "issue" && c[2] === "create");
  assert.ok(create, "查空 → 照开");
  assert.match(create.join(" "), /--label needs-triage/, "label 面=#563 同款");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.phase, "emitted");
  assert.equal(art.issues_opened, 1);
  assert.equal(art.issues[0].status, "created");
  assert.equal(art.issues[0].issue_url, "https://github.com/steponeerror/ip-radar/issues/11");
  assert.equal(art.candidates_file, A.DISCOVER_CANDIDATES_JSON, "清单件指向随出口写合入(extraArtifact)");
  assert.equal(art.n_candidates, 1);
  assert.equal(art.sweep.status, "done", "点扫结果照旧落盘本轮工件");
  assert.ok(fs.existsSync(path.join(dir, A.DISCOVER_CANDIDATES_MD)), "清单件人读表照写(证据不灭失)");
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#958 重开防护:未关同候选在场 → exists 不开(issue_url 留痕),零 create spawn", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedCurrentRound(opsRoot);
  const calls = [];
  const exec = ghExecStub(calls, { listJson: JSON.stringify([{ number: 9, title: `[source] rdns 发现轮候选(x)`, url: "https://github.com/steponeerror/ip-radar/issues/9" }]) });
  const ctx = { dir, opsRoot, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, modelFace: "real", exec, rosterRows: null };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.status, "exists", "全 exists = 新终态(一张没新开没败)");
  assert.equal(r.issues_opened, 0);
  assert.equal(r.issues_failed, 0);
  assert.equal(calls.filter((c) => c[2] === "create").length, 0, "未关同候选在场:零 create");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.deepEqual(art.issues[0], { candidate: "rdns", status: "exists",
    title: `[source] rdns 发现轮候选(${ROUND})`, issue_url: "https://github.com/steponeerror/ip-radar/issues/9" });
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#958 查询失败照开(宁开不漏):created 行 exists_query_failed 留痕", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedCurrentRound(opsRoot);
  const calls = [];
  const exec = ghExecStub(calls, { listThrows: true });
  const ctx = { dir, opsRoot, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, modelFace: "real", exec, rosterRows: null };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.status, "emitted", "查询败不拦开票");
  assert.equal(r.issues_opened, 1);
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.issues[0].status, "created");
  assert.match(art.issues[0].exists_query_failed, /network down/, "查询败因留痕在 created 行");
  fs.rmSync(tmp, { recursive: true, force: true });
});

// —— #563 第 3 件:点头清扫(选中文件 → 开票)——

// 造一个「清单已落、候选待筛」的旧轮目录(与 enqueueStageIssueExit 写面同形)
// extraCands(#563 修批):追加候选行(增量点名/跨轮重复用例用)
function seedPrevRound(opsRoot, roundId = "2026-06-01-0400-discover", extraCands = []) {
  const dir = path.join(opsRoot, "rounds", roundId);
  fs.mkdirSync(dir, { recursive: true });
  const cands = [{ candidate: "rdns", name: "rDNS 主机名", url: "https://ip.thc.org", source_channel: "needs",
    quote: "ip.thc.org 月度全量 parquet", evidence_ptr: "NEEDS.md:L14", exclusivity_estimate: 0.42, notes: "缺口",
    classification: "enqueued", reasons: [], gates: null }, ...extraCands];
  fs.writeFileSync(path.join(dir, A.DISCOVER_CANDIDATES_JSON), JSON.stringify({
    round_id: roundId, generated_at: "2026-06-01T04:30:00Z", selected_file: SELECTED_FILE, note: "note", n: cands.length,
    candidates: cands }, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), JSON.stringify({ round_id: roundId, model_face: "real",
    status: "skip", reason: "no_auto_emit(出口改候选清单件,所有者 selected.txt 点头后才开票,#563/#528)",
    issues_opened: 0, issues_failed: 0, issues: [], candidates_file: A.DISCOVER_CANDIDATES_JSON, n_candidates: 1,
    phase: "candidates" }, null, 2) + "\n");
  return dir;
}

test("#563 点头清扫:点头一条开一张(正文带选中行;工件 phase=emitted;清单件指向保留)", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedPrevRound(opsRoot);
  fs.writeFileSync(path.join(dir, SELECTED_FILE), "# 筛选:rDNS 这条要\nrDNS 主机名\n");
  const calls = [];
  const exec = async (cmd, argv) => { calls.push([cmd, ...argv]); return { stdout: "https://github.com/steponeerror/ip-radar/issues/9\n" }; };
  const env = { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" };
  const r = await sweepSelectedRounds({ opsRoot, currentRoundId: "2026-06-02-0400-discover", modelFace: "real", env, exec });
  assert.equal(r.status, "done");
  assert.equal(r.issues_opened, 1, "点头一条开一张");
  assert.equal(r.issues_failed, 0);
  assert.deepEqual(r.rounds, [{ round_id: "2026-06-01-0400-discover", opened: 1, failed: 0, unmatched: 0, status: "emitted", reason: null }]);
  assert.equal(calls.length, 1, "恰一次 gh spawn");
  assert.equal(calls[0][0], "gh");
  const bodyArg = calls[0][calls[0].indexOf("--body") + 1];
  assert.match(bodyArg, /所有者已在 .*selected\.txt 点头/, "正文带「所有者已在 <文件> 选中」");
  assert.match(bodyArg, /rDNS 主机名/, "正文带候选名");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.phase, "emitted");
  assert.equal(art.issues_opened, 1);
  assert.equal(art.issues[0].candidate, "rdns");
  assert.equal(art.issues[0].status, "created");
  assert.equal(art.candidates_file, A.DISCOVER_CANDIDATES_JSON, "重写保留清单件指向(prevExtra 合入)");
  assert.equal(art.n_candidates, 1);
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#563 点头清扫:重复运行不重开(已记 created 跳过);没点头/空选中零 spawn", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedPrevRound(opsRoot);
  fs.writeFileSync(path.join(dir, SELECTED_FILE), "rDNS 主机名\n");
  let spawned = 0;
  const exec = async () => { spawned += 1; return { stdout: "https://github.com/steponeerror/ip-radar/issues/9\n" }; };
  const env = { GH_TOKEN: "ghp_test" };
  const args = { opsRoot, currentRoundId: "2026-06-02-0400-discover", modelFace: "real", env, exec };
  const r1 = await sweepSelectedRounds(args);
  assert.equal(r1.issues_opened, 1);
  const r2 = await sweepSelectedRounds(args);
  assert.equal(r2.issues_opened, 0, "重复运行不重开(enqueue-issues.json 已记 created)");
  assert.equal(spawned, 1, "第二轮零 spawn");
  assert.match(r2.rounds[0].reason, /all_created/, "点名均已开:rounds[] 带原因留痕(#563 修批评审 P1-1)");
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8")).issues[0],
    { candidate: "rdns", status: "created", title: "[source] rdns 发现轮候选(2026-06-01-0400-discover)", issue_url: "https://github.com/steponeerror/ip-radar/issues/9" });
  // 没点头:删选中文件 → 零 spawn
  fs.rmSync(path.join(dir, SELECTED_FILE));
  const r3 = await sweepSelectedRounds(args);
  assert.equal(r3.issues_opened, 0);
  assert.equal(spawned, 1);
  // 空选中文件(全注释)→ 零 spawn
  fs.writeFileSync(path.join(dir, SELECTED_FILE), "# 只写了个标题,没点名\n");
  const r4 = await sweepSelectedRounds(args);
  assert.equal(r4.issues_opened, 0);
  assert.equal(spawned, 1);
  assert.deepEqual(r4.rounds, [], "空选中文件=没点名,无 rounds 留痕");
  fs.rmSync(tmp, { recursive: true, force: true });
});

// #563 修批评审 P1-1:增量点名不被守卫吞——先开 A,再追加 B,第二次 sweep 恰再开 1
const CARRIER_CAND = { candidate: "carrier_is_isp", name: "carrier / is_isp 出中国段", url: null, source_channel: "needs",
  quote: "IPinfo carrier 批量库", evidence_ptr: "NEEDS.md:L17", exclusivity_estimate: null, notes: "无 URL",
  classification: "enqueued", reasons: [], gates: null };

test("#563 修批 P1-1 增量点名:先开 A 再追加 B → 第二次 sweep 恰再 spawn 1 次、issues_opened===1(非回灌旧值)", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedPrevRound(opsRoot, "2026-06-01-0400-discover", [CARRIER_CAND]);
  fs.writeFileSync(path.join(dir, SELECTED_FILE), "rDNS 主机名\n");
  const calls = [];
  const exec = async (cmd, argv) => { calls.push([cmd, ...argv]); return { stdout: "https://github.com/steponeerror/ip-radar/issues/9\n" }; };
  const env = { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" };
  const args = { opsRoot, currentRoundId: "2026-06-02-0400-discover", modelFace: "real", env, exec };
  const r1 = await sweepSelectedRounds(args);
  assert.equal(r1.issues_opened, 1);
  assert.equal(calls.length, 1);
  // 主人追加 B(同文件追加一行)→ 下一轮点扫恰补开 B
  fs.appendFileSync(path.join(dir, SELECTED_FILE), "carrier / is_isp 出中国段\n");
  const r2 = await sweepSelectedRounds(args);
  assert.equal(r2.issues_opened, 1, "恰再开 1(旧守卫会把 B 整个吞掉,issues_opened 还回灌旧值 1→2 伪装)");
  assert.equal(calls.length, 2, "第二次 sweep 恰一次 gh spawn");
  assert.match(calls[1].join(" "), /carrier is_isp|carrier/, "开的是 B 不是重开 A");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.deepEqual(art.issues.map((x) => `${x.candidate}:${x.status}`).sort(), ["carrier_is_isp:created", "rdns:created"], "两行 created 都在工件(证据不灭失)");
  assert.equal(art.issues_opened, 2, "工件计数=合并 created 总数");
  // 第三轮:全 created → 零 spawn,rounds[] 留痕
  const r3 = await sweepSelectedRounds(args);
  assert.equal(r3.issues_opened, 0);
  assert.equal(calls.length, 2, "第三轮零 spawn");
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#563 修批 P1-1 失败重试:A 成功 B 失败后再扫 → B 恰重试 1 次(A 不重开)", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedPrevRound(opsRoot, "2026-06-01-0400-discover", [CARRIER_CAND]);
  fs.writeFileSync(path.join(dir, SELECTED_FILE), "rDNS 主机名\ncarrier / is_isp 出中国段\n");
  const calls = [];
  let n = 0;
  const exec = async (cmd, argv) => {
    calls.push([cmd, ...argv]);
    n += 1;
    if (n === 2) { const e = new Error("gh 失败"); e.code = 1; e.stderr = "gh: rate limit"; throw e; } // 第二发(B)失败
    return { stdout: `https://github.com/steponeerror/ip-radar/issues/${n}\n` };
  };
  const env = { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" };
  const args = { opsRoot, currentRoundId: "2026-06-02-0400-discover", modelFace: "real", env, exec };
  const r1 = await sweepSelectedRounds(args);
  assert.equal(r1.issues_opened, 1);
  assert.equal(r1.issues_failed, 1, "A 成功 B 失败(partial)");
  // 再扫:done 只含 A,B 不在 → 恰重试 B(旧守卫 phase=emitted 把 B 永远拦住)
  const r2 = await sweepSelectedRounds(args);
  assert.equal(r2.issues_opened, 1, "B 恰重试开 1");
  assert.equal(r2.issues_failed, 0);
  assert.equal(calls.length, 3, "总 spawn = A + B(败)+ B(重试),A 不重发");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  const byCand = Object.fromEntries(art.issues.map((x) => [x.candidate, x.status]));
  assert.deepEqual(byCand, { rdns: "created", carrier_is_isp: "created" }, "B 重试后 created;A 的 created 行保留(合并不抹)");
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#563 修批评审 #7 跨轮重复:同候选两轮都被点名 → 只开一张;slug 点名认(#6);URL 带 # fragment 不截(#17)", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dirA = seedPrevRound(opsRoot, "2026-05-30-0400-discover"); // 先扫,开票
  const dirB = seedPrevRound(opsRoot, "2026-05-31-0400-discover"); // 同候选再被点名 → 跨轮重复
  const dirC = seedPrevRound(opsRoot, "2026-06-01-0400-discover"); // slug 点名 + 带空名混合
  fs.writeFileSync(path.join(dirA, SELECTED_FILE), "rDNS 主机名\n");
  fs.writeFileSync(path.join(dirB, SELECTED_FILE), "rdns\n"); // slug 点名(#6:issue 标题用的就是 slug)
  fs.writeFileSync(path.join(dirC, SELECTED_FILE), "rdns\nhttps://example.org/feed#frag\n");
  const calls = [];
  const exec = async (cmd, argv) => { calls.push([cmd, ...argv]); return { stdout: "https://github.com/steponeerror/ip-radar/issues/9\n" }; };
  const r = await sweepSelectedRounds({ opsRoot, currentRoundId: "2026-06-02-0400-discover", modelFace: "real", env: { GH_TOKEN: "ghp_test" }, exec });
  assert.equal(r.issues_opened, 1, "同候选跨轮只开一张(先扫的轮开)");
  assert.equal(calls.length, 1);
  assert.equal(r.rounds[0].opened, 1);
  assert.equal(r.rounds[1].opened, 0, "后扫的轮不重开");
  assert.match(r.rounds[1].reason, /dup_across_rounds/, "跨轮重复 rounds[] 留痕带原因");
  assert.match(r.rounds[2].reason, /unmatched_only/, "混合轮:空名留痕带原因");
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dirC, ENQUEUE_ISSUES_ARTIFACT), "utf8")).unmatched_selections,
    ["https://example.org/feed#frag"], "URL 的 # fragment 不当注释截断(#17:截了=unmatched);slug rdns 点中不进 unmatched");
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#563 点头清扫:点空名 unmatched 留痕不开票;faux 零外发;轮目录缺=不猜", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedPrevRound(opsRoot);
  fs.writeFileSync(path.join(dir, SELECTED_FILE), "ghost-name\nrDNS 主机名\n");
  let spawned = 0;
  const exec = async () => { spawned += 1; return { stdout: "https://github.com/steponeerror/ip-radar/issues/9\n" }; };
  const env = { GH_TOKEN: "ghp_test" };
  const r = await sweepSelectedRounds({ opsRoot, currentRoundId: "x-discover", modelFace: "real", env, exec });
  assert.equal(r.issues_opened, 1, "真名照开");
  assert.equal(r.rounds[0].unmatched, 1, "空名留痕计数");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.deepEqual(art.unmatched_selections, ["ghost-name"], "unmatched_selections 入工件(不猜不弃)");
  // faux:选中文件在场也零 spawn,工件不动(phase 仍 candidates)
  fs.writeFileSync(path.join(dir, SELECTED_FILE), "rDNS 主机名\n");
  spawned = 0;
  const rf = await sweepSelectedRounds({ opsRoot, currentRoundId: "x-discover", modelFace: "faux", env, exec });
  assert.equal(rf.issues_opened, 0);
  assert.match(rf.reason, /faux_zero_emit/);
  assert.equal(spawned, 0);
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8")).phase, "emitted", "faux 点扫不改旧轮工件");
  // 轮目录读不到=零旧轮可扫,不猜
  const rm = await sweepSelectedRounds({ opsRoot: path.join(tmp, "nope"), currentRoundId: "x", modelFace: "real", env, exec });
  assert.match(rm.reason, /rounds_dir_missing/);
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#563 集成:真实面 enqueue 相位点扫旧轮点头候选(经 ctx.exec 注入)→ 开一张", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const prevDir = seedPrevRound(opsRoot, "2026-05-31-0400-discover");
  fs.writeFileSync(path.join(prevDir, SELECTED_FILE), "rDNS 主机名\n");
  const curDir = path.join(opsRoot, "rounds", ROUND);
  fs.mkdirSync(curDir, { recursive: true });
  fs.writeFileSync(path.join(curDir, A.DISCOVER_SHORTLIST), JSON.stringify(FX_SH, null, 2) + "\n");
  fs.writeFileSync(path.join(curDir, A.DISCOVER_MEASURE), JSON.stringify(FX_ME, null, 2) + "\n");
  const calls = [];
  const exec = async (cmd, argv) => { calls.push([cmd, ...argv]); return { stdout: "https://github.com/steponeerror/ip-radar/issues/10\n" }; };
  const ctx = { dir: curDir, opsRoot, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_DISCOVER_AUTO_ISSUE: "0" }, modelFace: "real", exec };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.status, "skip", "本轮出口本体=清单件 skip");
  assert.match(r.reason, /no_auto_emit/);
  assert.equal(r.issues_opened, 1, "信封 issues_opened=点扫开票数");
  assert.equal(calls.filter((c) => c[0] === "gh").length, 1, "gh 恰一发(名册取数走同一 exec 注入缝,不计入)");
  assert.equal(JSON.parse(fs.readFileSync(path.join(curDir, ENQUEUE_ISSUES_ARTIFACT), "utf8")).issues_opened, 0, "本轮审计件仍 0(开票记在目标轮)");
  assert.equal(JSON.parse(fs.readFileSync(path.join(prevDir, ENQUEUE_ISSUES_ARTIFACT), "utf8")).issues_opened, 1, "目标轮工件记 created");
  const curArt = JSON.parse(fs.readFileSync(path.join(curDir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(curArt.sweep.status, "done", "#563 修批评审 #8:sweep 结果落盘本轮工件");
  assert.deepEqual(curArt.sweep.rounds, [{ round_id: "2026-05-31-0400-discover", opened: 1, failed: 0, unmatched: 0, status: "emitted", reason: null }]);
  assert.equal(curArt.sweep.unmatched, 0);
  fs.rmSync(tmp, { recursive: true, force: true });
});
