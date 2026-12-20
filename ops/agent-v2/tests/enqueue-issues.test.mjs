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
  assert.match(d.body, /- 独占率估值:0\.42/);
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
  assert.match(r.reason, /其他凭据 → github/, "人话指路:设置 → 供应商 → 其他凭据 → github(#960 修批 P2-6)");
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
    if (argv[0] === "api") { // #1547:ghIssueListTitles 改走 gh api --paginate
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
  const list = calls.find((c) => c[1] === "api"); // #1547:gh api 分页面
  assert.ok(list, "开票前先列全量票(#960 修批 P1-2:不依赖 --search)");
  const listArgv = list.join(" ");
  assert.match(listArgv, /api --paginate repos\/steponeerror\/ip-radar\/issues -X GET -f state=all -F per_page=100/, "gh api 分页取全量票(含已关;#1547 取代 --limit 500 单次面)");
  assert.ok(!listArgv.includes("--search"), "不用 --search(中文分词空命中/slug 碰撞假命中不可证,#960 修批 P1-1/P1-2)");
  assert.match(listArgv, /repos\/steponeerror\/ip-radar\/issues/, "repo 定向走 api 路径字面量(gh api 无 --repo 旗标;#348 同律,#1547)");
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
  // #1550 P2-2:桩供 html_url(REST 真实网页地址字段)与 url(api 机器地址),断言 issue_url 取的是网页地址
  const exec = ghExecStub(calls, { listJson: JSON.stringify([{ number: 9, title: `[source] rdns 发现轮候选(x)`, html_url: "https://github.com/steponeerror/ip-radar/issues/9", url: "https://api.github.com/repos/steponeerror/ip-radar/issues/9" }]) });
  const ctx = { dir, opsRoot, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, modelFace: "real", exec, rosterRows: null };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.status, "exists", "全 exists = 新终态(一张没新开没败)");
  assert.equal(r.issues_opened, 0);
  assert.equal(r.issues_failed, 0);
  assert.equal(calls.filter((c) => c[2] === "create").length, 0, "未关同候选在场:零 create");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.deepEqual(art.issues[0], { candidate: "rdns", status: "exists",
    title: `[source] rdns 发现轮候选(${ROUND})`,
    matched_title: "[source] rdns 发现轮候选(x)", issue_number: 9,
    issue_url: "https://github.com/steponeerror/ip-radar/issues/9" });
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#960 修批 P1-1 命中但标题不符(子串/分词相近/他候选)→ 未命中照开 create", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedCurrentRound(opsRoot);
  const calls = [];
  const exec = ghExecStub(calls, { listJson: JSON.stringify([
    { number: 3, title: "rdns 发现轮候选旧 queue 行(无前缀)", url: "https://github.com/steponeerror/ip-radar/issues/3", state: "open" },
    { number: 4, title: "[source] rdns_deep 发现轮候选(x)", url: "https://github.com/steponeerror/ip-radar/issues/4", state: "open" },
  ]) });
  const ctx = { dir, opsRoot, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, modelFace: "real", exec, rosterRows: null };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.issues_opened, 1, "命中标题不带本候选前缀 = 未命中,照开");
  assert.equal(calls.filter((c) => c[2] === "create").length, 1);
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.issues[0].status, "created");
  assert.equal(art.issues[0].exists_query_failed, undefined, "列表成功非败,无败因键");
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#960 修批 P2-4 命中已关票 → exists_closed 不开(关因不猜只记 state);多条命中取编号最小未关", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  // 多条命中:已关 #5 + 已关 #12 + 未关 #9 → 取编号最小未关 #9(exists)
  const dir = seedCurrentRound(opsRoot);
  const calls = [];
  const exec = ghExecStub(calls, { listJson: JSON.stringify([
    { number: 12, title: "[source] rdns 发现轮候选(旧)", url: "https://github.com/steponeerror/ip-radar/issues/12", state: "closed" },
    { number: 5, title: "[source] rdns 发现轮候选(更旧)", url: "https://github.com/steponeerror/ip-radar/issues/5", state: "closed" },
    { number: 9, title: "[source] rdns 发现轮候选(x)", url: "https://github.com/steponeerror/ip-radar/issues/9", state: "open" },
  ]) });
  const ctx = { dir, opsRoot, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, modelFace: "real", exec, rosterRows: null };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.status, "exists");
  assert.equal(calls.filter((c) => c[2] === "create").length, 0, "有未关命中:零 create");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.issues[0].status, "exists");
  assert.equal(art.issues[0].issue_number, 9, "编号最小未关优先");
  fs.rmSync(tmp, { recursive: true, force: true });
  // 全已关:exists_closed 不开(所有者关过的不每天重开,「测量建言,人裁终局」);关因不猜只记 state
  const tmp2 = tmpDir();
  const opsRoot2 = path.join(tmp2, "docs", "ops");
  const dir2 = seedCurrentRound(opsRoot2);
  const calls2 = [];
  const exec2 = ghExecStub(calls2, { listJson: JSON.stringify([
    { number: 5, title: "[source] rdns 发现轮候选(更旧)", url: "https://github.com/steponeerror/ip-radar/issues/5", state: "closed" },
  ]) });
  const ctx2 = { dir: dir2, opsRoot: opsRoot2, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, modelFace: "real", exec: exec2, rosterRows: null };
  const r2 = await enqueueStageIssueExit(ctx2);
  assert.equal(r2.issues_opened, 0);
  assert.equal(calls2.filter((c) => c[2] === "create").length, 0, "已关命中也止步:零 create");
  const art2 = JSON.parse(fs.readFileSync(path.join(dir2, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.deepEqual(art2.issues[0], { candidate: "rdns", status: "exists_closed",
    title: `[source] rdns 发现轮候选(${ROUND})`,
    matched_title: "[source] rdns 发现轮候选(更旧)", issue_number: 5,
    issue_url: "https://github.com/steponeerror/ip-radar/issues/5", state: "closed" });
  fs.rmSync(tmp2, { recursive: true, force: true });
});

test("#960 修批 P2-3 列表败因空串兜 unknown:created 行留痕不丢", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedCurrentRound(opsRoot);
  const calls = [];
  const exec = async (cmd, argv) => {
    calls.push([cmd, ...argv]);
    if (argv[0] === "api") { const e = new Error(""); e.code = 1; e.stderr = ""; throw e; } // #1547:ghIssueListTitles 改走 gh api --paginate
    return { stdout: "https://github.com/steponeerror/ip-radar/issues/11\n" };
  };
  const ctx = { dir, opsRoot, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, modelFace: "real", exec, rosterRows: null };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.issues_opened, 1, "列表败照开");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.issues[0].status, "created");
  assert.equal(art.issues[0].exists_query_failed, "unknown", "败因空串兜 unknown(不静默无痕)");
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#960 修批 P2-2 同轮重入:工件已记 created/exists/exists_closed 的候选短路(不发查询不开票);failed 照重试", async () => {
  const dir = tmpDir();
  fs.writeFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), JSON.stringify({ round_id: ROUND, phase: "emitted",
    issues_opened: 1, issues_failed: 1, issues: [
      { candidate: "rdns", status: "created", title: "t", issue_url: "https://github.com/steponeerror/ip-radar/issues/1" },
      { candidate: "have_one", status: "exists", title: "t", issue_url: "https://github.com/steponeerror/ip-radar/issues/2" },
      { candidate: "was_closed", status: "exists_closed", title: "t", issue_url: "https://github.com/steponeerror/ip-radar/issues/3", state: "closed" },
      { candidate: "roster_hit", status: "rejected_roster", title: "t", issue_number: 1435 }, // #1527 评审 P2-4:名册命中行同入短路集
      { candidate: "carrier_is_isp", status: "failed", title: "t", code: "gh_error", reason: "rate limit" },
    ] }, null, 2) + "\n");
  const calls = [];
  const exec = async (cmd, argv) => { calls.push([cmd, ...argv]); return { stdout: "https://github.com/steponeerror/ip-radar/issues/20\n" }; };
  const rows = ["rdns", "have_one", "was_closed", "roster_hit", "carrier_is_isp"].map((candidate) => ({ candidate, name: candidate, reasons: [] }));
  const r = await runEnqueueIssueExit({ roundId: ROUND, dir, rows, shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, exec,
    // #1527 评审 P2-3:真传名册含 roster_hit——重入短路才直接被「rejected 行不翻倍」钉住
    rejectRoster: [{ candidate: "roster_hit", date: "2026-12-01", reason: "人工拒收", source: "docs/research/x.md", issue: 1435 }] });
  assert.equal(r.issues_opened, 1, "只有 failed 的 carrier 重试开一张");
  assert.equal(calls.length, 1, "在案四候选零 spawn(不重发查询也不重开;名册命中行不追加重复行,#1527 评审 P2-4)");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.issues.length, 6, "先程 5 行保留 + 重试 1 行(证据不灭失)");
  assert.equal(art.issues.filter((x) => x.status === "rejected_roster").length, 1, "rejected 行不因重入翻倍");
  assert.equal(art.issues_opened, 2, "工件计数=合并 created 总数");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("#1547 review-1550-r2 P2-2:多候选行只拉一次全量清单(真仓一次 23.5 秒,逐行重拉 = N×23.5 秒);清单败照开不变", async () => {
  const dir = tmpDir();
  const calls = [];
  const exec = ghExecStub(calls, { listJson: "[]" });
  const rows = ["alpha_feed", "beta_feed", "gamma_feed"].map((candidate) => ({ candidate, name: candidate, reasons: [] }));
  const r = await runEnqueueIssueExit({ roundId: ROUND, dir, rows, shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, exec, auto: true });
  assert.equal(r.issues_opened, 3, "清单空 → 三候选各开一张");
  assert.equal(calls.filter((c) => c[1] === "api").length, 1, "全量清单与候选行无关,一轮只取一次");
  assert.equal(calls.filter((c) => c[2] === "create").length, 3);
  fs.rmSync(dir, { recursive: true, force: true });
  // 清单败:每行仍照开(宁开不漏),败因留痕
  const dir2 = tmpDir();
  const calls2 = [];
  const exec2 = ghExecStub(calls2, { listThrows: true });
  const r2 = await runEnqueueIssueExit({ roundId: ROUND, dir: dir2, rows, shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, exec: exec2, auto: true });
  assert.equal(r2.issues_opened, 3, "清单败照开");
  const art2 = JSON.parse(fs.readFileSync(path.join(dir2, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.ok(art2.issues.every((x) => x.status === "created" && x.exists_query_failed), "败因在 created 行留痕");
  fs.rmSync(dir2, { recursive: true, force: true });
});

test("#1653 清单分页截断:工件 list_truncated 留痕,查重照旧宁开不漏(行为不变)", async () => {
  const dir = tmpDir();
  const calls = [];
  // 50 页空数组页 = 到 GH_LIST_MAX_PAGES 上限 → ghIssueListTitles 返 truncated:true
  const exec = ghExecStub(calls, { listJson: "[]".repeat(50) });
  const rows = ["alpha_feed"].map((candidate) => ({ candidate, name: candidate, reasons: [] }));
  const r = await runEnqueueIssueExit({ roundId: ROUND, dir, rows, shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, exec, auto: true });
  assert.equal(r.issues_opened, 1, "截断不改查重行为(照旧当全量,宁开不漏)");
  assert.equal(calls.filter((c) => c[1] === "api").length, 1);
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.list_truncated, true, "截断告警入出口工件(①惰性缓存/②截断告警,#1653)");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("#1653 review-1681 P1:截断轮 list_truncated 同轮重入 / 点扫重写工件后键仍在(证据永不灭失)", async () => {
  const dir = tmpDir();
  const env = { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" };
  const rows = ["alpha_feed"].map((candidate) => ({ candidate, name: candidate, reasons: [] }));
  const execTrunc = ghExecStub([], { listJson: "[]".repeat(50) });
  await runEnqueueIssueExit({ roundId: ROUND, dir, rows, shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env, exec: execTrunc, auto: true });
  let art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.list_truncated, true, "前提:首轮截断已留告警键");
  // 同轮重入(auto):候选全在 prevDone,循环全短路不调 listOnce,writeArtifact 整写不抹键
  const calls2 = [];
  const exec2 = ghExecStub(calls2, { listJson: "[]" });
  await runEnqueueIssueExit({ roundId: ROUND, dir, rows, shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env, exec: exec2, auto: true });
  assert.equal(calls2.length, 0, "全短路重入零查询");
  art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.list_truncated, true, "同轮重入后截断告警键仍在");
  // 点扫面(runEnqueueIssueExit 不传 auto,同点头清扫调用形):重写工件同样不抹
  const calls3 = [];
  const exec3 = ghExecStub(calls3, { listJson: "[]" });
  await runEnqueueIssueExit({ roundId: ROUND, dir, rows, shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env, exec: exec3 });
  assert.equal(calls3.length, 0, "点扫面短路零查询");
  art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.list_truncated, true, "点扫重写后截断告警键仍在");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("#1653 未截断轮不带 list_truncated 键(零噪音)", async () => {
  const dir = tmpDir();
  const exec = ghExecStub([], { listJson: "[]" });
  const rows = ["alpha_feed"].map((candidate) => ({ candidate, name: candidate, reasons: [] }));
  await runEnqueueIssueExit({ roundId: ROUND, dir, rows, shortlist: FX_SH, measure: FX_ME,
    modelFace: "real", env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, exec, auto: true });
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.list_truncated, undefined, "未截断无告警键");
  fs.rmSync(dir, { recursive: true, force: true });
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

// —— #960 修批 ——

test("#960 修批 P2-1 自动面已开 X + 旧轮 selected.txt 点名 X → 点扫不重开(crossDone 含本轮已开面)", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const prevDir = seedPrevRound(opsRoot, "2026-05-31-0400-discover");
  fs.writeFileSync(path.join(prevDir, SELECTED_FILE), "rDNS 主机名\n"); // 旧轮点名本轮自动面刚开的候选
  const curDir = seedCurrentRound(opsRoot);
  const calls = [];
  const exec = ghExecStub(calls);
  const ctx = { dir: curDir, opsRoot, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, modelFace: "real", exec, rosterRows: null };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.issues_opened, 1, "信封只计自动面开的那一张(点扫零重开)");
  assert.equal(calls.filter((c) => c[2] === "create").length, 1, "create 恰一发(自动面);点扫对同候选零 create");
  const sweepRound = r.issues.find((x) => x?.round_id === "2026-05-31-0400-discover"); // 信封 issues[] 含 sweep.rounds
  assert.match(sweepRound?.reason ?? "", /dup_across_rounds/, "旧轮点名同候选:跨轮重复留痕不开");
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#960 修批 S5 emit 守卫触发:guard_reason 追加进最终合并写的工件(冻结面不重写,sweep 键同批合入)", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedCurrentRound(opsRoot);
  // 预埋崩溃窗工件(phase=emitting,含已开全稿)→ 守卫拦下不重写
  fs.writeFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), JSON.stringify({ round_id: ROUND, phase: "emitting",
    issues_opened: 1, issues_failed: 0, issues: [{ candidate: "rdns", status: "created",
      issue_url: "https://github.com/steponeerror/ip-radar/issues/1" }] }, null, 2) + "\n");
  let spawned = 0;
  const exec = async () => { spawned += 1; return { stdout: "" }; };
  const ctx = { dir, opsRoot, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, modelFace: "real", exec, rosterRows: null };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.status, "skip");
  assert.match(r.reason, /emit_guard/);
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.match(art.guard_reason ?? "", /emit_guard/, "守卫触发原因留痕进工件(#960 修批 S5)");
  assert.equal(art.phase, "emitting", "冻结面不重写(phase 仍是崩溃窗原值)");
  assert.equal(art.issues[0].issue_url, "https://github.com/steponeerror/ip-radar/issues/1", "已开全稿存活");
  assert.ok(art.sweep, "sweep 键照常合入");
  assert.equal(spawned, 0);
  fs.rmSync(tmp, { recursive: true, force: true });
});

// #1478 拒收名册:自动开票前按候选名(不带轮号)对照人工拒收留痕,开着的不开、
// 已拒过(含 wontfix 票)不开并留一行 rejected_roster;名册读不到=退回 #1478 前行为。
import { loadRejectRoster, REJECT_ROSTER_FILE } from "../tools/enqueue-issues.mjs";

test("#1478 跨轮同候选不重开:名册命中(带票号)→ rejected_roster 留痕,零 spawn 不开票", async () => {
  const dir = tmpDir();
  let spawned = 0;
  const exec = async () => { spawned += 1; return { stdout: "" }; };
  const roster = [{ candidate: "monosans_proxy_list", date: "2026-11-30", reason: "代理轴已饱和(排他率 7.3%)", source: "docs/research/2026-11-30-malwareworld/crosscheck.md", issue: 1435 }];
  const r = await runEnqueueIssueExit({ roundId: ROUND, dir, rows: [{ candidate: "monosans_proxy_list", name: "monosans/proxy-list", reasons: [] }], shortlist: null, measure: null,
    modelFace: "real", env: { GH_TOKEN: "ghp_test" }, exec, rejectRoster: roster });
  assert.equal(spawned, 0, "命中名册零 gh spawn(不开票)");
  assert.equal(r.issues_opened, 0);
  assert.equal(r.status, "exists", "零新开终态=exists(#958 词表;rejected 行不计开不计败)");
  const row = r.issues[0];
  assert.equal(row.status, "rejected_roster");
  assert.equal(row.reason, "已拒过(#1435)", "留痕带票号");
  assert.equal(row.issue_number, 1435);
  assert.equal(row.roster_date, "2026-11-30");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.issues[0].status, "rejected_roster", "出口工件留「已拒过(票号)」行");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("#1478 名册命中(无票号=人工发现轮拒收)→ 留痕一行带日期;未命中的候选行为不变照开", async () => {
  const dir = tmpDir();
  const calls = [];
  const exec = async (cmd, argv) => { calls.push([cmd, ...argv]); return { stdout: "https://github.com/steponeerror/ip-radar/issues/9\n" }; };
  const roster = [{ candidate: "scans_io", date: "2026-12-18", reason: "非商用+登录墙+TB 级", source: "docs/reports/2026-12-18-discover-exposure/shortlist.md", issue: null }];
  const r = await runEnqueueIssueExit({ roundId: ROUND, dir, rows: [
    { candidate: "scans_io", name: "scans.io", reasons: [] },
    { candidate: "rdns", name: "rDNS 主机名", reasons: [] },
  ], shortlist: FX_SH, measure: FX_ME, modelFace: "real", env: { GH_TOKEN: "ghp_test" }, exec, rejectRoster: roster });
  const rej = r.issues.find((x) => x.candidate === "scans_io");
  assert.equal(rej.status, "rejected_roster");
  assert.equal(rej.reason, "已拒过(名册 2026-12-18)", "无票号留痕带名册日期");
  assert.equal(rej.issue_number, undefined);
  assert.equal(r.issues_opened, 1, "未命中候选照常开票");
  assert.equal(calls.filter((c) => c.includes("create")).length, 1, "create 恰一发(rdns)");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("#1478 名册回放:2026-12-19-0500 轮六候选走 runEnqueueIssueExit——交付名册拒四开一(#1527 评审 P1-2:内联整份真名册)", async () => {
  const dir = tmpDir();
  const calls = [];
  // 回放钉名册内容:整份 15 行与 docs/ops/rounds/reject-roster.json 同值(docs 仓不在本仓,
  // 不跨 checkout 读;yuexuan521_honeypot_blocklist 已按 #1527 评审 P2-6 从名册删行)。
  // 每票 wontfix 理由同源票内讨论;monosans/scans_io 带调研文档实测口径。
  const roster = [
    { candidate: "alice39s_ipinfo_csv_lite", date: "2026-12-18", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1360", issue: 1360 },
    { candidate: "analogic_ipgeo", date: "2026-12-18", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1359", issue: 1359 },
    { candidate: "emth361h_honeypot_iocs", date: "2026-12-18", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1356", issue: 1356 },
    { candidate: "ercindedeoglu_proxies", date: "2026-12-19", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1438", issue: 1438 },
    { candidate: "feodo_tracker", date: "2026-12-17", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1118", issue: 1118 },
    { candidate: "ffraud_com_ip_fraud_database", date: "2026-12-17", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1176", issue: 1176 },
    { candidate: "ipinfo_sample_ip_to_mobile_carri", date: "2026-12-17", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1179", issue: 1179 },
    { candidate: "kraloveckey_threat_intelligence_", date: "2026-12-17", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1181", issue: 1181 },
    { candidate: "monosans_proxy_list", date: "2026-11-30", reason: "2026-11-30 malwareworld 轮实测 1,518 键、排他率 7.3%,判「代理轴已饱和」拒收;12-19 又开 #1435(wontfix)", source: "docs/research/2026-11-30-malwareworld/crosscheck.md §表", issue: 1435 },
    { candidate: "opengeoip_databases", date: "2026-12-18", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1358", issue: 1358 },
    { candidate: "proxysx_carriers", date: "2026-12-17", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1112", issue: 1112 },
    { candidate: "scans_io", date: "2026-12-18", reason: "Project Sonar(scans.io)REJECT:许可(非商用)+登录墙+TB 级与小机不兼容,站内托管面只剩 2020–2021 论文工件", source: "docs/reports/2026-12-18-discover-exposure/shortlist.md", issue: 1436 },
    { candidate: "sslbl", date: "2026-12-17", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1117", issue: 1117 },
    { candidate: "y1ng_opendata", date: "2026-12-19", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1437", issue: 1437 },
    { candidate: "ziyadnz_threat_intel_ip_feeds", date: "2026-12-17", reason: "wontfix 关闭(理由见票内讨论); 自动开票候选人工判不收", source: "https://github.com/steponeerror/ip-radar/issues/1180", issue: 1180 },
  ];
  const rows = ["second_edge_intel", "yuexuan521_honeypot_blocklist", "monosans_proxy_list", "scans_io", "y1ng_opendata", "ercindedeoglu_proxies"]
    .map((candidate) => ({ candidate, name: candidate, reasons: [] }));
  // stub 分面:issue 清单(#1550 起 = gh api --paginate REST state=all,无 --json)=
  // 目标仓真实状态模型——#1434 存在且已关(所有者裁过留短表观察,#1527 评审 P2-6),
  // 其余六候选不在仓;create 面回新票 URL。
  const exec = async (cmd, argv) => {
    calls.push([cmd, ...argv]);
    if (argv.includes("state=all")) return { stdout: JSON.stringify([
      { number: 1434, title: "[source] yuexuan521_honeypot_blocklist 发现轮候选(2026-12-19-0500-discover)", url: "https://github.com/steponeerror/ip-radar/issues/1434", state: "closed" },
    ]) };
    return { stdout: "https://github.com/steponeerror/ip-radar/issues/new\n" };
  };
  const r = await runEnqueueIssueExit({ roundId: "2026-12-19-0500-discover", dir, rows, shortlist: null, measure: null,
    modelFace: "real", env: { GH_TOKEN: "ghp_test" }, exec, rejectRoster: roster, auto: true }); // auto=true 同真轮自动面(#958:逐行先查目标仓全量票)
  const st = Object.fromEntries(r.issues.map((x) => [x.candidate, x.status]));
  // 名册命中四条(留痕带真票号):monosans #1435 / scans_io #1436 / y1ng #1437 / ercindedeoglu #1438
  const rejNums = r.issues.filter((x) => x.status === "rejected_roster").map((x) => x.issue_number).sort((a, b) => a - b);
  assert.deepEqual(rejNums, [1435, 1436, 1437, 1438], "交付名册拒四(回填后比工单验收句多拒的几条都是已关 wontfix 票)");
  assert.equal(st.monosans_proxy_list, "rejected_roster");
  assert.equal(st.scans_io, "rejected_roster");
  assert.equal(st.y1ng_opendata, "rejected_roster");
  assert.equal(st.ercindedeoglu_proxies, "rejected_roster");
  assert.match(r.issues.find((x) => x.candidate === "monosans_proxy_list").reason, /已拒过\(#1435\)/);
  assert.equal(st.second_edge_intel, "created", "不在名册且无票的候选照开(唯一新开)");
  assert.equal(st.yuexuan521_honeypot_blocklist, "exists_closed", "#1434 不在名册(P2-6 删行):已关票经 #958 查重拦下,不进名册口径");
  assert.equal(r.issues_opened, 1, "六候选拒四开一(#1527 评审 P1-2 实测口径)");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("#1478 loadRejectRoster:从 <opsRoot>/rounds 读文件;缺文件/坏 JSON=空(fail-soft);candidate 大小写归一", () => {
  const tmp = tmpDir();
  const rounds = path.join(tmp, "rounds");
  fs.mkdirSync(rounds, { recursive: true });
  assert.deepEqual(loadRejectRoster({}), [], "无 opsRoot=空");
  assert.deepEqual(loadRejectRoster({ opsRoot: tmp }), [], "缺文件=空(退回 #1478 前行为)");
  fs.writeFileSync(path.join(rounds, REJECT_ROSTER_FILE), "{ not json");
  assert.deepEqual(loadRejectRoster({ opsRoot: tmp }), [], "坏 JSON=空");
  fs.writeFileSync(path.join(rounds, REJECT_ROSTER_FILE), JSON.stringify({ rejected: [
    { candidate: "Scans_IO", date: "2026-12-18", reason: "x", source: "y", issue: 1436 },
    { candidate: "str_issue", date: "2026-12-19", reason: "手写票号字符串", source: "z", issue: "1439" }, // #1527 评审 P3-7:字符串票号先 Number 再判
    { candidate: "", issue: 1 },
    "junk",
  ] }) );
  const rows = loadRejectRoster({ opsRoot: tmp });
  assert.deepEqual(rows, [
    { candidate: "scans_io", date: "2026-12-18", reason: "x", source: "y", issue: 1436 },
    { candidate: "str_issue", date: "2026-12-19", reason: "手写票号字符串", source: "z", issue: 1439 },
  ], "键小写归一,无 candidate 行丢弃,字符串票号归一成数");
  fs.rmSync(tmp, { recursive: true, force: true });
});

// —— #1527 评审回修 ——

test("#1527 评审 P1-3/P3-8:出口工件记名册读数 reject_roster(file/status/rows_n);经 enqueueStageIssueExit 缺省读 <opsRoot>/rounds 全链命中", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedCurrentRound(opsRoot);
  // 名册文件放 <opsRoot>/rounds/(生产形态:数据卷 DOCS_ROOT/ops/rounds/,#1527 评审 P1-3)
  fs.mkdirSync(path.join(opsRoot, "rounds"), { recursive: true });
  fs.writeFileSync(path.join(opsRoot, "rounds", REJECT_ROSTER_FILE), JSON.stringify({ rejected: [
    { candidate: "rdns", date: "2026-12-20", reason: "人工拒收", source: "docs/research/x.md", issue: null },
  ] }));
  const calls = [];
  const exec = ghExecStub(calls);
  // ctx.rejectRoster 不注入 → 走缺省读文件链(P3-8:接线端到端面)
  const ctx = { dir, opsRoot, roundId: ROUND, env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, modelFace: "real", exec, rosterRows: null };
  const r = await enqueueStageIssueExit(ctx);
  assert.equal(r.issues_opened, 0, "rdns 被名册拦下,零新开");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.issues[0].status, "rejected_roster", "出口工件留 rejected 行(缺省链端到端)");
  assert.deepEqual(art.reject_roster, { file: path.join(opsRoot, "rounds", REJECT_ROSTER_FILE), status: "ok", rows_n: 1 }, "reject_roster 读数入工件(P1-3:缺位可见面)");
  // 缺文件面:status=missing 一样留痕(生产静默失效的反面)
  fs.rmSync(path.join(opsRoot, "rounds", REJECT_ROSTER_FILE));
  const dir2 = seedCurrentRound(opsRoot, "2026-06-02-0400-discover"); // 另一轮目录:同轮重入会撞 prevDone 短路(非本用例面)
  const r2 = await enqueueStageIssueExit({ dir: dir2, opsRoot, roundId: "2026-06-02-0400-discover", env: { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" }, modelFace: "real", exec: ghExecStub([]), rosterRows: null });
  assert.equal(r2.issues_opened, 1, "名册缺位=退回 #1478 前行为(照开)");
  const art2 = JSON.parse(fs.readFileSync(path.join(dir2, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art2.reject_roster.status, "missing", "缺位留痕不静默");
  assert.equal(art2.reject_roster.rows_n, 0);
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("#1527 评审 P2-5:点扫面不查名册——selected.txt 点名名册内候选仍开票(点名即裁)", async () => {
  const tmp = tmpDir();
  const opsRoot = path.join(tmp, "docs", "ops");
  const dir = seedPrevRound(opsRoot);
  fs.mkdirSync(path.join(opsRoot, "rounds"), { recursive: true });
  fs.writeFileSync(path.join(opsRoot, "rounds", REJECT_ROSTER_FILE), JSON.stringify({ rejected: [
    { candidate: "rdns", date: "2026-06-01", reason: "人工拒收", source: "docs/research/x.md", issue: null },
  ] })); // #1527 评审 P2-3:真放一份含 rdns 的名册——点扫面将来若开始读名册,这条立刻红
  fs.writeFileSync(path.join(dir, SELECTED_FILE), "rDNS 主机名\n"); // 点名名册内候选 rdns
  const calls = [];
  // sweepSelectedRounds 不接名册参数(#1527 评审 P2-5 保留现状):即使候选与名册行同
  // candidate 也照开——名册只拦自动面,点名即裁。
  const exec = async (cmd, argv) => { calls.push([cmd, ...argv]); return { stdout: "https://github.com/steponeerror/ip-radar/issues/30\n" }; };
  const env = { GH_TOKEN: "ghp_test", OPS_GH_REPO: "steponeerror/ip-radar" };
  const r = await sweepSelectedRounds({ opsRoot, currentRoundId: "2026-06-02-0400-discover", modelFace: "real", env, exec });
  assert.equal(r.issues_opened, 1, "点扫面点名即裁,名册不拦(selected.txt 是比名册更新的人裁)");
  const art = JSON.parse(fs.readFileSync(path.join(dir, ENQUEUE_ISSUES_ARTIFACT), "utf8"));
  assert.equal(art.issues[0].status, "created");
  assert.ok(!art.issues.some((x) => x.status === "rejected_roster"), "点扫面零 rejected 行");
  fs.rmSync(tmp, { recursive: true, force: true });
});
