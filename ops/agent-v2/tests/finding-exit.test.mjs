// finding-exit.test.mjs — finding 出口三件套共享模块单元(#607 票 A;设计稿 §2.2 首行:
// 被测代码 v2 生产仍在用 steps.mjs:17 RETRO/ANCHOR_SWEEP 面、v2 测试此前零引用)。
// 钉的规矩(sp:293/:304/:318/:347/:400/:448 对应旧用例的规矩,不带 v1 编排脚手架):
// ①parseFindings 三形(合法行投影/坏行整桌拒/n_fail≠回算拒);②issue 稿与 lark 稿字段;
// ③dry-run 零外发(OPS_SWEEP_DRY_RUN=1);④GH/飞书任一失败不炸轮、留痕;
// ⑤OPS_GH_REPO 透传落 --repo argv(#348);⑥skip 留痕(findings=0/replay/降级)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = import.meta.dirname;
const { parseFindings, findingIssueDraft, findingLarkDraft, runFindingExits } =
  await import(path.join(HERE, "../../pipeline-core/pipeline/finding-exit.mjs"));
const { parseConcatJsonArrays, ghIssueListTitles } =
  await import(path.join(HERE, "../../pipeline-core/tools/measurement.mjs")); // #1550 P1/P2 直测解析器与清单归一

const goodRow = (ip = "185.220.101.1") => ({ ip, expect: "tor", ok: false, reason: "stub", verdict: "malicious", confidence: 0.9, accusers: ["cins"], conflict: false });

// ① parseFindings:合法 finding 行投影 + 冲突行 conflict 留痕;ok=true 的行不投影
test("parseFindings:指控行投影,ok 行与 conflict 字段各归各位", () => {
  const d = { anchors: [["8.8.8.8", "clean"]], results: [goodRow(), { ip: "8.8.8.8", expect: "clean", ok: true, reason: null, verdict: "benign", confidence: 0, accusers: [], conflict: false },
    { ...goodRow("9.9.9.9"), conflict: true }], n_fail: 2 };
  const r = parseFindings(d);
  assert.equal(r.ok, true);
  assert.deepEqual(r.findings.map((f) => f.ip), ["185.220.101.1", "9.9.9.9"]);
  assert.equal(r.findings[1].conflict, true, "conflict=true 投影(#188 benign② 留痕面)");
  assert.equal(r.findings[0].conflict, false);
});

test("parseFindings:坏行形状/n_fail 计数不符 → ok:false(出口不动作,宁少算)", () => {
  const badRow = { ...goodRow(), confidence: "high" }; // confidence 非数字
  assert.equal(parseFindings({ results: [badRow] }).ok, false);
  assert.match(parseFindings({ results: [badRow] }).reason, /形状非法/);
  const mismatch = { results: [goodRow()], n_fail: 2 }; // 声称 2 实回算 1
  const r = parseFindings(mismatch);
  assert.equal(r.ok, false);
  assert.match(r.reason, /n_fail=2≠finding 回算 1/);
});

// #1258 评审收尾(P1):归因对象新形状三钉——对象分支改坏不能全绿。
test("parseFindings:归因对象 accusers {source,first_seen,ref} 合法,投影照常 ok", () => {
  const row = { ...goodRow(), accusers: [{ source: "otx_subscribed", first_seen: "2026-12-14", ref: "p1" }] };
  const r = parseFindings({ results: [row], n_fail: 1 });
  assert.equal(r.ok, true);
  assert.deepEqual(r.findings[0].accusers, [{ source: "otx_subscribed", first_seen: "2026-12-14", ref: "p1" }]);
});

test("findingIssueDraft:归因对象出海为 source[first_seen=…; ref=…] 尾注", () => {
  const row = { ...goodRow(), accusers: [{ source: "otx_subscribed", first_seen: "2026-12-14", ref: "p1" }] };
  const d = findingIssueDraft({ roundId: "2026-06-01-0400-health", findings: [row], nTotal: 33 });
  assert.match(d.body, /otx_subscribed\[first_seen=2026-12-14; ref=p1\]/);
});

test("parseFindings:ref 非字符串(数字)→ 形状非法整行拒", () => {
  const row = { ...goodRow(), accusers: [{ source: "x", ref: 1 }] };
  const r = parseFindings({ results: [row], n_fail: 1 });
  assert.equal(r.ok, false);
  assert.match(r.reason, /形状非法/);
});

// ② 两稿字段(纯函数直钉)
test("findingIssueDraft:标题/needs-triage 标签/锚期望对照/证据指针四件齐", () => {
  const f = goodRow();
  const d = findingIssueDraft({ roundId: "2026-06-01-0400-health", findings: [f], nTotal: 33 });
  assert.match(d.title, /\[anchor-sweep\] 1 finding\(2026-06-01-0400-health\)/);
  assert.deepEqual(d.labels, ["needs-triage"]);
  assert.match(d.body, /185\.220\.101\.1\(expect=tor\):实得 verdict=malicious confidence=0\.9 指控源=cins/);
  assert.match(d.body, /ops\/rounds\/2026-06-01-0400-health\/08-anchor-sweep\.json/);
  assert.match(d.body, /出口永不|禁自动调权|needs-triage 人裁终局/);
});

test("findingLarkDraft:大白话三段骨架+verdict_conflict 展开(#383 双面律)", () => {
  const conflict = { ...goodRow("10.0.0.1"), expect: "reserved", verdict: "malicious", conflict: true };
  const d = findingLarkDraft({ roundId: "2026-06-01-0400-health", findings: [conflict], nTotal: 33 });
  assert.match(d.title, /【ip-radar 巡检异常】06-01 04:00 健康轮/);
  assert.match(d.body, /【发生了什么】/);
  assert.match(d.body, /【怎么办】\(三选一,人裁终局/);
  assert.match(d.body, /【证据与工单指针】/);
  assert.match(d.body, /标准答案应当是保留地址/, "expect 域词翻中文");
  assert.match(d.body, /verdict_conflict/, "代号括号留(检索键,#383 定案 3)");
  assert.match(d.body, /只留痕不自动压制/);
});

// ③④⑤⑥ runFindingExits 编排(tmp 轮目录,dry-run 恒 1,注入 exec 捕 argv)
const mkDir = () => fs.mkdtempSync(path.join(os.tmpdir(), "v2-findexit-"));
const dryEnv = { OPS_SWEEP_DRY_RUN: "1" };
const execOk = async (bin, argv) => ({ stdout: "https://github.com/x/y/issues/1\n", stderr: "" });

test("runFindingExits:dry-run 零外发,gh/webhook 双 dry_run 留痕+工件 phase=emitted 全稿", async () => {
  const dir = mkDir();
  try {
    const rec = await runFindingExits({ roundId: "2026-06-01-0400-health", dir, env: dryEnv, exec: execOk,
      sweepD: { anchors: [], results: [goodRow()], n_fail: 1 } });
    assert.equal(rec.triggered, true);
    assert.equal(rec.dry_run, true);
    assert.equal(rec.gh_issue.status, "dry_run");
    assert.equal(rec.webhook.status, "skip", "IP_RADAR_ALERT_URLS 未配置=skip(urls_n 0,降级静音律)——dry-run 也不改其 skip 面状态");
    assert.equal(rec.webhook.urls_n, 0);
    const art = JSON.parse(fs.readFileSync(path.join(dir, "08-anchor-sweep-exits.json"), "utf8"));
    assert.equal(art.phase, "emitted");
    assert.equal(art.issue.labels[0], "needs-triage", "工件存 issue 草稿全稿(证据不灭失)");
    assert.equal(art.webhook_payload.title, "【ip-radar 巡检异常】06-01 04:00 健康轮",
      "工件存 webhook 稿全标题(证据不灭失;findingLarkDraft 稿同字面,2026-11-29 评审建议改 1 改恒真断言)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("runFindingExits:gh 失败不炸轮(failed 留痕),webhook 照常走(#184 出口永不败轮)", async () => {
  const dir = mkDir();
  try {
    const execGhFails = async (bin, argv) => { if (bin === "gh") { const e = new Error("boom"); e.code = 1; e.stderr = "no git remotes found"; throw e; } return { stdout: "", stderr: "" }; };
    const rec = await runFindingExits({ roundId: "2026-06-01-0400-health", dir, env: { OPS_SWEEP_DRY_RUN: "0" }, exec: execGhFails,
      sweepD: { anchors: [], results: [goodRow()], n_fail: 1 } });
    assert.equal(rec.gh_issue.status, "failed", "gh 败=failed 留痕,轮照常");
    assert.ok(rec.gh_issue.code, `失败码分类在场:${rec.gh_issue.code}`);
    assert.equal(rec.dedupe.status, "query_failed", "gh 鉴权失败面(#1522 回修 P3-4):清单败=fail-open query_failed 留痕");
    assert.equal(rec.webhook.status, "skip", "gh 失败不拦 webhook 腿(未配置=skip,腿照走)");
    const art = JSON.parse(fs.readFileSync(path.join(dir, "08-anchor-sweep-exits.json"), "utf8"));
    assert.equal(art.phase, "emitted");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("runFindingExits:OPS_GH_REPO 透传落 gh --repo argv(#348 仓址定向)", async () => {
  const dir = mkDir();
  const seen = [];
  try {
    const execSpy = async (bin, argv) => { seen.push([bin, argv]);
      return argv?.[0] === "api" ? { stdout: "[]", stderr: "" } : { stdout: "", stderr: "" }; }; // #1547:非 dry-run 先查全量清单(gh api --paginate,空仓=照开)
    await runFindingExits({ roundId: "2026-06-01-0400-health", dir,
      env: { OPS_SWEEP_DRY_RUN: "0", OPS_GH_REPO: "steponeerror/ip-radar" }, exec: execSpy,
      sweepD: { anchors: [], results: [goodRow()], n_fail: 1 } });
    const ghCall = seen.find(([b, a]) => b === "gh" && a?.[1] === "create"); // #1522:首 gh 调用是查重清单,取 create 调
    assert.ok(ghCall, "dry-run=0 时 gh 真被调(spawn 面)");
    assert.deepEqual(ghCall[1].slice(0, 2), ["issue", "create"], "argv 头钉 [issue,create](写面闭集)");
    const i = ghCall[1].indexOf("--repo");
    assert.ok(i > 0 && ghCall[1][i + 1] === "steponeerror/ip-radar", "--repo 定向透传在 argv");
    const listCall = seen.find(([b, a]) => b === "gh" && a?.[0] === "api"); // #1547:gh api 分页面,repo 走路径字面量(gh api 无 --repo 旗标)
    assert.ok(listCall, "查重清单调用在场");
    assert.ok(String(listCall[1][2] ?? "").includes("repos/steponeerror/ip-radar/issues"), "清单调的 repo 定向同样透传 OPS_GH_REPO(路径字面量,#1547)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("runFindingExits:三条 skip 留痕(findings=0 / replay / 求值面死)", async () => {
  const dir = mkDir();
  try {
    const zero = await runFindingExits({ roundId: "2026-06-01-0400-health", dir, env: dryEnv, exec: execOk,
      sweepD: { anchors: [], results: [{ ...goodRow(), ok: true }], n_fail: 0 } });
    assert.equal(zero.triggered, false);
    assert.match(zero.reason, /findings=0/);
    const replay = await runFindingExits({ roundId: "2026-06-01-0400-health", dir, env: dryEnv, exec: execOk, replayOf: "2026-06-01-0500-health",
      sweepD: { anchors: [], results: [goodRow()], n_fail: 1 } });
    assert.equal(replay.triggered, false);
    assert.match(replay.reason, /replay_zero_emit/, "审计重放零外发");
    assert.equal((await runFindingExits({ roundId: "r", dir, env: dryEnv, exec: execOk, sweepD: null })).reason,
      "anchor_sweep_degraded(求值面死,无读数即无 finding;降级旁路工件另案留痕)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("runFindingExits:emit 守卫——出口工件已 emitted 时重入不重发且不重写工件(终审修单 M4)", async () => {
  const dir = mkDir();
  try {
    await runFindingExits({ roundId: "2026-06-01-0400-health", dir, env: dryEnv, exec: execOk,
      sweepD: { anchors: [], results: [goodRow()], n_fail: 1 } });
    const before = fs.readFileSync(path.join(dir, "08-anchor-sweep-exits.json"), "utf8");
    const rec = await runFindingExits({ roundId: "2026-06-01-0400-health", dir, env: dryEnv, exec: execOk,
      sweepD: { anchors: [], results: [goodRow()], n_fail: 1 } });
    assert.equal(rec.triggered, false);
    assert.match(rec.reason, /emit_guard/);
    assert.equal(fs.readFileSync(path.join(dir, "08-anchor-sweep-exits.json"), "utf8"), before,
      "守卫触发不改写工件(emitted 全稿存活=证据永不灭失)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ⑦ #1522:GitHub 侧查重(全量含已关,enqueue #958 同法;标题逐字精确匹配)
const titleOf = (roundId, n) => `[anchor-sweep] ${n} finding(${roundId})`;
const listExec = (issues) => async (bin, argv) => {
  if (bin === "gh" && argv?.[0] === "api") return { stdout: JSON.stringify(issues), stderr: "" }; // #1547:gh api --paginate,单页(最常见)整串 JSON
  if (bin === "gh" && argv?.[1] === "create") return { stdout: "https://github.com/x/y/issues/99\n", stderr: "" };
  return { stdout: "", stderr: "" };
};
const sweep1 = { anchors: [], results: [goodRow()], n_fail: 1 };

test("#1522:同轮同 finding 已有已关票(CLOSED)→ 不外发、skip 留痕 exists:<票号>(state)、零 spawn", async () => {
  const dir = mkDir();
  const spawned = [];
  try {
    // #1522 回修 P2:直接注入的 listExec 包一层记录器(旧的 execSpy 从未接线,spawned 恒空=断言空转)
    const listOnly = listExec([{ number: 1217, title: titleOf("2026-11-29-1200-health", 1), url: "u", state: "CLOSED" }]);
    const rec = await runFindingExits({ roundId: "2026-11-29-1200-health", dir, env: { OPS_SWEEP_DRY_RUN: "0" },
      exec: async (bin, argv) => { spawned.push([bin, argv?.[0]]); return listOnly(bin, argv); }, // #1547:argv[0]=api 钉分页面
      sweepD: sweep1 });
    assert.equal(rec.gh_issue.status, "skip", "命中已关票=skip(信封既有合法态)");
    assert.equal(rec.gh_issue.skip_reason, "exists:1217(CLOSED)");
    assert.equal(rec.webhook.status, "skip");
    assert.match(rec.reason ?? "", /exists_issue/);
    assert.equal(rec.dedupe.status, "hit");
    assert.equal(rec.dedupe.issue_number, 1217);
    assert.equal(spawned.length, 1, "零 spawn 直接钉住:只 spawn 了那一次 gh api 清单(#1522 回修 P2;#1547 分页面)");
    assert.deepEqual(spawned[0], ["gh", "api"]);
    const art = JSON.parse(fs.readFileSync(path.join(dir, "08-anchor-sweep-exits.json"), "utf8"));
    assert.equal(art.phase, "skip");
    assert.equal(art.gh_issue.skip_reason, "exists:1217(CLOSED)", "工件每条带 skip_reason(#1522 留痕)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("#1522:标题只差一个字 → 精确匹配不命中,照常外发", async () => {
  const dir = mkDir();
  try {
    const rec = await runFindingExits({ roundId: "2026-06-01-0400-health", dir, env: { OPS_SWEEP_DRY_RUN: "0" },
      exec: listExec([{ number: 5, title: titleOf("2026-06-01-0400-health", 2), url: "u", state: "OPEN" }]), // finding 数 2≠1,标题不同
      sweepD: sweep1 });
    assert.equal(rec.gh_issue.status, "created", "标题逐字不匹配=照开(不模糊)");
    assert.equal(rec.dedupe.status, "no_hit");
    const art = JSON.parse(fs.readFileSync(path.join(dir, "08-anchor-sweep-exits.json"), "utf8"));
    assert.equal(art.phase, "emitted");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("#1547/#1550 P1:分页三页共 250 张、目标票在第三页 → 跨页合并命中;第二页同标题 PR 项与第一页一字差诱饵都不命中", async () => {
  const dir = mkDir();
  try {
    // 桩 gh api --paginate:stdout = 三页 JSON 数组逐段拼接(gh 多页输出的真实形状)。
    // #1550 P1:目标票挪到第三页(变异 flat()→pages[0] 必红);第一页放标题只差一个字的诱饵、
    // 第二页放带 pull_request 键同标题项(变异删 !x.pull_request 必红)。
    const hit = { number: 42, title: titleOf("2026-06-01-0400-health", 1), html_url: "https://github.com/x/y/issues/42", state: "CLOSED" };
    const decoy = { number: 7, title: titleOf("2026-06-01-0400-heallh", 1), html_url: "https://github.com/x/y/issues/7", state: "CLOSED" }; // health→heallh 一字差
    const prSameTitle = { number: 8, title: titleOf("2026-06-01-0400-health", 1), html_url: "https://github.com/x/y/pull/8", state: "CLOSED", pull_request: {} };
    const page1 = [decoy, ...Array.from({ length: 49 }, (_, i) => ({ number: 100 + i, title: `旧票-a-${i}`, html_url: "u", state: "CLOSED" }))];
    const page2 = [prSameTitle, ...Array.from({ length: 99 }, (_, i) => ({ number: 200 + i, title: `旧票-b-${i}`, html_url: "u", state: "CLOSED" }))];
    const page3 = [hit, ...Array.from({ length: 99 }, (_, i) => ({ number: 300 + i, title: `旧票-c-${i}`, html_url: "u", state: "CLOSED" }))];
    const concat = (pages) => pages.map((p) => JSON.stringify(p)).join("");
    const rec = await runFindingExits({ roundId: "2026-06-01-0400-health", dir, env: { OPS_SWEEP_DRY_RUN: "0" },
      exec: async (bin, argv) => { if (bin === "gh" && argv?.[0] === "api") return { stdout: concat([page1, page2, page3]), stderr: "" };
        if (bin === "gh" && argv?.[0] === "issue") return { stdout: "https://github.com/x/y/issues/99\n", stderr: "" };
        return { stdout: "", stderr: "" }; },
      sweepD: sweep1 });
    assert.equal(rec.gh_issue.status, "skip", "目标标题在第三页,跨页合并后命中已关票=skip 不重发");
    assert.equal(rec.dedupe.status, "hit");
    assert.equal(rec.dedupe.issue_number, 42, "命中第三页那张(变异 flat()→pages[0] 此处必红)");
    assert.notEqual(rec.dedupe.issue_number, 7, "一字差诱饵不命中(精确匹配)");
    assert.notEqual(rec.dedupe.issue_number, 8, "PR 项不参与查重(变异删 !x.pull_request 此处必红)");
    assert.equal(rec.dedupe.truncated, undefined, "三页未到 50 页上限=不截断");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// #1550 P1:parseConcatJsonArrays 直测(解析器此前无直测,页数/展平面无红测守着)
test("parseConcatJsonArrays:空串/[]/单页/三页 join('')/三页 join('\\n')/标题含 ][ 与 \\\", 直测", () => {
  assert.deepEqual(parseConcatJsonArrays(""), [], "空串=零页(调用方判无可解析页)");
  assert.deepEqual(parseConcatJsonArrays("[]"), [[]], "[] 空仓=一页空数组");
  const one = JSON.stringify([{ number: 1, title: "t" }]);
  assert.deepEqual(parseConcatJsonArrays(one), [[{ number: 1, title: "t" }]], "单页整串 parse 快路");
  const pages = Array.from({ length: 3 }, (_, p) => Array.from({ length: 250 }, (_, i) => ({ number: p * 250 + i, title: `票-${p}-${i}[注] "引"` })));
  for (const joiner of ["", "\n"]) {
    const got = parseConcatJsonArrays(pages.map((p) => JSON.stringify(p)).join(joiner));
    assert.equal(got.length, 3, `joiner=${JSON.stringify(joiner)}:页数 3`);
    assert.equal(got.flat().length, 250 * 3, "展平后 750 个项");
    assert.equal(got.flat()[125].title, `票-0-125[注] "引"`, "标题含 ][ 与双引号不被拆段干扰");
  }
});

test("parseConcatJsonArrays:#1550 P2-5 未闭合残页/页间杂行 → throw(外层 catch 变 ok:false,不静默当全量)", () => {
  const page = JSON.stringify([{ number: 1, title: "t" }]);
  assert.throws(() => parseConcatJsonArrays(`${page}[{"number":2,"title":"t"}`), "未闭合残页必须抛");
  assert.throws(() => parseConcatJsonArrays(`${page}\nnot json at all\n${page}`), "页间杂行必须抛");
  assert.throws(() => parseConcatJsonArrays(`${page}trailing garbage`), "尾部杂行必须抛");
});

// #1550 P2-2/P2-3:ghIssueListTitles 直测——url 取 html_url、四字段归一、repo https 形归一
test("ghIssueListTitles:归一四字段 url 取 html_url、PR 过滤、repo https 形归一进路径", async () => {
  const item = { number: 5, title: "t", state: "open", html_url: "https://github.com/o/r/issues/5", url: "https://api.github.com/repos/o/r/issues/5", labels: [], body: "b" };
  let seenPath = "";
  let seenArgv = [];
  const r = await ghIssueListTitles({}, { repo: "https://github.com/steponeerror/ip-radar/",
    exec: async (bin, argv) => { seenArgv = argv; seenPath = argv[2]; return { stdout: JSON.stringify([item, { number: 6, title: "pr", state: "open", pull_request: {} }]), stderr: "" }; } });
  assert.equal(seenArgv.includes("--input"), false, "读面闭集:不带 --input(写旗标);-X 仅 GET(-f/-F 不显式方法会切 POST,#1550 真仓读数)");
  assert.equal(seenArgv[seenArgv.indexOf("-X") + 1], "GET");
  assert.equal(seenPath, "repos/steponeerror/ip-radar/issues", "https 形 repo 归一成 owner/repo 进路径字面量(#1550 P2-3)");
  assert.equal(r.ok, true);
  assert.deepEqual(r.issues, [{ number: 5, title: "t", state: "open", url: "https://github.com/o/r/issues/5" }], "四字段归一且 url 取 html_url(不是 api 地址);PR 项被滤(#1550 P2-2)");
});

test("#1547:分页到 50 页上限且不含本标题 → no_hit 但 truncated=true 留痕(#1522/#1543 截断哨兵保留)", async () => {
  const dir = mkDir();
  const warns = [];
  const origWarn = console.warn;
  console.warn = (...a) => warns.push(a.join(" "));
  try {
    const page = Array.from({ length: 100 }, (_, i) => ({ number: i + 1, title: `旧票-${i}`, url: "u", state: "CLOSED" }));
    const concat = Array.from({ length: 50 }, () => JSON.stringify(page)).join(""); // 50 页到上限
    const rec = await runFindingExits({ roundId: "2026-06-01-0400-health", dir, env: { OPS_SWEEP_DRY_RUN: "0" },
      exec: async (bin, argv) => { if (bin === "gh" && argv?.[0] === "api") return { stdout: concat, stderr: "" };
        if (bin === "gh" && argv?.[0] === "issue") return { stdout: "https://github.com/x/y/issues/99\n", stderr: "" };
        return { stdout: "", stderr: "" }; },
      sweepD: sweep1 });
    assert.equal(rec.gh_issue.status, "created", "清单到上限不拦外发(更早票查不到只留痕,不猜)");
    assert.equal(rec.dedupe.status, "no_hit");
    assert.equal(rec.dedupe.truncated, true, "分页到 50 页上限=截断留痕,不当全量(无证据即无话)");
    assert.ok(warns.some((w) => w.includes("分页到上限仍未取全")), "截断打一行 WARNING 不静默");
  } finally { console.warn = origWarn; fs.rmSync(dir, { recursive: true, force: true }); }
});

test("#1522:gh 清单取数失败 → fail-open 照常外发 + WARNING 留痕", async () => {
  const dir = mkDir();
  const warns = [];
  const origWarn = console.warn;
  console.warn = (...a) => warns.push(a.join(" "));
  try {
    const rec = await runFindingExits({ roundId: "2026-06-01-0400-health", dir, env: { OPS_SWEEP_DRY_RUN: "0" },
      exec: async (bin, argv) => { if (bin === "gh" && argv?.[0] === "api") { const e = new Error("boom"); e.code = 1; e.stderr = "rate limit"; throw e; }
        return { stdout: "https://github.com/x/y/issues/7\n", stderr: "" }; },
      sweepD: sweep1 });
    assert.equal(rec.gh_issue.status, "created", "查重败不丢外发(fail-open)");
    assert.equal(rec.dedupe.status, "query_failed");
    assert.match(rec.dedupe.reason, /rate limit/);
    assert.ok(warns.some((w) => /WARNING\(#1522\)/.test(w)), "WARNING 行被测试钉住(#1522 回修 P3-1)");
    assert.ok(warns.some((w) => w.includes("本轮可能重复开票")), "文案补「本轮可能重复开票」");
  } finally { console.warn = origWarn; fs.rmSync(dir, { recursive: true, force: true }); }
});

test("#1522:dry-run 面不查清单(同-start 律,清单查询零 spawn)", async () => {
  const dir = mkDir();
  const spawned = [];
  try {
    const execSpy = async (bin, argv) => { spawned.push([bin, argv?.[0]]); return { stdout: "[]", stderr: "" }; }; // #1550 P2-1:推 argv[0](旧推 argv[1] 恒不等于 list=断言空转)
    const rec = await runFindingExits({ roundId: "2026-06-01-0400-health", dir, env: dryEnv, exec: execSpy, sweepD: sweep1 });
    assert.equal(rec.dry_run, true);
    assert.equal(rec.gh_issue.status, "dry_run");
    assert.equal(rec.dedupe, undefined, "dry-run 不查重(面行为不变)");
    assert.equal(spawned.length, 0, "dry-run 零清单查询(spawned.length===0,不靠子命令名猜)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
