// gate-fail-ledger.test.mjs — SHORTLIST 门败同族累计记账回路(票 #1135;#1129 事实包 §三/§五):
//   ①失败族归类(三族闭集 rewrite/ghost-url/partial-url,自 gates.mjs:457 失败行语义;
//     变异验收:归类故意写错 → ①红);
//   ②每次 SHORTLIST 门评估都记一行(门过=family "pass",非 span 门败="other",同族门败=三族之一),
//     pass/other 行让 tailStreak 自然断开(P1-1);同族连续 ≥3 轮触发 needs-triage 自动开票
//     (#184 出口件 ghIssueCreate,argv 头钉 [issue,create]);
//   ③fail-soft 面:faux 面零外发账本照记;同轮按 round_id 去重不重记(P2-3);
//     坏 JSON 账本打一行日志当空账本(P2-4);账本只留末尾 200 行(P2-5);
//     无 GH_TOKEN 仍交 ghIssueCreate(channel_auth 信封报错,P2-2);
//   ④接线:discover-round SHORTLIST 门评估路径(含门过)调 recordShortlistGate(门败终态本身不变)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { GATES } from "../../pipeline-core/pipeline/gates.mjs";
import { classifyQuoteFail, classifyShortlistGateFail, readGateFailLedger, recordShortlistGate } from "../tasks/gate-fail-ledger.mjs";

const MARKDOWN_FACE = "**Terrarium** is a daily-updated feed of abusive hosts"; // #1129 12-06 轮同款病灶面(粗体星号)
const FACE_URL = "https://example.org/data/feed.csv";

// 一轮夹具:needs 渠道候选(证据面=text 原文行),quote 可控成门败/门过形态;G_SHORTLIST 真门评估。
// badCandidatesShape=true 制造非 span 门败行(family "other":shortlist candidates 非数组)。
function mkRound(opsRoot, roundId, { quote, face = MARKDOWN_FACE, name = "terrarium", badCandidatesShape = false } = {}) {
  const dir = path.join(opsRoot, "rounds", roundId);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify({
    round_id: roundId,
    candidates: [{ name, url: null, evidence_ptr: "NEEDS.md:L14", source_channel: "needs", status: "open", text: face }],
  }, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist.json"), JSON.stringify({
    round_id: roundId,
    candidates: badCandidatesShape ? "nope" : [{ name, url: null, quote, evidence_ptr: "NEEDS.md:L14", source_channel: "needs", exclusivity_estimate: null, notes: "#1135 门败记账夹具" }],
  }, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist-transcript.jsonl"), ""); // needs 渠道不走转录面(恒读,缺席=[])
  return GATES.G_SHORTLIST({ dir, roundId });
}
// #1129 起门带剥记号面层:原「剥了粗体星号」quote 会被救回(门过),记账夹具改用真改写
// (语序改写,raw/剥记号面都不中)——记账回路考的是门败行,不是剥记号层。
const mkFailRound = (opsRoot, roundId, opt = {}) => mkRound(opsRoot, roundId, { quote: "Terrarium is a daily feed about abusive hosts", ...opt });

const mkCtx = (opsRoot, roundId, over = {}) => ({
  dir: path.join(opsRoot, "rounds", roundId), roundId, opsRoot,
  env: { OPS_GH_REPO: "owner/repo" }, modelFace: "real", log: () => {}, ...over, // P2-2:不再预检 GH_TOKEN,默认环境就不带
});
const captureExec = (calls) => async (cmd, argv) => { // #184 ghIssueCreate exec 注入面(永不抛信封同形)
  calls.push([cmd, ...argv]);
  return { stdout: "https://github.com/owner/repo/issues/9\n" };
};

test("#1135 失败族归类:改写(markdown 剥离)/幽灵 URL/半真 URL 三族闭集", () => {
  assert.equal(classifyQuoteFail("Terrarium is a daily feed about abusive hosts", MARKDOWN_FACE), "rewrite"); // 真改写(语序换;剥记号救不了的形态)
  assert.equal(classifyQuoteFail("连接复用 snippet 与正文", "face without that span"), "rewrite"); // 无 URL 的整段不等=改写(拼接落此族)
  assert.equal(classifyQuoteFail(`引了面外的 https://ghost.example.org/x`, `面内真链 ${FACE_URL}`), "ghost-url");
  assert.equal(classifyQuoteFail(`${FACE_URL}?utm=1`, `见 ${FACE_URL}`), "partial-url"); // token 不在面,但面内 URL 是它的前缀(quote 拼长了真链)=半真
  assert.equal(classifyQuoteFail(`${FACE_URL} today`, `见 ${FACE_URL} now`), "rewrite"); // P1-2 反例:URL 逐字在场=改写(坏在 URL 周围文字),不算半真
  assert.equal(classifyQuoteFail("https://example.org/data/feed", `见 https://example.org/data/feed.csv`), "rewrite"); // P2-7:quote 比面短(URL 为面内 URL 前缀)=改写方向
});

test("#1135 记账回路:每轮一行含 pass/other(P1-1);三轮同族开票;同轮去重(P2-3)", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-gatefail-"));
  const calls = [];
  const rec = (roundId, gate, over = {}) => recordShortlistGate(mkCtx(tmp, roundId, over), gate, { exec: captureExec(calls) });
  try {
    const bad = { quote: "Terrarium is a daily feed about abusive hosts" }; // 真改写族(#1129 起「剥粗体星号」形态已被门救回,不能当门败夹具)
    const out1 = await rec("2026-12-20-0500-discover", mkFailRound(tmp, "2026-12-20-0500-discover", bad));
    assert.deepEqual({ recorded: out1.recorded, family: out1.family, streak: out1.streak, issued: out1.issued },
      { recorded: true, family: "rewrite", streak: 1, issued: false });
    assert.equal(await rec("2026-12-21-0500-discover", mkFailRound(tmp, "2026-12-21-0500-discover", bad)).then((o) => o.streak), 2);

    // P1-1:中间门过一轮 → 记 family "pass" 行,连击断开
    const passGate = mkRound(tmp, "2026-12-22-0500-discover", { quote: MARKDOWN_FACE });
    assert.equal(passGate.pass, true);
    const outPass = await rec("2026-12-22-0500-discover", passGate);
    assert.deepEqual({ recorded: outPass.recorded, family: outPass.family, streak: outPass.streak, issued: outPass.issued },
      { recorded: true, family: "pass", streak: 1, issued: false }, "门过轮也记一行(pass)");

    const out3 = await rec("2026-12-23-0500-discover", mkFailRound(tmp, "2026-12-23-0500-discover", bad));
    assert.deepEqual({ family: out3.family, streak: out3.streak, issued: out3.issued }, { family: "rewrite", streak: 1, issued: false }, "pass 行断开连击");

    // 之后连续三轮同族门败 → 第 3 轮开票(streak=3)
    const s2 = await rec("2026-12-24-0500-discover", mkFailRound(tmp, "2026-12-24-0500-discover", bad));
    assert.equal(s2.streak, 2);
    const s3 = await rec("2026-12-25-0500-discover", mkFailRound(tmp, "2026-12-25-0500-discover", bad));
    assert.equal(s3.streak, 3, "连击从 pass 行后重新数满 3");
    assert.equal(s3.issued, true, "同族连续 3 轮须触发开票");
    assert.equal(s3.issue?.ok, true);
    assert.equal(calls.length, 1, "只有本轮开一张");
    assert.deepEqual(calls[0].slice(0, 3), ["gh", "issue", "create"], "#184:argv 头钉 [issue,create]");
    const joined = calls[0].join(" ");
    assert.match(joined, /needs-triage/);
    assert.match(joined, /rewrite/);

    // P2-3:同一轮重入,按 round_id 去重,账本不重记、不重复开票
    const dup = await rec("2026-12-25-0500-discover", mkFailRound(tmp, "2026-12-25-0500-discover", bad));
    assert.equal(dup.recorded, false, "同轮已记账 → 跳过");
    assert.equal(calls.length, 1, "去重轮不重开票");

    // 非 span 门败行记 family "other";异族入列:连击重置(ghost-url 第 1 条不触发)
    const outOther = await rec("2026-12-26-0500-discover", mkRound(tmp, "2026-12-26-0500-discover", { badCandidatesShape: true }));
    assert.deepEqual({ family: outOther.family, streak: outOther.streak, issued: outOther.issued },
      { family: "other", streak: 1, issued: false }, "非 span 门败行记 other");
    const outGhost = await rec("2026-12-27-0500-discover", mkFailRound(tmp, "2026-12-27-0500-discover", { quote: `面外幽灵 https://ghost.example.org/x`, face: `面内真链 ${FACE_URL}` }));
    assert.deepEqual({ family: outGhost.family, streak: outGhost.streak, issued: outGhost.issued }, { family: "ghost-url", streak: 1, issued: false });

    // 账本文件:每轮一行(含 pass/other),跨轮延续=同文件累计
    const ledger = readGateFailLedger(path.join(tmp, "gate-fail-ledger.json"));
    assert.deepEqual(ledger.rows.map((r) => [r.round_id, r.candidate, r.family]), [
      ["2026-12-20-0500-discover", "terrarium", "rewrite"],
      ["2026-12-21-0500-discover", "terrarium", "rewrite"],
      ["2026-12-22-0500-discover", null, "pass"],
      ["2026-12-23-0500-discover", "terrarium", "rewrite"],
      ["2026-12-24-0500-discover", "terrarium", "rewrite"],
      ["2026-12-25-0500-discover", "terrarium", "rewrite"],
      ["2026-12-26-0500-discover", null, "other"],
      ["2026-12-27-0500-discover", "terrarium", "ghost-url"],
    ]);
    assert.equal(ledger.issued.rewrite?.streak, 3);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1135 fail-soft 与健壮面:faux 零外发;坏 JSON 打日志当空账本(P2-4);无 GH_TOKEN 仍开票走信封(P2-2);账本截 200 行(P2-5)", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-gatefail-soft-"));
  const calls = [];
  const rec = (roundId, gate, over = {}) => recordShortlistGate(mkCtx(tmp, roundId, over), gate, { exec: captureExec(calls) });
  try {
    const gate = mkFailRound(tmp, "2026-12-25-0500-discover");
    const out = await rec("2026-12-25-0500-discover", gate, { modelFace: "faux" });
    assert.deepEqual({ recorded: out.recorded, issued: out.issued }, { recorded: true, issued: false });
    assert.equal(calls.length, 0, "faux_zero_emit:零 spawn");
    assert.equal(readGateFailLedger(path.join(tmp, "gate-fail-ledger.json")).rows.length, 1, "账本照记");

    // P2-4:坏 JSON → 打一行日志,当空账本继续
    fs.writeFileSync(path.join(tmp, "gate-fail-ledger.json"), "{not json");
    const logs = [];
    await rec("2026-12-26-0500-discover", mkFailRound(tmp, "2026-12-26-0500-discover"), { log: (m) => logs.push(m) });
    assert.equal(logs.filter((m) => m.includes("gate-fail-ledger") && m.includes("账本读败")).length, 1, "坏账本须打一行日志");

    // P2-2:环境无 GH_TOKEN/GITHUB_TOKEN 也照样交 ghIssueCreate(第 3 轮 streak 到 3)
    await rec("2026-12-27-0500-discover", mkFailRound(tmp, "2026-12-27-0500-discover"));
    const out3 = await rec("2026-12-28-0500-discover", mkFailRound(tmp, "2026-12-28-0500-discover"));
    assert.equal(out3.streak, 3);
    assert.equal(out3.issued, true, "无 token 预检,开票交 ghIssueCreate channel_auth 信封报");
    assert.equal(calls.length, 1);

    // P2-5:账本只留末尾 200 行(预置 250 行旧行,再记一轮后应为 200 且最新行在末尾)
    fs.writeFileSync(path.join(tmp, "gate-fail-ledger.json"), JSON.stringify({
      rows: Array.from({ length: 250 }, (_, i) => ({ round_id: `old-${i}`, candidate: "x", family: "ghost-url", at: "2026-01-01T00:00:00Z" })),
      issued: {},
    }));
    await rec("2026-12-29-0500-discover", mkFailRound(tmp, "2026-12-29-0500-discover"));
    const capped = readGateFailLedger(path.join(tmp, "gate-fail-ledger.json"));
    assert.equal(capped.rows.length, 200, "截到 200 行");
    assert.equal(capped.rows.at(-1).round_id, "2026-12-29-0500-discover", "保留末尾(最新)行");
    assert.equal(calls.length, 1, "截断不影响开票节奏(本轮 streak=1 不开)");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1135 接线:discover-round SHORTLIST 门评估路径调 recordShortlistGate(含门过;旁路 fail-soft,不改终态)", () => {
  const src = fs.readFileSync(path.resolve(import.meta.dirname, "..", "tasks", "discover-round.mjs"), "utf8");
  assert.match(src, /recordShortlistGate\(s\.ctx, gate\)/, "SHORTLIST 门评估路径须挂记账回路(含门过轮)");
  assert.match(src, /gate-fail-ledger:记账写败/, "记账异常 fail-soft 注记在场");
});

// ── #1364:recordShortlistGate 账本写收编共享原子写助手 writeJsonAtomic(#1352 appendGate 同语义)──
// 坏件在场先改名 .corrupt.<UTC> 保留(字节同原坏件,证据永不灭失)、序列化面与旧 tmp+rename 逐字节同
// (JSON.stringify(null,2)+尾换行)、写败(tmp 被目录占)在回路内吞掉 log 一行不炸轮。
test("#1364 账本收编原子写:在场坏 ledger.json → 改名 .corrupt.<UTC> 字节同原坏件 + 新件只含本条 + stderr 一行 + 无 .tmp 残留", async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-gatefail-corrupt-"));
  const calls = [];
  try {
    const bad = '{"rows":[{"round_id":"old"'; // 缺右括号=撕口件
    fs.writeFileSync(path.join(tmp, "gate-fail-ledger.json"), bad);
    const errChunks = [];
    const origWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = (chunk, ...rest) => { errChunks.push(String(chunk)); return origWrite(chunk, ...rest); }; // writeJsonAtomic 缺省 stderr=process.stderr
    let out;
    try {
      out = await recordShortlistGate(mkCtx(tmp, "2026-12-30-0500-discover"), mkFailRound(tmp, "2026-12-30-0500-discover"),
        { exec: captureExec(calls) });
    } finally { process.stderr.write = origWrite; }
    assert.equal(out.recorded, true);
    const corrupts = fs.readdirSync(tmp).filter((n) => n.startsWith("gate-fail-ledger.json.corrupt."));
    assert.equal(corrupts.length, 1, "恰一个 .corrupt.<UTC> 保留件");
    assert.equal(fs.readFileSync(path.join(tmp, corrupts[0]), "utf8"), bad, "保留件字节与原坏件相同");
    const ledger = JSON.parse(fs.readFileSync(path.join(tmp, "gate-fail-ledger.json"), "utf8"));
    assert.deepEqual(ledger.rows.map((r) => r.round_id), ["2026-12-30-0500-discover"], "坏账本当空读,新件只含本条");
    assert.equal(errChunks.filter((c) => c.includes("工件在场但坏,已改名保留:")).length, 1, "stderr 恰一行改名保留告警");
    assert.equal(fs.readdirSync(tmp).filter((n) => n.endsWith(".tmp")).length, 0, "无 .tmp 残留");
    assert.equal(calls.length, 0, "单轮 streak=1 不开票");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1364 账本收编原子写:好账本追加一行字节面不变(2 空格缩进+尾换行);tmp 被目录占 → 不抛、log 一行、无半写件", async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-gatefail-tmpoccupied-"));
  const calls = [];
  try {
    // 好账本追加:原行保留 + 本条入尾,序列化面与旧 writeGateFailLedger 逐字节同
    const prior = { rows: [{ round_id: "old-round", candidate: "x", family: "ghost-url", at: "2026-01-01T00:00:00Z" }], issued: {} };
    fs.writeFileSync(path.join(tmp, "gate-fail-ledger.json"), JSON.stringify(prior, null, 2) + "\n");
    const logs = [];
    await recordShortlistGate(mkCtx(tmp, "2026-12-31-0500-discover", { log: (m) => logs.push(m) }),
      mkFailRound(tmp, "2026-12-31-0500-discover"), { exec: captureExec(calls) });
    const raw = fs.readFileSync(path.join(tmp, "gate-fail-ledger.json"), "utf8");
    const ledger = JSON.parse(raw);
    assert.deepEqual(ledger.rows.map((r) => r.round_id), ["old-round", "2026-12-31-0500-discover"], "原记录保留+本条追加");
    assert.ok(raw.endsWith("\n") && raw.startsWith('{\n  "rows": [\n'), "序列化面=2 空格缩进+尾换行(与旧实现同字节)");
    assert.equal(fs.readdirSync(tmp).filter((n) => n.endsWith(".tmp")).length, 0);
    // tmp 被目录占(openSync 撞 EISDIR)→ 回路内吞掉:不抛、log 一行、目标名下无半写件
    fs.mkdirSync(path.join(tmp, "gate-fail-ledger.json.tmp"));
    const logs2 = [];
    const out = await recordShortlistGate(mkCtx(tmp, "2027-01-01-0500-discover", { log: (m) => logs2.push(m) }),
      mkFailRound(tmp, "2027-01-01-0500-discover"), { exec: captureExec(calls) });
    assert.equal(out.recorded, false, "P2-2:写败吞掉,返回值如实记 recorded=false");
    assert.ok(typeof out.write_error === "string" && out.write_error.length > 0, "P2-2:write_error 为非空字符串");
    assert.equal(logs2.filter((m) => m.includes("gate-fail-ledger") && m.includes("记账写败")).length, 1, "写败 log 恰一行");
    const dirEntries = fs.readdirSync(tmp).filter((n) => n.startsWith("gate-fail-ledger.json"));
    assert.equal(dirEntries.filter((n) => n.endsWith(".tmp") && fs.statSync(path.join(tmp, n)).isFile()).length, 0, "无半写 tmp 文件(只剩占位目录)");
    assert.equal(fs.readFileSync(path.join(tmp, "gate-fail-ledger.json"), "utf8"), raw, "目标件字节原样(未被撕口覆盖)");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
