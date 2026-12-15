// gate-fail-ledger.test.mjs — SHORTLIST 门败同族累计记账回路(票 #1135;#1129 事实包 §三/§五):
//   ①失败族归类(三族闭集 rewrite/ghost-url/partial-url,自 gates.mjs:457 失败行语义;
//     变异验收:归类故意写错 → ①红);
//   ②夹具三轮同族门败:账本三行(轮 id/候选/族)+ 第 3 轮触发 needs-triage 自动开票
//     (#184 出口件 ghIssueCreate,argv 头钉 [issue,create]);同族第 4 轮不重开(streak 模 3),
//     异族入列重置连击;
//   ③fail-soft 面:非 span 族门败行不记账;faux 面零外发账本照记;
//   ④接线:discover-round SHORTLIST 门败路径调 recordShortlistGateFail(门败终态本身不变)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { GATES } from "../../pipeline-core/pipeline/gates.mjs";
import { classifyQuoteFail, classifyShortlistGateFail, readGateFailLedger, recordShortlistGateFail } from "../tasks/gate-fail-ledger.mjs";

const MARKDOWN_FACE = "**Terrarium** is a daily-updated feed of abusive hosts"; // #1129 12-06 轮同款病灶面(粗体星号)
const FACE_URL = "https://example.org/data/feed.csv";

// 一轮夹具:needs 渠道候选(证据面=text 原文行),quote 故意写成门败形态;G_SHORTLIST 真门评估。
function mkFailRound(opsRoot, roundId, { quote, face = MARKDOWN_FACE, name = "terrarium" } = {}) {
  const dir = path.join(opsRoot, "rounds", roundId);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify({
    round_id: roundId,
    candidates: [{ name, url: null, evidence_ptr: "NEEDS.md:L14", source_channel: "needs", status: "open", text: face }],
  }, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist.json"), JSON.stringify({
    round_id: roundId,
    candidates: [{ name, url: null, quote, evidence_ptr: "NEEDS.md:L14", source_channel: "needs", exclusivity_estimate: null, notes: "#1135 门败记账夹具" }],
  }, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist-transcript.jsonl"), ""); // needs 渠道不走转录面(恒读,缺席=[])
  return GATES.G_SHORTLIST({ dir, roundId });
}

const mkCtx = (opsRoot, roundId, over = {}) => ({
  dir: path.join(opsRoot, "rounds", roundId), roundId, opsRoot,
  env: { GH_TOKEN: "t", OPS_GH_REPO: "owner/repo" }, modelFace: "real", log: () => {}, ...over,
});
const captureExec = (calls) => async (cmd, argv) => { // #184 ghIssueCreate exec 注入面(永不抛信封同形)
  calls.push([cmd, ...argv]);
  return { stdout: "https://github.com/owner/repo/issues/9\n" };
};

test("#1135 失败族归类:改写(markdown 剥离)/幽灵 URL/半真 URL 三族闭集", () => {
  assert.equal(classifyQuoteFail("Terrarium is a daily-updated feed", MARKDOWN_FACE), "rewrite");
  assert.equal(classifyQuoteFail("连接复用 snippet 与正文", "face without that span"), "rewrite"); // 无 URL 的整段不等=改写(拼接落此族)
  assert.equal(classifyQuoteFail(`引了面外的 https://ghost.example.org/x`, `面内真链 ${FACE_URL}`), "ghost-url");
  assert.equal(classifyQuoteFail("https://example.org/data/feed", `见 ${FACE_URL}(前缀子串)`), "partial-url");
  assert.equal(classifyQuoteFail(`${FACE_URL}/mirror`, `见 ${FACE_URL}`), "partial-url"); // 超集串=半真
});

test("#1135 三轮同族门败:账本三行(轮 id/候选/族),第 3 轮触发 needs-triage 自动开票,第 4 轮不重开", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-gatefail-"));
  const calls = [];
  try {
    const bad = { quote: "Terrarium is a daily-updated feed" }; // 剥了粗体星号=改写族(#1129 12-06 同款)
    const gate1 = mkFailRound(tmp, "2026-12-20-0500-discover", bad);
    assert.equal(gate1.pass, false);
    assert.match(gate1.reason, /逐字 span/);
    const out1 = await recordShortlistGateFail(mkCtx(tmp, "2026-12-20-0500-discover"), gate1, { exec: captureExec(calls) });
    assert.deepEqual({ recorded: out1.recorded, family: out1.family, streak: out1.streak, issued: out1.issued },
      { recorded: true, family: "rewrite", streak: 1, issued: false });

    const gate2 = mkFailRound(tmp, "2026-12-21-0500-discover", bad);
    const out2 = await recordShortlistGateFail(mkCtx(tmp, "2026-12-21-0500-discover"), gate2, { exec: captureExec(calls) });
    assert.equal(out2.streak, 2);
    assert.equal(out2.issued, false);

    const gate3 = mkFailRound(tmp, "2026-12-22-0500-discover", bad);
    const out3 = await recordShortlistGateFail(mkCtx(tmp, "2026-12-22-0500-discover"), gate3, { exec: captureExec(calls) });
    assert.equal(out3.streak, 3);
    assert.equal(out3.issued, true, "同族连续 3 轮须触发开票");
    assert.equal(out3.issue?.ok, true);
    assert.equal(calls.length, 1, "只有第 3 轮开一张");
    assert.deepEqual(calls[0].slice(0, 3), ["gh", "issue", "create"], "#184:argv 头钉 [issue,create]");
    const joined = calls[0].join(" ");
    assert.match(joined, /needs-triage/);
    assert.match(joined, /rewrite/);

    const gate4 = mkFailRound(tmp, "2026-12-23-0500-discover", bad);
    const out4 = await recordShortlistGateFail(mkCtx(tmp, "2026-12-23-0500-discover"), gate4, { exec: captureExec(calls) });
    assert.deepEqual({ streak: out4.streak, issued: out4.issued }, { streak: 4, issued: false }, "第 4 轮不重开(streak 模 3)");

    // 账本文件:四行结构化记录(轮 id/候选/族),跨轮延续=同文件累计
    const ledger = readGateFailLedger(path.join(tmp, "gate-fail-ledger.json"));
    assert.equal(ledger.rows.length, 4);
    assert.deepEqual(ledger.rows.map((r) => [r.round_id, r.candidate, r.family]), [
      ["2026-12-20-0500-discover", "terrarium", "rewrite"],
      ["2026-12-21-0500-discover", "terrarium", "rewrite"],
      ["2026-12-22-0500-discover", "terrarium", "rewrite"],
      ["2026-12-23-0500-discover", "terrarium", "rewrite"],
    ]);
    assert.equal(ledger.issued.rewrite?.streak, 3);

    // 异族入列:连击重置(ghost-url 第 1 条不触发)
    const gate5 = mkFailRound(tmp, "2026-12-24-0500-discover", { quote: `面外幽灵 https://ghost.example.org/x`, face: `面内真链 ${FACE_URL}` });
    assert.match(gate5.reason, /逐字 span/);
    const out5 = await recordShortlistGateFail(mkCtx(tmp, "2026-12-24-0500-discover"), gate5, { exec: captureExec(calls) });
    assert.deepEqual({ family: out5.family, streak: out5.streak, issued: out5.issued }, { family: "ghost-url", streak: 1, issued: false });
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1135 fail-soft 面:非 span 族门败行不记账;归类面工件缺席返 null;faux 面零外发账本照记", async () => {
  assert.deepEqual(classifyShortlistGateFail({ pass: false, reason: "candidates 非数组" }, {}), null);
  assert.deepEqual(classifyShortlistGateFail({ pass: true, reason: "全过" }, { shortlist: { candidates: [] } }), null);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-gatefail-soft-"));
  const calls = [];
  try {
    const gate = mkFailRound(tmp, "2026-12-25-0500-discover", { quote: "Terrarium is a daily-updated feed" });
    const out = await recordShortlistGateFail(mkCtx(tmp, "2026-12-25-0500-discover", { modelFace: "faux" }), gate, { exec: captureExec(calls) });
    assert.deepEqual({ recorded: out.recorded, issued: out.issued }, { recorded: true, issued: false });
    assert.equal(calls.length, 0, "faux_zero_emit:零 spawn");
    assert.equal(readGateFailLedger(path.join(tmp, "gate-fail-ledger.json")).rows.length, 1, "账本照记");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1135 接线:discover-round SHORTLIST 门败路径调 recordShortlistGateFail(旁路 fail-soft,不改终态)", () => {
  const src = fs.readFileSync(path.resolve(import.meta.dirname, "..", "tasks", "discover-round.mjs"), "utf8");
  assert.match(src, /recordShortlistGateFail\(s\.ctx, gate\)/, "SHORTLIST 门败路径须挂记账回路");
  assert.match(src, /gate-fail-ledger:记账写败/, "记账异常 fail-soft 注记在场");
});
