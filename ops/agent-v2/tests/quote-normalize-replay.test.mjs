// quote-normalize-replay.test.mjs — SHORTLIST 门 quote 两阶段比对回放(票 #1129 建议①,2026-12-20)。
// 夹具 = 13 条历史坏 quote(2026-11-21~12-13 生产轮工件镜像 .eval-prod-data/ops/rounds 实测抽出,
// 证据面只截含 quote 的那段,不整份入库;抽出脚本面与逐条定性见 docs 仓 facts-1129.md 末
// 「订正 2026-12-20」节)。预期按实测写:固定记号集可救 5 条(terrarium/VARIoT/tn3w/
// open-anonymous-ip/CyberGreen);其余 8 条 = 5 条中段遗漏/拼接/撇号变体/真改写 + 2 条压平后
// 保留列表连字符(" - ",行首规则不覆盖,加宽会碰散文连字符,未做)+ 1 条幽灵 URL,剥记号救不了,
// 必须仍判门败(宁少算,不加宽记号集)。变异证红:把 stripFaceMarks 改恒等 → 「rescued」断言全红
// (spanMatcher 原始面断言证明获救只能来自剥记号层)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { stripFaceMarks, spanMatchDetail, spanMatcher, spanFailKind } from "../../pipeline-core/pipeline/citation.mjs";
import { GATES } from "../../pipeline-core/pipeline/gates.mjs";
import { classifyShortlistGateFail } from "../tasks/gate-fail-ledger.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPLAY = JSON.parse(fs.readFileSync(path.join(HERE, "fixtures", "quote-replay-1129.json"), "utf8"));

test("#1129 剥记号面单元:固定记号集逐类剥除,非记号内容原样保留", () => {
  assert.equal(stripFaceMarks("**Terrarium** is a `daily` __feed__"), "Terrarium is a daily feed"); // ④
  assert.equal(stripFaceMarks("intro\n- item one\n- item two"), "intro item one item two"); // ③ 行首列表符
  assert.equal(stripFaceMarks("note, > quoted line\n> second"), "note, quoted line second"); // ② 引块符(行首/空白后)
  assert.equal(stripFaceMarks("see [docs](https://example.org/d) here"), "see docs https://example.org/d here"); // ① 链接壳
  assert.equal(stripFaceMarks("| a | b | | | |\n| 1 | 2 | | | |"), "a | b 1 | 2"); // ⑤ 表格竖线/空列
  assert.equal(stripFaceMarks("a\n\nb\tc   d"), "a b c d"); // ⑥ 空白折叠
  assert.equal(stripFaceMarks("plain text stays"), "plain text stays"); // 非记号不剥
});

test("#1129 回放:5 条历史剥记号坏 quote 在剥记号面命中(raw 面+spanMatcher 原律仍拒;获救只能来自剥记号层)", () => {
  const rescued = REPLAY.filter((r) => r.expect === "rescued");
  assert.equal(rescued.length, 5);
  for (const r of rescued) {
    const d = spanMatchDetail(r.quote, r.face);
    assert.ok(d.ok, `${r.round}:${r.name} 应在剥记号面命中`);
    assert.equal(d.raw, 0);
    assert.equal(d.normalized, 1);
    assert.equal(d.kind, "normalized");
    // 原始面两律原样拒(#208):证明上面 normalized=1 只能来自 stripFaceMarks——
    // 变异(恒等)时此组断言与上一组同时红。
    assert.equal(d.raw || spanMatcher(r.quote, r.face), false, `${r.name} 原始面必须不中`);
  }
});

test("#1129 回放:8 条中段遗漏/拼接/撇号变体/真改写仍判门败,失败族=改写(宁少算不加宽)", () => {
  const failed = REPLAY.filter((r) => r.expect === "fail");
  assert.equal(failed.length, 8);
  for (const r of failed) {
    const d = spanMatchDetail(r.quote, r.face);
    assert.equal(d.ok, false, `${r.round}:${r.name} 剥记号后仍须不中`);
    assert.equal(d.kind, r.fail_kind, `${r.name} 失败族(maaaaz-0748 的 URL 真不在面=ghost-url;其余=改写)`);
  }
});

test("#1129 负例:幽灵 URL 与半真 URL 合成用例仍判门败,失败族各归其位", () => {
  const face = "Bulk data at https://example.org/data/count.csv (daily)";
  assert.deepEqual(
    { ...spanMatchDetail("see https://ghost.example.net/feed.xml here", face) },
    { ok: false, raw: 0, normalized: 0, kind: "ghost-url" },
  );
  assert.deepEqual(
    { ...spanMatchDetail("see https://example.org/data/count.csv.bak here", face) },
    { ok: false, raw: 0, normalized: 0, kind: "partial-url" },
  );
  // 原始面逐字命中时 raw=1,不进剥记号层(比对顺序律)
  assert.deepEqual(
    { ...spanMatchDetail("data at https://example.org/data/count.csv (daily)", face) },
    { ok: true, raw: 1, normalized: 0, kind: "raw" },
  );
});

// G_SHORTLIST 真门(needs 渠道,同 gate-fail-ledger.test.mjs 夹具形):剥记号命中=门过且账面可审计;
// 改写=门败且失败族进 reason;失败行头段短语保留(classifyShortlistGateFail 归类正则锚)。
function mkRound(opsRoot, roundId, quote, face) {
  const dir = path.join(opsRoot, "rounds", roundId);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify({
    round_id: roundId,
    candidates: [{ name: "terrarium", url: null, evidence_ptr: "NEEDS.md:L14", source_channel: "needs", status: "open", text: face }],
  }, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist.json"), JSON.stringify({
    round_id: roundId,
    candidates: [{ name: "terrarium", url: null, quote, evidence_ptr: "NEEDS.md:L14", source_channel: "needs", exclusivity_estimate: null, notes: "#1129 两阶段比对夹具" }],
  }, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist-transcript.jsonl"), "");
  return GATES.G_SHORTLIST({ dir, roundId });
}

test("#1129 G_SHORTLIST:面记号剥离的 quote 门过,pass 行带 {raw,normalized,face_src} 账", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "q1129-"));
  const face = "**Terrarium** is a daily-updated feed of abusive hosts"; // 12-06 轮同款病灶面
  const g = mkRound(dir, "r1", "Terrarium is a daily-updated feed of abusive hosts", face);
  assert.equal(g.pass, true, g.reason);
  assert.match(g.reason, /"raw":0/);
  assert.match(g.reason, /"normalized":1/);
  assert.match(g.reason, /"face_src":"NEEDS\.md:L14"/);
  assert.match(g.reason, /"name":"terrarium"/); // 回修 P3:账带候选名,审计不用按位置对
});

test("#1129 spanFailKind 非串入参不抛,归 rewrite(回修 P2:非串守卫补回)", () => {
  assert.equal(spanFailKind(undefined, "face"), "rewrite");
  assert.equal(spanFailKind("quote", null), "rewrite");
});

test("#1129 G_SHORTLIST:真改写门败,失败族=改写进 reason;记账归类正则仍锚在失败行头段", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "q1129-"));
  const face = "**Terrarium** is a daily-updated feed of abusive hosts";
  const g = mkRound(dir, "r2", "Terrarium is a daily feed about abusive hosts (改写)", face);
  assert.equal(g.pass, false);
  assert.match(g.reason, /quote 非证据面逐字 span/); // 失败行头段字节保留(归类正则锚)
  assert.match(g.reason, /失败族=改写/);
  const rdir = path.join(dir, "rounds", "r2");
  const sl = JSON.parse(fs.readFileSync(path.join(rdir, "d2-shortlist.json"), "utf8"));
  const scan = JSON.parse(fs.readFileSync(path.join(rdir, "d1-scan.json"), "utf8"));
  const hit = classifyShortlistGateFail(g, { shortlist: sl, scan, transcriptRows: [] });
  assert.ok(hit, "失败行仍被记账回路识别");
  assert.equal(hit.family, "rewrite");
  assert.equal(hit.candidate, "terrarium");
});
