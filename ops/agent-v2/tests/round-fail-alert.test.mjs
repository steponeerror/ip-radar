// round-fail-alert.test.mjs — #1578 cron 车道轮失败出口(ledger round_failed 行 + apprise CLI 外发)。
// 钉面:失败轮=台账一行+外发一次;同轮去重不重发;成功轮零外发;apprise 缺席/失败 fail-open(exit 0)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { latestHealthRound, ledgerHasFailureRow, appendFailureLedgerRow,
  buildAlertDraft, sendWebhook, runRoundFailAlert } from "../round-fail-alert.mjs";

const HERE = import.meta.dirname;
const TODAY = (() => { const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; })();

function world({ status, roundId = `2026-12-20-0330-health`, extra = {} } = {}) {
  const tmp = fs.mkdtempSync(path.join(fs.realpathSync("/tmp"), "rfa-"));
  const docs = path.join(tmp, "docs");
  const ops = path.join(docs, "ops");
  fs.mkdirSync(path.join(ops, "rounds", roundId), { recursive: true });
  fs.writeFileSync(path.join(ops, "rounds", roundId, "state.json"),
    JSON.stringify({ round_id: roundId, type: "health", status, ...extra }));
  return { tmp, docs, ops, ledger: path.join(ops, "ledger.md"), roundsDir: path.join(ops, "rounds"), roundId };
}
const callsOf = (log) => log;

test("latestHealthRound:取最新 health 轮,忽略非 health 目录与坏镜像", () => {
  const w = world({ status: "failed" });
  try {
    fs.mkdirSync(path.join(w.roundsDir, "2026-12-20-0331-discover"), { recursive: true });
    fs.writeFileSync(path.join(w.roundsDir, "2026-12-20-0331-discover", "state.json"), JSON.stringify({ status: "done" }));
    fs.mkdirSync(path.join(w.roundsDir, "2026-12-20-0332-health"), { recursive: true });
    fs.writeFileSync(path.join(w.roundsDir, "2026-12-20-0332-health", "state.json"), "{broken");
    const r = latestHealthRound(w.roundsDir);
    assert.equal(r.roundId, w.roundId);   // 坏镜像跳过,回退上一轮
    assert.equal(r.state.status, "failed");
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});

test("失败轮:台账一行 + apprise 外发一次(正文带退出码与日志尾行)", async () => {
  const w = world({ status: "failed", extra: { error_code: "model_face", stage: "VERIFY" } });
  const execCalls = [];
  try {
    const rec = await runRoundFailAlert({
      exitCode: 1, logTail: "[03:34] 步 VERIFY 门红\n[03:34] exit 1",
      env: { DOCS_ROOT: w.docs, IP_RADAR_ALERT_URLS: "json://lark-hook" },
      roundsDir: w.roundsDir, ledgerFile: w.ledger,
      exec: async (cmd, args) => { execCalls.push([cmd, args]); return { stdout: "", stderr: "" }; },
    });
    assert.equal(rec.triggered, true);
    assert.equal(rec.ledger_written, true);
    assert.equal(execCalls.length, 1, "外发恰一次");
    assert.equal(execCalls[0][0], "apprise");
    assert.equal(execCalls[0][1][0], "--title");
    const body = execCalls[0][1][execCalls[0][1].indexOf("--body") + 1];
    assert.match(body, /退出码 1/, "正文带退出码");
    assert.match(body, /exit 1/, "正文带日志尾行");
    assert.match(body, /error_code=model_face/, "state.json 结构化码进正文");
    const ledger = fs.readFileSync(w.ledger, "utf8");
    assert.match(ledger,
      new RegExp(`\\| ${TODAY} \\| health \\| cron-fail-alert \\| — \\| pipeline-failed:${w.roundId} error_code=model_face \\|`),
      "台账 round_failed 行(backend _ops_read 同词面可回收)");
    assert.ok(ledgerHasFailureRow(ledger, w.roundId));
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});

test("同 roundId 再跑:去重不重发,台账不加行", async () => {
  const w = world({ status: "failed" });
  const execCalls = [];
  const env = { DOCS_ROOT: w.docs, IP_RADAR_ALERT_URLS: "json://lark-hook" };
  const base = { exitCode: 1, env, roundsDir: w.roundsDir, ledgerFile: w.ledger,
    exec: async (cmd, args) => { execCalls.push([cmd, args]); return { stdout: "", stderr: "" }; } };
  try {
    const r1 = await runRoundFailAlert(base);
    assert.equal(r1.triggered, true);
    const ledgerAfterFirst = fs.readFileSync(w.ledger, "utf8");
    const r2 = await runRoundFailAlert(base);
    assert.equal(r2.triggered, false, "第二轮不外发");
    assert.match(r2.reason, /dedupe/);
    assert.equal(execCalls.length, 1, "外发仍只一次");
    assert.equal(fs.readFileSync(w.ledger, "utf8"), ledgerAfterFirst, "台账零新增");
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});

test("成功轮:零外发、零台账行;IP_RADAR_ALERT_URLS 未配置=skip 不炸", async () => {
  const w = world({ status: "done" });
  const execCalls = callsOf([]);
  try {
    const rec = await runRoundFailAlert({ exitCode: 0, env: { DOCS_ROOT: w.docs }, roundsDir: w.roundsDir, ledgerFile: w.ledger, exec: async () => { execCalls.push(1); } });
    assert.equal(rec.triggered, false);
    assert.match(rec.reason, /status=done/);
    assert.equal(execCalls.length, 0, "成功轮零外发");
    assert.ok(!fs.existsSync(w.ledger), "成功轮零台账行");
    const w2 = world({ status: "failed" });
    try {
      const rec2 = await runRoundFailAlert({ exitCode: 1, env: { DOCS_ROOT: w2.docs }, roundsDir: w2.roundsDir, ledgerFile: w2.ledger, exec: async () => { throw new Error("unreachable"); } });
      assert.equal(rec2.webhook.status, "skip");
      assert.equal(rec2.ledger_written, true, "通道缺配置台账仍补行(证据不灭失)");
    } finally { fs.rmSync(w2.tmp, { recursive: true, force: true }); }
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});

test("apprise 失败:webhook=failed 但不抛(退出码面 fail-open 由 CLI 保证)", async () => {
  const w = world({ status: "failed" });
  try {
    const rec = await runRoundFailAlert({ exitCode: 1, env: { DOCS_ROOT: w.docs, IP_RADAR_ALERT_URLS: "json://x" }, roundsDir: w.roundsDir, ledgerFile: w.ledger,
      exec: async () => { const e = new Error("boom"); e.code = 1; throw e; } });
    assert.equal(rec.webhook.status, "failed");
    assert.equal(rec.webhook.code, "webhook_failed");
    assert.equal(rec.ledger_written, true, "外发败台账仍记");
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});

test("文案:标题/正文形状(buildAlertDraft 纯函数)", () => {
  const d = buildAlertDraft({ roundId: "2026-12-20-0330-health", exitCode: 3, code: "exit_3", stage: "SYNTH", logTail: "a\nb" });
  assert.match(d.title, /health 轮失败\(code=exit_3\)/);
  assert.match(d.body, /退出码 3/);
  assert.match(d.body, /stage=SYNTH/);
  assert.match(d.body, /a ⏎ b/, "尾行折进一行(台账/推送单行律)");
});

test("appendFailureLedgerRow:单元格转义(|与换行不物理断表)", () => {
  const tmp = fs.mkdtempSync(path.join(fs.realpathSync("/tmp"), "rfa-led-"));
  try {
    const f = path.join(tmp, "l.md");
    appendFailureLedgerRow(f, "2026-12-20-0330-health", "exit_1|weird\nline");
    const line = fs.readFileSync(f, "utf8").trimEnd().split("\n").at(-1);
    assert.match(line, new RegExp(`^\\| ${TODAY} \\| health \\| cron-fail-alert \\| — \\| `), "表形前四格不被断");
    assert.ok(line.endsWith(" |"), "行尾闭合格");
    assert.doesNotMatch(line, /[^\\]\| error_code/, "转义后的 | 不当分隔符");
    assert.match(line, /error_code=exit_1\\|weird line/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("CLI:失败轮真进程跑 exit 0 + 台账落行(apprise 缺席=fail-open);用法错 exit 2", async () => {
  const w = world({ status: "failed" });
  const cli = (args, env) => new Promise((resolve) => {
    const p = spawn("node", [path.join(HERE, "..", "round-fail-alert.mjs"), ...args],
      { env: { PATH: process.env.PATH, DOCS_ROOT: w.docs, ...env } });
    let err = "";
    p.stderr.on("data", (d) => (err += d));
    p.on("close", (code) => resolve({ code, err }));
  });
  try {
    const r = await cli(["1", "[cron] v2 健康轮退出码 1"]);
    assert.equal(r.code, 0, `fail-open:apprise 缺席也 exit 0;stderr=${r.err}`);
    assert.match(fs.readFileSync(w.ledger, "utf8"), new RegExp(`pipeline-failed:${w.roundId}`));
    const r2 = await cli(["not-a-number"]);
    assert.equal(r2.code, 2, "用法错 exit 2(调用方接错要看得见)");
    assert.match(r2.err, /用法:node round-fail-alert\.mjs/);
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});
