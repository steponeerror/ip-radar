// round-fail-alert.test.mjs — #1578 cron 车道轮失败出口(ledger round_failed 行 + apprise CLI 外发)。
// 钉面(#1590 回修后):失败轮=台账一行+外发一次;外发去重用告警自有标记件 fail-alert.json
// (台账有行 ≠ 发过:轮自写 pipeline-failed 行后仍须外发一次,P1-1);同轮不重发;
// 成功轮零外发;轮镜像过期(stale_round)不出声;apprise 缺席/失败 fail-open。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { latestHealthRound, ledgerHasFailureRow, appendFailureLedgerRow,
  envelopeErrorCode, buildAlertDraft, runRoundFailAlert } from "../round-fail-alert.mjs";

const HERE = import.meta.dirname;
const TODAY = (() => { const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; })();
const NOW_ISO = new Date().toISOString();

// 生产形状夹具(review-1590 P2-1:失败出口写 {status:"failed", stage:"FAILED"},
// state.json 无 error_code——不造生产不出现的形状)。
function world({ status, roundId = `2026-12-20-0330-health`, extra = {} } = {}) {
  const tmp = fs.mkdtempSync(path.join(fs.realpathSync("/tmp"), "rfa-"));
  const docs = path.join(tmp, "docs");
  const ops = path.join(docs, "ops");
  fs.mkdirSync(path.join(ops, "rounds", roundId), { recursive: true });
  fs.writeFileSync(path.join(ops, "rounds", roundId, "state.json"),
    JSON.stringify({ round_id: roundId, type: "health", status, updated_at: NOW_ISO, ...extra }));
  return { tmp, docs, ops, ledger: path.join(ops, "ledger.md"), roundsDir: path.join(ops, "rounds"), roundId,
    roundDir: path.join(ops, "rounds", roundId) };
}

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

test("P1-1:轮已自写 pipeline-failed 台账行(同词面)→ 告警仍外发一次,台账不新增行", async () => {
  const w = world({ status: "failed", stage: "FAILED" });   // 生产形状:无 error_code
  // 轮自己(steps.mjs appendFailureLedger)在收口失败时已写同词面行——台账有行 ≠ 告警发过
  fs.writeFileSync(w.ledger,
    `# 运营轮次台账\n\n| 日期 | 轮次 | model | 用量 | 备注 |\n|---|---|---|---|---|\n| ${TODAY} | health | faux-pipeline | in=0 out=0 | pipeline-failed:${w.roundId} error_code=exit_1 |\n`);
  const execCalls = [];
  try {
    const rec = await runRoundFailAlert({
      exitCode: 1, startedAtEpochS: Math.floor(Date.now() / 1000) - 60,
      logTail: `[03:34] 步 FAILED 门红\n{"ok":false,"error":{"code":"model_face"}}`,
      env: { DOCS_ROOT: w.docs, IP_RADAR_ALERT_URLS: "json://lark-hook" },
      roundsDir: w.roundsDir, ledgerFile: w.ledger,
      exec: async (cmd, args) => { execCalls.push([cmd, args]); return { stdout: "", stderr: "" }; },
    });
    assert.equal(rec.triggered, true, "台账有行不挡外发(旧去重键的病根)");
    assert.equal(execCalls.length, 1, "外发恰一次");
    const body = execCalls[0][1][execCalls[0][1].indexOf("--body") + 1];
    assert.match(body, /error_code=model_face/, "P2-1:错误码取信封 error.code(state.json 无结构化码)");
    assert.equal((fs.readFileSync(w.ledger, "utf8").match(/pipeline-failed:/g) ?? []).length, 1,
      "台账缺席才补:轮自写行在,告警不重复补");
    assert.ok(fs.existsSync(path.join(w.roundDir, "fail-alert.json")), "外发后落告警自有标记件");
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});

test("失败轮首程:台账一行 + apprise 外发一次(正文带退出码与日志尾行)", async () => {
  const w = world({ status: "failed", stage: "FAILED" });
  const execCalls = [];
  try {
    const rec = await runRoundFailAlert({
      exitCode: 1, logTail: "[03:34] 步 FAILED 门红\n[03:34] exit 1",
      env: { DOCS_ROOT: w.docs, IP_RADAR_ALERT_URLS: "json://lark-hook" },
      roundsDir: w.roundsDir, ledgerFile: w.ledger,
      exec: async (cmd, args) => { execCalls.push([cmd, args]); return { stdout: "", stderr: "" }; },
    });
    assert.equal(rec.triggered, true);
    assert.equal(rec.ledger_written, true);
    assert.equal(execCalls.length, 1, "外发恰一次");
    assert.equal(execCalls[0][0], "apprise");
    const body = execCalls[0][1][execCalls[0][1].indexOf("--body") + 1];
    assert.match(body, /退出码 1/, "正文带退出码");
    assert.match(body, /exit 1/, "正文带日志尾行");
    assert.match(body, /error_code=exit_1/, "无结构化码回退 exit_N(P2-1 回退链尾)");
    const ledger = fs.readFileSync(w.ledger, "utf8");
    assert.match(ledger,
      new RegExp(`\\| ${TODAY} \\| health \\| cron-fail-alert \\| — \\| pipeline-failed:${w.roundId} error_code=exit_1 \\|`),
      "台账 round_failed 行经 lib.sh ledger_append(backend _ops_read 同词面可回收)");
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});

test("P1-1 同 roundId 再跑:fail-alert.json 标记去重不重发,台账不加行", async () => {
  const w = world({ status: "failed", stage: "FAILED" });
  const execCalls = [];
  const env = { DOCS_ROOT: w.docs, IP_RADAR_ALERT_URLS: "json://lark-hook" };
  const base = { exitCode: 1, env, roundsDir: w.roundsDir, ledgerFile: w.ledger,
    exec: async (cmd, args) => { execCalls.push([cmd, args]); return { stdout: "", stderr: "" }; } };
  try {
    const r1 = await runRoundFailAlert(base);
    assert.equal(r1.triggered, true);
    const ledgerAfterFirst = fs.readFileSync(w.ledger, "utf8");
    const r2 = await runRoundFailAlert(base);
    assert.equal(r2.triggered, false, "第二轮不外发(去重键=告警自有标记,不是台账行)");
    assert.match(r2.reason, /dedupe/);
    assert.match(r2.reason, /fail-alert\.json/);
    assert.equal(execCalls.length, 1, "外发仍只一次");
    assert.equal(fs.readFileSync(w.ledger, "utf8"), ledgerAfterFirst, "台账零新增");
    // 标记停在 emitting(外发失败/崩溃窗)同律不重发
    fs.writeFileSync(path.join(w.roundDir, "fail-alert.json"), JSON.stringify({ phase: "emitting" }));
    const r3 = await runRoundFailAlert(base);
    assert.equal(r3.triggered, false);
    assert.match(r3.reason, /emitting/);
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});

test("P2-2 stale_round:轮镜像 updated_at 早于本轮起跑 → 不外发(不拿旧轮号发这次的退出码)", async () => {
  const w = world({ status: "failed", extra: { stage: "FAILED", updated_at: "2026-12-20T03:34:00.000Z" } });
  const execCalls = [];
  try {
    const rec = await runRoundFailAlert({
      exitCode: 16, startedAtEpochS: Math.floor(Date.parse("2026-12-20T03:35:00.000Z") / 1000),
      env: { DOCS_ROOT: w.docs, IP_RADAR_ALERT_URLS: "json://lark-hook" },
      roundsDir: w.roundsDir, ledgerFile: w.ledger,
      exec: async (...a) => { execCalls.push(a); return { stdout: "", stderr: "" }; },
    });
    assert.equal(rec.triggered, false);
    assert.match(rec.reason, /stale_round/);
    assert.equal(execCalls.length, 0, "stale 轮零外发零台账");
    assert.ok(!fs.existsSync(w.ledger));
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});

test("成功轮:零外发、零台账行、零标记件;IP_RADAR_ALERT_URLS 未配置=skip 不炸", async () => {
  const w = world({ status: "done" });
  const execCalls = [];
  try {
    const rec = await runRoundFailAlert({ exitCode: 0, env: { DOCS_ROOT: w.docs }, roundsDir: w.roundsDir, ledgerFile: w.ledger, exec: async () => { execCalls.push(1); } });
    assert.equal(rec.triggered, false);
    assert.match(rec.reason, /status=done/);
    assert.equal(execCalls.length, 0, "成功轮零外发");
    assert.ok(!fs.existsSync(w.ledger), "成功轮零台账行");
    const w2 = world({ status: "failed", stage: "FAILED" });
    try {
      const rec2 = await runRoundFailAlert({ exitCode: 1, env: { DOCS_ROOT: w2.docs }, roundsDir: w2.roundsDir, ledgerFile: w2.ledger, exec: async () => { throw new Error("unreachable"); } });
      assert.equal(rec2.webhook.status, "skip");
      assert.equal(rec2.ledger_written, true, "通道缺配置台账仍补行(证据不灭失)");
    } finally { fs.rmSync(w2.tmp, { recursive: true, force: true }); }
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});

test("apprise 失败:webhook=failed 不抛;ENOENT=channel_missing(#1590 P2-4 分支)", async () => {
  const w = world({ status: "failed", stage: "FAILED" });
  try {
    const rec = await runRoundFailAlert({ exitCode: 1, env: { DOCS_ROOT: w.docs, IP_RADAR_ALERT_URLS: "json://x" }, roundsDir: w.roundsDir, ledgerFile: w.ledger,
      exec: async () => { const e = new Error("boom"); e.code = 1; e.stderr = "apprise: bad url"; throw e; } });
    assert.equal(rec.webhook.status, "failed");
    assert.equal(rec.webhook.code, "webhook_failed");
    assert.match(rec.webhook.reason, /bad url/, "失败 reason 带 stderr 摘录(finding-exit 单源,不再是丢了原因的复制品)");
    assert.equal(rec.ledger_written, true, "外发败台账仍记");
    const w2 = world({ status: "failed", stage: "FAILED" });
    try {
      const rec2 = await runRoundFailAlert({ exitCode: 1, env: { DOCS_ROOT: w2.docs, IP_RADAR_ALERT_URLS: "json://x" }, roundsDir: w2.roundsDir, ledgerFile: w2.ledger,
        exec: async () => { const e = new Error("spawn apprise ENOENT"); e.code = "ENOENT"; throw e; } });
      assert.equal(rec2.webhook.code, "channel_missing");
    } finally { fs.rmSync(w2.tmp, { recursive: true, force: true }); }
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});

test("P1-2 文案:五行各 150 字符时末行(信封)尾部仍在正文;台账写败不写「已补」(P2-5)", () => {
  const lines = Array.from({ length: 5 }, (_, i) => String(i).padStart(4, "0") + "x".repeat(145) + (i === 4 ? "ENVELOPE_TAIL_ZZ9" : ""));
  const d = buildAlertDraft({ roundId: "2026-12-20-0330-health", exitCode: 3, code: "exit_3", stage: "SYNTH", logTail: lines.join("\n") });
  assert.match(d.body, /ENVELOPE_TAIL_ZZ9/, "截断保尾:末行信封不被 slice(0,N) 丢头截掉");
  assert.ok(d.body.includes("日志尾行:…"), "超长时以 … 起头(丢的是最早的内容)");
  const d2 = buildAlertDraft({ roundId: "r", exitCode: 1, code: "exit_1", ledger_written: false });
  assert.match(d2.body, /台账补行写败/);
  assert.doesNotMatch(d2.body, /台账已补/);
  const d3 = buildAlertDraft({ roundId: "r", exitCode: 1, code: "exit_1", logTail: "a\nb" });
  assert.match(d3.body, /a ⏎ b/, "尾行折进一行(台账/推送单行律)");
});

test("envelopeErrorCode:非 JSON 末行/无码 → null(P2-1 回退链)", () => {
  assert.equal(envelopeErrorCode("[03:34] plain text\nno json here"), null);
  assert.equal(envelopeErrorCode('{"ok":true}'), null);
  assert.equal(envelopeErrorCode('{"ok":false,"code":"account_rate_limited"}'), "account_rate_limited");
  assert.equal(envelopeErrorCode(""), null);
});

test("P2-3 appendFailureLedgerRow:经 lib.sh ledger_append,新文件先落表头块(单源:建头+锁在 lib.sh)", async () => {
  const tmp = fs.mkdtempSync(path.join(fs.realpathSync("/tmp"), "rfa-led-"));
  try {
    const f = path.join(tmp, "l.md");
    await appendFailureLedgerRow(f, "2026-12-20-0330-health", "exit_1");
    const text = fs.readFileSync(f, "utf8");
    assert.equal(text.split("\n")[0], "# 运营轮次台账", "新卷首行=表头块(lib.sh ledger_append 建头)");
    assert.match(text, /\| 日期 \| 轮次 \| model \| 用量 \| 备注 \|/);
    const line = text.trimEnd().split("\n").at(-1);
    assert.match(line, new RegExp(`^\\| ${TODAY} \\| health \\| cron-fail-alert \\| — \\| pipeline-failed:2026-12-20-0330-health error_code=exit_1 \\|$`));
    assert.ok(fs.existsSync(`${f}.lock`), "flock 锁文件常驻(lib.sh 同锁域)");
    await appendFailureLedgerRow(f, "2026-12-20-0330-health", "exit_1"); // 再写一行 = ledger_append 原样(幂等在调用方)
    assert.equal(fs.readFileSync(f, "utf8").trimEnd().split("\n").length, 6);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("ledgerHasFailureRow 带尾部边界:…-health 不命中 …-health-r1 的行(P3)", () => {
  const text = "| 2026-12-20 | health | cron-fail-alert | — | pipeline-failed:2026-12-20-0330-health-r1 error_code=exit_1 |";
  assert.equal(ledgerHasFailureRow(text, "2026-12-20-0330-health"), false);
  assert.equal(ledgerHasFailureRow(text, "2026-12-20-0330-health-r1"), true);
});

test("CLI:失败轮真进程跑 exit 0 + 台账落行 + 起跑纪元透传(apprise 缺席=fail-open);用法错 exit 2", async () => {
  const w = world({ status: "failed", stage: "FAILED" });
  const startS = Math.floor(Date.now() / 1000) - 60;
  const cli = (args, env) => new Promise((resolve) => {
    const p = spawn("node", [path.join(HERE, "..", "round-fail-alert.mjs"), ...args],
      { env: { PATH: process.env.PATH, DOCS_ROOT: w.docs, ...env } });
    let err = "";
    p.stderr.on("data", (d) => (err += d));
    p.on("close", (code) => resolve({ code, err }));
  });
  try {
    const r = await cli(["1", "[cron] v2 健康轮退出码 1", String(startS)]);
    assert.equal(r.code, 0, `fail-open:apprise 缺席也 exit 0;stderr=${r.err}`);
    assert.match(r.err, /ledger_written":true/);
    assert.match(fs.readFileSync(w.ledger, "utf8"), new RegExp(`pipeline-failed:${w.roundId}`));
    assert.ok(fs.existsSync(path.join(w.roundDir, "fail-alert.json")));
    const r2 = await cli(["not-a-number"]);
    assert.equal(r2.code, 2, "用法错 exit 2(调用方接错要看得见)");
    assert.match(r2.err, /用法:node round-fail-alert\.mjs/);
  } finally { fs.rmSync(w.tmp, { recursive: true, force: true }); }
});
