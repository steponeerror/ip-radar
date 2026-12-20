// round-fail-alert.mjs — #1578:cron 车道运营轮失败的告警出口(台账 + apprise CLI 外发)。
//
// Why:backend 车道的 round_failed 挂点(_ops_rounds.py 收口失败路径)对 cron 直跑
// 车道(deploy/ops-cron-v2.sh → run-health.mjs)不存在,生产失败轮只剩 cron 日志一行
// + rounds/<id>/state.json 的 status 字段(#744 探索 33 C1:7 天 4 轮 failed 零告警、
// ledger.md 0 行 round_failed)。本模块在轮包装层实现;shell 尾部只留一行接线,接线面
// (tee/PIPESTATUS/告警调用 argv/日志尾行传递/告警步不反噬退出码)由
// tests/ops-cron-v2.test.mjs 全链真跑钉住(review-1590 P1-3:不存在「bash 无测试载具」)。
//
// 复用现有零件,不新造通道:
// - apprise CLI 外发直接 import finding-exit.mjs 的 webhookExit(#1590 P2-4:此前是
//   复制品且已漂——丢 stderr 摘录与 URL 脱敏;单一源,零复制);
// - 台账行走 lib.sh ledger_append 同表形(#1590 P2-3:经 execFile 调 lib.sh,建头 +
//   flock 锁域零复制;备注 = `pipeline-failed:<roundId> error_code=<code>`——backend
//   _ops_read.py 的 round_failed 行类解析按此词面回收);
// - 外发去重用告警自有的标记件 rounds/<roundId>/fail-alert.json(phase emitting|emitted,
//   与 finding-exit 的 emit 守卫同律:先记意图再外发)——台账有行 ≠ 告警发过:轮自己在
//   收口失败时(steps.mjs appendFailureLedger)就写同一词面的行,拿它当去重键会让
//   model_face 类失败轮永远不外发(review-1590 P1-1);台账行保持「缺席才补」幂等;
// - 错误码取值序 = state.json error_code → 日志尾末行信封 error.code(JSON.parse 败即跳)
//   → exit_N(P2-1:生产失败出口的 state.json 无 error_code,恒 exit_N 会让标签失真);
// - 生效绑定(P2-2):cron 起轮前取 date +%s 作第三参传入,轮镜像 updated_at 早于它 =
//   stale_round 不出声(不拿旧轮号替本轮发告警)。
//
// fail-open:本模块任何故障都不反噬 cron 退出码——外发/台账失败只 stderr 注记,
// 恒 exit 0(模块头纪律:通知面故障不得反噬轮次,backend 车道 round_failed 同律)。
import fs from "node:fs";
import path from "node:path";
import { execFile as execFileCb } from "node:child_process";
import { promisify } from "node:util";
import { webhookExit } from "../pipeline-core/pipeline/finding-exit.mjs";

const execFileP = promisify(execFileCb);
// 轮号形状律 = backend _ops_read._ROUND_ID_RE 同形(\d{4}-\d{2}-\d{2}-\d{4}-<型>[重放后缀]);
// 本出口只认 health(cron 车道 --round-id-template health,ops-cron-v2.sh 薄壳),不猜其它型。
const HEALTH_ROUND_ID_RE = /^\d{4}-\d{2}-\d{2}-\d{4}-health(?:-r\d{1,3})?$/;
const STATE_FILE = "state.json";
const ALERT_MARKER = "fail-alert.json"; // 告警自有去重标记(见头注 P1-1)
const LIBSH = path.resolve(import.meta.dirname, "..", "pipeline-core", "lib.sh"); // steps.mjs LIBSH 同推导

// 单元格转义 = lib.sh ledger_append 同律(|→\|,换行折叠空格;台账一行一记录)
const cell = (s) => String(s).replaceAll("|", "\\|").replaceAll("\r\n", " ")
  .replaceAll("\r", " ").replaceAll("\n", " ");

// 找最新 health 轮:扫 rounds/*/state.json,轮号字典序取最大( sweep_round_recovery
// 同律:轮号字典序即时间序);只回终态镜像在场的最新轮。返回 {roundId, state} | null。
export function latestHealthRound(roundsDir, readText = (p) => fs.readFileSync(p, "utf8")) {
  let ids;
  try { ids = fs.readdirSync(roundsDir); } catch { return null; }
  const candidates = ids.filter((d) => HEALTH_ROUND_ID_RE.test(d)).sort();
  for (let i = candidates.length - 1; i >= 0; i--) {
    let state;
    try { state = JSON.parse(readText(path.join(roundsDir, candidates[i], STATE_FILE)) || "{}"); }
    catch { continue; }   // 坏件不判(无证据不动键,sweep_round_recovery 同律)
    if (!state || typeof state !== "object" || typeof state.status !== "string") continue;
    return { roundId: candidates[i], state };
  }
  return null;
}

// 台账幂等读面:该轮失败行是否已在(词面 = appendFailureLedger 与本出口同形)。
// #1590 P3:带尾部边界(子串匹配会让 …-health 命中 …-health-r1 的行)。
export function ledgerHasFailureRow(ledgerText, roundId) {
  return new RegExp(`pipeline-failed:${roundId}(?![-\\w])`).test(ledgerText ?? "");
}

// 台账补行:经 lib.sh ledger_append(P2-3 单源;建头 + "$LEDGER_FILE.lock" flock 锁域
// 与 python 写口 / node 读面同一把锁,零复制)。签名与 steps.mjs sh() 同姿势。
export async function appendFailureLedgerRow(ledgerFile, roundId, code, env = process.env,
  exec = execFileP) {
  await exec("bash", ["-c", '. "$0"; ledger_append "$@"', LIBSH,
    "health", "cron-fail-alert", "—", `pipeline-failed:${roundId} error_code=${code}`],
  { timeout: 120_000, maxBuffer: 1024 * 1024, env: { ...env, LEDGER_FILE: ledgerFile } });
}

// 日志尾末行的信封错误码(P2-1:JSON.parse 败/无码即跳,回退链交给调用方)。
export function envelopeErrorCode(logTail) {
  const lines = String(logTail ?? "").trimEnd().split("\n").filter((l) => l.trim());
  if (!lines.length) return null;
  try {
    const p = JSON.parse(lines[lines.length - 1]);
    const c = p?.error?.code ?? p?.code;
    return typeof c === "string" && c ? c : null;
  } catch { return null; }
}

// 告警文案(镜像 backend _ops_notify.round_failed 的措辞基线:轮号 + 错误码 +
// 「去运营页→过去轮次 看」),正文另带退出码与日志尾行(票面要求)。
// P1-2:尾行截断保尾不保头——run-health-cli 的单行 JSON 信封在 stdout 末行,超过
// 500 字符时被截掉的必须是最早的内容,不能是信封。
export function buildAlertDraft({ roundId, exitCode, code, stage = null, logTail = "",
  ledger_written = true }) {
  const title = `ipradar: health 轮失败(code=${code})(roundId=${roundId})`;
  const joined = cell(String(logTail ?? "").trim().split("\n").slice(-5).join(" ⏎ "));
  const tail = joined.length > 500 ? `…${joined.slice(-499)}` : joined;
  const ledgerLine = ledger_written
    ? `- 台账已补 round_failed 行(ops/ledger.md,备注 pipeline-failed:${roundId})`
    : `- 台账补行写败:本次台账【无】round_failed 行(原因见 cron 日志 [round-fail-alert] 注记;无证据不装清白)`;
  const body = [
    "【发生了什么】",
    `cron 车道运营健康轮 ${roundId} 收口失败:退出码 ${exitCode}(信封语义见 ENVELOPE.md),error_code=${code}${stage ? `,stage=${stage}` : ""}。`,
    tail ? `日志尾行:${tail}` : "日志尾行:无(未传入)。",
    "",
    "【怎么办】",
    "去运营页→过去轮次 看;详情见宿主 /var/log/ipradar-ops-cron.log 尾部与 ops/rounds/" + roundId + "/ 工件。",
    "",
    "【证据指针】",
    ledgerLine,
    "- 本告警按轮号去重(fail-alert.json 标记):同一轮不重发;恢复通知由后端 sweep_round_recovery(#1562)在下一轮 done 时接手",
  ].join("\n");
  return { title, body };
}

// 告警去重标记读面:在phabet场(任何 phase,含坏件)= 已外发或外发在途,一律不重发
// (finding-exit emit 守卫同律:崩溃窗内外发状态不可知,宁少算交人工核对)。
function alertMarkerPhase(roundDir) {
  let text;
  try { text = fs.readFileSync(path.join(roundDir, ALERT_MARKER), "utf8"); }
  catch { return null; }
  try { return JSON.parse(text)?.phase ?? "emitted"; } catch { return "unreadable"; }
}

// 编排入口(CLI 与测试共用)。恒不抛;返回记录供 stderr 注记与测试断言。
export async function runRoundFailAlert({ exitCode, logTail = "", env = process.env,
  roundsDir, ledgerFile, startedAtEpochS = null, exec = execFileP, now = new Date() } = {}) {
  const record = { triggered: false, reason: null, ledger_written: false, webhook: null };
  const docsRoot = env.DOCS_ROOT ?? path.join(path.resolve(import.meta.dirname, "..", ".."), "docs"); // tools/tools/shared.mjs 同缺省
  const opsRoot = path.join(docsRoot, "ops");
  const round = latestHealthRound(roundsDir ?? path.join(opsRoot, "rounds"));
  if (!round) { record.reason = "no_health_round(rounds 下无带终态镜像的 health 轮)"; return record; }
  const { roundId, state } = round;
  if (state.status !== "failed") {
    record.reason = `latest_health_round_status=${state.status}(非 failed 不出声;成功不外发)`;
    return record;
  }
  // P2-2 生效绑定:本轮起跑时刻之后写的终态镜像才算「本轮」(exit 16/18/2/被信号杀时
  // latestHealthRound 会回上一轮,拿旧轮号发这次的退出码 = 张冠李戴)。
  if (startedAtEpochS != null) {
    const ts = Date.parse(state.updated_at ?? "");
    if (!Number.isFinite(ts) || ts < startedAtEpochS * 1000) {
      record.reason = `stale_round(updated_at=${state.updated_at ?? "无"} 早于本轮起跑 ${startedAtEpochS},镜像非本轮终态),不外发`;
      return record;
    }
  }
  const roundDir = path.join(roundsDir ?? path.join(opsRoot, "rounds"), roundId);
  const markerPhase = alertMarkerPhase(roundDir);
  const ledger = ledgerFile ?? env.LEDGER_FILE ?? path.join(opsRoot, "ledger.md");
  const code = typeof state.error_code === "string" && state.error_code
    ? state.error_code : (envelopeErrorCode(logTail) ?? `exit_${exitCode}`); // P2-1 回退链
  // 台账「缺席才补」幂等(去重路径也要走:标记已发过而台账行因写败缺席时补上,证据不灭失)
  const ensureLedgerRow = async () => {
    let ledgerText = "";
    try { ledgerText = fs.readFileSync(ledger, "utf8"); } catch { /* 无台账文件=首轮 */ }
    if (ledgerHasFailureRow(ledgerText, roundId)) { record.ledger_written = true; return; }
    try { await appendFailureLedgerRow(ledger, roundId, code, env); record.ledger_written = true; }
    catch (e) { record.reason = `ledger 写败:${e?.message ?? e}`; }   // 台账败不拦外发(两路独立 fail-open)
  };
  if (markerPhase != null) {
    await ensureLedgerRow();
    record.reason = `dedupe(fail-alert.json 已在 phase=${markerPhase}:本告警已为 ${roundId} 外发或外发在途,不重发)`;
    return record;
  }
  // 先记意图再外发(finding-exit emit 守卫同律);外发后终记 emitted。外发失败停在
  // emitting = 同 roundId 重入仍不重发(宁少算,漏发交人工/下窗)。
  fs.mkdirSync(roundDir, { recursive: true });
  fs.writeFileSync(path.join(roundDir, ALERT_MARKER),
    JSON.stringify({ phase: "emitting", at: now.toISOString() }) + "\n");
  await ensureLedgerRow();
  const urls = String(env.IP_RADAR_ALERT_URLS ?? "").split(/,\s*|\s+/).filter(Boolean);
  const draft = buildAlertDraft({ roundId, exitCode, code, stage: state.stage ?? null, logTail,
    ledger_written: record.ledger_written });   // P2-5:台账写败不写「已补」(哲学②)
  record.webhook = await webhookExit({ title: draft.title, body: draft.body, urls, dryRun: false, exec });
  record.triggered = record.webhook.status === "posted";
  if (record.triggered)
    fs.writeFileSync(path.join(roundDir, ALERT_MARKER),
      JSON.stringify({ phase: "emitted", at: now.toISOString() }) + "\n");
  if (!record.triggered && !record.reason)
    record.reason = `webhook_status=${record.webhook.status}`;
  return record;
}

// CLI 入口:node round-fail-alert.mjs <退出码> [日志尾行] [本轮起跑纪元秒]。恒 exit 0(fail-open)。
export async function main(argv) {
  const usage = "用法:node round-fail-alert.mjs <退出码> [日志尾行] [本轮起跑纪元秒]";
  const rc = Number(argv[2]);
  if (argv.length < 3 || !Number.isInteger(rc)) {
    process.stderr.write(`${usage}\n`);
    return 2;   // 用法错不 fail-open(调用方接错了要看得见)
  }
  const startS = Number(argv[4]);
  try {
    const record = await runRoundFailAlert({ exitCode: rc, logTail: argv[3] ?? "",
      startedAtEpochS: Number.isFinite(startS) && argv[4] !== undefined ? startS : null });
    process.stderr.write(`[round-fail-alert] ${JSON.stringify(record)}\n`);
  } catch (e) {
    process.stderr.write(`[round-fail-alert] 失败(不反噬 cron 退出码):${e?.message ?? e}\n`);
  }
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main(process.argv).then((c) => process.exit(c));
}
