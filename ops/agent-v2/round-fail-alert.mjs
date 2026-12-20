// round-fail-alert.mjs — #1578:cron 车道运营轮失败的告警出口(台账 + apprise CLI 外发)。
//
// Why:backend 车道的 round_failed 挂点(_ops_rounds.py 收口失败路径)对 cron 直跑
// 车道(deploy/ops-cron-v2.sh → run-health.mjs)不存在,生产失败轮只剩 cron 日志一行
// + rounds/<id>/state.json 的 status 字段(#744 探索 33 C1:7 天 4 轮 failed 零告警、
// ledger.md 0 行 round_failed)。本模块在轮包装层(非 cron 脚本尾部裸 shell)实现:
// 落点理由——npm test 只覆盖 ops/ 的 node 面,deploy/ 的 bash 无测试载具;核心逻辑
// (发现失败轮/去重/台账/外发)全部在本模块,shell 尾部只留一行接线。
//
// 复用现有零件,不新造通道:
// - apprise CLI 外发姿势照 finding-exit.mjs webhookExit 同款(同 IP_RADAR_ALERT_URLS、
//   同 15s 超时、同三态分类思路);
// - 台账行走 lib.sh ledger_append 同表形(| 日期 | 轮次 | model | 用量 | 备注 |),
//   备注 = `pipeline-failed:<roundId> error_code=<code>`——backend _ops_read.py 的
//   round_failed 行类解析按此词面回收(kind=round_failed),与 appendFailureLedger
//   (steps.mjs)同形,每日摘要「昨日轮次」数得到失败轮;
// - 去重按 roundId:台账里已有 `pipeline-failed:<roundId>` 行 = 已记已发过,不重发
//   (与 appendFailureLedger 的 tag 幂等防 resume 双记同律)。
//
// fail-open:本模块任何故障都不反噬 cron 退出码——外发/台账失败只 stderr 注记,
// 恒 exit 0(模块头纪律:通知面故障不得反噬轮次,backend 车道 round_failed 同律)。
import fs from "node:fs";
import path from "node:path";
import { execFile as execFileCb } from "node:child_process";
import { promisify } from "node:util";

const execFileP = promisify(execFileCb);
const APPRISE_TIMEOUT_MS = 15_000; // finding-exit.mjs webhookExit 同值(CLI 面防挂轮)

// 轮号形状律 = backend _ops_read._ROUND_ID_RE 同形(\d{4}-\d{2}-\d{2}-\d{4}-<型>[重放后缀]);
// 本出口只认 health(cron 车道 --round-id-template health,ops-cron-v2.sh 薄壳),不猜其它型。
const HEALTH_ROUND_ID_RE = /^\d{4}-\d{2}-\d{2}-\d{4}-health(?:-r\d{1,3})?$/;
const STATE_FILE = "state.json";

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

// 去重:台账里已有本轮失败行 = 已记已发,不重发(宁少算,不把同一失败算两遍)。
export function ledgerHasFailureRow(ledgerText, roundId) {
  return (ledgerText ?? "").includes(`pipeline-failed:${roundId}`);
}

// 台账补行(ledger_append 同表形;用量列 = —,失败轮无模型用量可报)。
// 写入用 O_APPEND 单次 append(整行 ≤ PIPE_BUF,POSIX 追加原子);沿用 lib.sh 的
// "$LEDGER_FILE.lock" 锁文件路径惯例但不在 node 侧 flock——node 无内建 flock,
// 单次 append 原子性已够,且 cron 车道同窗只有本进程写失败行。
export function appendFailureLedgerRow(ledgerFile, roundId, code, now = new Date()) {
  const date = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-${String(now.getDate()).padStart(2, "0")}`; // 本地日期=台账行日期源(lib.sh ledger_append 判例)
  const row = `| ${date} | health | cron-fail-alert | — | ${cell(`pipeline-failed:${roundId} error_code=${code}`)} |\n`;
  fs.mkdirSync(path.dirname(ledgerFile), { recursive: true });
  fs.appendFileSync(ledgerFile, row);
}

// 告警文案(镜像 backend _ops_notify.round_failed 的措辞基线:轮号 + 错误码 +
// 「去运营页→过去轮次 看」),正文另带退出码与日志尾行(票面要求)。
export function buildAlertDraft({ roundId, exitCode, code, stage = null, logTail = "" }) {
  const title = `ipradar: health 轮失败(code=${code})(roundId=${roundId})`;
  const tail = cell(String(logTail ?? "").trim().split("\n").slice(-5).join(" ⏎ ").slice(0, 500));
  const body = [
    "【发生了什么】",
    `cron 车道运营健康轮 ${roundId} 收口失败:退出码 ${exitCode}(信封语义见 ENVELOPE.md),error_code=${code}${stage ? `,stage=${stage}` : ""}。`,
    tail ? `日志尾行:${tail}` : "日志尾行:无(未传入)。",
    "",
    "【怎么办】",
    "去运营页→过去轮次 看;详情见宿主 /var/log/ipradar-ops-cron.log 尾部与 ops/rounds/" + roundId + "/ 工件。",
    "",
    "【证据指针】",
    `- 台账已补 round_failed 行(ops/ledger.md,备注 pipeline-failed:${roundId})`,
    "- 本告警按轮号去重:同一轮不重发;恢复通知由后端 sweep_round_recovery(#1562)在下一轮 done 时接手",
  ].join("\n");
  return { title, body };
}

// apprise CLI 外发(finding-exit.mjs webhookExit 同款姿势,永不抛)。urls 空=跳过。
export async function sendWebhook({ title, body, urls, exec = execFileP }) {
  if (!urls.length)
    return { status: "skip", reason: "IP_RADAR_ALERT_URLS 未配置(降级跳过;_alerts 同静音律)" };
  try {
    await exec("apprise", ["--title", title, "--body", body, ...urls],
      { timeout: APPRISE_TIMEOUT_MS, maxBuffer: 1024 * 1024 });
    return { status: "posted", urls_n: urls.length };
  } catch (e) {
    const timedOut = e?.killed === true || e?.signal === "SIGTERM" || e?.code === "ETIMEDOUT";
    const rc = e?.code === "ENOENT" ? 127 : (typeof e?.code === "number" ? e.code : (timedOut ? 124 : 1));
    const code = rc === 127 ? "channel_missing" : (timedOut ? "transient" : "webhook_failed");
    return { status: "failed", code, reason: `apprise 通道失败(rc=${rc})` };
  }
}

// 编排入口(CLI 与测试共用)。恒不抛;返回记录供 stderr 注记与测试断言。
export async function runRoundFailAlert({ exitCode, logTail = "", env = process.env,
  roundsDir, ledgerFile, exec = execFileP, now = new Date() } = {}) {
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
  const ledger = ledgerFile ?? env.LEDGER_FILE ?? path.join(opsRoot, "ledger.md");
  let ledgerText = "";
  try { ledgerText = fs.readFileSync(ledger, "utf8"); } catch { /* 无台账文件=首轮 */ }
  if (ledgerHasFailureRow(ledgerText, roundId)) {
    record.reason = `dedupe(台账已有 pipeline-failed:${roundId},不重发)`;
    record.ledger_written = true;   // 台账行已在(本轮曾记过),只跳过外发
    return record;
  }
  const code = typeof state.error_code === "string" && state.error_code
    ? state.error_code : `exit_${exitCode}`;   // state.json 有结构化码用之,否则回退信封退出码
  try { appendFailureLedgerRow(ledger, roundId, code, now); record.ledger_written = true; }
  catch (e) { record.reason = `ledger 写败:${e?.message ?? e}`; }   // 台账败不拦外发(两路独立 fail-open)
  const urls = String(env.IP_RADAR_ALERT_URLS ?? "").split(/,\s*|\s+/).filter(Boolean);
  const draft = buildAlertDraft({ roundId, exitCode, code, stage: state.stage ?? null, logTail });
  record.webhook = await sendWebhook({ title: draft.title, body: draft.body, urls, exec });
  record.triggered = record.webhook.status === "posted";
  if (!record.triggered && !record.reason)
    record.reason = `webhook_status=${record.webhook.status}`;
  return record;
}

// CLI 入口:node round-fail-alert.mjs <退出码> [日志尾行]。恒 exit 0(fail-open)。
export async function main(argv) {
  const usage = "用法:node round-fail-alert.mjs <退出码> [日志尾行]";
  const rc = Number(argv[2]);
  if (argv.length < 3 || !Number.isInteger(rc)) {
    process.stderr.write(`${usage}\n`);
    return 2;   // 用法错不 fail-open(调用方接错了要看得见)
  }
  try {
    const record = await runRoundFailAlert({ exitCode: rc, logTail: argv[3] ?? "" });
    process.stderr.write(`[round-fail-alert] ${JSON.stringify(record)}\n`);
  } catch (e) {
    process.stderr.write(`[round-fail-alert] 失败(不反噬 cron 退出码):${e?.message ?? e}\n`);
  }
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main(process.argv).then((c) => process.exit(c));
}
