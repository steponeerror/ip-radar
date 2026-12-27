#!/usr/bin/env node
import "./silence-experimental-sqlite.mjs"; // #1346:只为之后 spawn 的子进程铺 NODE_OPTIONS 旗标;本进程静态图里的提醒压不住,见 silence-experimental-sqlite 头注(评审 P1-2 如实措辞)
// refreeze.mjs — 脱离加源轮的重冻入口(#1075 步骤 5)。add-lift.mjs 的 runLift 第 4、4b 步
// 与第 5 步的 rrsi 两钉已经抽成导出的 refreezeBench(逐字节搬入未重构);本 CLI 供「不走加源轮
// 的重冻」场景:撤源、改免考规则、加源后 master 又动了要重劈(gen-split.mjs 头注列的九次重冻里
// 那几笔手改的历史面)。它只做三件事:调 refreezeBench、跑 ops 门(lib-sh + npm test)、
// 结尾打印「人要确认的钉数」(collectPinLocations 现算,不写死行号)。不 commit、不 push、
// 不开 PR——runLift 第 6、8 步的提交和开 PR 留在 lift 里。
//
// 用法:node ops/agent-v2/refreeze.mjs --sandbox <dir> [--python <解释器>] [--tag <日期>] [--heldout N]
// 退出码:0=重冻+门全绿;1=重冻或门红;2=用法错。
// 进度走 stderr,stdout 末行=单行 JSON 信封(ENVELOPE.md 律,同 add-lift.mjs)。
import fs from "node:fs";
import path from "node:path";
import { execFile as execFileCb } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { refreezeBench, collectPinLocations, ROOT } from "./add-lift.mjs";
import { heldoutSeatsFor } from "./bench/add-domain/gen-universe.mjs"; // 席位形状律单源(缺省席位;re-export 供测试同一入口取)
import { resolveAddPython } from "./run-add.mjs";

export { heldoutSeatsFor, collectPinLocations, refreezeBench };

const execFileP = promisify(execFileCb);
const tailOf = (s, n = 30) => String(s ?? "").trimEnd().split("\n").slice(-n).join("\n");

function usage() {
  process.stderr.write(`用法:node ops/agent-v2/refreeze.mjs --sandbox <dir> [--python <解释器>] [--tag <日期>] [--heldout N]\n`);
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === "--sandbox") out.sandbox = next();
    else if (a === "--python") out.python = next();
    else if (a === "--tag") out.tag = next();
    else if (a === "--heldout") out.heldout = Number(next());
    else { usage(); process.exit(2); }
  }
  if (!out.sandbox) { usage(); process.exit(2); }
  if (out.heldout !== undefined && (!Number.isInteger(out.heldout) || out.heldout < 0)) {
    process.stderr.write(`--heldout 须为非负整数\n`);
    process.exit(2);
  }
  return out;
}

// 加源才有的两处 roster 钉(发现冒烟计数、metadata 快照行)不在本入口改:加源后的同步在 lift 第 3 步已跑过;
// 撤源会减员,冒烟计数由人跑一次 scripts/check_source_counts.py --fix,快照多出的行手改(裁决 Q24)。下面只说明本次没碰。
const UNTOUCHED_PINS = [
  "backend/tests/sources/test_b_family_url_filename_guard.py(发现冒烟计数钉)",
  "backend/tests/core/test_metadata_derivation.py(metadata 快照行)",
];

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const sandbox = path.resolve(args.sandbox);
  if (!fs.existsSync(path.join(sandbox, "backend"))) {
    process.stderr.write(`FATAL ${sandbox} 下没有 backend/(沙箱必须是检出仓根)\n`);
    process.exit(2);
  }
  const python = args.python ?? resolveAddPython();
  const tag = args.tag ?? new Date().toISOString().slice(0, 10);
  const log = (m) => process.stderr.write(`[refreeze] ${m}\n`);
  log(`sandbox=${sandbox} python=${python} tag=${tag}${args.heldout !== undefined ? ` heldout=${args.heldout}` : ""}`);
  const r = await refreezeBench({ sandbox, python, log, exec: execFileP, tag, heldout: args.heldout ?? null });
  log(`重冻完成:universe ${r.uniBefore.total}→${r.uniAfter.total},split ${r.splitBefore.total}→${r.splitAfter.total},roster ${r.rosterTotalAfter},席位 ${r.seats}`);
  // ops 门(#559 票 C:lib.sh 唯一机检面=lib-sh.test.mjs;npm test 自 ops/ 包根跑)
  for (const g of [
    { name: "lib-sh", cmd: ["node", "--test", path.join(ROOT, "ops", "pipeline-core", "tests", "lib-sh.test.mjs")], cwd: sandbox },
    { name: "agent-v2 node --test", cmd: ["npm", "test"], cwd: path.join(sandbox, "ops") },
  ]) {
    log(`门:${g.name} …`);
    try {
      await execFileP(g.cmd[0], g.cmd.slice(1), { cwd: g.cwd, timeout: 15 * 60_000, maxBuffer: 64 * 1024 * 1024 });
    } catch (e) {
      process.stderr.write(`[refreeze] 门:${g.name} 红(尾 30 行):\n${tailOf(`${e.stdout ?? ""}\n${e.stderr ?? ""}\n${e.message}`)}\n`);
      process.exit(1);
    }
    log(`门:${g.name} 绿`);
  }
  log("人要确认的钉数(现算,不写死行号):");
  for (const p of collectPinLocations(sandbox)) {
    const v = typeof p.value === "object" ? JSON.stringify(p.value) : String(p.value);
    process.stdout.write(`[refreeze] ${p.file}:${p.line}  ${p.what}  ${v}\n`);
  }
  for (const u of UNTOUCHED_PINS) log(`本次未改;增删源后请跑 scripts/check_source_counts.py --fix(快照多出的行手改):${u}`);
  process.stdout.write(JSON.stringify({ ok: true, sandbox, universe: { before: r.uniBefore.total, after: r.uniAfter.total }, split: { before: r.splitBefore.total, after: r.splitAfter.total }, rosterTotal: r.rosterTotalAfter, seats: r.seats }) + "\n");
}

// CLI 守卫(同 add-lift.mjs:554 形):被 import 时不跑主链
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    process.stderr.write(`[refreeze] 红:${e.message}\n`);
    process.exit(1);
  });
}
