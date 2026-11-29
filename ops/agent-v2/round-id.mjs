// round-id.mjs — 轮号锁内生成单源(票 #601)。
//
// 为什么独立成文件:cron 两条脚本(deploy/ops-cron-v2*.sh)旧形在**拿锁之前**就用
// `date -u` 算好轮号,而锁只挡「同时跑」不挡「先后」——手触轮落在定时那一分钟里、又在
// 等锁窗口内跑完后,cron 拿到锁用同号起引擎=重放手触结果(#601 票面)。修法=轮号挪到
// 拿到 flock 之后、起引擎之前生成(薄壳 lock-proxy.mjs 的 held 分支调本模块),生成时
// 只读查一次占用,被占等下一分钟重试,3 次仍被占 exit 17(ENVELOPE.md 码表 #601 行)。
// 薄壳依赖闭集(#583):本模块只许 import db-path.mjs 与 node: 内置,不背引擎面。
//
// 轮号形状律(P2-5,run-health.mjs:33 / run-discover.mjs:75 校验同式):`YYYY-MM-DD-HHMM-<type>`,
// UTC 分钟戳(容器本地=UTC,`date -u` 同钟;报告件名换算律不变)。本模块不改形状,只改
// 「什么时候生成」。
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { ROOT } from "./db-path.mjs"; // 仓根(与 db-path.resolveDbPath 缺省链同源;薄壳闭集内)

// 轮型闭集:cron 两条脚本只起健康/发现两轮(abort-round.mjs:45 同闭集判例;add/evolve
// 轮不走 cron 面不开放模板)。
export const ROUND_ID_TYPES = ["health", "discover"];

const p2 = (n) => String(n).padStart(2, "0");

// UTC 分钟戳轮号(date -u +%Y-%m-%d-%H%M 同钟同形;getUTC* 防 host 时区漂移)。
export function formatRoundId(type, date = new Date()) {
  return `${date.getUTCFullYear()}-${p2(date.getUTCMonth() + 1)}-${p2(date.getUTCDate())}-${p2(date.getUTCHours())}${p2(date.getUTCMinutes())}-${type}`;
}

// ops 树根(旧 pipeline.mjs opsRootOf / round-ctx.opsRootOf 同链;薄壳闭集不 import
// 引擎面,最小副本——改推导须三处同步核)。
export const opsRootOf = (env = process.env) => path.join(env.DOCS_ROOT ?? path.join(ROOT, "docs"), "ops");

// 轮号占用查(只读;桥 backend/ipdb/_ops_rounds.py:_round_id_taken 同款两眼):
// ①盘上镜像件 rounds/<轮号>/state.json 在;②新引擎库 tasks.record 含 `"roundId":"<id>"`
// 子串(live 或终态——先后复用两种情形,#601 票面)。查不了的形态(库缺/打不开/表缺)
// = 当未占,不猜——引擎侧同号 prior 任务复用仍是最后兜底。轮号字符集=数字/横杠/字母,
// LIKE 通配符不出现(桥注释同律)。
export function roundIdTaken(roundId, { dbPath, opsRoot } = {}) {
  const root = opsRoot ?? opsRootOf();
  if (fs.existsSync(path.join(root, "rounds", roundId, "state.json"))) return true;
  if (!dbPath || !fs.existsSync(dbPath)) return false; // 库缺席:首个引擎还没建库,无从查起
  let db;
  try {
    db = new DatabaseSync(`${pathToFileURL(dbPath).href}?mode=ro`); // 只读打开不与写方抢锁(db-lock.liveTasksReport 同判例,node 22.23 实测)
  } catch {
    return false; // 打不开(被写方锁死等):不猜
  }
  try {
    return db.prepare("SELECT 1 FROM tasks WHERE record LIKE ? LIMIT 1").get(`%"roundId":"${roundId}"%`) !== undefined;
  } catch {
    return false; // 表缺席等 schema 面:不猜
  } finally {
    try { db.close(); } catch { /* 已关 */ }
  }
}

// 等到下一 UTC 分钟边界(waitNextMinute 注入缝:单测罐装零等待)。
function waitNextMinute() {
  return new Promise((resolve) => setTimeout(resolve, 60_000 - (Date.now() % 60_000)));
}

// 撞号重试(#601 裁决 2):从当前时刻起至多 maxAttempts=3 次生成,被占等下一分钟再生成
// (分钟边界重试后轮号必变,轮号=UTC 分钟戳);3 次全占返回 null(薄壳换 exit 17 弃跑,
// cron 日志留痕下窗自愈)。now/taken/wait 均注入缝:单测冻结时钟、罐装占用与零等待。
//   返回 "<轮号>" | null
export async function nextFreeRoundId({ type, dbPath, opsRoot, now = Date.now, taken = roundIdTaken, wait = waitNextMinute, maxAttempts = 3 }) {
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const roundId = formatRoundId(type, new Date(now()));
    if (!taken(roundId, { dbPath, opsRoot })) return roundId;
    if (attempt < maxAttempts) await wait(); // 末次不再等:要么换号成功要么弃跑
  }
  return null;
}
