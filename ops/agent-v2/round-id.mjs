// round-id.mjs — 轮号锁内生成单源(票 #601)。
//
// 为什么独立成文件:cron 两条脚本(deploy/ops-cron-v2*.sh)旧形在**拿锁之前**就用
// `date -u` 算好轮号,而锁只挡「同时跑」不挡「先后」——手触轮落在定时那一分钟里、又在
// 等锁窗口内跑完后,cron 拿到锁用同号起引擎=重放手触结果(#601 票面)。修法=轮号挪到
// 拿到 flock 之后、起引擎之前生成(薄壳 lock-proxy.mjs 的 held 分支调本模块),生成时
// 只读查一次占用,被占等下一分钟重试,3 次仍被占 exit 18(ENVELOPE.md 码表 #601 行;
// 首版 17 撞 abort-round.mjs 的 round_not_found,返工 M2 改 18)。
// 薄壳依赖闭集(#583):本模块只许 import db-path.mjs 与 node: 内置,不背引擎面。
//
// 轮号形状律(P2-5;run-health-cli.mjs runHealthRound / run-discover-cli.mjs runDiscoverRound 准入段校验同式;#1370:代码迁 cli 后旧文件行号引用作废,改指函数):`YYYY-MM-DD-HHMM-<type>`,
// UTC 分钟戳(容器本地=UTC,`date -u` 同钟;报告件名换算律不变)。本模块不改形状,只改
// 「什么时候生成」。
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { ROOT } from "./db-path.mjs"; // 仓根(与 db-path.resolveDbPath 缺省链同源;薄壳闭集内)

// 轮型闭集:cron 两条脚本只起健康/发现两轮(abort-round.mjs abortRound 的形状正则同闭集判例;#1370:旧行号引用作废改函数名;add/evolve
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
// = 当未占,不猜——引擎侧同号 prior 任务复用仍是最后兜底;但按哲学②(无证据≠清白),
// 查不了要留一行 stderr(#601 返工 S2:cron 日志可见「其实没查」,不再静默)。轮号字符集=
// 数字/横杠/字母,LIKE 通配符不出现(桥注释同律)。
export function roundIdTaken(roundId, { dbPath, opsRoot } = {}) {
  const root = opsRoot ?? opsRootOf();
  try {
    if (fs.statSync(path.join(root, "rounds", roundId, "state.json")).isFile()) return true;
  } catch (e) {
    if (e.code !== "ENOENT") process.stderr.write(`[round-id] 盘眼查不了(${e.code ?? e.message}),按未占\n`); // 返工 S2:留痕不猜(ENOENT=正常无件,不噪)
  }
  if (!dbPath || !fs.existsSync(dbPath)) return false; // 库缺席:首个引擎还没建库,无从查起(正常形,不留痕)
  let db;
  try {
    db = new DatabaseSync(`${pathToFileURL(dbPath).href}?mode=ro`); // 只读打开不与写方抢锁(db-lock.liveTasksReport 同判例,node 22.23 实测)
  } catch (e) {
    process.stderr.write(`[round-id] 库眼查不了(${e.message}),按未占\n`); // 返工 S2:打不开(被写方锁死等):留痕不猜
    return false;
  }
  try {
    return db.prepare("SELECT 1 FROM tasks WHERE record LIKE ? LIMIT 1").get(`%"roundId":"${roundId}"%`) !== undefined;
  } catch (e) {
    process.stderr.write(`[round-id] 库眼查不了(${e.message}),按未占\n`); // 返工 S2:表缺席等 schema 面:留痕不猜
    return false;
  } finally {
    try { db.close(); } catch { /* 已关 */ }
  }
}

// 等到下一 UTC 分钟边界(waitNextMinute 注入缝:单测罐装零等待;now 缝供护栏单测)。
// +50ms 护栏(返工 S1):整点时 60_000 - 0 = 0ms,setTimeout 截断还可能早 ~1ms 触发
// → 重试落回同一分钟、同号再「被占」白耗一次尝试;桥同款函数带护栏
// (backend/ipdb/_ops_rounds.py:145 `+ 0.05`),JS 这份首版漏了,补齐对齐。
export function waitNextMinute(now = Date.now) {
  return new Promise((resolve) => setTimeout(resolve, 60_000 - (now() % 60_000) + 50));
}

// 测试缝(#787):真进程子测④的「被占等下一分钟」真钟等待最长近 60s,与前置 sleep、
// 3s 持锁人、节点链启动、1.5s 慢桩叠加后最坏顶穿测试 60s 组杀帽(CI 首跑抖红,工单
// #787)。env OPS_V2_ROUND_ID_CLOCK_FILE 指向 JSON {"ms":<假钟毫秒>} 文件(仅测试进程
// 会设)时,now/wait 整套换假钟:now() 每次读该文件;wait() 把假钟直接拨到下一分钟
// 边界(+50ms 护栏,waitNextMinute 同式)后即返——「被占→等边界→边界后候选必换号」
// 的语义原样,真钟零等待。文件读不了=让异常裸抛(fail loud,单源在 nextFreeRoundId
// 的调用链上自然变 exit 3,不静默按真钟猜)。env 未设 = 生产路径零变化(缺省参不动)。
// 缝只落本文件:锁内轮号生成单源(#601 头注),薄壳经 clockSeamFromEnv 取用。
export function clockSeamFromEnv(env = process.env) {
  const file = env.OPS_V2_ROUND_ID_CLOCK_FILE;
  if (!file) return null;
  const readMs = () => JSON.parse(fs.readFileSync(file, "utf8")).ms;
  return {
    now: readMs,
    wait: async () => {
      const ms = readMs();
      fs.writeFileSync(file, JSON.stringify({ ms: ms - (ms % 60_000) + 60_000 + 50 })); // 拨到下一分钟边界(+50 护栏,waitNextMinute 同式)
    },
  };
}

// 撞号重试(#601 裁决 2):从当前时刻起至多 maxAttempts=3 次生成,被占等下一分钟再生成
// (分钟边界重试后轮号必变,轮号=UTC 分钟戳);3 次全占返回 null(薄壳换 exit 18 弃跑,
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
