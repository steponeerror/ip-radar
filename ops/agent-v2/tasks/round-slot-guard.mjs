// tasks/round-slot-guard.mjs — 同调度窗重复轮准入守卫(工单 #1633)。
//
// Why:30 天台账实测同窗重复触发约 5 个多余整轮(#1633 票面;手动/补偿触发与 cron 窗叠在
// 同一调度窗:11-22 0223+0300、12-02 1046+1100、12-08 discover 0500+0741、12-18 0304+0337 等)。
// 既有两道闸都拦不住跨触发源重复:db-lock 只挡「同时跑」不挡「先后」(#583),.v2-claim.json
// 只核同 roundId 的属主(#415),轮号占用查(round-id.roundIdTaken)只拦同号不拦同窗。本守卫
// 在两入口(run-health-cli/run-discover-cli)准入段、月帽准入(admitRound)之前加第三道:同一
// **调度窗** + 同轮型(slot)已有**整轮完成**的轮(prior 终态镜像 state.json status=done 且
// stages 含 CLOSE)→ 拒跑留痕(code=slot_taken,exit 1 信封走 cron 日志/stdout),不烧第二个
// 整轮的模型调用。
//
// 窗粒度(2026-12-21 评审 P0-1 返工;原版槽=「UTC 日+轮型」会把合法 cron 轮拦掉):健康轮
// cron 每 UTC 日合法跑三窗(03:30/11:30/19:30 UTC,deploy/ops-cron-v2.sh 头注 30 4-23/8
// 本地时),按日判槽会把每天后两窗全拒。槽改按「轮的调度窗」切:健康轮 = cron 间隔 8 小时
// → 窗 = floor(UTC 小时/8) 的三桶,三窗 03:30/11:30/19:30 UTC(CET/CEST 两版作息同构)
// 各落一桶,永不互撞;发现轮日轮 = 24 小时窗(整天一窗)。同窗重复(票面五案例)照拦,
// 跨窗放行(04:30 窗 done → 12:45 起轮不受影响)。
//
// 判据只认「整轮 done」且「相位名含 CLOSE」(stages 兼容两种镜像形状:健康轮=记录对象数组、
// discover=字符串数组,stageNames 归一;复审 r2 P0):
//  - 在飞/中止残件不拦(2026-12-20 CI 实测订正,原版拦在飞):取消链的续跑面 = 下一具引擎
//    开库时把 aborted 任务补跑 abort 相位(#558/#415;中止标记在库不在盘)——在飞/中止残件
//    若拦,取消轮镜像永不能终态化(test_ops_rounds 取消组红);真·同时起轮本就由 db-lock 拒
//    (exit 16)。
//  - --to-phase 停笔轮不拦(评审 P2):stopOutcome 也写 status=done,但 stages 止于停笔相位、
//    无 CLOSE——一次手工局部重跑不得吃掉同窗的 cron 整轮,故槽判定只认 stages 含 CLOSE 的
//    整轮镜像;镜像缺 stages 或无 CLOSE=证据不足,按未占放行(宁少拦)。
//
// 补偿路径保留(票面验收明律):
//  - prior 终态 failed/aborted → 不拦(失败补跑/中止收尾是刚需);
//  - --force 显式补跑 → 不拦(手动显式补跑裁决权在人);
//  - 同 roundId 重入 → 不拦(幂等键=checkpoint 续跑/终态重放,#601 判例,守卫跳过自家)。
// 不加全局锁:不同窗/不同轮型零影响(票面「不同时间段不受影响」),db-lock 语义不动。
//
// 留痕:skip 时调用方 stderr 一行 [slot-skip](cron 日志面)+ refused 信封 error.code=
// slot_taken(stdout 末行,ENVELOPE 冻结面)——skip 原因可回算,台账不添新通道。
//
// 读不了 = 按未占放行 + stderr 一行(「查不了要留痕,不猜」=round-id.roundIdTaken 返工
// S2 判例;宁放行一次多余轮,不因读败停摆生产轮)。
import fs from "node:fs";
import path from "node:path";
import { readJsonLenient } from "../../pipeline-core/artifact-write.mjs"; // #1341:坏 JSON 打一行再回 null(读败≠无证据)

// 轮号 → 槽 {date, type, window}(UTC 日 + 轮型 + 调度窗;形状律 = run-health-cli/
// run-discover-cli 准入段同一正则的子集摘取,不重写形状校验)。窗切法:health=8 小时
// UTC 桶(floor(时/8)∈0..2,三 cron 窗各落一桶);discover=日轮 24 小时窗("day")。
// 解析不出(调用方已校验形状,防御面)→ null。
export function slotOf(roundId) {
  const m = /^(\d{4}-\d{2}-\d{2})-(\d{2})(\d{2})-(health|discover)(?:-r\d+)?$/.exec(roundId ?? "");
  if (!m) return null;
  const window = m[4] === "discover" ? "day" : String(Math.floor(Number(m[2]) / 8));
  return { date: m[1], type: m[4], window };
}

// 相位名归一化(2026-12-21 复审 r2 P0 订正:原版 includes("CLOSE") 只认字符串数组,对
// 生产健康轮镜像恒假=死代码,票面四个健康轮案例一个都拦不住):健康轮镜像 stages=记录
// 对象数组(health-round.mjs CLOSE/停笔写镜像传 ctx.state.stages,元素 {name,status,…}),
// discover 镜像=字符串数组(discover-round.mjs 写 staged.map(s=>s.name))。空/非数组=[]。
function stageNames(stages) {
  if (!Array.isArray(stages)) return [];
  return stages.map((s) => (typeof s === "string" ? s : s?.name)).filter((n) => typeof n === "string");
}

// 整轮完成判定(prior 镜像 status=done 且相位名归一后含 CLOSE,兼容记录形/字符串形;
// --to-phase 停笔轮 done 而无 CLOSE,不算占槽——评审 P2)。读败/缺证据=false(按未占放行,宁少拦)。
function wholeRoundDone(stateFile) {
  const st = readJsonLenient(stateFile);
  return st?.status === "done" && stageNames(st.stages).includes("CLOSE");
}

// 槽占用判定(纯读盘,零写零网络;两入口准入段同参消费)。
// 返回 {skip:boolean, reason?:string, prior?:string};force=true 直接放行(返回带 forced)。
export function slotTaken({ roundId, opsRoot, force = false, stderr = process.stderr }) {
  if (force) return { skip: false, forced: true };
  const slot = slotOf(roundId);
  if (!slot) return { skip: false }; // 形状非法是调用方准入段的事(bad_round),这里不越权
  let dirs;
  try {
    dirs = fs.readdirSync(path.join(opsRoot, "rounds"));
  } catch (e) {
    if (e.code !== "ENOENT") stderr.write(`[slot-guard] rounds 目录读不了(${e.code ?? e.message}),按未占放行\n`);
    return { skip: false }; // 无轮目录=首轮;读不了=留痕不猜(#601 返工 S2 同律)
  }
  const priors = dirs
    .filter((d) => {
      const s = slotOf(d);
      return d !== roundId && s?.date === slot.date && s?.type === slot.type && s?.window === slot.window;
    })
    .sort(); // 最早先判定(确定性:同窗多 prior 时 reason 指最早一个)
  for (const id of priors) {
    if (wholeRoundDone(path.join(opsRoot, "rounds", id, "state.json")))
      return { skip: true, prior: id, reason: `slot_taken:${id} 已整轮完成(同调度窗 ${slot.date} ${slot.type} 窗${slot.window};state.json done+CLOSE,#1633;补偿补跑用 --force)` };
    // failed/aborted=失败补跑刚需;在飞/中止残件=取消链续跑面(#558/#415);停笔 done 无 CLOSE
    // =局部重跑面——都不拦(头注订正注;真同时起轮由 db-lock 拒)。
  }
  return { skip: false };
}
