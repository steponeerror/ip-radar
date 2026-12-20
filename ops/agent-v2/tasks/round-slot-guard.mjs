// tasks/round-slot-guard.mjs — 同槽重复轮准入守卫(工单 #1633)。
//
// Why:30 天台账实测同槽重复触发约 5 个多余整轮(#1633 票面;手动/补偿触发与 cron 槽叠在
// 同一天:11-22 0223+0300、12-02 1046+1100、12-08 discover 0500+0741 等)。既有两道闸都
// 拦不住跨触发源重复:db-lock 只挡「同时跑」不挡「先后」(#583),.v2-claim.json 只核同
// roundId 的属主(#415),轮号占用查(round-id.roundIdTaken)只拦同号不拦同槽。本守卫在
// 两入口(run-health-cli/run-discover-cli)准入段、月帽准入(admitRound)之前加第三道:
// 同一 UTC 日 + 同轮型(slot)已有「进行中或已完成」的轮 → 拒跑留痕(code=slot_taken,
// exit 1 信封走 cron 日志/stdout),不烧第二个整轮的模型调用。
//
// 补偿路径保留(票面验收明律):
//  - prior 终态=failed/aborted → 不拦(失败补跑是运维刚需,零改动放行);
//  - --force 显式补跑 → 不拦(手动显式补跑裁决权在人);
//  - 同 roundId 重入 → 不拦(幂等键=checkpoint 续跑/终态重放,#601 判例,守卫跳过自家)。
// 不加全局锁:不同 UTC 日 / 不同轮型零影响(票面「不同时间段不受影响」),db-lock 语义不动。
//
// 留痕:skip 时调用方 stderr 一行 [slot-skip](cron 日志面)+ refused 信封 error.code=
// slot_taken(stdout 末行,ENVELOPE 冻结面)——skip 原因可回算,台账不添新通道。
//
// 证据判据(轮已结束 vs 在飞,与 round-state.mjs 镜像律同源):
//  - 终态镜像 rounds/<id>/state.json status ∈ {done, failed, aborted}(#415 状态词流,
//    aborted 同属「轮已结束」=不入在飞扫描);
//  - 进行中 = 目录在场且非终态(骨架 state.json stages 空 / running / claim 件在)。
// 读不了 = 按未占放行 + stderr 一行(「查不了要留痕,不猜」=round-id.roundIdTaken 返工
// S2 判例;宁放行一次多余轮,不因读败停摆生产轮)。
import fs from "node:fs";
import path from "node:path";
import { readJsonLenient } from "../../pipeline-core/artifact-write.mjs"; // #1341:坏 JSON 打一行再回 null(读败≠无证据)

// 终态闭集(state.json 镜像 status 流;#415 头注「done/failed/aborted 同属轮已结束」)。
const TERMINAL = new Set(["done", "failed", "aborted"]);

// 轮号 → 槽 {date, type}(UTC 日 + 轮型;形状律 = run-health-cli/run-discover-cli 准入段
// 同一正则的子集摘取,不重写形状校验)。解析不出(调用方已校验形状,防御面)→ null。
export function slotOf(roundId) {
  const m = /^(\d{4}-\d{2}-\d{2})-\d{4}-(health|discover)(?:-r\d+)?$/.exec(roundId ?? "");
  return m ? { date: m[1], type: m[2] } : null;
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
    .filter((d) => d !== roundId && slotOf(d)?.date === slot.date && slotOf(d)?.type === slot.type)
    .sort(); // 最早先判定(确定性:同槽多 prior 时 reason 指最早一个)
  for (const id of priors) {
    const dir = path.join(opsRoot, "rounds", id);
    const claimInFlight = fs.existsSync(path.join(dir, ".v2-claim.json"));
    const state = readJsonLenient(path.join(dir, "state.json"));
    const status = typeof state?.status === "string" ? state.status : null;
    if (TERMINAL.has(status)) {
      if (status === "done")
        return { skip: true, prior: id, reason: `slot_taken:${id} 已完成(同 UTC 日同型 ${slot.date} ${slot.type};state.json status=done,#1633)` };
      continue; // failed/aborted=补偿补跑是刚需,放行(#1633 票面;再往后看有无 done prior)
    }
    // 非终态(骨架/running/claim 在)或无镜像件但目录在 = 在飞证据(宁少算:目录残件也拦,
    // 补跑走 --force;误拦一次的代价 < 双跑一个整轮)
    return { skip: true, prior: id, reason: `slot_taken:${id} 进行中(同 UTC 日同型 ${slot.date} ${slot.type};${claimInFlight ? ".v2-claim.json 在场" : "无终态镜像"},#1633)` };
  }
  return { skip: false };
}
