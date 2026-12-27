// error-codes.test.mjs — 轮次信封失败面 error.code 闭集单源钉(#772:S-8 票 A 残留
// 补钉;原 spawn-contract「ERROR_CODES 导出」探针随 v1 agent.mjs 退役,全仓测试此前
// 零处消费本词表)。两面:①17 词闭集逐字 deepEqual 金表(增删/改词即红——词表=
// 消费方 includes 判定的合法域,#199→#579 十六词沿革见 error-codes.mjs 头注);
// ②消费接线:v2 两任务真 import 且 includes 闭集判定(闭集外折叠缺省码 infra/
// model_face)——接线断 = 未知码直出信封,闭集单源形同虚设。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const HERE = import.meta.dirname;
const { ERROR_CODES } = await import(path.join(HERE, "../error-codes.mjs"));

test("ERROR_CODES:17 词闭集逐字(增删/改词即红;无重复;词形 snake_case)", () => {
  assert.deepEqual(ERROR_CODES, ["bad_round", "model_face", "empty_text", "foreign_tool", "closure_check",
    "ledger_failed", "verify_failed", "sandbox_violation", "infra",
    "budget_exceeded", "wall_clock_exceeded", "budget_monthly", "repeat_storm", "channel_open",
    "account_rate_limited", "db_locked", "slot_taken"]);
  assert.equal(new Set(ERROR_CODES).size, ERROR_CODES.length, "闭集无重复词");
  assert.ok(ERROR_CODES.every((w) => /^[a-z][a-z_]*$/.test(w)), "词形 = snake_case");
});

test("ERROR_CODES 消费接线:v2 两任务真 import 且 includes 闭集判定", () => {
  for (const f of ["tasks/health-round.mjs", "tasks/model-round.mjs"]) {
    const src = fs.readFileSync(path.join(HERE, "..", "..", "agent-v2", f), "utf8");
    assert.match(src, /import \{ ERROR_CODES \} from "\.\.\/\.\.\/pipeline-core\/error-codes\.mjs"/,
      `${f} 未从闭集单源 import(手抄词表 = 双源漂移)`);
    assert.match(src, /ERROR_CODES\.includes\(/,
      `${f} 未走 includes 闭集判定(未知码直出信封 = 闭集失守)`);
  }
});
