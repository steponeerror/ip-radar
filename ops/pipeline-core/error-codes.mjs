// error-codes.mjs — 轮次信封失败面 error.code 闭集(规格 §4)单一真源,词面=下方 ERROR_CODES;
// 文档不再抄词数(评审建议4:#199 两批加词后「九词」已陈旧,数字随实现漂移必然再腐)。
// 2026-10-24 从 agent.mjs 拆出:pipeline.mjs 曾静态 import agent.mjs 取此常量,而
// agent.mjs main 的 OPS_PIPELINE=pipeline 委派路径(灰度开关)动态 import pipeline.mjs
// ——agent.mjs 顶层 `await main(...)` 未决时 pipeline.mjs 开始求值、其静态依赖回头等
// agent.mjs 模块完成 → ESM 顶层 await 死锁:事件循环空转,Node 报
// "unsettled top-level await" 退出 13、stdout 无信封。灰度切换后首个 cron 健康轮
// 即此形态(rc=13,spawn 契约违背);e2e 不设 OPS_PIPELINE(tests/ops/test_ops_rounds_e2e.py
// 注释),该路径 CI 从未走过。断环 = 常量下沉本模块,pipeline.mjs 改自此导入,
// #559 票 C:原 agent.mjs re-export 面随退役删除;ERROR_CODES 导出面与回归钉随 agent.mjs 退役;闭集词表 JS 单测已补(ops/pipeline-core/tests/error-codes.test.mjs,#772)。
// #412(2026-11-22)起 agent.mjs 的 OPS_PIPELINE 委派分支已删(灰度开关退役),上面这段回环的
// 成因不复存在,「e2e 不设 OPS_PIPELINE」一句随之作古;拆分保留——两引擎互不静态 import 是
// 防回环的结构保证,勿并回。
// 事故与裁决:2026-10-24 判例 2026-10-24-discover-dual-channel-dead 同日;
// 回归测试:原 spawn-contract.test.mjs「委派可落定」spawn 探针随 v1 委派路径退役(v2 无此路径);闭集词表 JS 单测已补(ops/pipeline-core/tests/error-codes.test.mjs,#772)。
// 闭集 17 词(#199 交付A 9→13:budget_exceeded/wall_clock_exceeded=A1 四界,budget_monthly
// =A2 月度准入,repeat_storm=A4 同参拦;#199 交付B 13→14:channel_open=跨轮熔断开断拦,
// 同 repeat_storm 形=beforeToolCall 结构化拦非轮终态错;#490 14→15:account_rate_limited=
// 模型账户级限流(429/1302,2026-11-27 实测同账户并发上限),不可重试,分类单源在
// ops/agent-v2/tasks/model-errors.mjs;#579 15→16:db_locked=引擎开库独占锁冲突拒跑
// (另一引擎进程持 <db>.lock;手动侧当场拒,cron 侧等 900s 上限),退出码 16、stdout 零
// 信封、诊断在 stderr(db-lock.mjs;词面入表=错误码闭集单源,不在轮信封内出现)。
// #1633 16→17:slot_taken=同调度窗重复轮准入守卫拒跑码(两 v2 轮入口准入段,tasks/round-slot-guard.mjs;词面入表=错误码闭集单源,#579 判例)。
export const ERROR_CODES = ["bad_round", "model_face", "empty_text", "foreign_tool", "closure_check",
  "ledger_failed", "verify_failed", "sandbox_violation", "infra",
  "budget_exceeded", "wall_clock_exceeded", "budget_monthly", "repeat_storm", "channel_open",
  "account_rate_limited", "db_locked", "slot_taken"];
