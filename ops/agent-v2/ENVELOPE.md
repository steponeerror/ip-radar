# ENVELOPE.md — 轮次结果单契约(冻结面)

票 #229 T5 任务书②裁定。本文件冻结 cron 入口 stdout 的结果单形状与 usage 口径；动此面前先过同数据重跑比对(v2 全套测试含 rounds MF3 字节级行型钉)，否则视为破坏字节级一致红线。(#559 票 C:golden/shadow 对拍双闸随旧引擎退役删除,自更改冻结面的门=v2 测试全套+人裁。)

> 术语注（#259）：本契约面已改称「轮次结果单」；代码注释/输出字符串面（如 composeEnvelope、probes/discovery-tools 输出）因字节级一致冻结暂存旧称——#559 票 C 旧引擎删除后「暂存」的清理动因消失,旧称留作历史对照不再改(键名=对外接口,一个不动)。

## stdout 契约(cron 面,`run-health.mjs` / `run-discover.mjs` / `run-add.mjs` 同律)

- stdout **末行 = 单行 JSON 旧形结果单**,是 stdout 上唯一 JSON;wrapper 进度信息一律走 stderr(`[v2-health]` / `[v2-discover]` / `[stage]` / `[tool]` / `[admission]` 行)。
- 旧形 = 与旧引擎(pipeline.mjs,#559 已删)结果单逐字段同族的形状,至今保持;形状由 v2 测试钉死(round-ctx `composeEnvelope` 单源 + discover 第二副本,rounds/cron-launchers 测试钉),cron 消费方(脚本、看门狗)零改动。

| 面 | 成功 | 失败/拒跑 |
|---|---|---|
| 形状 | `{ok:true, round, pkg, usage, queue_writes, verify, pipeline}` | `{ok:false, round, error:{code,message}, pkg?}` |
| health | `round:"health"`,`pipeline:{round_id, resumed_from, replayed_of, stages, finding_exits?}` | 拒跑 `code:"budget_monthly"`(月帽)/ `code:"slot_taken"`(同调度窗重复轮守卫,#1633,tasks/round-slot-guard.mjs;判据兼容镜像记录形与字符串形,复审 r2;页面触发桥不带 --force,同窗已整轮 done 再起被拒=设计内,补跑走 CLI --force);运行期失败码闭集同旧(ERROR_CODES) |
| discover | `round:"discover"`,六步 stages;域键 `issues_opened: N`(#384,2026-11-22 起:ENQUEUE 出口改 GH issue 的开票计数,真源=enqueue 相位 checkpoint;faux 轮恒 0——零外发律) | 同上 |
| add | `round:"add"`,六相位 stages(VERIFY→DOSSIER→IMPLEMENT→GATE→REPORT→CLOSE;bench 形态五相位,DOSSIER 跳过不记 stage);域键 `source`+`sandbox:{root,branch,sha}`,`pkg` 恒 null,`queue_writes` 恒空(轮零队列写口,spec 2026-11-11-add-round 定案 9) | 拒跑 `code:"budget_monthly"`(月帽)/ `code:"slot_taken"`(同调度窗重复轮守卫,#1633,tasks/round-slot-guard.mjs);运行期失败码闭集(词面见 pipeline-core/error-codes.mjs ERROR_CODES,不在此抄数)+ add 域词 `card_missing` / `card_not_approved` / `duplicate_publisher` / `freshness_gate` / `gate_failed` |

失败结果单差异注:旧 pipeline 轮失败结果单含 `pipeline` 字段(composeEnvelope 失败分支),v2 失败结果单无——已声明差异面(见 SHADOW-RUNBOOK §已知差异);`error.code` 语义同该闭集(词面单源=ERROR_CODES,不抄数)。

discover 域键注(#384,2026-11-22):`issues_opened` 是 T5 冻结面唯一 sanctioned 增键(票面明令);`queue_writes` 保留恒空数组(回放兼容,不删字段——PROPOSE 行已停写,queue.md 历史行不动)。开票失败 fail-soft 不入信封错误面(轮主体健康=ok),留痕面=轮目录 `enqueue-issues.json`(digest/复盘直读,字段同名)。

- exit 码表(三 launcher 同律):`0`=completed;`1`=failed/refused/parked;`2`=用法错;`3`=运行期异常(launcher 自身崩溃,非轮内失败);`16`=库锁冲突拒跑(#579:另一引擎进程持 `<db>.lock` 独占锁,手动侧当场拒、cron 侧等 900s 上限;stdout 零信封,一句话含在飞任务诊断走 stderr——拒跑发生在轮次开始前,与用法错不发 JSON 同族;锁机制见 `ops/agent-v2/db-lock.mjs`(cron 面链首进程=#583 薄壳 `lock-proxy.mjs`,引擎四入口 held 分支直跑,退出码面两路一致);锁面自身故障(flock 二进制起不来、锁文件打不开)不算锁冲突,走 `3` 运行期异常,#579 返工建议3/7)。`18`=轮号撞号弃跑(#601:cron 轮号改在薄壳拿到 flock 之后、起引擎之前生成——锁只挡「同时跑」不挡「先后」,拿锁前算好的号会重放同分钟先跑完的手触轮;生成时只读查占用,被占等下一分钟重试,连续 3 次被占即 exit 18 + stderr `[round-id-busy]` 留痕 cron 日志,stdout 零信封——弃跑发生在轮次开始前,与 16 同族;**只在薄壳 `--round-id-template` 路径产生,手跑 `node run-*.mjs` 永远不出**(返工 S7);取号说明:首版取 17,返工 M2 改 18——17 已被 abort-round.mjs 占用(「没找到该轮号的任务」,#558 第二轮 S3,靠 argv 区分的另一张契约面),同一薄壳家族不许一个码两个意思;生成面单源 `ops/agent-v2/round-id.mjs`,轮号形状/报告件名换算律不变)。
- `--to-phase`(health 专属,旧 replay `--to` 镜像):停笔相位完成后终态 completed,结果单 stages 止于该相位;默认 CLOSE 全链。

## usage 口径裁定(定案②)

**结果单与台账的 usage = 轮累计事件流口径**:轮内全部模型事件(含子任务、缓存命中)累加,轮结束一次性结算。取数机制按入口分面:发现轮 = 会话 UsageDoc 快照求和(`discover-round.mjs roundUsage`);健康轮 = 逐子任务 result 求和(`health-round.mjs` WAIT_MODEL 收口);entry 骨架 = `harness.usage()` 差分。三面共同点 = 轮累计事件流口径(与旧管线同义);pi-durable 的 UsageDoc 对 entry 面仅作 harness 内部观察面。加源轮同发现轮面(会话 UsageDoc 求和,`add-round.mjs roundUsage`);差异:结果单 `pipeline.stages[].usage` 为**相位增量**(会话累计差分)——发现轮单模型步恒等,加源轮两个模型步,增量记法保 stages usage 求和 == 结果单 usage 的求和律。

已知计量边界差(与旧管线对拍时,见 SHADOW-RUNBOOK §已知差异):v2 的 `in` 含 cache_read 且 `total` 再计一次缓存面,故 faux 同轮 v2 数字 ≥ 旧面;**cost 细胞不受影响**(价目表按 token 类分别计价,faux 恒 0,真实轮 cost 独立求和),台账 usage 三计数(in/out/total)在 shadow 对拍中归一,cost 逐字比。

## 台账兼容行(月度准入消费面)

成功轮台账行由 RETRO 步写(与旧管线同点、同形):`| 日期 | 轮次 | model | in=N out=N total=N cost=0.00000000 | pipeline:<round_id> |`。单元格内竖线写 `\|`(写口转义,读侧去转义还原;换行 \r\n/\r/\n 折成空格——lib.sh `ledger_append` / `_ops_store.append_ledger` 同规则,修批 P2-2/S-10),结构竖线恒 6 个不断表。月度准入(`monthSpendOfLedgerText`)与前端 `opsLedger.ts` 解析面零改动——v2 轮天然流出兼容行,`tests/cron-launchers.test.mjs` 与 `tests/shadow-health-parity.test.mjs` 双钉。加源轮 CLOSE 步经 lib.sh `ledger_append` 写同形行,标签 `pipeline-add:<round_id>`(轮次列=add,model 列=real/faux-pipeline);旧 `LEDGER_TAGS` 闭集零改动(属主红线),消费面只读 cost 列不受标签词影响。加源轮 CLOSE 的 sandbox_assert 主检出防线自 #1783 起判「轮内新增改动」(相对轮始基线;轮前已有脏不算轮的账),结果单形状不变。

## queue.md 兼容面(发现轮;终审补声明)

spec 定案 4 裁「ledger/queue 不再自维护,对下游兼容输出由 T5 保证」:v2 发现轮 ENQUEUE 步(#384 起 2026-11-22)改 GH issue 出口(`enqueue-issues.mjs`,label needs-triage,`issues_opened` 进轮信封),**PROPOSE 行停写**——舰队驱动退役后队列行无人消费,人裁入口迁 issue。兼容面:`queue_writes` 键恒在(恒空数组,回放/旧复盘面不断);v1 golden 参照样照写;两管线分叉由 `golden-discover-parity.test.mjs` 钉死(v1>0 行 / v2=0 行)。健康轮不写 queue(旧同律)。
