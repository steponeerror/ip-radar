<!-- 运营 agent 设计文档(DESIGN)。2026-10-23 用户裁定:所有运营类提示词 + agent 设计
     必须参考 mattpocock/skills 的结构与提示词技巧;本文件是该裁定的落地——提示词设计
     理念(第一章)+ 三层词汇(第二章)+ 责任线(第三章)+ 已裁定项(第四章)。
     人模双读者;新增/修改任何运营提示词 = 过本文件附录 A 审阅清单(SDD task review 执审)。
     技巧出处与全量证据:notes/mp-skills-design-research-2026-10-23.md(下文「研究」)。 -->

> **路径与开关口径更新(#412,2026-11-22)**:管线树 `ops/agent/` 已纯改名为 `ops/pipeline-core/`;`OPS_PIPELINE` 灰度开关退役,UI 健康轮经桥缺省直连 pipeline.mjs——下文 P0-P5 增量迁移里的灰度/回滚开关表述是迁移期历史。

> **v1 引擎退役(#559 票 C,2026-12-02)**:上句「直连 pipeline.mjs」的历史亦告终——pipeline.mjs/agent.mjs 宿主删除,健康/发现轮入口=run-health.mjs/run-discover.mjs(Pi Durable 宿主,#599 切桥),管线定义表在 pipeline/definitions.mjs;三层职责线与状态机编排语义不变,只换宿主载体。

# 运营 agent 设计(DESIGN)

一句话:**给模型回路,不给模型结论**——模型的能力花在消耗可证伪的信号上,不花在复述喂给它的读数上。摘要员时代(2026-10-19 七裁的保守产物)就此退役:确定性归脚本,判断归模型步,裁决归人。

## 1. 提示词设计理念(八条律;提炼自 MP,出处=研究 §1.1)

1. **回路优先**:先证明「这条结论能被一条命令复现/证伪」,再谈根因。给模型可消耗的探针回路,不给预消化的报告。出处:diagnosing-bugs/SKILL.md:20「This is the skill. Everything else is mechanical.」
2. **可证伪假设**:每条判断写成「若 X 为因,则改 Y 会消失/显形」的预测形;说不出预测=胡猜,弃。出处:diagnosing-bugs:90-96。
3. **阶段门(done-when)**:每阶段有完成判据,由宿主机检(工件布尔行/门函数),不信模型自报。出处:diagnosing-bugs:66「No red-capable command, no Phase 2.」
4. **反模式+tell**:每种反模式给识别征候(「tell:」),让下一轮/下一个 agent 认得它。出处:tdd/SKILL.md:30-31。
5. **点名失败模式**:提示词里直接点名它要防的失败(「如果你发现自己在复述读数而没亲手复验——停,复述正是本提示词要消灭的失败模式」)。出处:diagnosing-bugs P1 末段。
6. **小入口+按需深读(信息阶梯)**:全轮必读的留文内,分支才要的挂指针文件;环境可查物不复述。分流判据出处:writing-for-agents/SKILL.md:39。
7. **亮工作过程**:每条结论挂它消费的信号(call_id/工件指针),宿主可回算;evidence 只收 `call_id+field` 选择对、宿主回填值——结构性消灭复述漂移。出处:diagnosing-bugs:59 + 比稿 A G5。
8. **非阻塞检查点**:模型产推荐(➡️),不等人在场;人裁异步在四键面。出处:grilling/SKILL.md:13-15 + diagnosing-bugs:98。

配套写作纪律(附录 A 执审):动词命令句;每条禁令配正向目标句;主张挂出处;脱敏先行(密钥/令牌形样 `<REDACTED>`,1113 事故制度化);AI 生成声明由宿主脚注渲染。

## 2. 三层词汇(2026-10-23 立词,入 GLOSSARY)

| 层 | 职责 | 内容 |
|---|---|---|
| **提示词层** | 判断 | 系统提示内容:角色/回路/阶段门/反模式 tell/few-shot 指针 |
| **装配层** | 上下文构造 | 判例速查表预注入/按需检索/轮间 handoff 指针纪律(只指不复制,防双源漂移);索引是地图不是存储(派生可再生) |
| **宿主层** | 编排与防线 | 轮次派生/工具白名单/沙箱断言/transcript 工件/retro 钩子/预算卡;调用权在宿主不在模型(MP disable-model-invocation 精神) |

职责线:**宿主层只编排不判断,提示词层只判断不编排,脚本步只测量不判断。**

## 3. 责任线(判例 0db23018 的形式化)

- 「Finding facts is your job. The decisions are the user's.」(grilling/SKILL.md:28)
- 「The agent never stands in for the human's side of it.」(wayfinder/SKILL.md:75)

落到机制:运营 agent 的任何一步不持执行面;唯一写口 = 待审条目(四键人裁);可逆闭集自动执行只存在于 P1 四键面(ADR 0006),与本层无关。全部 flag-only 线 = 永久人裁通道。

## 4. 已裁定项(2026-10-23 系,全部不可挑战)

| 裁定 | 落点 |
|---|---|
| 永不自动执行(仅人裁) | 判例 0db23018;§3 责任线 |
| 模型 I/O 全留痕可查看 | 每轮 transcript 工件 + 报告 tab 查看视图 |
| amend 问句闭环 | investigation 条目带 amend_question,人裁 modify 答问即闭环 |
| retro 钩子 | 机械误判→确定性检查候选(仅立项,人裁采纳才生效) |
| 三节模板降级 | 异常清单让位给诊断条目;三节是降级地板非主产物 |
| 8h 节奏 + 预算卡 | 深查单发 ≤$0.01、月 ≤$0.5,宿主三闸执法(2026-10-24 修订:闸值面 → §6 预算四界;8h 节奏不变) |
| 研究基线 10 条 | 设计基线,逐条要么采纳要么显式弃并给理由(研究 §5) |

## 5. 架构定案(设计它两次;2026-10-23 用户令「继续裁」批准)

三稿入仓:[A 工具面](../../notes/p2-design-a-toolfirst-2026-10-23.md) / [B 记忆面](../../notes/p2-design-b-memoryfirst-2026-10-23.md) / [C 流程面](../../notes/p2-design-c-pipelinefirst-2026-10-23.md)。

**定案 = C 骨架 + B 三件 + A 引用不抄录**:
- **C 骨架**:轮次状态机宿主(≤10 状态,定义表数据化),模型只在 TRIAGE/DEEP/SYNTH 三步;全部阶段门=纯函数机检(gates.json 留痕);任意步可 replay;结果单零新错误词;P0-P5 增量迁移(字节级一致/影子对照/OPS_PIPELINE=legacy 一键回滚)。
- **B 三件**(并入装配层):检索保底两件①`_INDEX.md` 总索引(派生可再生)②判例速查表;③判例转正通道(同因留痕≥2+三门槛+人裁)。
- **A 引用不抄录**(进 G_DEEP 写前门):evidence 只收 `call_id+field` 选择对,宿主回填值——结构性消灭复述漂移。

附带三小裁(全「是」):①空转保活任务(每轮 DEEP 至少跑一条 canned-假设 faux 回路,零成本保活性);②refuted 也产低危消化条目(severity=low,四键面默认折叠,判例来源多一轴);③cron 首窗 04:00 起错峰。

实施 spec:GitHub issue 见仓;DESIGN.md 为理念层真源,C 稿为结构层详设(冲突时以本文件裁定为准)。

## 6. 2026-10-24 修订裁定(运营打磨批;grill-with-docs 会话)

用户四原则:最少关键围栏 / 定期目标对齐 / token 效果优先 / 工具封装完美。依据只取 2026 源(用户规则:旧文献不背书):WorkOS 审批疲劳=命名攻击面(2026-08,OWASP Agentic ASI09)、Gartner 分级治理(2026-05)、MCP 2026-07-28 工具错误语义、Formation 四界论(2026-09)、Google eval past vibe check(2026-10)。判例:2026-10-24-discover-dual-channel-dead(双通道全灭轮)。

| 裁定 | 内容 |
|---|---|
| 围栏观 | 剪的是打断/审批摩擦,不剪边界执法:写口 queue_action 语义门/沙箱断言/防失控界全保留;防线集中后,深围栏(写门/evidence 选择对/SSRF)随注入面扩大**加强测试** |
| 工具面 | 原生薄工具四件套:gh_search(镜像装 gh 二进制;GH_TOKEN 经 compose override env 注入不入镜像层,#139 提前收)/ web_read(r.jina.ai 分支恒无 key 限速可用;2026-12-08 起 GitHub 仓库/blob/tree 三类页直读 api.github.com 与 raw.githubusercontent.com,GH_TOKEN 只发 api.github.com——其余页仍走 Jina)/ **web_search(pi-web-access 0.44.0 MCP 多 provider 回退链,2026-10-24 用户裁定取代 s.jina.ai 直连;缺省路由 exa→duckduckgo→jina——exa 免 key 链首,degoog 公共实例因「空结果当成功」假零不入链;jina key 经 agent-config tool_keys 扩槽入回退链)**/ rss_parse(本地解析);agent-reach 整只**不进镜像**(13 通道×异构故障面违「few, sharp tools」);错误语义对齐 MCP isError 二分:channel_missing/channel_auth/quota/transient 四码,每码带「下一步合法动作」文案 |
| 预算四界 | **【状态:已落地——#199 交付A:pipeline/budget.mjs readBudgetKnobs 单源(六 OPS_PIPELINE_* 旋钮),双点执法(步前准入+环内)+同参哈希拦,G_CLOSE 回声哨对拍 09-budget.json 读数;发现轮管线化后(ADR 0010,#207 T1)增 OPS_DISCOVER_* 独立旋钮族 30 调用/3600s/¥5,月帽与运营轮共享 ¥30(admitOrRefuse 同面)】**迭代上限(补整轮模型调用数帽)/ 轨迹 token 预算 / 墙钟超时 / 花费帽(每轮 ¥3 ∧ 月度 ¥30,同台账并发安全双点执法:准入+环内)+ 重复检测(工具调用哈希);单发线降为告警线;取代 §4 预算卡行闸值面(8h 节奏不变) |
| 熔断器 | 跨轮熔断(连续失败达阈开断 → 快速结构化 tool-unavailable 结果单 → 半开探活恢复),状态持久化跨轮;宿主层职责,取代静态轮前探测;判例 01:59 重试白烧的直接解。已落地 #199 交付B(tools/breaker.mjs:五通道闭集/计数码恰三员宁少算/fail-closed 坏文件重置闭路/半开探活/channel_open 结果单零 spawn,快照入 09-budget.json) |
| 主指标 | 三联指标:truth 检出率为主 ∧ 误报面∧ 回声面约束;约束破线则检出率提升不算数(防堆回声源刷分,哲学③同构);发现侧两项(入队→落地转化率+独占率分布,ADR 0010 决策⑤)同零持门律落月轮观测件(#210 T4:northstar discover 节+发现轨行) |
| 实绩回流 | eval 月轮 → 实绩摘要工件 + 逐源待审条目(MC/CG/fp_proxy 实绩 vs 入池独占率预测,偏差大=建议降权/退役只进人裁);目标卡自动草稿+人审定稿注入每轮 prompt;discover 默认对失分轴(truth 层 k=0 清单/缺失 ctype)找源——已升格为发现轮管线(六步四门,ADR 0010;ENQUEUE 只写不动作,候选行 PROPOSE,开票/接源全人裁);判例库红线不动(host 永不自动写) |
| 对齐节奏 | 注意力预算制(arXiv 2026-08 倒 U:升级率过高反而更不安全):goal card 周更 + eval 月轮 + **积压才推**(active>10 或 >48h 未审 → lark digest);digest 含疲劳遥测(批准量/平均批准耗时/override 率),耗时随量单调降 = 控制表演化警报 |

## 附录 A:运营提示词审阅清单(SDD task review 执审;新/改提示词 PR 必过)

- [ ] 角色句动词开头,判断面与编排面分离(§2 职责线)
- [ ] 每阶段有 done-when,机检面明确(门=工件布尔/纯函数)
- [ ] 反模式带 tell;至少点名一条本提示词要防的失败模式
- [ ] 信息阶梯:必读内联/分支挂指针/环境可查物不复述
- [ ] 结论挂信号(call_id/工件指针);evidence 选择制(宿主回填)
- [ ] 工具白名单声明在案,全只读;预算声明在案
- [ ] 脱敏令在案;失败结果单处置(禁补数)在案
- [ ] 判例引用闭合(预注入∪命中);推荐裁决 ➡️ 非阻塞
- [ ] AI 生成声明由宿主渲染,不占模型 token
