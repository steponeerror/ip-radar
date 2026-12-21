# SHADOW-RUNBOOK.md — shadow 期运行手册(票 #229 T5 任务书④)

> **2026-11-20 已切流(#364,用户裁「把他转正」)**:现行生产形见 §已切流;以下 shadow 期叙述=历史留档与回退审计参照。
>
> **路径对应(#412,2026-11-22)**:下文历史段落里的 `ops/agent/` 现为 `ops/pipeline-core/`(纯改名并入 ops/ 单包);「ops/agent 代码不删」的退役口径按此路径读。

spec 定案 2 安全轨的运维面:旧管线原地不动,v2 在 `ops/agent-v2/` shadow 跑满一月轮周期,golden + 新旧产出对拍一致才切流。**切流时点由用户裁决,本手册不自动切。**

影子轮工件根(导航,2026-11-15 retro 立):服务器容器 `/app/data/ops-shadow/docs/ops/`——轮工件 `rounds/<id>-health/`(含 `05-deep-*-transcript.jsonl`)、轮末 retro 件 `retro/`、台账 `ledger.md` 与判例/条目库同根;注意双层 `docs/ops/` 嵌套易摸错(当日三轮探查实测)。

## 同一时刻只许一个引擎进程(#579,2026-11-28)

**为什么**:pi-durable 没有跨进程互斥(1.4.0 与现行 1.10.0 均核过:无租约/心跳/owner 列/条件领取)——第二个进程一开库会把库里所有正在跑的任务改回待跑并重跑一遍(框架崩溃恢复语义),cron 在跑时手触=两边同时跑同一轮。所以引擎开库前先拿独占文件锁:`<库文件>.lock`(如 `agent-v2.sqlite.lock`,与库同目录;库落位与 `resolveDbPath()` 同源),做法 = spawn util-linux `flock(1)` 重拉自己(`ops/agent-v2/db-lock.mjs`;进程死锁自动释放,无残锁协议)。入口闭集 = 带「直接执行才跑」判断、且自己开 agent-v2 库的顶层 .mjs(现即 `run-health.mjs`/`run-discover.mjs`/`run-add.mjs`/`entry.mjs` 四口 + 锁薄壳 `lock-proxy.mjs`(#583,cron 面链首),tests/db-lock.test.mjs 扫描钉,清单不写死;add-lift.mjs 不开此库(旧影子对拍载具同不入,#559 票 C 已删)——子进程各带自己的 --db 临时库、已被锁覆盖,都不在闭集内),四个口第一件事都调 `withDbLock()`。

**手动 vs cron**:手动面(直接 `node run-*.mjs …`,无 `OPS_V2_DB_LOCK_WAIT_S`)拿不到锁当场拒,退出码 16、stdout 零信封、stderr 一句话(含只读查得的在飞任务:类型/轮号/开始时间;查不到就写「查不到」,不猜);cron 面(`deploy/ops-cron-v2*.sh` 出口 900 秒)每 15 秒试一次,等不到 exit 16,下个定时点照常。**轮号锁内生成(#601,2026-11-29 起)**:cron 两条脚本带 `--round-id-template health|discover` 起薄壳,flock 拿到手、引擎起之前才生成轮号(单源 `ops/agent-v2/round-id.mjs`:UTC 分钟戳形状律/报告件名换算律不变;只读查占用,被占等下一分钟重试,连续 3 次被占 exit 18 + stderr `[round-id-busy]` 留痕 cron 日志)——锁只挡「同时跑」
不挡「先后」,拿锁前算好的号会重放同分钟先跑完的手触轮,故 cron 面不再提前算号。**进程链两条路(#583 起)**:cron 面 = 薄壳 `node lock-proxy.mjs <引擎> …` → flock → 引擎(带 #601 模板旗标时 flock 包的是薄壳的 held 再入:锁内生成轮号后以引擎为子进程等满生命周期再退,退出码/信号透传面与直包引擎一致;链首只背锁面,不背引擎本体,常驻 ≈141 MB → ≈49 MB(空 node ≈44 MB,同机实测;带模板时 ≈49 MB ×2 + 引擎——多一代薄壳,活到引擎退出,返工 M3 记法));手跑面 = 入口自代理(四口自己的 `withDbLock()` 兜底,行为同一条链,只是仍付那份内存)。

**被拒了怎么办**:先看 stderr 里报的在飞任务是不是自己认识的那轮——是,等它跑完再手触;不是(残窗/不明进程),上服务器 `ps aux | grep -E 'flock|agent-v2'` 找持锁进程,确认身份后停:要停就停引擎那条 node 进程,或整条链一起停;**不要只杀 flock——只杀它等于座位空出来了而引擎还在跑**(代理父被杀也一样:flock 和引擎都活着,锁还在,#579 评审实测)。**四层链与杀层规则(#601 返工 M3)**:带模板的 cron 链是四层:代理 → flock → 薄壳 held 再入 → 引擎;`ps aux | grep agent-v2` 里两条 argv 逐字相同的 lock-proxy 行中,父进程是 flock 的那条是 held 再入,**只杀它等于只杀 flock**(引擎过继、锁已放、引擎无锁继续跑),要停就停引擎那条或整链。整链停了锁随 flock 进程死自动释放,不用删锁文件。另:等下一分钟换号期间薄壳持着库锁(至多两分钟),此时手触会被拒(16),页面显示「轮次进行中」——属 #601 设计内形,等它跑完即可(返工 S6)。**孤儿轮(上次进程硬杀后停在半路的任务)锁不管**——那是框架恢复语义(#558 启动恢复读库另案),被拒消息里如实显示。

## 观察面(每轮 cron 后)

```bash
# 全量测试套(cron-launchers + E2E + SIGKILL resume + 重试/跨库/exit 码面;
# #559 票 C:shadow 对拍与 golden 三面随旧引擎退役删除,唯一机检=cd ops && npm test)
cd ops && npm test
```

双轨 cron 形态(shadow 期,已成历史):shadow 期旧 `pipeline.mjs` cron 照跑(当时生产真源);v2 侧双轮型——健康轮 `run-health.mjs` 每日一轮、发现轮 `run-discover.mjs` 按旧发现轮节拍(周频/手触),各 `--db` 独库(缺省 `docs/ops/agent-v2.sqlite`),轮 id 独立命名,台账/queue 各自世界——**shadow 期 v2 不写生产台账与 queue、不进生产轮目录**。shadow 期已结束,`pipeline.mjs` 已随 #559 删除,现为 v2 双入口单轨。操作面差异:发现轮 real 面强制 `--model provider/modelId` 显式(旧管线自动 resolve;模型清单见 models.mjs),健康轮缺省自动 resolve 同旧。

## SAME 门槛

- 全量测试套 `cd ops && npm test` 绿(#559 票 C 后唯一机检面;原 shadow 对拍与 golden 对拍两闸已随旧引擎退役,门槛历史见 git log)。
- 连续一个完整月轮周期内:零 infra 结果单(v2 侧)、零对拍 DIFF、SIGKILL/断电恢复演练至少一次通过(`tests/resume.test.mjs` + 人工 kill 面板)。

## 已知差异面(声明,非缺陷)

| 差异 | 性质 | 处置 |
|---|---|---|
| v2 健康轮 state.json 仅终态回写(#408 接 CLOSE;#415 起轮中失败/停笔/中止出口同写;#445 起含框架判 faulted——无进度镜像,轮中成功推进仍无件;真源=SQLite checkpoint+工件,对拍/shadow-diff 双侧排除) | 实现细节 | 不入对拍面 |
| `.v2-claim.json`(v2 健康轮轮目录认领件;跨库撞轮守卫) | v2 专属守卫落件 | 不入对拍面(shadow-diff NEW 侧白名单已列入) |
| 09-budget.json 旧 CLOSE 也落件(非 v2 专属);真实差异=对拍载具双侧停笔 RETRO 故均不落 | 载具结构 | CLOSE 面落件由 `tests/cron-launchers.test.mjs` 钉(09-budget 存在性断言) |
| 台账 usage 计数(in/out/total)计量边界差 | 两套 harness 合法差 | 对拍归一;cost 细胞逐字比(ENVELOPE.md §usage) |
| RETRO 件 mutation_check_due 提醒行(#352 票尾,ADR 0021 决策6):v2 健康轮 RETRO 工件补变异自检月度到期读数(上次时间取月轮报告根 monthly/model/ 质量报告件,31 天窗;只测量不持门) | v2 面新增字段,旧管线零改动 | 不入对拍闭集(retro 件不在 COMPARABLE 面);钉住面=tests/mutation-due.test.mjs + health-e2e 断言 |
| 对拍载具停笔 RETRO(旧 replay 不入 CLOSE) | 载具结构 | CLOSE 面由 `tests/cron-launchers.test.mjs` 钉(G_CLOSE/09-budget/结果单) |
| PROBE/VERIFY 不入罐装对拍(真探测面,零网络红线) | 载具结构 | 两侧均为零复制 `steps.runStage` 同码路;生产 v2 轮真跑 |

## 影子世界置备(shadow 期轮跑前置)

shadow 期 v2 侧 `DOCS_ROOT` 指影子根(与生产 `docs/ops` 分置),防误指生产写脏。置备=从生产 rsync 一份再清轮次状态:

```bash
mkdir -p <影子根>/docs && rsync -a docs/ops/ <影子根>/docs/ops/
rm -rf <影子根>/docs/ops/rounds/ <影子根>/docs/ops/ledger.md <影子根>/docs/ops/queue.md  # 轮次目录/台账/队列清空——v2 侧从零起卷
# precedents/ rules/ items/ 保留(判例/规则/条目库是轮次输入面,随卷携带)
```

v2 侧 cron 起轮时显式带 `DOCS_ROOT=<影子根>/docs`(与 `--db` 影子库同理);指向生产根属配置事故——认领件/台账/queue 会写脏生产树。

## 回退

v2 无生产流量 → 回退=停 v2 cron 即可,零数据迁移。SQLite 库/轮目录留在原地供事后审计(证据永不灭失)。

## 切流(用户裁决后)

1. 前置:上表 SAME 门槛全满足,用户明示切流;另三件
   ①满月零 infra(影子起始 2026-10-28,至 2026-11-28 到期);
   ②人工 SIGKILL 演练(容器被杀后影子自意恢复);
   ③model_face 失败定性收口:4 起已定性同根=DEEP 终答 JSON 后尾随散文遭严格 parse 误杀(#355,2026-11-15 侦察);修不修、修后观察窗,以 #355 票面人裁为准。
2. 切换 cron:旧 `pipeline.mjs` cron 下线,`run-health.mjs` 接同一轮 id 序列与生产台账世界(`DOCS_ROOT`/`LEDGER_FILE` 指生产)。
3. 首两周双观察:v2 结果单/台账行抽查 + 月度准入读数对拍(月帽口径 ENVELOPE.md)。
4. ~~观察期满后旧管线代码退役(单独 PR,先归档后删)~~ **已销账:#559 票 C(2026-12-02)退役删除**——判例用例随旧引擎一起删(2026-11-28 所有者裁),ADR 0008 补记由主会话落 docs 仓。

## 已切流(#364;2026-11-20 用户裁「把他转正」)

切流实现件 = `deploy/ops-cron-v2.sh`(v2 run-health 直跑生产世界;cron 脚本冻结面钉在 `tests/ops-cron-v2.test.mjs`)。旧 v1 API 触发形(deploy/ops-cron.sh,POST /api/ops/rounds)从 crontab 下线留档;~~ops/agent 代码不删~~ **#559 票 C(2026-12-02)已退役删除旧引擎(pipeline.mjs/agent.mjs/自测伞/golden/对拍半边)与 v1 启动恢复面(#608)**——回退=回滚镜像。

**手触自 #558 起也走新引擎**(2026-11-29 切桥):页面健康/发现轮经后端桥缺省命令 = 同一条 #583 薄壳链(lock-proxy.mjs → flock → run-health/run-discover,与 cron exec 行同路);轮号由桥生成(`<UTC 分钟戳>-<轮型>`,与 cron `date -u` 同钟同形);发现轮 `--model` 桥现读 agent-config 追加(cron 同款)。撞窗由 #579 锁挡:库被另一引擎进程持有时引擎链拒跑 exit 16,桥返回 `db_locked` 信封(页面文案「轮次进行中」),不再靠人工避窗。启动恢复(#558):boot 只读扫 agent-v2 库(`mode=ro`)——在飞状态 + startedAt>16h 的孤儿轮如实显示 + 台账留痕,不自动判死不自动续跑(收尾权在框架 restartLimit→parked 与下个 cron tick 的既定 resume 约定);v1 state.json 面保留不动。日历条件豁免:#355 十轮窗(修复 11-18 部署后全绿,残响不算新 infra)与满月 11-28,用户已明示豁免,以 SAME 记分板其余三项全绿为准。

### 服务器 crontab 变更(部署段动作;本节=操作单,非仓内动作)

```cron
# 旧 v1 行(#559 票 C 后 deploy/ops-cron.sh 已删,去掉注释不再能恢复;回退=回滚镜像):
# 0 4-23/8 * * * . /root/.ops-cron-env && /opt/ip-lookup-tool/deploy/ops-cron.sh >> /var/log/ipradar-ops-cron.log 2>&1
0 4-23/8 * * * /opt/ip-lookup-tool/deploy/ops-cron-v2.sh >> /var/log/ipradar-ops-cron.log 2>&1
# 影子 cron 停用(切流后 v2 即生产,对拍失对象;对拍载具已随 #559 票 C 删):
# 40 4-23/8 * * * /opt/ip-lookup-tool/deploy/ops-shadow-cron.sh >> /var/log/ipradar-ops-shadow.log 2>&1
# 发现轮定频(#367,2026-11-20 用户裁 Q3 每日一跑;v2 直跑形同健康轮律):
0 6 * * * /opt/ip-lookup-tool/deploy/ops-cron-v2-discover.sh >> /var/log/ipradar-ops-cron.log 2>&1

<!-- 月帽语义(#367 评审 P2-2):OPS_DISCOVER_MONTHLY_CAP_CNY 的基数=台账当月全部轮次 Σcost+est(非发现轮专项);月花费 ¥20–30 区间发现轮拒启而健康轮照跑;紧急收紧用此键,OPS_PIPELINE_MONTHLY_CAP_CNY 不再约束 v2 发现轮。 -->
```

- 日志沿用 `/var/log/ipradar-ops-cron.log`(行前缀 `ops-cron-v2:` 与 v1 `ops-cron:` 可辨;回退换行零日志迁移)。
- 轮 id 序列:脚本取容器 UTC 墙钟(v1 pipeline.mjs mkCtx 同钟),宿主 `0 4-23/8`(04/12/20 本地时=03/11/19 UTC)自然接续生产既有序列,零迁移。
- 装机后核对 `chmod +x /opt/ip-lookup-tool/deploy/ops-cron-v2.sh`(git 已带执行位;同 ops-cron.md 部署清单「chmod +x」判例)。
- 发现轮定频(#367):`deploy/ops-cron-v2-discover.sh` 每日 06:00——错峰于健康轮窗(04/12/20 起约 35 分钟禁并发,#365 评审 P2-2;06:00 距 04:00 窗尾 ≥85 分钟,零并发面;手触任何发现轮同避两窗)。real 面显式 `--model`(agent-config.json model_discover 现读注入 OPS_MODEL_DISCOVER;缺配置=明确跳过 exit 0 下窗自愈,修复=PUT /api/ops/agent-config)。月帽独立键 `OPS_DISCOVER_MONTHLY_CAP_CNY` 缺省 ¥20(≠健康轮共享 OPS_PIPELINE_MONTHLY_CAP_CNY ¥30;超帽拒启=信封 budget_monthly exit 1+台账拒跑留痕行,容器 env 可覆写)。cron 冻结面钉在 `tests/ops-cron-v2-discover.test.mjs`;装机后核对 `chmod +x /opt/ip-lookup-tool/deploy/ops-cron-v2-discover.sh`(同首行 ops-cron-v2.sh 判例)。
- **发现轮出口=GH issue needs-triage(2026-11-22 起,#384;#563 起改清单件+点头,见下行)**:ENQUEUE 达标候选开 GitHub 工单(标题 `[source] <slug> 发现轮候选`,label=needs-triage 人裁终局;复用 ghIssueCreate #348 通道,GH_TOKEN/OPS_GH_REPO 容器 env);queue.md PROPOSE 行停写(信封 queue_writes 恒空数组保留,历史行不动);开票 fail-soft 不炸轮,留痕=轮目录 `enqueue-issues.json`;faux/--fixtures 轮零外发恒 skip。入口面见 `tools/enqueue-issues.mjs` 头注。
- **发现轮出口=候选清单件+所有者点头(2026-12-01 起,#563;#528 裁决「没点头不开票」)**:ENQUEUE 相位落轮目录 `candidates.json`(机读)+`candidates.md`(人读表),不再自动开票;enqueue-issues.json 保留审计面(issues_opened 恒 0 直到点头,candidates_file 指向清单件)。**2026-12-07 起(#958,所有者令改回)入队即自动开票**:达标候选当轮就开 needs-triage 工单(开票前逐行查目标仓未关同候选,查到=exists 不开;查询败照开=宁开不漏;重开防护自据此不再依赖点头),token 在 设置 → 供应商 → 其他凭据 → github 填(写入 agent-config,spawn 桥注入 GH_TOKEN;容器 env 兜底链不变),没填只出候选清单(no_token 留痕,填好后下一轮补开);点头文件(selected.txt 点扫)只为**旧轮**补开;回退开关 `OPS_DISCOVER_AUTO_ISSUE="0"`(spawn 契约表已收口)。
- **所有者怎么筛候选(点头入口=选中文件,#562 七件之 3 推荐项,所有者可改;#563 修批评审 #5 补全操作面;#960 修批 P2-7 适用范围:本节只对「旧轮补开」与「开关 OPS_DISCOVER_AUTO_ISSUE=0 关闭自动开票」两种情况成立——#958 起自动开票缺省开,达标候选当轮就开票,无需点头)**:①看候选清单件 `candidates.md`(容器内路径 `/app/data/ops/rounds/<roundId>/candidates.md`,宿主机同卷;`candidates.json` 同目录机读形);②在轮目录建 `selected.txt`:命令 `docker compose exec ipradar sh -c 'printf "<候选名称或完整 URL>\n" > /app/data/ops/rounds/<roundId>/selected.txt'`,匹配规则 = 与清单「名称」列逐字相同(大小写不敏感)或完整 URL(slug 如 `rdns` 不认,写了会进 unmatched);`#` 开头是注释;③下一轮 = 每日 06:00 发现轮的 ENQUEUE 相位自动扫旧轮开 needs-triage 工单(正文带「所有者已在 selected.txt 选中」),没点头不开票;已开过的(enqueue-issues.json 记 created)不重开,没开成功的(failed)与中途新增的点名下轮点扫自动补开(#563 修批);若工件停在 phase=emitting(上程外发中断)=守卫拦下,人工核对;GH_TOKEN 缺席 = no_token 跳过不开(配置修复后下轮自愈);选中了清单里没有的名字 → unmatched_selections 留痕不开票,只能在读该轮 `enqueue-issues.json` 看到(日报不透 unmatched 明细,只透计数)。日报「发现轮候选」节每轮列清单+点头办法。
- 许可/更新频率/规模三栏发现轮不下载量不出,清单件留空由加源轮实测填;四道门(独占率估值/停更/同发布者/回声)只算发现轮侧读数,停更与独占率实测在加源轮(`python -m ipdb._eval --exclusive`)。

### 回退路径(#558 返工改 2 重写;旧「两行互换即恢复 v1」说法作废)

- **#558 后轮引擎只有 v2**:桥缺省命令与 cron exec 行是同一条薄壳链(lock-proxy → flock → run-*,#583)。所以「crontab 换回 v1 触发行」**只换触发器(谁起轮),引擎仍是 v2、仍在同一条 #579 flock 锁下**——不存在「换行回退到 v1 引擎」这回事。deploy/ops-cron.sh 已不在仓(切流时下线),旧 v1 触发行只剩文档留档(deploy/ops-cron.md)。
- **真回退引擎 = 回退镜像**:部署上一版镜像,桥缺省命令(IP_RADAR_OPS_AGENT_CMD 缺省)与 v2 引擎一起回到旧版,触发面随镜像回旧形;回退手触同理(页面触发经回退后的桥命令面)。镜像回退期间 v2 cron 行与 #367 发现轮行应注释——否则回退观察窗里混入回退后镜像起的轮,回退验证面不纯。**部署耦合是硬约束(#601 返工 S5)**:宿主 crontab 跑的是**宿主检出**的脚本,引擎和薄壳在镜像里——新脚本必须配新镜像(标准部署 `git pull && docker compose up -d --build`;只 pull 不重建 = 旧镜像的 node 不认 `--round-id-template`,每轮非零退出直到镜像重建,构建窗落在 cron 触发点上时同样靠注释 cron 行避开)。
- **覆写 IP_RADAR_OPS_AGENT_CMD 指不回 v1**:桥调用形是「命令体 + 轮号」一位尾参(`… <轮号>`);即使指回 v1,轮号也对不上:桥按自己生成的轮号记账/取消/中止,v1 不认这个尾参、自造轮号——把桥命令指回 v1 不是回退路径,别试。**覆写值里不要带 `--round-id-template`(#601 返工 S5)**——带了薄壳会把自己的号插在引擎 argv 首位,桥的轮号尾参成多余位置参被引擎忽略,桥按自己的号记账/取消/中止会对不上(取消变「无可中止任务」而真轮照跑)。
- 旧判例仍适用:勿双活(两触发器并发起轮;锁会挡,但台账/观察面混);回退期间手触避窗等旧约束只对回退镜像里的旧触发形有意义,对 #558 后的生产面已无对象。
- 同分钟先后触发(组5 现行为记档):v2 侧起跑前只读查轮号占用,撞号等下一分钟边界以新轮号起跑(同窗 cron 重启/复用不再复用同一任务);「cron 先后复用」的运维语义另开票面,此处只记现行为。

v2 侧停跑即退——SQLite/轮目录原地留档供事后审计(证据永不灭失);影子对拍工具已随 #559 票 C 删除,历史轮审计=回滚镜像后用旧工具面。

### 切流后 env 面逐键白名单(#364 裁定 2026-11-20;「逐键白名单,不笼统同环境」判例)

| 键 | 值 | 出处 |
|---|---|---|
| DOCS_ROOT | /app/data(=生产 ops 根 /app/data/ops 的父;v1 桥 _round_env `str(root.parent)` 同律) | 生产世界接线 |
| OPS_AUTH | /app/data/ops/auth.json(只读消费;预检缺件=跳过 exit 0 下窗自愈,旧 409 判例直跑形) | 凭证面同 shadow |
| OPS_EVAL_PY / OPS_DATA_DIR | 容器 python3 / /app/data | 桥 _round_env 同源两键(shared.mjs 加载期常量,缺省指开发机路径) |
| PI_CODING_AGENT_DIR | /app/data/ops | v1 桥同键(pi-web-access 读 web-search.json 的 jina 路由面) |
| LANG | C.UTF-8 | C4 判例(bash 面 locale 确定性) |
| OPS_MODEL_HEALTH / OPS_MODEL_DISCOVER | agent-config.json 现读注入 | v1 桥同源;缺配置不注入 |
| unset | IP_RADAR_ADMIN_PASSWORD、IP_RADAR_API_JWT_SECRET | C4 管理密钥摘除 |
| 继承不摘 | GH_TOKEN、IP_RADAR_ALERT_URLS | finding 出口契约员(gh issue + webhook);**透传范围=v2 健康轮子进程,与 v1 后端 C4 白名单 _SPAWN_ENV_EXACT 面一致,非新增暴露** |
| 不设 | OPS_SWEEP_DRY_RUN | 生产语义=finding 出口真开;影子零外发栈(dry-run+GH_TOKEN/ALERT_URLS 摘除)整体随切流拆除 |

### 首两周双观察清单(票面;期满转月度例行)

每窗(或每日抽一窗):

- [ ] `tail /var/log/ipradar-ops-cron.log`:v2 行在位、退出码 0(1=failed/refused/parked 需复盘当窗结果单);缺件跳过行需另判因(auth.json 为何未物化)
- [ ] 结果单/台账行抽查:容器内 /app/data/ops/rounds/<id>-health/ 信封 ok=true;ledger.md 新行形状 `| 日期 | health | … | pipeline:<round_id> |`(月度准入消费面,ENVELOPE.md)
- [ ] 轮 id 序列接续(UTC 03xx/11xx/19xx 形,无跳号/撞号)
- [ ] finding 出口面:08-anchor-sweep-exits.json 出口态——findings=0 → skip 合法;finding>0 → gh issue/webhook 真发,失败信封留痕交人裁(出口永不败轮)
- [ ] 旧管线零写:ops/agent 无新轮目录(v1 API 触发形已下线;#558 起发现轮手触也走 v2 桥,v1 面零写)

月度:

- [ ] 月度准入读数对拍:monthSpendOfLedgerText 口径的台账 cost 列合计 vs 月帽(ENVELOPE.md §usage;v1/v2 计量边界差已声明,对拍以 cost 细胞为准)
- [ ] 影子残件:/app/data/ops-shadow 留档不增轮(影子 cron 已停;若增轮=crontab 回退不彻底)

### 切流验收(部署后逐项,票面三断言)

1. 首轮生产轮信封 ok=true,轮 id 序列接续生产(UTC 形);2. 生产台账/queue 由 v2 写、旧管线零写;3. 回退演练=换回旧行下窗 v1 正常起。

### 全局急停(#368;一条命令停全部自动轮,用户可复制执行)

适用:发现异常外发/花费失控/任一面失控——先停一切,事后审计(证据永不灭失,轮目录/台账原地留档)。
覆盖面=本机 timer(演化 #356 / 日报 #368;fleet 加源 timer **已封存 2026-11-21,裁决 #375/#366**——驱动器 run-fleet.mjs 与 ipradar-fleet.service/.timer 已移出仓,加源转半自动:发现轮产出开 issue、lift 由人手动跑 add-lift.mjs;下条循环保留 ipradar-fleet.timer 仅为容错停掉仍装机的残留单元)+ 服务器两行 v2 cron(健康轮 #364 / 发现轮 #367)。
v1 旧行本就注释中;影子 cron 已停,无需处理。恢复=反向操作(去注释/重 enable)。
注意:发现轮 cron 行(#367)装机晚于本节入库,sed 对它用宽松锚 `^\S.*ops-cron-v2-discover\.sh`
(任意分+任意前缀,不赌装机行形状;健康轮行是切流实录的精确锚,保持原样)。行缺席时 sed 对它无操作(幂等,不报错)。

```bash
# ① 本机:停 timer(逐个容错:fleet 已封存(#375),装机残留单元随停——systemctl 对缺件
#    单元会整条拒执行,实测 2026-11-20;正在跑的 oneshot 不被杀,只不再拉新)
for t in ipradar-evolve.timer ipradar-fleet.timer ipradar-digest.timer; do systemctl --user disable --now "$t" 2>/dev/null || true; done
# ② 服务器:注释两行 v2 cron(行首加 #;回退=crontab -e 去掉行首注释)
ssh root@203.88.116.84 'crontab -l | sed -e "s|^0 4-23/8 \* \* \* /opt/ip-lookup-tool/deploy/ops-cron-v2\.sh|#&|" -e "s|^\S.*ops-cron-v2-discover\.sh|#&|" | crontab -'
# 验证:systemctl --user list-timers | grep ipradar(应无对应 timer)+ ssh root@203.88.116.84 'crontab -l | grep -v "^#" | grep ip-lookup-tool'(应空)
```

## 实际接线(2026-10-28 置备;小机 203.88.124.85)

- v2 宿 = 生产容器 `ip-lookup-tool-ipradar-1`(node 22.23.4,Dockerfile `opsagent-v2` 层烘焙依赖)。env 面逐键白名单(不笼统说「同环境」):`DOCS_ROOT=<影子根>/docs`、`OPS_AUTH=/app/data/ops/auth.json`(生产件只读)、`OPS_EVAL_PY`/`OPS_DATA_DIR`(桥 _round_env 同源两键,shared.mjs 加载期常量,容器内不物化必死 PROBE)、`OPS_SWEEP_DRY_RUN=1`(影子零外发)、`OPS_MODEL_HEALTH`/`OPS_MODEL_DISCOVER`(agent-config.json 现读,缺配置不注)、`LANG=C.UTF-8`;并 `unset IP_RADAR_ADMIN_PASSWORD IP_RADAR_API_JWT_SECRET IP_RADAR_ALERT_URLS GH_TOKEN`(docker exec 继承容器全量 env,管理密钥不带进模型进程;GH_TOKEN 摘除=gh 出口双保险)。
- 影子世界 = 容器内 `/app/data/ops-shadow`(`ipradar-data` 卷内,随卷持久):`docs/` 影子 ops 树(首跑由 `deploy/ops-shadow-cron.sh` 自种,幂等:种入 `docs/ops.tmp` 后 `mv` 终位,同卷 rename 原子,中断不留半树;种子剔除 rounds/、ledger.md、ledger.md.lock、queue.md、auth.json、web-search.json、agent-config.json——影子从零起卷、种子零密钥)+ `docs/ops/agent-v2.sqlite`(缺省落位,DOCS_ROOT 推导)。
- cron(小机 root):`40 4-23/8 * * * /opt/ip-lookup-tool/deploy/ops-shadow-cron.sh >> /var/log/ipradar-ops-shadow.log 2>&1`——旧轮 04/12/20 整点,v2 错峰 40 分(旧轮墙钟帽 1800s 恰 30 分,+30 仍可能踩旧轮尾巴,退到 40);发现轮 shadow=手触(旧发现轮无 cron,同节拍)。**已切流后停用(见 §已切流)。**
- 凭证:只读消费生产物化件 `/app/data/ops/auth.json`(OPS_AUTH;exec 前预检,未物化=打一行明确 skip 退出 0,下窗自愈,同旧 ops-cron 409 跳过判例);模型引用从 `agent-config.json` 现读注入。breaker.json 随影子世界自种(跨轮输入面);影子台账从零起卷,月帽独立于生产。
- 观察面(每窗人工/例行):`tail /var/log/ipradar-ops-shadow.log` 结果单行;对拍闸门与本节以上 SAME 门槛不变。

### 部署验收清单(装 cron 后逐项过)

1. `crontab -l` 核对:`40 4-23/8 * * *` 行在位,脚本路径与日志重定向同上条。
2. 手动跑一轮:直接执行 `/opt/ip-lookup-tool/deploy/ops-shadow-cron.sh`;核日志结果单行 + 容器内影子树落件(`ls /app/data/ops-shadow/docs/ops`:precedents/items/rules/breaker.json 在,rounds/ledger.md/auth.json/web-search.json/agent-config.json 无)。
3. 人为制造失败核退出码链:如 `OPS_SHADOW_CONTAINER=不存在的容器名` 跑一次;确认日志出现「v2 健康轮退出码 N」行且 N≠0、脚本退出码同为 N(rc 透传,结果单语义 ENVELOPE.md)。
4. 生产面零写确认:跑轮前后容器内 `git -C /app status --porcelain -- backend/ frontend/` 为空,且生产 `/app/data/ops` 树(`ledger.md`/`rounds/`/`queue.md`)内容不变——影子轮不写生产面。
