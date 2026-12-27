// spawn-contract.mjs — spawn 契约 env 面唯一详述点(#607 票 A;#559 票 C 起 selftest-contract 已退役,本件=env 契约唯一详述点)。
// 表体=agent.mjs:51-128 的 SPAWN_CONTRACT_ENV 逐字副本(共 41 行,含 PI_CODING_AGENT_DIR 尾行;
// #607 票 A「只搬表不搬别的东西」;本票不删 agent.mjs,票 C 删后本件成为唯一详述点)。
// 表尾 11 行=票 A 契约收口(2026-11-29 主会话裁):v2 生产已在读而原表未回填的键,各行 consumer
// 带 文件:行号。7 行为主会话裁清单;OPS_V2_DB/OPS_ADD_PYTHON 为点式扫描实测补(同因同类);
// OPS_V2_DB_LOCK_HELD/OPS_V2_DB_LOCK_WAIT_S 为下标读法实测补(变量下标 env[KEY],点式扫描
// 盲区——2026-11-29 评审必须改 2;词法面哨兵在 spawn-contract.test.mjs 下标读法用例)。
// 双向对拍机检=ops/pipeline-core/tests/spawn-contract.test.mjs(原 selftest-contract 规矩的承接)。
// ── spawn 契约 env 表(本表 = spawn 契约 env 面唯一详述点;P2 Python 桥/P5 runbook 从此读)──
// phase:import-time=模块装载期读一次(spawn 时注入即冻结,进程内改无效);call-time=调用期逐次读。
// 双向对拍钉死(ops/pipeline-core/tests/spawn-contract.test.mjs):表内每项真被读(GH_TOKEN 豁免——gh CLI 自读,discovery.mjs web_read 的 GitHub 直读也读,见测试的 codeReads 盲区表);每个
// OPS_*|ZAI_*|DOCS_ROOT|PRECEDENTS_DIR|LEDGER_FILE 读取 ∈ 表。PI_BIN/RUN_PI_RAW_OUT 是已退役
// 死引擎的 selftest fixture 面(2026-10-20 T3 删尽,名在活代码已不存在);禁入表断言保留
// 作防复活绊线。
export const SPAWN_CONTRACT_ENV = [
  { name: "DOCS_ROOT", default: "<worktree 根>/docs", consumer: "tools.mjs 模块顶(docs 根,派生包/队列/工件落位)+ lib.sh 落位", phase: "import-time" },
  { name: "PRECEDENTS_DIR", default: "<DOCS_ROOT>/ops/precedents", consumer: "lib.sh inject_precedents/verify_cited_precedents(判例检索单源;tools.mjs searchPrecedentsCore 已随 #559 退役)", phase: "call-time" },
  { name: "LEDGER_FILE", default: "<DOCS_ROOT>/ops/ledger.md", consumer: "lib.sh(ledger_append)", phase: "call-time" },
  { name: "OPS_MODELS", default: "~/.pi/agent/models.json", consumer: "models.mjs loadModels(用户 models.json 路径)", phase: "call-time" },
  { name: "OPS_MODELS_STORE", default: "~/.pi/agent/models-store.json", consumer: "models.mjs loadModels(models-store 路径)", phase: "call-time" },
  { name: "OPS_AUTH", default: "~/.pi/agent/auth.json", consumer: "models.mjs loadModels(auth.json 路径)", phase: "call-time" },
  { name: "ZAI_CODING_CN_API_KEY", default: "(无存储凭证时的兜底 key)", consumer: "models.mjs envApiKeyAuth(请求期解析;stored credential 优先)", phase: "call-time" },
  { name: "OPS_MODEL_HEALTH", default: "glm-5.3-flash", consumer: "models.mjs resolve(health 轮模型;pipeline TRIAGE/SYNTH 真面同键,#170)", phase: "call-time" },
  { name: "OPS_MODEL_DISCOVER", default: "glm-5.3", consumer: "models.mjs resolve(discover 轮模型;pipeline DEEP 真面同键,#170)", phase: "call-time" },
  { name: "OPS_EVAL_PY", default: "/home/huxiao/dev/pi-ip-lookup-tool/backend/.venv/bin/python", consumer: "tools.mjs(exclusive_probe/matrix 求值 CLI);tools/measurement.mjs sourceCategoriesCli 源分类只读命令(#1487;超时 120 秒写死,无旋钮);tools/measurement.mjs retentionStatusCli 留档状态只读命令(#2000;超时 120 秒写死,无旋钮);agent-v2/tools/enqueue-issues.mjs loadRosterRows 名册取数(#563,缺省回退 python3)", phase: "import-time" },
  { name: "OPS_DATA_DIR", default: "/home/huxiao/dev/pi-ip-lookup-tool/backend/data", consumer: "tools.mjs(经 IP_RADAR_DATA_DIR 传导给 _eval)", phase: "import-time" },
  { name: "OPS_FETCH_MAX_BYTES", default: "524288", consumer: "tools.mjs(fetch_url 响应上限)", phase: "import-time" },
  { name: "OPS_PROBE_MAX_BYTES", default: "268435456", consumer: "tools.mjs(探针下载上限)", phase: "import-time" },
  // OPS_PROBE_MAX_KEYS:任务书规格 §7 清单漏列,tools.mjs B.probeMaxKeys 实读——对拍不变式
  // (每个 OPS_* 读取 ∈ 表)要求闭包补入,随本任务 commit 记偏离待 review。
  { name: "OPS_PROBE_MAX_KEYS", default: "1000000", consumer: "tools.mjs(探针键量上限;bitwire OOM 判例)", phase: "import-time" },
  { name: "OPS_PROBE_CLI_TIMEOUT_MS", default: "1800000", consumer: "tools.mjs(探针 CLI 超时)", phase: "import-time" },
  { name: "OPS_MATRIX_TIMEOUT_MS", default: "1200000", consumer: "tools.mjs(matrix 扫描超时)", phase: "import-time" },
  { name: "OPS_ANCHOR_SWEEP_TIMEOUT_MS", default: "300000", consumer: "tools.mjs anchorSweepCli(锚巡检 CLI 超时,#182;19 锚直调 lookup 远轻于 matrix 全扫)", phase: "import-time" },
  // #479 乙(定时同起点审计):开关与超时真读方=pipeline/steps.mjs SAME_START_AUDIT 步 +
  // tools/measurement.mjs sameStartAuditCli(经 ctx.env 传导,param-env 缺省回退点形同上)。
  { name: "IP_RADAR_SAME_START_AUDIT", default: "0(缺省关:测试/golden/本地零成本;同起点盘点在开发机月轮腿按月跑,#1333)", consumer: "pipeline/steps.mjs SAME_START_AUDIT(缺省关=双工件 skip 留痕+门旁路,#479 乙)", phase: "call-time" },
  { name: "OPS_SAME_START_AUDIT_TIMEOUT_MS", default: "1800000", consumer: "tools.mjs sameStartAuditCli(全量启用源逐个进程内 rebuild,实测见 08b 工件;到帽杀与 spawn 败分话,stderr 尾部 200 字进信封;超=审计面死降级不开票;帽值与放置位置见工单 1333)", phase: "import-time" },
  // #479 修批(评审建议 7):审计阈值两旋钮——健康腿读 pipeline/steps.mjs,接入关读 agent-v2/tasks/add-round.mjs
  { name: "OPS_SAME_START_MAX_RAW_BYTES", default: "1073741824(与 Python --max-raw-bytes 缺省同值;缺省关,排查用——临时排查前可调小如 64 MiB 跳过 ipinfo_lite)", consumer: "pipeline/steps.mjs SAME_START_AUDIT(传 sameStartAuditCli maxRawBytes;修批评审建议 7)", phase: "call-time" },
  { name: "OPS_ADD_AUDIT_MAX_RAW_BYTES", default: "未设=不带旗(argv 字节级同形,脚本缺省 1 GiB);设=必须正整数字节,否则 fail-loud", consumer: "agent-v2/tasks/add-round.mjs gateCommandsFor(接入关第三道门 --max-raw-bytes;修批评审建议 7)", phase: "call-time" },
  // #184(finding 出口三件套;spec #180 首批租户 Q6):出口双开关真读方=pipeline/finding-exit.mjs
  // (经 ctx.env 传导;param-env 缺省回退点形——对拍扫描面同名)。IP_RADAR_ALERT_URLS 与 backend
  // _alerts.push 同 env 同 apprise 形(容器 env 经 _round_env 继承透传,双消费面共用一份配置)。
  { name: "OPS_SWEEP_DRY_RUN", default: "0(关;生产真发 gh issue/webhook;=1 只记 cmd/payload 零外发,测试恒 1)", consumer: "pipeline/finding-exit.mjs(finding 出口 dry-run 开关,票 #184)", phase: "call-time" },
  // #958(发现轮入队即自动开票改回):出口开关——缺省开;="0" 回 #563 旧行为(只写
  // 候选清单件 + 旧轮 selected.txt 点扫)。真读方=enqueue-issues.mjs(经 ctx.env 传导,
  // 发现轮 ENQUEUE 相位;non-spawn 开关同 OPS_SWEEP_DRY_RUN 型,入表=对拍扫描面收口)。
  { name: "OPS_DISCOVER_AUTO_ISSUE", default: "1(开:达标候选入队即开 needs-triage 工单;=\"0\" 回清单件+点头清扫,#958)", consumer: "agent-v2/tools/enqueue-issues.mjs:326(enqueue 出口自动开票开关,票 #958)", phase: "call-time" },
  { name: "IP_RADAR_ALERT_URLS", default: "(空=webhook 出口降级跳过不报错,轮仍成功;逗号/空白分隔多 URL)", consumer: "pipeline/finding-exit.mjs(webhook 出口;与 backend _alerts.push 同 env 同 apprise 形,服务器告警钩子既有 env 双消费面)", phase: "call-time" },
  // #348 修法 A(容器快照仓无 remote,gh issue create 推不出目标仓恒败):仓址定向——设值
  // (owner/repo 或 https URL 形;ghIssueCreate 的 --repo 两形都收,ghIssueListTitles 走路径字面量、
  // #1550 P2-3 起入口归一 https 形→owner/repo 后两形都真成立)→ finding-exit.mjs ghRepo 透传 ghIssueCreate
  // 落 --repo argv;空=remote 推导照旧(本地开发零变化)。部署面=服务器 docker-compose.override.yml 一行。
  { name: "OPS_GH_REPO", default: "(空=gh 从 cwd git remote 推目标仓,本地/主检出既有路径;生产容器快照仓无 remote 须设,如 steponeerror/ip-radar)", consumer: "pipeline/finding-exit.mjs ghRepo(经 ctx.env 传导)→ tools/measurement.mjs ghIssueCreate 落 --repo argv,票 #348", phase: "call-time" },
  // P2 P0 增量(spec #161 §5.2;agent.mjs 本体零行为变化,仅契约面):pipeline.mjs 轮次状态机宿主的 2 名。
  // #412(ADR 0012 切流收尾)灰度开关退役:桥不再读本值选路径(健康轮直连 spawn
  // pipeline.mjs、discover 仍 spawn 本文件),agent.mjs main 的委派分支已删;本值仅存
  // pipeline.mjs mkCtx 的闭集校验+state.json 记录面(部署残留的 OPS_PIPELINE=pipeline
  // 容器 env=无害惰性值)。ops/*_knob 族照旧由本表详述。
  { name: "OPS_PIPELINE", default: "legacy", consumer: "pipeline.mjs mkCtx(值闭集校验+state.json 记录;#412 起桥不再消费,灰度开关退役)", phase: "call-time" },
  { name: "OPS_PIPELINE_BUDGET_CNY", default: "0.05", consumer: "pipeline.mjs(DISPATCH 轮内预算门,G_DISPATCH 合计上限;月度累计门=P5 IDLE)", phase: "call-time" },
  // #199 交付A(P15 预算四界):六旋钮真读方=pipeline/budget.mjs readBudgetKnobs(单源读面,
  // 引擎检查点/双面准入/调用哈希同面;非法值=用法错 exit 2)。OPS_PIPELINE_BUDGET_CNY 语义
  // 升格为准告警线(DISPATCH 截断忠告行;真执法=四界,spec #199 A5 注记)。
  { name: "OPS_PIPELINE_MAX_MODEL_CALLS", default: "12", consumer: "pipeline/budget.mjs(四界①整轮模型调用数帽,runModelStage attempt 前查)", phase: "call-time" },
  { name: "OPS_PIPELINE_TOKEN_BUDGET", default: "200000", consumer: "pipeline/budget.mjs(四界②整轮 token 轨迹预算,结算后查)", phase: "call-time" },
  { name: "OPS_PIPELINE_WALL_CLOCK_S", default: "1800", consumer: "pipeline/budget.mjs(四界③整轮墙钟秒,步边界+逐假设前查)", phase: "call-time" },
  { name: "OPS_PIPELINE_SPEND_CAP_CNY", default: "3", consumer: "pipeline/budget.mjs(四界④整轮花费帽,结算后查)", phase: "call-time" },
  { name: "OPS_PIPELINE_MONTHLY_CAP_CNY", default: "30", consumer: "pipeline/budget.mjs(月度 kill switch 帽,双面准入拒跑 code=budget_monthly)", phase: "call-time" },
  { name: "OPS_PIPELINE_DUP_CALL_LIMIT", default: "3", consumer: "pipeline/budget.mjs(同参调用拦截线,双面工具注入拦 code=repeat_storm;0=停用)", phase: "call-time" },
  // #207 T1(发现轮管线骨架):三旋钮独立真读方=pipeline/budget.mjs readDiscoverKnobs(单源读面;
  // 月帽不另立行——OPS_PIPELINE_MONTHLY_CAP_CNY 同键共享,admitOrRefuse 同一函数);
  // dup 面沿 OPS_PIPELINE_DUP_CALL_LIMIT(T3 #209 工具注入接线时消费)。
  { name: "OPS_DISCOVER_MAX_MODEL_CALLS", default: "30", consumer: "pipeline/budget.mjs readDiscoverKnobs(发现轮①整轮模型调用数帽,runModelStage attempt 前查)", phase: "call-time" },
  { name: "OPS_DISCOVER_WALL_CLOCK_S", default: "3600", consumer: "pipeline/budget.mjs readDiscoverKnobs(发现轮③整轮墙钟秒,步边界+逐候选前查)", phase: "call-time" },
  { name: "OPS_DISCOVER_SPEND_CAP_CNY", default: "5", consumer: "pipeline/budget.mjs readDiscoverKnobs(发现轮④整轮花费帽,结算后查)", phase: "call-time" },
  // #528(发现轮强化第一步):发现通道每轮帽三旋钮——真读方=tools/shared.mjs B 单源常量
  // (legacy ToolHost budgets tools.mjs:36 与 agent-v2 discovery-host.mjs
  // DEFAULT_DISCOVERY_BUDGETS 两处同源消费);缺省 6/8/6 与原写死同值=行为不变。
  { name: "OPS_DISCOVER_WEB_SEARCH_PER_ROUND", default: "6", consumer: "tools/shared.mjs B.webSearchPerRound(发现轮 web_search 每轮调用帽;双宿主同源消费)", phase: "import-time" },
  { name: "OPS_DISCOVER_WEB_READ_PER_ROUND", default: "8", consumer: "tools/shared.mjs B.webReadPerRound(发现轮 web_read 每轮调用帽;双宿主同源消费)", phase: "import-time" },
  { name: "OPS_DISCOVER_RSS_PARSE_PER_ROUND", default: "6", consumer: "tools/shared.mjs B.rssParsePerRound(发现轮 rss_parse 每轮调用帽;双宿主同源消费)", phase: "import-time" },
  // #199 交付B(P16 跨轮熔断):tools/breaker.mjs 旋钮(构造期读=轮次调用期);
  // state 面=DOCS_ROOT/ops/breaker.json 由 DOCS_ROOT 行派生,不另立行。
  { name: "OPS_BREAKER_THRESHOLD", default: "3", consumer: "tools/breaker.mjs(通道连续计数码失败开断阈;计数码闭集=channel_missing/channel_auth/quota;0=停用),拦 code=channel_open", phase: "call-time" },
  { name: "OPS_BREAKER_COOLDOWN_S", default: "21600", consumer: "tools/breaker.mjs(开断冷却秒,半开探活窗口;重开=新整窗无指数退避)", phase: "call-time" },
  { name: "OPS_BREAKER_PROBE_TIMEOUT_S", default: "600", consumer: "tools/breaker.mjs(#1632 评审 P2:half_open 探活过期秒,进程死在探活调用中间的滞留态过期后下轮重授探活;0=不检过期)", phase: "call-time" },
  // #490(第四轮评审卡 25)模型并发闸/退避旋钮:真读方=agent-v2/tasks/model-errors.mjs 两个
  // 小函数(单源;对拍扫描面同文件)。取值规则:非法值→缺省+一行 stderr 告警(model-round/
  // health-round 调函数取值,不直读 env)。
  { name: "OPS_MODEL_MAX_INFLIGHT", default: "2(轮内 2 路,给同账户其他工作留 1 路;2026-11-27 实测账户上限 3)", consumer: "agent-v2/tasks/model-errors.mjs maxModelInflight(健康轮 DEEP 子任务同时在途帽,spawnModelChildren 派发处分批)", phase: "call-time" },
  { name: "OPS_MODEL_RETRY_BACKOFF_S", default: "30", consumer: "agent-v2/tasks/model-errors.mjs retryBackoffS(模型单请求限流重试前退避秒;账户级 429/1302 不重试不走此钮)", phase: "call-time" },
  { name: "GH_TOKEN", default: "(gh CLI 自身凭证链)", consumer: "gh CLI 外部自读 + pipeline-core/tools/discovery.mjs web_read GitHub 直读(2026-12-08 起;token 只发 api.github.com;外部/盲区自读,对拍豁免)", phase: "call-time" },
  // PR3a 发现通道 web_search 引擎 = pi-web-access MCP(2026-10-24 用户令;pin 0.44.0):
  // 两名均外部自读(包/子进程,tools.mjs 不读,同 GH_TOKEN 豁免型)。
  { name: "JINA_API_KEY", default: "(无:未配则 jina 不入回退链,exa→duckduckgo 零配置起步)", consumer: "pi-web-access 包(外部自读;jina provider 可用性门)", phase: "call-time" },
  { name: "PI_CODING_AGENT_DIR", default: "~/.pi/agent", consumer: "pi-web-access 包(外部自读;web-search.json 路由配置指路,_round_env 物化进 ops 树)", phase: "call-time" },

// ── 票 A 契约收口(#607,2026-11-29 主会话裁):原表 v2 增键未回填的 9 行 ──
// 以上原 41 行一字未动;以下为 v2 生产已在读的真缺键(consumer=扫描实测读点)。
  { name: "OPS_DISCOVER_MONTHLY_CAP_CNY", default: "20", consumer: "agent-v2/tasks/budget-guard.mjs:67(发现轮月度帽 v2 分型键;票 A 契约收口,原表 v2 增键未回填)", phase: "call-time" },
  { name: "OPS_ADD_MAX_MODEL_CALLS", default: "60", consumer: "agent-v2/tasks/budget-guard.mjs:49(add 轮①模型调用帽;票 A 契约收口,原表 v2 增键未回填)", phase: "call-time" },
  { name: "OPS_ADD_WALL_CLOCK_S", default: "7200", consumer: "agent-v2/tasks/budget-guard.mjs:50(add 轮③墙钟秒;票 A 契约收口,原表 v2 增键未回填)", phase: "call-time" },
  { name: "OPS_ADD_SPEND_CAP_CNY", default: "5", consumer: "agent-v2/tasks/budget-guard.mjs:51(add 轮④花费帽;票 A 契约收口,原表 v2 增键未回填)", phase: "call-time" },
  { name: "OPS_GITHUB_FRESHNESS_TTL_MS", default: "(内置缺省 GITHUB_FRESHNESS_TTL_MS_DEFAULT)", consumer: "agent-v2/tasks/add-round.mjs:317(github 判例新鲜 TTL 覆盖;票 A 契约收口,原表 v2 增键未回填)", phase: "call-time" },
  { name: "OPS_V2_CRASH_AFTER_PHASE", default: "(空=不注入;测试故障注入:值=相位名时该相位 SIGKILL 自杀)", consumer: "agent-v2/tasks/discover-round.mjs crashHook / tasks/add-round.mjs crashHook(相位头 SIGKILL 自杀)/ run-add.mjs cliMain(--crash-after-phase argv 装载)/ run-discover-cli.mjs cliMain(--crash-after-phase argv 装载;#1370:代码迁 run-*-cli 后旧行号全漂,改指函数名不写行号;票 A 契约收口,原表 v2 增键未回填)", phase: "call-time" },
  { name: "OPS_V2_FAULT", default: "(空=不注入;测试故障注入面,值=budget_drift 触发 CLOSE 前漂移读数)", consumer: "agent-v2/tasks/discover-round.mjs:85(票 A 契约收口,原表 v2 增键未回填)", phase: "call-time" },
  { name: "OPS_V2_DB", default: "(缺省 DOCS_ROOT/ops/agent-v2.sqlite)", consumer: "agent-v2/db-path.mjs:16(v2 轮次库路径覆盖,测试隔离;票 A 契约收口,原表 v2 增键未回填)", phase: "call-time" },
  { name: "OPS_ADD_PYTHON", default: "(缺省主检出 backend/.venv/bin/python,经 git-common-dir 推算)", consumer: "agent-v2/run-add.mjs:56(add 轮沙箱解释器显式覆盖;票 A 契约收口,原表 v2 增键未回填)", phase: "call-time" },
  { name: "OPS_V2_DB_LOCK_HELD", default: "(锁代理 spawn 时打给业务子进程的「已持锁」标记;外部勿设)", consumer: "agent-v2/db-lock.mjs:154(withDbLock 已持锁判定;写点 db-lock.mjs:131 spawn env、lock-proxy.mjs:38 代理摘标;票 A 契约收口,原表 v2 增键未回填)", phase: "call-time" },
  { name: "OPS_V2_DB_LOCK_WAIT_S", default: "(缺席=手动侧等锁 0 秒当场拒;cron 侧旋钮,SHADOW-RUNBOOK.md:15)", consumer: "agent-v2/db-lock.mjs:143(waitSecondsFromEnv 等锁上限秒,变量下标读;票 A 契约收口,原表 v2 增键未回填)", phase: "call-time" },
  { name: "OPS_HEALTH_SITE_URL", default: "(cron 侧写死缺省演示域名,docker exec 不转发宿主 env,宿主侧设不了此键——旋钮只在容器内 cron 源码里可改;deploy/ops-cron-v2.sh)", consumer: "pipeline-core/pipeline/steps.mjs apiKeyProbeReading(#1892 API key 功能探针站点)", phase: "call-time" },
  { name: "OPS_V2_ROUND_ID_CLOCK_FILE", default: "(缺席=真钟;仅测试进程设,生产零设)", consumer: "agent-v2/round-id.mjs:83(clockSeamFromEnv 假钟文件,wait 拨假钟到下一分钟边界真钟零等待;读点透传 lock-proxy.mjs:55 heldRoundId;工单 #787 子测④真钟等边界顶穿杀帽的测试缝)", phase: "call-time" },
];
