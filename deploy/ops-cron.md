# ops 健康轮 cron 接线草案(P5 #167;安装=部署段,本文件只交草案+调用链文档)

> **节拍台账注(#550,2026-11-28)**:本文件自 #550 起兼收两节运维事实——§备份
> = 月轮镜像同步(备份在哪/怎么演练/怎么恢复)与§不在本仓里的节拍(服务器
> 上三件不入仓的定时任务)。只写事实,不含承诺;节拍现状全表见
> docs/reports/2026-11-26-arch-r4-landing/_prep/节拍现状-原始事实-20261127.md。

> **切流留档注(#364,2026-11-20)**:生产健康轮 cron 已切至 v2 直跑形 `deploy/ops-cron-v2.sh`(ops/agent-v2/run-health.mjs 接生产世界;#601 起 cron 不再提前算轮号,由薄壳 `--round-id-template` 在拿到 flock 之后、起引擎之前生成,撞号等下一分钟重试、3 次仍占 exit 18 弃跑——详见 `ops/agent-v2/round-id.mjs` 与 ENVELOPE.md 码表;**部署耦合硬约束(#601 返工 S5)**:宿主 crontab 跑的是宿主检出的脚本,引擎和薄壳在镜像里——新脚本必须配新镜像(只 pull 不重建 = 旧镜像的 node 不认 `--round-id-template`,每轮非零退出直到镜像重建);覆写 `IP_RADAR_OPS_AGENT_CMD` 时不要带模板旗标(带了两边轮号对不上)——详见 SHADOW-RUNBOOK §回退路径;操作单/回退/观察清单见 ops/agent-v2/SHADOW-RUNBOOK.md §已切流;**轮失败告警生效条件(#1578/#1590)**:告警模块 `ops/agent-v2/round-fail-alert.mjs` 在镜像里、cron 尾部接线在宿主检出的 `ops-cron-v2.sh` 里,两者都要更新才生效(只 pull 不重建时,失败轮只多一行「告警外发步骤失败(fail-open)」注记,退出码不变)。**itemize 推送补喂生效条件(#1580)**:模块 `backend/ipdb/_ops_cron_feed.py` 在镜像里、cron 尾步接线在宿主检出的 `ops-cron-v2.sh` 里,两者都要更新才生效(同 #1578 口径;dry-run 开关 `IP_RADAR_ITEMIZE_FEED_DRY_RUN=1` 设在容器 env,只报行数不落盘)。本文件的 v1 API 触发形 = crontab 回退参照留档;§gh_search 通道凭证(GH_TOKEN)判例仍适用后端触发的发现轮。
>
> **手触自 #558 走新引擎(2026-11-29 切桥;#558 返工改 2 校准回退说法)**:页面健康/发现轮经后端桥缺省命令走同一条 #583 薄壳链(lock-proxy → flock → v2 引擎,与 cron exec 行同路);撞窗由 #579 库锁挡(持锁冲突 exit 16 → 桥返 `db_locked`,页面显示「轮次进行中」),不再靠人工避窗。**本文件的 v1 API 触发形已无现役路径**(deploy/ops-cron.sh 不在仓,crontab 无此行):换回 v1 触发行只换触发器,引擎仍是 v2 同锁;真回退引擎 = 回退镜像,覆写 IP_RADAR_OPS_AGENT_CMD 指不回 v1(即使指回,轮号也对不上:桥按自己生成的轮号记账/取消/中止,v1 不认这个尾参、自造轮号)——详见 SHADOW-RUNBOOK §回退路径(#558 返工改 2)。

> **发现轮定频留档注(#367,2026-11-20)**:生产发现轮 cron = `deploy/ops-cron-v2-discover.sh`(每日 06:00 错峰;月帽独立键 `OPS_DISCOVER_MONTHLY_CAP_CNY` 缺省 ¥20;操作单/错峰注见 ops/agent-v2/SHADOW-RUNBOOK.md §已切流,cron 冻结面钉在 `ops/agent-v2/tests/ops-cron-v2-discover.test.mjs`)。本文件 v1 API 触发形自此仅剩手触/回退参照;§gh_search 通道凭证(GH_TOKEN)判例继续适用 v2 发现轮。
> **发现轮出口留档注(#384,2026-11-22)**:出口=GH issue needs-triage(达标候选开工单人裁,半自动时代入口;queue.md PROPOSE 行停写,开票 fail-soft 留痕 enqueue-issues.json;详见 ops/agent-v2/tools/enqueue-issues.mjs 头注与 SHADOW-RUNBOOK §已切流)。GH_TOKEN 判例同时服务本出口(容器 env 继承)。

触发链(C 稿 §5.1 定案;三小裁③:cron 首窗错峰——源更新凌晨 rebuild 高峰
不与健康轮抢车道。节拍现状:2026-12-06 C4 起 cron 行为 `30 4-23/8`,即
04:30/12:30/20:30 CET):

```
宿主 crontab(30 4-23/8 * * *  →  04:30 / 12:30 / 20:30;C4 2026-12-06 由 0 4-23/8 改)
  → deploy/ops-cron.sh(下文草案;docker exec 进容器,127.0.0.1:8000 回环)
    ① POST /api/auth/jwt/login(表单式 username/password,204 拿 ipradar_admin cookie)
    ② POST /api/ops/rounds {"type":"health","input":"cron 8h 节奏健康轮"}
       - 202(task_id)→ 完;进度 = 驾驶舱 SSE(/api/events task/task_log 事件,
         stderr [stage] 行透传,P5 #167 已核)
       - 409 eval_busy(车道占用)→ 退出码 0 + 跳过行写日志(**不排队**——健康快照
         无回填意义,下个 8h 窗口自然重来,C 稿 §5.1)
       - 其余非 2xx → 退出码非 0(日志行可见,不静默)
  → POST /api/ops/rounds → manager.start_ops_round 串行车道 → spawn
  → #412 后按轮型选入口(灰度开关退役,见下):health=pipeline.mjs 状态机宿主
```

## crontab 行草案(宿主 root)

```cron
# ipradar ops 健康轮(P5 #167;C4 2026-12-06 起 30 4-23/8,04:30/12:30/20:30 错峰);登录凭据在 /root/.ops-cron-env(chmod 600,不入仓)
30 4-23/8 * * * . /root/.ops-cron-env && /opt/ip-lookup-tool/deploy/ops-cron.sh >> /var/log/ipradar-ops-cron.log 2>&1
```

`/root/.ops-cron-env` 内容形状(值=服务器本地秘密,绝不入仓;与 Caddyfile/
docker-compose.override.yml 同一处置律):

```sh
export OPS_CRON_EMAIL="ipradar_admin"
export OPS_CRON_PASSWORD="<服务器本地设置>"
```

## 调用脚本草案(deploy/ops-cron.sh;部署段落位后 chmod +x)

```sh
#!/usr/bin/env bash
# ops 健康轮 cron 触发(P5 #167 草案;只触发不拥有状态——车道/预算/同型在飞
# 门在 POST /api/ops/rounds 服务端,cron 侧不重实现)。409=跳过留痕退出码 0。
set -u
CONTAINER="${OPS_CRON_CONTAINER:-ip-lookup-tool-ipradar-1}"
: "${OPS_CRON_EMAIL:?需 /root/.ops-cron-env 提供 OPS_CRON_EMAIL}"
: "${OPS_CRON_PASSWORD:?需 /root/.ops-cron-env 提供 OPS_CRON_PASSWORD}"
echo "[$(date -Is)] ops-cron: 触发健康轮"
JAR=/tmp/ops-cron-cookie.$$; trap 'rm -f "$JAR"' EXIT
# ① 管理登录(表单式;204 + Set-Cookie ipradar_admin;判例=2026-10-23 #160 部署验收)
docker exec "$CONTAINER" curl -sS -o /dev/null -w '%{http_code}' \
  -c /tmp/ops-cookie.$$ -X POST http://127.0.0.1:8000/api/auth/jwt/login \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode "username=$OPS_CRON_EMAIL" \
  --data-urlencode "password=$OPS_CRON_PASSWORD" > /tmp/ops-login.$$ 2>/dev/null
# 注:cookie 落容器内 /tmp/ops-cookie.$$(容器内续用);JAR 变量为宿主清理占位
code=$(docker exec "$CONTAINER" curl -sS -o /tmp/ops-body.$$ -w '%{http_code}' \
  -b /tmp/ops-cookie.$$ -X POST http://127.0.0.1:8000/api/ops/rounds \
  -H 'content-type: application/json' \
  -d '{"type":"health","input":"cron 8h 节奏健康轮(P5 #167)"}')
case "$code" in
  202) echo "[$(date -Is)] ops-cron: 已受理 $(docker exec "$CONTAINER" cat /tmp/ops-body.$$ 2>/dev/null)"; exit 0 ;;
  409) echo "[$(date -Is)] ops-cron: 车道占用(eval_busy),本轮跳过(不排队,下窗自然重来)"; exit 0 ;;
  *)   echo "[$(date -Is)] ops-cron: 非预期状态码 $code $(docker exec "$CONTAINER" cat /tmp/ops-body.$$ 2>/dev/null)"; exit 1 ;;
esac
```

(草案形状注:登录与触发两跳均在容器内回环完成——凭据不出容器网络面;脚本细节
容器内 /tmp/ops-cookie.$$ 与 /tmp/ops-body.$$ 用毕即删(curl --next 或 && rm;部署段实测定稿)。
如 cookie 传递在部署段实测定稿,以「登录 → 带 cookie POST → 409 即零成本跳过」
三断言为验收面。)

## gh_search 通道凭证(GH_TOKEN;PR #177 工具通道修复)

判例 docs/ops/precedents/2026-10-24-discover-dual-channel-dead:生产 discover 轮
gh_search 双通道全灭,一面 = 容器无 gh(镜像面,已随 Dockerfile 装 CLI 修复);另一面
= 凭证缺失(gh 匿名撞鉴权墙)。凭证经 docker-compose.override.yml 的**映射式 env 段**
注入服务器(与 `IP_RADAR_REBUILD_SUBPROCESS` 同段;override 不入仓,与 Caddyfile 同
处置律):

```yaml
services:
  ipradar:
    environment:
      IP_RADAR_REBUILD_SUBPROCESS: "1"        # 既有行(同段示例)
      GH_TOKEN: "github_pat_<服务器本地秘密>"   # gh CLI 自读 + discovery.mjs web_read GitHub 直读(token 只发 api.github.com;契约表豁免面)
```

- **粒度建议**:fine-grained PAT,除自动开票所需的本仓 Issues 读写外不加权限
  (`gh search` 面无需写权限与私仓授权;同一个 `tool_keys.github` 也注入给开票出口,只读
  令牌开不了票)。web_read 的 GitHub 直读会把 token 可见的内容带进模型上下文,别给
  私仓权限(2026-12-08 终审修批 S-9 补记,复审 P2-B 改措辞)。token 整体不是
  `[A-Za-z0-9_]` 时(比如粘贴带进了换行)不会发出去,只在转录行尾记「形状不合法未带」,
  这时按匿名 60 次/小时跑。凭证泄漏面控制:
  服务器本地 override chmod 600,永不入仓、永不入日志/台账/裁决包(提示词脱敏律;
  gh 失败结果单只携带 stderr 摘要,不含令牌)。
- **失败面**:凭证缺失/失效 → `channel_auth` 分类结果单(二进制缺装才归 channel_missing;tools.mjs
  classifyChannelError;文案自带下一步),模型侧直接人裁区不重试——修复属部署动作,
  勿轮内自纠。

## web_search 引擎与通道凭证(pi-web-access;PR3a 发现通道薄工具)

发现通道三件之一 web_search 已由 **pi-web-access**(2026-10-24 用户令「用
pi-web-access 实现网络搜索」,https://pi.dev/packages/pi-web-access;镜像内
pin 0.44.0,ops/package.json + Dockerfile npm ci 自动带入)驱动:多 provider
网络搜索 + 智能回退链,**零配置一发即活**(链首 keyless Exa——2026-12-08
服务器出口实测后取代旧缺省 DuckDuckGo)。工具契约面不变(归一 SERP/每轮预算/失败四码结果单)。

### provider 路由(配置单源:web-search.json 物化)

桥侧 `_round_env` **每次 spawn 现读物化** ops 树 `web-search.json` +
`PI_CODING_AGENT_DIR` 指路(auth.json 同型判例):回退链
`exa(免 key,零配置链首)→ duckduckgo(keyless,零配置)→
jina(可用性 = jinaApiKey/JINA_API_KEY,充值/配置后自然入链)`;degoog
公共实例不入链(`site:` 类查询限流时空结果当成功 = 假零)。旧裁「零配置
Exa MCP 需运行时拉起外部进程」的前提在 0.44.0 已不成立(免 key 走
mcp.exa.ai 普通 HTTPS POST;2026-12-08 服务器出口实测裁定)。改完即生效,
无需重启/重部署。

### 流内 internal 事件读数(#1187)

流式端点(`POST /api/query/stream`、`POST /api/upload/stream` 都覆盖)崩溃时在
流内回 HTTP 200 + `code=internal` 事件,信封退出码与 traceback 都看不见。健康轮
cron(`deploy/ops-cron-v2.sh`)在触发引擎前先 `docker logs --since 24h` 数一遍
`code":"internal` 出现条数(ipradar 是容器 → docker logs;Caddy 是宿主服务,
journalctl 读不到容器日志),落 `ops-cron.log` 一行「近 24h 流内 internal 事件
N 条」(N=0 也报,与其他读数行同格式);非零时再落一行异常行。后端已随 #1187
落日志(2026-12-16):批量流五条退路与全局 500 处理器在发 internal 出错终态时
同点多写一行 `code":"internal` 结构化日志,该计数有效——grep 条数 = 近 24h
流内 internal 事件 + 非流接口未处理 500(main.py 全局 500 处理器同子串);#1362 起读数失败(docker logs / 并流 / grep 自身出错)时计「unknown 条」而非 0,不告警,原因行带 `ops-cron-v2:` 前缀落在同一日志;
ops 接口显式抛的 `ApiError(internal)` 不落日志、不计入;排查时看行里
有没有 `stream internal event` 前缀区分。

### 派生文件写口(web-search.json / auth.json;#977)

这两个文件由后端单口物化(`ipdb._ops_rounds.materialize_derived_files`),
三个触发点:后端启动(lifespan)、保存 agent 配置(`PUT /api/ops/agent-config`
与 `DELETE /api/ops/agent-config/keys/{kind}/{key_id}` 写盘成功后)、后端
拉起一轮(spawn 前的 `_round_env`)。cron 脚本(`deploy/ops-cron-v2*.sh`)
**只读不写**:`docker exec` 直跑引擎,只设 `PI_CODING_AGENT_DIR` 指路,引擎
自读这两件——所以页面上改模型 / 配 key / 删 key 之后不必从页面触发一轮,
下一个定时窗自然生效。注意物化是**整个重写**:只要配置里有任意一把
api key,启动 / PUT / DELETE / 拉轮都会按配置重写 `auth.json`,手工放的
其他家条目不保留(物化的既有语义,本票把它提前到页面第一次存 key)。
在页面上删掉最后一个 api key 时,后端会删掉过期的 `auth.json`(引擎默认
会读它,不能让已删凭证继续生效);启动时**不动来源不明的文件,只告警**
——手工放的 `auth.json` 是 cron 凭证预检(缺件跳轮)的通过条件,零 key
而文件在盘时日志里会给一句「来源不明,可能是手工放的;不需要就手动删
除」。另注:cron 预检跳轮文案里的「下窗自愈」在删掉最后一个 key 之后
不成立——不配 key 就不会重物化,得重新配 key(页面或手改盘)。已知局限:
`tool_keys.github`
(GH_TOKEN 注入)只在后端拉起的那条路上生效,定时轮只认容器环境变量
(继承不摘,#364 裁定)。

### jina key(可选,入回退链;agent-config tool_keys 扩槽)

UI 配置面属后续批,当前经 API 配(管理登录后,容器内回环):

```bash
curl -X PUT http://127.0.0.1:8000/api/ops/agent-config \
  -H 'content-type: application/json' -b /tmp/ops-cookie.$$ \
  -d '{"tool_keys": {"jina": "jina_<服务器本地秘密>"}}'
```

- **出参遮蔽**:GET/PUT 回显只 `{configured, tail4}`(沿 api_keys 面);完整 key
  永不回显、永不入错误消息/日志/台账/裁决包(1113 纪律;失败结果单只携状态码
  /stderr 真因摘要,不含令牌)。值非空校验(空串 422);槽闭集 {"jina"}。
- **实测事实(2026-10-24,两行为勿写反)**:r.jina.ai(web_read 的 Jina 分支)裸调用无
  Authorization 正常,带欠费 key 反 402——Jina 分支恒不带 key,无需配置;
  s.jina.ai(现作为 jina provider 经 pi-web-access)需 key:欠费 → quota 结果单
  (账户面:充值或窗口恢复后自然可用,模型侧人裁区不重试),缺配不入链不报错。
  2026-12-08 起 web_read 另有 GitHub 直读分支:GitHub 仓库/blob/tree 三类页直读
  api.github.com 与 raw.githubusercontent.com,带 GH_TOKEN(只发 api.github.com);
  其余 URL 仍走 Jina。Jina 回 200 但正文带「Target URL returned error」警告行时,
  目标站的状态码记 `http_error`,不计入熔断(熔断只收部署级/账号级持续证据,
  2026-12-08 终审裁定);r.jina.ai 自己回的 403 仍归 `channel_auth` 且计熔断。
- **部署段真网验(待办)**:web_read 一发(Jina 分支无 key 应通;GitHub 仓库页直读
  一发);web_search 一发(零配置 exa 链首应活;充值后再验 jina 入链)。

## FROZEN 鉴权矩阵核对(新触发源登记)

- cron 是**新触发源**,不是新路由:走既有 `POST /api/ops/rounds`
  (`_ADMIN_DEPS` = require_admin_configured + current_superuser 超管 cookie 面,
  FROZEN 矩阵零变更,**无需任何路由改动**——本票未实施也不需实施路由变更)。
- 登录凭据 = 既有 admin 账号(ipradar_admin);建议部署段为 cron 单独建只用于
  触发的超管账号或复用现有,秘密只落服务器本地 env 文件。
- 回环(容器内 127.0.0.1)+ `IP_RADAR_PUBLIC_DEMO=1` 演示守卫互不干扰
  (守卫只作用于匿名公网面;已登录 cookie 走真实鉴权依赖)。

## 入口演进(#412 灰度开关退役 → #599 切桥 → #559 旧引擎退役)

- 健康轮/发现轮入口自 #599 起都是同一条 v2 薄壳链(`lock-proxy.mjs` → flock →
  `run-health.mjs` / `run-discover.mjs`,按轮型选);本节原「按 v1 入口按轮型选」内容
  已随旧引擎退役(#559)作废,历史见 git log。
- 遗留部署面:服务器 docker-compose.override.yml 里的 `OPS_PIPELINE=pipeline` 行
  在新代码下无人读取(纯惰性残留),下次改 override 时可顺手删除;不删不影响行为。
- 测试入口(#412 单包):`cd ops && npm test`(canonical);旧写法 `cd ops/agent-v2 && npm test` 靠 npm 向上找包根同样能跑(2026-11-23 实测 305/304/0 红/1 跳),别依赖。
- 模型步面(#170,不变):生产/cron 轮(无 `--fixtures`)真 provider——TRIAGE/SYNTH=
  `OPS_MODEL_HEALTH`(缺省 glm-5.3-flash),DEEP=`OPS_MODEL_DISCOVER`(缺省 glm-5.3);
  手测/重放带 `--fixtures` 则 faux 零成本。
- 留档落后读数(#1046 H5,判法 #1141 已合):PROBE 读
  `<OPS_DATA_DIR>/hash-retention/_lag.json`,连着失败(连续失败次数 `fails` ≥ 2)
  或首败时刻 `since` 超过 24 小时的源写进 summary 与轮报告;旧格式登记(没有
  `since`/`fails`)兜底按登记时刻超 24 小时判。旧「登记时刻超 24 小时」判法
  已废:登记时刻(at)是最近一次归档失败的时刻,每次失败都覆盖,天天失败的
  日更源年龄恒在 0–24 小时,基本报不出来(#1193 终审改文档,#1141 改代码)。
- 留档状态读数(#2000):PROBE 调容器内 `python3 -m ipdb._hashretention status --json`,结果写进
  `01-probe-summary.json` 的 `retention_status`。`archive` 子命令是归档子进程车道的内部命令(#2195 原型,
  开关 `IP_RADAR_RETENTION_ARCHIVE_SUBPROCESS` 缺省关),运营轮不用它,只用 `status --json`。判据是后端 `_hashretention/_layout.py` 的 `lag_kind`,与
  db-status warnings、`/api/sources` 的 `retention_lag` 同一个函数:落后超过 30 分钟(`LAG_GRACE_S`)、
  归档中断(有在途登记但归档进程已不在)、进行过久(在途超过 2 小时,`ROUND_TOO_LONG_S`)三种状态让
  结论档至少「看一眼」,并在「要你看的事」逐源一行;归档在途(IN-FLIGHT)与 30 分钟宽限内(GRACE)
  不算红。只报不处置——不自动补播、不重启。命令行读不了(起不来 / 超时 / 输出不是 JSON / 留档目录
  不可用)只在「这轮查了什么」写一行「读不了」,不改结论档。上一条 `_lag.json` 读数保留:它报的是
  归档失败登记,与本条的纪元比对是两种信号。
- 回滚 = 镜像回退(回滚代码版本;旧 env 开关回滚面与 v1 boot resume 恢复面已随
  #559/#608 删除——boot 只做 v2 孤儿轮 display-only 扫描,不自动续跑)。
- 运行验收(不变):驾驶舱 SSE 可见 `[stage] PROBE start` 行族;结果单形状见
  `ops/agent-v2/ENVELOPE.md`。

## 部署段清单(本票不做,登记待办)

1. 服务器落 `/root/.ops-cron-env`(chmod 600)+ `deploy/ops-cron.sh`(chmod +x);
2. crontab 安装上文行(先手动 dry 一轮验证 202/409 两态);
3. ~~docker-compose.override.yml 增 `OPS_PIPELINE=pipeline`(灰度,待用户裁)~~
   (#412 灰度开关退役:健康轮已按轮型选入口,该行如已配则惰性无害,可顺手删。)**前置条件更新(#170):真 provider 已接线落地(fixtures 面=faux/运行面=真调用 flash+glm-5.3,预算三闸真面同执法,选择逻辑纯函数+零网络单测)——原「模型步无条件 fauxProvider」禁令解除;剩余前置=生产段真 provider 冒烟一轮(A 引用不抄录/门全过+预算门实测数字入台账)+用户裁**(另注:真面 DEEP 微探针工具=下票,真面深验 confirmed/refuted 不可立证——verdict 预期 unresolved 占比高,GLOSSARY「微探针」缺口注记);
4. `/var/log/ipradar-ops-cron.log` 轮转(logrotate 或按大小截断);
5. (可选)生产 ops 树种子 `rules/suppressions.json`:拷 docs 仓规则件或空库 `{"version":0,"rules":[]}`。注:缺席=合法零规则态(与 _ops_review 同口径;首轮 VERIFY 零抑制照常过,首条规则经 RETRO 候选→四键采纳自动建形)——种子仅为带 R12/R7 起步,非必需(审后修 P1 改口径后死锁已除);
   注(#170 审 P2-3):真面轮 crash 后 boot 会自动 resume 缺工件步(有界:每轮一次/仅缺工件步/#167 三规则)——无人值守时可能再花少量真钱,预算门 0.05¥ 硬拦,知悉即可;
6. 生产段验收门(spec #161,部署后逐项收口,勿灭失):①P2 影子轮 N≥3(legacy 与 pipeline 并行,报告对照一致)②P3 三节报告影子对照 ③P4 剧本=人为停一个真源→条目经四键走查 ④首轮 RETRO 候选 ≥1 经采纳后下轮 VERIFY 生效(闭环)。

## 备份 = 月轮镜像同步(#550,2026-11-28)

全项目唯一的自动异地副本(范围 = LMDB 源数据;SQLite 热拷贝可能撕裂,
不在验证范围,#550 评审建议改7)= 月轮 `scripts/monthly_eval.sh`
定期把生产数据卷 rsync 到**开发机主检出**的 `.eval-prod-data/`(经
`backend/ipdb/_eval/gate_mirror.py` SYNC_FACES 三面:主卷 + truth-v2 周快照面
+ honyport 日 CSV 面;触发 = 开发机 systemd 用户定时器
`ipradar-monthly-eval.timer`,每月 1 日 10:00 随 `RandomizedDelaySec=10min`
内随机延迟触发;镜像实际尺寸 2026-12-24 `du -sh` = 9.2G,旧注释「约
55GB」作废)。在此之前它只被当评估镜像,
没有被声明成备份——本节就是声明。

- **演练 / 试跑必须带不发布开关(#1933)**:手工整轮演练或试跑月轮时
  必须带 `--no-publish`(或环境变量 `IP_RADAR_MONTHLY_NO_PUBLISH=1`,
  两者等价):腿照跑、工件照写本地,但不向生产卷 rsync 报告、不写
  生产 eval-heartbeat,开头与结尾有醒目「未发布(NO_PUBLISH)」行
  (开头一行逐字「未发布(NO_PUBLISH)」,跳过行与结尾行是「…未发布
  NO_PUBLISH…」写法;journal 里按 NO_PUBLISH 这个 token 三行都能搜到)。
  值写错(如 ture)= **整轮不起跑**:校验在参数解析前,退出码 1、零本地
  工件、不连生产、心跳不刷新;systemd 路径下非零退出触发
  `OnFailure=ipradar-lark-alert@` 发 Lark 告警,收到告警按这个对号。
  **不发布 ≠ 本地无痕**:工件照写共享报告目录树 `backend/data/eval/monthly/`
  (与正式月轮同根,下一轮正式月轮的 temporal / audit 读历史会多看到这一
  轮;工件本身无「未发布」标记,只有标准输出里有;共享镜像
  `.eval-prod-data` 也会被演练刷新——推送按 `-newermt` 选件,演练件不会被
  捎带推上生产)。
  2026-12-24 事故:FACE_COMPARE=1 手工演练没带开关,逐源 verdict 件 /
  model JSON 被推上生产卷 eval/monthly/ 且刷新了心跳,演练产出混进
  生产评估读数面。

- **备份在哪**:开发机主检出 `/home/huxiao/dev/pi-ip-lookup-tool/.eval-prod-data/`
  (2026-12-24 实测 `du -sh` = 9.2G;已 gitignore)。缺一档的上界
  = 一周:镜像同步已从月轮拆出(用户级 `ipradar-mirror-sync.timer`,
  每周一 03:30,#752;月轮本体每月 1 日仍全量跑一轮三面),最多丢一周增量。alerts.db、ops sqlite、eval 报告都在
  生产卷里,随主卷面一起进来(SQLite 是热拷贝,可能撕裂,不在演练验证范围;
  哈希留档索引 `hash-retention/index.lmdb` 同样每轮原地写(#1046),也是热拷贝
  可能撕裂——演练对它只做对账,读不出时报具名失败行,不算恢复路断)。
- **怎么演练**:#1213 起已挂进月轮自动腿:月轮(`scripts/monthly_eval.sh`,
  触发 = `ipradar-monthly-eval.timer`)在镜像三面同步 + `mirror-check`
  manifest 守卫之后自动跑一次恢复演练腿(`scripts/backup_rehearsal.py`,
  数据目录与其他腿同源 `.eval-prod-data`),证明「镜像目录当数据目录起一个
  只读查询进程」这条路每月都通。腿尾行 `REHEARSAL ok` = 恢复路通;不达标
  或起不来(如缺 lmdb 库)= 演练腿 rc=1 → 月轮结尾退出码非零 → systemd `OnFailure=ipradar-lark-alert@`
  同一条 Lark 告警出声(与月轮其他腿红、健康轮 cron 信封退出码非零同一条
  「非零退出」通道;明细在腿日志 `backend/data/eval/monthly/logs/rehearsal-*.log`
  与 leg-status 工件)。人工补跑(解释器须带 lmdb,即 backend venv):

  ```sh
  backend/.venv/bin/python scripts/backup_rehearsal.py .eval-prod-data
  ```

  脚本核对三样(#550 评审建议改7 收紧后):①每族 `<base>.lmdb.ptr` 指向的纪元
  env 只读打开成功;②随机抽 20 个地址真查(v4/v6 族都入池,`ipdb._registry.load_db`
  + lookup,只读,全程 `IP_RADAR_POOL_CHILD=1`;查到的地址全不带证人/陈述判失败);
  ③每族 `.count` 旁证与 LMDB env 实际键数逐一对账。哈希留档索引族
  (`hash-retention/index.lmdb`,#1046)算一族:对账数 `stats` 子库条数
  与 `.count` 对,排除出随机抽样(它的键是哈希不是地址)。另打印一行
  「注册表 LMDB 源数 ↔ 镜像族数」供人比对。尾行 `REHEARSAL ok` = 恢复路通;
  非零退出 = 不达标项逐条具名,或演练腿自己起不来(腿日志尾行是 Python 报错栈)。
- **怎么恢复**:已验证的只有演练脚本的进程内查询(上面的脚本);容器级启动
  **没演练过**——要验证先把镜像目录拷一份、去掉只读再试(SQLite `:ro` 挂载下
  打不开,见 MANUAL「备份与恢复」):

  ```sh
  docker run -e IP_RADAR_DATA_DIR=/data -e IP_RADAR_POOL_CHILD=1 \
      -v /path/to/.eval-prod-data:/data:ro <镜像> # 只读验证;转正时去 :ro
  ```

  注意(#550 评审必须改4 措辞):镜像只读使用时**除两处条件写外零写**——
  `IP_RADAR_POOL_CHILD=1` 只挡 `cleanup_stale`/`drop_staging`(`_lmdb.py:466`、
  `:504`);`infra_services` 投影 csv 内容与代码不一致会重物化
  (`backend/ipdb/_sources/infra_services.py:88-94`),`stopforumspam` 会删旧 .txt
  (`backend/ipdb/_sources/stopforumspam.py:83-106`)。**转正为生产数据目录时必须
  去掉只读挂载**(引擎 rebuild 要建新纪元目录)。不写服务器操作步骤以外的承诺:
  恢复到哪台机器、用什么镜像 tag,届时人裁。

另:`scripts/fusion_replay_gate.py` 是没有节拍的手动工具(融合回放门,按需手动
跑;无 cron/timer,#550 评审裁决保留)。

## 月轮评估的采样面开关与回滚(#1674,2026-12-24)

评估侧(哨兵、`--all`、readout 的键集快照)要从源原始文件里抽一批候选地址,
抽法叫「采样面」。2026-12 起缺省是**解析器面**(按源真正入库的网段取地址,
`member_networks()`);此前缺省是**旧面**(正则从全文抽 IP)。
开关 `IP_RADAR_EVAL_PARSER_FACE`:`0` / `false`(大小写不敏感)= 回旧面;
`1` / `true` = 解析器面;不设或写成别的值 = 解析器面。定义只在
`backend/ipdb/_eval/corpus.py` 的 `parser_face_enabled` 一处。

- **跟着变的**:月轮所有腿、`python -m ipdb._eval --sentinel`(新源物化
  `materialize_source.sh` 的哨兵步)、管理后台的单源评估端点。线上查询不读它。
- **运行期回滚(月轮)**:给用户级单元加一个 drop-in,不改编排脚本:

  ```sh
  mkdir -p ~/.config/systemd/user/ipradar-monthly-eval.service.d
  cat > ~/.config/systemd/user/ipradar-monthly-eval.service.d/10-parser-face-rollback.conf <<'EOF'
  [Service]
  Environment=IP_RADAR_EVAL_PARSER_FACE=0
  EOF
  systemctl --user daemon-reload
  systemctl --user show ipradar-monthly-eval.service -p Environment | tr ' ' '\n' | grep PARSER_FACE
  # 期望一行:IP_RADAR_EVAL_PARSER_FACE=0
  ```

  撤销回滚 = 删掉上面这一个文件(写全路径删,不用通配),再 `daemon-reload`。
  回滚期间手敲的哨兵 / 物化命令自己带上同一个变量:
  `IP_RADAR_EVAL_PARSER_FACE=0 bash scripts/materialize_source.sh <源名>`。
- **看本轮实际用的面**(#2017, 2026-12-26): 月轮 journal 的开头有一行 `face:`,
  跑腿之前就打, 取自主腿将拿到的同一份环境:
  `journalctl --user -o cat -u ipradar-monthly-eval.service --since '<日期> 09:55' | grep '^face:'`。
  排定轮应写「解析器面(主腿; IP_RADAR_EVAL_PARSER_FACE=<未设>)」。另外两处读法是
  月报文末「采样面口径」节首行、键集快照 `keysets/<run_id>/meta.json` 的 `face` 键
  (`parser` / `regex`); 三处对不上, 先查有没有回滚 drop-in。
- **和对照腿互斥**:回滚 drop-in 在的时候不要开 `FACE_COMPARE=1`——对照腿的
  「旧面补跑」本来就设了 `IP_RADAR_EVAL_PARSER_FACE=0`,两边会变成同一个面。
- **手工演练带不发布开关(#1933)**:手工跑整轮对照(2026-12-24 事故的
  起因就是 `FACE_COMPARE=1` 演练)必须带 `scripts/monthly_eval.sh
  --no-publish`(见上「备份」节的演练段);不要把
  `IP_RADAR_MONTHLY_NO_PUBLISH=1` 写进 drop-in 或 `alert.env` 当常设 ——
  正式月轮会退出码 0、静默不发布,可查的只有 journal 里的未发布头行与
  35 天心跳告警。
- **代码回滚**:revert 翻缺省那一个提交(缺省翻新面与显式关值在同一个提交里);
  回滚后 `IP_RADAR_EVAL_PARSER_FACE=0` 仍然等于旧面(不认识的值走缺省)。
- **键集目录不要混**:对照期两面各有一个键集目录(主面 `keysets/`,旧面
  `compare/keysets-regex-face/`);长记忆列表按目录推,回滚后接着用旧面那个,不合并。
- **单元内存帽与超时(#2368,父票 #2339,2027-01-02 裁)**:源件
  `ops/agent-v2/bench/evolution/ipradar-monthly-eval.service` 的 `[Service]`
  带 `MemoryAccounting=yes` / `MemoryHigh=9G` / `MemoryMax=12G` /
  `MemorySwapMax=4G` 与 `TimeoutStartSec=12h`(1 月轮峰值 10.36 GiB,T1+T2
  修法后预期 ≈8 GB;超时盖慢日子 ≈8h46m)。装机时(装机步骤见
  `docs/agents/working-rules.md`)要把这几行同步进
  `~/.config/systemd/user/ipradar-monthly-eval.service` 装机副本再
  `daemon-reload`;核对四值:
  `systemctl --user show ipradar-monthly-eval.service -p MemoryHigh -p MemoryMax -p MemorySwapMax -p TimeoutStartUSec`。
  #2339 OOM 后手工加的内存帽 drop-in 已全清(2027-01-02):一处是运行时
  `/run/user/1000/systemd/user.control/ipradar-monthly-eval.service.d/50-MemoryMax.conf`
  (原 11 GiB,重启即失;删除时内容已被空值 set-property 改写成
  `MemoryMax=infinity`);另一处是持久的
  `~/.config/systemd/user.control/ipradar-monthly-eval.service.d/50-MemoryMax.conf`
  (10 GiB,重启不丢,#2339 当时的发现)——清法是删掉这两个文件再
  `daemon-reload`;用 `systemctl --user set-property … MemoryMax=`(空值)清不掉,
  它只会把 conf 写成 `MemoryMax=infinity`,照样盖单元文件——而 infinity 的
  drop-in 等于把源件里的 12G 帽整个摘掉。若再现按同法清,
  清完用上面 show 核对四值(drop-in 属性会盖单元文件)。

## 不在本仓里的节拍(#550,2026-11-28)

服务器(root@203.88.116.84;2026-11-29 由 203.88.124.85 迁来,旧机保留期未定)root
crontab / systemd 里三件定时任务不在本仓,
仓内零引用(rg 核实);只记事实备查,不改任何服务器文件。按票面(#550)只记
上面三件;服务器还有 weekly_snapshot(`/opt/ip-truth-capture`,周日 04:17)、
honyport 四行(2026-12-03 已停,原文备份在旧机 `/root/crontab.backup-20261203.txt`)、
`ops-cron-v2-discover`(06:00)、docker prune(每月 1 日 05:00)、
acme.sh 等,见原始事实件。原始事实采集 2026-11-27
(`_prep/节拍现状-原始事实-20261127.md`;2026-12-17 ssh 复核:健康轮行
`30 4-23/8 * * * /opt/ip-lookup-tool/deploy/ops-cron-v2.sh`,ipradar-blocklist.timer
下次触发 22:30 CET)。

| 节拍 | 做什么 | 什么时候跑 | 文件在哪 | 坏了去哪看 |
|---|---|---|---|---|
| `glm-anchor.timer` | 仓内无引用,用途要看服务器侧 unit 文件(`systemctl cat glm-anchor`);名字与 GLM 模型面锚点冒烟相关(仓内有同族工具 `scripts/glm-smoke.py`,是否同一件事未核) | 每天 00:00 CET | 服务器 systemd system unit(glm-anchor.service/.timer) | `systemctl status glm-anchor` / `journalctl -u glm-anchor` |
| `upstream-probe` | 仓内无引用,用途不明(名字指上游探测);脚本在服务器 `/root/upstream-probe/probe_round.sh` | 每小时第 17 分(root crontab `17 * * * *`) | 服务器 `/root/upstream-probe/probe_round.sh` | crontab 该行无重定向,失败走 cron 邮件;脚本自身日志去 `/root/upstream-probe/` 里找 |
| `ipradar-blocklist.timer` | 黑名单导出器:独立仓 `/opt/ip-radar-blocklist`,日更产物发 GitHub Release(消费端与引擎共用同一套打分代码;断更成因与恢复步骤见 `docs/research/2026-11-24-blocklist-scan-export-spec.md` §7(约第 140-147 行)) | 每天 22:30 CET = 21:30 UTC(C4 2026-12-06 由 22:00 CET 改;systemd system timer) | 服务器独立仓 `/opt/ip-radar-blocklist` | `journalctl -u ipradar-blocklist`;产物新鲜度查 GitHub Release 最新日期(2026-11-16→11-25 有过一次断更) |
