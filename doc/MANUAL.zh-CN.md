# IP Radar — 使用手册

[English](MANUAL.md) | **简体中文**

本手册面向已经(或即将)部署 IP Radar 的人:怎么查、怎么读懂返回结果、怎么用管理台、完整的 API 清单,以及日常运维。安装步骤与项目介绍见 [README](../README.zh-CN.md),数据源目录在[本手册的附录](#附录数据源清单与致谢)——本手册是 README 链接过来的深度参考。

IP Radar 不向任何线上服务要情报,也不把你要查的东西交给第三方。唯一的外发是本实例自己部署的递归解析器发出的域名查询:每天一轮,只查情报源列出的域名和 URL 的主机。每条解析记录都带着查询时间、回答的解析器和答案;原始记录原样保留,随时可以回算。

以下示例均假设默认部署:单容器跑在 `http://127.0.0.1:8000`,数据落在 `ipradar-data` 卷。截图取自英文深色主题;界面另有简体中文、繁體中文与浅色主题(右上角切换)。

## 目录

- [1. 首次启动](#1-首次启动)
- [2. 查询](#2-查询)
- [3. 读懂结果](#3-读懂结果)
- [4. 导出](#4-导出)
- [5. 管理台](#5-管理台)
- [6. 源生命周期:加 → 评 → 调](#6-源生命周期加--评--调)
- [7. API 参考](#7-api-参考)
- [8. 故障排查](#8-故障排查)
- [9. 运维](#9-运维)
- [10. 周边生态](#10-周边生态)
- [附录:数据源清单与致谢](#附录数据源清单与致谢)

## 1. 首次启动

`docker compose up -d --build` 之后,容器几秒内即可访问--但还没就绪。首次启动会把全部无 key 源（97 个源中的 88 个）下载并构建成数百万条记录。你会看到:

- **顶部进度横幅**实时跟踪无 key 源的下载/构建进度,构建完成后横幅消失。
- **查询在无 key 源构建完成前保持关闭。**在此之前,查询返回 `503` 与 `X-IPRadar-Reason: warming`——工具拒绝在半成品数据集上给判定。这是刻意的:绝不在残缺证据上出结论。
- **按 RAM 分档的安全窗口**(6 GB 以下 30 分钟、12 GB 以下 20 分钟、其余 15 分钟)保证构建卡死也不会把查询永久锁住——窗口过后,容器以现有覆盖度开闸。需要的话用 `IP_RADAR_COLD_START_TIMEOUT`(秒)覆盖。
- **后续启动几秒内从 `ipradar-data` 卷加载。**冷启动只发生一次。

**哈希留档补播(可选开关)。**恶意文件哈希类源(键型声明含 hash)的证据索引纪元推进后,后端会自动补播哈希留档(缺省开)。设 `IP_RADAR_RETENTION_CATCHUP=0` 关成「只报不补」——状态接口照常报「哈希留档落后」,不再按纪元自动补播;归档改在每次重建提交后就地做(#2327),只是不靠独立补播轮。首次部署建议先关着:确认没有历史上中断的归档轮(R1)后再在低峰期打开;打开后的补播期间,其它声明文件哈希型的源的归档会在留档锁上最多等 10 分钟再报一次可自愈的 RetentionBusy,所以要挑低峰。归档轮自身每提交一批就让一次锁(`IP_RADAR_RETENTION_YIELD=0` 关回全程独占),等锁的归档插进去先做、本源拿回锁接着跑,已提交的批不重算;让渡窗口里状态接口给该源标「让人,等锁」,不算卡死也不算落后;归档轮也可以挪到子进程跑(原型,#2195):设 `IP_RADAR_RETENTION_ARCHIVE_SUBPROCESS=1`(恰好 1 才开,缺省关,翻缺省等所有者裁)后,补播的每一源改由 `python -m ipdb._hashretention archive` 子进程跑、主进程只监督,归档期间不再开主进程留档写环境,留档行不再被静默丢;`archive` 是归档子进程车道的内部命令,一般不手敲;#2327 起归档轮不再在重建车道里跑(以前整轮占着唯一重建名额):`rebuild_with_keys` 只在补播关(`IP_RADAR_RETENTION_CATCHUP=0`,旧「只报不补」口径逐字不变)时才就地归档;补播开时,刚提交的证据索引由播种车道补归档,且每个源开轮前先看盘——重建任务在途、或 1 秒 `/proc/stat` iowait 窗口占比高于 25% 就让路,每 5 秒重看(阈值在 `ipdb/_hashretention/_hook.py` 的 `TUNING`;iowait 半边按小核宿主标定——比值是全 CPU iowait jiffies / 总 jiffies,单线程等盘的上限约 1/nCPU,≥5 核宿主即使盘忙也基本不触发,多核宿主主要靠重建在途信号让路;已在跑的归档轮照旧走留档让渡锁给重建让)。重建提交后到播种补上之间,该源会短暂处于「哈希留档落后」,超过 30 分钟宽限后状态接口的 warnings 会列出它——这是换道后的预期窗口,不是卡死。

**机械盘部署(可选开关)。**若 `ipradar-data` 卷落在机械盘 + SSD 缓存层上,随机 4K 冷读是瓶颈;设 `IP_RADAR_DISK_CACHE_TIER=1` 打开查询路径并行(线程数用 `IPRADAR_LOOKUP_THREADS` 调,缺省 16)。一批地址先按顺序查,遇到一个 10 毫秒以上的才把余下的并行;整批都在内存里时不多花线程的开销。同一个开关也打开缓存盘保温(见下文「缓存盘保温」)。SSD/有内存缓存的机器不要开——只有首读很慢且盘能吃深队列时才有收益。开之前先量盘:`docker compose exec ipradar python -m ipdb._disk_tier`(在机器开机后、第一次整读库之前量最准;库刚被整读过时抽到的块多在缓存里,命令会答『判断不了』或『不用开』,两种都附一句开机后再量的提示)。

**核对 `.plens` 旁表。**新格式 LMDB 的嵌套源(网段互相包含的源,比如 /16 里套 /24)每族有一个单行的 `.plens` 旁表,列着库里真实出现的前缀长;查询只探这些层。旁表缺失或读不出来时,读侧会退回全范围探测,但「能解析却缺层」的旁表会让整层网段被静默查不到——所以部署新版本**且后台重建全部完成之后**、或怀疑某个源查询结果偏少时,跑一遍离线审计(纯只读,整库扫一遍和旁表比对):

    docker compose exec -w /app/backend ipradar python scripts/plens_audit.py

退出码 1 = 至少一个源的旁表缺层、纪元戳对不上、库打不开或键宽不认识;退出码 2 = 一族都没审到(多半是 `--data-dir` 指错,不给一份看起来成功的空审计)。别在后台重建还在进行时跑:重建提交瞬间跑,会把正在换代的族报成「纪元戳不一致 → 失败」,等重建完重跑即可。`--json` 输出机器可读结果,`--data-dir 目录` 可指定对副本跑而不碰线上卷。

首次构建需要时间与磁盘:数据卷预算 **≥ 6 GB**。内存方面,构建并发会迁就主机 RAM;小内存机器会磨一阵 swap 但能恢复。每个源物化时有内存预算 **500 MB**(由离线物化脚本 `scripts/materialize_source.sh` 执行;峰值超线的离线构建不生效,少数源在限额表里各有自己的上限、超自己的上限才拒,判据见 `doc/SOURCE-ADMISSION.md` §1.7,#1864)。九个 key 源（AbuseIPDB、OTX ×2、IP2Proxy、IPinfo、ThreatFox、URLhaus、MalwareBazaar、Ransomware.live——共 6 个 key:OTX 两个源共用一个、abuse.ch 三个源共用一个）在往 `.env.local` 填 key、或在管理台 Sources 页 key 字段粘贴之前保持熄灭——对照 README [三分钟跑起来](../README.zh-CN.md#三分钟跑起来)的表格。

页面底部状态栏实时显示库的状态:

```
22,843,201 records | 12,449,804 scalar · 6,885,171 threat · 3,508,226 asset | Updated 2026-12-05T02:49:35Z | 过期源 1(vps_geofeeds)
```

总记录数拆为 scalar(地理/ASN/网段事实)、threat(逐类型威胁证据)、asset(代理/VPN/Tor/服务身份属性)。`N 个源过期(…)` 表示至少一个源的数据文件超过了它自己的新鲜期(或文件缺失)——错峰刷新期间的常态;把鼠标悬在词条上可看源名(至多前 5 个,另有总数)。#860 之前的老后端仍显示旧的 `(stale)` 标记。见[管理台](#5-管理台)。

`新库加载失败,仍在用上一纪元:…` 表示某个源的新库已经建好并提交,但后端进程加载它时失败了,查询仍在用上一代的库;下一次该源重建成功后自动消除,也可以在管理台点该源的「更新」立刻重试。

## 2. 查询

![查询页:输入区与空结果区](../assets/manual/01-lookup-input.png)

主页面就一屏:上面输入区,下面结果区。

**输入方式**(输入卡顶部的两个 tab):

- **文本输入**——每行一条。可以是裸 IPv4(`1.1.1.1`)、裸 IPv6(`2001:db8::1`)或 CIDR 网段(`1.2.3.0/24`)。网段在服务端展开;小网段逐行流回,大网段直接转为 CSV 下载(见下)。无效行会计数并报告,不静默丢弃。同一批里可以混着写域名(`example.com`、`a.b.example.com`)、URL(`https://example.com/path`)和文件哈希(`sha256:…`,或不带算法前缀的 32 / 40 / 64 / 128 位十六进制)。每行先按 IP 认,认不出再按查询对象(域名 / URL / 文件哈希)认;都认不出的行照旧计入无效行。认出的查询对象在结果表里有一行,多一列**类型**:IP 那一格放查询对象,后面是判定与标签两格;哪些源报过它、首见与末见在展开后的详情面板里。只有一个词的名字、最后一段全是数字的名字不算域名。
- **文件上传**——格式同上,每行一个 IP/网段,以文件方式上传。`.csv` 按标准 CSV 规则取每行第一列(带 BOM 的文件和大写 `.CSV` 后缀都认):URL 放进带引号的字段里逗号不会截断;第一列之后还有非空列的行,其余列被忽略,忽略的行数随查询完成事件里的 `csv_truncated_lines` 字段报告。不要带表头行——服务端不做表头识别,`ip,comment` 这类表头会被计成无效行。

**深链**:`?ip=<地址>` 打开页面即自动查一次——README 里的示例链接用的就是它。常往文档里贴 IP 的话,给报告模板留一个书签。

**结果表**:每个展开的地址一行,列为 `IP · ASN · Country · City · Operator · Verdict · Tags · Range`。IP 视图所有列头可排序;域名 · URL 与文件哈希视图只有查询对象、判定、标签三列可排序(新增列不入排序)。值旁边括号里的小数字是逐字段共识置信度——怎么读见下一章。表格上方的过滤框按 IP、组织、国家、网段收窄;分页每页 20/50/100/200。一批结果里出现两种以上内容(IP、域名 / URL、文件哈希任意组合)时,结果表上方出现一排视图标签(IP n / 域名 · URL n / 文件哈希 n,只列有行的种类,只有一种内容时不出现);域名和 URL 在同一个视图里分组显示(先域名后 URL,不混排),URL 行多主机、路径、查询串三列,哈希行多算法一列,非 IP 视图带首见 / 末见列。过滤框只作用于当前视图。

**行容量**:表格最多渲染 **50,000** 个展开行。超过后界面切换模式,结果直接流成 CSV 下载而不再进表格——同一个查询,零 DOM 开销。(真正的天花板是 React 状态内存,约 5 万行 × ~2 KB。)

**域名 / URL / 文件哈希批容量**:批量里的域名 / URL / 文件哈希行在主进程里查,大批会与同机其它请求抢资源。演示站实测(2 核 / 2GB 内存、机械盘 + SSD 缓存层;#995,2026-12-16 读数,文档仓 `docs/reports/2026-12-16-995-keyrow-capacity/readings.md`):批处理期间,同机单 IP 查询延迟中位数劣化约 5–8 倍(空闲 0.03–0.15 秒 → 0.5–1.2 秒,偶发 3–12 秒离群),冷态下从 1 千行的批起就能测到,页缓存暖了以后影响变小;主进程内存批内单调爬升、批后不回落(10 万行批后 RSS 约 800MB,实测峰值 1.18GB)。重启后第一个这类行的批固定慢且多耗约 400MB(公共后缀列表与证据索引的惰性加载;证据索引不在保温线程清单内)。10 万行批——接口单请求上限——为分钟级。实践上:交互场景单批控制在约 1 千行以内;1 万行批留给低峰或程序调用;10 万行批避免在生产时段使用。
**大批域名 / URL / 文件哈希行的子进程执行(#1197)**:上一段实测的劣化来自这些行在主进程线程里查。现在总行数超过 200 的批,这类行的分片改在进程池的子进程里查(3 核以上机器共用查询池,2 核机启动时另建一个单 worker 的专用池);主进程不再为它们付内存与线程开销,池子崩掉时该请求自动退回线程、结果不缺行。回退开关:`IP_RADAR_KEY_ROWS_INLINE=1`(docker compose 环境变量)整体退回主进程线程——运行中动态启用过新源时建议用它,子进程只认识它首次被拉起时(懒孵化,第一个大批之前)已存在的证据索引。另外:日志出现 `key rows pool broke mid-batch` 且带 `BrokenProcessPool` 时(域名 / URL / 文件哈希行的专用池子真崩了),2 核机上那个专用池不会自动恢复,后续的大批都会退回线程,需要重启容器才恢复走池;一次性的非崩池异常也打同一行告警,但不会弄坏池子,下一个大批照常回池子。

**查询流总时长帽(#2243)**:单条 `/api/query/stream` 流从发第一片起整条计时,超过 10 分钟(缺省 600 秒,环境变量 `IP_RADAR_STREAM_TOTAL_CAP_S` 可覆盖秒数;非法值回缺省并记一行 WARNING)服务端就发一条带 `total_deadline` 码的收尾片并关闭流,页面横幅出专门句(不复用请求超时句)。正常批量查询远用不到——万行实测 25–27 秒——这是对永不结束的流的兜底;到点的收尾在容器日志里带 `total_deadline` 一行(查询 id、已发出片数、总时长),运维轮可 grep 计数。只罩查询流,`/api/upload/stream` 不在帽内。

**分歧工具**(表格上方按钮):**Disagreements first** 重排,让源与源互相矛盾的行(国家不同、ASN 不同)浮到最前;**Expand disagreements** 恰好把这些字段的逐源证据就地展开。对「先粗筛再处理」的排查流程来说这是捷径:需要人看的行,就是机器吵翻的行。

**主题与语言**:☀/🌙 切换深浅主题,记忆跨访问(首帧前恢复——不闪错主题)。EN / 简体 / 繁體 切换界面语言。

## 3. 读懂结果

### 判定行

每次查询返回一个融合判定——`benign`(良性)、`suspicious`(可疑)、`malicious`(恶意)或 `informational`(存档)——外加 0–100 置信度。`informational` 只在地址上的记录全部是存档式(只报告目击、不作指控)时出现——指控或良性断言在场时都排在它前面。融合是逐源证据上的 log-odds(贝叶斯)模型:每个源带一个手工设定的可靠性,威胁断言按 60 天半衰期衰减(昨天的目击比上季度的重;地理这类标量事实不衰减),独立佐证会叠乘。两条诚实的告诫内建在语义里:

- **0 意味着「无证据」,不是「清白」。**任何列表都没见过的地址得到 clean 判定,只是清白的弱证据——界面和 API 都这么对待(`threat.verdict: "benign", confidence: 0`)。
- **置信度是逐字段的,不只是逐判定的。**同一个 IP 可以是 `Country NL (88)` 同时 `City Amsterdam (52)`——表格展示每个字段各自的共识。

![恶意查询:判定、逐类型标签、逐字段置信度](../assets/manual/02-result-malicious.png)

**Tags** 单元格装着命中的分类类型(`Abuse reports · Spam · Blacklist · Scanner · … · C2·cobalt_strike`)、指控的第一手独立源数(`14src` —— 转载别人清单的派生聚合器不重复点票;同一家发布者的几个源也只算一票,现在:abuse.ch 的 ThreatFox、URLhaus 和 MalwareBazaar,只对域名、URL、文件哈希的查询生效)、有没有哪个分类组里是存档式目击(`incl. archive` = 那组里是 informational(存档式)记录——只报告目击、不作指控,只展示不计分,与新旧无关),以及源报出过的恶意软件家族。

![干净查询:benign 判定、地理/ASN 富化](../assets/manual/03-result-clean.png)

干净 IP 的返回照样丰富:国家/城市/ASN 各带置信度、注册数据(注册局、注册国、分配日期)、中国网络的 ISP 归类(`is_isp`)、资产属性——anycast(`is_anycast`)、移动运营商(`is_mobile`)、运营商、AS 域名(`as_domain`)。已知基础设施还会亮出服务身份:`8.8.8.8` 回来时标着 DNS · Google Public DNS。

### 逐字段共识

点击任意一行展开详情面板——每个字段的融合过程都在其中(API 暴露同样的结构;有裁剪):

```json
"country": {
  "value": "NL", "confidence": 88, "algorithm": "logodds",
  "sources": [
    {"source": "dbip_city",     "value": "AD", "reliability": 0.80},
    {"source": "geolite_city",  "value": "NL", "reliability": 0.85},
    {"source": "ipinfo_lite",   "value": "NL", "reliability": 0.95}
  ],
  "alternatives": [
    {"value": "NL", "probability": 88.5},
    {"value": "GB", "probability": 7.4},
    {"value": "AD", "probability": 3.3}
  ]
}
```

融合算法共四种,每个融合值都带着徽标说明是哪种产出的:

| 徽标 | 算法 | 用于 | 含义 |
|---|---|---|---|
| σ P | `logodds` | 国家、ASN、逐类型威胁 | 把各源证据按可靠性换算后合并得到的最终概率 |
| ▮ share | `voting` | 城市(及多选项投票字段) | 跨源加权投票份额 |
| ★ r | `authority` | AS 组织、AS 名称 | 单一可信源,置信度 = 其可靠性 |
| ◇ fixed | `specificity` | IP 网段 | 固定规则——最具体的覆盖网段胜出 |

`sources[]` 拆解就是该字段的全部证据——谁说了什么、可靠性多少。`alternatives[]` 是落选候选及其概率——不用展开任何东西就能发现一个有争议的字段。

### 域名、URL 与文件哈希

点开一个查询对象的行,详情面板依次是:查询对象自己的信息、情报证据、解析记录、关系;带出关联对象时多一段;域名和网址行还有按主域名反查的一段,点开家族名再多一段:

- **查询对象信息**:类型、标准写法(点一下复制)、导出 STIX 的按钮(按钮调 `GET /api/stix/bundle?q=`,下载完整 STIX 2.1 bundle)。
- **情报证据**:报过这个查询对象的每个源各一块,内容与 IP 行一样——判定、置信度、标签、恶意软件家族、首见与末见。文件哈希行除外:没有组级置信度数字,只有结论。
- **解析记录**:解析器开着(`IP_RADAR_RESOLVER` 配了地址)时,这里列出本站解析器最近查到的这个域名的答案——地址、别名、「这个名字不存在」都算,每条带查询时间与存活时间;「值」可点,点一下就查那个地址或别名。答案分两组:「当前」是最近一轮解析查到的,「历史」是更早轮次的(最多列 50 条,超出时提示还剩多少条)。这些是每天一轮解析存下来的记录,不是实时查询:域名刚换地址,这里可能还是旧答案。解析器没开、还没轮到它、或这个查询对象不在每天解析的名单里时,状态行会说明原因。文件哈希行没有解析记录,不出这一段。
- **关系**:列出与这个查询对象有联系的其他对象——所属主域名(`a.b.example.com` → `example.com`;URL 取主机名再算)、同一家族的文件哈希、解析到它的域名等,按类别分块。域名和网址行才有这一段。三种可能的样子:正常列出条目,每条可点,点一下就查那个对象(它自己有没有证据,看证据索引里有没有它这一行;这条「属于」关系本身不带首见 / 末见 / 观察数);本站域名解析器没开时,状态行写「解析器未配置」;有这类数据但没有一条指向它时,行内统一写「未查询到关联数据」;段底声明「关系为观测到的关联线索，不构成恶意结论；对方性质以自身证据为准。」

几条边界:

- 证据只来自带域名 / URL / 哈希行的源（现在 ThreatFox、tweetfeed、URLhaus、ransomware_live、netapi_domains、spamdomains、loldrivers、phishunt、aprensec_malware、phishing_database、smet_nrd、threatdefence、threatcluster、artex_ioc_feed、sgitf_ai_agents、certsi_hashes、malwarebazaar、phishdestroy、codelake、codelake_hashes、validin_phish_feed、unit42_timely_iocs 与 dnsbunker_cti 二十三个；threatdefence、threatcluster、artex_ioc_feed 与 unit42_timely_iocs 自己也有 IP 行,其余十九家都没有：netapi_domains、spamdomains、sgitf_ai_agents、codelake、phishdestroy、dnsbunker_cti 与 validin_phish_feed 只有域名行、loldrivers、aprensec_malware、certsi_hashes、malwarebazaar 与 codelake_hashes 只有哈希行、phishunt 与 phishing_database 只有 URL 行、smet_nrd 只出属性(注册日,不投票)、unit42_timely_iocs 域名 / 网址 / 哈希三面都有(另有 IP 行)；threatdefence 的域名 / 网址 / 哈希行证据与 IP 行是两段独立证据,IP 证据与其他源走同一条路)，各自的 IP 证据一点没变。
- 证据索引里没有的查询对象回「无证据」,与 IP 一样:无证据不等于清白。
- URL 证据的记法各源不同:URLhaus、phishunt 和 threatdefence 同时记到 URL 和主机域名上,ThreatFox 和 tweetfeed 只记 URL。
- 查询接口不解析、不出网;批量里域名 / URL / 文件哈希的行排在 IP 行之后返回,这类行多的时候后半段会慢一些。
- 查文件哈希不打分、不出置信度数字,只出四种结论之一:恶意(至少一个情报源有恶意行)、可疑(没有恶意行,但有情报源把它标为可疑——顶层保留指控的档位,#1667)、未查出(没有情报源列过它——这是「没有记录」,不是「干净」)、非恶意(只有良性情报源明确说过);STIX 导出对有指控行(恶意或可疑)的哈希都出 indicator,且不带 confidence;CSV 导出的 `verdict` 列写这四个结论词之一(`malicious` / `suspicious` / `not_found` / `benign`),`verdict_confidence` 列留空。
- **留档**:情报源列过、但已经不再列的文件哈希,我们自己继续保留并照常回答查询的那份(只给文件哈希做;代码里叫 `retention`)。来自留档的行在详情面板带「留档」标记和「最近一次被列出」日期,排在现行证据行后面。一个哈希「最近一次有活动」距今满 5 年(5 × 365.25 天)就标**超过 5 年**——单源取末见与「最近一次被列出」较晚者,跨源取最晚;还有任何源列着的永不标。这个标记只是标出来:不删任何东西,标了**超过 5 年**的行照样算指控行——四种结论照常可能落在它头上。

**关联对象(勒索团伙归属)**:证据里有 Ransomware.live 时,域名 / URL / 文件哈希行的详情面板才多一段**关联对象**:这个键属于哪个勒索团伙(名字链到 ransomware.live 的团伙页,有别名、首见年份和 ATT&CK 群组编号时一并给出)、这个团伙用了哪些攻击技术与工具(各链到自己的 ATT&CK 页;超过 12 条收进「展开全部」),以及团伙之间的改名与承继关系。IP 行没有这一段:它的 Ransomware.live 证据在证据块里多一行「团伙: <名> · Source: Ransomware.live」署名(团伙被过滤掉的证据行也仍保留「Source: Ransomware.live」署名链接)。这些关系只用来了解背景,不参与判定和置信度。页面的 STIX 导出(`GET /api/stix/bundle?q=`)与旧键端点(`GET /api/stix?q=`)都会把这些对象连同署名一起带出。

### 逐类型威胁证据

每个分类类型(IntelMQ 词表加本仓扩展:`blacklist`、`c2-server`、`malware-distribution`、`malware`、`offensive-ai-agent`、`scanner`、`brute-force`、`phishing`、`infected-system`、`exploit`、`proxy`、`tor`、`vulnerable-system`、`misconfiguration`、`abuse-reports`、`spam`、`ddos`、`dns`、`ntp`、`other`)带自己的融合判定和保真的逐源明细:
`dns`、`ntp` 是良性断言(解析器、时间服务这类服务角色身份)的面标签,不是威胁词汇——只出现在良性判定上。
`offensive-ai-agent`(攻击型 AI 智能体)断言的是主机角色:这个地址上跑着一个对公网开放、没有访问控制的攻击型 AI 智能体实例(暴露的工具控制台;不断言它攻击过谁,也不知道运营者是谁)。判定按源自己的档(block → 恶意、monitor → 可疑),统一打 `exposed-instance` 标签;现在出这个类型的源有 `threatbook_aiagent`(ThreatBook 的 ARTEX / CSAI 两张表)、`threatfox` 的 AI 行(标签带 `AOF` 或 `offensive-agency` 的行)、`offensive_agency`,以及 `artex_ioc_feed` 的控制台行(第四家;这批行判定按源自己的档:block → 恶意、monitor → 可疑,所有者 2026-12-20 裁 #1458 9.2)。

```json
"spam": {
  "verdict": "malicious", "detected": true, "confidence": 82,
  "algorithm": "logodds", "corroborated": true, "reporter_total": 9,
  "details": [
    {"source": "blocklist_de",  "verdict": "malicious", "native_categories": ["bots", "all"]},
    {"source": "reportedip",    "verdict": "malicious", "native_confidence": 87,
     "first_seen": "2026-10-13T01:04:28", "native_categories": ["Email Spam", "WP Fake SEO Bot"]},
    {"source": "stopforumspam", "verdict": "suspicious", "native_confidence": 62, "reporter_count": 9},
    {"source": "firehol",       "verdict": "informational", "tags": ["firehol_abusers_30d"]}
  ]
}
```

值得记住的字段:

- `corroborated`:至少两个互不相干的非聚合器、且对分数有正贡献的源同意。聚合器之间、可靠性 0.5 的源不算票。同一家发布者算一家,只在域名、URL、文件哈希的查询生效。真有归并时,结果行会带 `same_publisher` 指明哪几家同属哪家。
- `reporter_total`:源统计人工举报数时的合计。
- `verdict_conflict`:源在方向上真吵架——一个说恶意另一个说良性。
- `malware_names`:家族,如 `win.cobalt_strike`。
- `native_confidence` / `native_categories` / `tags` / `extra`:上游自己的标签原样保留——翻成共享词表的过程零损失。

逐源明细上方有一条汇总行,把各源说的话合并且不重复:去重后的恶意软件家族(归一词元)、最早首见、最晚末见(`detail_families` / `detail_first_seen` / `detail_last_seen`);下方的逐源明细照旧完整保留。

### 属性与短路

`attributes` 汇集资产信号:`is_proxy`、`is_vpn`(含 NordVPN 网段)、`is_tor`、`is_hosting`/云(AWS · Google · Azure · Oracle · 阿里 · Vultr · Linode · DigitalOcean——单一融合源,逐 feed 健康)、`is_cdn`(CloudFront/Cloudflare/Fastly 边缘)、`is_anycast`、`is_mobile`(日本四大运营商移动网段)、`carrier`、`service`(DNS/NTP/根服务器身份)。私有与保留地址(`10/8`、`127/8`…)根本不进威胁源——直接短路并标记 `is_reserved: true`,某个黑名单画大圈画到 RFC1918 也不会让它「恶意」。非 IP 键也有属性槽:`domain_reg_date`(域名注册日)。注册日来自每日新注册的域名清单，只说明这个域名有多新，不是指控;展开详情面板在「域名属性」区块显示,悬停可见来源。另有两类信号不是指控:CDN/云边缘(`is_cdn`、`service=cdn`)说明流量经过共享边缘——CDN 可以被恶意利用,指控照算,但不建议封禁整个边缘;查询域名/网址命中热门主域名(如 nike.com)或其厂商子域时,结果带「公共服务主机」标签(环境变量 `IP_RADAR_POPULAR_HOST_POLICY=0` 可关掉该标签)——公共服务主机:它出现在情报里,说明有样本联系过它、或清单把它列了,不等于主机本身恶意。

## 4. 导出

**CSV**——结果表上方的 `Export CSV` 按钮把当前结果全量导出,带完整证据深度:29 列,含融合判定 + 置信度、逐类型标签与恶意软件家族、去重后的家族词元(`detail_families`)、注册局登记组织名(`org_name`,RIPE/AFRINIC/APNIC/ARIN 注册数据)、聚合的 `reporter_total` / `corroborated` / `verdict_conflict`、跨源最早 `first_seen` / 最晚 `last_seen`、最高源可靠性,以及资产属性全集。可能被电子表格当公式执行的值会加前缀,恶意 feed 数据保持文本。展开超过 50,000 行时自动转为下载模式(表格模式关闭——见[查询](#2-查询))。域名 / URL / 文件哈希的行同样进 CSV:IP 那一列放查询对象,多一列「类型」,后面的证据列与表格一致。混合批的表头尾部还多一列 `popular_host`,放「公共服务主机」原因串(IP 行不带这条陈述,该列留空);纯 IP 导出不变。导出包含要求署名的源(`ransomware_live`、`netapi`、`netapi_domains`、`sgitf_ai_agents`、`threatcluster`、`artex_ioc_feed`(`offensive_agency` 是 #1350 遗留,待补)时,表头之后、数据行之前写一组 `Source: <名>,<地址>,…` 署名行,数据行之后再写同样的一组——每行后补空单元格到表头列数,打开文件就能看到出处(表格与超过 5 万行的下载两种模式都一样;重新上传该文件时每条署名行都会被计为 1 条无效行)。CC BY-NC 源(`artex_ioc_feed`)在地址之后再补一格 `CC BY-NC 4.0 (non-commercial)` 非商用提示,下游拿到的不再是裸地址。

**STIX 2.1（新端点——页面导出默认）**——`GET /api/stix/bundle?q=<查询对象>` 返回新模型 bundle,四种键型(IP / 域名 / URL / 文件哈希)都走它。页面结果表上方的 **Export STIX** 按钮(单行导出,IP 行也在内)与非 IP 详情面板里的按钮产出的都是这一形状(多行时顶栏按钮不可用:域名 / URL / 哈希行在详情面板里导出,IP 行请单独查询)。对象种类:每个贡献源一个 `identity`、查询对象本身的 `IPv4` / `IPv6` 地址对象或 `domain-name` / `url` / `file` 对象、解析得到时的 `location` 与 `autonomous system`、把这些对象连起来的 `relationship`,每条指控分类一个 `indicator`(家族名合并作 `labels`,与旧端点一致);新模型另有四类:`report` 总结对象(原样携带单查回应块 `x_ipradar_lookup`——其来源就是 `GET /api/lookup?q=` 的回应 JSON——以及原始证据行 `x_ipradar_evidence`)、非指控证据行的 `observed-data`、良性分类组的 `opinion`、指控证据里点名的恶意软件家族的 `malware`。对象 id 是确定性的(同样输入得同样 id);bundle 的 `id` 与时间戳字段(`created`、`modified`、`published`、`x_ipradar_asof`)每次请求都不同。批量接口(`/api/query/stream`、`/api/upload/stream`)不生成 STIX——要导出请按查询对象走这个端点。镜像内置 `stix2` 库,开箱即用。

**STIX 2.1（旧端点，保留兼容）**——`GET /api/lookup/{ip}/stix` 返回该地址的 STIX 2.1 bundle:每个贡献源一个 identity、地址本身的 IPv4/IPv6 地址对象(按地址族二选一)、它的 location 与 autonomous system(解析得到时才有)、把这些对象连起来的 relationship,以及每条指控分类一个 indicator——带着与 API 相同的逐源证据,外加合并后的恶意软件家族作 `labels` 与一条 `ipradar-detail-summary` 外部引用(家族、首见、末见,只按指控行计算)(纯存档证据不作指控,不产 indicator)。非 IP 的查询对象走 `GET /api/stix?q=<查询对象>`:查询对象本身作 domain-name、url 或 file 对象(文件哈希带 `hashes` 映射),每条指控分类一个同样形状的 indicator,查询对象是子域名、或 URL 的主机名是子域名时,再加一条指向主域名的 `related-to` relationship。`q` 是 IP 时,`GET /api/stix?q=` 在该 IP 没有 Ransomware.live 证据时返回与 `/api/lookup/{ip}/stix` 相同的内容;有这类证据时,会在原对象后面追加团伙与关系对象。这两个旧端点为已有插件与旧集成原样保留,页面不再调用它们。

## 5. 管理台

浏览器打开 `/admin`(与公开查询页分离的独立页面)。在 `docker-compose.yml` 的 `environment` 里设置 `IP_RADAR_ADMIN_EMAIL`(默认 `admin@ipradar.local`)与 `IP_RADAR_ADMIN_PASSWORD` 解锁——账号在下次启动时创建。登录有爆破守卫(每分钟 5 次)。

登录后是五个 tab——Sources(源管理)、API 密钥、Tasks(任务)、运营、设置(外加一枚悬浮任务进度胶囊,点击直达 Tasks tab):

### Sources(默认 tab)

![管理台 Sources tab:98 源（97 公开 + 1 私有蜜罐）、健康、r/源间一致率(θ) 并排、开关（截图待更新）](../assets/manual/04-admin-sources.png)

全部源一张清单,按 **Geo & ASN data / Threat intel / Asset attributes** 分组,列有:

- **Field**——该源贡献什么(`is_malicious`、`city`、`is_tor`、`service`…)。
- **Covered IPs**——已加载快照覆盖的地址空间量。
- **只带查询对象、没有 IP 行的源**——有的源只提供域名 / URL / 文件哈希证据,没有 IP 行:它的覆盖地址空间和记录数显示 0,证据行数在源状态(`/api/sources` 的 `key_rows`)里另记一格。这类源与其他源按同一节奏刷新。
- **证据索引**——凡带域名 / URL / 文件哈希行的源,在清单里展开都能看到证据索引三类条数与写入纪元;建库后原始数据又更新过的,主行与详情层会显示「落后一轮」徽章。
- **Updated**——上次刷新的墙钟年龄,悬停显示内容年龄与刷新节奏(`26h · every 12h`——这个「内容年龄」是本地数据文件最近一次成功刷新的年龄(文件修改时间),不是上游数据的内部时间戳;上游字节变没变看详情层的**内容未变**行(#1677):当前内容首见至今的时长,连续同字节拉取次数 ≥ 2 时一并显示)。
- **Status**——`fresh` / `stale` / `off`。`stale` 表示刷新槽已到或逾期——多个源同时 stale 往往意味着调度器卡住或上游死了。
- **Eval / r / 源间一致率(θ)**——两种可靠性数字并排。**r** 是声明的、生产权威的权重(手工设定,只能经人工评审 PR 变更)。**源间一致率(θ)** 是评估程序按各源互相印证的程度算出的可靠性参考值——只展示,绝不自动写进生产权重。某源源间一致率(θ)长期低于其 r 就是在超额宣称;见[生命周期章](#6-源生命周期加--评--调)。
- **Actions**——开关启停源(停用的源保留数据,但不再刷新、不再贡献);**Update** 按钮立即强制单源刷新(按钮标签就是实时状态:`Queued`、`Downloading… 42%`、`Loading…`)。
- **按类型总开关(#1371/#1372)**——域名 / URL / 文件哈希三个页签的页头各有一个站点级开关(IP 页签没有):关掉某一类,整站不再接受该类查询——单查与按键的接口回 403 `key_type_disabled`,批量里这类行只计数不发结果(`done` 事件的 `key_type_disabled`),且单查与批量都会明确回「该类型查询已关闭」,不会误报「无证据」;源与证据索引照常刷新,打开开关立刻恢复,无需重建。关闭时页头有一条中性色横幅、页签上有「已关闭」标记,页签里的源照常可操作(启停 / 更新不受影响)。开关只管按键查询(单查 / 批量 / 按键 STIX / 按域名反查 / 关系查询),按家族名列键(`GET /api/lookup/by-family`)不受影响。
- 顶部 **Refresh all** 把全部启用源排一次批量刷新——与 `POST /api/update-db` 同一件事。
- **重新扫描**——重读数据目录 `sources.d/` 里的声明文件和 `.py` 源,结果面板逐文件一行;与 `POST /api/sources/rescan` 同一件事。细节见下文[「运行期重新扫描、移除与清盘」](#运行期重新扫描移除与清盘)。
- 从数据目录加进来的源,行尾多一个 **移除** 按钮:点一下变成「确认移除 / 取消」两步,确认才真正搬文件。细节同上。
- 页尾「已移除源留下的数据」一节和 **清盘** 按钮——把已移除源留在盘上的原始文件与库族文件显式删掉。

**按查询类型分子页签**——Sources tab 顶部有「IP 源 / 域名 / URL / 文件哈希」四个子页签:IP 页签列带 IP 行的源(缺省);其余三页签列声明了对应类型行的源,每个页签内仍按类别分组;这三个页签标签上的数字是该页签的源数(有异常时追加「· N 异常」),IP 页签标签不带数字。地址栏可深链:`admin.html?tab=sources&sub=url` 直进 URL 页签(不带 `sub` 就是 IP 页签)。

后端声明了署名、且许可要求署名的源(#1808),在详情层有「数据来源」一行(名字链回出处);许可 ID 有对应文案的(CC BY 4.0、CC BY-NC 4.0、ThreatCluster、SGITF/ONYPHE 四类)再补「许可」半句,其余许可只出名字 + 链接(许可原文见同一详情层的「数据许可」行)。免署名许可(CC0-1.0、MIT、Unlicense、PDDL-1.0)的源不出这一行。

**密钥源 token**——六个源密钥（AbuseIPDB、IPinfo、IP2Proxy、OTX ×2 共用一个 key、ThreatFox、URLhaus、MalwareBazaar 共用一个 abuse.ch key、Ransomware.live）可以就地填:token 未配置的源,行内会出现 key 字段。粘贴的 key 从下一次刷新起生效——无需重启——并持久化在数据卷（`tokens.json`,优先于 `.env.local`）。已存 key 永不回显:界面只显示*已配置*与末 4 位;清除则回落启动时 `.env` 注入的值（没有启动值就直接移除）。

### API Keys

![创建 API key:一次性令牌揭示](../assets/manual/05-admin-keys.png)

程序化访问需要 key(同源网页不需要)。**Create key** 要求名字、可选的有效期(天)、作用域——「全部源」开关,或对已有 key 用 **Edit sources** 做逐源白名单(比如只给某个脚本开放地理源)。选择器按查询类型分四组(IP 源 / 域名 / URL / 文件哈希):勾中一个源,这把 key 就能查它的所有类型;一个源同时出多类行时会在多组出现,勾一次即可。令牌**只展示一次**——当场复制;之后列表只剩名字/创建时间/最近使用/状态,以及 **Revoke**(停用)/ **Delete** 操作。最近使用时间戳让休眠 key 一眼可见、便于清理。

Key 是用 `IP_RADAR_API_JWT_SECRET` 签名的 JWT;以 `Authorization: Bearer <key>` 发送。不同身份限流不同——见 [API 参考](#7-api-参考)。

### Tasks

![Tasks tab:进行中的批量任务、逐源进度、失败原因与控制](../assets/manual/06-admin-tasks.png)

所有下载/构建的任务流:每行一个源刷新,实时状态(`Queued → Downloading → Loading → Done/Failed`)、上游报告时的字节/百分比进度,以及最有用的部分——**明文失败原因**:`OTX_API_KEY not set — register at … and add the key to .env` 直接告诉你缺哪个旋钮;`urlopen error … Connection reset by peer` 是上游抖动,会按逐级加长的间隔重试。运行中的任务可逐个 **取消**(✕);批量任务顶部有 **Pause / Abort / Collapse** 控制。本 tab 经 SSE 实时更新——不用刷页。

### 运营(Operations)

内置运营 agent 的维护驾驶舱(健康巡检、源发现、自愈轮——服务端旋钮见[运维](#9-运维))。三个子 tab:**轮次**——驾驶舱单卡显示当前轮状态、触发按钮与过往轮次表;**待处理**——agent 挑出来请人裁决的条目,逐条就地通过或驳回(裁过的进判例库);**档案**——轮次报告、运行台账(每一步记录)与判例库(关键词检索 + ZIP 导出)。轮次进行中 tab 上有红点。配好 Lark(见下方设置)后,待审卡片会推送到聊天里,经签名回调端点就地处理。

### 设置

运营 agent 与通知的配置,三个子 tab:**供应商(Providers)**——agent 用哪家 AI 供应商与模型、供应商 API key、其他凭据(discover 轮自动开分诊工单用的 GitHub token 在这里);**模型(Models)**——agent 的模型选择;**通知(Notify)**——告警渠道:命名 webhook 行 + Lark 应用凭据,每个渠道可一键测试。存储值落在数据卷上,密钥永不回显——界面只显「已配置」加提示。

### 更新横幅(公开页)

公开页顶部横幅带 **Check for updates** 按钮,发现新版本时给出可复制的升级命令。若启用 `docker-compose.yml` 里的自更新挂载(docker.sock + 仓库目录 + `IP_RADAR_UPDATE_TOKEN`),横幅变成 **Update now** 按钮——完整机制与注意事项见[运维](#9-运维)。

## 6. 源生命周期:加 → 评 → 调

自带的 97 个源不是天花板。整条闭环--扩充池子、测量一个源是否真有用、调整或退役--就是为自托管者设计的,每一步要紧的决策都留给人。

### 加(Add)

五条路径,按费力程度排:

1. **拨一个开关。**已禁用(或想静音)的源在[管理台 Sources tab](#5-管理台)是一个开关。零代码、零重启。
2. **点亮 key 源。**九个 key 源往 `.env.local` 填上 API key、重启即激活——key 名与注册链接表在 README [三分钟跑起来](../README.zh-CN.md#三分钟跑起来)。
3. **写一份声明文件。**纯 IP / 网段名单或定列 CSV(每行格子数固定、列含义不变的表)不用写代码——一份 YAML 放进数据目录 `sources.d/`、来源页点「重新扫描」即可,见下文「用声明文件加源」;复杂格式仍走后面两条。
4. **让 AI agent 接一个新源。**仓库自带三个源生命周期 agent skill(`.pi/skills/`,由读项目级 skill 的 agent 加载,如 [pi](https://github.com/earendil-works/pi))。各一句话:*"Find me threat-intel sources worth adding"*(discover → 评分候选表)、*"Add GreyNoise"*(端到端接入一个指定源)、*"Check the health of all sources"*(管理/调优闭环)。加源流程含强制的 data_license 核对步:许可不明不再作为拒收理由(2026-12-28 所有者裁),照常过其余各关;许可不明的源加进来时写 `unknown` 并开补证票(#1651)。

   发现轮(discover)入队即自动给达标候选开 needs-triage GitHub 工单,人裁终局;开票用的 GitHub token 在[管理台 设置 → 供应商 → 其他凭据](#5-管理台)填,没填只出候选清单文件、填好后下一轮自动补开。关闭自动开票:设环境变量 `OPS_DISCOVER_AUTO_ISSUE=0`(回到只出清单+selected.txt 点头清扫;清掉页面里的 token 关不掉——容器 env 有令牌时会兜底)。
5. **手写源模块。**一个源就是 `backend/ipdb/_sources/` 里的一个 Python 文件，实现一个小约定——按固定模板(map-first)解析、原始证据原样保留存档、注册条目、测试。读一个小模块（如 [`backend/ipdb/_sources/bruteforce.py`](../backend/ipdb/_sources/bruteforce.py) 加它的测试）就是全部入门；照着形状与守卫镜像即可。自己部署、不走 PR 的,`.py` 也可以放进数据目录 `sources.d/`(见下文「.py 源的安全边界」)。

### 用声明文件加源(不写代码)

**两个目录,两种身份。**仓内 `backend/ipdb/sources.d/` 放公开源、走 PR,任一文件校验失败 = 启动即炸;数据目录 `sources.d/` 放部署者自己的源,单个文件出错只记错、不拦启动(数据目录里 `.py` 源这类跨文件约束不过除外;YAML 声明的发布者声明、转载关系写错,自 #1842 / #1846 起按文件记错、跳过这一份),而且是私源(匿名查不到、要点名的 key 才能用)。数据目录在哪:容器里是数据卷 `ipradar-data` 里的 `/app/data/sources.d/`(`Dockerfile` 设了 `IP_RADAR_DATA_DIR=/app/data`;目录不会自己长出来,要自己建,并保证容器用户 uid 10001 能写这个目录,否则来源页的「移除」搬不动文件;只有 docker 的机器上,建目录与放文件的命令见下面「五步加一个源」第①步);不走 docker 的开发机是 `backend/data/sources.d/`。数据目录是叠加,不替换仓内源;现有源自带的 Python 源不会迁成 YAML。

**五步加一个源。**①写一份 YAML(一源一文件)放进数据目录 `sources.d/`——文件必须用 `.yaml` 或 `.yml` 后缀(两种都认,大小写不敏感);其它后缀的文件扫描时跳过并打一行 WARN;②(推荐)自检 `docker compose exec ipradar python -m ipdb._declarations --validate`,每个文件一行 `OK` 或 `ERR <路径>:<行号>: <原因>`,有 `ERR` 退出码 1;③来源页点「重新扫描」,结果面板里那个文件是「新增」就进名单了;④数据目录源是私源:要让某把 key 查到,去管理台 API Keys 先关掉那把 key 的「全部源」开关,才会出现逐源勾选框,再勾上这个源(匿名查不到)。注意关掉后这把 key 的源清单是写死的,以后新加的源要再勾一次;⑤之后和别的源一样,等下载重建,走「评 → 调」。带键声明(顶层 `key_types`)只有**要把源提进仓时**才多一步(自用的私源可以不跑):建库后跑 `docker compose exec ipradar python -m ipdb._eval --keyed-overlap /app/data/<数据文件>` 看域名 / URL / 文件哈希的重合读数(键级重合探针)(只报数,由人判;探针对照闸没过退 2),读数附 PR。想放进仓里给所有人用:同一份文件放进仓内 `sources.d/` 走 PR(仓内只收 `.yaml`,`.yml` 请先改名),过源准入那套(许可证据、新鲜度门、签核)。只有 docker 的机器上,第①步的两条命令(在 compose 项目目录,即放 docker-compose.yml 的目录执行;实测 abc5ef3a,#1837):

    docker compose exec ipradar mkdir -p /app/data/sources.d
    docker compose cp /宿主机上的路径/你的源.yaml ipradar:/app/data/sources.d/你的源.yaml

自检就用第②步的 `--validate` 命令。

**完整示例(名单类,已过校验)。**

```yaml
name: corp_blocklist            # 小写字母、数字、下划线;不与现有源重名
description: 内网自维护的封禁名单
url: https://lists.example.internal/corp.txt   # 只许 http(s)
filename: corp_blocklist.txt    # 原始数据文件名,不含路径,全仓唯一
stale_days: 1                   # 几天没刷新算过期
category: threat                # threat / asset / geo_asn / other
reliability: 0.55               # 必须是现有源已经用过的档位
provenance_tier: C              # A / B / C
publisher: corp_blocklist
attribution:
  name: 内网安全组
  url: https://wiki.example.internal/blocklist
data_license: CC-BY-4.0         # 许可闭集
fields: ["is_malicious"]
classification_type: blacklist  # 词表里的值或 "other"
verdict: malicious              # malicious / suspicious / informational
parser: ip_list
ip_list:
  strip_inline_comment: ["#"]
sample:
  input: |
    # internal blocklist
    203.0.113.7
    198.51.100.9 # tagged
  expect: ["203.0.113.7", "198.51.100.9"]
```

三句补充:`reliability` 只能是现有源已经用过的档位;`data_license` 只能取许可闭集(`scripts/check_data_license.py`);`sample` 必填,加载时拿它对拍解析结果,不符 = 校验失败。

**`publisher` 怎么写(写错这一份不生效;仓内的还会让服务起不来)。**规则:与源名不同的 `publisher` 至少要有两个源在用;只有一个源时,`publisher` 写成与 `name` 相同,机构名放 `attribution.name`。放进数据目录的声明,`--validate` 按文件报 `ERR`,加载时跳过这一份,服务照常启动(#1842);放进仓内的声明 `--validate` 不查这一条,服务启动到一半才炸——放进仓内前自己看一眼。出错时长什么样见[第 8 章](#8-故障排查)对应条目。

**字段映射怎么写。**

```yaml
name: corp_scanners
description: 内网蜜罐汇总的扫描源
url: https://lists.example.internal/scanners.csv
filename: corp_scanners.csv
stale_days: 1
category: threat
reliability: 0.55
provenance_tier: C
publisher: corp_scanners
attribution: {name: 内网安全组, url: "https://wiki.example.internal/scanners"}
data_license: CC0-1.0
fields: ["is_scanner"]
classification_type: blacklist
verdict: suspicious
parser: csv
csv:
  header: true
  ip_column: ip
  columns:
    extra:
      score: {from: score, type: int}
    native_categories: {from: tag, split: "|"}
    last_seen:
      from: first_seen
      date: "%Y-%m-%d"
  empty_values: ["", "N/A"]
  unmapped: keep
"sample":
  "input": "ip,score,tag,first_seen\n203.0.113.7,85,\"ssh|telnet\",2026-12-01\n198.51.100.9,3,web,2026-12-02\nnot-an-ip,70,ssh,N/A\n"
  "expect":
  - "_ip": "203.0.113.7"
    "classification_type": "blacklist"
    "verdict": "suspicious"
    "native_categories":
    - "ssh"
    - "telnet"
    "last_seen": "2026-12-01T00:00:00"
    "extra":
      "score": 85
  - "_ip": "198.51.100.9"
    "classification_type": "blacklist"
    "verdict": "suspicious"
    "native_categories":
    - "web"
    "last_seen": "2026-12-02T00:00:00"
    "extra":
      "score": 3
```

七条规则:①`ip_column` 必填,指明哪一列是 IP(带 `csv.keys` 时可省,省 = 没有 IP 行);②`columns` 每条是「目标: 列名」或「目标: {from: 列名, 选项}」,目标是证据记录(`Evidence`)的字段名(如 `last_seen`、`native_categories`)或 `extra:` 下的自定义键,`reliability` 不能当目标;③选项最多再写一个:`type`(只给 `extra:` 用)、`split`(只能用在原生列表字段上)、`values`(只给 `verdict` / `classification_type`)、`date`(只给三个时间字段)、`min`(整数门槛);④没映射的列缺省按原列名进 `extra`、值留字符串,`unmapped: drop` 丢掉;⑤空格子不写字段,`N/A` 这类要自己加进 `empty_values`;⑥`sample` 必填,期望产出可先照示例手写、再用 `--expect-for` 生成;⑦完整字段表和逐行解析规则在 [`backend/ipdb/sources.d/README.md`](../backend/ipdb/sources.d/README.md),本手册不重复。

**带域名 / URL / 文件哈希行的声明(#1859)。**声明侧有两种形状:一行一个键(`parser: ip_list` + `key_types`,只许一个类型、IP 库恒空)和 CSV 里有一列是键(`csv.keys` 小节:`column` + 整列 `type` 或 `type_column` + `type_values`;带它时 `ip_column` 可省;同一行 IP 格子和键格子都有值时两处各记一条)。顶层 `key_types` 写 domain / url / hash 的子集、顺序固定;文件哈希算法按值的长度定,声明不核对算法。完整的样例(混合型 CSV,含 `sample.input` 与逐行 `sample.expect`)只在 sources.d README「带域名 / URL / 文件哈希行的声明」一节留一份主人——本手册刻意不复刻 YAML,免得两处漂移;手写自己的样例前先去那里读。

域名 / URL / 文件哈希的行的 `expect` 条目带 `_key`(标准写法)、不带下划线开头的内部键;带键声明建库后跑 `python -m ipdb._eval --keyed-overlap <数据文件>`(容器里:`docker compose exec ipradar python -m ipdb._eval --keyed-overlap /app/data/<数据文件>`)看域名 / URL / 文件哈希的重合读数(键级重合探针)(只报数,由人判),物化脚本的 `1b/3` 步会自动跑。

**先出草稿:`--draft`。**`python -m ipdb._declarations --draft <样例文件> [--rows N]`(读前 N 行,缺省 200;只读、只打印、不下载不写文件)把带注释的草稿打到屏幕。能自动填的只有 `delimiter`、`header`、`ip_column` 和 `sample.input`;认不出哪列是 IP 时留空并给候选(`TODO(人填) ip_column: … 候选:col_0(2/3 格像地址)`);治理字段全是 `# TODO(人填)` 注释行,原样存盘会被校验器拦下。容器里也能跑(`docker compose exec ipradar python -m ipdb._declarations --draft /app/data/<样例文件>`),样例文件得先放进数据卷。

**改完映射重算样例:`--expect-for`。**人改过 `csv` 段、`verdict`、`classification_type` 之后,`python -m ipdb._declarations --expect-for <草稿文件>` 按它们重算 `sample.expect`,只打印 `sample:` 段(双引号风格,通用的 YAML 输出会把人写的注释全丢掉,所以只打这一段),由人贴回草稿。草稿里要先有 `sample.input`;缺 `csv` / `verdict` / `classification_type` / `sample.input` 任一个,打印缺哪个,退出码 1。IP 无效的样例行算丢弃,不进 `expect`。带键声明(`key_types` 或 `csv.keys`)的草稿它今天不会重算:退出码 1,域名 / URL / 文件哈希的行请手写(写法见 sources.d README「带域名 / URL / 文件哈希行的声明」)。

**丢行统计怎么读。**csv 声明源下载完会打三行 INFO:`declared csv rows: source=… kept=… dropped=… field_omitted=…`(保留多少行、丢多少行、字段省略多少次)、`declared csv drops: … ip_empty=… ip_bad=… min=…`(丢的行各因为什么)、`declared csv omissions: … <目标>=<空格子数>/convert=<转不了数>`(没有省略就不打);丢的行另打 WARNING 明细 `declared csv row issue: … line=… column=… value=… problem=…`,最多 20 行,超了在 omissions 行尾标 `listed=20`。怎么用:`kept` 比 `dropped` 小得多,先看 drops 是 `ip_bad` 还是 `min`;某个目标字段省略得多,看 omissions 是空格子还是转不了数。`kept` 是解析保留数,不等于入库数(重建期还有噪声闸——丢掉纯噪声行的过滤——和去重)。带键声明(`csv.keys`)的口径不同:`rows` 行多一个 `key_rows=`(域名 / URL / 文件哈希的行数;`kept` 只数 IP 行),`drops` 行换成 `row_empty / ip_bad / key_bad / key_type_unknown / min` 五个计数(IP 格子空不再算丢——域名 / URL / 文件哈希的行照留;五个计数加起来可以大于 `dropped`,因为一行可以只丢键、IP 行照留;`dropped` 只数既没进 IP 库也没进证据索引的行)。看日志的办法见[第 8 章](#8-故障排查)「读容器日志」。

**真表头核对。**每次读文件都先读真文件的表头,把声明里的列名对着它换算成列号;上游改了表头、列名不存在、表头两格同名 → 这次下载不生效,盘上旧文件一个字节不动,日志里是 `declared csv source <源名>: …` 开头的错。表头像数据时改 `header: false` 加 `names`。

**自检:`--validate`。**上面五步第②条已经说了命令;补一句它扫两个目录(仓内和数据目录),只读。

**暂不支持。**带密钥的源、读本机文件的源、条目数比上次掉一半就拒绝生效、文件夹自动监听。

带域名 / URL / 文件哈希行的声明已支持(#1859):两种可声明的形状见上文;更复杂的域名 / URL / 文件哈希的行(一行同时记 URL 和主机域名、按值长度核对算法、每行分类复杂)仍走 Python 源。

### 运行期重新扫描、移除与清盘

**重新扫描看什么。**不做文件监听:文件放进去要等点「重新扫描」或下次重启;连点不并发,名单没变就什么都不做。结果面板逐文件一行,七种状态:

| 面板状态(en) | 意思 | 要做什么 |
|---|---|---|
| 新增(Added) | 新放进来的文件,校验通过,源已进名单 | 等下载重建;要让某把 key 查到,去 API Keys 勾上 |
| 已更新(Updated) | 同一个文件内容变了,启停状态保留 | 改了 `url` 或 `filename` 会重新下载,否则只重建 |
| 未变(Unchanged) | 文件内容没变 | 不用管 |
| 有错，未生效(Error, not applied) | 这个文件没过校验,后面括号里是原因;行号在接口返回的 `line` 字段里,页面不显示,要行号跑 `--validate`;上一版好的定义继续跑(有的话) | 照原因改文件,再点一次「重新扫描」 |
| 已移除(Removed) | 文件被搬走或删了,源从名单里去掉,数据留盘 | 想释放空间见下文「清盘」 |
| 被同名源顶替(Superseded by a same-name source) | 另一个文件里有同名且合法的源,这个文件里的让位 | 只留一份,或改名 |
| 已跳过(Skipped) | 没参与:`.py` 在公开演示模式或开关关闭时不加载 | 看那一行给的原因 |

面板头部带「变更的源：」名单;数据目录为空时出「没有扫到任何源文件(数据目录为空)」。

**面板写着「这次扫描没有生效：」怎么办。**整批没换:多半是两份文件互相牵扯(一份的 `republishes` 还写着已经删掉的另一份,或 `publisher` 声明不自洽)。注册表、派生表、查询池都没动;照原因修文件或把它移出 `sources.d/`,再点一次。面板还会提醒:盘上这个状态下次重启也起不来——别绕过面板直接重启,先修。

**移除 = 搬文件,不是销毁。**点「移除」→「确认移除」后,后端把文件搬进 `sources.d.removed/<UTC 时间戳 YYYYMMDDTHHMMSSZ>-<内容 sha256 前 8 位>-<原文件名>`(同一秒同一内容再加序号),再重新扫描;查询立刻看不到这个源,数据留盘。一个 `.py` 文件里有多个源时,移除其中一个等于搬走整个文件。这个源的「禁用」状态一并清掉(否则以后同名源重新加进来会被静默禁用)。移除后留着不动的:哈希留档 `hash-retention/raw/<源名>/`、`alerts.db` 里的历史行、运营台账、评估历史。想加回来:把文件从 `sources.d.removed/` 搬回 `sources.d/`,再点「重新扫描」。

**已移除源留下的数据与清盘。**已移除源的原始文件与库族文件用两条管理路由显式清:`GET /api/sources/residue` 只列不删(来源页只列旁边有库族文件的残留);`POST /api/sources/residue/<源文件名>/purge` 请求体 `{"apply": true}` 才删,缺省只列;四种拒绝:对象还在注册表里、只有裸原始文件而旁边没有库族文件、名字不合法、开关关着。开关 `IP_RADAR_SOURCE_PURGE_ENABLED`:恰好 `0` 全关,恰好 `1` 全开,不设时公开演示模式关、其他部署开。清盘后仍保留四样证据:`hash-retention/raw/<源名>/`、`alerts.db` 历史行、运营台账、评估历史。只剩裸原始文件的残留留给命令行 `python -m ipdb._purge_removed_source <源文件名>`(先 dry-run,再 `--apply`)。

**`.py` 源的安全边界。**加载 `.py` 就是运行数据目录里的代码,权限和服务进程一样;文件放进去要等重新扫描或重启;每个导入 `ipdb` 的进程(批查询工作进程、重建子进程、评估脚本、`--validate`)都会跟着加载一遍。开关 `IP_RADAR_DATA_PY_SOURCES` 恰好等于 `0` 才关,其余值或缺省都开;`IP_RADAR_PUBLIC_DEMO` 恰好等于 `1`(公开演示模式)一律不加载。两个开关都写进 `docker-compose.yml` 的 `environment` 块。

**数据目录源是私源,怎么让 key 查到。**匿名查询、key 的缺省集合都不带它;在管理台 API Keys 里对那把 key 勾上这个源才查得到(先关「全部源」开关再勾,见上文五步④)。

### 评(Evaluate)

评估的两个消费面,数字同源:

- **管理台**在每个源旁展示实测源间一致率(θ)(90% CI)与其声明 r,`/api/eval*` 提供背后的报告卡(仅 admin;见 [API 参考](#7-api-参考))。
- **评估 CLI**,在克隆的 `backend/` 下运行:

```bash
python -m ipdb._eval --model          # 全体启用源(评估某一源时不含它自己)的相互印证对照模型 + 验收套件
python -m ipdb._eval --all            # 评估全部源
python -m ipdb._eval --audit          # 转载关系审计:源与源之间谁抄了谁,以历次保存的模型文件为证据(只报告,仅供参考)
python -m ipdb._eval --anchors        # 已知答案回归检查;任一失败即 exit 1
python -m ipdb._eval --dsem           # DS-EM 公平对决:市场 vs 声明 r vs π̂(π̂ = 评估程序算出的真实比例估计;仅供参考)
python -m ipdb._eval --help           # 全部旗标(temporal、demand、readout…)
```

旗标背后的哲学:**测量建言,人裁终局。**源间一致率(θ)是按各源互相印证的程度算出的参考值——量的是印证,不是正确性。任何实测值都不会自动回流生产权重;采纳一个实测值必须走人工评审 PR 并引用评估报告。`--anchors` 回归检查是唯一硬失败模式——它钉住已知答案,防止重构让融合悄悄漂移。

**带证据索引的源,证据索引缺席不判失配。**二十三个带证据索引的源(threatfox、tweetfeed、netapi_domains、ransomware_live、urlhaus、spamdomains、loldrivers、phishunt、aprensec_malware、phishing_database、smet_nrd、threatdefence、threatcluster、artex_ioc_feed、sgitf_ai_agents、certsi_hashes、malwarebazaar、phishdestroy、codelake、codelake_hashes、validin_phish_feed、unit42_timely_iocs、dnsbunker_cti)除主数据表外还会随建一份证据索引,文件名以 `.strkeys.lmdb.ptr` 结尾。评估做测量对齐检查(拿测量用的数据目录逐源纪元比对生产镜像快照)时,证据索引在镜像快照里有、测量用的数据目录里没建,检查放行、不判失配。放行有三条边界:两侧都有证据索引时仍逐值比对,证据索引纪元漂移照旧拒;数据目录一侧多出证据索引指针也仍然拒(放行不外溢);被放行的证据索引指针会在检查结果的 `detail` 里点名留痕。另外这只适用于测量对齐这一步:镜像与生产快照之间的对齐检查不豁免——镜像残留着已撤证据索引源的指针,照样判失配。

### 调(Tune)

- **某源超额宣称**(源间一致率(θ)持续低于其 r):在引用评估报告的 PR 里下调声明 r,或在 Sources tab 先停用再想。
- **某源冗余或有害**(净影响评估说移除它能改善整体表现):停用,想清楚后删模块。
- **上游沉默了**:日落检测的故事——feed 冻结、上游不再出新数据,而每轮刷新仍会把本地文件重写一遍,`Updated` 列照常显示「新」。准入检查(`--gate`/sentinel 机制,维护者级——见模块 help)的存在就是防止冻死的 feed 被意外重新收编;页面上的内容年龄只是本地文件年龄;上游冻结现在会以停更告警浮出(Lark 线 = max(3 × 刷新周期, 72h),可用源的 `content_stall_days` 覆盖,#1677),页面上在详情层的**内容未变**行可见。

### 退役(Retire)

停用保留数据(重新启用即刻生效);删除模块则在下次启动时把源从注册表移除。数据目录来的源走来源页的「移除」(搬走文件、数据留盘),见上文[「运行期重新扫描、移除与清盘」](#运行期重新扫描移除与清盘)——退役 = 移除加清盘两步:移除只搬文件,清盘才释放空间。无论哪种,退役任何带权重的源后重跑一遍 `--anchors` 和 `--model`——全体源的相互印证结构变了,而这个检查跑起来很快。

## 7. API 参考

同源网页无需 key。程序化访问需要 API key([管理台 → API Keys](#5-管理台)),以 `Authorization: Bearer <key>` 发送。错误统一信封 `{"error": {"code": "...", "message": "..."}}`,带机器可读码(`unauthorized`、`bad_request`、`rate_limited`、`source_not_found`、`internal`…);限流响应附 `retry_after` 秒数。预热期间查询端点答 `503` 与头 `X-IPRadar-Reason: warming`。演示站部署上,匿名网页读依旧免 key,但必须带浏览器头 `x-ipradar-client: web`——缺头一律 `403`,`GET /api/db-status` 只带该头即可匿名读(匿名限流桶照算)。头的语义见 [`deploy/README.md`](../deploy/README.md)。

交互式 schema 在 `/docs` / `/redoc` / `/openapi.json`,默认关闭——设 `IP_RADAR_ENABLE_DOCS=1`(重启)开启;公开部署保持关闭。

### 限流

| 身份 | 桶 | 限额 |
|---|---|---|
| 匿名(按 IP) | 批量查询(`query/stream`、`upload/stream`) | 12 / 分钟 |
| 匿名(按 IP) | 单查(`lookup/{ip}`、`…/stix`、`stix/bundle`) | 30 / 分钟 |
| 匿名(按 IP) | 反查(`lookup/by-family`、`lookup/by-domain`、`lookup/related`) | 6 / 分钟,每页最多 50 条 |
| API key(按 key) | 全部查询端点(含反查),共享一桶 | 60 / 分钟 |
| 任何人(按 IP) | 管理台登录尝试 | 5 / 分钟 |

`IP_RADAR_RATELIMIT=0` 整体关闭(任何可达的部署都不建议)。

### 端点

| 方法与路径 | 作用 | 鉴权 |
|---|---|---|
| `GET /api/lookup/{ip}` | 单查——完整融合结果 | key |
| `GET /api/lookup/{ip}/stix` | 同上,STIX 2.1 bundle(旧形状,保留兼容) | key |
| `GET /api/lookup?q=<查询对象>` | 单查——域名 / URL / 文件哈希;IP 也可以。返回 `key` / `result` / `related` / `resolver`。`related` / `related_objects` 只是单查回应里顺带的两小段;全部关系在 `GET /api/lookup/related`。它的回应 JSON 也是 `GET /api/stix/bundle?q=` 里 `report.x_ipradar_lookup` 块的来源 | key |
| `GET /api/lookup/related?q=<查询对象>` | 一个查询对象(IP / 域名 / URL / 文件哈希)的全部关系——每种适用的关系一组,各带状态与一页条目;翻某一种的后续页带 `kind=`、`offset`、`limit`(≤ 200;匿名调用方每页帽 50,见[限流](#限流))。条目 = 方向 + 动词 + 对象 + 来源,不带判定;每个 `target` 都能直接喂给 `GET /api/lookup?q=` | key |
| `GET /api/stix?q=` | 任意查询对象(IP / 域名 / URL / 哈希)的 STIX 2.1 bundle(旧形状,保留兼容;对象种类见[导出](#4-导出)) | key |
| `GET /api/stix/bundle?q=<查询对象>` | 新模型的 STIX 2.1 bundle——页面导出默认,任意键型(对象种类见[导出](#4-导出)) | key |
| `GET /api/lookup/by-domain?q=<域名或 URL>` | 反查——`q` 的主域名名下被检举过的全部查询对象。只回键,不带判定。分页(`offset`、`limit` ≤ 200——匿名调用方每页帽 50;`exclude` 用来排掉出发的那个键) | key |
| `GET /api/lookup/by-family?name=<家族名>` | 反查——带着这个恶意软件家族名的全部查询对象,按原串精确匹配。回应形状与分页帽同上(匿名每页 50) | key |
| `POST /api/query/stream` | 批量查询,NDJSON 流(不生成 STIX) | key |
| `POST /api/upload/stream` | 文件上传批量查询,NDJSON 流(不生成 STIX) | key |
| `GET /api/db-status` | 记录数、过期、预热标志、自动刷新状态 | key |
| `GET /api/sources` | 源目录 + 健康;带域名 / URL / 哈希行的源多一格 `reverse_index`(`built` / `not_built`)和一个 `keys` 块(状态 `ok` / `lagging` / `not_built` / `unknown`、纪元号、写入时间、总条数与三类条数)。数据目录来的源多两个键 `declared_in: "data"`、`declaration_path`,仓内源不带;每个源另有 `private`(私源为 `true`,来源页给这类源加「私源」徽章)| admin |
| `GET /api/sources/key-types` | 按类型查询总开关状态(`{"enabled":{"domain":…,"url":…,"hash":…}}`) | admin |
| `PATCH /api/sources/key-types` | 拨按类型总开关(`{"type":"url","enabled":false}`);立刻生效、不排重建 | admin |
| `PATCH /api/sources/{name}` | 启停源(`{"enabled": false}`) | admin |
| `POST /api/sources/{name}/update` | 强制单源刷新 → `task_id` | admin |
| `POST /api/sources/rescan` | 重新扫描数据目录 → `RescanResultOut`(有文件出错也回 200,错误在结果里;名单没变 `applied=false`) | admin |
| `DELETE /api/sources/{name}` | 移除一个数据目录源(搬走文件再重新扫描)→ `RescanResultOut`;404 `source_not_found`、409 `source_not_removable`(不是数据目录源,或搬走后跨文件检查不过、文件已放回原处) | admin |
| `GET /api/sources/residue` | 列出已移除源留在盘上的残留(只列不删;清盘开关关着回 `enabled:false` 空清单) | admin |
| `POST /api/sources/residue/<源文件名>/purge` | 清盘一个已移除源的残留(请求体 `{"apply": true}` 才删,缺省只列);403 清盘开关关着、400 源文件名不合法、404 无此残留、409 源还在注册表里 | admin |
| `POST /api/update-db` | 全部启用源排批量刷新 | admin |
| `POST /api/update-db/pause` / `resume` / `cancel` | 批量生命周期控制 | admin |
| `GET /api/tasks` | 任务快照(状态、进度、错误) | admin |
| `POST /api/tasks/{task_id}/cancel` | 取消单个任务 | admin |
| `GET /api/events` | 任务/批量事件的 SSE 流 | admin |
| `GET /api/eval` · `/api/eval/model` · `/api/eval/{source}` | 评估总览 / 整体模型 / 单源报告 | admin |
| `POST /api/eval/{source}/run` | 触发一次评估(202 Accepted) | admin |
| `POST /api/eval/jobs/{job_id}/cancel` | 取消一次进行中的评估 | admin |
| `POST /api/ops/rounds` · `GET /api/ops/rounds/summary` | 触发一运营轮 / 各轮状态摘要 | admin |
| `GET /api/ops/items` · `/api/ops/items/by-source` · `GET /api/ops/items/{item_id}` | 待审条目——列表 / 按源 / 详情 | admin |
| `POST /api/ops/items/{item_id}/review` · `/decide` · `POST /api/ops/items/close-recovered` | 审阅 / 裁决一条待审;批量关掉已自愈项 | admin |
| `GET /api/ops/ledger` · `/api/ops/ledger/records` | 运营轮运行台账(每一步记录) | admin |
| `GET /api/ops/packages` · `/api/ops/packages/{name}` | 轮次报告——列表 / 单份报告 | admin |
| `GET /api/ops/precedents` · `/api/ops/precedents/{name}` · `/api/ops/precedents/export.zip` | 判例库——关键词检索 / 单条 / ZIP 导出 | admin |
| `POST /api/ops/ruling` | 给判例记一条裁决 | admin |
| `GET /api/ops/agent-config` · `PUT` | 运营 agent 的模型 / 供应商配置 | admin |
| `DELETE /api/ops/agent-config/keys/{kind}/{key_id}` | 删除一条已存的 agent 凭据 | admin |
| `POST /api/ops/lark/callback` | Lark 卡片动作回调(验签) | Lark 签名 |
| `GET /api/admin/alert-channels` · `PUT` | 告警渠道列表 / 整表替换(Lark 应用凭据同一次 PUT 提交) | admin |
| `PUT /api/admin/alert-channels/lark-app` · `DELETE` · `POST /api/admin/alert-channels/lark-app/test` | Lark 应用凭据——设置 / 清除 / 测试 | admin |
| `DELETE /api/admin/alert-channels/{cid}` · `POST /api/admin/alert-channels/{cid}/test` | 删除一个渠道 / 发一条测试消息 | admin |
| `GET /api/admin/tokens` · `PUT /api/admin/tokens/{env_var}` · `DELETE /api/admin/tokens/{env_var}` | 源密钥的 token 存储——列表 / 写入 / 清除(值永不回显) | admin |
| `POST /api/admin/keys` · `GET` · `PATCH /{sub}` · `DELETE /{sub}` | API key 增删改查 | admin |
| `POST /api/auth/jwt/login` / `logout` | 管理会话(HttpOnly cookie) | — |
| `GET/PATCH /api/users/me` · `GET/PATCH/DELETE /api/users/{id}` | 管理员账号管理（fastapi-users） | admin |
| `GET /api/version` | 当前 vs 最新版本、更新标志 | key |
| `POST /api/update` · `GET /api/update/status` | 页内自更新(选配挂载) | admin + token |

### 示例

单查(响应有裁剪——完整形态见[读懂结果](#3-读懂结果)):

```bash
curl -s -H "Authorization: Bearer $KEY" http://127.0.0.1:8000/api/lookup/1.12.0.1
# → {"ip":"1.12.0.1","country":{"value":"CN","confidence":100,...},"city":{...},
#     "asn":{...},"as_name":{...},"threat":{"verdict":"benign","confidence":0,...},
#     "classifications":{...},"attributes":{...},"is_reserved":false}
```

批量流——NDJSON,一行一个 JSON 对象;`row` 事件按每批完成的先后发出、各带输入时的 `idx`(调用方按 `idx` 排回输入顺序),`progress` 事件供你渲染实时计数:

```bash
curl -s -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -d '{"ips":["1.12.0.1","45.148.10.238"]}' \
     -X POST http://127.0.0.1:8000/api/query/stream
# → {"type":"start","total":2}
#   {"type":"progress","done":0,"total":2}
#   {"type":"row","idx":0,"result":{...}}
#   {"type":"row","idx":1,"result":{...}}
#   {"type":"progress","done":2,"total":2}
#   {"type":"done","invalid_lines":0,"ipv6_unsupported":0}
```

批量里混着域名 / URL / 文件哈希时,`done` 事件多一个 `recognized`(认出的这类行的数目);这些行的 `result` 换成查询对象的形状:

```bash
curl -s -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -d '{"ips":["1.1.1.1","example.com"]}' \
     -X POST http://127.0.0.1:8000/api/query/stream
# → {"type":"row","idx":0,"result":{"ip":"1.1.1.1",...}}
#   {"type":"row","idx":1,"result":{"key":"example.com","key_type":"domain","raw":"example.com",
#                                   "classifications":{...},"attributes":{...},"threat":{...},"error":null}}
#   {"type":"done","invalid_lines":0,"ipv6_unsupported":0,"recognized":1}
```

批量里若某类键被站点管理员按类型关掉(见管理台 Sources 的按类型总开关),这些行不发 `row`、不计入 `total`,`done` 事件多一个 `key_type_disabled` 计数(0 时不出现):

```bash
# URL 查询被管理员关掉时:
#   {"type":"done","invalid_lines":0,"ipv6_unsupported":0,"recognized":1,"key_type_disabled":2}
```

单查一个查询对象,以及它的 STIX:

```bash
curl -s -H "Authorization: Bearer $KEY" "http://127.0.0.1:8000/api/lookup?q=a.b.example.com"
# → {"key":{"type":"domain","value":"a.b.example.com","raw":"a.b.example.com"},
#     "result":{...同 IP 的融合结果...},"related":[{"relation":"subdomain-of","type":"domain","value":"example.com"}],
#     "resolver":{"configured":false,"reachable":null}}
curl -s -H "Authorization: Bearer $KEY" "http://127.0.0.1:8000/api/stix/bundle?q=a.b.example.com"
# → 新形状,与页面 Export STIX 下载的相同(见第 4 节)
curl -s -H "Authorization: Bearer $KEY" "http://127.0.0.1:8000/api/stix?q=a.b.example.com"
# → 旧形状,保留兼容
```

认不出的 `q`(包括空值)回 400,错误码 `invalid_key`。站点管理员按类型关掉某类查询时,该类键的单查(含按键 STIX、按域名反查、关系查询)回 403,错误码 `key_type_disabled`,`detail` 里带被关掉的类型;IP 查询与按家族名查询不受影响。

按主域名反查——列出这个域名名下被检举过的查询对象,不带它们的判定(要看判定,拿键去 `GET /api/lookup?q=`):

```bash
curl -s -H "Authorization: Bearer $KEY" "http://127.0.0.1:8000/api/lookup/by-domain?q=a.b.example.com&exclude=a.b.example.com"
```

回应示例同英文版那一段(`mode` 为 `registrable_domain`,`group` 是主域名,`items` 只带键型、键、来源、末见)。

`status` 的取值:`ok`(范围内的源都建了反查索引)、`partial`(有的源还没建,或者读的时候复核丢了几条,或者有索引是按另一版公共后缀列表建的)、`not_built`(都没建;每个带证据索引的源在自己下次刷新时建)、`blocked`(主域名下的键超过 5,000 个——多人共用的托管地址,比如 `raw.githubusercontent.com`;只回 `total`)、`excluded`(`unknown` / `unknown_loader` 不算家族)、`no_domain`(`q` 算不出主域名)。`total` 是索引里的条数,被排除的那个键也算在里面;按主域名反查的回应里,每个已建的源带一格 `psl_version`,是它的索引建的时候用的那一版公共后缀列表;顶层 `psl_version.index_matches_current` 为 `true` 表示范围内的索引都是用这一版自带的列表建的。为 `false` 时,那些索引是按另一版列表(或者不知道哪一版)分组的,那个源重建之前,个别键可能归在别的主域名下。不接受 IP 地址(回 `400 invalid_key`)。匿名每分钟 6 次、每页最多 50 条。

网页上的反查入口(#1033):详情面板里,证据行上的家族名可以点——点开列出带着同一个家族名的其他查询对象,再点一下收起(`unknown`、`unknown_loader` 不算家族名,不可点);域名和 URL 行另有一段,点「查看」列出同一主域名下的其他被检举查询对象。超过 5,000 条的主域名只给总数;数据源还没建反查索引时列不出来,到「数据源」页让源更新一次之后才有。每段首屏最多 50 条(网页是匿名),点「再取一页」取下一页;点列表里的一条,就是把它填进输入框、发一次新的单查。反查匿名每分钟 6 次,查询太频繁时页面会提示等一会儿再试。

一次要全一个查询对象的关系——统一关系端点按对象类型回「适用的每种关系一组」(IP 是 `resolved-by` / `urls-at` / `family`;域名是 `subdomain-of` / `resolves-to` / `alias` / `subdomains` / `aliased-by` / `family`;URL 和文件哈希各是自己的子集)。关系为观测到的关联线索，不构成恶意结论；对方性质以自身证据为准。翻某一种的后续页带 `kind=`、`offset`、`limit`:

```bash
curl -s -H "Authorization: Bearer $KEY" "http://127.0.0.1:8000/api/lookup/related?q=203.0.113.7"
```

```json
{
  "key": {"type": "ipv4", "value": "203.0.113.7", "raw": "203.0.113.7"},
  "groups": [
    {"kind": "resolved-by", "status": "off", "source_kind": "dns",
     "returned": 0, "items": []},
    {"kind": "urls-at", "status": "ok", "source_kind": "revindex",
     "total": 1, "offset": 0, "limit": 20, "returned": 1,
     "items": [{"direction": "in", "relation": "hosted-on",
                "target": {"type": "url", "value": "http://203.0.113.7/p.exe"},
                "source": "urlhaus", "last_seen": "2026-12-09T00:00:00Z"}]},
    {"kind": "family", "status": "not_built", "source_kind": "revindex", "returned": 0, "items": []}
  ]
}
```

这里每组的 `status` 在上面反查那几个取值之外多五种:`off`(自带的递归解析器没配置,解析类关系不可用)、`invalid`(解析器配置写错了——和「没配置」是两件事,详情看 `/api/db-status`)、`loading`(解析器的内存索引还在折,稍后再查)、`pending`(解析器已配置且可达,但第一轮解析还没跑完)、`not_applicable`(这个问题对这个对象不适用,比如主机已经是 IP 的 URL 查 `resolves-to`,或者 `co.uk` 这类公共后缀本身查 `subdomains`)。空的字段不出现:没有页的组不带 `total` / `offset` / `limit`,写法现算的关系(比如 `subdomain-of`)不带时间。

管理会话——登录种下 HttpOnly cookie(204 无 body);保留 cookie jar:

```bash
curl -s -c jar.txt -X POST http://127.0.0.1:8000/api/auth/jwt/login \
     -H "Content-Type: application/x-www-form-urlencoded" \
     --data "username=admin@ipradar.local&password=<你的密码>"
curl -s -b jar.txt -X POST http://127.0.0.1:8000/api/sources/blocklist_de/update
# → {"task_id":"0d125a7b..."}
```

SSE 任务事件——首事件恒为全量快照(重连安全),此后每次生命周期变更一个事件:

```bash
curl -s -b jar.txt -N http://127.0.0.1:8000/api/events
# → data: {"type":"snapshot","data":{"tasks":[...],"batch":{...}}}
#   data: {"type":"task","source":"bruteforce","state":"downloading","pct":42,...}
```

## 8. 故障排查

**查询答 503 "database is warming up"**——首次构建期的常态;横幅在跟踪进度。若超过 RAM 分档窗口(15–30 分钟)仍如此,查 `docker logs` 看是否有源卡在重试循环,查磁盘——卷满了会拖死构建。`503 no-sources` 表示所有源都被禁了:去 Sources tab 重新启用。

**读容器日志**——每行日志带应用级 UTC 时间戳（行内 asctime，对时以它为准）；json-file 驱动没有时间戳选项，要看 docker 自带的 RFC3339 时间戳用 `docker logs --timestamps`（前缀是守护进程本地时区，生产机 Europe/Berlin）。compose 健康轮每 30 秒从容器内 127.0.0.1 打的 `GET /api/db-status` 不产生 access log 行（4xx/5xx 仍保留）；人经网关查 `/api/db-status` 照常记录。

**key 源一直失败**——Tasks tab 的失败文本会点名缺的环境变量(`OTX_API_KEY not set…`)。key 放进 `.env.local`(gitignored),然后 `docker compose up -d` 生效。

**某源连续几天 `stale`**——看该行的内容年龄 vs 刷新节奏。注意刷新「成功」不代表上游真出了新数据:内容年龄只是本地文件最近一次成功刷新的年龄,上游冻结时该列照样回「新」——由详情层的**内容未变**行(#1677)与 frozen 告警浮出(上游冻结的兜底靠准入检查与评估,见[退役](#6-源生命周期加--评--调))。墙钟年龄增长且带失败 = 看失败文本;瞬时网络错误按逐级加长的间隔重试(连续两次真失败触发告警——若已配置,见[运维](#9-运维))。

**磁盘渐满**——每次刷新先落新 epoch 目录再翻指针,大重建期间新旧两份并存。6 GB 是底线;全开大 geo 源的忙碌机器多给些。

**反代后面所有限流一起炸**——限流器看到的是反代 IP。设 `IP_RADAR_PROXY_HEADERS=1`(并把 `IP_RADAR_FORWARDED_ALLOW_IPS` 设为反代网段),让逐 IP 桶看到真实客户端。

**管理台 404 或像被锁**——开了 `IP_RADAR_PUBLIC_DEMO=1` 的实例对匿名访客隐藏写/内部面(登录口 `POST /api/auth/jwt/login` 在任何地址都保持可达,主人始终能登录);维护者例外通道是 `IP_RADAR_DEMO_ADMIN_IPS`——完整语义见 [`deploy/README.md`](../deploy/README.md)。普通自托管则确认 admin 环境块已取消注释。

**更新横幅谎报有更新**——部署侧 tag 缓存问题:服务器上先 `git fetch --tags` 再构建,否则 `git describe` 回落旧基线(v1.4.2 现场记录)。

**演示站只在某一个网络下打不开**——比如家里的网络打不开 `ipradar.huxiao0207.dpdns.org`,换个网络(手机热点)就能打开:可能是路由器的 DNS 过滤拦了 `dpdns.org`——这是个很多人共用的免费域名后缀,有人在 eero Plus 的「Advanced Security」上遇到。现象和办法见 [#281](https://github.com/steponeerror/ip-radar/discussions/281)。

**刷新答 200 但正文不对**——上游可能回 HTTP 200 而正文是 HTML 错误页或空白;这一轮按失败处理:上一版数据文件保持不动,任务和日志里有一行拒收理由(如 `Empty response from …`、`HTML error page`);连续拒收仍按原有重试节奏。

**Firefox/某客户端连吃 429**——你在以单 IP 撞匿名桶;换 API key(共享 60/分钟)或把批量摊开。

**加了一份仓内声明之后服务起不来**——日志里有 `发布者声明违规(source …)`:与源名不同的 `publisher` 至少要有两个源在用,只有一个源时把 `publisher` 写成与 `name` 相同。先把那份文件移出仓内 `sources.d/`,改好再放回;仓内声明这一条 `--validate` 不查,它会在同一处甩出 traceback。数据目录的声明不会走到这里:自 #1842 起 `--validate` 和加载期都按文件报错、跳过这一份,服务照常启动。

**数据目录里放了一份声明,来源页清单里没有它**——点「重新扫描」,看结果面板里那个文件那一行:「有错，未生效」后面是原因(如文件名去扩展名后不是合法标识符);`.py` 文件逐个显示「已跳过」,原因是公开演示模式不加载或开关关闭。在容器里跑 `docker compose exec ipradar python -m ipdb._declarations --validate` 自检。

**重新扫描后面板写着「这次扫描没有生效：」**——见[第 6 章](#6-源生命周期加--评--调);要点是两份文件互相牵扯时整批不换,照原因修或把文件移走再点一次。

**新加的源单查能查到、批查询查不到**——重新扫描后面板写着「批查询用的进程池没有换成新池，新加的源要等下次重启才能在批查询里查到：」加后端原因;重启一次容器,新源就进批查询。

## 9. 运维

### 升级

```bash
git pull && docker compose up -d --build
```

`ipradar-data` 卷原地不动，升级无数据迁移——**升到非 root 版（容器以 uid 10001 跑）有一次性例外**：旧卷文件是 root 属主，`up -d` 之前先 `docker compose stop ipradar`，然后执行一次 `docker run --rm -v ip-lookup-tool_ipradar-data:/mnt alpine chown -R 10001:10001 /mnt`。不做 chown 应用不会崩，但会半残：读照常、healthcheck 照绿，所有写（重建、告警、管理员登录）静默失败；现版 entrypoint 对此 fail-loud（`docker logs` 首屏 `FATAL` 后退出 1）。公开页横幅会告知新版本并给出命令（"Check for updates" 刷新检查）。

**页内自更新(选配)**:取消 `docker-compose.yml` 里自更新挂载的注释(docker.sock + 仓库目录 + `IP_RADAR_UPDATE_TOKEN`),重启后横幅上出现 "Update now" 按钮。三个值得单列的注意点:

- 仓库目录挂载必须是**绝对宿主路径**(`/home/you/ip-radar:/app/repo`)——`./` 相对路径会破坏容器内的 compose 回放。
- 挂 docker.sock 等于给容器宿主级 root 控制权——该模式适合局域网自托管,不适合公开机器。
- 容器内 git pull 写的文件属主是 root(宿主侧操作可能需要 `sudo` / `git safe.directory`);而且改了被跟踪的文件(如 `.env`)后 `git pull --ff-only` 会按设计拒绝更新——本地覆盖放 `.env.local`。
- **非 root 容器（本版起）：页内自更新不可用**——uid 10001 对 docker socket 与 root 属主的 `/app/repo` 均无写权限，"Update now" 按钮不会出现。确需保留，在 compose 里覆写 `user: "0:0"`（放弃非 root 加固），或把容器加进 docker 组并把 repo 目录属主改成 10001。

### 备份与恢复

全部状态在一个命名卷里(`ipradar-data` → `/app/data`):逐源原始下载、LMDB epoch 目录(每次重建生成的新版本目录)及其 `.ptr/.count/.cov/.disjoint/.rev/.plens` 伴随文件、SQLite 双件 `auth.db`/`alerts.db`。卷里还有哈希留档目录 `hash-retention/`(索引库 `index.lmdb` 族、`raw/` 原始证据文件、`index.lmdb.meta`/`sources.json` 旁证)。重建从不原地写——新 epoch 落地,指针原子翻转。启动时后端会对数据目录一层直下的条目(纪元目录及其 `.ptr/.count/.cov/.disjoint/.rev/.plens` 伴随文件)对一遍活源保护集合,没有源认领的打一行 WARNING(只报不删,`orphan stores: …`;典型是撤源后留下的旧库,许可停用源(greensnow / ip2proxy)的库也列为无源认领——它们不会被重建,是否删除由你亲手决定)——这是提示旧证据还在,不是错误。

开发机另有一份月频自动同步的生产卷镜像(月轮推送),已声明为「唯一的自动异地副本」(范围 = LMDB 源数据),恢复路有演练脚本(`scripts/backup_rehearsal.py`)验证——留档目录随卷走、随月轮镜像同步,演练脚本把它当一族核对(排除出随机抽样)——见 `deploy/ops-cron.md`「备份 = 月轮镜像同步」一节。

**停机拷贝(最简,恒一致):**

```bash
docker compose stop ipradar
docker run --rm -v ipradar-data:/data -v "$PWD:/backup" alpine \
     tar czf /backup/ipradar-data-$(date +%F).tgz -C /data .
docker compose start ipradar      # 永远不要 `down -v` ——那会删卷
```

**热拷贝(按源,停不了机时):**先拷 epoch 目录、最后拷伴随文件,再确认 `.ptr` 没在拷贝中翻转(翻了就重拷该源)。SQLite 双件用 `sqlite3 <db> ".backup /target"`——写入中途的 `-journal` 伴文件会让裸拷贝撕裂。

**恢复:**把卷拷回去,`docker compose up -d`,然后核对启动行 `Loaded <count> <source> + …` 与备份前的 `/api/db-status` 一致。

真正不可再生的只有 `auth.db`/`alerts.db`(key、告警历史)、数据目录的 `sources.d/`(你自己的声明文件和 `.py` 源)与 `sources.d.removed/`——后两样同属手工件,丢了要重写;它们在数据卷里,随卷备份。若你保有 `_calibrated.json` 校准覆盖,它同属此列(手工声明的可靠性永不自动再生)。其余数据文件都能从公共 feed 重新下载——最坏情况,丢卷的代价是一次冷启动,而不是你的配置。

### 源告警(选配,默认静默)

调度器跟踪每个源的存活,但除非你接了通知槽,否则一言不发。把 `IP_RADAR_ALERT_URLS`(`environment` 块或 `.env.local`)设为逗号分隔的 [apprise](https://github.com/caronc/apprise) 风格 URL——`mailto:you@example.com`、Discord/Telegram/飞书 webhook。出现下面任一触发条件时,你会收到一条合并消息:

- 某源停止更新;
- 持续下载失败;
- 库加载失败(如 epoch 损坏);
- 数据目录所在盘可用占比跌破 `IP_RADAR_DISK_FREE_ALERT_PCT` 告警线(%,缺省 10;非数回缺省;0=永不告;>100=恒告;`IPRADAR_AUTO_REFRESH=0` 时不检查;每集 24 小时至多一条,恢复后重新起算);
- 容器重启(首次启动、上次正常退出、上次未正常退出)。

重启生效。无论是否配置,逐源健康恒可在 `/api/sources` 看到。

另一条出声点:cron 车道的运营健康轮(`deploy/ops-cron-v2.sh`)收口失败时,轮包装层(`ops/agent-v2/round-fail-alert.mjs`,#1578)按轮号去重——补一行 `round_failed` 台账并经 apprise 外发一次告警(正文带退出码与日志尾行);失败告警之外的出声面:#1580 起 cron 成功路径尾步补喂 itemize「要裁」推送(`python3 -m ipdb._ops_cron_feed`,日志一行进 cron 日志,失败只记注记不拦 cron),apprise 故障只记日志不拦 cron。

### 缓存盘保温(默认关)

上面「机械盘部署」的总开关 `IP_RADAR_DISK_CACHE_TIER` 同时打开缓存盘保温:启动后(有源要刷新时先等刷新停下,最多等 `IP_RADAR_WARM_STARTUP_WAIT_MAX_S` 秒,缺省 180;填 0 = 不等)、每个源重建后、以及定时(`IP_RADAR_WARM_INTERVAL_H`,小时,缺省 2)用 O_DIRECT 整读一遍,把热数据压在缓存层里。其他机器别开——关着时零变化(不起线程、不读文件、不装钩子)。一轮跑的期间逐文件给在飞查询让路:读每个文件前先看在飞查询计数,有查询就等(每个文件最多等 2 秒,等满了照样读),一轮最多 30 分钟——没轮到的文件留到下一轮再读。

- **怎么判断开不开**:和查询并行是同一个判断,跑 `docker compose exec ipradar python -m ipdb._disk_tier`(读 32 个随机块两遍,给出要不要开的建议)。
- **怎么量**:每轮打一行 INFO,形如 `ssd-cache warm: 70 files, 1793 MiB in 25.0 s (72 MiB/s)`——看 MiB/s 和每轮耗时。
- **部署后第一轮的日志**:先有 `ssd-cache warm thread started`;启动刷新在跑时多一行 `startup round waiting for startup refresh (max 180.0 s)`;读之前有 `startup round starting after N s (refresh busy=False)`——`False` 说明是等刷新停了才读,`True` 说明等到上限了刷新还没停(这一行是 WARNING,整读和刷新在抢盘,查询可能变慢)。从 `thread started` 到整读完成行的秒数就是冷窗。

### 重建 IO 优先级(best-effort 最低档)

为什么:机械盘机器上(2026-11-30 线上实测,2 GB 内存 + 机械盘 + `mq-deadline`),大源的子进程重建会把磁盘占满,服务进程的读和日志写排不上队,连 `/api/version` 都 20 秒超时。做法:子进程重建(`IP_RADAR_REBUILD_SUBPROCESS=1`)的子进程一启动就把本进程 IO 优先级设成 best-effort 最低档(`ioprio_set(IOPRIO_CLASS_BE, 7)`,等同 `ionice -c2 -n7`;`IP_RADAR_REBUILD_IONICE=0` 可关)。`mq-deadline`/`none` 这类不理 IO 优先级的调度器下是空操作;`bfq` 下生效,最忙时重建只分到一小份(bfq 按权重分,最低档权重最小),没人用时照样独占整盘。刻意不用空闲档(`ionice -c3`):空闲档只在盘完全没人用时才给带宽;按这个语义推断,查询不断的机器上大源重建几乎不走,最后被停顿线(`IP_RADAR_REBUILD_QUIET_MAX_MIN`,60 分钟没读到子进程输出判挂死)杀掉再重试——这条是从语义推出来的,没有专门实测。**机械盘机器把这块盘的调度器设成 `bfq`,否则 IO 优先级不生效**:写两条规则,重启后仍在——开机加载模块 `/etc/modules-load.d/bfq.conf`(内容一行 `bfq`),udev 规则 `/etc/udev/rules.d/60-io-scheduler.rules`(一行 `ACTION=="add|change", KERNEL=="sd[a-z]", ATTR{queue/rotational}=="1", ATTR{queue/scheduler}="bfq"`);不重启的临时办法是 `echo bfq > /sys/block/<盘>/queue/scheduler`。查看当前调度器:`cat /sys/block/<盘>/queue/scheduler`,方括号里的就是。怎么确认生效:宿主机上 `ionice -p <子进程 pid>` 应答 `best-effort: prio 7`;重建结束后容器日志里有 `rebuild child: IO priority set to best-effort lowest`(后面带读回值)。重建因此变慢、逼近 60 分钟静默线报「重建停顿」时,调大 `IP_RADAR_REBUILD_QUIET_MAX_MIN`。这张票只管优先级;重建本身的内存映射抖动(大源在这类机器上七小时没建完)另见 #658。

### 可选:自带递归解析器(默认关)

仓里带一个可选的递归 DNS 解析器(Unbound),做成 compose 服务。不开启就不起——默认部署不构建、不启动它,应用也当它不存在。

IP Radar 不向任何线上服务要情报,也不把你要查的东西交给第三方。唯一的外发是本实例自己部署的递归解析器发出的域名查询:每天一轮,只查情报源列出的域名和 URL 的主机。每条解析记录都带着查询时间、回答的解析器和答案;原始记录原样保留,随时可以回算。

- `IP_RADAR_RESOLVER=unbound:5053` —— 应用的开关。写进 `.env.local`(或自己部署目录的 `.env`);留空或不写 = 解析关着。
- `COMPOSE_PROFILES=resolver` —— 起解析器容器。这个变量是 compose 自己的:命令行或项目目录 `.env` 里给才算,`.env.local` 不算。

两步开:

```bash
printf '\nIP_RADAR_RESOLVER=unbound:5053\n' >> .env.local
COMPOSE_PROFILES=resolver docker compose up -d --build unbound
docker compose up -d ipradar
```

用 `printf` 不用 `echo`:`.env.local` 末行没有换行时,`echo` 会把新变量接在上一行后面,把前一个变量的值写坏。

解析器不发布任何端口——只有 compose 缺省网络里的容器连得到。镜像只在升钉住版本时才构建(Alpine 仓库只留每个包的最新一版,上游一出新 Unbound 旧版本号就在构建时变红——改 `docker/unbound/Dockerfile` 的 apk 版本号和 `docker-compose.yml` 的 image 标签两处):

```bash
COMPOSE_PROFILES=resolver docker compose build unbound
```

日常升级(profile 开着时——命令行给了 `COMPOSE_PROFILES=resolver`,或 `.env` 里写了——不要用不带服务名的 `up -d --build`,它会连带重建解析器镜像,上游一出新版本号就红):

```bash
docker compose up -d --build ipradar
```

解析器开着之后,应用还会每天跑一轮解析(后台调度线程):每天到 `IP_RADAR_RESOLVE_AT`(缺省 `07:10` UTC)先重探解析器、再占运营串行车道(真在下载 / 建库的源任务优先,排队的源任务继续等着),然后解析所有带证据索引的启用源的证据索引里出现过的域名和「URL 主机是域名」的名字。四个可调变量,缺省值与更新日志里写的是同一组数字:`IP_RADAR_RESOLVE_AT`(`07:10`,`HH:MM` UTC)、`IP_RADAR_RESOLVE_ROUND_MAX_MIN`(每轮 `20` 分钟)、`IP_RADAR_RESOLVE_MAX_NAMES`(每轮 `150000` 个名字)、`IP_RADAR_RESOLVE_WINDOW_DAYS`(滚动索引保留 `30` 天)。占不上道或探活失败隔 30 分钟再试,最多 4 次,全失败记一条 `skipped` 轮;启用后的首次部署会在探活通过后几分钟内补跑一轮。一轮到预算即停(`partial`),可被取消,连续 100 个超时且重探失败即熔断。记录与手工写入同一套格式,落在 `<data_dir>/dns-obs/` 下——不开解析器就不会发出任何查询。

### 维护者注记

发版两个坑:release commit 必须含至少一个非 markdown 文件变更(CI 的 `paths-ignore` 跳过纯 `**.md` 推送,纯 md 的发版 commit 不会触发 tag↔CHANGELOG↔GitHub Release 一致性检查闸);部署服务器上构建前先 `git fetch --tags`,否则版本端点回落旧基线、横幅谎报更新。

## 10. 周边生态

- **[IP Radar Desktop](https://github.com/steponeerror/ip-radar-desktop)**——常驻托盘的伴侣应用:一个全局热键查询剪贴板里的任何 IP,逐源判定并排看,整张列表一发入魂。Linux/macOS/Windows 安装包在其 Releases 页。
- **集成**——各带自己的 README:[fail2ban](../scripts/fail2ban/README.md)(先过本地判定再封禁;CDN 边缘跳过、确认恶意长封)、[Graylog](../integrations/graylog/README.md)(查表把源 IP 变成国家/ASN/融合判定,零插件)、[Wazuh](../integrations/wazuh/README.md)(把每条含 IP 告警富化成 ECS `threat.indicator` 后续告警)。
- **AI skills**——三个源生命周期 skill 在 `.pi/skills/`(`discover-intel-sources`、`add-intel-source`、`manage-intel-source`);见[生命周期章](#6-源生命周期加--评--调)。
- **评估报告卡**——每个源的源间一致率(θ)历史与报告卡都在管理台里看（`/api/eval*`），无需另存文件。
- **在线演示**——[ipradar.huxiao0207.dpdns.org](https://ipradar.huxiao0207.dpdns.org)，只读模式（查询完全可用）。

## 附录:数据源清单与致谢

下面每一份数据都属于它的提供方——感谢它们一直开放、一直维护。🔑 = 要免费/付费密钥（去哪填见[README「三分钟跑起来」](../README.zh-CN.md#三分钟跑起来)）；`*` = 聚合源，荣誉归于上游列表的维护者。

### 威胁信誉

| 源 | 提供方 | 贡献 | 🔑 |
|---|---|---|---|
| abuseipdb | [AbuseIPDB](https://www.abuseipdb.com/) | Most-reported attacker IPs | 🔑 |
| otx | [AlienVault OTX](https://otx.alienvault.com/) | Community threat pulses (IPv4 indicators) | 🔑 |
| otx_subscribed | [AlienVault OTX](https://otx.alienvault.com/) | Subscribed pulse library (curated honeypots / C2 lists) | 🔑 |
| spamhaus | [Spamhaus](https://www.spamhaus.org/drop/) | DROP/EDROP hijacked ranges | |
| stopforumspam | [StopForumSpam](https://www.stopforumspam.com/) | Forum-spammer IPs (365-day window, report counts) | |
| threatfox | [abuse.ch](https://threatfox.abuse.ch/) | Malware IOC feed (CSV/ZIP) | 🔑 |
| urlhaus | [abuse.ch](https://urlhaus.abuse.ch/) | Malicious URLs → IPs | 🔑 |
| tweetfeed `*` | [TweetFeed](https://github.com/0xDanielLopez/TweetFeed) | Crowd-sourced IOCs from X/Twitter | |
| ransomware_live | [Ransomware.live](https://www.ransomware.live/) | 勒索团伙归属:哈希 / IP / URL / 域名 → 团伙,及团伙用的 ATT&CK 技术与工具。仅限非商用;商用部署须自行取得 Ransomware.live 书面批准 | 🔑 |
| ipsum `*` | [IPsum](https://github.com/stamparm/ipsum) | Daily compile of many public blocklists | |
| firehol `*` | [FireHOL](https://github.com/firehol/blocklist-ipsets) | Level1/2 + abusers/proxies/webserver 子列表 | |
| blocklist_de `*` | [Blocklist.de](https://www.blocklist.de/) | 10 attack-type sublists + aggregate | |
| emerging_threats | [Proofpoint ET](https://rules.emergingthreats.net/) | Provenance-curated firewall blocklist | |
| binarydefense | [Binary Defense](https://binarydefense.com/banlist.txt) | Honeypot attacker banlist | |
| bruteforce | [BruteForceBlocker](https://danger.rulez.sk/) | SSH brute-force attacker IPs | |
| ciarm | [CINS Army](https://cinsscore.com/) | Passive-reputation bad-guys list | |
| greensnow | [GreenSnow](https://greensnow.co/) | Compromised-host blocklist | |
| dataplane | [Dataplane.org](https://dataplane.org/) | Rolling 7-day sensor signals (merged) | |
| dshield | [DShield](https://feeds.dshield.org/block.txt) | Top-attacker /24 blocks (attack counts) | |
| f3csystems | [f3cSystems](https://github.com/f3cSystems/BlockList_IP) | Honeypot scanner blocklist (Sekoia sensors) | |
| reportedip | [ReportedIP](https://github.com/reportedip/reportedip-blacklist) | WordPress-honeypot community reputation | |
| siberkapan | [SiberKapan](https://siberkapan.org/) | Turkish honeypot-network sensor blocklist | |
| threatbook_aiagent | [微步在线 Artex FAQ](https://threatbook.cn/ArtexFAQ.txt) | Artex / CyberStrikeAI 智能体相关主机情报（每日两张 IP:端口清单，一张源两表；官方注明命中仅供关联分析，不等于存在攻击） | |
| threatcluster | [ThreatCluster](https://threatcluster.io/) | 30 天窗恶意 IP、域名与文件哈希;发布方注明条目由 AI 生成、发布前无人工审。自用与非商业社区防御免费,须署名 ThreatCluster;作为商业产品或服务的一部分转发需授权 | |
| turris_greylist | [Turris Sentinel](https://view.sentinel.turris.cz/greylist-data/) | Distributed-router greylist (protocol probes) | |
| drb_ra `*` | [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) | Aggregated C2 IPs (30-day hunts) | |
| knock_knock | [Knock-Knock](https://knock-knock.net/blocklist) | 13-protocol honeypot attacker blocklist (month window) | |
| rtbh | [RTBH.com.tr](https://www.rtbh.com.tr/) | Turkish 54-sensor DDoS-source RTBH list | |
| scanner_ranges | [MISP warninglists](https://github.com/MISP/misp-warninglists) · [Palo Alto Xpanse](https://cortex-docs.paloaltonetworks.com/cortex-xpanse/reference/scanning-activity) | 扫描器厂商自报的网段——66 份 MISP `*-scanning` 列表 + Xpanse 官方页 | |
| sw_scanners | [ShadowWhisperer/IPs](https://github.com/ShadowWhisperer/IPs) | 自采策展的扫描器 IP 清单（逐行带厂商名，日更） | |
| sw_threats | [ShadowWhisperer/IPs](https://github.com/ShadowWhisperer/IPs) | 自采策展的威胁 IP 清单（逐行带类别和首次出现时间） | |
| cps_collected_iocs `*` | [CriticalPathSecurity](https://github.com/CriticalPathSecurity/Public-Intelligence-Feeds) | CPS 公司自有 IOC 的汇总（裸 IP 清单） | |
| malicious_ip `*` | [romainmarcoux/malicious-ip](https://github.com/romainmarcoux/malicious-ip) | 五个分片合并的封禁清单（约 100 万条唯一 IP，逐小时重建） | |
| ustc_blackip | [USTC](https://blackip.ustc.edu.cn/) | 中国科大的校园自保黑名单（运行约 15 年，解封要人工复议） | |
| gorkemgun_sgb_blocklist | [gorkemgun/sgb-blocklist](https://raw.githubusercontent.com/gorkemgun/sgb-blocklist/main/ipv4.txt) | plain text 行式清单:文件头为 4 行 `#` 注释(标题/Source/Records/Last change),随后每行一个裸 IPv4 地址(数值排序)。无 CSV… (fleet-lifted #366) | |
| blocklist_netua | [blocklist.net.ua](https://blocklist.net.ua/) | 乌克兰社区封禁清单（WAF 与滥用行为封禁；过了解封时间的行自动出库） | |
| echelon | [Echelon Labs](https://echelonlabs.co/) | 蜜罐传感网按行为标签发布的封禁清单（61 个标签） | |
| nerd_medconf | [CESNET NERD](https://nerd.cesnet.cz/) | 中等置信度的信誉 IP（上游由多份公开清单算出） | |
| second_edge_intel | [Second Edge](https://www.second-edge.com/intel.html) | 蜜罐攻击源 IP，小时级再生（暴力破解 / 端口扫描 / 网页攻击三份，带 weight 与 last_seen）；CC BY 4.0 —— 署名串："Threat data from Second Edge (https://www.second-edge.com/intel.html), licensed under CC BY 4.0" | |
| aprensec_malware | [Aprensec](https://www.aprensec.com/threat-intel-feeds/) | 恶意软件样本哈希清单（每行 sha256/sha1/md5 三键，带家族、文件类型，部分行带研究出处；每夜重建；许可 CC0-1.0 见同目录纯 sha256 版 .txt 首行——CSV 本身无头注） | |
| honeypot_fyi | [honeypot.fyi](https://honeypot.fyi/) | 多协议蜜罐网络收集的攻击者封禁清单（2024 年起滚动更新，带逐 IP 命中数） | |
| mirage_feed | [OffSeq Mirage](https://github.com/offseq/mirage-feed) | 多传感器蜜罐的攻击者记录（7 天窗口，带标签、ATT&CK、CVE-KEV 和置信度） | |
| netapi | [NetAPI](https://netapi.com/compromised-ips/) | 蜜罐的攻击者记录（48 小时窗口，带攻击类型、ATT&CK 和 CVE；CC BY 4.0） | |
| netapi_domains | [NetAPI](https://netapi.com/compromised-urls/) | 被攻陷域名清单（sinkhole 与钓鱼，三类，只有域名行；CC BY 4.0） | |
| codelake | [codelake Research](https://research.codelake.dev/feeds/) | 供应链已确认恶意包联系过的 C2 / 回传域名，逐行带包名 + 版本 + 首见日期（只有域名行；Free to use，致谢非必须） | |
| codelake_hashes | [codelake Research](https://research.codelake.dev/feeds/) | 同一供应链已确认恶意包集合出的恶意 sha256 哈希，hourly 再生（只有哈希行；Free to use，致谢非必须） | |
| spamdomains | [tsirolnik/spam-domains-list](https://github.com/tsirolnik/spam-domains-list) | 垃圾邮件 / 临时邮箱域名清单（只有域名行、没有 IP 行；MIT） | |
| loldrivers | [LOLDrivers](https://www.loldrivers.io/) | 已知漏洞 / 恶意 Windows 驱动的样本哈希（MD5/SHA1/SHA256，只有哈希行、没有 IP 行；漏洞驱动判可疑；Apache-2.0） | |
| phishunt | [phishunt.io](https://phishunt.io/feed.txt) | 实时可疑钓鱼 / 诈骗网址清单（URL + 派生域名行，无 IP 行；出版方口径为「suspicious」、置信不总是 100%；CC0 1.0） | |
| phishing_database | [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | 社区众包钓鱼网址清单（ACTIVE 表;每行产网址 + 派生的主机域名两个查询对象,无时间戳;MIT） | |
| smet_nrd | [smet.cz](https://smet.cz/nrd/) | 每日新注册的域名清单（每个已关闭 UTC 日一份，收最近 7 天）：只出属性——每行陈述该域名的注册日期，不作指控（CC BY 4.0） | |
| netlas_free_iocs | [Netlas Free IOCs](https://github.com/netlas-io/netlas-free-iocs) | Netlas 扫描与 abuse.ch SSLBL 证书黑名单的交叉清单——在跑且挂着已知恶意证书的主机（C2 族标签，日更，CSV + md5 校验；CC0 1.0） | |
| voipbl | [voipbl.org](https://www.voipbl.org/) | VoIP/SIP 扫描与注册暴破名单（单地址为主，含少量网段） | |
| maltrail_mass_scanner | [maltrail](https://github.com/stamparm/maltrail) | 大规模扫描商地址策展名单（研究型与商业扫描器），多数行带运营方名称（16,949 带 / 2,251 不带） | |
| offensive_agency | [offensive.agency](https://www.offensive.agency/) | 公网暴露的攻击型 AI 智能体控制台（ARTEX、HexStrike AI、PentAGI 等 33 个；每个智能体一行，带检测档位、端口、指纹族、首见末见；被列出不等于在攻击，运营者未知；数据来自 [ONYPHE](https://onyphe.io)；每日 NDJSON；CC BY 4.0） | |
| phishdestroy | [PhishDestroy](https://phishdestroy.io/) | 社区钓鱼域名清单，一行一个域名（每日重建；2026-12-19 实测约 123 万行；约 1.1% 是「主机/路径」形态——取主机入键、原串整行留在 `listed_as`；只有域名行；数据 CC0 1.0——不要求署名） | |
| validin_phish_feed | [Mikhail Kasimov / Validin phish feed](https://github.com/MikhailKasimov/validin-phish-feed) | 作者用 Validin 平台做发现整理的钓鱼域名清单，一行一个域名（突发批量更新——批内日更，历史上 90/99 个提交间隔 ≤14 天；2026-12-22 实测约 8.95 万数据行；按块带 `# Reference:` 可核出处行；「主机/路径」形态取主机入键、原串整行留在 `listed_as`；只有域名行；数据 MIT） | |
| sgitf_ai_agents | [SGITF AI agents](https://sgitf.org/agents/) | 攻击型 AI 智能体主机域名（ONYPHE 扫描数据，每日拷贝；一行一个域名，无时间戳；35% 在 sslip.io 下——单台主机，照收为域名；出版方：「该去看一眼，不是结论」→ suspicious；数据来自 ONYPHE，转载须署名；许可原文未取得，所有者裁直接收录、不发邮件不下线（#1457 ③），无在途确认，值仅作状态标记；只有域名行） | |
| artex_ioc_feed `*` | [Defensive Networks ARTEX IOC Feed](https://github.com/Defensive-Networks/ARTEX_IOC_FEED) | 攻击基础设施 IOC 聚合（CrowdStrike Falcon Intelligence + Shodan 机采、人工合并的 12 列 CSV；运营者基础设施类按 `blacklist` 挂、暴露的控制台行挂 `offensive-ai-agent` 并打 `exposed-instance` 标签；IP 恶意/可疑、域名、网址、文件哈希四类键面；CC BY-NC 4.0，要求署名「Defensive Networks ARTEX IOC Feed」；非商用——保护自家系统不算商用） | |
| threatdefence | [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | 攻击型 AI 智能体 IOC 行——一份 CSV 同带 IP(282 个 v4 单地址 + 1 个 v6)、域名、网址、文件哈希四面;攻击者基础设施收为 `offensive-ai-agent`(哈希行 `malware`),合法第三方共享服务端点排除并计数,/24 段跳过(一台主机一个观测);聚合器登记,MIT,不要求署名 | |
| certsi_hashes | [SI-CERT](https://www.cert.si/misp/sha256/list.txt) | 斯洛文尼亚国家 CERT(SI-CERT)的 MISP 滚动导出——恶意软件样本哈希（一行一个 sha256，无表头 / 时间戳 / 类别列；只有哈希行、没有 IP 行；每行即一条指控 → malicious；许可原文未取得——所有者裁定直接加，不发邮件不下线(#1457 ③),无在途确认,值仅作状态标记） | |
| malwarebazaar | [abuse.ch MalwareBazaar](https://bazaar.abuse.ch/) | 恶意软件样本哈希——abuse.ch MalwareBazaar recent 导出（48h 滚动窗；每行 sha256/md5/sha1，家族 → malware_name，收首见时间；只有哈希行、没有 IP 行；表头住在 `#` 注释行里，按显式列名解析；非商用免费 + fair use 限额，商用可能要向 Spamhaus 付费——无 CC0；与 ThreatFox/URLhaus 共用 abuse.ch Auth-Key） | 🔑 |
| dnsbunker_cti | [DNSBunker/CTI](https://github.com/DNSBunker/CTI) | DNSBunker CTI 平台的广谱恶意域名清单——钓鱼 / 恶意软件 / 诈骗 / 欺诈混编不分型（每小时刷新数次，只有域名行、没有 IP 行；判定方法未公开——知情 FLAG；GPL-3.0-or-later） | |
| unit42_timely_iocs | [Palo Alto Networks Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel) | Unit 42 研究的逐活动 IOC 报告(每篇研究一个自由文本档,家族 / 活动标注取自文件标题进 `extra.activity`;严格子弹行解析——defang 或裸的域名 / 网址 / 哈希 / IPv4 子弹行照收(scheme defang 与斜杠混排、ip:port、`SHA256 hash:` 标签行与日期前缀子弹也认),发布方参照链接、合法流量分节(含 not malicious 节;impersonating / malicious 标题不跳)、Tor .onion 与 Android 包名反向域不收;网址只出网址键、不再派生域名的证据行;IP + 域名 + 网址 + 哈希四面;GPL-3.0) | |

### 地理与 ASN

| 源 | 提供方 | 贡献 | 🔑 |
|---|---|---|---|
| geolite_city | [MaxMind GeoLite2](https://github.com/P3TERX/GeoLite.mmdb) | City / geo per IP | |
| dbip_city | [DB-IP](https://db-ip.com/db/lite.php) | City-lite — 2nd city voting source | |
| sapics_user_country | [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | user-country 子库——独立编译的用户所在国（五 RIR delegated + Route Views/RIPE RIS BGP + 运营商 geofeed;IPv4 307,512 段 / IPv6 299,142 行,2026-12-18 快照）,填 `country_code`;PDDL 免署名 | |
| sapics_origin_asn | [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | origin-asn 子库——独立编译的源 ASN + AS 名（五 RIR delegated + Route Views/RIPE RIS BGP;合并单文件 v4+v6 CSV,577,277 行,2026-12-22 快照）,填 `asn` / `as_name` / `ip_range`;PDDL 免署名 | |
| cn_isp | [clang.cn ISP ranges](https://ispip.clang.cn/) | China ISP classification (mainland + HK/MO/TW) | |
| jp_mobile_carriers | [chromsh/japan-mobile-career-ip-address](https://github.com/chromsh/japan-mobile-career-ip-address) | 日本四大运营商移动网段（docomo / au / SoftBank / Rakuten；仅日本网段；IPv4 765 段、IPv6 49 段，2026-10-24 快照），填 `is_mobile` 与 `carrier`；许可未声明（仓库无 LICENSE），2026-12-18 所有者裁接 | |
| ipinfo_lite | [IPinfo](https://ipinfo.io/) | Country / ASN / ranges enrichment | 🔑 |
| rir_delegated | [AFRINIC](https://ftp.afrinic.net/pub/stats/afrinic/) · [APNIC](https://ftp.apnic.net/stats/apnic/) · [ARIN](https://ftp.arin.net/pub/stats/arin/) · [LACNIC](https://ftp.lacnic.net/pub/stats/lacnic/) · [RIPE NCC](https://ftp.ripe.net/pub/stats/ripencc/) | 五大 RIR 每日发布的注册分配文件——每段 IP 的分配日期、注册国、状态 | |
| rir_abuse | [RIPE NCC](https://ftp.ripe.net/ripe/dbase/) · [AFRINIC](https://ftp.afrinic.net/pub/dbase/) | 注册库里的 abuse 投诉邮箱（按网段，来自 RPSL 全量导出） | |
| rir_org | [RIPE NCC](https://ftp.ripe.net/ripe/dbase/) · [AFRINIC](https://ftp.afrinic.net/pub/dbase/) · [APNIC](https://ftp.apnic.net/apnic/whois/) · [ARIN](https://ftp.arin.net/pub/resource_registry_service/) | 注册库里的登记组织名（按网段，RPSL 全量导出 + ARIN networks.csv） | |
| caida_asorg | [CAIDA](https://www.caida.org/catalog/datasets/as-organizations/) | ASN 到组织名的映射（月度快照，查询时拼接） | |
| metowolf_iplist | [metowolf/iplist](https://raw.githubusercontent.com/metowolf/iplist/master/data/special/china.txt(姊妹清单同仓 data/country/<CC>.txt 与 data/isp/<name>.txt)) | 纯文本行式 CIDR 清单,每行一条 IPv4 CIDR,无表头无注释,UTF-8,LF;special/china.txt 共约 5569 行 (fleet-lifted #366) | |
| misakaio_chnroutes2 | [misakaio/chnroutes2](https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt) | plain text 行式 CIDR 清单:首两行为 # 注释头(含 dump 时间戳与聚合统计),随后每行一条 IPv4 CIDR,共约 3904 条前缀(含 IPv4 段;该 … (fleet-lifted #366) | |
| gaoyifan_china_operator_ip | [gaoyifan/china-operator-ip](https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt) | plain text 行式 CIDR 清单，每行一个 CIDR（IPv4: china.txt；IPv6: china6.txt；合并: china46.txt；另有 chinan… (fleet-lifted #366) | |

### 网络资产

| 源 | 提供方 | 贡献 | 🔑 |
|---|---|---|---|
| ip2proxy | [IP2Location](https://www.ip2location.com/) | PX2 LITE proxy ranges | 🔑 |
| proxyscrape | [ProxyScrape](https://github.com/proxyscrape/free-proxy-list) | Open proxy IPs | |
| tor_exits | [Tor Project](https://check.torproject.org/exit-addresses) | Tor exit node addresses | |
| danmeuk_tor | [dan.me.uk](https://www.dan.me.uk/torlist/) | Full Tor relay list (~11k nodes) — second `is_tor` witness | |
| x4bnet_vpn | [X4BNet](https://github.com/X4BNet/lists_vpn) | VPN ranges | |
| nordvpn | [NordVPN](https://github.com/mthcht/awesome-lists) | NordVPN server ranges (mirror) | |
| hookzof | [hookzof](https://github.com/hookzof/socks5_list) | Live-checked SOCKS5 proxies | |
| thespeedx | [TheSpeedX](https://github.com/TheSpeedX/PROXY-List) | Live-checked HTTP proxies | |
| cdn_edges | [CloudFront](https://ip-ranges.amazonaws.com/ip-ranges.json) · [Cloudflare](https://www.cloudflare.com/ips-v4) · [Fastly](https://api.fastly.com/public-ip-list) | CDN edge ranges | |
| cloud_ranges | [AWS](https://ip-ranges.amazonaws.com/ip-ranges.json) · [Google](https://www.gstatic.com/ipranges/goog.json) · [Azure](https://www.microsoft.com/en-us/download/details.aspx?id=56519) · [Oracle](https://docs.oracle.com/iaas/tools/public_ip_ranges.json) · [Alibaba](https://cloud-ip-ranges.com/) · [Vultr](https://geofeed.constant.com/) · [Linode](https://geoip.linode.com/) · [DigitalOcean](https://www.digitalocean.com/geo/google.csv) | 云 / 托管网段 —— 单一来源、八家各一份订阅文件（feed）；部分失败容忍（单家挂保留旧快照） | |
| infra_services | curated | Public DNS resolvers / NTP infrastructure (root servers moved to `root_servers`) | |
| root_servers | [IANA](https://www.internic.net/domain/named.root) | IANA root hints (named.root) | |
| dns_public | [DNSCrypt](https://github.com/DNSCrypt/dnscrypt-resolvers) | Community public DNS resolver endpoints (public-resolvers.md, sdns stamps decoded) | |
| cloudzy | [Cloudzy（CPS 镜像）](https://github.com/CriticalPathSecurity/Public-Intelligence-Feeds) | Cloudzy 的 VPS 托管网段（资产陈述，不作指控） | |
| anycast_census | [UT-Dallas Anycast Census](https://manycast.net/) | 主动测量得到的任播 /24 前缀（约 4.1 万条，混播前缀已剔除） | |
| insightflare_asn_blocklist | [InsightFlare/asn-blocklist](https://raw.githubusercontent.com/InsightFlare/asn-blocklist/main/dist/hosting.txt) | 纯文本行式 ASN 清单:每行一个 `AS<编号>`(裸整数 ASN 带 AS 前缀,无 CIDR、无注释、无表头,行尾 \n)。同一 dist/ 目录还按 PeeringDB 网… (fleet-lifted #366) | |
| vps_providers | curated | 自建 VPS 商家 ASN 表(41 个 ASN,逐一 RIPEstat holder 核证);`service=vps` 只提示不评分 (#824) | |
| vps_geofeeds | [Contabo](https://geofeed.contabo.de/geofeed.csv) · [BlueVPS](https://geofeed.bluevps.com/geofeed.csv) · [HostHatch](https://hosthatch.com/geofeed) · [WebHorizon](https://webhorizon.net/geofeed) · [InterServer](https://my.interserver.net/geofeed.csv) · [HostDare](https://hostdare.com/geofeed.csv) · [AdvinServers](https://raw.githubusercontent.com/Advin-Servers/geofeed/main/geofeed.csv) · [DMIT](https://noc.dmit.com/dns/ipgeo) · [QuickPacket](https://as46261.net/geofeed.txt) · [Enzu](https://portal.enzu.com/geofeed/geofeed.csv) · [AEZA](https://aeza.net/static/ipv4_f.csv) · [xTom](https://geofeed.xtom.de/files/as-xtom.csv) · [Kamatera](https://www.kamatera.com/geofeed.csv) · [Hetzner](https://www.hetzner.com/geofeed.csv) · [FlokiNET](https://flokinet.is/geofeed.csv) · [UpCloud](https://upcloud.com/geofeed.csv) · [Limestone Networks](https://geofeed.limestonenetworks.com/geofeed.csv) · [IT7](https://deploy.sioru.net/geofeed/feed.csv) · [Namecheap](https://geofeed.web-hosting.com/geofeed.csv) · [Spartan Host](https://spartanhost.org/includes/spartanhost-geofeed.csv) · [HostEONS](https://hosteons.com/hosteons.geofeed.txt) | VPS 商家官方自发布的 geofeed 网段（RFC 8805）——单一来源、21 家各一份订阅文件（feed），每条前缀带商家身份；部分失败容忍（单家挂保留旧快照）；`service=vps` 只提示不评分 (#829+#830) | |
| az0_vpn_ip | [az0/vpn_ip](http://az0-vpnip-public.oooninja.com/ip.txt) | 纯文本行式:首行内部时间戳注释(# 2026-11-20T12:28:15Z),其后每行一个 IPv4 地址,行内 # 后缀标注来源供应商(如 ' # windscribe'),非… (fleet-lifted #366) | |



### 域名后缀

- **公共后缀列表(Public Suffix List)** — [publicsuffix.org](https://publicsuffix.org/list/public_suffix_list.dat),用于主域名计算。仓内随附文件(`backend/ipdb/_data/public_suffix_list.dat`)按 [Mozilla Public License 2.0](https://www.mozilla.org/en-US/MPL/2.0/) 逐字节原样分发、文件头许可声明保留不动,且只从 publicsuffix.org 取原文件。想先审一遍新版再决定是否更新,跑 `python scripts/psl_update_check.py`——它只打印新旧版本行、规则数差与新增/删除规则,不动仓内文件 (#994)。这一检查也挂在生产健康轮 cron(`deploy/ops-cron-v2.sh`,每天 04:30 / 12:30 / 20:30,服务器本地时间欧洲/柏林)里自动跑,结果进轮日志(`/var/log/ipradar-ops-cron.log`):运维看到「PSL 更新检查失败」行通常是容器出网或解析问题,只报不拦轮;看到规则数差也**只报不换**——换表永远是有意的一次提交(拷新版入仓 + 同步改 `backend/tests/core/test_psl.py` 的版本钉与规则数钉),不做自动提 PR (#994)。
