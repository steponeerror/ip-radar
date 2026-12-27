# NEEDS — 信息需求台账

> **index, not a store**(一行一需求,细节在闭环指针处)。罗盘批定稿(grill 九问,2026-10-10):discover Step 1 普查在头,本台账为第一输入。**任何会话遇到"想问而无槽/答不出",记一行**;立项走 add-intel-source 时置"候选→已立项"。术语与自造词定义见 [GLOSSARY.md](GLOSSARY.md)。

状态:`open`(无路径或约束顶)| `候选`(本地源已验活,待立项)| `已立项` | `已闭` | `已移除`(从待办里拿掉,行保留作记录)。"无源"结论均为注明日期的本跑结论,非永久断言——约束会松动,重扫有理。

| 想知道什么 | 首记 | 状态 | 闭环指针 |
|---|---|---|---|
| GitHub 社会预览图(仓外上传件)里的源数没有登记处、也没有脚本:总数变了只能请所有者重导 PNG 再上传到仓库设置。给它找个机器面,还是维持人工 | 2026-12-27 | open | 卡 2 设计件(docs/reports/2026-12-25-batch-day2/design-card2-add-source-one-file.md 遗留清单里「GitHub 站点设置里的社会预览图」一条);现状:加源 SKILL 的 Phase 4 命令块末尾有一句提醒;scripts/render_social_preview.py 只管 SVG 转 PNG,依赖 cairosvg,CI 里没有 |
| frontend/src/components/csvExport.ts 的 CSV_ATTRIBUTION(许可要求在 CSV 导出里署名的源,手写名单)漏登记没有门:并入 scripts/check_copy_sync.py,还是加一条从源声明的许可字段派生的检查 | 2026-12-27 | open | 卡 2 设计件(同一份文件里「CSV_ATTRIBUTION 没有门」一节);裁决 Q28:记进 NEEDS,另开一张事实票;四个加源 PR 里只有 unit42(#1805)动过它 |
| `dev_scratch.py plan` 冷缓存耗时:2026-12-26 实测 165 秒,超 A3 的 ≤120 秒(未排除当时约 12 路子代理负载,命令未带 time);候选 = gh 拉票与扫描分开计时、每目录算一次归属,改后用 `plan --json` 字节级一致验证 | 2026-12-26 | open | review-2040-u1a「性能」节,docs/reports/2026-12-26-scratch-reclaim/fix-2040-u1a.md;人触发低频只读盘点,不影响正确性与安全 |
| validin_phish_feed 按块的 `# Reference:` 出处要不要挂到块内每条证据的 extra(出处即到查询面;review-1811 P2-9 建议,不在 #1811 做) | 2026-12-22 | open | 原始文件可回算,哲学 1 不破;挂 extra 成本低,立案时顺带裁部分块(Unit42 CSV 等)是否按 SOURCE-ADMISSION §1.5 记疑似转载 |
| 查解析器 IP 说不出是什么(service) | <2026-10-10 | 已闭 | dns_public + root_servers,PR #97/#98(普查判例) |
| IP 所在时区 | 2026-10-10 | 已立项（2026-10-10 信息维度批，geolite harvest 透传） | GeoLite2 mmdb 自带 time_zone,harvest 现丢弃;库内扩展非新源(census 矩阵行 1) |
| IP 的注册分配元数据(RIR/分配日期/allocated·assigned·available) | 2026-10-10 | 已立项（2026-10-10 信息维度批，新源 rir_delegated） | rir_delegated:五 RIR delegated-extended,日更免登录(census 矩阵行 2) |
| IP 是否 IX 交换点 fabric | 2026-10-10 | 已移除(2026-11-03 源下线,需求暂无证人) | peeringdb ixpfx:开放 API 批量落地,otx 先例(census 矩阵行 4;2026-11-03 用户裁决源下线) |
| ASN 的组织级名称(独立于 ASN 名) | 2026-10-10 | 已闭 | caida_asorg 已交付(PR #101,2026-10-10 双锚批) |
| rDNS 主机名 | 2026-10-10 | open(挂起;2026-11-18 事实订正:当前硬件不可行) | 原文见 docs/notes/2026-12-19-needs-rdns-hostname-row.md(2026-12-19 挪出,一字未改) | 
| abuse contact | 2026-10-10 | 已闭 | rir_abuse 已交付(本 PR;RIPE+AFRINIC 全库 dump,RPSL 离线链 inetnum→abuse-c→role→abuse-mailbox);调研 docs/research/2026-10-18-rdns-abuse-contact-rescan.md |
| IP 注册组织名称/描述(org_name/descr) | 2026-10-18 | 已立项(本 PR,rir_abuse 扩展) | 同 dump 增量挖掘,org 槽+descr extra;调研 docs/research/2026-10-18-rdns-abuse-contact-rescan.md |
| carrier / is_isp 出中国段 | 2026-10-10 | 已立项(2026-11-18 用户裁「都进」) | 无免费全球批量源(2026-10-10 两轮查证);2026-11-17 复查维持商业面无门。2026-11-18 裁:gaoyifan/china-operator-ip 立项(MIT 日更,BGP 实际宣告派生=独立上游,与 cn_isp 的 APNIC 登记系互证;附带运营商 ASN 面;ispip.clang.cn 非新候选=cn_isp 上游本体,cn_isp.py:17 钉死,rrsi 聚合表命名误判防重犯);metowolf/iplist 有条件立项低优先(只取 ISP 六文件做第三链路互证,数据面许可空白注记待查人裁);chnroutes2 有条件立项低优先(CC-BY-SA 版本自相矛盾注记;补 CN 地理非 ISP 细分,BGP 双采集器互证) |
| netlas-free-iocs 观察位 | 2026-11-17 | 已闭(#1177 已交付:netlas_free_iocs,commit 384b1202d,2026-12-16 合入) | CC0、86MB、ip 列现成;源 netlas_free_iocs 已在池(观察期实际走了直接接源路线,原「恢复才立项/再停划掉」出口未走;宣称日更实测停于 2026-10-28,2026-11-17 用户裁观察两周) |
| openasn 观察位(ASN 业务类型第二票) | 2026-11-18 | open(观察) | RouteViews+ipverse+人策修正派生(≠InsightFlare 的 RIPE 系),CC0,带 IP 级 verdict 面;但发布管线连红 4 周停于 2026-10-21,观察同 netlas 模式:复绿(连续 ≥2 次 nightly 成功、latest build_id 前进)即入队;2026-12-20 复查读数:待量(#744 探索 35 未带新读数),维持观察 |
| is_mobile | 2026-10-10 | 已闭 | jp_mobile_carriers 已交付(#1178,2026-12-18;仅日本网段,全球仍无免费源) |
| vulnerable-system / misconfiguration(词表死槽) | 2026-10-10 | open | 唯一已知路径 = 类 7 扫描数据(见下,已确认无免费源) |
| IP 的开放端口/服务指纹/TLS | 2026-10-10 | open(无免费源确认) | 2026-10-18 重扫:Rapid7 Open Data 已转 commercial Sonar Data(个人研究者出局+禁对外派生应答);2026-11-17 全查关行:scans.io 免登录面只剩 2021 论文档,Censys/Sonar 登录墙+明文非商用+TB 级与小机不兼容——免费批量源已确认无(2026-11-17 核验,docs 仓 research);2026-12-18 定向发现复核(#1119),13 候选全不过门——boidscan 政策链过期(serial 3,2026-10-26 到期)+ 仓库停更(最后 push 2026-10-15)+ 无批量导出,Shodan InternetDB 免 key 但逐 IP 查询触纯本地红线,Sonar/Censys 登录墙 + 非商用(docs 仓 reports/2026-12-18-discover-exposure/shortlist.md);新源冒头再开新行 |
| TLD 权威服务器 | 2026-10-10 | 已立项(2026-11-17 用户裁) | 免 CZDS 路径实测:root.zone 每日直下 internic.net 2.2MB(serial 2026111700),含全部 TLD 权威 NS 名+IP,无限制性条款——唯一零条件候选,走 add-intel-source 立项 |
| NTP 基础设施角色 | 2026-10-10 | 已闭(2026-11-17 用户裁弃) | 仅三方小列表(jauderho,活但量薄);NTP Pool 无批量。2026-10-10 二轮:jauderho(BSD-3)仅 hostname 无 IP 面 → 红线拒。2026-11-17:greyhat lists.d ntp TSV IPv4/IPv6 列齐但 CC-BY-NC-SA 非商用,用户裁弃;免费源仅 NC 许可,已评估弃 |
| anycast | 2026-10-10 | 已闭 | anycast_census 已交付(PR #101);anycatch 弃置维持:license 真空(无 LICENSE 文件、issue #5 追问 3.5 个月零回复、站点无 ToS,2026-10-10 查证),复活路径=书面许可 |
| CHANGELOG 结构闸看不到「两条并在一行」(列表项间少一个换行不报,check_changelog_structure ok) | 2026-12-25 | open | review-1995 P2-3 发现:#1985 中文条被吞成 #1989 英文条尾巴;修法候选 = 给 check_changelog_structure.py 加「行内出现 `"- **` 接续」即红 |
| 告警事件账本何时可信(三洞:手动刷新/API 触发的刷新不记 update_events;部署重启丢在途任务的记账;部署重建风暴密集重写拉低间隔中位数致自适应阈值失效) | 2026-11-22 | 已立项(#455 承接修复,#398 立账) | 生产实证:iptoasn 20 条事件 12 条间隔仅 1-2.5h(中位数被拉到 2h,×4=8h<168h,x4bnet_vpn 七周仅 4 条事件);修复=文件 mtime 一前进就记账+水位落库+中位数加最小间隔下限,见 #455 |
| ASN 业务类型(ISP/content/edu) | 2026-10-10 | 已立项(2026-11-17 用户裁) | CAIDA as-classification 已死;2026-11-17 用户裁走 InsightFlare/asn-blocklist(PeeringDB info_type 派生四类表,MIT,周更<250KB;FLAG=官方条款未核,派生镜像自担 MIT);停更两周切 ipverse/as-metadata 兑底(CC0 日更);不碰 PeeringDb 官方 bootstrap(11-03 下线裁未翻+AUP 禁商用) |
| VPN IP 的供应商标注(attribution) | 2026-11-18 | 已立项(2026-11-18 用户裁「都进」) | az0/vpn_ip 立项(GPL-3.0,日 2 更,20K+ IP 每条带供应商名,~25 家厂商 API 直采=独立上游,与 x4bnet 社区汇编互证;本地消费不触发 GPL 分发义务,档案记「禁对外再分发衍生」);融合层 dedup_lineage 按独立源记,防与 x4bnet 输入面重叠双计(宁少算) |
| 住宅代理骨干 ASN(residential proxy backbones) | 2026-11-18 | 已立项低优先(2026-11-18 用户裁「都进」) | iplogs.com/tools 仅取 6 张 curated 表(重点 residential-proxy-backbones 26 ASN、vpn-asns、datacenter-asns;CC-BY 4.0);11 个镜像面=上游回声不收(在册 Tor/云厂商已直连官方);curated 节奏 on-deploy 无 SLA,接受慢 |
| 攻击者 IP 第一方测量(蜜罐/传感网) | 2026-10-10 | 已闭 | knock_knock 已交付(PR #104,blacklist=binarydefense 双生判例) |
| DDoS 攻击源 | 2026-10-10 | 已闭 | rtbh 已交付(PR #104,ddos 槽首个专职证人;许可用户签核 2026-10-10) |
| IP 是否研究扫描器(Censys/Shodan 等已知扫描段) | 2026-10-12 | 已立项 | 交付批:SDD 批 PR #216(#212 源接入+#213 eval 排除+#214 标签钉测+#215 文档收口;ADR 0011;报告 docs/research/2026-10-26-scanner-ranges-census.md)。官方公布段静态文件→attributes 通道,cdn.notice 同构判例;兼作蜜罐真值层排除清单(测试集版本随附);通道裁定=MISP warninglists -scanning 66 列表(CC0)+Xpanse 直读,80.2% 池内污染实测,grill 全裁 2026-10-26(恶意保持+「公开研究扫描/自报段」标签人裁;eval 测试集装配侧排除,ADR 0011;单批三件套);truth ops runbook 换源接线(legacy censys+Xpanse+Shadowserver 手合资产→scanner_ranges loader)留 ops 轮人裁 |
| 我们输出的 verdict 在真实执法点(阻断/检测消费端)的 TP/FP 表现 | 2026-10-12 | open | 业界通行标准 = 消费端反馈回流(ThreatConnect CAL 社区众包/MISP sightings/GTI 分析师纠正,docs/research/2026-10-12-industry-loop-practices.md);前置 = 产品需有消费 verdict 并能回报处置结论的执法点 + 查询隐私裁决,2026-10-12 用户记「后续想做」;本批以蜜罐真值层+独有指控核查作无遥测近似 |
| 土耳其政府 SGB 情报(siberguvenlik.gov.tr/api/address/index) | 2026-10-10 | 已立项(2026-11-17 用户裁) | 官方 API=在线查询红线不碰;2026-11-17 裁走 gorkemgun/sgb-blocklist 镜像(小时级,MIT,IP 按恶意类别分文件;FLAG=官方源条款未核,镜像仓 MIT 已核);bilsectr 同上游弃(TAXII 越红线且无增量优势) |
| geo_asn/attributes 通道源的接入关读数口径(现走硬门得零信息报告) | 2026-10-13 | open | 对抗审查第1轮:读数覆盖域=threat/asset 两轴(verdict N/A-ASSET 早退+metrics 仅遍历 classifications),geo_asn 现役 7 源即此态;标量轴/排除清单覆盖率口径未裁,待用户(扩张 Q4/Q18 gate 覆盖域须裁)。2026-12-23:geo_asn 这一半由书面免解决(不再跑接入关,`doc/SOURCE-ADMISSION.md` §1.9);attributes(资产类)那一半仍开 |
| 测试集治理双缺口(固定复用过拟合+活测试集漂移)如何治理 | 2026-10-13 | 已立项(2026-10-14 eval 闭环 Phase 1 落地治理机制) | 对抗审查第1轮:固定测试集逐月复用×声明 r 回流(人审 PR)=未申报适应性过拟合通道;四层误报侧测试集含 dns_public 活抓取名单(seed 只冻采样不冻活列表)=尺漂移;已裁落地:测试集版本化(S12)+换版=趋势重置(S17)+run 级采样 seed(S36,月轮报告 v2 报头携带指纹变列);轮换/seed-bump 未采纳为独立机制 |
| codelake 同站 malicious-hashes.txt 是否另立文件哈希源(#1455 只收 malicious-domains) | 2026-12-19 | open | #1455 PR 评审 P3-5;feeds.codelake.dev 同端点共五个 feed |
| grace period(融合语义防抖) | 2026-10-12 | open | grill Q19 裁另立 NEEDS,industry 启示 5(docs/research/2026-10-12-industry-loop-practices.md) |
| 月轮 action block 对接指针 | 2026-10-12 | open | grill Q9:每轮 action block 在此留一行指针,裁毕置已闭 |
| 非 SSH 攻击类型(C2/DDoS/spam)的真值来源(蜜罐真值层现仅 SSH 攻击源) | 2026-10-13 | 已立项(2026-11-18 用户裁「都进」) | 对抗审查第4轮;2026-11-01 honyport 已上线出数(ADR 0017 §2/§7,永不入池)。2026-11-18 裁:offseq/mirage-feed 立项(CC BY 4.0 日更 24h 延迟发布,多台蜜罐传感器网络经完整握手验证的多协议攻击者 IP,15 列含 ATT&CK/KEV/置信度,兼送 known-scanners 面;TLP:CLEAR 署名串入档)+ honeypot.fyi 立项(日更免登录,扫描/漏洞利用/UDP 真值;public unlicensed 注记)。C2 子需求仍缺证人:Feodo Tracker 数据集被执法清空(2026-03-04 冻结,官方 FAQ 自认 Emotet/Endgame 打击致空),abuse.ch 分发已 Spamhaus 化+API 配额;intercept.sh token 门槛+样例面 503 不开;新 C2 源冒头再记;2026-11-22 NERD 播种发现轮:Bambenek c2-ipmasterlist 官方件零数据行(41 行全为许可横幅,商业需授权)+firehol 镜像存量 ~20 键且无提交史,不立项,feodo 冻结复核维持(内部 ts 2026-03-04) |
| 资产弃权扩展评估 | 2026-10-13 | open | 闭环原型演示 A 的 recommended_action(asset-abstention-expansion-evaluation),Q9 指针机制仅覆盖月轮 action block,现无追踪落点(对抗审查第5轮)|
| 真值层再锁定策略 | 2026-10-14 | 已闭 | 真值层 v2 批落地(2026-11-01):ADR 0017(docs/adr/0017-truth-layer-v2-self-run-corpus.md,自建行为观测、90 天滚动窗口测试集接棒 Hornet 静态卷)+spec docs/research/2026-11-01-truth-layer-v2-spec.md+工单 #260/#261/#262/#263;静态 2024 卷过渡期留任对照,换卷=并排连续两轮 32 锚全绿+人裁执行;原开放因(静态卷只出不进/存活率触发线)由滚动窗口与换卷触发器消解 |
| 第13轮第三份对抗报告未入当轮宪章裁决 | 2026-10-14 | open | 台账 Round 13 节已预留补裁槽位;报告送达裁决员时须补裁,勿静默吸收 |
| 全量变异测试(mutator)在本仓的成本可接受吗(若试仅限融合核心) | 2026-10-31 | open | ub-mode 评估(docs/notes/ub-mode-2026-10-31.md);code-metrics skill 已挂缓议 |
| 「我的推荐:」冒号后的内容被截断(模型输出侧,不易在应用层修) | 2026-11-04 | open | 同一问题三次复发(2026-11-04 #303 登记);换模型后比对是否仍现;呈现侧改列表化可绕过 |
| 账户级模型并发槽位的跨轮闸(现闸只管单轮内,跨轮/跨进程无共享计数) | 2026-11-27 | open | #490 评审问 6 结论:跨轮闸不做(queue-lock 租约形不合适,须带 pid/有效期的租约);触发面=生产出现第一条 error_code=account_rate_limited 的台账行,到点重开设计 |
| 出海的第一手源数(#521 first_hand_source_count)要不要连「声明了 republishes 的非派生源」也剔掉 | 2026-11-28 | 已闭(2026-11-28 主人授权代裁;去向 = #576,分支 fix/576-first-hand-lineage-dedupe,2026-11-29 返工定稿) | 现状:只剔派生聚合器(DERIVED_SOURCES),声明转载的非派生源(spamhaus←emerging_threats/ustc_blackip、protonvpn←x4bnet_vpn、tor_exits←danmeuk_tor 四对)各算一票 —— 与置信度侧的转载关系去重不同底,可能出现「N源」而不带印证旗;主会话裁决本票不动,按哲学3「宁少算」请所有者裁;现状有用例钉死(test_types.py TestThreatSummaryFirstHandSourceCount),#522 相邻。裁决:#576 第一手源数与印证旗同一条流水线(2026-11-29 返工:逐 detected 指控组 accuser_pool→dedup_lineage→非派生且系数 > 0,取并集计数;系数 0 源不再计入第一手指控源)
| 评测共识份额分组里「同簇」和「同转载链」两种边跨边传递(ciarm 经 ziyadnz 并进 aggregated-threat 组)要不要拆开 | 2026-11-30 | open(#641 评审记) | `backend/ipdb/_eval/consensus_share.py` `merge_groups`;#641 不改判式 |
| #669 弃提交要不要按「良性瞬时」处理(现按普通构建失败进退避梯 1h→2h→4h…,连败 ≥2 计入「构建连续失败」告警) | 2026-11-30 | open(#669 评审记一笔 2) | 要专用异常子类(如 RawChanged)+调度器改动,超出 #669 范围(PR #673 返工记) |
| #669 目录型 raw(firehol 等)不设防——目录内逐文件换文件,混代形态比单文件更易出现 | 2026-11-30 | open(#669 评审记一笔 3/问 5) | 后续票做逐文件签名:目录内普通文件取排序后 (文件名, st_ino, st_mtime_ns, st_size) 列表,语义与单文件同构 |
| #669 跨族一代错位的毫秒级边缘(.tmp 写完→v4 二取过→v4 ptr 落盘→replace:重试时 v4 被 _converged_count 跳过,v4 旧代与 v6 新代并存到下次下载;既有 mtime 收敛语义,非本票引入) | 2026-11-30 | open(#669 评审记一笔 1) | _converged_count/_needs_rebuild_of 的 mtime 收敛判定值得单独想 |
| ziyadnz 对 spamhaus(99.84%)、emerging_threats(99.18%)、ipsum(96.08%)的照搬要不要也声明 republishes | 2026-11-30 | 已闭(spamhaus/ipsum → #662;emerging_threats → #665,主人 2026-12-01 裁推翻 #662 不声明) | 读数在文档仓 `#451-卡2-转载关系/impl-report.md`;评测现仍把 ziyadnz × spamhaus 算独立印证 |
| 域名 / 网址 / 文件哈希的查询(非 IP 键空间) | 2026-11-30 | 已立项(2026-12-19 发现轮 #1431 所有者点选,分三波在跑:第一波六个源、第二波五个源、第三波 threatcluster 补面) | 裁决记录:docs 仓 `research/2026-12-19-discover-non-ip-keyed/rulings.md` §十;域名→IP 解析路线维持否决,三种键各自直查;MalwareWorld 清单里的域名 / 网址 / 哈希类条目见文档仓 docs/research/2026-11-30-malwareworld/ |
| 网址 × spam 的批量源 | 2026-12-19 | open(本轮未找到) | 2026-12-19 发现轮(#1431)网址一列搜过所有角度,没有过门的候选(docs 仓 research/2026-12-19-discover-non-ip-keyed/summary §4);约束松动后重扫有理 |
| 网址 × abuse-reports 的批量源(滥用举报聚合面) | 2026-12-19 | open(本轮未找到) | 同上,2026-12-19 发现轮(#1431)网址一列未找到,summary §4 |
| 网址 × 漏洞利用页的批量源 | 2026-12-19 | open(本轮未找到) | 同上,2026-12-19 发现轮(#1431)网址一列未找到,summary §4 |
| 按恶意软件家族标注的域名清单(免登录批量面) | 2026-12-19 | open(本轮未找到) | 2026-12-19 发现轮(#1431):SOCRadar 要注册不用,ransomware.live 已在池内(域名面未含),免登录批量面没找到,summary §4 |
| 哈希 × blacklist(带纯 blacklist 标签的哈希源) | 2026-12-19 | open(本轮未找到) | 2026-12-19 发现轮(#1431)哈希一列未找到,summary §4 |
| 带注册日期的区文件 / 注册局批量数据(域名注册与所有权) | 2026-12-19 | open(都要账号,2026-12-19 用户裁不申请) | CZDS、SOCRadar、injects.cert.pl 三处都要账号(#1431 Q6 裁不申请,summary §5);区文件只有委托记录、没有注册日期,没有免登录路径 |
| 转载声明线常数:照搬多少条算「同一来源要声明 republishes」没有统一常数 | 2026-12-01 | open(#714 记,交人裁) | 三票三数各写各的线:#662(ziyadnz→spamhaus/ipsum,逐标签行精确相等,无百分比)、#665(firehol 四锚 + ziyadnz→emerging_threats,条目级 ≥95%)、#687(ziyadnz→gorkemgun,标签行 ≥98%);要定一条统一的声明线常数(阈值、口径单元与分母)交人裁,新声明按它算,不再逐票自定 |
| 证据索引没有「缩水」守卫:这一轮比上一轮少很多仍整库替换,IP 一侧同样没有(#1071 评审记) | 2026-12-11 | open(#1071 评审记) | 留给 #1069 之后的票;守卫形态参考键车道既有守卫(#1071 落地的零行按有历史拒提交) |
| 接入关 `--gate` 对只带查询对象、没有 IP 行的源怎么评,现在没有口径(#1071 评审记) | 2026-12-11 | open(#1071 评审记) | #1069 接入时要先定:没有 IP 记分卡可算时 gate 出什么、强制人裁看哪几项 |
| 验收哨兵在过期的数据镜像上会误报失败:2026-12-11 threatfox 19/20,失败那条的本源证据按时间衰减已不是指控,master 与分支读数相同(#1071 修批 F.1 记) | 2026-12-11 | open(#1071 修批记) | 要「对齐生产再跑」或「按样本末见时刻当时间锚查」的口径;日志 dev/netapi-domains/sentinel-threatfox-{branch,master}.log(主检出本地件) |
| 2026-12-20 订正(#1506 设计草案 §4):失败样本 `115.63.49.239` 在镜像里只在一条 url 行,是采样面抓错人,不是镜像过期;原记录保留在上一行作对比 | 2026-12-20 | open(#1570 订正;哨兵口径仍待裁) | 出处 docs/reports/2026-12-20-batch-1200/design-1506.md §4 |
| 健康轮留档落后读数的 24 小时判法量的是最近一次失败时刻,连着失败的日更源基本报不出来(#1046 评审 P1) | 2026-12-15 | 已闭(#1141 已合,2026-12-16 #1193 终审关行;判法代码 `steps.mjs retentionLagReading`、文档 deploy/ops-cron.md 均已改) | 读数现为 `fails>=2 或 since 超 24h`,旧格式登记兜底按 at 超 24 小时判 |
| 批量写收尾只改名不压实,字典化源产物涨 2.3–4.1 倍,要定:收尾时回收空页,还是字典化源永远走旧写法(#658 第四张 PR3b′) | 2026-12-01 | open(#658 记) | 字典化源(drop 掉载荷反查树后)产物涨 2.3–4.1 倍(iptoasn 142→581MB);主库常驻描述符键 `payloads`(首字节 0x70)让首字节 < 0x70 的 v4 键(≈44%)和全部 v6 键永远追不进去;读数 docs/reports/2026-11-29-lookup-parallel/658/fact-pack-pr3bprime.md(2026-12-01) |
| 「上游 N 天没变」告警槽:重拉成功会重置文件时钟,stale 告警对上游停更结构性不响(#1170) | 2026-12-17 | open(#1170 事实包) | 材料:alerts.db update_events.content_hash(#467)实测能区分「重拉了但内容没变」(iptoasn 11-28/11-29/12-06/12-12 四次 hash 全同 938e42fe…,上游 11-01 起未动),stale 谓词(_alerts.py 的 evaluate,比本地 mtime)不用它;最小做法=scheduler 快照加「距上次 hash 变化 > K×stale_days」条件,复用 alert_state 状态机;健康轮 01-probe-freshness.tsv 已量上游 Last-Modified 可作数据源。事实包 docs/reports/2026-12-17-triage-batch2/facts-1170.md |
| accusers 归因字段 first_seen/ref 的后端兜底:ops okAccuser 要求字符串或 null,后端 anchors.py 原样透传 extra,源头现在闭集三个键都是字符串,以后有源写进整数 id 门会判坏整轮(#1258 评审 P2) | 2026-12-17 | open(#1258 评审记) | 后端取值时加 str() 或 None 兜底,或先记录等出现第一个非字符串源再动 |
| ref 是 pulse 名,同名 pulse 分不开:otx_subscribed 的 ref 取 detail.extra 的 pulse 名,同名 pulse 两条指控归因同键去重后分不开(#1258 评审 P2) | 2026-12-17 | open(#1258 评审记) | 要分得开得在抓取时把 pulse id 落进 CSV,是另一张票的事,本票不改 |
| 字符串 ASN 排序值一律为 0,多个字符串 ASN 之间分不出先后,升序全挤最前;要不要按数字部分解析,留所有者裁(#1320 评审 P2) | 2026-12-18 | open(记台账) | 出处 #678 F1a 取值口径,组件 fieldValue asn 分支非数字落 0;ResultTable.test.tsx 混合类型用例从此把这个行为钉死 |
| 自建扫描采集威胁 IP(自建扫描器/传感网扩线,#1373) | 2026-12-18 | 已闭(2026-12-19 所有者裁不立项) | 调研结论见文档仓 docs/reports/2026-12-18-self-scan-research/research.md:有成熟项目 ZMap+ZGrab2;全互联网扫不现实、只扫池内威胁 IP 技术可行;最小可行做法 = 独立小 VPS + 白名单清单精扫 + 六条规范 + 长期 opt-out 运维 |
| 运营卡片显示最近一轮探测结果(如「最近 N 轮都通过」)— 2026-12-19 裁暂缓:自动关单修好(#1486)后观察一两周再定(#1487) | 2026-12-19 | open(#1487 记台账) | 现卡片只给「源 X 等你裁决」;要显示探测结果需条目 evidence 带最近轮通过/失败序列 |
| 贡献者到聚合器这类关系在 IP 侧没有声明面:second_edge_intel 会把攻击 IP 自动上报 AbuseIPDB(intel 页原文),两源共现实测 89/3027(#1433 回修读数),现行计分口径算两个非派生源、corroborated 为真,但 abuseipdb 那一票可能是 Second Edge 自己报的——回声不是印证(哲学 3);IP 侧没有类似 derived=True 的「贡献者→聚合器」声明槽,读印证增益时只能人工按非独立处理 | 2026-12-19 | open(#1433 回修 P1-4 记) | 若所有者裁定要声明面,最小做法 = Source 加一个关系注记属性(只进详情层/报告,不进计分),名单先例 = DERIVED_SOURCES 八员 |
| 来源页显示聚合器身份:一个源背后是聚合器还是原始发布者,读者现在看不出来(/api/sources 不透出 provenance_tier、publisher、derived、republishes) | 2026-12-21 | open(#1485 政策稿 Q12 定为第二版) | 定稿见 doc/SOURCE-ADMISSION.md(2026-12-21 所有者采纳);要做要动冻结的接口契约测试(backend/tests/core/test_openapi_contract.py、backend/tests/auth/test_security_matrix.py),值得单开票 |
| 非商用 / 仅研究 / 非营利许可源的整体摘除开关:项目将来商用时这类源要能一键整体下线,现在没有这个开关(#1485 政策稿 Q5 定) | 2026-12-21 | open(#1485 回修 P1-2 记) | 定稿见 doc/SOURCE-ADMISSION.md 1.2 节;最小做法 = 在 key→源集合机制之外加一条「按许可类别整组禁用」的开关,商用前落地即可 |
| 带键声明的 `sample.expect` 域名 / URL / 文件哈希的行 `--expect-for` 还不会重算(现状 = 退出码 1 拒绝并指路,票 A R4 路 a);教会它重算(两种解析器各一套)是后续票 | 2026-12-23 | open(#1859 票 A 留) | 写法今天见 sources.d/README.md「带域名 / URL / 文件哈希行的声明」,域名 / URL / 文件哈希的行手写 |
| 域名 / URL / 文件哈希的行证据与 IP 行的形状不对称:csv 映射结果的 IP 行带下划线内部键(顶层 `evidence` 常量里写了 `native_types` 时的 `_native_types`),域名 / URL / 文件哈希的行条目剥掉一切下划线键;消费点今天不存在,要改形状由所有者另裁(review-1911 P2-8) | 2026-12-23 | open(#1859 票 B 评审留) | 现状如实写在 sources.d/README.md「带域名 / URL / 文件哈希行的声明」 |
| 读数工具内存大于演示站(实测超 1975 MB),只能在开发机跑;改流式是性能活要过字节级一致(#1485 早稿 Q13 定) | 2026-12-21 | open(#1485 回修 P1-2 记) | 定稿见 doc/SOURCE-ADMISSION.md 1.7 节;季度级低频操作,开发机跑得起;若日后要在小机器跑再开票改流式 |
| 「属性覆盖率」读数没有现成工具:只出属性的源(#1485 早稿 Q7)第一版只登记体积、建库成本、署名,不算贡献,但缺一把能量属性覆盖的尺子 | 2026-12-21 | open(#1485 回修 P1-2 记) | 定稿见 doc/SOURCE-ADMISSION.md 1.6 节「只出属性的源」行;要开票时先定口径(哪些属性、对着什么词表量) |
| 数据目录里的私源会不会被评估基准、黑名单导出算进去:裁决 Q4 写了「不进评估基准」,代码里没有对应过滤(`_eval` 枚举 `reg.sources()` 只按 `eval_excluded` 过滤;导出链没核) | 2026-12-22 | open(T6 文档票 R6) | 手册写了匿名与未点名 key 查不到;「不计公开源数」只在本行记录。评估 / 导出要排除还是收窄 Q4,待所有者裁 |

- 全局 fetch 腿无钉 h2 前瞻缺口(#1669 评审 P2):`probeLiveness`、模型调用(SDK)、pi-web-access 走 Node 内置 fetch,不经 shared.mjs 的 Agent;若日后基础镜像/CI 的 Node 内置 undici 升到 8 系(h2 缺省开),这三条腿会无钉变 h2,需跟踪(#1669)。
| #1919 评审 P2-6:「增量帽 / 总账告警线 / 工单桶 / 历史桶」四个词是否入 doc/GLOSSARY.md(词出自 2026-12-24 代裁,非所有者点头;命名纪律 = 入表须所有者裁,暂只记此行) | 2026-12-24 | open | 来源:review-1926.md P2-6 |
