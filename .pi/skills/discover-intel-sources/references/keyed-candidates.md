# Keyed candidates (domain / URL / hash feeds)

候选的键不是 IP 而是域名 / URL / 文件哈希时,分类法、读数与门按本文件走;SKILL.md
的 IP 分类法、`--demand` / `--exclusive` 读数与 IP 侧门不重复在这里展开。裁决出处:
工单 #1431(2026-12-19,`docs/research/2026-12-19-discover-non-ip-keyed/rulings.md`,
文档仓);键空间开闭见 ADR 0028(`docs/adr/0028-non-ip-keys-and-dns-observations.md`)。

## 1. 带域名 / URL / 文件哈希行的候选是什么

候选文件的查询对象是域名、URL 或文件哈希,而不是 IP。仓库支持的条目类型闭集 =
`KEY_TYPES`(`backend/ipdb/_source_state.py`,顺序固定 domain → url → hash);源类用
`key_types` 类属性声明自己出哪几类(见 `add-intel-source` 的带证据索引的源一节)。

范围外的键(邮箱、证书指纹、JA3 等)不在键空间里:记 `doc/NEEDS.md` 一行(现状 +
哪类查询答不出),不为本轮找源,不硬凑成域名 / URL 源。

## 2. 普查(四输入在非 IP 候选这边怎么取)

IP 侧的四输入在带域名 / URL / 文件哈希行的候选上这样取:

- **需求证据** = `doc/NEEDS.md` 的对应行 + 分类法表的见证读数(两样都记)。对应行是
  「域名 / URL / 文件哈希的查询(非 IP 键空间)」那一行。`--demand` 的两个队列(fleet + random)
  都是纯 IP,没有非 IP 候选这一侧的需求读数——这是已知缺口,不另造(「随机域名」队列造不出合理的中性样本)。
- **池子现状** = `cd backend && python -m ipdb._eval --keyed-scorecard`(逐源 × 条目类型:
  不同条目数、重合矩阵、独占率、良性清单命中、对账状态)。
- **候选文件实测** = `cd backend && python -m ipdb._eval --keyed-overlap <feed-file>`
  (采样候选键、逐池源报已覆盖数;固定种子 + 已知阳性对照内建)。命名约定:
  候选文件词干须等于源名,否则自身排除不生效(输出会打提示行);派生面文件
  (如源 `feed` 的 `feed-domains.txt`)用 `--self-source NAME` 显式点名,可重复。
- **见证读数 / 名册** = `cd backend && python -m ipdb._registry --roster` 抽带证据索引的源行,
  分类映射用 `rg -n '_MAP\s*[:=]' backend/ipdb/_sources/`(见证 = 每张映射
  `set(values())` 按条目类型计;映射与 IP 行共用同一张)。

数据目录由环境变量 `IP_RADAR_DATA_DIR` 指定(`backend/ipdb/_paths.py`);命令在
`backend/` 下用主检出 `.venv` 解释器跑(worktree 里 venv 不随工作树走)。

**操作事实(2026-12-19 实测)**:对照清单 `backend/ipdb/_eval/keyed_control.json` 是
静态入仓件,在与它生成时不同的数据目录上跑 `--keyed-overlap` 会退 2(对照闸拒绝出数)。
换到生成它的镜像目录(`.eval-gate-mirror`,设 `IP_RADAR_DATA_DIR`)再跑。退 2 的两种
合法形态(对照闸失败 / 证据索引缺席)见 SKILL.md 的「Keyed candidates」一节,不在此重复。

### 三份分类法(2026-12-19 快照)

「现在谁能答」一栏是 **2026-12-19 的当日快照**——跑的时候先按上面四输入重新读数
(roster + 分类映射),再照下面的行走普查;别照抄表里的源数。「不适用」= 描述主机或
网络行为、拿这个键当查询对象说不通的词表类型,不算缺口、不找源。

**域名**(快照 5 源:netapi_domains / threatfox / tweetfeed / urlhaus / ransomware_live)

| 分类法行 | 现在谁能答(2026-12-19) | 普查动作 |
|---|---|---|
| 声誉与恶意 — phishing | 5 源全答 | 饱和,只看质量提升 |
| 声誉与恶意 — c2-server | 3 源(threatfox / tweetfeed / netapi_domains) | 可补第二票/质量 |
| 声誉与恶意 — malware / malware-distribution / infected-system | 各 2 源 | 可补第二票/质量 |
| 声誉与恶意 — ddos / blacklist / offensive-ai-agent | 各单源(tweetfeed / ransomware_live / threatfox) | 找第二票 |
| 声誉与恶意 — spam / abuse-reports | 零源且适用 | 找源 |
| 时间动态 — 首见末见 | 有(各源自带) | 不单独找 |
| 时间动态 — 新注册(nrd) | 零源 | 找批量源(hagezi/nrd 在 #1011 只记到仓活跃、GPL-3.0) |
| 解析与关系 | 本机自产(Unbound 每日轮、主域名/家族反查),非源;外部源自带关系算加分 | 不找源 |
| 基础设施角色(托管商/CDN/DNS 提供商/TLD 标签) | 零源(源里带了就算) | 找带标签的批量源 |
| 注册与所有权(区文件/注册局批量) | 零源 | 找批量源;找不到记 `doc/NEEDS.md` |
| 不适用 | scanner / brute-force / proxy / tor / dns / ntp / vulnerable-system / misconfiguration | 不找源 |

**URL**(快照 4 源:threatfox / tweetfeed / urlhaus / ransomware_live;netapi_domains 纯域名)

| 分类法行 | 现在谁能答(2026-12-19) | 普查动作 |
|---|---|---|
| 声誉与恶意 | 类型面同域名表;spam / abuse-reports 零源且适用;exploit 适用、零源 | 零源类型找源 |
| 时间动态 — 首见末见 | 有 | 不单独找 |
| 按用途归类(落地页/载荷/利用页/跟踪器) | 现靠各源自有标签;urlhaus 941,001 条 tag(546 种)、tweetfeed 32,631 条话题标签(59 种)落 `other` | 找带清晰用途列的源,或给现有源标签补映射——两者都算「已覆盖维度上的质量提升」 |
| 不适用 | 同域名那 8 类 | 不找源 |

**文件哈希**(快照 3 源:threatfox / tweetfeed / ransomware_live;不打分,只出结论 恶意/未发现/良性)

| 分类法行 | 现在谁能答(2026-12-19) | 普查动作 |
|---|---|---|
| 声誉与恶意(结论) | 3 源举报 + 良性清单;blacklist 在 hash 下零源 | 找独立官方证人(certsi_hashes 复核后再看) |
| 恶意软件家族与签名 | 仅 ransomware_live 给团伙归属 | 找带家族/签名列的批量源(MalwareBazaar 是现成例子) |
| 文件属性(类型/大小/签名者) | 零源;源里带了就算 | 找带属性列的源 |
| 时间动态 — 首见末见 | 有 | 不单独找 |
| 不适用 | 同上 8 类 | 不找源 |

## 3. 搜索角度(按条目类型分,只写不会过期的角度家族)

每个条目类型都从这四族角度扫;新搜索只打上一轮(#1011)没走过的分类法行,零源类型与单源类型优先(零源类型 = 该条目类型下没有源能发这一类;单源类型 = 只有一家源能发),已覆盖的行只找有质量提升的候选(§7):

- **按用途 / 恶意类型**:以分类法行当查询词(如「phishing domain list」「C2 domain feed」「malware sha256 feed」)。
- **按格式**:`domain list txt` / `url list csv` / `sha256 list` / CSV / JSON / MISP / STIX 导出。
- **按社区收录的源目录与清单**:威胁情报 feed 聚合仓、CERT 导出索引、防火墙/聚合型域名列表的来源页。
- **按代码搜**:目录页没收录的裸清单常在代码仓里。用 `gh search code "<关键词>"` 加扩展名限定:三种扩展名各跑一条(`--extension txt`、`--extension csv`、`--extension json`);`|` 能不能当「或」用没验证过,不这么写。

非 IP 候选这边已知的出版方类型,当起点不当代替普查:**abuse.ch 系**、**各国 CERT 导出**、
**MISP 社区**、**DNS 防火墙 / 聚合型域名列表**、**钓鱼源**、**恶意软件样本哈希源**、
**新注册(nrd)与区文件**、**榜单**。列在这里**不等于免检**——每个候选照常过门、照常
打分(2026-09-05 转来的线索 openphish / phishtank 同此;zoneh / calidog 已因「无批量面」REJECT)。

具体关键词组合属于每轮带日期的调研件,不写进技能;每轮把当轮词表记进该轮报告。

## 4. 门(IP 门哪些照用 + 条目专用门)

IP 侧硬门表里这些**原样适用**:按次计费、结构模型不匹配、未验证/社区源在印证轴上、
出处不可核、停更、许可不明(FLAG)。

非 IP 候选这一侧特有的两条:

- **只有域名 / URL / 文件哈希行、没有 IP 行的源对条目查询是原生源**:用户直接查域名 / URL / 哈希时,只有域名/URL 的源
  就是原生源。SKILL.md 门表里为 IP 键做解析的那一行(IP-keyed candidate built
  by resolving domains/URLs into IPs at fetch time)只对「为 IP 键把域名/URL 解析成 IP」
  成立,带域名 / URL / 文件哈希行的候选不走它。
- **条目专用门(REJECT)**:源只有在查询时做实时 DNS 解析或 HTTP 抓取才有用 → REJECT。
  纯本地红线,与已否决的「域名→IP 解析」路线同一条理由(`doc/NEEDS.md` 非IP键空间行注)。

同出版方的门按裁决分化:**同出版方、数据集不同的带证据索引的源可立独立源**,前提是源类声明
`publisher` 并在 `SAME_OPERATOR_META`(`backend/ipdb/_eval/keyed_evidence.py`,
记分卡脚注③的「哪几个算同一家」登记表)登记成一个见证——同出版方归并状态要所有者裁;
只有「同出版方、**同一份信号**的转载」才 REJECT(先例:#1059 threatfox+urlhaus 算一家;
MalwareBazaar 照此先例走)。

词表:2026-12-19 这轮(#1431)**不开新词表类型**;以后要开先走命名裁决——DGA 域名落 `c2-server`;scam 站点不并入 phishing,
维持 FLAG,真要收时单独裁词表。

许可:每个候选去找**直接上游**给这份清单写的许可原文,**逐字**引进候选档案;找不到就写明查过哪些页面。托管平台的使用条款没有单独说到这份清单的,不追;GPL 许可的候选照收,导出面的约束等导出仓选许可证时定(`doc/SOURCE-ADMISSION.md` §1.2)。
非商用许可不设通用规矩,所有者点某个候选时按原文逐个裁。

## 5. 打分(覆盖价值只看两条)

带域名 / URL / 文件哈希行的候选的覆盖价值(coverage value)只按两条评,IP 侧的独占率线不搬:

1. **开零源类型 / 补第二个源**:在该条目类型下开出「词表里有、但没有源发出」的类型(零源类型),
   或给「只有一个源能答」的类型补第二个源。
2. **质量提升**:已覆盖维度上的质量提升(更新、更可靠、独立上游)。

独占率(`--keyed-overlap` 的输出)**只报数不打分**,写进候选档案 Notes。固定门注与
三条脚注的要求(逐字引用门注、三脚注缺一不算完整读数)见 SKILL.md「Keyed candidates」
一节,不在此复述。带域名 / URL / 文件哈希行的候选照旧记 FLAG 由人判(门注原文)。

## 6. 候选档案的条目栏

档案模板(SKILL.md)新增的 **Key types** 栏:填 domain / url / hash 的**子集**,与源类
`key_types` 声明同一拼写、同一顺序(domain → url → hash);纯 IP 候选写 `ip`。

**Coverage target** 在带域名 / URL / 文件哈希行的候选写三元的乘积:「条目类型 × 分类法行 × (开零源类型 / 补第二个源 /
质量提升)」——例如「domain × 新注册(nrd) × 开零源类型」。

## 7. 上一轮(#1011)怎么用

上一轮底稿:`docs/reports/2026-12-09-678-map/candidate-sources-shortlist.md`(文档仓,
只引路径不复制正文)——11 个幸存者 + §5 的 5 个「同出版方扩展」候选。复核规矩:

- 逐个重抓样本过**停更门**(数据内时间戳或出版方活跃度,口径同 IP 侧);
- 许可原文找到就逐字引、找不到写明查过的页面;
- 每个候选文件用 `--keyed-overlap` 补测一次条目级重合(只报数);
- 按上面的两条覆盖价值**重打分**;新搜索只打上一轮没走过的分类法行,不从头再搜威胁类源。

跑完**停在评分清单**,加哪些由所有者点,不自动交 `add-intel-source`。某个分类法行搜遍所有
角度仍无通过门的候选,记「本轮未找到」——这是发现,不是失败,不硬凑。
