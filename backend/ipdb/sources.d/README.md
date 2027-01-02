# sources.d — 源声明文件目录(#1795)

一源一 YAML 文件,注册表在发现期读取并编译成与 Python 源类同构的
`IpListSource` / `CsvSource` 实例。**#1798 T2 批 1 起,10 个完全不改写
解析的 IP 名单源已由 Python 类迁为本目录声明**(binarydefense /
knock_knock / rtbh / siberkapan / ciarm / greensnow / emerging_threats /
cps_collected_iocs / ustc_blackip / gorkemgun_sgb_blocklist;逐字节一致
对拍工单 #1798;misakaio_chnroutes2 表达不了,留代码,其余留代码的存量源见
下文「存量源留代码名册」)。批 2 起再迁 4 个带
解析选项的源:az0_vpn_ip / hookzof / thespeedx 用 `ip_list` 选项 +
`evidence`,ipsum 用 `csv` 的 `min` 门槛(逐字节一致对拍同工单);公开源以后也用声明
文件,放这里走 PR(本目录只收 `.yaml` 后缀;`.yml` 只对数据目录开放,仓内放 `.yml` 会被要求改名,`README.md` 这类说明文件不算声明、不参与扫描);运行期加减在数据目录 `sources.d/`,见下文
「运行期:重新扫描与移除(#1797)」。本目录任一文件校验失败 =
启动即炸(与元数据契约违规同级)。

自检命令(只读,不下载不重建):

    python -m ipdb._declarations --validate

数据目录侧(`$DATA_DIR/sources.d/`)是部署者自己的源:单文件失败记错
跳过不拦启动,声明的源默认是**私源**(不进匿名缺省集,按 key 显式勾选
才可用)。词汇表 v1、逐行解析规则与 csv 选项见下;校验与编译代码在
`backend/ipdb/_declarations/__init__.py`。未知字段一律拒绝,不要自己加字段。

## 存量源留代码名册(#1798 收尾)

> 过渡说明(#2180):本节是过渡期名册,数字由 `scripts/check_source_counts.py --fix`
> 从本节三张小表的源名个数现算写回,登记表只核对名单(#2190 交付),行和理由仍人写,
> 19 个存量源全部迁移/退役那天整节删掉。

批 2 合入后,手写的名单源和 csv 源还剩 19 个:15 个永远留代码,3 个等声明词汇加一项,
1 个不缺词汇、等所有者一句话。(myip_ms 原在本表,2026-12-28 随撤源 #1802 出列。)逐源证据(老类比声明多做的事、今天的真实件上触发几次)
在文档仓 `docs/reports/2026-12-20-batch-1200/design-1798-batch3.md`(§2 逐源判定、附录 D 证据位置)。
#1798 按裁决走路 A 收尾:不为迁源加词汇,以下各源留代码,理由以此名册为准。

**不缺词汇,等所有者一句话(1)**

| 源 | 差在哪 |
|---|---|
| nerd_medconf | 注释头的上游生成时间打一行 INFO 日志;数据面和零选项声明逐字节相同 |

**等词汇加一项(3)**(#1925 已把「下载期守卫」做成声明式 ip_list 源
的缺省行为,danmeuk_tor 因此可迁;迁不迁归 #1858 日期票复查)

| 源 | 缺的词汇 |
|---|---|
| danmeuk_tor | 下载期内容守卫已由 #1925 做成声明式源缺省;迁移归 #1858 |
| sw_scanners | 列数不够就丢行(现在是 `len(row) < 2` 丢) |
| nordvpn | 去重 |

**永远留代码(15)**

| 源 | 理由 |
|---|---|
| turris_greylist | 短行丢,加上空标签存空列表;两处都写不出来 |
| drb_ra | 整格标签当一个列表元素(今天的真实件两边相同,差别只在将来标签含逗号) |
| f3csystems | 存储面开关(内联、批量写法、有序输入),体检钉在必内联名单 |
| misakaio_chnroutes2 | 证据只有 `country_code`,不带指控三件 |
| proxyscrape | 每行的 `native_types` 随协议列变,另有大小写转换和 AS 前缀剥离 |
| sw_threats | 两列拼一个列表、坏日期整行丢、tags 剥方括号 |
| threatcluster | 带键面,自写下载 |
| honyport | 自写下载和重建,坏行整份拒收 |
| tor_exits | 自写重建,行里带时间戳 |
| x4bnet_vpn | 两个地址拼接下载 |
| abuseipdb、blocklist_de、echelon、firehol、spamhaus | 自写下载和重建 |

## 词汇表 v1(顶层字段)

| 字段 | 必填 | 规则 |
|---|---|---|
| `name` | 是 | `^[a-z][a-z0-9_]*$`;不与 Python 源或另一份声明重名 |
| `description` | 否 | 字符串 |
| `url` | 是 | 只许 `http://` / `https://` |
| `filename` | 是 | 不含 `/`、`\`;不与 Python 源或另一份声明的数据文件重名 |
| `stale_days` | 是 | 整数 ≥1 |
| `category` | 是 | `threat` / `asset` / `geo_asn` / `other` |
| `reliability` | 是 | 数值,须等于现有 Python 源已用的档位(动态取,不写死) |
| `provenance_tier` | 是 | `A` / `B` / `C` |
| `publisher` | 是 | 非空字符串、不带首尾空白;与源名不同的 publisher 至少要有两个源在用,只有一个源时写成与 `name` 相同(单人独占一个 publisher 名 = 发布者声明违规:数据目录的声明 `--validate` 按文件报 `ERR`、加载期跳过这一份,服务照常启动(#1842);仓内的声明 `--validate` 不查,服务启动到一半才炸;机构名放 `attribution.name`,#1860 改准此句) |
| `attribution` | 是 | `{name, url}`,都非空字符串,无其他键 |
| `data_license` | 是 | 许可闭集成员(同 `scripts/check_data_license.py`) |
| `authoritative_for` | 否 | 字符串列表;每项在 `_evidence.ALL_KNOWN` 里或以 `extra` 开头 |
| `infra_noise_filter` | 否 | 布尔,缺省 `True` |
| `cidr_rows` | 否 | 布尔;不声明不设类属性(基类缺省起作用) |
| `evidence` | 否 | 常量字典;键 = `Evidence` 字段名(试构造来查),`classification_type` / `verdict` / `reliability` 不许写(ip_list 走 `get_insert_data`,csv 并进每行);csv 下 `extra` 也不许写(每行 extra 由 columns 产出,常量会被整袋覆盖) |
| `derived` / `republishes` / `refresh_period_h` | 否 | 布尔 / 字符串列表 / 正整数 |
| `honeypot_methodology` / `single_timestamp_means` | 否 | 布尔 / `first_seen` 或 `last_seen` |
| `fields` | 是 | 非空字符串列表 |
| `classification_type` | 是 | `_classification.CLASSIFICATION_TYPES` 词表或 `"other"` |
| `verdict` | 是 | `malicious` / `suspicious` / `informational` 或空串(只陈述属性、不指控;弃权拼写同 `_evidence.py`) |
| `parser` | 是 | `ip_list` 或 `csv` |
| `ip_list` / `csv` | 视 parser | 解析选项,见下 |
| `key_types` | 否 | domain / url / hash 的非空子集,顺序固定 domain → url → hash;写了 = 源带域名 / URL / 文件哈希的行,规则与两种形状见下文「带域名 / URL / 文件哈希行的声明」;csv 下必须与 `csv.keys` 成对 |
| `sample` | 是 | `{input, expect}`;编译后对拍,不符 = 校验失败 |

带注释的样例(仅示意,不放进本目录):

```yaml
# 示例源的声明(v1 词汇表;字段详情见本 README 字段表)
name: example_blocklist          # ^[a-z][a-z0-9_]*$,全仓唯一
description: 示例:某黑名单聚合源
url: https://example.com/list.txt   # 只许 http(s)
filename: example_blocklist.txt  # 不含路径分隔符,全仓唯一
stale_days: 1                    # 整数 ≥1
category: threat                 # threat|asset|geo_asn|other
reliability: 0.55                # 必须等于现有 Python 源已用的档位
provenance_tier: C               # A|B|C
publisher: example_blocklist     # 与源名不同的 publisher 至少要两个源
                                 # 在用;只有一个源时写成与 name 相同
attribution:                     # {name, url} 都非空
  name: Example Lists
  url: https://example.com/about
data_license: CC-BY-4.0          # 许可闭集(scripts/check_data_license.py)
fields: ["is_malicious"]         # 非空字符串列表
classification_type: blacklist   # CLASSIFICATION_TYPES 词表或 "other"
verdict: malicious               # malicious|suspicious|informational
parser: ip_list                  # ip_list|csv
# parser: csv 时改填 csv: 段(#1813 词汇 v2:列映射只写在 columns 一个
# 地方,T1 的 min_count/category_column/extra_columns 三个键删除,写成
# 旧键 = 校验失败「未知 csv 选项」),例如:
# csv:
#   header: true                # 缺省 true;无表头文件用 header: false + names
#   skip_lines: 0               # 表头行本身不算数据,编译期并入 skip_lines
#   (无表头文件才写 names: [a, b];names 与 header: true 互斥,
#   各项非空且互不相同)
#   ip_column: ip               # 列名或 0 起列号
#   columns:                    # 目标字段 → 列(纯改名)或一小段选项;
#     last_seen: last_seen      # 目标必须是 Evidence 字段或 extra 分组键
#     native_categories: {from: tags, split: "|"}   # split: 切列表;
#                                                   # 列表字段必须写 split
#     reporter_count: {from: hits, min: 3}          # min: 整数目标的门槛;
#                                                   # 转不了/小于门槛/空格子丢行,
#                                                   # 行太短照收不写
#     first_seen: {from: seen, date: "%Y-%m-%d"}    # date: 格式串或 epoch/epoch_ms
#     verdict:                  # verdict/classification_type 只许带 values
#       from: threat            # 值表:命中写目标值,表外回落声明值;
#       values: {malware: malicious}   # 原文自动留在 extra.<原列名>
#     extra:                    # extra 分组:键任意(保留键除外),
#       score: {from: score, type: int}   # type: int/float/bool 只给 extra 用
#   empty_values: ["", "N/A"]   # 缺省 [""];格子去空白后等于其中之一 = 空
#   unmapped: keep              # 没映射的列按原列名进 extra(缺省 keep;drop 不留)
#   include_reliability: true   # 每行证据多一个 reliability 键,值 = 声明的值
# 约束:下划线开头/native_types/extra/reliability 不许当目标;列名必须在
# 表头或 names 里(拼错 = 校验失败);expect 是逐行证据字典,每条映射都
# 要被样例盖到,expect 里时间/布尔要加引号(YAML 会把裸值读成对象/布尔)。
# 样例对拍:parse_row 产出(无效 IP 行算丢弃)必须与 expect 整份相等。
# 可选:authoritative_for / infra_noise_filter / cidr_rows / derived /
# republishes / refresh_period_h / honeypot_methodology /
# single_timestamp_means;parser=ip_list 与 csv 都可声明 evidence(常量
# 字典,键 = Evidence 字段名;csv 下并进每一行,extra / reliability /
# classification_type / verdict 不许写)
ip_list:                         # 可选解析选项(逐行顺序固定:先跳
  strip_inline_comment: ["#"]    # skip_lines 行 → strip → 前缀 → 切列
                                 # → 剥行内注释;不设则取词规则与基类缺省
                                 # 逐字相同,另带下载期 IP/网段守卫 #1925):
#   skip_lines: 1                # 先跳过开头这么多行
#   prefix: "deny from "         # 行不以它开头就跳过
#   split_on: ","                # 与 column 配对
#   column: 0
sample:                          # 必填:编译后拿它对拍解析结果
  input: |
    # comment
    203.0.113.7
    198.51.100.9 # tagged
  expect: ["203.0.113.7", "198.51.100.9"]
```

parser: csv 时的一个完整示例(#1813 词汇 v2;抠出来取消缩进即可过
`validate_declaration`,与基准样例同一份):

```yaml
name: example_csv_feed
description: 示例:CSV 列映射
url: https://example.com/feed.csv
filename: example_csv_feed.csv
stale_days: 2
category: threat
reliability: 0.60
provenance_tier: B
publisher: example_csv_feed
attribution: {name: Example Feeds, url: "https://example.com/feeds"}
data_license: MIT
fields: ["is_malicious"]
classification_type: blacklist
verdict: malicious
parser: csv
csv:
  header: true
  ip_column: ip
  columns:
    verdict:
      from: threat
      values: {malware: malicious, botnet: malicious, scanner: suspicious}
    last_seen: last_seen
    native_categories: {from: tags, split: "|"}
    extra:
      score: {from: score, type: int}
  empty_values: ["", "N/A"]
  unmapped: keep
sample:
  input: |
    ip,threat,type,last_seen,tags,score
    198.51.100.7,malware,c2,2026-12-01 08:12:31,"c2|botnet",85
    203.0.113.9,scanner,bruteforce,2026-12-02,scanner,42
    203.0.113.9,proxy,proxy,N/A,,
    not-an-ip,malware,c2,2026-12-01,c2,70
  expect:
    - _ip: 198.51.100.7
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-01 08:12:31"
      native_categories: [c2, botnet]
      extra: {threat: malware, type: c2, score: 85}
    - _ip: 203.0.113.9
      classification_type: blacklist
      verdict: suspicious
      last_seen: "2026-12-02"
      native_categories: [scanner]
      extra: {threat: scanner, type: bruteforce, score: 42}
    - _ip: 203.0.113.9
      classification_type: blacklist
      verdict: malicious
      extra: {threat: proxy, type: proxy}
```
## ip_list 逐行解析规则(五步,顺序固定)

编译后的 `parse_raw` 对每行依次:

1. 跳过开头 `skip_lines` 行(`ip_list.skip_lines`,整数 ≥0,缺省 0);
2. `strip()` 去首尾空白;空行与 `#` 开头的整行注释跳过;
3. `prefix`(可选):行不以它开头就跳过,以它开头则剥掉前缀再 strip;
4. `split_on` + `column`(必须配对):按分隔符切列取第 `column` 列
   (0 起),列数不够跳过该行;
5. `strip_inline_comment`(可选,非空字符串列表):命中任一符号就剥掉
   其后内容再 strip;剩余非空才收。

不设任何 `ip_list` 选项时,取词规则与 `IpListSource.parse_raw` 基类缺省
逐字相同(基类缺省不含步骤 5 的剥行内注释)。另有一道下载期守卫
(#1925):取出的词必须全部是 IP 或网段(判法与重建读循环同一把尺,
先剥行内 `;` 和 `#` 再判),有一个认不出就整份不落盘、旧文件一字
不动、下载任务失败;声明样例里出现认不出的词,`--validate` 直接报
错——先用五个选项把表头和行内标签处理掉再提交。

## csv 选项(`csv:` 段,#1813 词汇 v2)

列映射只写在 `columns` 一个地方;T1 的 `min_count` / `category_column` /
`extra_columns` 三个键删除(写成旧键 = 校验失败「未知 csv 选项」)。
完整示例见上面 `parser: csv` 的声明;要点:

| 选项 | 规则 |
|---|---|
| `delimiter` | 单字符,缺省 `,` |
| `header` | 布尔,缺省 `true`;`true` 时表头行 = 样例 `input` 的第 `skip_lines` 行;无表头文件用 `header: false` + `names`(与 `header: true` 互斥,`names` 各项非空且互不相同) |
| `names` | 只许与 `header: false` 同写:无表头文件的列名列表,各项非空且互不相同,与 `header: true` 互斥 |
| `skip_lines` | 整数 ≥0,缺省 0;编译后与表头行一并跳过(生效值 = `skip_lines + (header ? 1 : 0)`) |
| `ip_column` | 有 `keys` 时可省(省 = 没有 IP 行),否则必填;0 起列号或列名;不许再当映射来源;不得与 `keys` 的 `column` / `type_column` 同列 |
| `keys` | 键列小节(#1859):`column` 必填(合法列引用);类型二选一——`type`(整列同类型,domain / url / hash)或 `type_column` + `type_values`(类型列取值 → 类型的非空映射,值在闭集);顶层 `key_types` 必须等于 keys 能产出的类型集合;细节见「带域名 / URL / 文件哈希行的声明」 |
| `columns` | 目标 → 列(纯改名)或选项映射;目标必须是 `Evidence` 字段或 `extra:` 分组;下划线开头 / `native_types` / `extra` / `reliability` 不许当目标;`verdict` / `classification_type` 只许带 `values` 值表(表外回落声明值,原文自动留 `extra.<原列名>`);`date` 只许 `first_seen` / `last_seen` / `domain_reg_date`(strptime 格式串或 `epoch` / `epoch_ms`);`split` 用于列表字段(必写)或 extra 键——**目前只能用在原生列表字段上,写在 `extra:` 下校验会报 `TypeError: unhashable type: 'list'`**(R3,修复合入后删这半句);`values` / `date` 不许写在 extra 分组键上;`min` 只许整数目标(转不了整数、小于门槛或空格子丢行,行太短照收不写);写了选项时 `from` 之外最多再一个选项 |
| `extra:` 分组 | 键任意(`indicator_stix_id` / `group_stix_id` / `retention` 保留键除外);`type: int/float/bool` 只给这里用 |
| `empty_values` | 字符串列表,缺省 `[""]`;格子去空白后命中算空,不写字段 |
| `unmapped` | `keep`(缺省,没映射的列按原列名进 `extra`)/ `drop` |
| `include_reliability` | 布尔,缺省 `false`;`true` 时每行证据多一个 `reliability` 键,值 = 声明的 `reliability` |

## 带域名 / URL / 文件哈希行的声明(#1859)

一个查询对象除了 IP 还可以是域名 / URL / 文件哈希;带这类行的源在重建时会多建
一份**证据索引**(查询对象 → 证据行)。声明侧只有两种可表达的形状;更复杂的
(一行同时记 URL 和主机域名、按值长度核对算法、每行分类逻辑复杂)仍走
Python 源(技能 add-intel-source 的 Route B)。

**形状甲:一行一个键(`parser: ip_list` + `key_types`)。**整份文件都是键,
只许声明一个类型;`ip_list` 的五个选项照旧当「一行取一个词」的规则用,取出的
词按那一个类型归一,归一失败的行丢弃并计数;编译出的类 `ip_rows = False`,
IP 库恒空。`sample.expect` 是标准写法的字符串列表(与 IP 名单的 expect 同形):

```yaml
key_types: [domain]              # 只许一个类型
parser: ip_list
ip_list:
  strip_inline_comment: ["#"]
sample:
  input: |
    # header comment
    Evil.Example.COM.
    tagged.example.com # tagged
    203.0.113.7
    not a domain
  expect: ["evil.example.com", "tagged.example.com"]   # 末标签纯数字的词、
                                # 空格串归一失败,算 key_bad 丢弃,不进 expect
```

**形状乙:CSV 里有一列是键(`csv.keys` 小节)。**`keys.column` 指键列
(列名或 0 起列号),类型两种写法二选一:整列同类型写 `keys.type`;按类型列
写 `keys.type_column` + `keys.type_values`(类型列取值 → domain / url / hash
的映射表,声明里写实测到的取值)。顶层 `key_types` 必须等于 keys 能产出的
类型集合。带 `csv.keys` 时 `ip_column` 可省(省 = 没有 IP 行);同一行 IP
格子和键格子都有值时 IP 库记一条、证据索引也记一条,两处用同一份列映射结果。
`sample.expect` 是逐行字典、按文件顺序:IP 行带 `_ip`,域名 / URL / 文件哈希的行带 `_key`(标准
写法),同一行两样都有时 IP 条目在前;其余字段就是那一行的证据。**这类行的条目
不带下划线开头的内部键**(映射结果里的 `_ip` 等内部键剥掉才当这类行的证据),
IP 行条目在顶层 `evidence` 常量里写了 `native_types` 时会带 `_native_types`
这类内部键而这类行不带——形状目前不对称,见 `doc/NEEDS.md`。

```yaml
key_types: [domain, url, hash]
parser: csv
csv:
  header: true
  ip_column: ip
  keys:
    column: ioc
    type_column: ioc_type
    type_values: {domain: domain, url: url, md5: hash, sha256: hash}
  columns:
    last_seen: last_seen
sample:
  input: |
    ip,ioc,ioc_type,last_seen
    198.51.100.7,evil.example.com,domain,2026-12-01
    ,http://evil.example.com/a.exe,url,2026-12-01
    ,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,md5,2026-12-02
  expect:
    - _ip: 198.51.100.7
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-01"
      extra: {ioc: evil.example.com, ioc_type: domain}
    - _key: evil.example.com
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-01"
      extra: {ioc: evil.example.com, ioc_type: domain}
    - _key: http://evil.example.com/a.exe
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-01"
      extra: {ioc: "http://evil.example.com/a.exe", ioc_type: url}
    - _key: "md5:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-02"
      extra: {ioc: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, ioc_type: md5}
```

**文件哈希的算法按值的长度定**(32 位十六进制 = md5、40 = sha1、64 =
sha256、128 = sha512,写成 `算法:小写十六进制`),声明不核对算法——
`type_values: {md5: hash}` 这类键名只是类型列的原文,取值表写实测到的。

四条附带规则:①`parser: ip_list` + `key_types` = 整份文件都是键,只许一个
类型;②csv 下 `ip_column` 与 `csv.keys` 至少写一个,`keys.column` 与
`type_column` 都不得等于 `ip_column`;③键列和类型列的原文不自动留,跟
`unmapped` 的现成规则走(缺省 keep 就会进 `extra.<原列名>`),要单独留就在
`columns` 里显式映射到 `extra`;④带键声明建库后跑
`python -m ipdb._eval --keyed-overlap <数据文件>` 看键级重合读数(只报数,
由人判),物化脚本 `scripts/materialize_source.sh` 的 `1b/3` 步会自动跑。

收割与下载期的行为:归一失败(`key_bad`)、类型列取值不在
`type_values`(`key_type_unknown`)、门槛不达标(`min`)的行不带键;只带键
的声明第二轮喂零键文件会被只键源守卫拒提交(`_strkeys.rebuild_with_keys`:
旧证据索引有行而这次零行就抛错、两族停在旧纪元)。名单
这一路下载期一个词都归一不了 = 错误页,报 `zero keys kept … not installing`、
旧文件一个字节不动;csv 与名单相同,`kept == 0 且 key_rows == 0` 才拒落盘。

## 自动出草稿(#1815)

写新声明前可以让命令帮你把机械的部分先填好(只读本地样例文件、只打印
到屏幕,不下载、不写任何文件;存不存、改不改由人决定):

    python -m ipdb._declarations --draft <样例文件> [--rows N]

能自动填的只有分隔符、有没有表头、IP 列和 `sample` 段(表头 + 前 5 行
数据,`expect` 是拿临时 `classification_type: "other"` /
`verdict: "informational"` 真跑解析的结果);治理字段(name、url、许可
等)全部是 `# TODO(人填)` 注释,原样存盘会被校验器拦下。像日期但不是
ISO 写法的格子草稿会自动加双引号,不会变成时间对象。人改了
`classification_type` / `verdict` / `csv` 段之后,重算样例不用重跑
`--draft`(会冲掉人改过的注释),用:

    python -m ipdb._declarations --expect-for <草稿文件>

它只打印重算后的 `sample:` 段,由人贴回草稿(打印整份会丢人写的注释)。
带键声明(`key_types` 或 `csv.keys`)的草稿它今天不会重算:退出码 1,提示
这类行请手写(写法见「带域名 / URL / 文件哈希行的声明」)。
两个命令都只写标准输出;读不了文件 / YAML 解析不了退出码 1。

其他硬规则:字段目标类型自动取自 `Evidence` 类型标注(严格整数,`1_0`
不认、前导零声明后变数);列名必须在表头或 `names` 里(拼错 = 校验失败);
顶层 `evidence` 放开给 csv(常量并进每一行,键与 columns 目标撞名 = 失败);
`sample.expect` 是逐行证据字典,与 `parse_row` 产出整份对拍(无效 IP 行算
丢弃),每条映射都要被样例盖到;`expect` 里时间对象与非布尔键上的布尔要
加引号。

## 表头核对与丢行统计(#1814)

csv 声明源每次读文件(下载期 `parse_raw`、重建期经 `_member_rows`)都
先读出**真文件的表头**,把声明里的列名对着它换算成列号;样例首行只在
校验期用。真表头与声明对不上(声明的列名不存在、表头两格同名、表头格
像地址或网段 = 文件多半没有表头,这时改写 `header: false`)时这一次
读文件不生效:下载期抛 `RuntimeError`,磁盘上旧的原始文件一个字节不动;
重建期同样抛、不写库。**直接喂行的脚本与测试**要先经 `parse_raw` /
`_member_rows` 建立对照(或先调一次 `_bind_real_header()`),拿对照表
之前的实例直接调 `parse_row(row)` 会抛「列名对照未建立」;带
`csv.keys` 的声明连键列与类型列一并对着真表头核对,收割
(`harvest_keys`)开读前同样建对照。

带键声明走查的丢行统计口径(每条多出的字段):`declared csv rows` 行多一个
`key_rows=`(域名 / URL / 文件哈希的行数;`kept` 仍只是 IP 行数),`declared csv drops` 行换成
`row_empty=… ip_bad=… key_bad=… key_type_unknown=… min=…` 五个计数——IP 格子
空不再算丢(这类行照留),所以带键声明没有 `ip_empty`。每个计数 = 被丢掉的
那一样东西:`row_empty` = IP 格子和键格子都空(整行丢)、`ip_bad` = IP 格子
有值但不是 IP(这类行照留)、`key_bad` = 键格子有值但归一失败(IP 行照留)、
`key_type_unknown` = 类型列取值不在 `type_values`(IP 行照留)、`min` = 门槛
不达标(整行丢)。**五个计数加起来可以大于 `dropped`**:一行可以只丢键、IP
行照留;`dropped` 只数既没进 IP 库也没进证据索引的行。同一行两样都有就两处
各记一条。

下载期把整个文件走一遍,打三行 INFO 统计(`declared csv rows / drops /
omissions`:保留多少行——是解析保留数,不等于入库数,噪声闸与去重
在重建期;`ip_empty` / `ip_bad` / `min` 各丢多少、每个目
标字段省略多少次),丢行另打 WARNING 明细(文件行号、列、原文、原因),
最多 20 行,超出在 omissions 行尾标 `listed=20`(没有省略时这行不打)。
字段省略(空格子、转不了类型)只计数不打明细;整行空白不计数、不算
丢行;行太短导致的省略不计数。**私源到几十万行时先量一次全文走查的耗时**
(报告没量;多走一遍的代价是每行一次 `parse_row`)。

## 运行期:重新扫描与移除(#1797)

运行期加减只对**数据目录** `sources.d/` 开放(容器里是数据卷
`ipradar-data` 里的 `/app/data/sources.d/`,不走 docker 的开发机是
`backend/data/sources.d/`;目录要自己建,容器用户 uid 10001 要能写)。只有 docker 的机器上,建目录与放文件两条命令在 compose 项目目录执行:`docker compose exec ipradar mkdir -p /app/data/sources.d` 与 `docker compose cp <本机yaml> ipradar:/app/data/sources.d/<文件名>`(实测 abc5ef3a,#1837)。
数据目录是叠加,不替换仓内源;数据目录里的源一律按**私源**处理,匿名
查询与 key 的缺省集合都不带它,要在管理台 API Keys 里先关掉那把 key
的「全部源」开关(关掉才出现逐源勾选框,且关掉后这把 key 的源清单
写死,以后新加的源要再勾一次),再勾上这个源才查得到。`.py` 源也能放数据目录:`IP_RADAR_DATA_PY_SOURCES`
恰好等于 `0` 才关,其余值或缺省都开;`IP_RADAR_PUBLIC_DEMO` 恰好等于
`1`(公开演示模式)一律不加载。加载 `.py` 就是运行数据目录里的代码,
权限与服务进程相同;每个导入 `ipdb` 的进程(批查询工作进程、重建子
进程、评估脚本、`--validate`)都会跟着加载一遍;数据目录侧不写
`__pycache__`。

- 触发:手动(来源页「重新扫描」按钮或 `POST /api/sources/rescan`),
  不做文件监听;连点不并发,名单没变就什么都不做。
- 结果按文件判好坏,七种状态:新增 / 已更新 / 未变 / 有错，未生效 /
  已移除 / 被同名源顶替 / 已跳过;单文件出错只记错、不拦启动,上一版
  好的定义继续跑;跨文件约束(`republishes`、发布者声明)不过 = 整批
  不生效,盘上那个状态重启也起不来,先修再重启。
- 移除(来源页「移除」或 `DELETE /api/sources/{name}`)= 把文件搬进
  `sources.d.removed/<UTC 时间戳>-<内容 sha256 前 8 位>-<原文件名>`
  再重新扫描;查询立刻看不到这个源,数据留盘。
- 细节(七种状态逐条、字段映射、丢行统计、`--validate` 自检)见手册
  第 6 章「用声明文件加源(不写代码)」与「运行期重新扫描、移除与清盘」。

## 清盘

已移除源留在盘上的原始文件与
库族文件(这个源建库时写出的全部数据文件),用两条管理路由显式清:`GET /api/sources/residue` 只列不删;
`POST /api/sources/residue/<源文件名>/purge` 请求体 `{"apply": true}`
才删,缺省只列。四种拒绝:对象还在注册表里(409)、只有裸原始文件而
旁边没有库族文件(404)、名字不合法(400)、开关关着(403)。开关
`IP_RADAR_SOURCE_PURGE_ENABLED`:恰好 `0` 全关,恰好 `1` 全开,不设时
公开演示模式关、其他部署开。清盘后仍保留四样证据:`hash-retention/
raw/<源名>/`、`alerts.db` 历史行、运营台账、评估历史。来源页只列旁边
有库族文件的残留;只剩裸原始文件的留给命令行
`python -m ipdb._purge_removed_source <源文件名>`(先 dry-run,再
`--apply`)。
