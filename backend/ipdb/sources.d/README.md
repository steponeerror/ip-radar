# sources.d — 源声明文件目录(#1795)

一源一 YAML 文件,注册表在发现期读取并编译成与 Python 源类同构的
`IpListSource` / `CsvSource` 实例。**本目录只放 README,不放 `.yaml`**——
本票(T1)只交付加载器;现有源迁 YAML 是 T2(#1798),运行时热加减是
T4(#1797)。本目录任一文件校验失败 = 启动即炸(与元数据契约违规同级)。

自检命令(只读,不下载不重建):

    python -m ipdb._declarations --validate

数据目录侧(`$DATA_DIR/sources.d/`)是部署者自己的源:单文件失败记错
跳过不拦启动,声明的源默认是**私源**(不进匿名缺省集,按 key 显式勾选
才可用)。词汇表 v1、逐行解析规则与 csv 选项见下;校验与编译代码在
`backend/ipdb/_declarations.py`。未知字段一律拒绝,不要自己加字段。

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
| `publisher` | 是 | 非空字符串 |
| `attribution` | 是 | `{name, url}`,都非空字符串,无其他键 |
| `data_license` | 是 | 许可闭集成员(同 `scripts/check_data_license.py`) |
| `authoritative_for` | 否 | 字符串列表;每项在 `_evidence.ALL_KNOWN` 里或以 `extra` 开头 |
| `infra_noise_filter` | 否 | 布尔,缺省 `True` |
| `cidr_rows` | 否 | 布尔;不声明不设类属性(基类缺省起作用) |
| `evidence` | 否 | 只许 `parser: ip_list`;常量字典,原样传给 `Evidence(...)` |
| `derived` / `republishes` / `refresh_period_h` | 否 | 布尔 / 字符串列表 / 正整数 |
| `honeypot_methodology` / `single_timestamp_means` | 否 | 布尔 / `first_seen` 或 `last_seen` |
| `fields` | 是 | 非空字符串列表 |
| `classification_type` | 是 | `_classification.CLASSIFICATION_TYPES` 词表或 `"other"` |
| `verdict` | 是 | `malicious` / `suspicious` / `informational` 或空串(只陈述属性、不指控;弃权拼写同 `_evidence.py`) |
| `parser` | 是 | `ip_list` 或 `csv` |
| `ip_list` / `csv` | 视 parser | 解析选项,见下 |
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
publisher: example.org           # 非空
attribution:                     # {name, url} 都非空
  name: Example Lists
  url: https://example.com/about
data_license: CC-BY-4.0          # 许可闭集(scripts/check_data_license.py)
fields: ["is_malicious"]         # 非空字符串列表
classification_type: blacklist   # CLASSIFICATION_TYPES 词表或 "other"
verdict: malicious               # malicious|suspicious|informational
parser: ip_list                  # ip_list|csv
# parser: csv 时改填 csv: 段(delimiter/header/skip_lines/ip_column/
# min_count/category_column/columns/extra_columns/include_reliability;
# min_count:该列不存在(行太短)→ 照收该行不写 store_as,存在但转整数
# 失败或小于 value → 丢行;include_reliability: true 时每行证据多一个
# reliability 键,值 = 声明的 reliability;header: true 时列名列名拼错
# = 校验失败,不会静默丢字段)
# 可选:authoritative_for / infra_noise_filter / cidr_rows / derived /
# republishes / refresh_period_h / honeypot_methodology /
# single_timestamp_means;parser=ip_list 另可声明 evidence(常量字典,
# 原样作额外关键字参数传 get_insert_data 里的 Evidence(...);parser=csv
# 时出现 = 校验失败)
ip_list:                         # 可选解析选项(逐行顺序固定:先跳
  strip_inline_comment: ["#"]    # skip_lines 行 → strip → 前缀 → 切列
                                 # → 剥行内注释;不设则沿用基类缺省):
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

## ip_list 逐行解析规则(五步,顺序固定)

编译后的 `parse_raw` 对每行依次:

1. 跳过开头 `skip_lines` 行(`ip_list.skip_lines`,整数 ≥0,缺省 0);
2. `strip()` 去首尾空白;空行与 `#` 开头的整行注释跳过;
3. `prefix`(可选):行不以它开头就跳过,以它开头则剥掉前缀再 strip;
4. `split_on` + `column`(必须配对):按分隔符切列取第 `column` 列
   (0 起),列数不够跳过该行;
5. `strip_inline_comment`(可选,非空字符串列表):命中任一符号就剥掉
   其后内容再 strip;剩余非空才收。

不设任何 `ip_list` 选项时沿用 `IpListSource.parse_raw` 基类缺省
(不含步骤 5 的剥行内注释)。

## csv 选项(`csv:` 段)

| 选项 | 规则 |
|---|---|
| `delimiter` | 单字符,缺省 `,` |
| `header` | 布尔,缺省 `false`;`true` 时表头行 = 样例 `input` 的第 `skip_lines` 行,列名→列号按它解析;声明里的字符串列名不在表头里(拼错)= 校验失败,不静默丢字段 |
| `skip_lines` | 整数 ≥0,缺省 0;编译后与表头行一并跳过(生效值 = `skip_lines + (header ? 1 : 0)`) |
| `ip_column` | 必填;0 起列号或列名(列名须 `header: true`) |
| `min_count` | `{column, value, store_as}`;该列不存在(行太短)→ 照收该行不写 `store_as`;转整数失败或 `< value` → 丢行 |
| `category_column` | 可选;逗号分隔多值 → `native_categories` 列表 |
| `columns` / `extra_columns` | 非空 `{字段: 列}` 映射;`extra_columns` 的值像整数就转整数存 `extra` |
| `include_reliability` | 布尔,缺省 `false`;`true` 时每行证据多一个 `reliability` 键,值 = 声明的 `reliability` |
