# sources.d — 源声明文件目录(#1795)

一源一 YAML 文件,注册表在发现期读取并编译成与 Python 源类同构的
`IpListSource` / `CsvSource` 实例。**本目录只放 README,不放 `.yaml`**——
本票(T1)只交付加载器;现有源迁 YAML 是 T2(#1798),运行时热加减是
T4(#1797)。本目录任一文件校验失败 = 启动即炸(与元数据契约违规同级)。

自检命令(只读,不下载不重建):

    python -m ipdb._declarations --validate

数据目录侧(`$DATA_DIR/sources.d/`)是部署者自己的源:单文件失败记错
跳过不拦启动,声明的源默认是**私源**(不进匿名缺省集,按 key 显式勾选
才可用)。词汇表 v1 与编译规则见 `backend/ipdb/_declarations.py` 模块头
与工单 #1795;未知字段一律拒绝,不要自己加字段。

带注释的样例(仅示意,不放进本目录):

```yaml
# 示例源的声明(v1 词汇表;字段详情见 _declarations.py 模块头)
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
# reliability 键,值 = 声明的 reliability)
# 可选:authoritative_for / infra_noise_filter / cidr_rows / derived /
# republishes / refresh_period_h / honeypot_methodology /
# single_timestamp_means;parser=ip_list 另可声明 evidence(常量字典,
# 原样作额外关键字参数传 get_insert_data 里的 Evidence(...);parser=csv
# 时出现 = 校验失败)
# ip_list 可选解析选项(逐行顺序固定:先跳 skip_lines 行 → strip → 前缀
# → 切列 → 剥行内注释):
# ip_list:
#   skip_lines: 1                # 先跳过开头这么多行
#   prefix: "deny from "         # 行不以它开头就跳过
#   split_on: ","                # 与 column 配对
#   column: 0
#   strip_inline_comment: ["#"]  # 行内出现即截断
sample:                          # 必填:编译后拿它对拍解析结果
  input: |
    # comment
    203.0.113.7
    198.51.100.9 # tagged
  expect: ["203.0.113.7", "198.51.100.9"]
```
