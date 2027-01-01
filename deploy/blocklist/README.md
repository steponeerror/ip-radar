# 管理后台导出 — 每晚扫描出表(#2135 U1b)

这是管理后台「导出」页的数据来源:每晚 21:30 UTC 扫一遍引擎的全部启用
源,把每个 IP / 网段单元写进 SQLite 表,存到数据卷的 `blocklist-units/`
目录,只留最近 7 份。公开导出仓(`steponeerror/ip-radar-blocklist`)
的 GitHub 发布已停,表只留在服务器上,自部署者经管理后台按需下载。

## 一轮九个阶段(`generate_blocklist.py`)

1. **pre** — 建表目录、清陈旧暂存;磁盘剩余 < 上一份表 × 2 时先清旧表
   到剩 2 份再判,仍不够就记失败不扫。
2. **staging** — 日期取开跑那一刻的 UTC 日期;暂存库 `.staging/units-<日期>.db`,
   建表语句从 `ipdb._units_export` 导入(和后端同一份)。
3. **scan** — 按键序扫全部启用源(减私源),每个单元一行,12 列契约。
4. **geo** — 给全部恶意单地址行补 ASN / 国家:先拿前 2000 行探速度,
   预计超过 90 分钟整份不补(skipped/over_budget);补值按 rowid 分批,
   跑过预算停(partial)。网段行、可疑行不补。表里 `asn` / `country`
   为 NULL = 没查(网段行、可疑行);空串 = 查了没值。
5. **verify** — 抽前 10000 个恶意单地址行,用完整查询逐列核对判定五列,
   不一致就停(扫描期间源被重建的按观测比跳过)。
6. **index** — 建 `units_rank` 部分索引(下载排序不用临时排序)。
7. **publish** — 关库,`os.replace` 暂存成正式表,目录 fsync。
8. **retention** — 保留 `--keep-days`(缺省 7)份;总字节上限缺省
   「最新一份 × 7 × 1.25,向上取整到 GiB」(`--max-bytes` 覆盖);
   最新两份永不删,删到只剩两份还超记 `retention_over_cap`。
9. **status** — 原子写 `status.json`;stdout 打一行 JSON 摘要。

任何阶段失败:删暂存、`status.json` 记「[阶段] 原因」、已发布的表不动、
退出码 1。同一天重跑会覆盖当天的表。

## `status.json` 的键

| 键 | 意思 |
|---|---|
| `schema` | 1(格式版本) |
| `generated_at` | 写这份文件的时间(ISO,UTC) |
| `available` | 是否有一份可用的表 |
| `error` | null 或「[阶段] 原因」 |
| `last_attempt` | `{started_at, finished_at, ok, stage, error}` |
| `table` | `{date, file, bytes, index_bytes, geo}`;`geo = {state: filled/partial/skipped, reason, filled, rows_per_second, projected_minutes, seconds}` |
| `retained` | 保留的表日期列表,新的在前 |
| `retained_bytes` | 这些表合计字节数 |
| `keep_days` / `max_bytes` / `retention_over_cap` | 保留策略与是否超上限 |
| `counts` | `{units, malicious, malicious_single_ip, cidr_units, units_v6}` |
| `asof` / `epochs` / `scan_stats` | 判定钟锚、各源纪元、扫描统计 |
| `elapsed_s` | `{scan, geo, verify, index, total}` |
| `peak_rss_mb` | 整轮匿名内存峰值 |

断更告警(`check_freshness.py`,23:30 UTC 跑)读的就是这份文件:
读不出来、`available` 假、`last_attempt.error` 非空、`finished_at` 超
36 小时 → 告警;正在扫(`finished_at` 空)超 8 小时 → 告警(卡住)。

## 安装(服务器,/opt/ip-lookup-tool)

1. 自检:`docker compose -f deploy/blocklist/docker-compose.exporter.yml
   --profile export config -q`;容器里确认引擎模块在:
   `docker run --rm ipradar:latest python -c "import ipdb._scan,
   ipdb._units_export"`。
2. (可选,先量速度)探速——容器里跑(引擎依赖只在镜像里,宿主机
   python 没有):探速文件放 `deploy/blocklist/` 下,经 `.:/repo:ro`
   进容器。`docker compose -f deploy/blocklist/docker-compose.exporter.yml
   --profile export run --rm blocklist-exporter /repo/generate_blocklist.py
   --engine-path /app/backend --data-dir /app/data --geo-probe-only
   --probe-ips /repo/<文件>`(文件一行一个地址;不建表)。
3. 手动跑一轮:`systemctl start ipradar-blocklist-scan.service`,
   看数据卷 `blocklist-units/status.json` 是否 `available: true`。
4. 四个单元拷到 `/etc/systemd/system/`,`systemctl daemon-reload`,
   `systemctl enable --now ipradar-blocklist-scan.timer
   ipradar-blocklist-freshness-check.timer`。
5. 试跑告警:`systemctl start ipradar-blocklist-freshness-check.service`,
   故意把 status.json 改坏再跑一次,确认告警能到。
6. 回滚:镜像回 `ipradar:rollback-<sha>` 标签;单元文件退回公开仓旧版
   (GitHub 发布已停,旧版以归档为准)。

## 环境变量

| 变量 | 缺省 | 用在哪 |
|---|---|---|
| `IPRADAR_DATA_VOLUME` | `ip-lookup-tool_ipradar-data` | compose 数据卷名;`check_freshness.py --status` 缺省也经它取挂载点 |
| `IP_RADAR_ALERT_URLS` | (无) | apprise 告警 URL,写宿主机 `/etc/ipradar-blocklist-alert.env` |
| `IP_RADAR_SCAN_PACE_S` | 0 | 全量扫描让路步调(秒),每个源读完停一下;机械盘建议 2;写在 exporter compose 的 environment |

## 脚本来源

`scan_units.py` 来自 steponeerror/ip-radar-blocklist origin/main
`bb3b4f776606255472dcc89c6e6b34cad40aceb6` 的 `scripts/scan_units.py`,
只改头注、一行注释、删 `sources=`(量测模式的死开关,随公开仓退役)。

## 内存红线

扫描进程自检 `--max-rss-mb 256`(匿名内存,超了响亮失败);容器
`mem_limit: 320m`;生产实测峰值见公开仓 #1513 量测记录(约 130 MB)。
调大先量,不许拍脑袋。

## 这一段刻意没有的东西

没有 GitHub 发布、没有档位文件(`--measure-only` /
`--restricted-sources` 一类参数已随公开仓退役删掉)、没有 `push.sh`、
没有 `manifest.json` —— 表只在数据卷里,下载走管理后台(U2)。
