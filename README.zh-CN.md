# <img src="assets/logo.svg" width="28" alt="logo" style="vertical-align: -6px"> IP Radar

[English](README.md) | **简体中文**

![IP Radar — 自托管的 IP 情报](assets/social-preview.png)

把 97 个公开情报源搬回家：查任何 IP，拿一份全面的画像——一句话结论、逐源证据、置信度，加上地理·城市·ASN、云/托管、代理/VPN/Tor、服务身份，一次看全。一条命令，自己部署。

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
![Docker](https://img.shields.io/badge/Docker-one%20container-2496ED?logo=docker&logoColor=white)
![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=white)

[![Live Demo](https://img.shields.io/badge/%F0%9F%93%A1_Live_Demo-ipradar.huxiao0207.dpdns.org-FF6B35?style=for-the-badge)](https://ipradar.huxiao0207.dpdns.org)

> **演示模式** —— 数据源管理与更新已禁用，查询功能完整可用；自部署解锁全部能力。
>
> **演示站打不开？** 如果只在某一个网络下打不开（比如家里的网络打不开，手机热点能打开），可能是路由器的 DNS 过滤拦了 `dpdns.org`——这是个很多人共用的免费域名后缀，有人在 eero Plus 的「Advanced Security」上遇到。关掉那个过滤马上就能打开，完整经过见 [#281](https://github.com/steponeerror/ip-radar/discussions/281)。其他原因看手册的[故障排查](doc/MANUAL.zh-CN.md#8-故障排查)。

**隐私与出网**:IP Radar 不向任何线上服务要情报,也不把你要查的东西交给第三方。唯一的外发是本实例自己部署的递归解析器发出的域名查询:每天一轮,只查情报源列出的域名和 URL 的主机。每条解析记录都带着查询时间、回答的解析器和答案;原始记录原样保留,随时可以回算。

<p align="center">
<table>
  <tr>
    <td width="50%" align="center"><img src="assets/hero-malicious.png" alt="恶意 IP 查询结果"><br><sub>☠️ 恶意 IP：逐源证据 + 置信度结论</sub></td>
    <td width="50%" align="center"><img src="assets/feature-geo.png" alt="干净 IP 的地理富化"><br><sub>🌱 干净 IP：地理 · 城市 · ASN 富化</sub></td>
  </tr>
</table>
</p>

<p align="center">
<sub>🚀 在线演示 <a href="https://ipradar.huxiao0207.dpdns.org"><b>ipradar.huxiao0207.dpdns.org</b></a> —— 点下面的示例，直接在 Demo 里看结果：</sub><br>
<b><a href="https://ipradar.huxiao0207.dpdns.org/?ip=45.148.10.238">☠️ 恶意 IP</a> · <a href="https://ipradar.huxiao0207.dpdns.org/?ip=185.220.101.1">🕵️ Tor/VPN 出口</a> · <a href="https://ipradar.huxiao0207.dpdns.org/?ip=1.12.0.72">🌱 干净 IP</a></b>
</p>

## 它能给你什么

- **一句话结论，加上逐源证据** —— 每个 IP 给一句结论和 0–100 置信度，哪个源说了什么摊开给你看；0 表示「没有证据」，不等于清白。置信度怎么算见手册[「读懂结果」](doc/MANUAL.zh-CN.md#3-读懂结果)。
- **地理与 ASN** —— 国家、城市、自治域（ASN）、注册局登记的组织名都查得到；中国网络的 ISP 归类（含港澳台）也认得。
- **代理 · VPN · Tor · 云，一眼认出来** —— 实检代理列表、VPN 网段（含 NordVPN）、Tor 出口、三家 CDN（Cloudflare、Fastly、CloudFront）边缘、八家云厂商托管网段都标出来；知名基础设施还会亮出服务身份（8.8.8.8 → DNS · Google Public DNS）。
- **IPv6 也能查** —— 裸地址和小段网段直接查；上游本来就没有 v6 数据的威胁列表，如实显示无记录。
- **一个容器跑全栈** —— 除 9 个密钥源外全部免密钥，首次启动自动下载构建；内存吃紧时自动调低并发，源按节拍错峰刷新，每个源物化时有内存预算 500 MB，峰值超 500 MB 的离线构建不生效；少数老源本来就超过 500 MB，它们各有一条更高的上限，只超自己的上限才拒；明暗主题一键切换。剩下 9 个 🔑 源想开的话，见[三分钟跑起来](#三分钟跑起来)。

## 三分钟跑起来

一个容器装下全部（FastAPI 后端 + 构建好的前端）。Docker Compose 要 v2.24+（`docker compose version` 看一眼）。

```bash
git clone https://github.com/steponeerror/ip-radar.git
cd ip-radar
docker compose up -d --build
```

打开 http://127.0.0.1:8000。首次启动几秒内容器即可访问——页面顶部横幅会实时展示免密钥源的下载/构建进度，构建完成后查询自动解锁；之后每次启动都从 `ipradar-data` 卷秒级加载。

想开 9 个密钥源（ipinfo_lite / abuseipdb / otx / otx_subscribed / ip2proxy / threatfox / urlhaus / malwarebazaar / ransomware_live，共 6 个密钥：OTX 两源共用、abuse.ch 三源共用）？把密钥写进 `.env.local`（已 gitignore，盖过 `.env`），或粘贴进管理台 Sources 页的源 key 字段（页面填的密钥下一次刷新即生效，无需重启）：

```bash
cp .env .env.local   # 编辑 .env.local 填入密钥
docker compose up -d
```

六个变量，去哪申请（`.env` 里有同样的注释和空样例行）：

| 源 | 变量 | 申请 |
|---|---|---|
| ipinfo_lite | `IPINFO_TOKEN` | <https://ipinfo.io/account/token> |
| abuseipdb | `ABUSEIPDB_API_KEY` | <https://www.abuseipdb.com/account> |
| otx | `OTX_API_KEY` | <https://otx.alienvault.com/settings> |
| otx_subscribed | `OTX_API_KEY`（与 otx 共用） | <https://otx.alienvault.com/settings> |
| ip2proxy | `IP2PROXY_TOKEN` | <https://www.ip2location.com/> |
| threatfox / urlhaus / malwarebazaar | `ABUSECH_AUTH_KEY`（三源共用） | <https://auth.abuse.ch/> 注册 Auth-Key；密钥在导出 URL 路径内，日志已打码 |
| ransomware_live | `RANSOMWARE_LIVE_API_KEY` | <https://www.ransomware.live/my/> 免费申请；密钥只放请求头，永不进网址 |

要加源或撤源？人写收尾清单（13 条）见 `add-intel-source` 技能的「加/撤源收尾人写清单」节；派生数字由 `python3 scripts/check_source_counts.py --fix` 写。

npm/pip 下载慢（国内网络常见）——传镜像 build-args：

```bash
docker compose build --build-arg PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple \
                      --build-arg NPM_REGISTRY=https://registry.npmmirror.com
```

注意：

- 端口默认只绑 `127.0.0.1`；要上局域网/公网，改 `docker-compose.yml` 的 `ports`——同源网页使用免 key；程序化/API 调用需要 `/admin` 签发的 API key。
- 反代部署时设置 `IP_RADAR_PROXY_HEADERS=1`（受信代理默认 `172.16.0.0/12`，可用 `IP_RADAR_FORWARDED_ALLOW_IPS` 覆盖，见 `docker-compose.yml`）——否则 per-IP 限流只能看到代理 IP。
- 各源有自己的使用条款，商用责任自负（本仓库的 AGPL-3.0 只管代码）。
- 磁盘：给数据卷留够 ≥6 GB。升级：`git pull && docker compose up -d --build`，数据卷原地保留。

升级、备份、告警通知这些日常操作都在手册的[运维](doc/MANUAL.zh-CN.md#9-运维)章。

想把它放在桌面？[IP Radar Desktop](https://github.com/steponeerror/ip-radar-desktop) 是常驻系统托盘的伴侣应用：全局热键一按，剪贴板里的 IP 直接出各源并排结论，整份 IP 清单也能一次批量查（Linux / macOS / Windows 安装包见 [Releases 页](https://github.com/steponeerror/ip-radar-desktop/releases)）。

## 怎么用

打开 http://127.0.0.1:8000，随手输一个 IP：结论、逐源证据、地理/ASN 一起回来。贴一段 IP 清单可以批量查，结果能导出 CSV 和 STIX 2.1。同源网页免 key；程序化调用需要 API key——先在 `docker-compose.yml` 解锁 admin 环境块并重启，再到 `/admin` 签发：

```bash
curl -s http://127.0.0.1:8000/api/lookup/1.12.0.1
# → {"ip":"1.12.0.1","country":{"value":"CN",..},"city":{"value":"Guangzhou",..},"asn":{"value":132203,..},"classifications":{..},"attributes":{..}}

curl -s http://127.0.0.1:8000/api/db-status     # 记录数与状态
```

（程序化调用带 `-H "Authorization: Bearer <key>"`。）其余端点在手册的 [API 参考](doc/MANUAL.zh-CN.md#7-api-参考)里逐个列出。

现成的三个集成，都是查你本地的实例、不把 IP 发给第三方：

- **fail2ban** —— 封禁前先问一句：确认恶意的记入长封名单，CDN/基础设施边缘跳过封禁。见 [`scripts/fail2ban/README.md`](scripts/fail2ban/README.md)。
- **Graylog** —— 用内置 Lookup Table 把日志里的源 IP 换成国家、ASN 和威胁结论，零插件。见 [`integrations/graylog/README.md`](integrations/graylog/README.md)。
- **Wazuh** —— 把每条带 IP 的告警富化成 ECS `threat.indicator`，是 VirusTotal 集成的本地替代。见 [`integrations/wazuh/README.md`](integrations/wazuh/README.md)。

### 安全须知

- 同源 web 层是浏览器便利，不是鉴权边界：裸 HTTP 客户端可任意伪造 `Host`/`Origin`。端口可达不受信网络时，真正的护栏是 API key（`/admin` 签发）或校验 Host 的反代（Caddy/Nginx 站点匹配）。
- 源目录（`/api/sources`）与 eval 成绩单（`/api/eval*`）仅管理员可用——在 `/admin` 登录后访问。
- `/docs` / `/redoc` / `/openapi.json` 默认关闭；设 `IP_RADAR_ENABLE_DOCS=1` 开启（开发便利——公网部署保持关闭）。

### 公开演示守卫（可选）

面向任何公网暴露实例的可选守卫中间件，对匿名访客隐藏写入/内部面。三个旋钮默认全关（自托管零行为变化）：`IP_RADAR_PUBLIC_DEMO=1` 开启；`IP_RADAR_DEMO_ADMIN_IPS` 与 `IP_RADAR_DEMO_TRUST_XFF=1` 控制维护者例外通道（绕过演示限制）。完整端点语义、豁免规则与 XFF 信任安全前提见 [`deploy/README.md`](deploy/README.md)。

## 情报怎么运营

装好之后数据不是一潭死水。项目自带一套自动流程，让这 97 个源一直可用，并且慢慢变多：

- **源按节拍自动更新** —— 日更源每天 2 次、周更源每周 1 次，各源固定时刻错开，互不抢资源。
- **健康轮给所有源体检**（演示站每 8 小时一轮）—— 逐源探测；体检发现问题的源会进管理台「待处理」，给出「停用 / 继续观察」两个选项等你定；查询结果和已知答案对不上的，自动开一张工单（GitHub issue），配了告警通知的还会推一条。每轮做了什么、花了多少，管理台「运营」页都有报告。
- **发现轮每天找新源** —— 先搜候选、再实测，达标的自动开工单（标 `needs-triage`），加不加由你定。
- **花费有上限** —— 调用模型按轮、按月设预算：月度上限缺省 ¥30，发现轮另有 ¥20 的独立上限；超了就停，不会悄悄烧钱。
- **想自己加源** —— 走「加 → 评 → 调」三步（手册[第 6 章](doc/MANUAL.zh-CN.md#6-源生命周期加--评--调)），或者用自带的三个源生命周期 skill（`.pi/skills/` 的 `discover-intel-sources`、`add-intel-source`、`manage-intel-source`），一句话让 agent 替你把源接进来。
- **不写代码加源** —— 纯 IP / 网段名单、定列 CSV（每行格子数固定、列含义不变的表）、一行一个域名 / URL / 文件哈希的名单、带键列的 CSV，不用写 Python：写一份声明文件放进数据卷的 `sources.d/`，在来源页点「重新扫描」即可（手册[第 6 章「用声明文件加源」](doc/MANUAL.zh-CN.md#6-源生命周期加--评--调)）。

自托管实例先在管理台「设置」里填上模型凭据，再到「运营」页手动跑；要定时跑，照 [`deploy/ops-cron.md`](deploy/ops-cron.md) 配 cron。

![运营闭环：① 源按节拍更新 → ② 健康轮每 8 小时 → ③ 发现轮每天 → ④ 你裁 → ⑤ 加、评、调，再回到 ①；每一轮都有报告和花费记录，月预算缺省 ¥30、发现轮另 ¥20，到顶就停](assets/diagrams/ops-loop.zh-CN.svg)

## 数据源

- **威胁信誉** —— 封禁与滥用清单（Spamhaus、DShield、Blocklist.de、FireHOL、AbuseIPDB）、蜜罐传感网（honeypot.fyi、Echelon Labs、Knock-Knock）、C2 与恶意软件情报（abuse.ch 的 ThreatFox / URLhaus、AlienVault OTX）等。
- **地理与 ASN** —— 城市与自治域（MaxMind GeoLite2、DB-IP、IPtoASN、IPinfo）、注册局登记数据（五大 RIR 的分配文件、投诉邮箱与组织名，CAIDA 的 ASN 映射）等。
- **网络资产** —— 代理 / VPN / Tor（ProxyScrape、NordVPN、Tor 出口名单）、云厂商与 CDN 边缘（AWS、Google、Azure、Oracle、阿里云、Cloudflare、Fastly 等）、公共 DNS 与根服务器。

完整清单与致谢见手册[附录](doc/MANUAL.zh-CN.md#附录数据源清单与致谢)。

## 架构与红线

一句话：公开源自动下载 → 逐源解析分类入库（LMDB）→ 查询时多源加权融合 → FastAPI + React 界面。

![数据管线，三行：采集（公开情报源 97 个 → 按节拍下载 → 逐源解析）、筛选与入库（载入期过滤 → LMDB 存储 → 转载去重）、融合与结论（按时间衰减 → log-odds 融合 → 一句话结论与置信度，交 FastAPI 和 React 界面）](assets/diagrams/pipeline.zh-CN.svg)

存储、融合、查询，全在你本地；唯一的外发是可选自带解析器的每日 DNS 轮——见上文「隐私与出网」。

## 文档索引

- [使用手册](doc/MANUAL.zh-CN.md)（[English](doc/MANUAL.md)）—— 查询、读懂结果、导出、管理台、API 参考、运维；[数据源清单与致谢](doc/MANUAL.zh-CN.md#附录数据源清单与致谢)在附录
- [更新日志](doc/CHANGELOG.md)
- [词汇表](doc/GLOSSARY.md)
- [源准入与留存规范](doc/SOURCE-ADMISSION.md)——一份源凭什么进池、进来之后怎么盯、什么时候请它走
- [声明文件写法](backend/ipdb/sources.d/README.md)——字段表、样例、逐行解析规则
- [许可证](LICENSE)

## 关于这份代码

这个项目是 vibe coding 写出来的。它必然有这样那样的问题；请多包涵，也欢迎到 [Issues](https://github.com/steponeerror/ip-radar/issues) 告诉我哪里不对。

## 后记

某 TJ 威胁情报公司：工作氛围友好，强度也不高——只是欠了我大半年的工资，劳动仲裁之后，依然没有支付。

说实话，我对它并没有恨意，只是作为工作者立场不同。同时公司的处理方式并不正确。

只是，我用正常账号访问公司的免费基础服务，你把我的号封了——这就有点离谱了吧。

本项目致力于维护劳动者的合法权益，同时保证人人都有基础的 IP 情报可用。

## 404星链计划

<img src="assets/404starlink-logo.png" width="30%">

IP Radar 现已加入 [404星链计划](https://github.com/knownsec/404StarLink)

## 友情链接

- [LINUX DO — 开发者社区](https://linux.do)
