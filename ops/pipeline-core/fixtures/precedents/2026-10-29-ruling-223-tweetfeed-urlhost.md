---
id: 2026-10-29-ruling-223-tweetfeed-urlhost
date: 2026-10-29
subject: 锚误列人裁 — 223.5.5.5 AliDNS ← tweetfeed(成因=真误列,上游 URL 主机抽取)
context: >
  #233 首读数第二活体样本:223.5.5.5(AliDNS 公共解析器,curated infra_services
  单址集成员、expect=clean 锚)被 tweetfeed 单源指控。本地原始件
  backend/data/tweetfeed.csv 同推四行(reporter=skocherhan,推文
  x.com/skocherhan/status/2020854107163037900,first_seen 2026-02-09T13:35:39):
  :51903 ip,119.28.195.39 / :51904 url,http://223.5.5.5/resolve?name=qaqbba2.com&type=A /
  :51905 url,http://119.28.195.39 / :51906 ip,223.5.5.5。2026-10-29 经 fxtwitter
  读回推文原文(引用 abuse.ch Winos/ValleyRat 样本分享):正文为
  「223[.]5[.]5[.]5/resolve?name=qaqbba2[.]com&type=A + AS45102;119[.]28[.]195[.]39
  + AS132203 Tencent HK;#Winos #ValleyRat」——即恶意软件经 AliDNS 公共解析
  API 解析 C2 域,真 C2=119.28.195.39;reporter 从未主张 AliDNS 作恶。
  误列机制 = tweetfeed 上游聚合器把推文内 URL 的主机一律抽成 ip 型 IOC;
  我方 tweetfeed.py 只取 type=ip 行,消费面忠实。tweetfeed 源未开
  infra_noise_filter(全仓仅 cps_collected_iocs/myip_ms/ziyadnz 三源开);
  223.5.5.5 在 curated 集(114DNS 事故后即入)。
recommendation: >
  裁「真误列」(责任=上游聚合器的 URL 主机抽取,非 reporter、非我方消费面);
  修法 = 给 tweetfeed 源开 infra_noise_filter(与 114DNS/cps 同律),属动数据源,
  过消融(开/关前后 curated 单址集在 tweetfeed 的指控命中对比 + 全量命中清单)
  走 SDD 小任务。
human_ruling: >
  用户裁定并签核(2026-10-29 十题 grill Q8/Q9=是;同日二次 grill Q1 签核为
  本人裁决):223.5.5.5 案裁「真误列」;修法 = tweetfeed 开
  infra_noise_filter + SDD 消融。
reward:
  hard_gates:
    anchor_fp_rate: "2/22 = 9.09% (CP95 [1.1%, 29.2%])"
    accusers: "tweetfeed 单源(众包)"
    tweet_rows: "backend/data/tweetfeed.csv:51903-51906(同推 4 行)"
    curated_ip_local_rows: "223.5.5.5 在本地 csv 共 2 行(grep -c=2)"
    filter_before: "tweetfeed infra_noise_filter=未开(全仓仅 3 源开)"
  ruling_agreement: agreed
  production_delta: null
lineage:
  - "PR #234 (issue #233)"
  - https://x.com/skocherhan/status/2020854107163037900
  - /home/huxiao/dev/sdd-233-notes/t3-artifacts/model/anchor-fp-20261028-165735.json
  - docs/adr/0013-anchor-readout-family.md
  - "PR #239 (ticket/tweetfeed-infra-filter,合并 9da013c6;生产 2026-10-29 外科重建后 223.5.5.5=benign conf95,指控退场)"
superseded_by: null
---

# 判例:锚误列人裁 — 223.5.5.5(tweetfeed)= 真误列(上游 URL 主机抽取)

众包 IOC 管道的隐性误列机制:威胁研究者推文里的「URL 型 IOC」(本案:
恶意软件滥用 AliDNS 公共解析端点)被上游聚合器抽成「主机 IP 型 IOC」,
基础设施被动卷入指控。reporter 无指控意图、我方解析忠实——真误列责任在
上游抽取面。修复 = 载入期 curated 单址过滤(tweetfeed 开 infra_noise_filter,
114DNS/cps 同律),非修数据非残留。消融清单与开关前后对比见 SDD 任务报告
(ticket/tweetfeed-infra-filter);锚门对该 IP 的红持续至 tweetfeed 载入生效
(已裁决待修窗口,判例在案)。
