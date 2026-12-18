---
id: 2026-10-29-ruling-kroot-cps-mislist
date: 2026-10-29
subject: 锚误列人裁 — k.root 193.0.14.129 ← cps_collected_iocs(成因=真误列)
context: >
  #233 锚读数批首读数(2026-10-28,dev 库):干净锚误报率 FP=2/22=9.09%
  (CP95 [1.1%, 29.2%]),k.root 193.0.14.129 为两活体样本之一,指控源
  cps_collected_iocs 单源(blacklist 组,group_verdict=malicious)。本地原始件
  backend/data/cps_collected_iocs.txt:36275 = 裸 IPv4 单行无措辞无出处(全文
  48,497 行同格式)——消费端无措辞可曲解。2026-10-29 浏览器核上游
  raw.githubusercontent.com/CriticalPathSecurity/Public-Intelligence-Feeds
  cps-collected-iocs.txt 现文件:193.0.14.129 与邻居 193.0.9.10 均仍在列
  (「等上游撤列自愈」路径不存在)。cps=聚合器(reliability 0.50 地板 /
  provenance_tier C / derived),与 114DNS 事故(cps+ziyadnz 假印证,ADR 0008)
  同源家族。#234(PR 合并 2026-10-29)已将 13 台根服扩入 infra_services
  curated 单址集,cps 源已开 infra_noise_filter(载入期剔除 curated 单址、
  原始件零改写、剔除明文进 rebuild 日志)——即修复已内置于合并批,零新代码。
recommendation: >
  裁「真误列」(成因三分类,ADR 0013);修法走 #234 已内置的 curated 扩员:
  下次 cps 载入期自动剔除该指控,锚门 k.root 转绿;不修上游、不选常亮红残留
  (ruling-0db230187f 先例)、零新代码。
human_ruling: >
  用户裁定并签核(2026-10-29 十题 grill Q7=是;同日二次 grill Q1 签核为
  本人裁决):k.root 案裁「真误列」,机制=#234 curated 扩员,重建/刷新后
  锚门自愈。
reward:
  hard_gates:
    anchor_fp_rate: "2/22 = 9.09% (CP95 [1.1%, 29.2%])"
    accusers: "cps_collected_iocs 单源"
    local_feed_line: "backend/data/cps_collected_iocs.txt:36275"
    upstream_check_2026_10_29: "仍在列(含邻居 193.0.9.10)"
    feed_records: 48497
  ruling_agreement: agreed
  production_delta: null
lineage:
  - "PR #234 (issue #233)"
  - /home/huxiao/dev/sdd-233-notes/t3-artifacts/model/anchor-fp-20261028-165735.json
  - docs/adr/0013-anchor-readout-family.md
  - docs/adr/0008-golden-standard-four-layer.md
superseded_by: null
---

# 判例:锚误列人裁 — k.root 193.0.14.129(cps_collected_iocs)= 真误列

DNS 根服务器被聚合器黑名单裸列,无逐条出处、无措辞,上游持续在列——
真误列(上游源责任),非伪造源摄入(原始件为真)、非消费端误读(裸 IP 无
曲解面)。修复 = infra_noise_filter curated 单址集扩员(#234 已内置),与
114DNS 事故(cps/ziyadnz)同律:聚合器对 curated 基础设施的指控在载入期
剔除,原始文件零改写(证据永不灭失),剔除明文进 rebuild 日志。锚门对该
IP 的红持续至下一次 cps 载入(已裁决待修窗口,判例在案)。
