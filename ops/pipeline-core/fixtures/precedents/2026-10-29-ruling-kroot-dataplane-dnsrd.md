---
id: 2026-10-29-ruling-kroot-dataplane-dnsrd
date: 2026-10-29
subject: 锚误列人裁 — k.root 193.0.14.129 ← dataplane dnsrd(成因=真误列,伪造源反射假象)
context: >
  2026-10-29 生产查询(#239 部署后,公网 /api/query/stream):k.root
  193.0.14.129 = malicious conf70,双通道:blacklist←cps_collected_iocs
  (同日另案 2026-10-29-ruling-kroot-cps-mislist 已裁)+ scanner←dataplane
  (native_categories=[dnsrd],first_seen=last_seen=2026-10-27 13:41:30
  单次,reliability 0.70)。dataplane dnsrd = 「IPs sending recursive DNS
  queries to sensors」(源文件头自述,backend/ipdb/_sources/dataplane.py
  文档段);K 根服不产生递归查询行为面;单次命中+时间孤立 = 传感器收到
  伪造源=k.root 的反射/放大包的形状(spoofed-source artifact;根服为
  高频被选伪造目标)。本地旧 backend/data/dataplane.txt(10-27 前数据)
  无根服命中;线上 LMDB 由 10-27 刷新件构建故含此行。curated 56 单址 ×
  dataplane 爆炸半径:锚 sweep 全池仅 k.root+223.5.5.5 两 finding
  (2026-10-29 shadow 轮 dry-run),即 dataplane 面恰 1 行。
recommendation: >
  裁「真误列」(成因三分类,ADR 0013;责任=上游传感器摄入伪造源,非根服
  行为、非我方消费面);修法 = dataplane 开 infra_noise_filter(cps/
  tweetfeed 同律;harvest 车道接线 PR #239 已备,零基类改动),消融走 SDD。
human_ruling: >
  用户裁定并签核(2026-10-29 二次 grill Q6=是,本人裁决):dataplane dnsrd
  案裁「真误列」;修法 = dataplane 开 infra_noise_filter + SDD 消融,不留观
  (单次事件虽会时间衰减,红态窗口内锚门持续误报)。
reward:
  hard_gates:
    accusers: "dataplane dnsrd 单源(scanner 组)"
    first_last_seen: "2026-10-27 13:41:30(单次,first=last)"
    blast_radius: "curated 56 × dataplane = 恰 1(k.root;锚 sweep 全池 2 finding 旁证)"
    verdict_conflict: "blacklist/scanner 两组内 infra_services 良性断言同场(conflict=true)"
  ruling_agreement: agreed
  production_delta: null  # 未结案不补;30 天写回是独立后续批,永不合成(schema 测 2026-10-19 起);
                         # 当时的在飞状态记述移至正文「后续跟进」节(2026-11-03 漂移修复,#307)
lineage:
  - "生产查询工件(公网 /api/query/stream,2026-10-29)"
  - docs/ops/precedents/2026-10-29-ruling-kroot-cps-mislist.md
  - docs/adr/0013-anchor-readout-family.md
  - "PR #239(harvest 车道 infra_noise_filter 接线,9da013c6)"
superseded_by: null
---

# 判例:锚误列人裁 — k.root 193.0.14.129(dataplane dnsrd)= 真误列(伪造源反射假象)

传感器型源(second-round observation lists)的系统性误列面:攻击者以
伪造源 IP 发送反射/放大包,传感器把「收到包」记为「该 IP 在扫描/递归」,
高频被伪造的基础设施(根服、公共解析器)被动卷入指控。本案 k.root 单次
dnsrd 命中与该形状同构,reporter 侧无指控意图、我方解析忠实——真误列,
责任在上游摄入面。修复 = 载入期 curated 单址过滤(dataplane 开
infra_noise_filter,与 cps/tweetfeed 同律,harvest 车道 #239 已备),原始
件零改写(证据永不灭失),剔除明文进 rebuild 日志。与 cps 案同 IP 双通道,
两通道均清后锚门 k.root 转绿。

## 后续跟进(原误填在 reward.production_delta,2026-11-03 迁回,#307)

SDD 修法在飞(ticket/dataplane-infra-filter);cps 通道同日外科重建,
双通道均清后锚门转绿。
