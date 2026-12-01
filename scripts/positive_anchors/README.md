# positive_anchors — 阳性锚清单配套脚本

- `build_candidates.py`:候选清单构建器(#350 设计稿 §1.3 机械化;只读
  镜像 CSV + 本地库,产出 candidates.json / scan_per_ip.json / stats.json
  到 `dev/arch-r4-scan/350/`)。`load_honyport` 自 #716 起按「末份日快照
  累计值」口径取 honyport 事件数(日 CSV 是累计快照,跨文件累加会虚高),
  `days`(日 CSV 份数)改为 `observation_span_days`(首末见时距按天向上
  取整)。路径可用环境变量覆盖:`IP_RADAR_HONYPORT_DIR`(honyport 日
  CSV 目录)、`IP_RADAR_REPO`(仓库根)。
- `finalize_anchors.py`:#350 一次性换锚脚本,**留档**(2026-12-01 定稿
  已跑完,不再改成员集)。它读 #716 之前的候选池形状(`days`/跨日累加),
  重跑前须先用新口径重建候选池并对齐取数,见脚本头注释。
