#1672 T4:13 个自写 rebuild 源逐个抽 `member_networks()` 生成器(design-1506 §5.2,#1506 拆票链)

**#1708(T2)已合入 master(13d17b0b7);本分支已并 origin/master,base = master。**

## 内容
- abuseipdb / blocklist_de / cn_isp / echelon / firehol / ipinfo_lite / spamhaus / tor_exits 八源把原 `rebuild` 读循环逐字抽进 `_member_rows()` 行级流(per-row 证据载荷随行携带),`member_networks()` 投影网段串,`rebuild` 只剩裁决/证据装配与提交;不切任何调用方(采样面切换在 T5/#1673)。
- 其余 5 源结构性不适用(**「未对齐」计 0**):honyport 走基类 CSV 面(T2 已抽)、infra_services 走 `Source.rebuild`(T3/#1671 接线)、caida_asorg / insightflare_asn_blocklist / vps_providers 无 per-IP 成员面(ASN / 内存表)。逐源审计表见 docs 仓 `docs/reports/2026-12-20-batch-1200/work-log-1672.md`。
- 钉子测试 8 条进 `backend/tests/source_infra/test_member_networks.py`(生成器面 == 重建提交面,含优先级裁决、per-row 时间戳、流式直吐顺序);echelon 保持 rebuild 函数体内延迟 import(提交期 spy 可拦截)。

## 门(冻结镜像 .eval-gate-mirror,合并 T2 最新头后重跑)
- 字节级一致门 `scripts/check_member_networks_bytes.py`(old = master 主检出):T4 面 13/13 逐字节一致(n + records + digest,firehol 3,216,226 / ipinfo_lite 4,592,994 条含内);基类面 28/28 逐字节一致(含 review-1708 的 ipdb_file 自证 + raw_sig0)。
- scripts 五闸全绿(changelog_structure / lineno_refs / conflict_markers / copy_sync / source_counts)。
- 定向 pytest:tests/source_infra 433 passed + tests/sources 全绿;全量 pytest 6844 passed / 11 skipped(一轮环境红系工作树缺 ops/node_modules,scripts/worktree-prep.sh 就绪后复跑全绿)。

## 不合并、不关票;评审通过后进合并链。
