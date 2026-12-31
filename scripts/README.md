# scripts/ 索引

真源 = `scripts_manifest.py`,本页漂了以名册为准;名册与目录一致、索引不漂移由 `test_scripts_manifest.py` 守(#2125)。

## 门:CI / 钩子 / 合并链的闸(21)

- `audit_same_start.py` — 同起点审计:docker job 断言镜像内存在,ops 运行时在用
- `check_changelog_structure.py` — CHANGELOG 结构门
- `check_conflict_markers.py` — 冲突标记检查
- `check_copy_sync.py` — 文案同步门:locale 与文档镜像逐条对账(名单在 `copy_sync_roster.json`)
- `check_data_license.py` — 数据许可证声明门
- `check_lineno_refs.py` — 行号引用门:注释与文本里的 :行号 新键会红
- `check_locale_keys.py` — locale 键完整性门
- `check_patch_baseline.py` — 私有名 patch 基线门
- `check_prepush.py` — pre-push 钩子闸:patch 基线 + CHANGELOG 结构
- `check_source_counts.py` — 源计数门:README/手册的源数字与现量对账
- `check_stale_branches.py` — 过期分支检查(定时工作流)
- `check_third_party_notices.py` — 第三方声明存在性门
- `ci_bitidentity_smoke.sh` — 身份位冒烟(CI 内)
- `ci_budget_gate.py` — CI 时长预算门
- `contrast_scan.py` — 对比度扫描门
- `install-git-hooks.sh` — git 钩子安装器(pre-commit/pre-push/post-merge)
- `merge_pr.py` — 合并链脚本:白名单判定 + 只解 CHANGELOG 冲突
- `render_readme_diagrams.mjs` — README 图表渲染门(dist_gates)
- `resolve_changelog_conflict.py` — 合并时只解 CHANGELOG 冲突
- `secret_scan.py` — 密钥扫描门(dist_gates)
- `sync_github_about.py` — 合并后同步 GitHub About 档

## 测试:pytest 收 63 个 .py,dist_gates 的 node --test 收 5 个 .mjs(68)

- `honeypot_share/test_otx_share.py` — otx_share 的测试
- `honeypot_share/test_threatfox_share.py` — threatfox_share 的测试
- `test_audit_sample_vs_ingest.py` — audit_sample_vs_ingest 的测试
- `test_backup_rehearsal.py` — backup_rehearsal 的测试
- `test_bash_tool_reminder.mjs` — bash 工具提醒文案测试(node --test 点名)
- `test_bench_family_baseline.py` — bench_family_baseline 的行为钉子测试(#2220:sample 三格分格 / short / 自证;run 三档 / 键族 / cache 档;report 行数与分母)
- `test_bench_lmdb_gate.py` — bench_lmdb 门逻辑的测试
- `test_bench_query_speed.py` — bench_query_speed 的行为钉子测试
- `test_bench_query_speed_ext.py` — bench_query_speed 扩展(#2196:冷态有效性断言 / IO 与缺页计数 / 噪声下限)的测试
- `test_bench_equiv.py` — bench_equiv 的行为钉子测试(#2196)
- `test_bench_serializer.py` — 序列化基准的测试
- `test_browser_shim.py` — _browser.py 垫层的测试
- `test_caddyfile_headers.py` — Caddyfile 头配置的测试
- `test_caddyfile_template.py` — Caddyfile 模板与差异脚本的测试
- `test_cdn_edge_share.py` — cdn_edge_share 的测试
- `test_check_changelog_structure.py` — CHANGELOG 结构门的测试
- `test_check_conflict_markers.py` — 冲突标记门的测试
- `test_check_copy_sync.py` — 文案同步门的测试
- `test_check_data_license.py` — 数据许可证门的测试
- `test_check_lane_fill.py` — check_lane_fill 的测试
- `test_check_lineno_refs.py` — 行号引用门的测试
- `test_check_locale_keys.py` — locale 键门的测试
- `test_check_patch_baseline.py` — patch 基线门的测试
- `test_check_prepush.py` — pre-push 钩子闸的测试
- `test_copy_sync_roster.py` — 文案同步门名单数据文件(`copy_sync_roster.json`)的测试
- `test_check_source_counts.py` — 源计数门的测试
- `test_check_stale_branches.py` — 过期分支检查的测试
- `test_check_tool_pitfalls_table.py` — 踩坑表结构门的测试
- `test_ci_duration_report.py` — CI 时长报告的测试
- `test_ci_step_duration_report.py` — CI 步时长报告的测试
- `test_daily_digest.mjs` — daily-digest 的测试(node --test 点名)
- `test_dev_scratch.py` — dev_scratch 回收脚本的测试
- `test_dockerfile_needs_copy.mjs` — Dockerfile 文案同步测试(node --test 点名)
- `test_e2e_stage_screenshot.py` — e2e_stage_screenshot 的测试
- `test_epoch_diff.py` — epoch_diff 的测试
- `test_feeds_manifest.py` — feeds_manifest 的测试(fixtures 对账)
- `test_honyport_acceptance.py` — honyport_acceptance 的测试
- `test_honyport_aggregate.py` — honyport_aggregate 的测试
- `test_install_docs_pitfalls_hook.py` — docs 踩坑钩子安装器的测试
- `test_install_git_hooks.py` — git 钩子安装器的测试
- `test_measure_codelake_popular.py` — measure_codelake_popular 的测试
- `test_mem_pool_survey.py` — mem_pool_survey 的测试
- `test_mem_ticket.py` — mem_ticket 预算脚本的测试
- `test_memlock_copy.py` — memlock.sh 字节级一致门(主检出与 agent 目录两份必须同文)
- `test_memlock_free.py` — memlock --free-bytes 的测试
- `test_memlock_lane.py` — memlock 车道语义的测试
- `test_memlock_watchdog.py` — memlock 运行期看门狗的测试
- `test_merge_pr.py` — merge_pr.py 合并链的测试
- `test_plain_language_gate.mjs` — 平实语言门测试(node --test 点名)
- `test_post_merge_hook.py` — post-merge 钩子的测试
- `test_pr_body_set.py` — pr_body_set 的测试
- `test_pre_commit_hook.py` — pre-commit 钩子的测试
- `test_probe_egress.py` — probe-egress 的测试
- `test_proto_keytable.py` — proto_keytable 的行为钉子测试(#2221)
- `test_psl_update_check.py` — psl_update_check 的测试
- `test_proto_merged.py` — proto_merged 的行为钉子测试(#2221:复制 / 边界扰动 / 段轴点数 / CLI 只读 / 切桶落盘 / 段轴与位图 / 成员表 / 布隆批量灌入 / 重建摘要)- `test_pytest_ipradar_wrapper.py` — pytest_ipradar.sh 包装器的测试
- `test_rebuild_log_export.py` — rebuild_log_export 的行为钉子测试(#2220)
- `test_reject_roster_shape.py` — 名册形状负例的测试
- `test_render_readme_diagrams.mjs` — README 图表渲染的测试(node --test)
- `test_resolve_changelog_conflict.py` — CHANGELOG 冲突解决的测试
- `test_review_pack.py` — review_pack 的测试
- `test_secret_scan.py` — 密钥扫描门的测试
- `test_sync_github_about.py` — GitHub About 同步的测试
- `test_third_party_notices_gate.py` — 第三方声明门的测试
- `test_upload_social_preview.py` — upload_social_preview 的测试
- `test_verify_deploy.py` — verify_deploy 的测试
- `test_worktree_prep.py` — worktree-prep / worktree_init 的测试

## 工具:活的小管线与运维脚本(62)

- `_browser.py` — Playwright 浏览器垫层(截图与取证家族的共享 import;ci.yml 里仅注释提到)
- `audit_sample_vs_ingest.py` — 抽样与入库对账
- `backup_rehearsal.py` — 备份演练
- `bench_lmdb.py` — LMDB 基准
- `bench_lookup_gate.py` — 查询基准门
- `bench_query_speed.py` — 查询速度基准(measure/compare/noise,#2150 前后对比;#2196 加冷态有效性断言、IO 与缺页计数、噪声下限)
- `bench_family_baseline.py` — 五族基线量具(#2220,只量不改;sample 三格样本 / run 三档计时 / report 对照验收线)
- `bench_equiv.py` — 固定样本逐字节一致门(#2196,dump/compare,查询路径与生产同一调用;#2230 起键样本可单独放大、可掺未收录键、可只跑键)
- `bench_resulttable_sort.mts` — ResultTable 排序基准(vitest)
- `bootstrap-rrsi.sh` — RRSI 引导脚本
- `caddy_template_diff.py` — Caddyfile 模板差异对账
- `cdn_edge_share.py` — CDN 边缘证据分享
- `check_harvest_member_networks_bytes.py` — 采集 member networks 字节数核查
- `check_lane_fill.py` — 内存锁车道占用检查
- `check_member_networks_bytes.py` — member networks 字节数核查
- `check_tool_pitfalls_table.py` — 踩坑表结构门
- `ci_duration_report.py` — CI 时长分账报告
- `ci_step_duration_report.py` — CI 步级时长报告
- `daily-digest.mjs` — 每日工单摘要(ops cron 链)
- `dev_scratch.py` — dev/ 一次性数据回收:plan / check / apply
- `dismiss-stale-items.py` — 清理过期 GitHub 项
- `docs_push.sh` — 文档仓提交后推送
- `epoch_diff.py` — LMDB 纪元差异对账
- `eval_rerun_diff.sh` — 评估重跑差异(源清单缺省从登记表现算,`--sources` 覆盖)
- `export_social_preview.py` — 社交预览图导出
- `feeds_manifest.py` — 源清单导出与 fixtures 对账
- `fusion_replay_gate.py` — fusion 重放门(backend 多处点名)
- `generate_third_party_notices.py` — 生成第三方声明
- `glm-smoke.py` — GLM 模型冒烟(部署与运营轮)
- `honeypot_share/otx_share.py` — 蜜罐证据分享到 OTX(服务器 cron 调)
- `honeypot_share/threatfox_share.py` — 蜜罐证据分享到 ThreatFox
- `honyport_acceptance.py` — honyport 蜜罐验收
- `honyport_aggregate.py` — honyport 蜜罐数据聚合
- `install_docs_pitfalls_hook.sh` — docs 仓踩坑表钩子安装器
- `materialize_source.sh` — 把源物化进 key 的源集合
- `mem_pool_survey.py` — 内存池普查
- `mem_ticket.py` — 内存预算工单(--budget-mb 护栏)
- `memlock.sh` — 重命令内存锁(与 ~/.pi/agent/scripts/ 字节级一致)
- `mirror_sync.sh` — 镜像同步(配 systemd timer)
- `monthly_eval.sh` — 月度评估主链
- `monthly_eval_dispatch.sh` — 月度评估派发
- `positive_anchors/README.md` — positive_anchors 小管线的说明(活管线配套,非夹具)
- `positive_anchors/build_candidates.py` — 正锚点候选构建(活的小管线)
- `positive_anchors/finalize_anchors.py` — 正锚点定稿
- `positive_anchors/recompute_v4.py` — 正锚点 v4 重算
- `pr_body_set.py` — PR 正文设置
- `probe-egress.sh` — 出口探测
- `psl_update_check.py` — PSL 更新核查(部署与运营链)
- `proto_keytable.py` — 键表原型(#2221,只量不改;build = 边车归并去重 → 10 字节记录 + 例外表 + 布隆)
- `proto_merged.py` — 合并表原型(#2221,只量不改;synth = 合成记录流并数段轴点数,bucket = 第 1 遍切桶落盘,build = 段轴 + 稀疏索引 + 富化位图 + 成员表 + 段号布隆 + meta 摘要,后续子命令按 #2221 逐票加)- `pull_server_bundle.sh` — 从服务器拉取证包
- `pytest_ipradar.sh` — pytest 包装器(网络标记缺省跳过)
- `rebuild_log_export.py` — 重建日志导出(#2220,只量不改;每源三段秒数、逐日分桶、J8 线对照)
- `render_social_preview.py` — 社交预览图渲染
- `replay_download_gate.py` — 下载重放门
- `review_pack.py` — 评审件打包
- `stix_attrib_bytecheck.py` — STIX 归属字节核查
- `truth_v2_weekly_snapshot.sh` — 真值快照周任务
- `upload_social_preview.py` — 社交预览图上传
- `verify_deploy.sh` — 部署验证
- `worktree-prep.sh` — 工作树依赖准备(node_modules 等)
- `worktree_init.sh` — 工作树初始化

## 截图取证:阶段与运营取证脚本(19)

- `detail4_screenshot.py` — 详情页截图(阶段取证)
- `detail_descr_screenshot.py` — 详情描述字段截图
- `dns_chip_screenshot_869.py` — DNS chip 截图(#869)
- `e2e_stage_screenshot.py` — 阶段上线端到端截图
- `lookup_tags_screenshot.py` — 查询标签截图
- `manual_screenshot_sources.py` — 手册源页截图
- `measure_codelake_popular.py` — codelake 热点测量
- `measure_legend_btn_854.py` — 图例按钮测量(#854)
- `measure_reduce_scale_852.py` — 缩放测量(#852)
- `offensive_agency_screenshot.py` — 攻防机构页截图
- `ops_archive_ledger_screenshot.py` — 留档台账页截图
- `ops_archive_legacy_screenshot.py` — 旧留档页截图
- `ops_archive_screenshot.py` — 留档页截图
- `ops_review_screenshot.py` — 评审页截图
- `ops_rounds_screenshot.py` — 运营轮页截图
- `ops_screenshot_common.py` — ops 截图家族共享垫层
- `ops_settings_screenshot.py` — 设置页截图
- `streaming_rows_screenshot.py` — 流式行数截图
- `tr_focus_evidence_843.py` — 表焦点取证(#843)

## 基线数据(4)

- `baseline-linux.json` — Linux 基线数据
- `changelog_pairing_baseline.json` — CHANGELOG 配对基线
- `check_lineno_refs_baseline.json` — 行号引用门基线
- `patch_baseline.json` — 私有名 patch 基线数据

## 夹具与装机资产(16)

- `README.md` — 人读索引:按六类分组指路(真源 = scripts_manifest.py,本页漂了以名册为准)
- `fail2ban/README.md` — fail2ban 装机资产说明
- `fail2ban/ipradar.conf` — fail2ban 装机配置
- `fixtures/feeds_manifest/expected_tsv.txt` — feeds_manifest TSV 期望夹具
- `fixtures/feeds_manifest/expected_urls.txt` — feeds_manifest URL 期望夹具
- `fixtures/feeds_manifest/feeds-2026-12-25-8fbdcf63.txt` — feeds_manifest 输入快照夹具
- `fixtures/merge_pr_1324_skipped_ok.json` — merge_pr 判定夹具(skipped ok)
- `fixtures/merge_pr_failure.json` — merge_pr 判定夹具(failure)
- `fixtures/merge_pr_open_skipped_ok.json` — merge_pr 判定夹具(open skipped ok)
- `systemd/ipradar-lark-alert@.service` — Lark 告警 systemd unit 模板
- `systemd/ipradar-mirror-sync.service` — 镜像同步 systemd service
- `systemd/ipradar-mirror-sync.timer` — 镜像同步 systemd timer
- `testdata/changelog-bad-dup-unreleased-81eeedbd1.md` — CHANGELOG 门负例夹具
- `testdata/changelog-pasted-dup-line-83c1b357.md` — CHANGELOG 门负例夹具
- `testdata/changelog-swallowed-line-546f187b.md` — CHANGELOG 门负例夹具
- `testdata/changelog-zh-without-en-pair.md` — CHANGELOG 门负例夹具
