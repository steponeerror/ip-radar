// tools.mjs — 融合领域工具面公共 API 门面(票 #195 C6 分层:单体按面分层至 tools/*.mjs)。
// #559 票 C:ToolHost 宿主(注册表/预算/写前语义门/收口)随旧引擎 agent.mjs 退役删除——
// 具体工具实现与闭集常量单源在各面文件,本文件只剩公共 API re-export 面(v2 消费方:
// pipeline/definitions.mjs、pipeline/steps.mjs、pipeline/gates.mjs、pipeline/microprobes.mjs、
// pipeline/finding-exit.mjs、pipeline/same-start-exit.mjs、agent-v2/tools/probes.mjs、
// agent-v2/bench/evolution/exits.mjs;safeFetch/ghIssueCreate 走本面 re-export 单点)。
//
// 结构性红线(铁律⑥)沿用:零内建工具;发现轮两写口(ENQUEUE 候选行/候选卡
// appendCandidateCard,均 PROPOSE)在 pipeline 侧另路同入 queue.md。
// 失败面统一(铁律②):一切失败 = 结构化信封 {ok:false,code,reason},不抛裸栈、不静默;
// 信封禁止入 evidence;硬门数字只认 structuredContent,测量工具恒带 trace{cmd,rc,artifact}(铁律③)。
export { ROOT, DOCS_ROOT, FROZEN_DAYS, RSS_FRESH_DAYS, checkPrivateIp, pinnedLookup, safeFetch } from "./tools/shared.mjs";
export { classifyChannelError, classifyWebStatus, classifyMcpSearchError } from "./tools/envelope.mjs";
export { GH_WRITE_SUBCOMMANDS, checkReadablePath, resolveField, closureCheck, ResultRegistry } from "./tools/registry.mjs";
export { matrixScanCli, matrixArtifactText, anchorSweepCli, retentionStatusCli, sameStartAuditCli, sourceCategoriesCli, SOURCE_CATEGORIES_SCRIPT, ghIssueCreate, ghIssueListTitles, countFeedKeys } from "./tools/measurement.mjs"; // #479 乙:同起点审计定时腿 CLI 单源;sourceCategoriesCli=#1487 源分类只读命令;retentionStatusCli=#2000 留档状态只读命令;#958/#1522:全量票清单(含已关)查重面
export { normalizeJinaRead, parseSerp, parseRss, parseMcpSearchText } from "./tools/discovery.mjs";
