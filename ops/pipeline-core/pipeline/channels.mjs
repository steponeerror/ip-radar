// channels.mjs — 渠道闭集单源(#562 收尾三件之三:原 gates.mjs SCAN_CHANNELS/SCAN_WEB_CHANNELS
// 与 discover-candidate.mjs SOURCE_CHANNELS 两套手抄闭集收一份,窄集从宽集派生,不再手抄;
// #719 / 步 2 评审记一笔:562-step2/review-report.md)。
// 两套语义面不同:
//  SCAN_* = 转录/扫描面细粒度渠道(G_SHORTLIST/G_SCAN 渠道↔转录行 tool 互证;web 三员=
//    discovery-host.mjs DISCOVERY_TOOLS 同值)。值域=基准契约 shortlist-bench.md 输出契约/设计 §3。
//  SOURCE_CHANNELS = 候选条目(#563 CANDIDATE_FIELDS source_channel)允许的粗类视图,派生律:
//    source_registry→registry、needs 原样、web 三员折叠为 web(SCAN_WEB_CHANNELS ⊆ SCAN_CHANNELS
//    ⊆ 全集);派生序恰 = 旧手抄序 [registry, needs, web]。
export const SCAN_WEB_CHANNELS = Object.freeze(["web_search", "web_read", "rss_parse"]);
export const SCAN_CHANNELS = Object.freeze(["source_registry", "needs", ...SCAN_WEB_CHANNELS]);
export const SOURCE_CHANNELS = Object.freeze(
  [...new Set(SCAN_CHANNELS.map((c) => (c === "source_registry" ? "registry" : SCAN_WEB_CHANNELS.includes(c) ? "web" : c)))],
);
