// 工件名表单源(#202 C1 / spec C1;#207 T1 扩双管线;#563 扩发现轮候选清单件):轮目录工件名的唯一真源(健康轮+发现轮)。
// 为什么:gates.mjs(inputs 声明/读面)、steps.mjs(写出面)、gate-contract.test.mjs(清单面,#559 票 C 承接)三层
// 曾各持手抄字符串(同名字符串 ~70 处),漂移即静默错位;单源后漂移由闭包哨
// (gate-contract.test.mjs「工件名闭包」测,#559 票 C 承接)双向拦截:名表加项不更新写出面=红;步面新写工件不入表=红。
// 红线:磁盘工件文件名逐字节冻结(位等价判例)——本表改值=改磁盘名,须过重放/位等价双门。
// 范围:轮目录(ctx.dir)固定名 + 逐假设 DEEP 参数族;retro/<round>.json(ctx.opsRoot 级)、
// breaker.json(opsRoot 级)、state.json 之外的 opsRoot 面不在本表(见 #201 C1-C3 分工)。

// 18 个固定工件名 = 一个完整跑毕的健康轮(VERIFY 两分支都写 02-verify-rules.json)必有的固定面。
export const ARTIFACTS = Object.freeze({
  PROBE_FRESHNESS_TSV: "01-probe-freshness.tsv",
  PROBE_MATRIX: "01-probe-matrix.json",
  PROBE_SUMMARY: "01-probe-summary.json",
  VERIFY_RULES: "02-verify-rules.json",
  VERIFY_SURVIVORS: "02-verify-survivors.json",
  VERIFY_SUPPRESSED: "02-verify-suppressed.json",
  TRIAGE_HYPOTHESES: "03-triage-hypotheses.json",
  TRIAGE_TRANSCRIPT: "03-triage-transcript.jsonl",
  DISPATCH_BUNDLES: "04-dispatch-bundles.json",
  DEEP_VERDICTS: "05-deep-verdicts.json",
  ITEMIZE_MANIFEST: "06-itemize-manifest.json",
  SYNTH_REPORT: "07-synth-report.md",
  SYNTH_TRANSCRIPT: "07-synth-transcript.jsonl",
  ANCHOR_SWEEP: "08-anchor-sweep.json",
  ANCHOR_SWEEP_EXITS: "08-anchor-sweep-exits.json",
  // #479 乙:健康轮定时同起点审计(RETRO 后 CLOSE 前;08b=08 族尾号,09 归 CLOSE 预算不动)。
  SAME_START_AUDIT: "08b-same-start-audit.json",
  SAME_START_AUDIT_EXITS: "08b-same-start-audit-exits.json",
  BUDGET: "09-budget.json",
  GATES: "gates.json",
  STATE: "state.json",
  // 发现轮四步工件(#207 T1;spec /tmp/discover-pipeline-spec.md T1 节):
  // d1 候选宇宙快照/ d2 模型结构化候选/ d3 确定性测量/ d4 入队留痕。
  // d2-shortlist-transcript.jsonl 是步侧产物不入名表(faux.mjs transcriptName 同 health TRIAGE_TRANSCRIPT 面:名表=轮目录固定业务面,transcript 由步面管)。
  DISCOVER_SCAN: "d1-scan.json",
  DISCOVER_SHORTLIST: "d2-shortlist.json",
  DISCOVER_MEASURE: "d3-measure.json",
  DISCOVER_ENQUEUE: "d4-enqueue.json",
  // #563:发现轮候选清单件两形(ENQUEUE 出口写;机读+人读)。v2 出口件,不入
  // discoverArtifactNames 闭包(同 enqueue-issues.json 判例:那件连本表都不入,v2 侧单源;
  // 这里入表是因为 digest/日报经工件名读、禁手抄磁盘名)——v1 管线闭包(selftest 固定面
  // 闭包/gate-contract 钉)不认识这两件,入闭包=假红。
  DISCOVER_CANDIDATES_JSON: "candidates.json",
  DISCOVER_CANDIDATES_MD: "candidates.md",
});

// #1309:门败轮候选清单件两形(SHORTLIST 等门红时由 discover-round 的 exportGateFailedCandidates
// 在 finishFailed 之前原样转出)。不入 ARTIFACTS 表(同 enqueue-issues.json 判例:v2 侧单源,
// 名表闭包/HEALTH 排除面/日报读者都不认识它;入表 = ARTIFACT_NAMES 冻结面被污染)。下游不许
// 消费:selected.txt 点扫与 MEASURE 只认 candidates.json 语义,本件仅供人工核原文后点名。
export const DISCOVER_CANDIDATES_GATE_FAILED_JSON = "candidates-gate-failed.json";
export const DISCOVER_CANDIDATES_GATE_FAILED_MD = "candidates-gate-failed.md";

// #1563:SYNTH 摘要超行降级标记件(重试尽仍超行时由 steps.trimSynthSummary 写;trimmed/
// original_lines/kept_lines/reason)。不入 ARTIFACTS 固定表(同 enqueue-issues.json 判例:
// 健康轮固定名位等价冻结面不得被新增键污染;消费方=轮报告 STAGE_NOT_DONE_SOURCE 与测试,
// 全部经本常量读,禁手抄磁盘名)。只在降级轮落盘,无固定存在性契约。
export const SYNTH_TRIM = "07-synth-trim.json";
// #1632:发现轮搜索全败短路标记件(search-admission 短路时由 tasks/discover-round.mjs
// shortlistPhase 写;state/source/breaker 证据/skipped_model_call)。不入 ARTIFACTS 固定表
// (同 SYNTH_TRIM 判例:固定名位等价冻结面不得被新增键污染;只在 search_unavailable 轮落盘,
// 无固定存在性契约;消费方=daily-digest discoverConversion 经 d2-shortlist.degraded 前缀与
// 本常量,禁手抄磁盘名)。
export const DISCOVER_SEARCH_HEALTH = "d2-search-health.json";

// #1783(draft 待人裁,review-1793 P2-5 迁此单源):轮始沙箱基线工件(00-sandbox-baseline.txt,
// 轮目录面)。不入 ARTIFACTS 固定名表(同 SYNTH_TRIM 判例:固定名位等价冻结面不被新增键污染;
// 消费方 = steps RETRO 与 add-round CLOSE 的 sandbox_assert 基线对拍,两边 import 本常量,
// 禁手抄磁盘名)。resume 复用已有件不重拍(#167 幂等同律);replay 轮零写(审计重放不落新件)。
export const SANDBOX_BASELINE_ART = "00-sandbox-baseline.txt";

// 名表闭包面(清单遍历/闭包哨差集都用它;禁止 Object.keys 当名字用)。全量 26 名(#563 候选清单件两形 + #479 乙审计两件)。(#479 乙:健康轮定时同起点审计相位——SAME_START_AUDIT(RETRO 后 CLOSE 前,缺省关),sameStartAuditCli+开票出口(有碰撞/rc≠0→needs-triage 一张,超阈只落日志),--skip-large 降级旗,契约面同步)
export const ARTIFACT_NAMES = Object.freeze(Object.values(ARTIFACTS));

// 轮型固定面派生(#207 T1):闭包哨/门对拍按轮型取面,不拿全量 26 名错拍他轮目录。
const DISCOVER_FIXED = ["DISCOVER_SCAN", "DISCOVER_SHORTLIST", "DISCOVER_MEASURE", "DISCOVER_ENQUEUE"];
// #563 v2 出口件键(不入 DISCOVER_FIXED=不进 v1 轮目录闭包;HEALTH 排除面要含它——
// 健康轮 18 名位等价冻结面不得被新增键污染)。
const DISCOVER_V2_EXIT_KEYS = ["DISCOVER_CANDIDATES_JSON", "DISCOVER_CANDIDATES_MD"];
export const HEALTH_ARTIFACT_NAMES = Object.freeze(ARTIFACT_NAMES.filter((n) => ![...DISCOVER_FIXED, ...DISCOVER_V2_EXIT_KEYS].some((k) => ARTIFACTS[k] === n))); // 健康轮 20 固定名(#202 C1 18 名 + #479 乙审计两件;#563 两件键同入排除面)
export const discoverArtifactNames = () => DISCOVER_FIXED.map((k) => ARTIFACTS[k]).concat([ARTIFACTS.BUDGET, ARTIFACTS.GATES, ARTIFACTS.STATE]); // 发现轮 7 固定名(d1-d4+09/gates/state)

// 发现轮 SHORTLIST transcript 名(#217 T3.5):real/faux 同名;不入 ARTIFACTS 固定表(表=健康轮 18 名
// 位等价冻结面)也不入 discoverArtifactNames(闭包哨测试以额外名单独钉)。单源理由:faux.mjs
// transcriptName(写出面)与 discovery-host.mjs replayDiscoverSeeds(CLOSE 回放读面)共用,
// 两处手抄=回放读不到留痕。字节冻结(磁盘名位等价判例同固定表)。
export const DISCOVER_SHORTLIST_TRANSCRIPT = "d2-shortlist-transcript.jsonl";

// 发现轮 SHORTLIST 基准提示词路径(票 #319 基准 B;spec §3.2):相对 prompts 根的路径(含 .md)。
// 单源理由(DISCOVER_SHORTLIST_TRANSCRIPT 同律):ops/agent-v2/run-discover.mjs
// shortlistBenchPromptPath(会话 instructions/system_sha 面)与 ops/agent-v2/bench/leak-check.mjs
// 缺省扫描面两处消费——双处手抄漂移曾致提示词改名后 leak 缺省面 existsSync 空集放行、
// 漏题闸静默装绿(终审 P2-1);改名/迁移只改本行,两侧同变。
export const DISCOVER_SHORTLIST_BENCH_PROMPT = "discover/shortlist-bench.md";

// 逐假设 DEEP 参数族:名字由假设 slug 拼出(slug=hidSlug(url)),不入固定表。
export const deepArtifactName = (slug) => `05-deep-${slug}.json`;
export const deepTranscriptName = (slug) => `05-deep-${slug}-transcript.jsonl`;
// 参数族枚举/匹配面(gates G_DEEP 巡检、steps deepSeeds 过滤、闭包哨差集判定)。
export const DEEP_ARTIFACT_RE = /^05-deep-.*\.json$/; // 注意:05-deep-verdicts.json 也命中(固定表先行扣除)
export const DEEP_TRANSCRIPT_RE = /^05-deep-.*-transcript\.jsonl$/;
export const DEEP_TRANSCRIPT_GLOB = "05-deep-*-transcript.jsonl"; // 参数族通配标签(仅 gates inputs 声明面;非单文件名)
