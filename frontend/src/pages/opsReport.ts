// opsReport.ts — 档案页报告解析 + 措辞单源(纯函数,无 React)。
// 内容真源 = docs/reports/2026-12-07-day-batch/ops-archive-redesign/report-content-spec.md
// (所有者 2026-12-07 对稿定稿);报告文件是证据一字不改,本模块只做呈现层解析:
// 新格式(spec §1 段序)/ 旧格式(2026-12-07 前的 概览/相位/门/分型读数/信封 五节;
// #961 评审 S-9:列表态「旧格式」判定口径 = 无 `# ` 标题行,与 reportStatus 一致)
// / 早期包(无节)三路;解析不出就不显(不编造,宁少算)。
import zhCN from "../i18n/locales/zh-CN.json";
import type { OpsPackageInfo } from "../api";
import type { Locale } from "../i18n/translate";

// 对照表只落 zh-CN/en 两份(locale 联合里的 zh-TW 由 translate 层繁化派生;
// 直查表处 zh-TW 回落 zh-CN)
type TableLocale = Extract<Locale, "zh-CN" | "en">;

// ── 文件名 → 展示信息(轮型中文对照/钟面注释出处 = round-report.mjs ROUND_ID_RE;
// 旧名 <date>-<type>-<HHMM>.md 双认,pkgMatchesRow 同律)──
const NAME_NEW_RE = /^(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})-(health|discover)(-r\d+)?\.md$/;
const NAME_OLD_RE = /^(\d{4})-(\d{2})-(\d{2})-(health|discover)-(\d{2})(\d{2})(-r\d+)?\.md$/;

export interface NameInfo {
  clock: string | null; // "12-05 19:00"
  type: "health" | "discover" | null;
  oldShape: boolean; // 旧名形(≠旧格式报告;格式判定看解析)
}

export function nameInfo(name: string): NameInfo {
  let m = NAME_NEW_RE.exec(name);
  if (m) return { clock: `${m[2]}-${m[3]} ${m[4]}:${m[5]}`, type: m[6] as "health" | "discover", oldShape: false };
  m = NAME_OLD_RE.exec(name);
  if (m) return { clock: `${m[2]}-${m[3]} ${m[5]}:${m[6]}`, type: m[4] as "health" | "discover", oldShape: true };
  return { clock: null, type: null, oldShape: true };
}

// ── 列表状态桶(#961 修批第 2 条,2026-12-07 所有者定稿:状态词统一三档 + 失败,
// 「无信号/有信号」退役;#961 评审 P1-3 改法 A:门红/相位异常轮生成器标题直出
// 「失败」档,列表/详情/筛选同词同色):failed(标题含 failed 或「失败」档) >
// 三档(标题「— <档>。」首词,档 = 不用管/看一眼/要你裁/失败) > 旧格式(无
// headline)> 存量旧标题翻译(#961 跟进 2026-12-07:legacyStatus,闭集归三档 + 失败)
// > 推不出(unknown,只进「全部」,显 —;不编)──
export type ReportStatus = "ignore" | "look" | "ruling" | "failed" | "old" | "unknown";

export const TIER_TO_STATUS = { "不用管": "ignore", "看一眼": "look", "要你裁": "ruling", "失败": "failed" } as const;

// 新格式标题带档位词(round-report.mjs #741:「 — <档>。」);旧标题闭集见
// legacyStatus。拆出来:reportStatus 与行内一句(OpsPackagesSection)共用
// 「是不是新格式」判定,免得新格式报告被 legacy 分支误译。
export function headlineTier(h: string | null): ReportStatus | null {
  if (h == null) return null;
  const m = / — (不用管|看一眼|要你裁|失败)。/.exec(h);
  return m ? TIER_TO_STATUS[m[1] as keyof typeof TIER_TO_STATUS] : null;
}

// ── 存量报告状态翻译(#961 跟进 2026-12-07,brief-legacy-status.md 闭集):
// 旧标题 → 三档 + 失败,附一句人话。报告文件一个字不改(证据);推导原料 =
// 后端 tier_hint(结论行或分型读数原文),没有则标题「 — 」后半;推不出 =
// unknown(不编,宁少算)。失败标记仅在无成功结论时生效(闭集第 7 条)。──
export interface LegacyStatus { status: ReportStatus; note: string | null }

export function legacyStatus(title: string | null, body: string | null): LegacyStatus {
  // 标题自带「 — <材料>」形(2026-12-02+ 旧标题:健康轮/发现轮);后端原料优先
  const titleBody = title != null && title.includes(" — ") ? title.slice(title.indexOf(" — ") + 3) : null;
  const material = body ?? titleBody;
  if (material != null) {
    // 「全绿」锚到句首(P2-1 修批):分型读数原料里「金标巡检全绿」是子串,
    // 不锚会把有幸存/锚不一致的轮误翻成不用管(评审反例 = 2026-11-23 形原料)
    if (/(^|;)全绿[,，]/.test(material) || /无需动作|无事/.test(material)) return { status: "ignore", note: "这轮全绿,没有要你处理的事。" };
    const surv = /幸存信号[:：]?\s*([1-9]\d*)/.exec(material);
    if (surv) return { status: "look", note: `这轮有 ${surv[1]} 条新信号要看。` };
    // 锚巡检不一致 / 假设 > 0 也是「看一眼」(P1-1 修批:判据与生成器
    // conclusion3Tier 一致 nSurv>0||nHyp>0||nFail>0 → TIER_LOOK;漏翻会把
    // 开了 needs-triage 工单的轮说成「没有要你处理的事」,违反哲学②)
    const anchor = /锚巡检 finding[:：]?\s*([1-9]\d*)/.exec(material);
    const hyp = /假设[:：]?\s*([1-9]\d*)/.exec(material);
    if (anchor || hyp) {
      let note = "";
      if (anchor) note += `有 ${anchor[1]} 个金标地址的判定和预期不一致。`;
      if (hyp) note += `有 ${hyp[1]} 条新假设。`;
      return { status: "look", note };
    }
    const sup = /抑制信号[:：]?\s*(\d+)/.exec(material);
    if (sup) return {
      status: "ignore",
      // 抑制-only 句与新格式行同口径(S-8 修批,2026-12-07 所有者定稿 spec §2 示范句)
      note: Number(sup[1]) > 0
        ? `这轮 ${sup[1]} 条信号都是老问题,已挂在处理中的工单里。`
        : "这轮没有要你看的新信号。",
    };
    const enq = /入队[:：]?\s*(\d+)/.exec(material) ?? /enqueued=(\d+)/.exec(material);
    if (enq) return Number(enq[1]) > 0
      ? { status: "ruling", note: `这轮找到 ${enq[1]} 个值得加的数据源。` }
      : { status: "ignore", note: "这轮没有找到值得加的数据源。" };
  }
  // 成功结论推不出:标题/原料含失败标记 → 失败(闭集第 7 条);再推不出 = unknown
  if (/失败|门败|FAIL|failed/i.test(`${title ?? ""} ${material ?? ""}`)) return { status: "failed", note: null };
  return { status: "unknown", note: null };
}

// 档位原料行名单(P1-3 修批 2026-12-07):与后端 `_TIER_MATERIAL_RE`
// (backend/ipdb/_ops_read.py)同一份正则——opsReport.test.ts 读后端源文件钉
// 字面一致(名单漂移 = 详情/列表两套词,spec §1.1 同词违例)。
export const TIER_MATERIAL_RE = /幸存信号|抑制信号|假设[:：]|锚巡检|入队|enqueued|排队/;

export function reportStatus(p: { name: string; headline?: string | null; conclusion?: string | null; tier_hint?: string | null }): ReportStatus {
  const h = p.headline ?? null;
  if (/failed/i.test(p.name) || (h != null && /failed/i.test(h))) return "failed";
  if (h == null) return "old"; // 无 `# ` 行 = 旧格式包(2026-10-23 前)
  const tier = headlineTier(h);
  if (tier) return tier;
  // legacy 分支(#961 跟进):存量旧标题 → 三档 + 失败;推不出 = unknown(不编)
  return legacyStatus(h, p.tier_hint ?? p.conclusion ?? null).status;
}

// ── 旧标题结论拆句(brief §B.1:按 `;` 与数字切「状态词+说明+数字要点」;
// 拆不出=原句显示,不编造)。真源=旧 headline 文本。──
export function humanConclusion(headline: string): string {
  if (/全绿|无需动作|无事/.test(headline)) return "这轮全绿,不需要你做任何事。";
  const supOnly = /抑制信号 (\d+)/.exec(headline);
  if (supOnly && !/幸存信号 [1-9]|假设 [1-9]/.test(headline)) {
    return `这轮有 ${supOnly[1]} 条信号被规则抑制,没有需要你裁的事。`;
  }
  const surv = /幸存信号 (\d+)/.exec(headline);
  const hyp = /假设 (\d+)/.exec(headline);
  if (surv || hyp) {
    const parts: string[] = [];
    if (surv && surv[1] !== "0") parts.push(`${surv[1]} 条幸存信号`);
    if (hyp && hyp[1] !== "0") parts.push(`${hyp[1]} 个假设`);
    if (parts.length) return `这轮有 ${parts.join("、")}等你处理。`;
  }
  const enq = /入队 (\d+)/.exec(headline);
  if (enq) {
    const skip = /跳过 (\d+)/.exec(headline)?.[1] ?? "0";
    const flag = /标记 (\d+)/.exec(headline)?.[1] ?? "0";
    const issue = /开 (\d+)/.exec(headline)?.[1] ?? "0";
    const head = enq[1] !== "0" ? `这轮入队 ${enq[1]} 个新条目` : "这轮没有新条目入队";
    const issueTxt = issue !== "0" ? `开了 ${issue} 个 issue` : "没开 issue";
    return `${head}(跳过 ${skip} / 标记 ${flag} 待看);${issueTxt}。`;
  }
  return headline; // 拆不出 = 原句(不编造)
}

// ── 门的大白话对照表(spec §2.1 健康轮 11 道 / §3.1 发现轮 6 道,所有者定稿;
// 两 locale 同词源同语义)。测试钉「门的名单 = 说明的名单」(键集 = 门名集)。──
export interface GateExplainer {
  /** 这一步在干嘛 */
  step: Record<TableLocale, string>;
  /** 门查什么 */
  checks: Record<TableLocale, string>;
  /** 不合格会怎样 */
  impact: Record<TableLocale, string>;
}

const G = (
  stepZh: string, stepEn: string, checksZh: string, checksEn: string, impactZh: string, impactEn: string,
): GateExplainer => ({
  step: { "zh-CN": stepZh, en: stepEn },
  checks: { "zh-CN": checksZh, en: checksEn },
  impact: { "zh-CN": impactZh, en: impactEn },
});

export const HEALTH_GATE_EXPLAINERS: Record<string, GateExplainer> = {
  G_PROBE: G("检查源之后", "After probing sources",
    "名单上的地址是不是都查了,明细行数和查到的数量一致。", "Every address on the list was probed, and detail-row counts match what was found.",
    "少了就不合格。", "Any missing count fails the gate."),
  G_VERIFY: G("分新老问题之后", "After sorting new vs known issues",
    "查出的每个问题都要有下落——新问题还是老问题,不能有查出来了却没下文的;说是老问题的,要能对上具体哪张工单。",
    "Every finding must land somewhere — new or known; a finding claimed known must point at a specific ticket.",
    "查出来没下文、或老问题对不上工单,就不合格。", "A finding with no outcome, or a known-issue claim without a ticket, fails."),
  G_TRIAGE: G("写初步判断之后", "After writing initial judgments",
    "每个新问题配一条判断,一个问题一条,不能合并也不能漏。",
    "One judgment per new issue — no merging, no omissions.",
    "多配、漏配都不合格。", "Extra or missing judgments fail."),
  G_DISPATCH: G("派任务之后(没有要深入查的就跳过)", "After dispatching (skipped when nothing needs deep dives)",
    "需要深入查的判断都要安排上任务,花费不能超预算。",
    "Every judgment needing a deep dive gets a task, within budget.",
    "任务漏安排或超预算就不合格。", "A missed task or over-budget spend fails."),
  G_DEEP: G("深入查之后", "After deep dives",
    "每个任务都要有结果——证实了、排除了、还是没查清;说证实或排除的要给证据,证据里的数字必须和当时工具查到的一模一样。",
    "Every task has an outcome — confirmed, refuted, or unresolved; confirm/refute claims carry evidence whose numbers match the tool records exactly.",
    "不能编也不能抄错数字。", "Made-up or miscopied numbers fail."),
  G_ITEMIZE: G("开工单之后", "After filing tickets",
    "每个结果都要落实成动作——开新工单、重新打开旧工单、并入已有工单、或者暂不处理;动作数要和结果数对得上,同一个问题不能开两张单,工单文件要真的存在。",
    "Every outcome becomes an action — new ticket, reopen, merge, or park; action count matches outcome count, no double tickets, ticket files must exist.",
    "落实不上或重复开单就不合格。", "Unactioned outcomes or duplicate tickets fail."),
  G_SYNTH: G("写报告之后", "After writing the report",
    "报告要有三部分;报告里的数字(开了几张单、证实了几条……)必须和前面各步记录的一致;引用的参考资料只能是事先给它的那些。",
    "The report has all three parts; its numbers match earlier step records; cited references come only from the material given.",
    "数字对不上或引用了没给的资料就不合格。", "Mismatched numbers or outside references fail."),
  G_ANCHOR_SWEEP: G("考试之后", "After the anchor exam",
    "用 33 个答案已知的地址测判断准不准。这道门只查每题是不是都有分数和理由。",
    "33 addresses with known answers grade the judgment quality; the gate only checks every question has a score and a reason.",
    "答错几题不算这道门不合格,答错了会另外通知你。", "Wrong answers don't fail this gate — you get notified separately."),
  G_RETRO: G("复盘之后", "After the retrospective",
    "系统每轮会提一些建议,比如「以后这类情况自动忽略」。这道门查每条建议都有证据,自检程序跑过了,账本上记了这一轮。",
    "Each round proposes rules (e.g. auto-ignore this class); the gate checks every proposal has evidence, the self-check ran, and the ledger recorded the round.",
    "建议没证据或没记账就不合格。", "Unevidenced proposals or a missing ledger entry fail."),
  G_SAME_START_AUDIT: G("转载检查之后", "After the same-start audit",
    "看有没有地址被好几个源同一时间一起列出来。没开这个检查时,门只查「没开」的原因有没有写清楚。",
    "Checks whether several sources listed the same addresses at the same time; when disabled, the gate only checks the reason for being off is written down.",
    "原因没写清楚就不合格。", "An unwritten reason for being off fails."),
  G_CLOSE: G("收尾", "Closing out",
    "整轮结果要写成一行机器能读的记录;花的钱、调用模型的次数、用的时间都没超过设定的上限。",
    "The round result becomes one machine-readable record; spend, model calls, and wall clock are within limits.",
    "超限或记录写不出就不合格。", "Over-limit or unwritable record fails."),
};

export const DISCOVER_GATE_EXPLAINERS: Record<string, GateExplainer> = {
  G_SCAN: G("扫描之后", "After scanning",
    "候选清单齐不齐——每个候选都有名字、来源和「在哪看到的」(登记源指向代码文件,需求指向 NEEDS.md 的行号),各来源的数量和实际数对得上。",
    "The candidate list is complete — every candidate has a name, a source, and where it was seen (registry → code file, needs → NEEDS.md line); per-source counts match.",
    "候选缺出处或数量对不上就不合格。", "Missing provenance or mismatched counts fail."),
  G_SHORTLIST: G("挑选之后", "After shortlisting",
    "模型挑的每个候选,附的那句原话必须能在证据里一字不差地找到;说是网上搜来的,要能指到是哪一次搜索的结果。",
    "Each shortlisted candidate's quoted sentence must be found verbatim in the evidence; web-sourced ones must point at the exact search call.",
    "改写过、网址是编的、半真半假,都不合格。", "Paraphrased quotes, invented URLs, or half-true citations fail."),
  G_MEASURE: G("测量之后", "After measuring",
    "只测短名单里的,每个都要有结果;「能不能拿到」由程序自己重新试一遍对账;独有比例只能照抄挑选时的估计,测量这步不许改;搁置的数量对得上。",
    "Only shortlisted candidates are measured, each with a result; reachability is re-verified by the program; exclusivity is copied from the shortlist unchanged; parked counts match.",
    "测了名单外的、改了估值、对不上账,都不合格。", "Measuring off-list, changing estimates, or ledger mismatch fails."),
  G_ENQUEUE: G("入队之后", "After enqueuing",
    "入队的必须在短名单里且测量合格;短名单里每个候选都要有下落(入队 / 跳过 / 记下),不能悄悄丢掉;25% 这条线写在代码里,报告里的数字要和代码一致;记下的理由只能是「独有比例不够」,而且确实不够。",
    "Enqueued ones are on the shortlist and measured OK; every shortlisted candidate lands somewhere (enqueued / skipped / parked) — nothing silently dropped; the 25% line lives in code and the report matches it; parked reasons are only \"exclusivity too low\", and it really is.",
    "悄悄丢候选或理由不实,就不合格。", "Silently dropped candidates or false reasons fail."),
  G_RETRO: G("复盘之后", "After the retrospective",
    "复盘文件里的四个数(扫描 / 短名单 / 搁置 / 入队)和前面各步一致;自检程序跑过;账本记了这一轮。",
    "The four counts in the retro file (scan / shortlist / parked / enqueued) match earlier steps; the self-check ran; the ledger recorded the round.",
    "数字不一致或没记账就不合格。", "Mismatched counts or a missing ledger entry fail."),
  G_CLOSE: G("收尾", "Closing out",
    "整轮结果要写成一行机器能读的记录;花的钱、调用模型的次数、用的时间都没超过设定的上限。",
    "The round result becomes one machine-readable record; spend, model calls, and wall clock are within limits.",
    "超限或记录写不出就不合格。", "Over-limit or unwritable record fails."),
};

// ── 失败档 why 人话化(S-1 修批 2026-12-07):生成器已改人话措辞
// (round-report.mjs + failure-names.json);对**已落盘**旧措辞报告
// (「有门红:<G_x>。」「相位异常:<X>。」「工件 … 缺席,判不了。」)前端补一层
// 人话化——列表行(headlineConclusion)与详情头(parseReport)同句,列表/详情同词。
// 门名 = 对照表 step 名(去括号),相位名 = zh-CN 词条 ops.phase.*(phaseKey 拼键);人话名单与 ops 侧
// failure-names.json 同一份,opsReport.test.ts 钉(与前端 roster 测试同一名单)。
const GATE_STEP_ZH: Record<string, string> = Object.fromEntries(
  Object.entries({ ...HEALTH_GATE_EXPLAINERS, ...DISCOVER_GATE_EXPLAINERS }).map(
    ([g, e]) => [g, e.step["zh-CN"].replace(/\(.*\)$/, "")],
  ),
);

// 相位名 → locale 键。名单不在这里抄:报告里可见哪些相位名由 ops 侧
// failure-names.json 定(ops/agent-v2/tests/phase-roster.test.mjs 对拍定义表),
// 两包 locale 的 ops.phase.* 词条和它对拍(__tests__/ops_phase_roster.test.ts)。
export const phaseKey = (name: string) => `ops.phase.${name}`;

// 译得出给人话,译不出回原码(未知相位名原样直出 = 不编译名;写法同 OpsLedgerTable 的 codeHuman)。
export function phaseHuman(t: (key: string) => string, name: string): string {
  const key = phaseKey(name);
  const human = t(key);
  return human === key ? name : human;
}

export function humanizeFailureConclusion(why: string): string {
  const gm = /^有门红[:：](.+?)。$/.exec(why);
  if (gm) {
    const names = gm[1].split("、").map((n) => GATE_STEP_ZH[n] ?? n);
    return `有 ${names.length} 道门没过(${names.join("、")})。`;
  }
  const pm = /^相位异常[:：](.+?)。$/.exec(why);
  if (pm) {
    const names = pm[1].split("、").map((n) => phaseHuman((k) => (zhCN as Record<string, string>)[k] ?? k, n));
    return `有一段没跑完(${names.join("、")})。`;
  }
  const am = /^工件 (.+?) 缺席,判不了。$/.exec(why);
  if (am) return `关键记录文件缺席(${am[1]}),这轮判不了。`;
  return why; // 非失败档 why(或已是新措辞)原样
}

// ── 门行「人话数字」(#961 修批第 4 条,2026-12-07 所有者定稿):每门一个格式化
// 函数,从 gates.json 的 reason 串解析;解析不出(或门无实测)返回 null → 页面
// 原样显机器串。机器串一律进 title(G-04)。测试钉「门的名单 = 说明的名单 =
// 格式化函数的名单」。17 道门(健康 11 + 发现 6)每个都有函数或明确「原样」分支。
export type GateHumanFn = (reason: string | null, locale: TableLocale) => string | null;

const num = (re: RegExp, s: string | null): string | null => {
  if (s == null) return null;
  const m = re.exec(s);
  return m ? (m[1] ?? null) : null;
};

// reason 缺或关键数字抽不出 → null(页面回退原样)
export const HEALTH_GATE_HUMAN: Record<string, GateHumanFn> = {
  G_PROBE: (r, lc) => {
    const urls = num(/urls_n=(\d+)/, r), att = num(/attempted=(\d+)/, r), flags = num(/flags=(\d+)/, r);
    if (urls == null || att == null) return null;
    return lc === "zh-CN"
      ? `${urls} 个地址,探到 ${att}${flags != null ? `,插旗 ${flags}` : ""}`
      : `${urls} addresses, ${att} probed${flags != null ? `, ${flags} flagged` : ""}`;
  },
  G_VERIFY: (r, lc) => {
    const flags = num(/flags=(\d+)/, r), surv = num(/survivors=(\d+)/, r), sup = num(/suppressed=(\d+)/, r);
    if (flags == null || surv == null || sup == null) return null;
    return lc === "zh-CN"
      ? `${flags} 条问题都有下落:新 ${surv} / 老 ${sup}`
      : `${flags} findings resolved: ${surv} new / ${sup} known`;
  },
  G_TRIAGE: (r, lc) => {
    const n = num(/幸存 (\d+) 条/, r);
    if (n == null) return null;
    return lc === "zh-CN" ? `${n} 条新问题,逐条配了判断` : `${n} new issues, one judgment each`;
  },
  G_DEEP: (r, lc) => {
    const v = num(/verdicts=(\d+)/, r), deg = num(/degraded=(\d+)/, r);
    if (v == null || deg == null) return null;
    return lc === "zh-CN" ? `${v} 个任务有结果,${deg} 个没查清` : `${v} tasks resolved, ${deg} unresolved`;
  },
  G_ITEMIZE: (r, lc) => {
    const rows = num(/rows=(\d+)/, r), created = num(/created=(\d+)/, r), reopened = num(/reopened=(\d+)/, r), deduped = num(/deduped=(\d+)/, r), sup = num(/suppressed=(\d+)/, r);
    if (rows == null || created == null) return null;
    return lc === "zh-CN"
      ? `结果 ${rows} 条:开单 ${created} / 复开 ${reopened ?? "—"} / 并单 ${deduped ?? "—"} / 压下 ${sup ?? "—"}`
      : `${rows} outcomes: ${created} filed / ${reopened ?? "—"} reopened / ${deduped ?? "—"} merged / ${sup ?? "—"} suppressed`;
  },
  G_DISPATCH: () => null, // 跳过相位无门行(gates.json 无记录);真出现时原样(宁少算)
  G_SYNTH: (r, lc) => {
    const c = num(/confirmed=(\d+)/, r), rf = num(/refuted=(\d+)/, r), un = num(/unresolved=(\d+)/, r);
    if (c == null || rf == null || un == null || !/一致/.test(r ?? "")) return null;
    return lc === "zh-CN"
      ? `深查结果:证实 ${c} / 排除 ${rf} / 没查清 ${un},与工件一致`
      : `Deep dives: ${c} confirmed / ${rf} refuted / ${un} unresolved, matching artifacts`;
  },
  G_ANCHOR_SWEEP: (r, lc) => {
    const t = num(/n_total=(\d+)/, r), f = num(/n_fail=(\d+)/, r);
    if (t == null || f == null) return null;
    return lc === "zh-CN" ? `${t} 个锚,${f} 个失败` : `${t} anchors, ${f} misses`;
  },
  G_RETRO: (r, lc) => {
    const n = num(/\((\d+) 候选/, r), con = num(/通道矛盾 (\d+)/, r);
    if (n == null) return null;
    return lc === "zh-CN" ? `${n} 条建议,通道矛盾 ${con ?? "—"}` : `${n} proposals, ${con ?? "—"} channel conflicts`;
  },
  G_SAME_START_AUDIT: (r, lc) => {
    if (r == null) return null;
    if (/disabled|未开|skip/i.test(r)) return lc === "zh-CN" ? "这轮没开,原因已写明" : "Not run this round; reason recorded";
    return null; // 开启轮的 reason 形未定 → 原样(不编)
  },
  G_CLOSE: (r, lc) => {
    const b = num(/\((\d+) 字节/, r), n = num(/(\d+) stages/, r);
    if (b == null || n == null) return null;
    return lc === "zh-CN" ? `结果一行记录 ${b} 字节,${n} 个相位` : `One-line record, ${b} bytes, ${n} stages`;
  },
};

export const DISCOVER_GATE_HUMAN: Record<string, GateHumanFn> = {
  G_SCAN: (r, lc) => {
    const t = num(/候选宇宙 (\d+) 条/, r), reg = num(/registry (\d+)/, r), needs = num(/needs (\d+)/, r);
    if (t == null) return null;
    return lc === "zh-CN"
      ? `${t} 个候选${reg != null && needs != null ? `:登记源 ${reg} + 需求台账 ${needs}` : ""}`
      : `${t} candidates${reg != null && needs != null ? `: registry ${reg} + needs ${needs}` : ""}`;
  },
  G_SHORTLIST: (r, lc) => {
    const n = num(/结构化候选 (\d+) 条/, r);
    if (n == null) return null;
    return lc === "zh-CN" ? `挑了 ${n} 个,引用逐字核对` : `${n} shortlisted, quotes verified verbatim`;
  },
  G_MEASURE: (r, lc) => {
    const n = num(/测量 (\d+) 行/, r), hold = num(/hold (\d+)/, r) ?? num(/uncertainty hold (\d+)/, r);
    if (n == null) return null;
    return lc === "zh-CN"
      ? `实测 ${n} 个${hold != null ? `,${hold} 个没测出` : ""}`
      : `${n} measured${hold != null ? `, ${hold} inconclusive` : ""}`;
  },
  G_ENQUEUE: (r, lc) => {
    const e = num(/入队 (\d+)/, r), f = num(/FLAG (\d+)/, r), s = num(/skipped (\d+)/, r);
    if (e == null) return null;
    return lc === "zh-CN"
      ? `入队 ${e} / 记下 ${f ?? "—"} / 跳过 ${s ?? "—"}`
      : `${e} enqueued / ${f ?? "—"} parked / ${s ?? "—"} skipped`;
  },
  G_RETRO: (r, lc) => {
    const scan = num(/scan=(\d+)/, r), sl = num(/shortlist=(\d+)/, r), hold = num(/hold=(\d+)/, r), enq = num(/enqueue=(\d+)/, r);
    if (scan == null || enq == null) return null;
    return lc === "zh-CN"
      ? `扫描 ${scan} / 挑选 ${sl ?? "—"} / 搁置 ${hold ?? "—"} / 入队 ${enq},账一致`
      : `scan ${scan} / shortlist ${sl ?? "—"} / parked ${hold ?? "—"} / enqueued ${enq}, ledger matches`;
  },
  G_CLOSE: HEALTH_GATE_HUMAN.G_CLOSE,
};

// ── 报告解析 ──

export interface GateRow { name: string; stage: string; pass: boolean; reason: string | null; inputs: string[]; }
export interface Step { name: string; status: string; dur: string | null; durMs: number | null; }
export interface Section { heading: string; lines: string[]; }

export interface ReportDoc {
  kind: "new" | "legacy" | "early";
  headline: string | null; // 首行 `# ` 文本
  tier: "不用管" | "看一眼" | "要你裁" | "失败" | null;
  conclusion: string | null; // 人话结论句(新=为什么;旧=legacyStatus 句或拆句;拆不出=原句)
  tierHint: string | null; // 档位推导原料(P1-3 修批:与后端 _tier_hint 同口径,详情态同列表词)
  sections: Section[]; // 新格式正文人话段(自动处理/查了什么/没做的/成本等,文件序)
  steps: Step[]; // 相位表(旧格式正文才有;新格式相位沉原始记录)
  gates: GateRow[];
  readings: string[]; // 分型读数 bullets(旧格式正文)
  rawText: string | null; // 「## 原始记录」及之后全文(新格式)
  envelopeJson: string | null; // 旧格式信封围栏 JSON 文本
  usage: { input: string; output: string; total: string; cost: string } | null;
  monthly: { month: string; spend: string; cap: string } | null;
  durationMs: number | null; // 相位用时之和(旧格式)或成本行耗时(新格式)
}

const cells = (line: string) => line.replace(/^\|/, "").replace(/\|\s*$/, "").split("|").map((c) => c.trim());
const isTableSep = (l: string) => /^\|[\s:|-]+\|?\s*$/.test(l);
const bullets = (lines: string[]) => lines.filter((l) => /^[-*] /.test(l)).map((l) => l.slice(2));

function splitSections(text: string): { heading: string; lines: string[] }[] {
  const out: { heading: string; lines: string[] }[] = [];
  let cur: { heading: string; lines: string[] } | null = null;
  for (const l of text.split("\n")) {
    const m = /^## (.+)$/.exec(l);
    if (m) {
      cur = { heading: m[1].trim(), lines: [] };
      out.push(cur);
    } else if (cur) cur.lines.push(l);
  }
  return out;
}

// 相位表 → 步骤(旧格式两种列形:用时(人读)/用时ms(毫秒);注释出处 health-round.mjs)
function parseSteps(sec: { lines: string[] } | undefined): Step[] {
  if (!sec) return [];
  const rows = sec.lines.filter((l) => l.startsWith("|"));
  if (rows.length < 2) return [];
  const head = cells(rows[0]);
  const durMsMode = head.some((h) => h.includes("用时ms"));
  const out: Step[] = [];
  for (const r of rows.slice(1)) {
    if (isTableSep(r)) continue;
    const c = cells(r);
    if (c.length < 3) continue;
    const durRaw = c[2] ?? "";
    const ms = durMsMode ? Number.parseFloat(durRaw) : null;
    out.push({
      name: c[0],
      status: c[1],
      dur: durRaw === "" ? null : (durMsMode && Number.isFinite(ms) ? `${(ms! / 1000).toFixed(1)}s` : durRaw),
      durMs: ms != null && Number.isFinite(ms) ? ms : null,
    });
  }
  return out;
}

function parseGates(sec: { lines: string[] } | undefined): GateRow[] {
  if (!sec) return [];
  const rows = sec.lines.filter((l) => l.startsWith("|"));
  if (rows.length < 2) return [];
  const out: GateRow[] = [];
  for (const r of rows.slice(1)) {
    if (isTableSep(r)) continue;
    const c = cells(r);
    if (c.length < 4) continue;
    out.push({
      name: c[0], stage: c[1],
      pass: /^\s*PASS\s*$/i.test(c[2] ?? ""),
      reason: c[3] && c[3] !== "—" ? c[3] : null,
      inputs: c[4] && c[4] !== "—" ? c[4].split("、").filter(Boolean) : [],
    });
  }
  return out;
}

// 概览表(项|值)/ 旧头部 bullet(键:值)→ 元数据
function parseMeta(sec: { heading: string; lines: string[] } | undefined, headLines: string[]): Map<string, string> {
  const m = new Map<string, string>();
  const feed = (k: string, v: string) => m.set(k.trim(), v.trim());
  if (sec) {
    for (const r of sec.lines.filter((l) => l.startsWith("|")).slice(1)) {
      if (isTableSep(r)) continue;
      const c = cells(r);
      if (c.length >= 2) feed(c[0], c[1]);
    }
  }
  for (const l of headLines) {
    const b = /^- (.+)$/.exec(l);
    if (b) {
      const i = b[1].indexOf(":");
      if (i > 0) feed(b[1].slice(0, i), b[1].slice(i + 1));
    }
  }
  return m;
}

const USAGE_RE = /in[= ](\d+)\s*[· ]*\s*out[= ](\d+)\s*[· ]*\s*total[= ](\d+)(?:\s*[· ]*¥([\d.]+))?/;

// 人话金额(#961 评审 P2-5):生成器 cnyHuman 同一套——单轮 4 位小数(¥0.0017)、
// 月累计 3 位(¥0.037);非数原样(宁少算)。精确值由调用方进 title(G-04)。
export function cnyHuman(x: string | number, dp: number): string {
  const n = typeof x === "number" ? x : Number(x);
  return Number.isFinite(n) ? n.toFixed(dp) : String(x);
}

// 人话耗时逆变换(round-report.mjs humanDur 同套,#961 修批第 6 条:
// 「42 秒」/「1 分 01 秒」/「1 小时 03 分」;旧格式报告的「55.8s」「1m01s」双认)→ 毫秒;
// 解析不出 = null
export function parseHumanDur(s: string): number | null {
  const t = s.trim();
  let m = /^(\d+) 小时 (\d{1,2}) 分$/.exec(t);
  if (m) return (Number(m[1]) * 3600 + Number(m[2]) * 60) * 1000;
  m = /^(?:(\d+) 分 )?(\d{1,2}) 秒$/.exec(t);
  if (m) return ((m[1] != null ? Number(m[1]) * 60 : 0) + Number(m[2])) * 1000;
  m = /^(?:(\d+)m(\d\d)s|(\d+(?:\.\d)?)s)$/.exec(t);
  if (!m) return null;
  return m[1] != null ? (Number(m[1]) * 60 + Number(m[2])) * 1000 : Math.round(Number(m[3]) * 1000);
}

export function parseReport(text: string): ReportDoc {
  const lines = text.split("\n");
  const headlineLine = lines.find((l) => l.startsWith("# "));
  const headline = headlineLine ? headlineLine.slice(2).trim() : null;
  const conclLine = lines.find((l) => /^\*\*结论:(.+)\*\*/.test(l));
  // 「## 原始记录」及其后的机器段不算正文节(新格式判据 + 人话段序都以此为界)
  const rawIdx = text.indexOf("\n## 原始记录");
  const sections = splitSections(rawIdx >= 0 ? text.slice(0, rawIdx) : text);
  const sec = (name: string) => sections.find((s) => s.heading === name || s.heading.startsWith(name));
  // 新格式判据 = 「## 原始记录」节在场(spec §1:概览/相位沉底);仅 **结论: 行
  // 不足以判新(2026-12-02~07 的旧格式报告也有结论行)。
  const doc: ReportDoc = {
    kind: rawIdx >= 0 ? "new"
      : sec("相位") || sec("门") ? "legacy" : "early",
    headline,
    tier: null, conclusion: null, tierHint: null,
    sections: [], steps: [], gates: [], readings: [],
    rawText: null, envelopeJson: null, usage: null, monthly: null, durationMs: null,
  };

  // 结论:新格式 **结论:<档>。** <为什么>;旧 = headline「 — 」后拆句(2026-12-02+
  // 旧格式的 **结论: 行是旧推导句,同样走拆句,页面口径一致)
  if (doc.kind === "new" && conclLine) {
    const m = /^\*\*结论:(.+?)\*\*\s*(.*)$/.exec(conclLine);
    if (m) {
      const first = m[1].split("。")[0];
      doc.tier = first === "不用管" || first === "看一眼" || first === "要你裁" || first === "失败" ? first : null;
      // 失败档 why 人话化(S-1 修批:已落盘旧措辞报告的前端补人话层)
      doc.conclusion = m[2].trim() ? humanizeFailureConclusion(m[2].trim()) : null;
    }
  } else if (headline) {
    const i = headline.indexOf(" — ");
    const body = i >= 0 ? headline.slice(i + 3) : null;
    doc.conclusion = body ? humanConclusion(body) : null;
  }

  const gatesSec = sec("门");
  doc.gates = parseGates(gatesSec);

  if (doc.kind === "new") {
    const rawIdx = text.indexOf("## 原始记录");
    doc.rawText = rawIdx >= 0 ? text.slice(rawIdx) : null;
    // 正文人话段 = 原始记录之前的段,排除 门(单独渲染)与 成本(#961 修批第 7 条:
    // 页面头部元数据行已含耗时/用量/金额,不再单列成本段;报告文件里照旧写全)
    doc.sections = sections.filter((s) => s.heading !== "门" && s.heading !== "原始记录" && s.heading !== "成本");
    // 元数据 = 原始记录里的概览表(用量/月度准入精确值)+ 成本行(人话耗时)
    const rawSecs = doc.rawText ? splitSections(doc.rawText.replace(/^[^\n]*/, "")) : [];
    const meta = parseMeta(rawSecs.find((s) => s.heading === "概览"), []);
    const u = USAGE_RE.exec(meta.get("用量") ?? "");
    if (u) doc.usage = { input: u[1], output: u[2], total: u[3], cost: u[4] ?? "" };
    const adm = meta.get("月度准入") ?? "";
    const spend = /已花 ¥([\d.]+)/.exec(adm);
    const cap = /(?:上限|帽) ¥([\d.]+)/.exec(adm); // #961 第 6 条:新格式「上限」,旧格式「帽」双认
    const month = /(\d{4}-\d{2})/.exec(adm);
    if (spend) doc.monthly = { month: month?.[1] ?? "", spend: spend[1], cap: cap?.[1] ?? "" };
    const cost = sections.find((s) => s.heading === "成本");
    if (cost) {
      // 人话耗时(#961 修批第 6 条:1 分 01 秒/42 秒/1 小时 03 分;旧形 1m01s 双认)
      const dur = /耗时 (\d+ 小时 \d{1,2} 分|\d{1,3} 分 \d{2} 秒|\d+ 秒|\d+m\d\ds|[\d.]+s)/.exec(cost.lines.join(" "));
      if (dur) doc.durationMs = parseHumanDur(dur[1]);
    }
  } else if (doc.kind === "legacy") {
    doc.steps = parseSteps(sec("相位"));
    const readSec = sec("分型读数");
    doc.readings = readSec ? bullets(readSec.lines) : [];
    // 信封围栏 JSON(逐字保留)
    const envSec = sec("信封");
    if (envSec) {
      const start = envSec.lines.indexOf("```json");
      const end = envSec.lines.indexOf("```", start + 1);
      if (start >= 0 && end > start) doc.envelopeJson = envSec.lines.slice(start + 1, end).join("\n");
    }
    const meta = parseMeta(sec("概览"), text.slice(0, text.indexOf("\n## ")).split("\n"));
    const u = USAGE_RE.exec(meta.get("用量") ?? "");
    if (u) doc.usage = { input: u[1], output: u[2], total: u[3], cost: u[4] ?? "" };
    const adm = meta.get("月度准入") ?? "";
    const spend = /已花 ¥([\d.]+)/.exec(adm);
    const cap = /(?:上限|帽) ¥([\d.]+)/.exec(adm); // #961 第 6 条:新格式「上限」,旧格式「帽」双认
    const month = /(\d{4}-\d{2})/.exec(adm);
    if (spend) doc.monthly = { month: month?.[1] ?? "", spend: spend[1], cap: cap?.[1] ?? "" };
    // 档位推导原料(P1-3 修批):与后端 _tier_hint 同口径——正文第一个
    // `**结论:` 行原文优先,缺则分型读数按 TIER_MATERIAL_RE 过滤分号拼接;
    // 详情结论句改走 legacyStatus(list 行同一句),推不出保持拆句现值(宁少算)
    const conclRaw = conclLine != null ? (/^\*\*结论:(.+?)\*\*/.exec(conclLine)?.[1] ?? "").trim() : "";
    doc.tierHint = conclRaw || doc.readings.filter((r) => TIER_MATERIAL_RE.test(r)).join(";") || null;
    doc.conclusion = legacyStatus(doc.headline, doc.tierHint).note ?? doc.conclusion;
  }

  // 旧格式:耗时 = 相位用时之和;新格式已在成本行取过,不能被 steps(恒空)覆盖
  if (doc.kind !== "new") {
    const durSum = doc.steps.reduce((a, s) => a + (s.durMs ?? 0), 0);
    doc.durationMs = doc.steps.some((s) => s.durMs != null) ? durSum : null;
  }
  return doc;
}

// 列表行主列「结论一句」:headline 去掉标题前缀(「健康轮 12-05 19:00 — 」/「运营轮报告 …」)
export function headlineConclusion(p: Pick<OpsPackageInfo, "headline">): string | null {
  const h = p.headline;
  if (!h) return null;
  const i = h.indexOf(" — ");
  if (i >= 0) {
    const body = h.slice(i + 3);
    // 新格式:档位词在标题里(「不用管。这轮…」)→ 显示 why(失败档 why 人话化,
    // S-1 修批:已落盘旧措辞报告的前端补人话层);旧句走拆句
    const tiered = /^(不用管|看一眼|要你裁|失败)。(.+)$/.exec(body);
    return tiered ? humanizeFailureConclusion(tiered[2]) : humanConclusion(body);
  }
  if (h.startsWith("运营轮报告")) return null; // 中期格式无结论(不编)
  return humanConclusion(h);
}
