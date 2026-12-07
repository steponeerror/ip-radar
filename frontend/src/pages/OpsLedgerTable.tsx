import { useI18n, type TFn } from "../i18n";
import type { OpsLedgerRecord, OpsRoundSummary } from "../api";
import { fmtDur } from "./opsTable";
import { usageRaw, LEDGER_TABLE_COLS, type LedgerDisplayRow } from "./opsLedgerView";

// OpsLedgerTable.tsx — 历史执行大表共用行组件(档案页第 2 步·历史执行 T4,
// 裁决 7:历史执行与过去轮次两页同一套列与行组件,不再各写一套)。
// 六列(设计 §2.5,所有者点的顺序):时间 / 类型 / 结果 / 耗时 / 成本 / 报告。
// 规范对照(UI guidelines):G-03 色走语义令牌、G-04 证据不灭失(title 留原文)、
// G-05 计数属列表面(调用方)、G-06 空态必写(调用方)、G-10 时间列 title 原文戳、
// G-11 12px 地板(text-xs)、G-12 加载占位(耗时列骨架)、D-03 禁裸 hex、
// D-05 禁裸抛 code(ops.note.code.* 人话 + title 原文)、D-13 表行内画焦点
// (focus-visible:outline-2 -outline-offset-2 outline-ring,滚动容器内)、
// D-14 状态带文字(状态点 + 词)、D-16 行内钮 ≥24px(min-h-6)。

// 数字列(耗时/成本)右对齐不折行(沿用 opsTable.tdNumClass 规矩,#844);
// 时间列不折行(tdTimeClass 同律)。
const NUMERIC_COLS = new Set(["duration", "cost"]);
const thCls = (k: string) =>
  `px-3 py-1.5 font-medium whitespace-nowrap${NUMERIC_COLS.has(k) ? " text-right" : ""}`;
const tdNum = "px-3 py-1.5 text-right whitespace-nowrap";
const tdTime = "px-3 py-1.5 whitespace-nowrap";

// 表行可点开细节的共用行为(D-13:overflow-auto 滚动容器内表行用内画轮廓,
// 外画环会被容器裁掉——同 #817 评审 S-8 的表行写法;行高 ≥28px 由 py-1.5 + 
// min-h-6 钮保,同既有表行口径)。
const rowFocus =
  "cursor-pointer focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring";

// 已知轮型 chip 词(设计 §1 第 3 条:轮型不能当固定名单,认识的给人话,
// 其余原样显示;add = 加源轮,写口 ops/agent-v2/tasks/add-round.mjs)。
const TYPE_KEYS: Record<string, string> = {
  health: "ops.ledger.typeHealth",
  discover: "ops.ledger.typeDiscover",
  add: "ops.ledger.typeAdd",
};

// 状态点配色三义(规范「一个 accent」:emerald=正常 / amber=降级·断路器·取消 /
// destructive=失败;未识别 = 灰)。全部带文字(D-14)。
const DOT_OK = "bg-emerald-500";
const DOT_WARN = "bg-amber-400";
const DOT_FAIL = "bg-destructive";
const DOT_MUTED = "bg-muted-foreground";

function StatusDot({ cls }: { cls: string }) {
  return <span aria-hidden className={`mr-1.5 inline-block h-2 w-2 shrink-0 rounded-full ${cls}`} />;
}

// 错误码人话短句(ops.note.code.*,T3 词表;闭集外不猜回原码,D-05 的
// 「不可人话化回退可读 code 名」)。
function codeHuman(t: TFn, code: string): string {
  if (!code) return "";
  const key = `ops.note.code.${code}`;
  const human = t(key);
  return human === key ? code : human;
}

export function LedgerTableHead() {
  const { t } = useI18n();
  return (
    <thead className="sticky top-0 bg-card font-mono text-xs text-muted-foreground">
      <tr>
        {LEDGER_TABLE_COLS.map((k) => (
          <th key={k} scope="col" className={thCls(k)}>{t(`ops.col.${k}`)}</th>
        ))}
      </tr>
    </thead>
  );
}

// 时间列:有开始时刻(start_hhmm,轮次 ID 里的 HHMM)=「12-05 19:00」;
// 没有(启动失败/断路器/内存行)只显「12-05」。title = 台账原始日期 +
// 轮次 ID(G-04/G-10;历史表里「哪天几点」比「3 天前」有用,不再相对时间)。
function TimeCell({ rec }: { rec: OpsLedgerRecord }) {
  const stamp = rec.start_hhmm ? `${rec.date.slice(5)} ${rec.start_hhmm}` : rec.date.slice(5);
  return (
    <td className={tdTime} title={rec.round_id ? `${rec.date} · ${rec.round_id}` : rec.date}>
      {stamp}
    </td>
  );
}

// 类型列:已知轮型 chip,其余(断路器/内存/早期/系统/未识别)用各自名词。
function TypeCell({ rec }: { rec: OpsLedgerRecord }) {
  const { t } = useI18n();
  let label: string;
  if (rec.kind === "breaker") label = t("ops.ledger.typeBreaker");
  else if (rec.kind === "memory_peak") label = t("ops.ledger.kindMemoryPeak");
  else if (rec.kind === "legacy_direct") label = t("ops.ledger.kindLegacyDirect");
  else if (rec.kind === "system_note") label = t("ops.ledger.kindSystemNote");
  else if (rec.kind === "unknown") label = t("ops.ledger.kindUnknown");
  else label = TYPE_KEYS[rec.round_type] ? t(TYPE_KEYS[rec.round_type]) : rec.round_type || "—";
  return <td className="px-3 py-1.5">{label}</td>;
}

// 结果列:状态点 + 状态词(始终带文字,D-14),title = 备注原文(G-04)。
// 成功 emerald「完成」;失败 destructive「失败:<错误码人话>」;取消 amber
// 「已取消」;断路器 amber「断开/再次断开/已恢复:<通道人话>[,连续失败 N 次]」;
// 未识别灰点;格式损坏行加「格式损坏」小标签(结果照判出的显示)。
function ResultCell({ rec }: { rec: OpsLedgerRecord }) {
  const { t } = useI18n();
  let dot = DOT_MUTED;
  let text = t("ops.ledger.statusUnknown");
  if (rec.kind === "round_ok") {
    dot = DOT_OK; text = t("ops.ledger.statusOk");
  } else if (rec.kind === "round_failed" || rec.kind === "spawn_failed") {
    dot = DOT_FAIL;
    const human = codeHuman(t, rec.error_code);
    text = human ? t("ops.ledger.failedWith", { reason: human }) : t("ops.ledger.statusUnknown");
  } else if (rec.kind === "cancelled") {
    dot = DOT_WARN; text = t("ops.ledger.statusCancelled");
  } else if (rec.kind === "breaker") {
    dot = DOT_WARN;
    const ev = rec.event;
    const word = ev === "breaker_recovered"
      ? t("ops.ledger.breakerRecovered")
      : ev === "breaker_reopened" ? t("ops.ledger.breakerReopen") : t("ops.ledger.breakerOpen");
    const channelKey = `ops.note.channel.${rec.channel}`;
    const channel = t(channelKey) === channelKey ? rec.channel : t(channelKey);
    const consec = rec.consec != null && rec.consec > 0
      ? t("ops.ledger.breakerSuffix", { n: rec.consec })
      : "";
    text = `${word}:${channel}${consec}`;
  }
  return (
    <td className="px-3 py-1.5" title={rec.note_raw || undefined}>
      <span className="flex items-center">
        <StatusDot cls={dot} />
        <span className={rec.kind === "round_failed" || rec.kind === "spawn_failed" ? "text-red-400" : undefined}>{text}</span>
        {rec.malformed && (
          <span className="ml-1.5 rounded border border-zinc-700 px-1 py-0.5 text-xs text-muted-foreground">
            {t("ops.ledger.malformedTag")}
          </span>
        )}
      </span>
    </td>
  );
}

// 耗时列(裁决 1:各步用时之和,与报告同一套数字/格式):汇总接口回来前显
// 骨架条(G-12:不把「还没到」显示成「没有」);无轮次 ID 或无记录 → —
// 带 title;有墙钟 → title 墙钟原文(含启动)。
function DurationCell({ rec, summary, loaded }: { rec: OpsLedgerRecord; summary?: OpsRoundSummary; loaded: boolean }) {
  const { t } = useI18n();
  if (!rec.round_id) return <td className={tdNum}><span title={t("ops.ledger.noDurationTitle")}>—</span></td>;
  if (!loaded) {
    return <td className={tdNum}><span aria-hidden className="inline-block h-3 w-12 animate-pulse rounded bg-zinc-800" /></td>;
  }
  const steps = summary?.steps_s;
  if (steps == null) {
    return <td className={tdNum}><span title={t("ops.ledger.noDurationTitle")}>—</span></td>;
  }
  const words = { s: t("ops.report.durSec"), m: t("ops.report.durMin"), h: t("ops.report.durHour") };
  const wall = summary?.has_budget && summary.wall_s != null
    ? t("ops.ledger.wallTitle", { s: summary.wall_s })
    : `${steps}s`;
  return <td className={tdNum} title={wall}>{fmtDur(steps * 1000, words)}</td>;
}

// 成本列:台账 cost 段原样(8 位小数不加工,与报告一致);title = 用量串原文
// (G-04);无用量 = —。
function CostCell({ rec }: { rec: OpsLedgerRecord }) {
  const cost = rec.usage?.cost;
  if (!cost) {
    return (
      <td className={tdNum}>
        <span title={rec.usage ? usageRaw(rec.usage) : undefined}>—</span>
      </td>
    );
  }
  return (
    <td className={tdNum} title={rec.usage ? usageRaw(rec.usage) : undefined}>{cost}</td>
  );
}

// 报告列:按轮次 ID 挂链接(exact =「查看报告」深链;possible = 早期行同日
// 同型「可能的报告」;挂不上 = — 带 title)。钮 min-h-6(D-16 ≥24px)。
function ReportCell({ rec, exact, possible, onOpenReport }: {
  rec: OpsLedgerRecord;
  exact: string[];
  possible: string[];
  onOpenReport: (name: string) => void;
}) {
  const { t } = useI18n();
  const btn = (name: string, label: string, title: string) => (
    <button
      key={name}
      type="button"
      onClick={() => onOpenReport(name)}
      title={title}
      className="mr-2 -my-1.5 min-h-6 whitespace-nowrap text-emerald-400 transition-colors hover:text-emerald-300"
    >
      {label}
    </button>
  );
  if (exact.length > 0) {
    return (
      <td className="px-3 py-1.5">
        {exact.map((n) => btn(n, t("ops.ledger.viewReport"), t("ops.ledger.viewReport")))}
      </td>
    );
  }
  if (possible.length > 0) {
    return (
      <td className="px-3 py-1.5">
        {possible.map((n) => btn(n, t("ops.ledger.maybeReport"), t("ops.ledger.maybeReportTitle")))}
      </td>
    );
  }
  return (
    <td className="px-3 py-1.5 whitespace-nowrap">
      <span title={rec.round_id ? t("ops.ledger.noReportTitle") : undefined}>—</span>
    </td>
  );
}

// 展开细节(设计 §2.5/§2.6,按行类给现成证据;不猜不编):
// 成功轮 = 轮次 ID/模型面/用量/墙钟·各步用时/模型调用 + 原始行;
// 失败轮 = 错误码长句(codeHint)+ 停在哪一步 + 错误输出节选 + 「失败轮不生成
// 报告」一句;启动失败 = 错误码长句 + stderr 尾;断路器 = 通道/码/连续/阈值;
// 其他记录 = 原始行。目录不在写「没有留下轮次记录」(无证据 ≠ 清白)。
function LedgerDetails({ rec, summary, loaded }: { rec: OpsLedgerRecord; summary?: OpsRoundSummary; loaded: boolean }) {
  const { t } = useI18n();
  const kv = (k: string, v: string) => (
    <div className="flex gap-2">
      <span className="shrink-0 text-muted-foreground">{k}</span>
      <span className="font-mono break-all text-zinc-300">{v}</span>
    </div>
  );
  const words = { s: t("ops.report.durSec"), m: t("ops.report.durMin"), h: t("ops.report.durHour") };
  const hintKey = rec.error_code ? `ops.note.codeHint.${rec.error_code}` : "";
  const hint = hintKey && t(hintKey) !== hintKey ? t(hintKey) : "";
  // 启动失败行备注里「; 」之后那段 = 当时 stderr 最后几行,原样显示不翻译。
  const errTail = rec.note_raw.includes("; ") ? rec.note_raw.split("; ").slice(1).join("; ") : "";

  return (
    <td colSpan={LEDGER_TABLE_COLS.length} className="border-t border-border bg-zinc-900/40 px-3 py-2">
      <div className="grid gap-1 text-xs">
        {rec.round_id && kv(t("ops.ledger.dRoundId"), rec.round_id)}
        {rec.kind === "round_ok" && rec.model_label && kv(t("ops.ledger.dModel"), rec.model_label)}
        {rec.usage && kv(t("ops.ledger.dUsage"), usageRaw(rec.usage))}
        {loaded && summary && (summary.steps_s != null || summary.wall_s != null) && (
          <>
            {summary.steps_s != null && kv(t("ops.ledger.dSteps"), fmtDur(summary.steps_s * 1000, words))}
            {summary.has_budget && summary.wall_s != null && kv(t("ops.ledger.dWall"), `${summary.wall_s} s`)}
            {summary.has_budget && summary.model_calls != null && kv(t("ops.ledger.dCalls"), String(summary.model_calls))}
          </>
        )}
        {loaded && rec.round_id && summary == null && kv(t("ops.ledger.dRoundId"), t("ops.ledger.dNoDirRecord"))}
        {loaded && rec.kind === "round_failed" && summary?.stage && kv(t("ops.ledger.dStage"), summary.stage)}
        {hint && <p className="text-zinc-300">{hint}</p>}
        {errTail && kv(t("ops.ledger.dErrTail"), errTail)}
        {rec.kind === "breaker" && (
          <>
            {kv(t("ops.ledger.dChannel"), rec.channel)}
            {rec.breaker_code && kv(t("ops.ledger.dBreakerCode"), codeHuman(t, rec.breaker_code) || rec.breaker_code)}
            {rec.consec != null && kv(t("ops.ledger.dConsec"), String(rec.consec))}
            {rec.threshold != null && kv(t("ops.ledger.dThreshold"), String(rec.threshold))}
          </>
        )}
        {(rec.kind === "round_failed") && (
          <p className="text-muted-foreground">{t("ops.ledger.dNoReport")}</p>
        )}
        {kv(t("ops.ledger.dRaw"), rec.raw)}
      </div>
    </td>
  );
}

// 一轮一行(可点开,aria-expanded + Enter/空格;键盘可达,行内画焦点 D-13)。
export function LedgerRecordRow({ rec, open, onToggle, summary, loaded, exact, possible, onOpenReport }: {
  rec: OpsLedgerRecord;
  open: boolean;
  onToggle: () => void;
  summary?: OpsRoundSummary;
  loaded: boolean;
  exact: string[];
  possible: string[];
  onOpenReport: (name: string) => void;
}) {
  return (
    <>
      <tr
        tabIndex={0}
        aria-expanded={open}
        onClick={onToggle}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onToggle(); }
        }}
        className={rowFocus}
      >
        <TimeCell rec={rec} />
        <TypeCell rec={rec} />
        <ResultCell rec={rec} />
        <DurationCell rec={rec} summary={summary} loaded={loaded} />
        <CostCell rec={rec} />
        <ReportCell rec={rec} exact={exact} possible={possible} onOpenReport={onOpenReport} />
      </tr>
      {open && (
        <tr>
          <LedgerDetails rec={rec} summary={summary} loaded={loaded} />
        </tr>
      )}
    </>
  );
}

// 折叠行(裁决 2:「这天失败 N 次」,点开看明细,逐条带错误码人话)。
export function LedgerFoldRow({ row, open, onToggle }: {
  row: Extract<LedgerDisplayRow, { kind: "fold" }>;
  open: boolean;
  onToggle: () => void;
}) {
  const { t } = useI18n();
  const typeLabel = TYPE_KEYS[row.fold.round_type] ? t(TYPE_KEYS[row.fold.round_type]) : row.fold.round_type;
  return (
    <>
      <tr
        tabIndex={0}
        aria-expanded={open}
        onClick={onToggle}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onToggle(); }
        }}
        className={rowFocus}
      >
        <td className={tdTime} title={row.fold.date}>{row.fold.date.slice(5)}</td>
        <td className="px-3 py-1.5">{typeLabel}</td>
        <td className="px-3 py-1.5" title={row.fold.date}>
          <span className="flex items-center">
            <StatusDot cls={DOT_FAIL} />
            <span className="text-red-400">{t("ops.ledger.foldLabel", { type: typeLabel, n: row.fold.count })}</span>
          </span>
        </td>
        <td className={tdNum}>—</td>
        <td className={tdNum}>—</td>
        <td className="px-3 py-1.5">—</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={LEDGER_TABLE_COLS.length} className="border-t border-border bg-zinc-900/40 px-3 py-2">
            <div className="grid gap-1 text-xs">
              {row.members.map((m) => {
                const human = codeHuman(t, m.error_code);
                return (
                  <div key={m.line_no} className="flex gap-2">
                    <span className="shrink-0 text-red-400">{human || t("ops.ledger.statusUnknown")}</span>
                    <span className="font-mono break-all text-zinc-300">{m.raw}</span>
                  </div>
                );
              })}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
