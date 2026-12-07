import { useI18n, type TFn } from "../i18n";
import type { OpsLedgerRecord, OpsRoundSummary } from "../api";
import { fmtDur } from "./opsTable";
import { cnyHuman } from "./opsReport";
import { usageRaw, fmtHHMM, LEDGER_TABLE_COLS, ROUND_KINDS, type LedgerDisplayRow } from "./opsLedgerView";

// OpsLedgerTable.tsx — 历史执行大表共用行组件(档案页第 2 步·历史执行 T4,
// 裁决 7:历史执行与过去轮次两页同一套列与行组件,不再各写一套)。
// 六列(设计 §2.5,所有者点的顺序):时间 / 类型 / 结果 / 耗时 / 成本 / 报告。
// 规范对照(UI guidelines):G-03 色走语义令牌(修批 S-14:新代码不再裸 zinc)、
// G-04 证据不灭失(title 留原文)、G-05 计数属列表面(调用方)、G-06 空态必写
// (调用方)、G-10 时间列 title 原文戳、G-11 12px 地板(text-xs)、G-12 加载
// 占位(耗时列骨架 + 调用方 5 行占位,S-8)、D-05 禁裸抛 code(ops.note.code.*
// 人话 + title 原文)、D-13 表行内画焦点(滚动容器内;行外钮走标准环,
// 修批 S-13)、D-14 状态带文字(状态点 + 词)、D-16 行内钮 ≥24px(min-h-6)。

// 数字列(耗时/成本)右对齐不折行(沿用 opsTable.tdNumClass 规矩,#844);
// 时间列不折行(tdTimeClass 同律)。
const NUMERIC_COLS = new Set(["duration", "cost"]);
const thCls = (k: string) =>
  `px-3 py-1.5 font-medium whitespace-nowrap${NUMERIC_COLS.has(k) ? " text-right" : ""}`;
const tdNum = "px-3 py-1.5 text-right whitespace-nowrap";
const tdTime = "px-3 py-1.5 whitespace-nowrap";

// 表行可点开细节的共用行为(D-13:overflow-auto 滚动容器内表行用内画轮廓,
// 外画环会被容器裁掉——同 #817 评审 S-8 的表行写法;行高 ≥28px 由 py-1.5 +
// min-h-6 钮保,同既有表行口径)。修批 S-15:可点行补 hover 反馈(语义令牌)。
const rowFocus =
  "cursor-pointer transition-colors hover:bg-muted/40 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring";

// 已知轮型 chip 词(设计 §1 第 3 条:轮型不能当固定名单,认识的给人话,
// 其余原样显示;add = 加源轮,写口 ops/agent-v2/tasks/add-round.mjs)。
const TYPE_KEYS: Record<string, string> = {
  health: "ops.ledger.typeHealth",
  discover: "ops.ledger.typeDiscover",
  add: "ops.ledger.typeAdd",
};

// 折叠句轮型词(修批 S-3:折叠句用「健康轮 / 发现轮」全称,不用 chip 词)。
const FOLD_TYPE_KEYS: Record<string, string> = {
  health: "ops.ledger.foldType.health",
  discover: "ops.ledger.foldType.discover",
  add: "ops.ledger.foldType.add",
};

// 状态点配色三义(规范「一个 accent」:emerald=正常 / amber=降级·断路器·取消 /
// destructive=失败;未识别 = 灰)。全部带文字(D-14)。
const DOT_OK = "bg-emerald-500";
const DOT_WARN = "bg-amber-400";
const DOT_FAIL = "bg-destructive";
const DOT_MUTED = "bg-muted-foreground";

// 真轮次行(P1-5:断路器行带的 round_id/start_hhmm 是关联轮的,不按轮次行
// 出数据——耗时/细节/汇总拉取/报告列都按本表把关,宁少算不串)。
const isRoundRow = (rec: OpsLedgerRecord) => (ROUND_KINDS as readonly string[]).includes(rec.kind);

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

// 内存峰值行 MB 换算原料(P2-2):bytes 在备注原文 memory_peak_bytes=<n> 里,
// 解析不出(宁少算)回 null。
function memPeakBytes(rec: OpsLedgerRecord): number | null {
  const m = /memory_peak_bytes=(\d+)/.exec(rec.note_raw);
  return m ? Number(m[1]) : null;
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

// 时间列:有开始时刻(start_hhmm,轮次 ID 里的 HHMM)=「12-05 19:00」(P1-1
// fmtHHMM 加冒号);断路器行只留日期(修批 P1-5 主会话裁:它不是轮次,它带的
// 时刻是关联轮的);其余无时刻(启动失败/内存行)也只显「12-05」。
// title = 台账原始日期 + 轮次 ID(G-04/G-10;历史表里「哪天几点」比
// 「3 天前」有用,不再相对时间)。
function TimeCell({ rec, sr }: { rec: OpsLedgerRecord; sr?: string }) {
  const stamp = !isRoundRow(rec)
    ? rec.date.slice(5)
    : rec.start_hhmm ? `${rec.date.slice(5)} ${fmtHHMM(rec.start_hhmm)}` : rec.date.slice(5);
  return (
    <td className={tdTime} title={rec.round_id ? `${rec.date} · ${rec.round_id}` : rec.date}>
      {sr && <span className="sr-only">{sr}</span>}
      {stamp}
    </td>
  );
}

// 类型列:已知轮型 chip,其余(断路器/内存/早期/系统留痕/未识别)用各自名词。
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

// 结果列:状态点 + 状态词(始终带文字,D-14),title = 备注原文(G-04;早期
// 直跑行 title = 整行原文——它的用量证据住在原文里)。
// 成功 emerald「完成」;失败 destructive「失败:<错误码人话>」,无码(如 spawn
// 拒跑,修批 P2-2)显「失败」;取消 amber「已取消」;断路器 amber
// 「断开/再次断开/已恢复:<通道人话>[,连续失败 N 次]」;内存峰值 =「峰值 X MB」
// (修批 P2-2)/ 等于轮始基线「未破纪录」(emerald,好消息);早期直跑 emerald「完成」
// (修批主会话裁);系统留痕「—」带 title;未识别灰点(修批 P2-2:兜底词收窄,
// 「未知」→「未识别」);格式损坏行加「格式损坏」小标签(结果照判出的显示)。
function ResultCell({ rec }: { rec: OpsLedgerRecord }) {
  const { t } = useI18n();
  let dot = DOT_MUTED;
  let text = t("ops.ledger.statusUnknown");
  if (rec.kind === "round_ok" || rec.kind === "legacy_direct") {
    dot = DOT_OK; text = t("ops.ledger.statusOk");
  } else if (rec.kind === "round_failed" || rec.kind === "spawn_failed") {
    dot = DOT_FAIL;
    const human = codeHuman(t, rec.error_code);
    text = human ? t("ops.ledger.failedWith", { reason: human }) : t("ops.ledger.statusFailed");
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
    // 修批 S-3:冒号后补空格(en 断路器句原「Opened:web read」挤在一起)
    text = `${word}: ${channel}${consec}`;
  } else if (rec.kind === "memory_peak") {
    const bytes = memPeakBytes(rec);
    if (bytes != null) {
      const mb = Math.round(bytes / (1024 * 1024));
      if (rec.event === "memory_peak_unchanged") {
        dot = DOT_OK; text = t("ops.ledger.memPeakSame");
      } else {
        dot = DOT_MUTED; text = t("ops.ledger.memPeak", { mb });
      }
    }
  } else if (rec.kind === "system_note") {
    dot = DOT_MUTED; text = "—";
  }
  const title = rec.kind === "legacy_direct" ? rec.raw : rec.note_raw;
  return (
    <td className="px-3 py-1.5" title={title || undefined}>
      <span className="flex items-center">
        <StatusDot cls={dot} />
        <span className={rec.kind === "round_failed" || rec.kind === "spawn_failed" ? "text-red-400" : undefined}>{text}</span>
        {rec.malformed && (
          <span className="ml-1.5 rounded border border-border px-1 py-0.5 text-xs text-muted-foreground">
            {t("ops.ledger.malformedTag")}
          </span>
        )}
      </span>
    </td>
  );
}

// 耗时列(裁决 1:各步用时之和,与报告同一套数字/格式;P1-5:断路器行不按
// 轮次出数,「—」+ title 指回关联轮):汇总接口回来前显骨架条(G-12:不把
// 「还没到」显示成「没有」);无轮次 ID 或无记录 → — 带 title;读失败 → —
// 带「重试」title(修批 P2-3,不把失败说成肯定句);有墙钟 → title 墙钟原文
// (含启动),修批 S-7:显示值精确 ms 也进 title。
function DurationCell({ rec, summary, loaded, summError }: {
  rec: OpsLedgerRecord;
  summary?: OpsRoundSummary;
  loaded: boolean;
  summError: boolean;
}) {
  const { t } = useI18n();
  if (!isRoundRow(rec)) {
    const title = rec.round_id ? t("ops.ledger.breakerRoundTitle", { id: rec.round_id }) : undefined;
    return <td className={tdNum}><span title={title}>—</span></td>;
  }
  if (!rec.round_id) return <td className={tdNum}><span title={t("ops.ledger.noDurationTitle")}>—</span></td>;
  if (!loaded) {
    return <td className={tdNum}><span aria-hidden className="inline-block h-3 w-12 animate-pulse rounded bg-muted" /></td>;
  }
  if (summError) {
    return <td className={tdNum}><span title={t("ops.ledger.summErrorTitle")}>—</span></td>;
  }
  const steps = summary?.steps_s;
  if (steps == null) {
    return <td className={tdNum}><span title={t("ops.ledger.noDurationTitle")}>—</span></td>;
  }
  const words = { s: t("ops.report.durSec"), m: t("ops.report.durMin"), h: t("ops.report.durHour") };
  const ms = Math.round(steps * 1000);
  const wall = summary?.has_budget && summary.wall_s != null
    ? t("ops.ledger.wallTitle", { s: summary.wall_s })
    : null;
  return <td className={tdNum} title={wall ? `${ms} ms · ${wall}` : `${ms} ms`}>{fmtDur(steps * 1000, words)}</td>;
}

// 成本列(P1-4):人话值 ¥ + 4 位小数(与报告页同一套 cnyHuman,#961 评审
// P2-5 先例),精确值进 title(拼上用量串原文,G-04);无用量 = —。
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
    <td className={tdNum} title={`¥${cost} · ${usageRaw(rec.usage!)}`}>¥{cnyHuman(cost, 4)}</td>
  );
}

// 报告列:按轮次 ID 挂链接(exact =「查看报告」深链,title 写清关联方式与
// 包名——新名逐字/-rN 回放 =「按轮次 ID 精确匹配」,旧名三段重排 =「旧文件名…」,
// 修批 P2-4:重跑包并排时同名按钮分得清;possible = 早期行同日同型「可能的
// 报告」;挂不上 = — 带 title;断路器行 =「—」无 title——修批 P1-5 主会话裁:
// 轮次自己的行已有那份证据,这里不串)。钮 min-h-6(D-16 ≥24px);在滚动容器
// 内,焦点走内画轮廓(D-13,修批 S-13)。
function ReportCell({ rec, exact, possible, onOpenReport }: {
  rec: OpsLedgerRecord;
  exact: string[];
  possible: string[];
  onOpenReport: (name: string) => void;
}) {
  const { t } = useI18n();
  if (!isRoundRow(rec) && exact.length === 0 && possible.length === 0) {
    return <td className="px-3 py-1.5 whitespace-nowrap">—</td>;
  }
  const btn = (name: string, label: string, title: string) => (
    <button
      key={name}
      type="button"
      onClick={() => onOpenReport(name)}
      title={title}
      className="mr-2 -my-1.5 min-h-6 whitespace-nowrap text-emerald-400 transition-colors hover:text-emerald-300 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
    >
      {label}
    </button>
  );
  // exact 两分支(P2-4):新名逐字/回放(-rN)= 精确匹配;否则 = 旧名三段重排。
  const exactTitle = (n: string) =>
    new RegExp(`^${rec.round_id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:-r\\d+)?\\.md$`).test(n)
      ? t("ops.ledger.linkExact", { pkg: n })
      : t("ops.ledger.linkOldName", { pkg: n });
  if (exact.length > 0) {
    return (
      <td className="px-3 py-1.5">
        {exact.map((n) => btn(n, t("ops.ledger.viewReport"), exactTitle(n)))}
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
      <span title={rec.round_id && isRoundRow(rec) ? t("ops.ledger.noReportTitle") : undefined}>—</span>
    </td>
  );
}

// 展开细节(设计 §2.5/§2.6,按行类给现成证据;不猜不编):
// 成功轮 = 轮次 ID/模型面/用量/墙钟·各步用时(逐步,P2-1)/当时本月花费·上限
// (monthly,P2-1)/模型调用 + 原始行;
// 失败轮 = 状态 / 错误码人话(含 faulted,P2-1)/停在哪一步 / 开始·更新时间
// (P2-1)/ 错误输出节选 + 「失败轮不生成报告」一句;启动失败 = 错误码长句 +
// stderr 尾;断路器 = 通道/码/连续/阈值(不串关联轮的汇总,P1-5);
// 内存峰值 = MB 换算 + 未破纪录一句(P2-2);其他记录 = 原始行。
// 目录不在写「没有留下轮次记录」独立句(S-17:不挂在「轮次 ID」标签下)。
function LedgerDetails({ rec, summary, loaded, summError }: {
  rec: OpsLedgerRecord;
  summary?: OpsRoundSummary;
  loaded: boolean;
  summError: boolean;
}) {
  const { t } = useI18n();
  const kv = (k: string, v: string) => (
    <div className="flex gap-2">
      <span className="shrink-0 text-muted-foreground">{k}</span>
      <span className="font-mono break-all text-foreground">{v}</span>
    </div>
  );
  const words = { s: t("ops.report.durSec"), m: t("ops.report.durMin"), h: t("ops.report.durHour") };
  const hintKey = rec.error_code ? `ops.note.codeHint.${rec.error_code}` : "";
  const hint = hintKey && t(hintKey) !== hintKey ? t(hintKey) : "";
  // 启动失败行备注里「; 」之后那段 = 当时 stderr 最后几行,原样显示不翻译。
  const errTail = rec.note_raw.includes("; ") ? rec.note_raw.split("; ").slice(1).join("; ") : "";
  const round = isRoundRow(rec);
  const showSummary = loaded && round && summary != null;

  return (
    <td colSpan={LEDGER_TABLE_COLS.length} className="border-t border-border bg-muted/40 px-3 py-2">
      <div className="grid gap-1 text-xs">
        {rec.round_id && round && kv(t("ops.ledger.dRoundId"), rec.round_id)}
        {rec.kind === "round_ok" && rec.model_label && kv(t("ops.ledger.dModel"), rec.model_label)}
        {rec.usage && kv(t("ops.ledger.dUsage"), usageRaw(rec.usage))}
        {showSummary && (summary.steps_s != null || summary.wall_s != null) && (
          <>
            {summary.steps_s != null && kv(t("ops.ledger.dSteps"), fmtDur(summary.steps_s * 1000, words))}
            {summary.steps?.map((st, i) => (
              <div key={`${i}:${st.name ?? ""}`} className="flex gap-2 pl-4">
                <span className="shrink-0 text-muted-foreground">{st.name ?? t("ops.ledger.dStepUnnamed")}</span>
                <span className="font-mono text-foreground">
                  {st.dur_ms != null ? fmtDur(st.dur_ms, words) : "—"}
                </span>
              </div>
            ))}
            {summary.has_budget && summary.wall_s != null && kv(t("ops.ledger.dWall"), `${summary.wall_s} s`)}
            {summary.has_budget && summary.model_calls != null && kv(t("ops.ledger.dCalls"), String(summary.model_calls))}
            {summary.has_budget && summary.monthly && (summary.monthly.spend != null || summary.monthly.cap != null) && (
              <div className="flex gap-2">
                <span className="shrink-0 text-muted-foreground">{t("ops.report.monthly")}</span>
                <span
                  className="font-mono text-foreground"
                  title={summary.monthly.spend != null ? `¥${summary.monthly.spend} / ¥${summary.monthly.cap ?? "—"}` : undefined}
                >
                  {t("ops.report.monthlyVals", {
                    spent: cnyHuman(summary.monthly.spend ?? 0, 3),
                    cap: summary.monthly.cap ?? "—",
                  })}
                </span>
              </div>
            )}
          </>
        )}
        {showSummary && summary.status != null && kv(t("ops.ledger.dStatus"), summary.status)}
        {showSummary && (summary.error_code || rec.error_code) && (
          kv(t("ops.ledger.dErrCode"), codeHuman(t, summary.error_code ?? rec.error_code) || summary.error_code || rec.error_code)
        )}
        {showSummary && summary.started_at != null && kv(t("ops.ledger.dStarted"), summary.started_at)}
        {showSummary && summary.updated_at != null && kv(t("ops.ledger.dUpdated"), summary.updated_at)}
        {loaded && round && rec.round_id && summary == null && !summError && (
          <p className="text-muted-foreground">{t("ops.ledger.dNoDirRecord")}</p>
        )}
        {showSummary && rec.kind === "round_failed" && summary?.stage && kv(t("ops.ledger.dStage"), summary.stage)}
        {rec.kind === "memory_peak" && (() => {
          const bytes = memPeakBytes(rec);
          if (bytes == null) return null;
          return (
            <>
              {kv(t("ops.ledger.kindMemoryPeak"), `${Math.round(bytes / (1024 * 1024))} MB (${bytes} B)`)}
              {rec.event === "memory_peak_unchanged" && (
                <p className="text-muted-foreground">{t("ops.ledger.memPeakSame")}</p>
              )}
            </>
          );
        })()}
        {hint && <p className="text-foreground">{hint}</p>}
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
// P1-6:事件来源判断——焦点在行内钮(查看报告)上按 Enter/点击,事件冒泡到行
// 不得把详情开合抢走(e.target !== e.currentTarget 放行);S-16 首格 sr-only
// 可及名「展开细节」。
export function LedgerRecordRow({ rec, open, onToggle, summary, loaded, summError, exact, possible, onOpenReport }: {
  rec: OpsLedgerRecord;
  open: boolean;
  onToggle: () => void;
  summary?: OpsRoundSummary;
  loaded: boolean;
  summError: boolean;
  exact: string[];
  possible: string[];
  onOpenReport: (name: string) => void;
}) {
  const { t } = useI18n();
  // P1-6:键盘事件只认行自身(target = 内钮/文本时,是钮的键盘行为,不抢开合);
  // 点击只认「非交互元素」——点行内「查看报告」钮不开合详情,点行其余任意
  // 位置(td 文字在内)都开合(e.target 落在 td 上,不能用 === currentTarget 判)。
  const fromKey = (e: { target: EventTarget | null; currentTarget: EventTarget | null }) =>
    e.target === e.currentTarget;
  const fromClick = (e: { target: EventTarget | null }) => {
    const el = e.target as HTMLElement | null;
    return el != null && el.closest("button, a, input, select, textarea") == null;
  };
  return (
    <>
      <tr
        tabIndex={0}
        aria-expanded={open}
        onClick={(e) => { if (fromClick(e)) onToggle(); }}
        onKeyDown={(e) => {
          if (!fromKey(e)) return;
          if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onToggle(); }
        }}
        className={rowFocus}
      >
        <TimeCell rec={rec} sr={t("ops.ledger.expandHint")} />
        <TypeCell rec={rec} />
        <ResultCell rec={rec} />
        <DurationCell rec={rec} summary={summary} loaded={loaded} summError={summError} />
        <CostCell rec={rec} />
        <ReportCell rec={rec} exact={exact} possible={possible} onOpenReport={onOpenReport} />
      </tr>
      {open && (
        <tr>
          <LedgerDetails rec={rec} summary={summary} loaded={loaded} summError={summError} />
        </tr>
      )}
    </>
  );
}

// 折叠行(裁决 2:「这天失败 N 次」,点开看明细,逐条带错误码人话;P1-3:
// 明细只留人话一句,原始行全文进 title 证据不灭失;S-2:「—」格 title 挂
// fold_groups[].codes 人话计数)。
export function LedgerFoldRow({ row, open, onToggle }: {
  row: Extract<LedgerDisplayRow, { kind: "fold" }>;
  open: boolean;
  onToggle: () => void;
}) {
  const { t } = useI18n();
  const typeKey = FOLD_TYPE_KEYS[row.fold.round_type];
  const typeLabel = typeKey && t(typeKey) !== typeKey ? t(typeKey) : row.fold.round_type;
  const codesTitle = Object.entries(row.fold.codes)
    .map(([c, n]) => `${codeHuman(t, c) || c} ×${n}`)
    .join("、");
  const dashTitle = codesTitle ? t("ops.ledger.foldCodesTitle", { codes: codesTitle }) : undefined;
  // P1-6:同 LedgerRecordRow——行内钮上的 keyDown/点击不开合,其余位置开合
  const fromKey = (e: { target: EventTarget | null; currentTarget: EventTarget | null }) =>
    e.target === e.currentTarget;
  const fromClick = (e: { target: EventTarget | null }) => {
    const el = e.target as HTMLElement | null;
    return el != null && el.closest("button, a, input, select, textarea") == null;
  };
  return (
    <>
      <tr
        tabIndex={0}
        aria-expanded={open}
        onClick={(e) => { if (fromClick(e)) onToggle(); }}
        onKeyDown={(e) => {
          if (!fromKey(e)) return;
          if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onToggle(); }
        }}
        className={rowFocus}
      >
        <td className={tdTime} title={row.fold.date}>
          <span className="sr-only">{t("ops.ledger.expandHint")}</span>
          {row.fold.date.slice(5)}
        </td>
        <td className="px-3 py-1.5">{typeLabel}</td>
        <td className="px-3 py-1.5" title={row.fold.date}>
          <span className="flex items-center">
            <StatusDot cls={DOT_FAIL} />
            <span className="text-red-400">{t("ops.ledger.foldLabel", { type: typeLabel, n: row.fold.count })}</span>
          </span>
        </td>
        <td className={tdNum}><span title={dashTitle}>—</span></td>
        <td className={tdNum}><span title={dashTitle}>—</span></td>
        <td className="px-3 py-1.5 whitespace-nowrap"><span title={dashTitle}>—</span></td>
      </tr>
      {open && (
        <tr>
          <td colSpan={LEDGER_TABLE_COLS.length} className="border-t border-border bg-muted/40 px-3 py-2">
            <div className="grid gap-1 text-xs">
              {row.members.map((m) => {
                const human = codeHuman(t, m.error_code);
                return (
                  <div key={m.line_no} className="flex gap-2">
                    <span className="shrink-0 text-red-400" title={m.raw}>{human || t("ops.ledger.statusUnknown")}</span>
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
