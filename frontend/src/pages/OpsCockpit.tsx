import { useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";
import { useTasks } from "../tasks/useTasks";
import {
  startOpsRound, readOpsLedgerRecords, listOpsPackages,
  isUnauthorized,
  type OpsLedgerOverview, type OpsLedgerRecord, type OpsPackageInfo, type OpsRoundSummary, type OpsRoundType, type TaskState,
} from "../api";
import { opsErrorText, roundErrorText, humanizeRoundMessage } from "./opsErrorText";
import { relTime } from "./opsTable";
import { fetchSummaries, orphanPkgs, pkgsForRecord, fmtHHMM, ROUND_KINDS } from "./opsLedgerView";
import { LedgerTableHead, LedgerRecordRow } from "./OpsLedgerTable";
import { SectionHead } from "./OpsSectionHead";
import { useArrivalNow } from "./useArrivalNow";

// OpsCockpit.tsx — 驾驶舱(GLOSSARY 词条「驾驶舱」锚点;票 #142 起)。
// 票 #148 单卡化:状态 chip 内联节头 + 上一轮结果(人话化错误 + 可展开原始
// 信封,证据不灭失)+ 健康/发现触发动作,三者同卡;过往轮次表独立成节。
// 只观察不审(审阅动作面在「审阅」子 tab,ADR 0006)。数据源链:任务链内存态
// (tasks+logs)优先 → readOpsLedger 末行兜底;耗时无后端创建时间戳可读
// (任务面零改),自本页首见该轮起计——宁少算不伪造。

// 健康轮一键的输入(#558:input 传空串,引擎忽略;路由面已转可选)。

const RUNNING_BADGE = "text-emerald-400 border-emerald-500/20 bg-emerald-500/5";
const IDLE_BADGE = "text-zinc-400 border-zinc-700 bg-zinc-800/50";

// 已耗时走字:mm:ss(不足一小时)/ h:mm:ss
function fmtElapsed(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const p = (x: number) => String(x).padStart(2, "0");
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h > 0 ? `${h}:${p(m)}:${p(s % 60)}` : `${p(m)}:${p(s % 60)}`;
}

// 上一轮摘要(内存面):从终态任务 + 其 stderr 行取证据。
// ok 轮 = main 的 `round: <type> 完成 → <pkg>` + `usage: …` 行逐字;
// 缺行 = 内存面不完整 → 交台账兜底(不伪造读数)。failed/cancelled 恒可摘要
// (状态本身即证据;失败轮 usage 无单行汇总面,不在卡上估读——宁少算)。
type LastRoundSummary =
  | { kind: "ok"; round: string; pkg: string; usage: string; cost: string }
  | { kind: "failed"; code: string | null; message: string | null }
  | { kind: "cancelled" };

function buildFromMemory(task: TaskState, lines: string[]): LastRoundSummary | null {
  if (task.state === "running") return null;
  if (task.state === "failed") return { kind: "failed", code: task.error_code ?? null, message: task.error };
  if (task.state === "cancelled") return { kind: "cancelled" };
  const pkgLine = [...lines].reverse().find((l) => /^round: (health|discover) 完成 → /.test(l));
  const usageLine = [...lines].reverse().find((l) => /^usage: in=\d+ out=\d+ total=\d+ cost=/.test(l));
  if (!pkgLine || !usageLine) return null;
  const m = pkgLine.match(/^round: (health|discover) 完成 → (.+)$/);
  const u = usageLine.match(/^usage: (in=\d+ out=\d+) total=\d+ cost=([\d.]+)$/);
  if (!m || !u) return null;
  const pkgName = m[2].split("/").pop() ?? m[2];
  return { kind: "ok", round: m[1], pkg: pkgName, usage: u[1], cost: u[2] };
}

// 台账末条 → 兜底摘要(结构化接口末条;缺读数如实缺省)。P1-1:时刻加冒号
// 与大表同一套 fmtHHMM。
type LedgerSummary = { kind: "ledger"; date: string; round: string; model: string; usage: string; cost: string | null };
function ledgerCardRow(rec: OpsLedgerRecord): LedgerSummary {
  const u = rec.usage;
  return {
    kind: "ledger",
    date: rec.start_hhmm ? `${rec.date} ${fmtHHMM(rec.start_hhmm)}` : rec.date,
    round: rec.round_type,
    model: rec.model_label,
    usage: u ? `in=${u.in ?? "—"} out=${u.out ?? "—"}` : "—",
    cost: u?.cost ?? null,
  };
}

// 统一件表格类已收编 opsTable.ts(#149:两表同一处施加,防右对齐漂移)

export function OpsCockpit({ onGoRulings, onUnauthorized }: {
  onGoRulings: () => void;
  onUnauthorized: () => void;
}) {
  const { t } = useI18n();
  const { tasks, logs } = useTasks();
  const opsTask = tasks.find((tk) => tk.source === "ops");
  const running = opsTask?.state === "running";
  const logLines = opsTask ? logs[opsTask.id] ?? [] : [];
  const logLen = logLines.length;

  // 上一轮摘要快照:终态 ops 任务在下一轮起跑时会被任务存储清扫(start_ops_round
  // 镜像清扫),先把内存面证据定格进 state——「上一轮」跨轮存活。render-time
  // adjust(React 官方「外部输入变化调 state」模式,同 ResultTable prevResults,
  // 替代 reset effect);键含 logLen → 终态后日志尾行落齐会重建一次。
  const terminal = opsTask && opsTask.state !== "running" ? opsTask : null;
  const terminalKey = terminal ? `${terminal.id}:${terminal.state}:${logLen}` : null;
  const [snapKey, setSnapKey] = useState<string | null>(null);
  const [summary, setSummary] = useState<LastRoundSummary | null>(null);
  if (terminal && terminalKey !== snapKey) {
    setSnapKey(terminalKey);
    const s = buildFromMemory(terminal, logLines);
    if (s) setSummary(s); // 空读数(日志缺行)不覆盖既有快照,交台账兜底
  }

  // 台账兜底(冷加载/跨页刷新无内存面):fetch-once(ref 闸);setState 全在异步回调
  const [ledgerLast, setLedgerLast] = useState<LedgerSummary | null>(null);
  const [ledgerDone, setLedgerDone] = useState(false);
  const ledgerFiredRef = useRef(false);
  const hasSummary = summary != null;
  useEffect(() => {
    if (hasSummary || ledgerFiredRef.current) return;
    ledgerFiredRef.current = true;
    readOpsLedgerRecords()
      .then((ov) => {
        // 修批 S-9:兜底「上一轮」= 最新一条真轮次(ROUND_KINDS,不论成败;
        // 排除断路器 / 内存峰值 / 留痕——末条是它们时不把非轮次当上一轮)
        const rounds = ov.records.filter((r) => (ROUND_KINDS as readonly string[]).includes(r.kind));
        if (rounds.length > 0) setLedgerLast(ledgerCardRow(rounds[rounds.length - 1]));
      })
      .catch((e) => { if (isUnauthorized(e)) onUnauthorized(); })
      .finally(() => setLedgerDone(true));
  }, [hasSummary, onUnauthorized]);

  // 可折叠全量日志(声明前置:下方 running 翻转 adjust 引用 setExpanded)
  const [expanded, setExpanded] = useState(false);

  // 已耗时:任务面无创建时间戳(桥零改),自本页首见 running 起计(ref 写读均限
  // effect/回调,Date.now 不入 render);每秒走字。running 翻转时归零显 00:00
  // (纯 state 的 render-time adjust),真值由首个 tick 接管。上升沿顺带收起
  // 展开态:新一轮 = 全新日志面,展开不跨轮携带(2026-10-26 修)。
  const startedRef = useRef<number | null>(null);
  const [elapsedMs, setElapsedMs] = useState(0);
  const [prevRunning, setPrevRunning] = useState<boolean | null>(null);
  if (prevRunning !== running) {
    setPrevRunning(running);
    setElapsedMs(0);
    if (running) setExpanded(false);
  }
  useEffect(() => {
    if (!running) { startedRef.current = null; return; }
    startedRef.current = startedRef.current ?? Date.now();
    const iv = setInterval(() => {
      const s = startedRef.current;
      if (s != null) setElapsedMs(Date.now() - s);
    }, 1000);
    return () => clearInterval(iv);
  }, [running]);

  // 可折叠全量日志:展开时自动滚底(新行落底即视)
  const logRef = useRef<HTMLPreElement>(null);
  useEffect(() => {
    const el = logRef.current;
    if (el && expanded) el.scrollTop = el.scrollHeight;
  }, [logLen, expanded]);

  // 触发面(票 #148 入卡;原独立「轮次」节撤除):健康/发现是主操作非次级,
  // 不入节头——节头只挂描边次级动作(硬规④)。
  // #558 切桥:发现轮自由文本框下线——新引擎(run-discover)提示词自含基准面,
  // 不收输入文本;后端 input 转可选并忽略,前端发空串占位(#558 返工记一笔 19:
  // 不再冒充真实输入)。后端库锁冲突 → 信封 code=db_locked,经 roundErrorText 落
  // ops.round.err.db_locked 文案。
  const [triggerError, setTriggerError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const start = (type: OpsRoundType) => {
    if (busy) return;
    setTriggerError(null);
    setBusy(true);
    startOpsRound(type, "") // 占位:引擎忽略 input(见上注);不再冒充真实输入 "health"(#558 返工记一笔 19)
      .catch((e) => {
        if (isUnauthorized(e)) { onUnauthorized(); return; }
        setTriggerError(opsErrorText(t, e, t("ops.round.triggerFailed")));
      })
      .finally(() => setBusy(false));
  };

  const lastLine = logLen > 0 ? logLines[logLen - 1] : null;
  const last = summary ?? ledgerLast;

  // 失败主行人话化:信封可判 → 人话短语;不可判 → 可读 code 名(不带原始
  // message 尾巴——细节在下方可展开原始信封,不灭失)
  const failedPrimary = (f: Extract<LastRoundSummary, { kind: "failed" }>) => {
    const h = humanizeRoundMessage(f.message);
    return h ? t(h.key, h.vars) : roundErrorText(t, f.code, null);
  };

  // 状态 chip:内联节头左簇(进行中/空闲),不占动作位
  const chip = (
    <span className={`rounded border px-2 py-0.5 font-mono text-xs ${running ? RUNNING_BADGE : IDLE_BADGE}`}>
      {running ? t("ops.round.state.running") : t("ops.cockpit.idle")}
    </span>
  );

  return (
    <section aria-label={t("ops.cockpit.title")}>
      <SectionHead title={t("ops.cockpit.title")} lead={chip} />
      <div className="mt-3 rounded-md border border-zinc-800 bg-zinc-900/60 p-3">
        {running && (
          <div>
            <div className="flex flex-wrap items-center gap-3">
              <span className="font-mono text-xs text-zinc-400">
                {t("ops.cockpit.elapsed")}{" "}
                <span>{fmtElapsed(elapsedMs)}</span>
                <span className="ml-2 text-muted-foreground">{t("ops.cockpit.observedStart")}</span>
              </span>
            </div>
            <div className="mt-2">
              <p className="text-xs text-muted-foreground">{t("ops.cockpit.lastActivity")}</p>
              {!expanded && (
                <pre className="mt-1 overflow-hidden rounded border border-zinc-800 bg-zinc-950 px-2 py-1 font-mono text-xs leading-relaxed text-zinc-400 whitespace-nowrap text-ellipsis">
                  {lastLine ?? t("ops.cockpit.noActivity")}
                </pre>
              )}
              {logLen > 0 && (
                <button
                  type="button"
                  onClick={() => setExpanded((v) => !v)}
                  className="mt-1 rounded-md border border-zinc-700 px-3 py-1 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
                >
                  {expanded ? t("ops.cockpit.logHide") : t("ops.cockpit.logShow")}
                  {/* 行数入钮(2026-10-26 修):展开/收起在仅一行时视觉无差,
                      计数 = 「还有多少行」的显性可供性 */}
                  <span className="ml-1.5 font-mono text-muted-foreground">{logLen}</span>
                </button>
              )}
              {expanded && (
                <pre
                  ref={logRef}
                  className="mt-1 max-h-64 overflow-auto rounded border border-zinc-800 bg-zinc-950 p-2 font-mono text-xs leading-relaxed text-zinc-400"
                >
                  {logLines.map((l, i) => (<div key={i}>{l}</div>))}
                </pre>
              )}
            </div>
          </div>
        )}
        {/* 上一轮结果:内存态优先,台账末行兜底;空闲不留白(缺证据显空态,无证据≠清白) */}
        <div className={running ? "mt-3" : ""}>
          {last ? (
            <div>
              <p className="text-xs text-muted-foreground">
                {t("ops.cockpit.lastRound")}
                {summary == null && <span className="ml-1 text-muted-foreground">({t("ops.cockpit.lastRound.ledger")})</span>}
              </p>
              {last.kind === "failed" ? (
                <>
                  <p role="alert" className="mt-1 text-xs text-red-400">{failedPrimary(last)}</p>
                  {last.message && (
                    <details className="mt-1">
                      <summary className="cursor-pointer text-xs text-muted-foreground transition-colors hover:text-zinc-300">
                        {t("ops.cockpit.rawEnvelope")}
                      </summary>
                      <pre className="mt-1 overflow-auto rounded border border-zinc-800 bg-zinc-950 p-2 font-mono text-xs leading-relaxed whitespace-pre-wrap text-zinc-400">
                        {last.message}
                      </pre>
                    </details>
                  )}
                </>
              ) : last.kind === "cancelled" ? (
                <p className="mt-1 text-xs text-zinc-400">{t("ops.round.state.cancelled")}</p>
              ) : last.kind === "ok" ? (
                <p className="mt-1 text-xs text-zinc-300">
                  <span className="mr-2 rounded border border-emerald-500/20 bg-emerald-500/5 px-1.5 py-0.5 font-mono text-xs text-emerald-400">
                    {t("ops.cockpit.lastRound.ok")}
                  </span>
                  {last.round} · <span className="font-mono">{last.pkg}</span>
                  <span className="ml-2 font-mono text-muted-foreground">{last.usage} · cost={last.cost}</span>
                </p>
              ) : (
                <p className="mt-1 text-xs text-zinc-300">
                  <span className="font-mono">{last.date}</span> · {last.round} · <span className="font-mono">{last.model}</span>
                  <span className="ml-2 font-mono text-muted-foreground">{last.usage} · cost={last.cost ?? "—"}</span>
                </p>
              )}
              <button
                type="button"
                onClick={onGoRulings}
                className="mt-2 rounded-md border border-zinc-700 px-3 py-1 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
              >
                {t("ops.cockpit.goRulings")}
              </button>
            </div>
          ) : (
            !running && ledgerDone && <p className="px-1 text-xs text-muted-foreground">{t("ops.cockpit.lastRound.none")}</p>
          )}
        </div>
        {/* 触发动作:健康(实心主 CTA)+ 发现输入 + 发现(描边)——主操作同排 */}
        <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-zinc-800/60 pt-3">
          <button
            type="button"
            disabled={busy}
            onClick={() => start("health")}
            className="rounded-md bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-emerald-600 disabled:opacity-40"
          >
            {t("ops.round.health")}
          </button>
          {/* #558 切桥:发现轮输入框下线(新引擎不收输入文本,提示词自含基准面) */}
          <button
            type="button"
            disabled={busy}
            onClick={() => start("discover")}
            className="rounded-md border border-emerald-600/50 px-4 py-1.5 text-xs text-emerald-400 transition-colors hover:border-emerald-500 disabled:opacity-40"
          >
            {t("ops.round.discover")}
          </button>
        </div>
        {triggerError && (
          <p role="alert" className="mt-2 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
            {triggerError}
          </p>
        )}
      </div>
    </section>
  );
}

// 过去轮次区(票 #142;裁决 7 重写):换结构化接口(readOpsLedgerRecords)+
// 与历史执行同一套行组件与六列(LedgerRecordRow / LedgerTableHead),不再
// 各写一套;缺省最近 10 行真轮次(round_ok/round_failed/cancelled,裁决 6
// 口径;启动失败无轮次 ID/时刻,不在此页),「再显示 20 行」保留。孤儿包
// 判定改用轮次 ID 精确关联(pkgsForRecord:新名逐字、旧名三段重排、早期同日
// 同型;对全量台账算——records + other_records,修批 P1-2:早期直跑行住在
// other_records,只扫 records 会把 7 个早期包误判孤儿;#742 教训),折叠行
// 保留,展开逐行全出。P2-4:轮次页传真 onReportChange,「查看报告」打开那一份。
const PAST_N = 10;
const PAST_STEP = 20;

export function OpsPastRounds({ onGoRulings, onReportChange, onUnauthorized }: {
  onGoRulings: () => void;
  /** 报告深链(修批 P2-4:行内「查看报告」真开那一份;null 语义同 OpsPage)。 */
  onReportChange?: (name: string | null) => void;
  onUnauthorized: () => void;
}) {
  const { t } = useI18n();
  const [ov, setOv] = useState<OpsLedgerOverview | null>(null);
  const [packages, setPackages] = useState<OpsPackageInfo[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  // 耗时列第二批数据(裁决 1;回来前骨架,回来后缺目录如实 —;读失败 P2-3 就地报)
  const [summaries, setSummaries] = useState<Record<string, OpsRoundSummary>>({});
  const [summLoaded, setSummLoaded] = useState(false);
  const [summError, setSummError] = useState(false);
  // 票 #742:可见行数与孤儿折叠态
  const [showN, setShowN] = useState(PAST_N);
  const [orphansOpen, setOrphansOpen] = useState(false);
  const [openKeys, setOpenKeys] = useState<Set<string>>(new Set());
  // 相对时间基准 = 数据抵达时刻(useArrivalNow,Date.now 不入 render)
  const [now, markArrived] = useArrivalNow();

  const failWith = (fallback: string) => (e: unknown) => {
    if (isUnauthorized(e)) { onUnauthorized(); return; }
    setError(opsErrorText(t, e, fallback));
  };

  useEffect(() => {
    readOpsLedgerRecords()
      .then((data) => {
        setOv(data);
        markArrived();
        // 耗时列批量补数(真轮次的全部 ID,分批 ≤100;后端 mtime 缓存稳态一次)
        const ids = [...new Set(
          data.records.filter((r) => (ROUND_KINDS as readonly string[]).includes(r.kind))
            .map((r) => r.round_id).filter(Boolean),
        )];
        if (ids.length > 0) {
          fetchSummaries(ids)
            .then(setSummaries)
            .catch(() => { setSummError(true); /* P2-3:就地报,不吞 */ })
            .finally(() => setSummLoaded(true));
        } else {
          setSummLoaded(true);
        }
      })
      .catch(failWith(t("ops.ledger.loadFailed")));
    listOpsPackages().then((v) => { setPackages(v); markArrived(); }).catch(() => { /* 包列缺不阻台账面 */ });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const roundRows = ov
    ? ov.records.filter((r) => (ROUND_KINDS as readonly string[]).includes(r.kind))
    : [];
  const dataRows = roundRows.slice(-showN).reverse(); // 末 N 行,新在前(#742:N 可增)
  const pkgNames = (packages ?? []).map((p) => p.name);
  // 孤儿包:台账全量都挂不上的包(失败先于记账等),不灭失——折一行置顶;
  // P1-2:关联面 = records + other_records(早期直跑行在 other_records)
  const orphans = ov ? orphanPkgs(pkgNames, [...ov.records, ...ov.other_records]) : [];
  // 节头计数(票 #147/#742):口径 = 可见行数——孤儿展开时孤儿计入行数,
  // 折叠时如实写「10 + 33 包」(不谎报不隐藏,G-05/D-04);空表显 (0)
  const pastCount = ov != null
    ? orphansOpen || orphans.length === 0
      ? dataRows.length + (orphansOpen ? orphans.length : 0)
      : t("ops.past.foldedCount", { shown: dataRows.length, orphans: orphans.length })
    : null;

  const toggle = (key: string) => setOpenKeys((prev) => {
    const next = new Set(prev);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  return (
    <section aria-label={t("ops.past.title")} className="mt-8">
      <SectionHead title={t("ops.past.title")} count={pastCount} />
      {error && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {error}
        </p>
      )}
      {ov != null && roundRows.length === 0 && !error && (
        <p className="mt-3 text-sm text-muted-foreground">{t("ops.past.empty")}</p>
      )}
      {(dataRows.length > 0 || orphans.length > 0) && (
        <div className="mt-3 overflow-auto rounded-md border border-border">
          <table className="w-full text-left text-xs">
            <LedgerTableHead />
            <tbody className="divide-y divide-border/60 font-mono text-zinc-400">
              {/* 票 #742:孤儿包折叠行(置顶;展开后逐行全出,证据不灭失) */}
              {orphans.length > 0 && !orphansOpen && (
                <tr>
                  <td colSpan={6} className="px-3 py-2">
                    <button
                      type="button"
                      aria-expanded={false}
                      onClick={() => setOrphansOpen(true)}
                      className="-my-1.5 min-h-6 text-emerald-400 transition-colors hover:text-emerald-300"
                    >
                      {t("ops.past.orphans", { n: orphans.length })}
                    </button>
                  </td>
                </tr>
              )}
              {orphansOpen && orphans.map((name) => {
                const p = (packages ?? []).find((x) => x.name === name);
                const rt = p ? relTime(p.modified, now) : null;
                return (
                  <tr key={name}>
                    <td className="px-3 py-1.5 whitespace-nowrap" title={rt?.title}>
                      {rt ? t(rt.key, rt.vars) : "—"}
                    </td>
                    <td className="px-3 py-1.5">—</td>
                    <td className="px-3 py-1.5">—</td>
                    <td className="px-3 py-1.5 text-right whitespace-nowrap">—</td>
                    <td className="px-3 py-1.5 text-right whitespace-nowrap">—</td>
                    <td className="px-3 py-1.5 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={onGoRulings}
                        className="-my-1.5 min-h-6 text-emerald-400 transition-colors hover:text-emerald-300"
                      >
                        {name}
                      </button>
                    </td>
                  </tr>
                );
              })}
              {dataRows.map((rec) => {
                const hits = pkgsForRecord(pkgNames, rec);
                return (
                  <LedgerRecordRow
                    key={rec.line_no}
                    rec={rec}
                    open={openKeys.has(`rec:${rec.line_no}`)}
                    onToggle={() => toggle(`rec:${rec.line_no}`)}
                    summary={summaries[rec.round_id]}
                    loaded={summLoaded}
                    summError={summError}
                    exact={hits.exact}
                    possible={hits.possible}
                    onOpenReport={(name) => {
                      // P2-4:真开那一份报告(深链),同时切到档案子 tab——报告详情
                      // 渲染在档案面,轮次页只改 report 参数不切页用户什么都看不见;
                      // 调用方没接 onReportChange 时退回旧跳转
                      if (onReportChange) { onReportChange(name); onGoRulings(); } else onGoRulings();
                    }}
                  />
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {/* P2-3:汇总读失败就地一行 */}
      {summError && (
        <p role="alert" className="mt-2 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {t("ops.ledger.summError")}
        </p>
      )}
      {/* 票 #742:真轮次行多于可见数 → 表末「再显示 20 行」 */}
      {roundRows.length > showN && (
        <div className="mt-2">
          <button
            type="button"
            onClick={() => setShowN((n) => n + PAST_STEP)}
            className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
          >
            {t("ops.past.more")}
          </button>
        </div>
      )}
    </section>
  );
}
