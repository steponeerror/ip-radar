import { useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";
import { useTasks } from "../tasks/useTasks";
import {
  startOpsRound, readOpsLedger, listOpsPackages,
  isUnauthorized,
  type OpsPackageInfo, type OpsRoundType, type TaskState,
} from "../api";
import { opsErrorText, roundErrorText, humanizeRoundMessage } from "./opsErrorText";
import { ledgerRows, splitUsage, pkgMatchesRow, roundTimeOf, type LedgerRow } from "./opsLedger";
import { LEDGER_CELL, LEDGER_COL_KEYS, PAST_EXTRA_COL_KEYS, relTime, noteText, thClass, tdNumClass, tdTimeClass, usageText } from "./opsTable";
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

// 台账末行 → 兜底摘要(宽形:cells 全行,缺读数如实缺省)
type LedgerSummary = { kind: "ledger"; cells: LedgerRow; usage: string; cost: string | null };
function ledgerCardRow(cells: LedgerRow): LedgerSummary {
  const { usage, cost } = splitUsage(cells[LEDGER_CELL.usage] ?? "");
  return { kind: "ledger", cells, usage, cost };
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
  const [ledgerLast, setLedgerLast] = useState<LedgerRow | null>(null);
  const [ledgerDone, setLedgerDone] = useState(false);
  const ledgerFiredRef = useRef(false);
  const hasSummary = summary != null;
  useEffect(() => {
    if (hasSummary || ledgerFiredRef.current) return;
    ledgerFiredRef.current = true;
    readOpsLedger()
      .then((text) => {
        const rows = ledgerRows(text);
        if (rows.length > 0) setLedgerLast(rows[rows.length - 1]);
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
  const last = summary ?? (ledgerLast ? ledgerCardRow(ledgerLast) : null);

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
                  <span className="font-mono">{last.cells[LEDGER_CELL.time]}</span> · {last.cells[LEDGER_CELL.round]} · <span className="font-mono">{last.cells[LEDGER_CELL.model]}</span>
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
            className="rounded-md bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 transition-transform hover:scale-[1.02] disabled:opacity-40"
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

// 过去轮次区(GLOSSARY「驾驶舱」词条内的过去轮次面;票 #142):
// 台账末 N 行(usage/cost 拆列)+ 包目录合并只读列表。零新后端存储——
// readOpsLedger + 既有包列表 API 两读合成。结果码宁德少算:仅最新行在内存
// 证据(终态任务+完成行包名)与行(日期+轮型)对上时标 ok;失败/旧行无证据
// 恒 —(台账行不载成败;无证据≠清白,不伪造)。无台账行的包(失败先于
// 记账等)不灭失:并入孤行,缺列显 —。
// 票 #148:表格统一件落地——ops.col.* 中文列名(+备注)、用量/成本右对齐、
// 时间相对 + title 完整戳、备注人话化(title 留原文)、「—」附宁少算 title。
// 视觉门 2026-10-21:低2 用量人话化(title 挂台账原始串,证据不灭失);
// 低3 表头/时间零折行(thClass whitespace-nowrap + tdTimeClass)。
// 票 #742:①表末「再显示 20 行」(showN 初始 PAST_N,每次 +20;整表渲染
// 43+ 行的「堆积」感来自孤儿包与旧行一次全量,fact-pack ①);②孤儿包折成
// 一行「N 个未记账的轮次包,点开看」(证据不灭失:折叠是呈现层,展开逐行
// 全出);③节头计数口径 = 可见行数——孤儿折叠时如实写「10 + 33 包」
// (SectionHead 计数容字符串;展开后孤儿计入行数,G-05 计数属列表面)。
const PAST_N = 10;
const PAST_STEP = 20;

export function OpsPastRounds({ onGoRulings, onUnauthorized }: {
  onGoRulings: () => void;
  onUnauthorized: () => void;
}) {
  const { t } = useI18n();
  const { tasks, logs } = useTasks();
  const opsTask = tasks.find((tk) => tk.source === "ops");
  const [text, setText] = useState<string | null>(null);
  const [packages, setPackages] = useState<OpsPackageInfo[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  // 票 #742:可见行数与孤儿折叠态
  const [showN, setShowN] = useState(PAST_N);
  const [orphansOpen, setOrphansOpen] = useState(false);
  // 相对时间基准 = 数据抵达时刻(useArrivalNow,Date.now 不入 render);行
  // 渲染晚于两回调置位,不闪初值
  const [now, markArrived] = useArrivalNow();

  const failWith = (fallback: string) => (e: unknown) => {
    if (isUnauthorized(e)) { onUnauthorized(); return; }
    setError(opsErrorText(t, e, fallback));
  };

  useEffect(() => {
    readOpsLedger().then((v) => { setText(v); markArrived(); }).catch(failWith(t("ops.ledger.loadFailed")));
    listOpsPackages().then((v) => { setPackages(v); markArrived(); }).catch(() => { /* 包列缺不阻台账面 */ });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const rows = text != null ? ledgerRows(text) : [];
  const dataRows = rows.length > 0 ? rows.slice(-showN).reverse() : []; // 末 N 行,新在前(#742:N 可增)
  const pkgs = packages ?? [];

  // 行↔包关联先算后渲染(纯函数):匹配包记录在集合,未匹配包(失败先于
  // 记账等)不灭失——入孤行置顶,缺列显 —。
  // 票 #742 读数修正(生产实测 2026-12-01:42 包 33「孤儿」):关联必须对
  // 全量台账行算,不能只对可见窗口(末 N 行)——旧写法把窗口外行的包全判成
  // 孤儿,生产 33 个「孤儿」100% 在台账有行(0 真失败)。孤儿 = 台账全量
  // 都挂不上的包(失败先于记账等),这才是「未记账」的本义。
  const matchedPkgs = new Set<string>();
  for (const cells of rows) {
    for (const p of pkgs) {
      if (pkgMatchesRow(p.name, cells[LEDGER_CELL.time] ?? "", cells[LEDGER_CELL.round] ?? "")) {
        matchedPkgs.add(p.name);
      }
    }
  }
  const rowsWithPkgs = dataRows.map((cells) => {
    const hit = pkgs.filter((p) => pkgMatchesRow(p.name, cells[LEDGER_CELL.time] ?? "", cells[LEDGER_CELL.round] ?? ""));
    return { cells, pkgs: hit };
  });
  const orphans = pkgs.filter((p) => !matchedPkgs.has(p.name));
  // 节头计数(票 #147/#742):口径 = 可见行数——孤儿展开时孤儿计入行数,
  // 折叠时如实写「10 + 33 包」(不谎报不隐藏,G-05/D-04);空表显 (0)
  // (视觉门 2026-10-21 微5);台账未到 text=null → 计数 null 不显
  const pastCount = text != null
    ? orphansOpen || orphans.length === 0
      ? dataRows.length + (orphansOpen ? orphans.length : 0)
      : t("ops.past.foldedCount", { shown: dataRows.length, orphans: orphans.length })
    : null;

  // 最新行结果码:终态任务的完成行包名与行(日期+轮型)对上 → ok(唯一可证关联);
  // 失败/旧行无证据恒 —(台账行不载成败;无证据≠清白,不伪造)
  const terminal = opsTask && opsTask.state !== "running" ? opsTask : null;
  const okPkg = (() => {
    if (!terminal || terminal.state !== "done") return null;
    const lines = logs[terminal.id] ?? [];
    const m = [...lines].reverse().find((l) => /^round: (health|discover) 完成 → /.test(l))?.match(/^round: (health|discover) 完成 → (.+)$/);
    return m ? (m[2].split("/").pop() ?? null) : null;
  })();
  const newest = rowsWithPkgs[0];
  const resultFor = (cells: LedgerRow): string | null =>
    okPkg && newest && cells === newest.cells && pkgMatchesRow(okPkg, cells[LEDGER_CELL.time] ?? "", cells[LEDGER_CELL.round] ?? "")
      ? t("ops.cockpit.lastRound.ok")
      : null;

  // 统一件列集:台账基列 + 结果码/包;数字列右对齐(硬规②)
  const cols = [...LEDGER_COL_KEYS, ...PAST_EXTRA_COL_KEYS];
  const dash = <span title={t("ops.result.dashTitle")}>—</span>;

  return (
    <section aria-label={t("ops.past.title")} className="mt-8">
      <SectionHead title={t("ops.past.title")} count={pastCount} />
      {error && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {error}
        </p>
      )}
      {text != null && dataRows.length === 0 && !error && (
        <p className="mt-3 text-sm text-muted-foreground">{t("ops.past.empty")}</p>
      )}
      {(dataRows.length > 0 || orphans.length > 0) && (
        <div className="mt-3 overflow-auto rounded-md border border-zinc-800">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-zinc-900 font-mono text-xs text-muted-foreground">
              <tr>
                {cols.map((k) => (
                  <th key={k} scope="col" className={thClass(k)}>{t(`ops.col.${k}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60 font-mono text-zinc-400">
              {/* 点击目标 ≥24px(#836 A4):钮 min-h-6 会把 py-1.5 的 td 行从
                  28px 撑到 36px,配 -my-1.5 抵消钮体上下撑出的 6px,行高仍保
                  ~28px(评审修批 S-2,主会话裁:轮次表行高保 28px) */}
              {/* 票 #742:孤儿包折叠行(置顶;展开后逐行全出,证据不灭失) */}
              {orphans.length > 0 && !orphansOpen && (
                <tr>
                  <td colSpan={cols.length} className="px-3 py-2">
                    <button
                      type="button"
                      onClick={() => setOrphansOpen(true)}
                      className="-my-1.5 min-h-6 text-emerald-400 transition-colors hover:text-emerald-300"
                    >
                      {t("ops.past.orphans", { n: orphans.length })}
                    </button>
                  </td>
                </tr>
              )}
              {orphansOpen && orphans.map((p) => {
                const rt = relTime(p.modified, now);
                return (
                  <tr key={p.name}>
                    <td className={tdTimeClass} title={rt.title}>{t(rt.key, rt.vars)}</td>
                    <td className="px-3 py-1.5">{roundTimeOf(p.name)}</td>
                    <td className="px-3 py-1.5">—</td>
                    <td className={tdNumClass}>—</td>
                    <td className={tdNumClass}>—</td>
                    <td className="px-3 py-1.5">—</td>
                    <td className="px-3 py-1.5">{dash}</td>
                    {/* #844:包名(=en ops.col.pkg「报告」)不折行,窄容器由表容器
                        overflow-auto 真横滚兜底,不再右缘裁字 */}
                    <td className="px-3 py-1.5 whitespace-nowrap">
                      <button type="button" onClick={onGoRulings} className="-my-1.5 min-h-6 text-emerald-400 transition-colors hover:text-emerald-300">
                        {p.name}
                      </button>
                    </td>
                  </tr>
                );
              })}
              {rowsWithPkgs.map(({ cells, pkgs: hit }, r) => {
                const { usage, cost } = splitUsage(cells[LEDGER_CELL.usage] ?? "");
                const rt = relTime(cells[LEDGER_CELL.time] ?? "", now);
                const note = cells[LEDGER_CELL.note] ?? "";
                const humanNote = noteText(t, note);
                const res = resultFor(cells);
                return (
                  <tr key={r}>
                    <td className={tdTimeClass} title={rt.title}>{t(rt.key, rt.vars)}</td>
                    <td className="px-3 py-1.5">{cells[LEDGER_CELL.round]}</td>
                    <td className="px-3 py-1.5">{cells[LEDGER_CELL.model]}</td>
                    <td className={tdNumClass} title={usage}>{usageText(t, usage)}</td>
                    <td className={tdNumClass}>{cost ?? "—"}</td>
                    <td className="px-3 py-1.5" title={note || undefined}>
                      {humanNote ?? (note || "—")}
                    </td>
                    <td className="px-3 py-1.5">{res ?? dash}</td>
                    <td className="px-3 py-1.5 whitespace-nowrap">
                      {hit.length > 0 ? hit.map((p) => (
                        <button
                          key={p.name}
                          type="button"
                          onClick={onGoRulings}
                          className="mr-2 -my-1.5 min-h-6 text-emerald-400 transition-colors hover:text-emerald-300"
                        >
                          {p.name}
                        </button>
                      )) : "—"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {/* 票 #742:台账行多于可见数 → 表末「再显示 20 行」 */}
      {rows.length > showN && (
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
