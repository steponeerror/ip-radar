import { useState } from "react";
import { isUnauthorized, type TaskState } from "../api";
import { useTasks } from "../tasks/useTasks";
import { useI18n } from "../i18n";
import { batchOverallPct, stagedFrac, isIndeterminate, isTaskActive, isBatchLive } from "../tasks/progress";
import { useBatchRecentlyDone } from "../tasks/useBatchRecentlyDone";

// Task 9:DbStatusBar 的活动面板原样迁入 /admin 任务区(管理面收敛,
// spec §9)。批量进度/暂停/恢复/终止/逐任务取消全部依赖任务上下文 ——
// 本组件只在 AdminPage 的 TaskProvider 内渲染。行为与迁移前一致:
// 完成后保留 ~5s 展示终态再收起;冷加载见到的 done batch 不庆祝。

// U4:状态徽章走 i18n。文案键表钉死「api.ts TaskState 每个状态都必须有
// en 文案键」(#451 卡 12 词表对拍,2026-11-26)。TaskState 是接口,状态联合取
// 其 state 字段(TaskState["state"]);键表类型写成「这个状态只能对到它自己的
// 文案键」,新增状态漏补键、或有人删文案键,任一漂移都编译红;zh-CN 同键齐备
// 由 frontend/src/i18n/__tests__/parity.test.ts(两份词典键集全等)和
// backend/tests/core/test_vocab_contract.py 各钉一层。
const STATE_LABEL_KEYS: Record<TaskState["state"], `admin.tasks.state.${TaskState["state"]}`> = {
  queued: "admin.tasks.state.queued",
  throttled: "admin.tasks.state.throttled",
  downloading: "admin.tasks.state.downloading",
  loading: "admin.tasks.state.loading",
  running: "admin.tasks.state.running",
  done: "admin.tasks.state.done",
  failed: "admin.tasks.state.failed",
  cancelled: "admin.tasks.state.cancelled",
};

const BADGE: Record<string, string> = {
  queued: "text-zinc-400 border-zinc-700 bg-zinc-800/50",
  throttled: "text-zinc-400 border-zinc-700 bg-zinc-800/50",
  downloading: "text-emerald-400 border-emerald-500/20 bg-emerald-500/5",
  loading: "text-emerald-400 border-emerald-500/20 bg-emerald-500/5",
  done: "text-emerald-400 border-emerald-500/20 bg-emerald-500/5",
  failed: "text-red-400 border-red-400/30 bg-red-400/10",
  cancelled: "text-muted-foreground border-zinc-700 bg-zinc-800/50",
};

// (模块内部使用;原 DbStatusBar 的导出面已随迁移收窄)
const fmtBytes = (n: number): string => {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
};

const fmtRows = (n: number): string => {
  const k = Math.round(n / 1e3);
  if (k >= 1000) return `${(n / 1e6).toFixed(1)}M`;
  if (k >= 1) return `${k}K`;
  return `${n}`;
};

export function BatchPanel({ onUnauthorized }: { onUnauthorized?: () => void } = {}) {
  const { t } = useI18n();
  const { tasks, batch, connection, cancelTask, cancelBatch, pause, resume } = useTasks();
  const [expanded, setExpanded] = useState(true);
  // U7:控制端点(暂停/恢复/终止/逐任务取消)失败反馈 —— api 层非 ok 现
  // reject;此处红字横幅展示(文案优先信封 message),401 踢回登录页(admin
  // 面既有约定,同 SourcesPage.failWith/KeysSection.handleErr)。新动作先清旧错。
  const [error, setError] = useState<string | null>(null);
  // Keep the active panel mounted for ~5s after the batch finishes so the
  // user sees the final state before it collapses away. Linger 逻辑收编在
  // useBatchRecentlyDone(#486,同 BatchMiniBar);面板侧只挂展开耦合:
  // 完成转换时展开,5s 窗口结束即收起。
  const recentlyDone = useBatchRecentlyDone(batch, {
    onStart: () => setExpanded(true),
    onEnd: () => setExpanded(false),
  });

  const taskActive = tasks.some(isTaskActive);
  const active = taskActive
    || isBatchLive(batch)
    || (recentlyDone && batch?.state === "done");

  // 会话中 401(cookie 过期/服务端重启)踢回登录页;其余错误落横幅。
  const failWith = (e: unknown) => {
    if (isUnauthorized(e)) { onUnauthorized?.(); return; }
    setError(e instanceof Error && e.message ? e.message : t("admin.tasks.actionFailed"));
  };
  const run = (fn: () => Promise<unknown>) => {
    setError(null);
    fn().catch(failWith);
  };

  // U8:SSE 断线横幅(amber = 瞬态、原生重连中,区别于 U7 红字终态失败);
  // 置位在既有 onerror 事件路径,恢复(onopen)由 provider 自动清,无操作面。
  const reconnecting = connection === "reconnecting";
  const sseBanner = reconnecting ? (
    <p
      role="status"
      className="flex items-center gap-2 rounded-md border border-amber-500/30 bg-amber-400/10 px-2 py-1 text-xs text-amber-400"
    >
      <span className="inline-block h-2 w-2 shrink-0 animate-pulse rounded-full bg-amber-400" />
      {t("admin.tasks.reconnecting")}
    </p>
  ) : null;

  if (!active) {
    // 空闲期断线:空态文案会谎报「没有后台任务」(快照不再新鲜),改示断线横幅
    if (reconnecting) {
      return (
        <div className="rounded-lg border border-amber-500/30 bg-zinc-950/90">
          <div className="px-4 py-2 text-xs font-mono">{sseBanner}</div>
        </div>
      );
    }
    // 任务 tab 空闲态不留白(死页既感),给引导文案;冷加载 done batch 同此路径
    return (
      <p className="py-16 text-center text-sm text-muted-foreground">{t("admin.tasks.empty")}</p>
    );
  }

  // Show only tasks relevant to the current view: when a batch is active
  // (running/paused, or lingering done via recentlyDone), show that batch's
  // tasks; when batchless (a single-source update), show only currently-active
  // tasks so terminal tasks accumulated from prior batches don't clutter the panel.
  const visibleTasks = batch
    ? tasks.filter((t) => t.batch_id === batch.id)
    : tasks.filter(isTaskActive);

  // Overall progress across visible tasks: batchOverallPct(#486 收编,同
  // BatchMiniBar 一份算法)= 该 batch 各任务 stagedFrac 均值(下载 0→0.5、
  // 重建 0.5→1),top bar 在下载/重建期间都会走;batchless(单源更新)取
  // 活动任务均值;batch 内无可见任务退 batch 维度 done/total。
  const overallPct = batchOverallPct(tasks, batch);
  const headerLabel = batch?.state === "paused" ? t("dbStatus.paused") : t("dbStatus.updating");
  return (
    <div className="rounded-lg border border-emerald-500/30 bg-zinc-950/90">
      <div className="px-4 py-2 text-xs font-mono">
        <div className="flex items-center justify-between text-emerald-400">
          <span>
            {headerLabel}{batch != null && ` · ${batch.done}/${batch.total}`} · {overallPct}%
          </span>
          <span className="flex gap-2">
            {batch?.state === "paused" ? (
              <button
                onClick={() => run(resume)}
                className="rounded px-2 py-0.5 min-h-6 text-emerald-400 hover:bg-zinc-800 hover:text-emerald-300"
                aria-label={t("dbStatus.resume")}
              >
                ▶ {t("dbStatus.resume")}
              </button>
            ) : (
              <button
                onClick={() => run(pause)}
                disabled={batch?.state === "done"}
                className="rounded px-2 py-0.5 min-h-6 text-emerald-400 hover:bg-zinc-800 hover:text-emerald-300 disabled:opacity-50"
                aria-label={t("dbStatus.pause")}
              >
                ⏸ {t("dbStatus.pause")}
              </button>
            )}
            <button
              onClick={() => run(cancelBatch)}
              className="rounded px-2 py-0.5 min-h-6 text-red-400 hover:bg-zinc-800 hover:text-red-300"
              aria-label={t("dbStatus.abort")}
            >
              ✕ {t("dbStatus.abort")}
            </button>
            <button
              onClick={() => setExpanded((e) => !e)}
              className="rounded px-2 py-0.5 min-h-6 min-w-6 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
              aria-label={expanded ? t("admin.tasks.collapse") : t("admin.tasks.expand")}
            >
              {expanded ? "▴" : "▾"}
            </button>
          </span>
        </div>
        <div className="mt-1 h-1 overflow-hidden rounded-full bg-zinc-800">
          <div
            className="h-full rounded-full bg-emerald-500 transition-all duration-300"
            style={{ width: `${overallPct}%` }}
          />
        </div>
        {sseBanner}
        {error && (
          <p className="mt-1 rounded-md border border-red-400/30 bg-red-400/10 px-2 py-1 text-xs text-red-400">
            {error}
          </p>
        )}
        {expanded && (
          <div className="mt-1 max-h-40 overflow-y-auto">
            {visibleTasks.map((task) => (
              <div key={task.id} className="flex items-center gap-2 py-0.5">
                <span className="w-32 truncate font-mono text-zinc-300" title={task.source}>
                  {task.source}
                </span>
                {/* U4:状态徽章走 i18n,键面见 STATE_LABEL_KEYS(编译期全枚举) */}
                <span
                  className={`rounded-md border px-2 text-xs ${BADGE[task.state] ?? ""}`}
                >
                  {t(STATE_LABEL_KEYS[task.state])}
                </span>
                <div className="h-1 flex-1 overflow-hidden rounded-full bg-zinc-800">
                  {(() => {
                    if (task.state === "failed") {
                      return <div className="h-full w-full rounded-full bg-red-500" />;
                    }
                    if (task.state === "cancelled") {
                      const f = stagedFrac(task);
                      return f > 0 ? (
                        <div
                          className="h-full rounded-full bg-zinc-600 transition-all duration-150"
                          style={{ width: `${Math.min(100, Math.round(f * 100))}%` }}
                        />
                      ) : null;
                    }
                    if (isIndeterminate(task)) {
                      return <div className="h-full w-1/3 rounded-full bg-emerald-500 animate-pulse" />;
                    }
                    const f = stagedFrac(task);
                    if (f > 0 || task.state === "done") {
                      return (
                        <div
                          className="h-full rounded-full bg-emerald-500 transition-all duration-150"
                          style={{ width: `${Math.min(100, Math.round(f * 100))}%` }}
                        />
                      );
                    }
                    return null;
                  })()}
                </div>
                <span className="w-10 shrink-0 text-right font-mono text-xs tabular-nums text-muted-foreground">
                  {/* resync/刷新后 frozenFrac 丢失(后端 to_dict 不携带):终态行
                      显示 --% 而非假 0%;frozenFrac===0(排队即死)是真实值仍显 0% */}
                  {(task.state === "failed" || task.state === "cancelled") && task.frozenFrac === undefined
                    ? "--%"
                    : isIndeterminate(task)
                      ? "--%"
                      : `${Math.round(stagedFrac(task) * 100)}%`}
                </span>
                {(task.state === "downloading" || task.state === "loading") && (task.received ?? 0) > 0 && (
                  <span className="shrink-0 font-mono text-xs tabular-nums text-muted-foreground">
                    {task.state === "downloading"
                      ? `${fmtBytes(task.received!)}${(task.total ?? 0) > 0 ? `/${fmtBytes(task.total!)}` : ""}`
                      : `${fmtRows(task.received!)}${(task.total ?? 0) > 0 ? `/${fmtRows(task.total!)}` : ""} ${t("dbStatus.rows")}`}
                  </span>
                )}
                {task.error && (
                  <span className="truncate text-red-400/80" title={task.error}>
                    {task.error}
                  </span>
                )}
                <button
                  className="min-h-6 min-w-6 text-muted-foreground hover:text-red-400 disabled:opacity-30"
                  onClick={() => run(() => cancelTask(task.id))}
                  disabled={!isTaskActive(task)}
                  aria-label={t("admin.tasks.cancelTask", { source: task.source })}
                >
                  ✕
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
