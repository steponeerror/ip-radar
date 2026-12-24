import { useCallback, useEffect, useRef, useState } from "react";
import { getDbStatus, subscribeTasks, type DbStatus, type TaskEvent } from "../api";
import { isTaskTerminal } from "../tasks/progress";
import { useI18n } from "../i18n";

// #1327:底栏挂载后要跟着刷新 —— ①任务完成(SSE 终态事件)触发一次重拉,
// 与 SourcesPage 的 doneCount 防抖同一交互(同一事件流、去抖 500ms 合并
// 连发);②5 分钟兜底定时,页面隐藏时跳过、回可见立刻拉一次。重拉失败
// 保留上一次数据、不打错误横幅(底栏是辅助信息),连续 3 次失败才追加
// 「状态不可用」小标(复用既有词条 dbStatus.statusUnavailable)。首次拉取
// 失败仍走原红条语义。/api/events 是超管门,匿名访客的订阅会被后端拒绝
// (演示站 404,否则 401),前端随即关掉连接,不再重试,退化为仅定时刷新
// (预期行为,非新造)。
const REFRESH_INTERVAL_MS = 5 * 60 * 1000;
const DONE_DEBOUNCE_MS = 500;
const FAIL_STREAK_LIMIT = 3;
const VISIBILITY_MIN_GAP_MS = 60 * 1000;

// Task 9:公开底栏只读化(管理面收敛 /admin,spec §9)。计数/警告/过期来自
// 公开的 GET /api/db-status;原 Update/Retry 按钮与活动任务面板
// (依赖 /api/tasks + /api/events,Task 3 起超管门)移至 admin/BatchPanel。
// U9:拉取全挂的失败态红条曾需整页刷新才能恢复 —— 就地补一个 Retry 入口
// (重拉同一公开接口,成功即恢复;成功/警告态仍纯只读零按钮)。
export function DbStatusBar() {
  const { t } = useI18n();
  const [status, setStatus] = useState<DbStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  // 重拉失败计数(ref 非状态:成功清零;满限置小标)。已有数据时的失败
  // 不清 status/error —— 旧数据继续展示。
  const failStreakRef = useRef(0);
  const [refreshUnknown, setRefreshUnknown] = useState(false);
  const hasStatusRef = useRef(false);
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  // P2-4 在途锁:上一次拉取未收口时直接返回,防响应乱序闪旧数据;
  // lastLoadAtRef 供可见回切的最短间隔(P2-1)判距。
  const loadInFlightRef = useRef(false);
  const lastLoadAtRef = useRef(0);

  // 无 t 依赖(P2-2:换语言不重建 SSE;失败兜底文案在渲染处取)。
  const load = useCallback(() => {
    if (loadInFlightRef.current) return;
    loadInFlightRef.current = true;
    lastLoadAtRef.current = Date.now();
    getDbStatus()
      .then((s) => {
        hasStatusRef.current = true;
        failStreakRef.current = 0;
        setRefreshUnknown(false);
        setStatus(s);
        setError(null);
      })
      .catch((e) => {
        if (!hasStatusRef.current) {
          setError(e instanceof Error ? e.message : null);
          return;
        }
        failStreakRef.current += 1;
        if (failStreakRef.current >= FAIL_STREAK_LIMIT) setRefreshUnknown(true);
      })
      .finally(() => { loadInFlightRef.current = false; });
  }, []);

  useEffect(() => { load(); }, [load]);

  // 任务完成事件(SSE 终态)到 → 去抖 500ms 重拉一次;连续完成的任务
  // 合并成一次拉取。终态判定复用 isTaskTerminal(SourcesPage 同源)。
  useEffect(() => {
    const onEvent = (e: TaskEvent) => {
      const terminal = (e.type === "task" && e.task != null && isTaskTerminal(e.task))
        || e.type === "done";
      if (!terminal) return;
      if (debounceRef.current !== null) clearTimeout(debounceRef.current);
      debounceRef.current = setTimeout(() => {
        debounceRef.current = null;
        load();
      }, DONE_DEBOUNCE_MS);
    };
    const unsub = subscribeTasks(onEvent);
    return () => {
      unsub();
      if (debounceRef.current !== null) {
        clearTimeout(debounceRef.current);
        debounceRef.current = null;
      }
    };
  }, [load]);

  // 兜底定时:每 5 分钟拉一次(不设最短间隔);页面隐藏时跳过,
  // visibilitychange 回到可见、距上次拉取不足 60 秒不拉(P2-1),否则
  // 立刻拉一次。两个监听都在卸载时清干净。
  useEffect(() => {
    const tick = () => {
      if (document.visibilityState === "visible") load();
    };
    const onVisible = () => {
      if (document.visibilityState !== "visible") return;
      if (Date.now() - lastLoadAtRef.current < VISIBILITY_MIN_GAP_MS) return;
      load();
    };
    const id = setInterval(tick, REFRESH_INTERVAL_MS);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      clearInterval(id);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [load]);

  const unknownBadge = refreshUnknown ? (
    <span className="text-muted-foreground/70">· {t("dbStatus.statusUnavailable")}</span>
  ) : null;

  if (!status && !error) return null;

  const hasWarnings = status?.warnings && status.warnings.length > 0;
  // #1985:物化落后源数(rebuild_pending_count > 0 时显一句;老后端
  // undefined 不显)。正常态与部分失败/告警态都渲染(状态条两处出)。
  const pendingCount = status?.rebuild_pending_count;
  const pendingLabel = pendingCount != null && pendingCount > 0
    ? t("dbStatus.rebuildPending", { n: pendingCount })
    : null;

  // Full failure: no status, only error
  if (!status) {
    return (
      <div className="fixed bottom-0 inset-x-0 border-t border-red-500/30 bg-zinc-950/90 backdrop-blur-sm">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-2 text-xs font-mono">
          <div className="flex items-center gap-3 text-red-400">
            <span className="inline-flex h-2 w-2 rounded-full bg-red-500" />
            <span>{error ?? t("dbStatus.statusUnavailable")}</span>
          </div>
          <button
            type="button"
            onClick={load}
            aria-label={t("dbStatus.retry")}
            className="rounded px-2 py-0.5 min-h-6 text-red-400 hover:bg-zinc-800 hover:text-red-300"
          >
            ↻ {t("dbStatus.retry")}
          </button>
        </div>
      </div>
    );
  }

  // Partial failure: status + warnings
  if (hasWarnings) {
    return (
      <div className="fixed bottom-0 inset-x-0 border-t border-amber-500/30 bg-zinc-950/90 backdrop-blur-sm">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-2 text-xs font-mono text-amber-400">
          <div className="flex items-center gap-3">
            <span className="inline-flex h-2 w-2 rounded-full bg-amber-500" />
            <span>{status.warnings!.join("; ")}</span>
            {unknownBadge}
            <span className="text-muted-foreground/70">|</span>
            <span className="text-muted-foreground">
              {t("dbStatus.records", { n: status.total_records.toLocaleString() })}
            </span>
            {/* #1985:物化落后源数(告警态同样可见) */}
            {pendingLabel && (
              <>
                <span className="text-muted-foreground/70">|</span>
                <span className="text-muted-foreground">{pendingLabel}</span>
              </>
            )}
          </div>
        </div>
      </div>
    );
  }

  // Success
  // #860:「(过期)」单独挂在整库更新时间后像整库旧了 → 有名单时报
  // 「N 个源过期(名字)」;是否「不全」由 staleCount > staleNames.length 判,
  // 不与后端「前 5」上限耦合(修批 P2-1):不全时列已有名字 + 「等」,
  // title 追加「等共 N 个」。老后端不回 stale_sources/stale_source_count →
  // 回退旧词「(stale)」。
  const staleNames = status.stale_sources ?? [];
  const staleCount = status.stale_source_count ?? 0;
  const namesTruncated = staleCount > staleNames.length;
  // #890:重启后首扫前的短窗,db-status 的 last_scan_age_s 是 null —— 单看它
  // 像调度器没跑。scheduler_age_s 有值(线程已起跑)才是「重启后还没到首扫」;
  // 老后端不回 auto_refresh 段 → undefined,维持现状不显句。M = interval_s
  // (调度器扫描间隔,后端已给,免加 scan_interval_s)。
  const ar = status.auto_refresh;
  const preFirstScan = ar != null && ar.last_scan_age_s == null
    && ar.scheduler_age_s != null;
  // 时长两档写法:满一小时写小时,避免「每 720 分钟一次」这种读法;
  // 不足一分钟如实写「不到 1 分钟」(不进位成「1 分钟」)。
  const fmtDuration = (sec: number): string => {
    const mins = Math.round(sec / 60);
    if (mins < 1) return t("dbStatus.durUnderMin");
    if (mins < 60) return t("dbStatus.durMinutes", { n: mins });
    const hours = mins / 60;
    return t("dbStatus.durHours", { n: Number.isInteger(hours) ? hours : hours.toFixed(1) });
  };
  const preFirstScanLabel = preFirstScan
    ? t("dbStatus.preFirstScan", {
      n: fmtDuration(ar!.scheduler_age_s as number),
      m: ar!.interval_s != null ? fmtDuration(ar!.interval_s) : "",
    })
    : null;
  let staleLabel: string | null = null;
  let staleTitle: string | undefined;
  if (status.is_stale && staleCount > 0) {
    const names = staleNames.join(", ");
    staleLabel = namesTruncated
      ? t("dbStatus.staleSourcesMore", { n: staleCount, names })
      : t("dbStatus.staleSources", { n: staleCount, names });
    staleTitle = namesTruncated
      ? `${names} ${t("dbStatus.staleTitleMore", { n: staleCount })}`
      : names;
  } else if (status.is_stale) {
    staleLabel = `(${t("dbStatus.stale")})`;
  }
  return (
    <div className="fixed bottom-0 inset-x-0 border-t border-zinc-800 bg-zinc-950/90 backdrop-blur-sm">
        {/* #844:窄容器(768)单行挤到 49px——外层 flex-wrap 两行布局。
            #861 修批 P1-1(裁决:时间戳不拆、名单可折):时间戳留在
            whitespace-nowrap 子组;名单词条自己 whitespace-normal
            break-words,名单以「, 」分隔折在名字之间,单词超长才
            break-words,右缘不再被 fixed 条裁掉 */}
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-2 text-xs font-mono text-muted-foreground">
        <div className="flex items-center gap-3">
          <span className="relative flex h-2 w-2">
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-40" />
            <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-500" />
          </span>
          <span>{t("dbStatus.records", { n: status.total_records.toLocaleString() })}</span>
          {unknownBadge}
          <span className="text-muted-foreground/70">|</span>
          <span className="text-muted-foreground tabular-nums">
            {status.scalar_records.toLocaleString()} {t("dbStatus.scalar")}
          </span>
          <span className="text-muted-foreground/70">·</span>
          <span className="text-muted-foreground tabular-nums">
            {status.threat_records.toLocaleString()} {t("dbStatus.threat")}
          </span>
          <span className="text-muted-foreground/70">·</span>
          <span className="text-muted-foreground tabular-nums">
            {status.asset_records.toLocaleString()} {t("dbStatus.asset")}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <div className="flex items-center gap-3 whitespace-nowrap">
            <span className="text-muted-foreground/70">|</span>
            <span>{t("dbStatus.updated", { time: status.last_updated })}</span>
            {/* #890:重启后首扫未到的说明句(老后端无 auto_refresh 段时不显) */}
            {preFirstScanLabel && (
              <span className="text-muted-foreground" title={preFirstScanLabel}>
                {preFirstScanLabel}
              </span>
            )}
            {/* 旧词回退「(stale)」不是名单,留在 nowrap 组(#844 原修复);
                名单词条在外可折(P1-1) */}
            {staleLabel && staleNames.length === 0 && (
              <span className="text-yellow-500" title={staleTitle}>{staleLabel}</span>
            )}
          </div>
          {staleLabel && staleNames.length > 0 && (
            <span className="whitespace-normal break-words text-yellow-500" title={staleTitle}>{staleLabel}</span>
          )}
          {/* #1985:物化落后源数(短语短,留 nowrap;老后端 undefined 不显) */}
          {pendingLabel && (
            <span className="whitespace-nowrap text-muted-foreground">{pendingLabel}</span>
          )}
        </div>
      </div>
    </div>
  );
}
