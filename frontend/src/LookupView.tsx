import { useCallback, useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { flushSync } from "react-dom";
import { IpInput } from "./components/IpInput";
import { FileUpload } from "./components/FileUpload";
import { ResultTable } from "./components/ResultTable";
import { ErrorBoundary, RegionErrorFallback } from "./components/ErrorBoundary";
import { ExportCsv } from "./components/ExportCsv";
import { Modal } from "./components/Modal";
import { WarmupBanner } from "./components/WarmupBanner";
import { WarmingProvider } from "./WarmingProvider";
import { useWarming } from "./warming";
import { queryIpsStream, uploadFileStream, TABLE_THRESHOLD, type ApiError } from "./api";
import type { Progress, RowResult, StreamOutcome } from "./api";
import { errorToBanner, outcomeToBanner, type BannerError } from "./lib/lookupError";
import { useI18n } from "./i18n";

type InputTab = "text" | "file";

// #845 空态「粘贴示例」:三个公共 DNS,纯示例数据,无情报含义
const SAMPLE_IPS = ["8.8.8.8", "1.1.1.1", "9.9.9.9"];

// api 层非 2xx 抛错统一带 e.status + e.code(信封语义码,见 api.ts throwApiError);
// code==="warming" 才是 warming 门(no_sources 是另一种 503)。
const isWarming503 = (e: unknown) =>
  (e as ApiError).code === "warming";

export default function LookupView() {
  return (
    <WarmingProvider>
      <LookupViewInner />
    </WarmingProvider>
  );
}

function LookupViewInner() {
  const { t } = useI18n();
  const [tab, setTab] = useState<InputTab>("text");
  const [results, setResults] = useState<RowResult[]>([]);
  // #827 流式上屏:查询进行中逐行接 row 事件;非 null 时接管表格显示(含
  // 占位 null 槽),流结束后置回 null 交还给 results(StreamOutcome 整体替换)。
  const [streamRows, setStreamRows] = useState<(RowResult | null)[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<BannerError | null>(null);
  const [skipped, setSkipped] = useState<{
    invalid: number;
    // #991 评审 P2-a:CSV 上传只取首列的行数;纯单列批次 undefined 不显示
    truncated?: number;
    // #1372:类型被站点管理员关闭而跳过的行数(done 事件只带计数不带类型);
    // 无这类行时 undefined 不显示
    keyTypeDisabled?: number;
  } | null>(null);
  const [progress, setProgress] = useState<Progress | null>(null);
  const [csvModal, setCsvModal] = useState<{
    open: boolean;
    count: number;
    invalid: number;
    truncated?: number;
  } | null>(null);
  const { warming, recheck } = useWarming();

  // #827:row 事件先入 pendingRef,50ms 批量提交一次 setState——几千行时
  // 避免每行一次重排(任务书性能项)。streamTotalRef 跟踪 total(占位槽
  // 总数),queryIpsRef 记住文本路径的输入清单(占位行首列显 IP;文件路径
  // 拿不到清单,占位行只显序号)。
  const pendingRowsRef = useRef<Map<number, RowResult>>(new Map());
  const flushTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const streamTotalRef = useRef(0);
  // #827 修批 S-1:查询代次守卫——旧流迟到的 row/progress/outcome/收尾不得触碰
  // 新一轮的流式视图(今天 UI 层连发不可达,纯防御;评审报告 S-1)。
  const lookupSeqRef = useRef(0);
  // 文本路径的输入清单(占位行首列显 IP;文件路径拿不到清单 → null,占位行只显
  // 序号)。用 state 不用 ref:render 期要读它(react-hooks/refs 禁 render 读 ref)。
  const [queryIps, setQueryIps] = useState<string[] | null>(null);
  // #1019:最近一次发起查询的代次(与 lookupSeqRef 同步记一份 state),
  // 作结果区错误边界的复位钥匙——换了新查询就重新渲染结果子树,不用点按钮。
  const [lastQuerySeq, setLastQuerySeq] = useState(0);
  // 屏上最终结果属于哪一次查询(与 results 在同一次更新里写,见 applyOutcome)。
  // 结果表只看「屏上这批行的代次」变没变来决定回不回第 1 页:新查询的等待期
  // 屏上还是上一次的结果,传的仍是上一次的代次,页码就不会被提前归零。
  const [resultsSeq, setResultsSeq] = useState(0);

  // P1 行记忆化原型(#2195):回调链逐层 useCallback,让传给 ResultTable 的
  // onRelatedKeyQuery 引用稳定,memo(ResultTable) 才能命中。
  const flushPendingRows = useCallback(() => {
    flushTimerRef.current = null;
    const batch = pendingRowsRef.current;
    if (batch.size === 0) return;
    pendingRowsRef.current = new Map();
    setStreamRows((prev) => {
      let len = streamTotalRef.current;
      for (const idx of batch.keys()) len = Math.max(len, idx + 1);
      const base = prev ?? [];
      const arr: (RowResult | null)[] = new Array(Math.max(len, base.length)).fill(null);
      for (let i = 0; i < base.length; i++) arr[i] = base[i];
      for (const [idx, r] of batch) arr[idx] = r;
      return arr;
    });
  }, []);

  const handleStreamRow = useCallback((idx: number, result: RowResult) => {
    pendingRowsRef.current.set(idx, result);
    if (flushTimerRef.current == null) {
      flushTimerRef.current = setTimeout(flushPendingRows, 50);
    }
  }, [flushPendingRows]);

  // 进度事件顺带更新占位槽总数:start/progress 先于/后于 row 都不炸
  // (flush 按 max(total, idx+1) 定长)。
  const handleStreamProgress = useCallback((p: Progress) => {
    streamTotalRef.current = p.total;
    setProgress(p);
    setStreamRows((prev) => {
      // #827 修批 P1-2:csv 直下载模式(total > TABLE_THRESHOLD)不发 row 只发
      // progress——不许把占位表激活,否则整个流期间是一张 60000 行纯占位假表
      // (验收④「csv 模式不渲染表格」)。进度条与 spinner 照常(api.ts 的
      // onProgress 不分模式,api.ts readStream)。
      if (p.total > TABLE_THRESHOLD) return prev;
      if (prev !== null && prev.length >= p.total) return prev;
      const base = prev ?? [];
      return [...base, ...new Array(Math.max(0, p.total - base.length)).fill(null)];
    });
  }, []);

  // 卸载时清掉未触发的 flush 定时器(行事件随组件销毁,不再有意义)。
  useEffect(
    () => () => {
      if (flushTimerRef.current != null) clearTimeout(flushTimerRef.current);
    },
    [],
  );

  // U1:done.error / done.code 经 outcomeToBanner 映射为 i18n 主行;
  // fallbackKey = 调用方已本地化的 failMsg 键。
  const applyOutcome = useCallback((r: StreamOutcome, seq: number, fallbackKey: string) => {
    // #1372:done.key_type_disabled(>0 才有)进琥珀提示横幅第三行;文案不带
    // 类型名(done 事件只带计数)
    const ktd = r.keyTypeDisabledLines != null && r.keyTypeDisabledLines > 0 ? r.keyTypeDisabledLines : undefined;
    if (r.invalidLines > 0 || ktd != null) {
      setSkipped({ invalid: r.invalidLines, truncated: r.csvTruncatedLines, keyTypeDisabled: ktd });
    } else if (r.csvTruncatedLines != null && r.csvTruncatedLines > 0) {
      // #991 评审 P2-a:没有无效行也要提示「有 N 行只取了第一列」
      setSkipped({ invalid: 0, truncated: r.csvTruncatedLines, keyTypeDisabled: ktd });
    }
    // OCR-2209-1:seq 由调用方显式传入(与守卫判据同一个值),setResultsSeq 只写
    // 一处,避免两个分支各写一次将来漏改一边。
    setResultsSeq(seq);
    const banner = outcomeToBanner(r, fallbackKey);
    if (r.csvDownloaded) {
      setResults([]);
      setCsvModal({
        open: true,
        count: r.total,
        invalid: r.invalidLines,
        truncated: r.csvTruncatedLines,
      });
    } else {
      setResults(r.results);
    }
    if (banner) setError(banner);
  }, []);

  // 503 自纠:乐观提交漏过初始加载窗口撞上 warming 门时,recheck 确认 —
  // 仍在 warming 则横幅接管(recheck 同时重臂轮询,后端重启亦能恢复);
  // 门已开则原样重试一次(503 在依赖处抛出,服务端零副作用,重试安全)。
  // 第二次仍 503 不再重试(防乒乓)。no-sources 是配置态非瞬时门:本地化
  // 提示、不重试。其余错误主行必为 t() 键(errorToBanner 映射),信封
  // message 降级为次要行(U1)。
  const runLookup = useCallback(async (
    fetcher: (
      onProgress: (p: Progress) => void,
      onRow: (idx: number, result: RowResult) => void,
    ) => Promise<StreamOutcome>,
    fallbackKey: string,
  ) => {
    const seq = ++lookupSeqRef.current;
    // #1019:同步记一份到 state,见 lastQuerySeq 注释。
    setLastQuerySeq(seq);
    // 流回调带代次守卫:seq 过期的 row/progress 一律丢弃(S-1)。
    const onProgress = (p: Progress) => {
      if (seq !== lookupSeqRef.current) return;
      handleStreamProgress(p);
    };
    const onRow = (idx: number, result: RowResult) => {
      if (seq !== lookupSeqRef.current) return;
      handleStreamRow(idx, result);
    };
    setLoading(true);
    setError(null);
    setSkipped(null);
    setProgress(null);
    // #827:新一轮查询重置流式状态;旧 results 保留在屏上,直到第一条
    // row 到达才换成流式视图(与旧「查询中旧结果不清」行为一致)。
    pendingRowsRef.current.clear();
    streamTotalRef.current = 0;
    if (flushTimerRef.current != null) {
      clearTimeout(flushTimerRef.current);
      flushTimerRef.current = null;
    }
    setStreamRows(null);
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          const outcome = await fetcher(onProgress, onRow);
          // S-1:旧流迟到的 outcome 也不许覆盖新流的结果视图。
          if (seq === lookupSeqRef.current) applyOutcome(outcome, seq, fallbackKey);
          break;
        } catch (e) {
          // AbortError 已在 api 层转 code=timeout(U1 判例);若加用户取消,
          // 需让取消路径绕过 timeoutError。
          if ((e as ApiError).code === "no_sources") {
            setError({ key: "lookup.noSources" });
            break;
          }
          if (!isWarming503(e)) {
            setError(errorToBanner(e, fallbackKey));
            break;
          }
          if (await recheck()) {
            break;
          }
          if (attempt > 0) {
            setError(errorToBanner(e, fallbackKey));
            break;
          }
          // 503 与重拉之间门恰好开合 — 重试一次
        }
      }
    } finally {
      // S-1:旧流的收尾不清新流的占位视图/加载态(正条件而非 return,
      // 避免 finally 吞异常)。
      if (seq === lookupSeqRef.current) {
      setLoading(false);
      setProgress(null);
      // 流结束:占位视图退役,交还给 applyOutcome 已 setResults 的完整数组
      // (含 stream_truncated 时已回来的部分行——整体替换、不清空)。
      if (flushTimerRef.current != null) {
        clearTimeout(flushTimerRef.current);
        flushTimerRef.current = null;
      }
      pendingRowsRef.current.clear();
      setStreamRows(null);
      }
    }
  }, [recheck, applyOutcome, handleStreamProgress, handleStreamRow]);

  const handleQuery = useCallback((ips: string[]) => {
    setQueryIps(ips);
    return runLookup(
      (onProgress, onRow) => queryIpsStream(ips, onProgress, onRow),
      "lookup.queryFailed",
    );
  }, [runLookup]);

  // ?ip= 深链:挂载时自动查询一次。仅读一次参数,不随路由变化重复触发。
  // handleQueryRef 持挂载帧闭包(挂载时即最新);effect [] 只跑一次,
  // 无需 render 期写 ref(react-hooks/refs)也无 effect 内同步 setState。
  const deepLinkFiredRef = useRef(false);
  const handleQueryRef = useRef(handleQuery);
  useEffect(() => {
    if (deepLinkFiredRef.current) return;
    deepLinkFiredRef.current = true;
    const q = new URLSearchParams(window.location.search).get("ip");
    const ip = q && q.trim() ? q.trim() : null;
    if (ip != null) handleQueryRef.current([ip]);
  }, []);

  const handleUpload = (file: File) => {
    setQueryIps(null);   // 文件路径拿不到输入清单,占位行只显序号
    return runLookup(
      (onProgress, onRow) => uploadFileStream(file, onProgress, onRow),
      "lookup.uploadFailed",
    );
  };

  // #678 F1b:点相关键 = 键填回输入框 + 走现有查询流程(与 ?ip= 深链同一
  // 入口 handleQuery;输入框直写沿用 #845 pasteSample 的 #ips 直写法——textarea
  // 非受控)。修批 P2-3:文件 tab 下 #ips 不在 DOM,先同步切回文本 tab
  // (flushSync 保证重挂载完成后再回填),输入框与结果对得上;
  // 「替换 vs 新标签页」主会话裁定保持替换(任务书原文)。
  const handleRelatedKey = useCallback((key: string) => {
    if (tab !== "text") flushSync(() => setTab("text"));
    const el = document.getElementById("ips") as HTMLTextAreaElement | null;
    if (el) {
      el.value = key;
      el.focus();
    }
    void handleQuery([key]);
  }, [tab, handleQuery]);

  // #827:屏上表格行 = 流式视图(含 null 占位槽)或最终结果;
  // 头部计数/汇总/导出只按已回来的行(realRows)。
  const tableRows = streamRows ?? results;
  // 屏上这批行的代次:流式视图是当前这次查询的,最终结果是写进它的那次查询的
  const rowsSeq = streamRows !== null ? lastQuerySeq : resultsSeq;
  const realRows = tableRows.filter((r): r is RowResult => r !== null);
  const streamingNow = streamRows !== null;
  // #827 修批 P1-1:后端 row 事件的 idx 是展开后的地址序号(含 "/" 的行按
  // net.num_addresses 展开计数、无效行不占号——_cidr.py LazyExpansion /
  // _stream.py start_idx+i),不是输入行号;只在「行数 == 输入行数 且 无 "/"」
  // (每行恰好一址)时才拿输入清单当占位标签,否则退到 #N,宁少标不错标。
  // IPv6 文本规范化(同址不同写法)不算错位。
  const placeholderIps =
    streamingNow && queryIps !== null
      && queryIps.length === tableRows.length
      && queryIps.every((line) => !line.includes("/"))
    ? queryIps : undefined;

  // #845 空态给下一步(B3): IpInput 的 textarea 非受控(id=ips),直接写
  // value + 聚焦,把视线带回输入框。只在文本 tab 渲染(修批 P1-1 选法 a:
  // 文件 tab 下 #ips 不在 DOM,点了没反应、文案也失实——空态不渲染该分支,
  // 上传面板自带提示),因此无需切 tab 逻辑。
  const pasteSample = () => {
    const el = document.getElementById("ips") as HTMLTextAreaElement | null;
    if (!el) return;
    el.value = SAMPLE_IPS.join("\n");
    el.focus();
  };

  // #845 修批 P2-2:role=tab 对读屏用户承诺左右箭头切换(WAI-ARIA APG);
  // 两段来回,焦点跟随(roving tabindex:未选中段 tabIndex=-1)。
  const onTabKeyDown = (e: ReactKeyboardEvent, key: InputTab) => {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    e.preventDefault();
    const next: InputTab = key === "text" ? "file" : "text";
    setTab(next);
    document.getElementById(`lookup-tab-${next}`)?.focus();
  };

  return (
    <div className="space-y-6">
      {/* Input Section */}
      <section>
        <WarmupBanner />
        <div className="flex items-center gap-3">
          {/* #845 分段控件:选中实心填充,未选中描边;tab 语义补齐
              (旧样式与壳顶退役的单 tab 同貌,分不清谁在切换什么) */}
          <div className="flex gap-1" role="tablist" aria-label={t("lookup.tab.list")}>
            {(["text", "file"] as const).map((tabKey) => (
              <button
                key={tabKey}
                id={`lookup-tab-${tabKey}`}
                type="button"
                role="tab"
                aria-selected={tab === tabKey}
                aria-controls="lookup-tabpanel"
                tabIndex={tab === tabKey ? 0 : -1}
                onClick={() => setTab(tabKey)}
                onKeyDown={(e) => onTabKeyDown(e, tabKey)}
                className={`rounded-md px-4 py-2 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                  tab === tabKey
                    ? /* 修批 S-1:补 border 与未选中段同高(透明边) */ "border border-transparent bg-primary text-primary-foreground"
                    : "border border-zinc-700 text-muted-foreground hover:text-zinc-200"
                }`}
              >
                {tabKey === "text" ? t("lookup.tab.text") : t("lookup.tab.file")}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-3">
          {tab === "text" ? (
            <div className="fade-in" id="lookup-tabpanel" role="tabpanel" aria-labelledby="lookup-tab-text">
              <IpInput onQuery={handleQuery} loading={loading} progress={progress} disabled={warming} />
            </div>
          ) : (
            <div className="fade-in" id="lookup-tabpanel" role="tabpanel" aria-labelledby="lookup-tab-file">
              <FileUpload onUpload={handleUpload} loading={loading} progress={progress} disabled={warming} />
            </div>
          )}
        </div>
      </section>

      {/* Results Section */}
      <section>
        {/* #845 修批 P2-4:min-h-9 钉住头部行高——导出钮条件渲染(0 行不渲染),
            无此行高则 0 行(20px h2)与有行(36px 钮)之间头部上下跳 16px */}
        <div className="mb-3 flex min-h-9 items-center justify-between">
          <h2 className="text-sm font-medium text-zinc-400">
            {realRows.length > 0
              ? t("lookup.resultsCount", { n: realRows.length.toLocaleString() })
              : t("lookup.results")}
          </h2>
          {/* #845:0 行不渲染导出钮(旧版灰着,点击目标无意义) */}
          {realRows.length > 0 && <ExportCsv results={realRows} disabled={streamingNow} />}
        </div>

        {loading && progress && (
          <div className="mb-3 space-y-1.5">
            <div className="flex items-center justify-between text-sm">
              <span className="flex items-center gap-2 text-emerald-400">
                <svg className="h-3.5 w-3.5 animate-spin" viewBox="0 0 24 24" fill="none">
                  <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" />
                  <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                </svg>
                {t("lookup.lookingUp", { done: progress.done.toLocaleString(), total: progress.total.toLocaleString() })}
              </span>
              <span className="text-muted-foreground tabular-nums">
                {progress.total > 0 ? Math.round((progress.done / progress.total) * 100) : 0}%
              </span>
            </div>
            <div className="h-1 overflow-hidden rounded-full bg-zinc-800">
              <div
                className="h-full rounded-full bg-emerald-500 transition-all duration-300 ease-out"
                style={{ width: `${progress.total > 0 ? (progress.done / progress.total) * 100 : 0}%` }}
              />
            </div>
          </div>
        )}
        {loading && !progress && (
          <div className="mb-3 flex items-center gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/5 px-4 py-2 text-sm text-emerald-400">
            <svg className="h-3.5 w-3.5 animate-spin" viewBox="0 0 24 24" fill="none">
              <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" />
              <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
            </svg>
            {t("lookup.connecting")}
          </div>
        )}

        {error && (
          <div role="alert" className="mb-3 rounded-lg border border-red-400/30 bg-red-400/10 px-4 py-2 text-sm text-red-400">
            <div>
              {/* #1372:key_type_disabled 主行 {type} 占位 ← 信封 detail.key_type 的类型名 */}
              {error.typeKey != null
                ? t(error.key, { type: t(error.typeKey), Type: t(error.typeKey) })
                : t(error.key)}
              {error.retryAfter != null && (
                <span className="ml-2 text-red-300/80">
                  {t("lookup.error.retryAfterHint", { n: error.retryAfter })}
                </span>
              )}
            </div>
            {error.detail && (
              <div className="mt-1 break-all text-xs text-red-300/70">{error.detail}</div>
            )}
          </div>
        )}

        {skipped && (skipped.invalid > 0 || (skipped.truncated ?? 0) > 0 || (skipped.keyTypeDisabled ?? 0) > 0) && (
          <div className="mb-3 rounded-lg border border-amber-400/30 bg-amber-400/10 px-4 py-2 text-sm text-amber-400">
            {skipped.invalid > 0 && (
              <div>{t("csvExport.invalidLines", { n: skipped.invalid })}</div>
            )}
            {(skipped.truncated ?? 0) > 0 && (
              <div>{t("csvExport.truncatedLines", { n: skipped.truncated ?? 0 })}</div>
            )}
            {/* #1372:类型关闭跳过的行数(定稿句,不带类型名) */}
            {(skipped.keyTypeDisabled ?? 0) > 0 && (
              <div>{t("csvExport.keyTypeDisabledLines", { n: skipped.keyTypeDisabled ?? 0 })}</div>
            )}
          </div>
        )}

        {loading && tableRows.length === 0 ? (
          <div className="flex h-48 flex-col items-center justify-center gap-3 rounded-lg border border-zinc-800">
            <div className="h-5 w-5 animate-spin rounded-full border-2 border-emerald-500 border-t-transparent" />
            <span className="text-sm text-muted-foreground">{t("lookup.waiting")}</span>
          </div>
        ) : tableRows.length > 0 ? (
          // #1019:结果区错误边界——表格画不出来时只坏结果区,输入框、上传、
          // 横幅照常;新查询(代次变化)自动复位重试。
          <ErrorBoundary
            resetKey={lastQuerySeq}
            fallback={(error, reset) => <RegionErrorFallback error={error} reset={reset} />}
          >
            <ResultTable
              results={tableRows}
              placeholderIps={placeholderIps}
              streaming={streamingNow}
              onRelatedKeyQuery={handleRelatedKey}
              // #2195 P3:屏上这批行的代次;ResultTable 在它变化时回第 1 页
              querySeq={rowsSeq}
            />
          </ErrorBoundary>
        ) : (
          // #845 空态给下一步(B3):不止「暂无结果」,给文案 + 粘贴示例钮;
          // 修批 P1-1 选法 (a):只在文本 tab 渲染,文件 tab 不出空态
          // (上传面板自带提示);修批 P2-1:text-muted-foreground(4.5:1)
          tab === "text" && (
            <div className="flex h-48 flex-col items-center justify-center gap-3 rounded-lg border border-zinc-800 text-sm text-muted-foreground">
              <span>{t("lookup.empty.hint")}</span>
              <button
                type="button"
                onClick={pasteSample}
                className="rounded-lg border border-zinc-700 px-4 py-2 text-sm font-medium text-zinc-300 transition-colors hover:bg-zinc-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {t("lookup.empty.pasteSample")}
              </button>
            </div>
          )
        )}
      </section>

      <Modal
        open={csvModal?.open ?? false}
        title={t("csvExport.modalTitle")}
        onClose={() => setCsvModal(null)}
      >
        <p>{t("csvExport.modalBody", { n: csvModal?.count ?? 0 })}</p>
        {csvModal && csvModal.invalid > 0 && (
          <p className="mt-2 text-xs text-amber-400">
            {t("csvExport.invalidLines", { n: csvModal.invalid })}
          </p>
        )}
        {csvModal && (csvModal.truncated ?? 0) > 0 && (
          <p className="mt-2 text-xs text-amber-400">
            {t("csvExport.truncatedLines", { n: csvModal.truncated ?? 0 })}
          </p>
        )}
      </Modal>
    </div>
  );
}
