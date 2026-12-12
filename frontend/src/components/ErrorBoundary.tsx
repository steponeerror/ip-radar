import { Component, useState, type ErrorInfo, type ReactNode } from "react";
import { useI18n } from "../i18n";

// #1019 前端错误边界:任何一块内容显示出错时只坏那一块,其余照常可用。
// 交互借鉴 Grafana AppErrorBoundary(通用说明 + 可展开的错误详情 + 重试动作);
// 借鉴源本次没读到(GitHub contents API 对三个候选路径都回 404,见 work-log),
// 按 React 官方错误边界写法实现,三个动作保留。

interface ErrorBoundaryProps {
  children: ReactNode;
  // fallback 拿到错误对象和手动复位函数,由调用方决定展示形态。
  fallback: (error: Error, reset: () => void) => ReactNode;
  // 复位钥匙:调用方把「这轮内容换了」的信号(如查询代次、行展开态)传进来,
  // 值一变就清掉错误状态、重新渲染子内容。不清 keys/挂依赖数组,纯派生。
  resetKey?: unknown;
}

interface ErrorBoundaryState {
  error: Error | null;
  prevResetKey: unknown;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null, prevResetKey: this.props.resetKey };

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return { error };
  }

  // resetKey 复位选 getDerivedStateFromProps(渲染期派生)而不是 effect 里
  // setState:钥匙变化与清错误是同一次渲染内的纯派生,不会多出一帧错误画面,
  // 也不会触发 react-hooks/set-state-in-effect 一类规则;与 ResultTable 里
  // 「prop 变化时调 state」的 render-time adjust 先例同一路数。
  static getDerivedStateFromProps(
    props: ErrorBoundaryProps,
    state: ErrorBoundaryState,
  ): Partial<ErrorBoundaryState> | null {
    if (props.resetKey !== state.prevResetKey) {
      return { error: null, prevResetKey: props.resetKey };
    }
    return null;
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    // 纯本地项目,不做上报;留控制台证据方便定位是哪块内容、哪段堆栈。
    console.error("ErrorBoundary caught:", error, info.componentStack);
  }

  reset = () => {
    this.setState({ error: null });
  };

  render() {
    if (this.state.error !== null) {
      return this.props.fallback(this.state.error, this.reset);
    }
    return this.props.children;
  }
}

// 区块级现成兜底:一行看得懂的说明 + 「重试」。用在结果区和行展开处。
// error 进 props 但不展示(区块级提示不露堆栈;错误本身由 componentDidCatch 记进控制台)。
export function RegionErrorFallback({ reset }: { error: Error; reset: () => void }) {
  const { t } = useI18n();
  return (
    <div
      className="flex items-center justify-between gap-3 rounded-lg border border-red-400/30 bg-red-400/10 px-4 py-2 text-sm text-red-400"
    >
      {/* #1019 修批 P2-2:role=alert 挪到纯文字节点(挂在含按钮的容器上,屏幕
          阅读器会连按钮标签一起播报,先例 ResultTable #852 注释) */}
      <span role="alert">{t("errorBoundary.region")}</span>
      {/* #1019 修批 P1-1:悬停不压暗底色(容器已铺 bg-red-400/10,按钮再叠一层
          同色浅色模式文字对比度掉到 4.5:1 以下),改走边框加深 */}
      <button
        type="button"
        onClick={reset}
        className="rounded-md border border-red-400/40 px-3 py-1 text-xs font-medium text-red-300 transition-colors hover:border-red-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        {t("errorBoundary.retry")}
      </button>
    </div>
  );
}

// 应用级现成兜底:整页说明卡 + 重新加载 + 可展开的错误详情(默认收起)。
export function AppErrorFallback({ error }: { error: Error }) {
  const { t } = useI18n();
  const [showDetails, setShowDetails] = useState(false);
  return (
    <div
      className="mx-auto my-24 max-w-md space-y-4 rounded-lg border border-zinc-800 bg-zinc-900 p-6 text-center"
    >
      {/* #1019 修批 P2-2:role=alert 挪到纯文字节点(应用级卡展开还会把整段
          堆栈连着播报) */}
      <p role="alert" className="text-sm text-zinc-300">{t("errorBoundary.app")}</p>
      <div>
        <button
          type="button"
          onClick={() => window.location.reload()}
          className="rounded-lg border border-zinc-700 px-4 py-2 text-sm font-medium text-zinc-300 transition-colors hover:bg-zinc-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {t("errorBoundary.reload")}
        </button>
      </div>
      <div>
        <button
          type="button"
          onClick={() => setShowDetails(!showDetails)}
          aria-expanded={showDetails}
          aria-controls="app-error-details"
          className="text-xs text-muted-foreground transition-colors hover:text-zinc-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {showDetails ? t("errorBoundary.hideDetails") : t("errorBoundary.details")}
        </button>
        {showDetails && (
          <pre id="app-error-details" className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-md bg-zinc-950 p-3 text-left text-xs text-muted-foreground">
            {error?.stack ?? String(error)}
          </pre>
        )}
      </div>
    </div>
  );
}
