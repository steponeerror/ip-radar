import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import App from "./App";
import { applyInitialTheme } from "./theme";
import { I18nProvider } from "./i18n/I18nProvider";
import { AppErrorFallback, ErrorBoundary } from "./components/ErrorBoundary";

// 首帧渲染前决定主题:手选过按手选,没手选跟系统 prefers-color-scheme(#837;默认暗色)
applyInitialTheme();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <I18nProvider>
      {/* #1019 应用级错误边界:最后一道防线,保证不出现空白页。放在
          I18nProvider 里面,兜底卡片的文案才能走翻译。 */}
      <ErrorBoundary fallback={(error) => <AppErrorFallback error={error} />}>
        <App />
      </ErrorBoundary>
    </I18nProvider>
  </StrictMode>
);

// T2 CI 级证红探针(#1287 验收四):判据见 backend/ipdb/_api_models.py:170-183。
