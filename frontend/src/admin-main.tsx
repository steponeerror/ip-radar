import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import AdminPage from "./pages/AdminPage";
import { applyInitialTheme } from "./theme";
import { I18nProvider } from "./i18n/I18nProvider";

// 首帧渲染前决定主题:手选过按手选,没手选跟系统 prefers-color-scheme(#837;默认暗色)
applyInitialTheme();

// 独立管理文档(admin.html 入口):无 Layout/导航/DbStatusBar/横幅,
// 只留最小全屏框 —— 品牌行/登录卡/tab 壳由 AdminPage 自渲染(登录态与
// 登录后壳共用同一品牌头)。与 main.tsx 共享 I18n/主题恢复。
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <I18nProvider>
      <div className="dot-grid min-h-screen">
        <div className="mx-auto max-w-6xl px-4 py-8">
          <AdminPage />
        </div>
      </div>
    </I18nProvider>
  </StrictMode>
);
