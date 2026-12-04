import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import App from "./App";
import { applyInitialTheme } from "./theme";
import { I18nProvider } from "./i18n/I18nProvider";

// 首帧渲染前决定主题:手选过按手选,没手选跟系统 prefers-color-scheme(#837;默认暗色)
applyInitialTheme();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <I18nProvider>
      <App />
    </I18nProvider>
  </StrictMode>
);
