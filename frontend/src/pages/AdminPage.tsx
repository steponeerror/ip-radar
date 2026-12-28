import { useCallback, useState, type FormEvent, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { useI18n } from "../i18n";
import { useAdminSession, type LoginOutcome } from "../admin/AdminSession";
import { useAdminRoute, type AdminTabId, type ArchiveView, type LedgerFilter } from "../admin/useAdminRoute";
import { TaskProvider } from "../tasks/TaskProvider";
import { useTasks } from "../tasks/useTasks";
import { BatchPanel } from "../admin/BatchPanel";
import { BatchMiniBar } from "../admin/BatchMiniBar";
import KeysSection from "../admin/KeysSection";
import SourcesPage from "./SourcesPage";
import OpsPage from "./OpsPage";
import SettingsPage from "./SettingsPage";
import ExportPage from "./ExportPage";
import { ThemeToggle } from "../components/ThemeToggle";
import { LocaleSwitcher } from "../components/LocaleSwitcher";
import type { AdminUserRead } from "../api";

// 错误人话化(#885 D2,规范 D-05「禁裸抛错误 code:人话化 + title 保原文」、
// B2 错误三件套「出了什么 + 为什么 + 下一步」):信封 message 一律不原样上屏,
// 唯一例外 admin_disabled(503 配置错,那条 message 本身就是给运维的可操作句,
// 翻译反而丢信息,#885 修批 P2-2)。fastapi-users 凭据错抛
// HTTPException(400, detail=ErrorCode.LOGIN_BAD_CREDENTIALS)——detail 是库
// 枚举成员,后端 _http_error_handler 现把它翻成 "LOGIN_BAD_CREDENTIALS: email
// or password is incorrect"(原码 + 可读句,#885 修批 P1-1;后端表在
// backend/main.py 的 _LOGIN_DETAIL_MESSAGE——改那边必须同步这边,同一契约
// 两端,backend/tests/auth/test_login.py 与本文件夹具数组各钉一端)。识别式
// 按原码子串,其余未识别形态(422 validation_error 等)兜底通用句 + 原文进 title。
const BAD_CREDENTIALS_RE = /LOGIN_BAD_CREDENTIALS/;

function loginErrorText(t: (k: string, v?: Record<string, string | number>) => string, r: LoginOutcome): { text: string; title?: string } {
  if (r.ok) return { text: "" };
  if (r.code === "rate_limited") {
    return r.retryAfter != null
      ? { text: t("admin.loginRateLimited", { seconds: r.retryAfter }) }
      : { text: t("admin.loginErrorGeneric") };
  }
  // admin_disabled(503,后端 require_admin_configured):message 是给运维的
  // 可操作句("admin not configured: set IP_RADAR_ADMIN_PASSWORD and restart"),
  // 原样上屏(修批 P2-2:兜底「稍后重试」对永久性配置错误是错的下一步,
  // 390 触屏也看不到 title 里的原文)
  if (r.code === "admin_disabled") return { text: r.message, title: r.message };
  if (r.message && BAD_CREDENTIALS_RE.test(r.message)) {
    return { text: t("admin.loginBadCredentials"), title: r.message };
  }
  return { text: t("admin.loginErrorGeneric"), title: r.message };
}

// 登录后的顶 tab 壳：品牌行(h1 + email/登出)→ sticky tab bar →
// 当前 tab 内容直出(无包裹 section/h3，各组件自带标题)。
// TaskProvider 包在整壳外层(见 AdminPage)：tasks tab 与 SourcesPage 的
// 进度徽章共用任务上下文，切 tab 不卸载 provider。
// tab 顺序 = 使用频率：Sources → API Keys → Tasks → 运营(P4 票 #136,
// 99 行预留位启用;轮次/裁决/台账/判例恒 admin 面)→ 设置(#815 PR①:
// 供应商/模型/通知三张子页,PR① 先挂通知),默认 Sources。
// tab 与子页记地址栏(#815 PR①:useAdminRoute,?tab=&sub=,刷新不丢、
// 可发链接;未知值回落缺省并 replaceState 改写成规范形)。
type AdminTab = AdminTabId; // 真源 = useAdminRoute(S-4,#817 评审):tsc 在 goTo(id) 处抓漂移

function AdminShell({ user, onLogout, onUnauthorized }: {
  user: AdminUserRead;
  onLogout: () => void;
  onUnauthorized: () => void;
}) {
  const { t } = useI18n();
  const { tasks, batch } = useTasks();
  // 地址栏即路由(#815 PR①):tab/sub/anchor/goTo 全归 hook,本地 tab state 拆除
  const { tab, sub, anchor, report, view, filter, goTo } = useAdminRoute();
  const goOps = useCallback((id: string) => goTo("ops", id), [goTo]);
  // 档案报告深链(档案页第 1 步):打开/返回都写地址栏,刷新可回;view 保留
  // (#961 修批第 1 条:返回报告列表清 report 参数保留 view);filter 同携
  // (修批 S-11:从报告返回后历史执行筛选不再掉回「全部」)
  const goOpsReport = useCallback((name: string | null) => goTo("ops", "archive", undefined, name, view, filter), [goTo, view, filter]);
  // 档案视图切换(#961 修批第 1 条):选中进地址栏(?view=;null = 报告,清参数)
  const goOpsView = useCallback((v: string | null) => goTo("ops", "archive", undefined, undefined, (v as ArchiveView | null)), [goTo]);
  // 历史执行筛选(T4):chips 选中进地址栏(?filter=;null = 全部不写参数);
  // 只对 view=ledger 有意义,切筛选时 view 恒写 ledger(筛选只在历史执行)
  const goOpsLedgerFilter = useCallback((f: string | null) => goTo("ops", "archive", undefined, undefined, "ledger", (f as LedgerFilter | null)), [goTo]);
  const goSettings = useCallback((id: string) => goTo("settings", id), [goTo]);
  // #1372:源管理页类型页签接地址栏(照 ops/settings 先例;IP 页签 = sub 空,
  // goTo("sources") 不写 sub 参数)
  const goSources = useCallback((id: string) => goTo("sources", id), [goTo]);
  // 票 #142:ops 轮在飞(任务链 running)→ ops nav tab 红点;不看运营页
  // 也能知道 agent 在跑(轮次可观察性入口,驾驶舱面的壳层信号灯)。
  const opsRunning = tasks.some((tk) => tk.source === "ops" && tk.state === "running");

  const tabBtn = (id: AdminTab) =>
    `rounded-md px-4 py-2 text-sm font-medium transition-colors ${
      tab === id ? "bg-zinc-800 text-emerald-400" : "text-muted-foreground hover:text-zinc-300"
    }`;

  const tabs: Array<{ id: AdminTab; key: "admin.tab.sources" | "admin.tab.keys" | "admin.tab.tasks" | "admin.tab.ops" | "admin.tab.settings" | "admin.tab.export" }> = [
    { id: "sources", key: "admin.tab.sources" },
    { id: "keys", key: "admin.tab.keys" },
    { id: "tasks", key: "admin.tab.tasks" },
    { id: "ops", key: "admin.tab.ops" },
    { id: "settings", key: "admin.tab.settings" },
    { id: "export", key: "admin.tab.export" },
  ];

  // #843:顶 tab 补齐 WAI-ARIA tabs 半套语义(同 #847 给公开页分段控件做的
  // 形状):tab/tabpanel 用 id 互指(aria-controls/aria-labelledby),
  // roving tabindex(活动 tab 0、其余 -1)+ 左右箭头在 tab 间移动。
  // 自动激活范式:焦点落到哪片,选中就切到哪片(goTo 同时改地址栏)。
  const onTabKeyDown = (e: ReactKeyboardEvent, id: AdminTab) => {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    e.preventDefault();
    const idx = tabs.findIndex((tb) => tb.id === id);
    const delta = e.key === "ArrowRight" ? 1 : -1;
    const next = tabs[(idx + delta + tabs.length) % tabs.length]; // 越界回绕
    document.getElementById(`admin-tab-${next.id}`)?.focus();
    goTo(next.id);
  };
  // tabpanel 双属性打包(五个面板同款不漂移);非活动面板不渲染(现状保留)
  const panelProps = (id: AdminTab) => ({
    role: "tabpanel" as const,
    id: `admin-panel-${id}`,
    "aria-labelledby": `admin-tab-${id}`,
  });

  return (
    <div>
      {/* 品牌行(#808 排版修复):flex-wrap —— 窄屏 390px 下原来 h1 折三行、
          「退出登录」被挤成竖排一字一行;nowrap/truncate + 收缩禁用后整行
          两行内收敛,email 超长截断(title 保原文)。 */}
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <h1 className="whitespace-nowrap text-xl font-bold tracking-tight text-zinc-100">{t("admin.title")}</h1>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <div className="flex shrink-0 items-center gap-2">
            <ThemeToggle />
            <LocaleSwitcher />
          </div>
          <span className="max-w-[10rem] truncate text-sm text-muted-foreground sm:max-w-none" title={user.email}>{user.email}</span>
          <button
            type="button"
            onClick={onLogout}
            className="shrink-0 whitespace-nowrap rounded-md border border-zinc-700 px-3 py-1.5 text-sm text-zinc-300 transition-colors hover:border-red-500/50 hover:text-red-400"
          >
            {t("admin.logout")}
          </button>
        </div>
      </div>
      {/* sticky 长源列表滚动时 tab 常驻 */}
      <nav className="sticky top-0 z-10 mt-6 bg-zinc-950/90 backdrop-blur">
        <div role="tablist" aria-label={t("admin.tabs.label")} className="flex gap-1 rounded-lg bg-zinc-900 p-1 sm:inline-flex">
          {tabs.map(({ id, key }) => (
            <button
              key={id}
              type="button"
              role="tab"
              id={`admin-tab-${id}`}
              aria-selected={tab === id}
              aria-controls={`admin-panel-${id}`}
              tabIndex={tab === id ? 0 : -1} // roving tabindex(#843)
              className={tabBtn(id)}
              onClick={() => goTo(id)}
              onKeyDown={(e) => onTabKeyDown(e, id)}
            >
              {t(key)}
              {id === "ops" && opsRunning && (
                /* #842 H3:红点原 aria-hidden 且无文字,读屏拿不到「运营轮进行中」;
                   去 aria-hidden(空节点读屏不念,不误导),另补 sr-only 文字承状态 */
                <>
                  <span
                    title={t("admin.tab.opsRunning")}
                    className="ml-1.5 inline-block h-1.5 w-1.5 animate-pulse rounded-full bg-red-500 align-middle"
                  />
                  <span className="sr-only">{t("admin.tab.opsRunning")}</span>
                </>
              )}
            </button>
          ))}
        </div>
        <BatchMiniBar onOpen={() => goTo("tasks")} />
      </nav>
      <div className="mt-6">
        {tab === "sources" && (
          <div {...panelProps("sources")}>
            <SourcesPage tasks={tasks} batch={batch} sub={sub} onSubChange={goSources} onUnauthorized={onUnauthorized} />
          </div>
        )}
        {tab === "keys" && (
          <div {...panelProps("keys")}><KeysSection onUnauthorized={onUnauthorized} /></div>
        )}
        {tab === "tasks" && (
          <div {...panelProps("tasks")}><BatchPanel onUnauthorized={onUnauthorized} /></div>
        )}
        {/* 第四 tab 运营(P4):轮次触发/待审条目四键审阅/历史/规则/报告,分级自动化(ADR 0006;集外仅立项)。
            #815 PR①:子页接地址栏(sub/onSubChange),子页导航换共用 SubNav */}
        {tab === "ops" && (
          <div {...panelProps("ops")}><OpsPage sub={sub} report={report} view={view} filter={filter} onSubChange={goOps} onReportChange={goOpsReport} onViewChange={goOpsView} onFilterChange={goOpsLedgerFilter} onUnauthorized={onUnauthorized} /></div>
        )}
        {/* 第五 tab 设置(#815 PR②):供应商/模型/通知三张子页;anchor = #pid 锚点
            (模型页「去供应商页填」跨页跳转),goTo 原样透传(带 anchor 参数) */}
        {tab === "settings" && (
          <div {...panelProps("settings")}>
            <SettingsPage sub={sub} anchor={anchor} onSubChange={goSettings} onUnauthorized={onUnauthorized} goTo={goTo} />
          </div>
        )}
        {/* 第六 tab 导出(#2135 U3):按需下载情报清单(超管面);无子页 */}
        {tab === "export" && (
          <div {...panelProps("export")}><ExportPage onUnauthorized={onUnauthorized} /></div>
        )}
      </div>
    </div>
  );
}

export default function AdminPage() {
  const { t } = useI18n();
  const { user, loading, login, logout, handleUnauthorized } = useAdminSession();
  const [email, setEmail] = useState(""); // 值不预填(提交值须本人输入);#885:账号标识经 placeholder 明示,是 MANUAL 已公开的默认账号(admin@ipradar.local,T2 裁定);自定 IP_RADAR_ADMIN_EMAIL 的部署看到的提示是默认账号(已知边界,CHANGELOG 有记)
  const [password, setPassword] = useState("");
  const [error, setError] = useState<{ text: string; title?: string } | null>(null);
  // #885:空值就地提示(HIG entering-data「Dynamically validate field values」),不发请求
  const [emailHint, setEmailHint] = useState(false);
  const [passwordHint, setPasswordHint] = useState(false);
  const [busy, setBusy] = useState(false);

  if (loading) return <div className="py-20 text-center text-sm text-muted-foreground">{t("sources.pageLoading")}</div>;

  if (user) {
    return (
      <TaskProvider onUnauthorized={handleUnauthorized}>
        <AdminShell user={user} onLogout={() => { logout(); }} onUnauthorized={handleUnauthorized} />
      </TaskProvider>
    );
  }

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setError(null);
    const hasEmail = email.trim() !== "";
    const hasPassword = password !== "";
    setEmailHint(!hasEmail);
    setPasswordHint(!hasPassword);
    if (!hasEmail || !hasPassword) return; // 空值不发请求,就地提示
    setBusy(true);
    const r = await login(email.trim(), password);
    if (!r.ok) setError(loginErrorText(t, r));
    setBusy(false);
  };

  return (
    <div>
      {/* 品牌行落在 AdminPage(admin-main.tsx 只留框)——登录态与登录后壳同头;
          右缘常驻主题/语言切换器(独立文档无公开页导航可借,恢复/写入共享 localStorage) */}
      {/* 品牌行(#808 同 AdminShell:wrap + nowrap,窄屏不折行) */}
      <div className="mb-6 flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <h1 className="whitespace-nowrap text-xl font-bold tracking-tight text-zinc-100">{t("admin.title")}</h1>
        <div className="flex shrink-0 items-center gap-2">
          <ThemeToggle />
          <LocaleSwitcher />
        </div>
      </div>
      <div className="mx-auto mt-10 max-w-sm">
        <form onSubmit={onSubmit} className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-6">
          <label className="block text-xs text-muted-foreground" htmlFor="admin-email">{t("admin.email")}</label>
          {/* #885 E5:autoFocus 属性选型——登录表单是登出态整页直出挂载(非弹窗),
              挂载即聚焦一步到位,无需 effect/focus 库;Tab 不再先穿过头部按钮 */}
          <input
            id="admin-email"
            type="email"
            autoComplete="username"
            placeholder="admin@ipradar.local"
            autoFocus
            aria-invalid={emailHint || undefined}
            aria-describedby={emailHint ? "admin-email-hint" : undefined}
            value={email}
            onChange={(e) => { setEmail(e.target.value); setEmailHint(false); setError(null); }}
            className="mt-1 w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-200 placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          />
          {emailHint && <p id="admin-email-hint" role="alert" className="mt-1 text-xs text-red-400">{t("admin.emailRequired")}</p>}
          <label className="mt-4 block text-xs text-muted-foreground" htmlFor="admin-password">{t("admin.password")}</label>
          <input
            id="admin-password"
            type="password"
            autoComplete="current-password"
            aria-invalid={passwordHint || undefined}
            aria-describedby={passwordHint ? "admin-password-hint" : undefined}
            value={password}
            onChange={(e) => { setPassword(e.target.value); setPasswordHint(false); setError(null); }}
            className="mt-1 w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          />
          {passwordHint && <p id="admin-password-hint" role="alert" className="mt-1 text-xs text-red-400">{t("admin.passwordRequired")}</p>}
          {error && <p role="alert" title={error.title} className="mt-3 text-xs text-red-400">{error.text}</p>}
          <button
            type="submit"
            disabled={busy}
            className="mt-4 w-full rounded-lg bg-emerald-500 px-5 py-2 text-sm font-semibold text-zinc-950 transition-colors hover:bg-emerald-600 active:scale-[0.98] disabled:opacity-50"
          >
            {t("admin.login")}
          </button>
        </form>
      </div>
    </div>
  );
}
