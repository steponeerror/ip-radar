import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, fireEvent, waitFor } from "@testing-library/react";
import AdminPage from "../AdminPage";
import { getTasks } from "../../api";
import { renderWithI18n } from "../../test/i18nTestUtils";

// Controller-amended mock sequence (Task 2 backend contract):
//   me(401) → login(204, NO body — cookie session) → me(200 {email})
// Task 9:登录后的壳内挂 TaskProvider(SSE)+ SourcesPage(manage)+
// KeysSection + BatchPanel —— 数据层函数在模块 mock 中接管,fetch 只服务会话流。
// Task:admin 控制台改顶 tab 壳(tab 范式):Sources 默认 / API Keys / Tasks,
// 品牌行 h1 + email/登出,sticky tab bar;eval 区已删(从未存在)。
const mockFetch = vi.fn();
vi.stubGlobal("fetch", mockFetch);

vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    getTasks: vi.fn().mockResolvedValue({ tasks: [], batch: null }),
    subscribeTasks: vi.fn(() => () => {}),
    getSources: vi.fn().mockResolvedValue([]),
    // #1372:类型总开关(缺省全开;开关在 GET 完成后才渲染)
    getKeyTypes: vi.fn().mockResolvedValue({ enabled: { domain: true, url: true, hash: true } }),
    setKeyTypeEnabled: vi.fn().mockResolvedValue({ enabled: { domain: true, url: true, hash: true } }),
    fetchEvalModel: vi.fn().mockResolvedValue(null),
    listAdminKeys: vi.fn().mockResolvedValue([]),
    startOpsRound: vi.fn(),
    listOpsPackages: vi.fn().mockResolvedValue([]),
    readOpsPackage: vi.fn(),
    readOpsLedgerRecords: vi.fn().mockResolvedValue({ records: [], other_records: [], fold_groups: [], aggregates: {}, n: 0 }),
    readOpsRoundsSummary: vi.fn().mockResolvedValue({ rounds: {} }),
    listOpsPrecedents: vi.fn().mockResolvedValue([]),
    readOpsPrecedent: vi.fn(),
    postOpsRuling: vi.fn(),
    exportOpsPrecedents: vi.fn(),
    // #2135 U3:导出页状态拉取接管(无表形态,页面只渲染状态行)
    getExportStatus: vi.fn().mockResolvedValue({
      available: false, error: null, last_attempt: null, table: null,
      retained: [], retained_bytes: 0, keep_days: 7, max_bytes: 0,
      retention_over_cap: false, counts: null,
    }),
    getOpsItems: vi.fn().mockResolvedValue([]),
    readOpsItem: vi.fn(),
    postOpsReview: vi.fn(),
    // #815 PR①:设置页深链用例会挂载通知子页(OpsNotifySection 从运营页搬入)
    listAlertChannels: vi.fn().mockResolvedValue([]),
    // #815 PR②:缺省子页用例落供应商页(agent config 拉取接管)
    getOpsAgentConfig: vi.fn().mockResolvedValue({
      model_health: "zai-coding-cn/glm-5.3-flash",
      model_discover: "zai-coding-cn/glm-5.3",
      api_keys: {},
      tool_keys: {},
      catalog: {},
      catalog_source: "dynamic",
    }),
  };
});

beforeEach(() => {
  mockFetch.mockReset();
  // 地址栏 hook(#815 PR①)读真实 location:上一用例的地址会漏进来
  // (setup 的 cleanup 只卸载组件,不重置 location),每用例前重置
  window.history.replaceState(null, "", "/admin");
});

const me401 = { ok: false, status: 401 };
const me200 = { ok: true, status: 200, json: async () => ({ id: "u1", email: "admin@ipradar.local" }) };

describe("AdminPage", () => {
  it("shows brand heading + login form when logged out, then enters the tabbed admin shell on success", async () => {
    mockFetch
      .mockResolvedValueOnce(me401)        // /api/users/me — anonymous
      .mockResolvedValueOnce({ ok: true, status: 204 }) // login: cookie session, no body
      .mockResolvedValueOnce(me200);       // re-fetch me after login
    renderWithI18n(<AdminPage />);
    const email = await screen.findByLabelText("Email");
    // 品牌行落在 AdminPage 登录态(admin-main.tsx 不再渲染 h1)
    expect(screen.getByRole("heading", { level: 1, name: "Admin" })).toBeTruthy();
    expect(email).toHaveValue(""); // 值不预填(提交值须本人输入);placeholder 明示的是 MANUAL 已公开的默认账号(#885 P2-3 口径)
    fireEvent.change(email, { target: { value: "admin@ipradar.local" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "x".repeat(12) } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    expect(screen.getByRole("tab", { name: "Sources" })).toBeTruthy();
    expect(mockFetch).toHaveBeenNthCalledWith(2, "/api/auth/jwt/login", expect.objectContaining({
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
    }));
  });

  it("enters the shell directly when the session cookie is valid", async () => {
    mockFetch.mockResolvedValueOnce(me200);
    renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    expect(screen.queryByLabelText("Password")).toBeNull();
  });

  it("logged-in shell: header row (brand/email/sign-out) + tabs; default = Sources only, Keys tab swaps", async () => {
    mockFetch.mockResolvedValueOnce(me200);
    renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    // 头排:h1 品牌 + email + Sign out 同排
    expect(screen.getByRole("heading", { level: 1, name: "Admin" })).toBeTruthy();
    expect(screen.getByText("admin@ipradar.local")).toBeTruthy();
    // 六个顶 tab(Sources → API Keys → Tasks → 运营(ops) → Settings → 导出),默认选中 sources(#2135 U3 加第六 tab)
    const tabSources = screen.getByRole("tab", { name: "Sources" });
    const tabKeys = screen.getByRole("tab", { name: "API Keys" });
    expect(screen.getByRole("tab", { name: "Tasks" })).toBeTruthy();
    expect(tabSources).toHaveAttribute("aria-selected", "true");
    expect(tabKeys).toHaveAttribute("aria-selected", "false");
    // 默认 tab 内容:SourcesPage manage 挂载(空列表 → 无源文案),
    // keys 内容(Create key)不在 DOM —— 非活动 tab 不渲染
    await screen.findByText(/no sources discovered/i);
    expect(screen.queryByRole("button", { name: "Create key" })).toBeNull();
    // eval 从未存在,任何 tab 态都不得出现
    expect(screen.queryByText("Eval")).toBeNull();
    // 切到 API Keys:Create key 出现,sources 内容消失
    fireEvent.click(tabKeys);
    expect(await screen.findByRole("button", { name: "Create key" })).toBeTruthy();
    expect(screen.queryByText(/no sources discovered/i)).toBeNull();
    expect(screen.getByRole("tab", { name: "API Keys" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByText("Eval")).toBeNull();
    // 切到 Tasks:其余 tab 内容全部让位
    fireEvent.click(screen.getByRole("tab", { name: "Tasks" }));
    expect(screen.queryByRole("button", { name: "Create key" })).toBeNull();
    expect(screen.queryByText(/no sources discovered/i)).toBeNull();
  });

  // #843:顶 tab 补齐 WAI-ARIA tabs 半套语义——aria-controls/tabpanel 互指、
  // roving tabindex(活动 0 / 其余 -1)、左右箭头移动且自动激活(越界回绕)。
  it("top tabs: aria-controls + tabpanel + roving tabindex + arrow keys (#843)", async () => {
    mockFetch.mockResolvedValueOnce(me200);
    renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    const tabSources = screen.getByRole("tab", { name: "Sources" });
    const tabKeys = screen.getByRole("tab", { name: "API Keys" });
    // #2135 U3:export 排在末位,左箭头回绕到末位 tab 变成回绕到 export
    const tabExport = screen.getByRole("tab", { name: "Export" });
    // tab/tabpanel id 互指;roving tabindex:活动 tab 0、其余 -1
    expect(tabSources).toHaveAttribute("id", "admin-tab-sources");
    expect(tabSources).toHaveAttribute("aria-controls", "admin-panel-sources");
    expect(tabSources).toHaveAttribute("tabindex", "0");
    expect(tabKeys).toHaveAttribute("tabindex", "-1");
    const panel = screen.getByRole("tabpanel");
    expect(panel).toHaveAttribute("id", "admin-panel-sources");
    expect(panel).toHaveAttribute("aria-labelledby", "admin-tab-sources");
    // 左箭头回绕到末位 tab(现在是 export,#2135 U3;自动激活:焦点落哪选哪,goTo 同步改地址栏)
    fireEvent.keyDown(tabSources, { key: "ArrowLeft" });
    await waitFor(() => expect(tabExport).toHaveAttribute("aria-selected", "true"));
    expect(document.activeElement).toBe(tabExport);
    expect(screen.getByRole("tabpanel")).toHaveAttribute("id", "admin-panel-export");
    // 地址栏同步(#843 评审修批 P2-3):箭头自动激活随 goTo 写 ?tab=
    expect(window.location.search).toBe("?tab=export");
    // 从末位 export 右箭头回绕回首 tab
    fireEvent.keyDown(tabExport, { key: "ArrowRight" });
    await waitFor(() => expect(tabSources).toHaveAttribute("aria-selected", "true"));
    expect(window.location.search).toBe(""); // sources 是缺省 tab,规范形不带 tab= (#815)
    fireEvent.keyDown(tabSources, { key: "ArrowRight" });
    await waitFor(() => expect(tabKeys).toHaveAttribute("aria-selected", "true"));
    expect(document.activeElement).toBe(tabKeys);
    expect(window.location.search).toBe("?tab=keys");
    // 无关键不切换
    fireEvent.keyDown(tabKeys, { key: "ArrowDown" });
    expect(tabKeys).toHaveAttribute("aria-selected", "true");
  });

  // #2135 U3:第六顶 tab 导出;点击切换写 ?tab=export,面板 id admin-panel-export
  it("sixth tab Export: click selects it, writes ?tab=export and mounts the export panel", async () => {
    mockFetch.mockResolvedValueOnce(me200);
    renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    const tabExport = screen.getByRole("tab", { name: "Export" });
    expect(tabExport).toHaveAttribute("id", "admin-tab-export");
    expect(tabExport).toHaveAttribute("aria-controls", "admin-panel-export");
    fireEvent.click(tabExport);
    await waitFor(() => expect(tabExport).toHaveAttribute("aria-selected", "true"));
    expect(window.location.search).toBe("?tab=export");
    expect(screen.getByRole("tabpanel")).toHaveAttribute("id", "admin-panel-export");
  });

  it("running batch shows sticky mini progress bar on any tab; click jumps to Tasks", async () => {
    vi.mocked(getTasks).mockResolvedValueOnce({
      tasks: [{ id: "t1", source: "firehol_level2", host: null, state: "downloading", error: null, batch_id: "b1", received: 500000, total: 1000000 }],
      batch: { id: "b1", state: "running", done: 3, total: 12 },
    });
    mockFetch.mockResolvedValueOnce(me200);
    renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    // 默认 sources tab 上,迷你进度条常驻(sticky 区)
    const mini = await screen.findByText(/Updating 3\/12/);
    // 点击 → 跳任务 tab,完整 BatchPanel(暂停按钮)在场
    fireEvent.click(mini.closest("button")!);
    expect(screen.getByRole("tab", { name: "Tasks" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("button", { name: "Pause" })).toBeTruthy();
    // #815 PR①:MiniBar 跳转也走地址栏(能直接发链接)
    expect(window.location.search).toBe("?tab=tasks");
  });

  // 票 #815 PR①:第五顶 tab 设置;深链直落通知子页(OpsNotifySection 从运营页搬入)
  it("fifth tab Settings renders the settings shell; deep link ?tab=settings&sub=notify lands on Notifications", async () => {
    window.history.replaceState(null, "", "/admin?tab=settings&sub=notify");
    mockFetch.mockResolvedValueOnce(me200);
    renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    // 顶 tab 第五页选中;其余内容(源列表)不在
    expect(screen.getByRole("tab", { name: "Settings" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByText(/no sources discovered/i)).toBeNull();
    // 设置页子页导航 = 真链接,当前子页 aria-current;深链直落通知面
    const link = screen.getByRole("link", { name: "Notifications" });
    expect(link).toHaveAttribute("href", "/admin?tab=settings&sub=notify");
    expect(link).toHaveAttribute("aria-current", "page");
    // 子页导航可访问名有真键(评审 P1-1:缺键会退成裸键名 ops.subnav.label)
    expect(screen.getByRole("navigation", { name: "Settings sub-pages" })).toBeTruthy();
    // #816 重做后节头 = SectionHead h2「Notifications」(旧「Notification channels」标题已不存在)
    expect(await screen.findByRole("heading", { name: "Notifications" })).toBeTruthy();
    // 点当前子页链接:不卸载重挂(heading 仍在);同地址 goTo 不 pushState(P2-2)
    fireEvent.click(link);
    expect(window.location.search).toBe("?tab=settings&sub=notify");
    expect(screen.getByRole("heading", { name: "Notifications" })).toBeTruthy();
  });

  // #815 PR②(§A):?tab=settings 无 sub → 缺省落供应商页,地址栏改写规范形
  it("?tab=settings without sub defaults to the providers sub-page (default sub stays out of the URL)", async () => {
    window.history.replaceState(null, "", "/admin?tab=settings");
    mockFetch.mockResolvedValueOnce(me200);
    renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    // 供应商子页在场(Providers 链接 aria-current);缺省不回写进地址栏
    // (canonicalUrl 只带显式 sub,页面自取第一项,同 §A 缺省口径)
    expect(screen.getByRole("link", { name: "Providers" })).toHaveAttribute("aria-current", "page");
    expect(window.location.search).toBe("?tab=settings");
    // 供应商子页内容异步就绪(agent config 拉取后挂行)
    expect(await screen.findByRole("heading", { name: "Providers" })).toBeTruthy();
  });

  // #1372:sources 顶 tab 的类型子页深链——sub=url 直落 URL 子页;规范形缺省
  // 顶 tab 不写 tab、sub 保留(同 §A 缺省口径)
  it("deep link ?tab=sources&sub=url lands on the URL sub-tab and the address bar keeps sub", async () => {
    window.history.replaceState(null, "", "/admin?tab=sources&sub=url");
    mockFetch.mockResolvedValueOnce(me200);
    renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    expect(screen.getByRole("tab", { name: "Sources" })).toHaveAttribute("aria-selected", "true");
    // URL 子页选中;其余三个子页也在场;子导航有真键可访问名
    const link = screen.getByRole("link", { name: /URL/ });
    expect(link).toHaveAttribute("href", "/admin?tab=sources&sub=url");
    expect(link).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: /IP/ })).toBeTruthy();
    expect(screen.getByRole("navigation", { name: "Sources sub-pages" })).toBeTruthy();
    // 深链内容:URL 子页空态(夹具无带 URL 行的源)
    expect(await screen.findByText("No sources provide URL rows yet")).toBeTruthy();
    // 规范形改写地址栏:sources 是缺省顶 tab 不写 tab,sub 保留(等它发生)
    await waitFor(() => expect(window.location.search).toBe("?sub=url"));
  });

  // 票 #815 PR①:未知 tab 回落源管理,地址栏被 replaceState 改写成规范形
  it("unknown tab falls back to Sources and the address bar is rewritten to the canonical form", async () => {
    window.history.replaceState(null, "", "/admin?tab=nope");
    mockFetch.mockResolvedValueOnce(me200);
    renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    expect(screen.getByRole("tab", { name: "Sources" })).toHaveAttribute("aria-selected", "true");
    // replaceState 在渲染提交后的 effect 里跑,和「退出登录按钮在场」不在同一个
    // 时间点:同步断言会偶红(2026-12-15 PR #1126、2026-12-16 PR #1162 各一次,
    // 都是 expected '?tab=nope' to be '')。地址栏改写是被测行为本身,等它发生。
    await waitFor(() => expect(window.location.search).toBe(""));
  });

  it("header carries theme + locale switchers in BOTH login and shell states", async () => {
    // 登录态:语言/主题切换器必须在场(admin 独立文档不再有公开页导航可借)
    mockFetch.mockResolvedValueOnce(me401);
    const { unmount } = renderWithI18n(<AdminPage />);
    await screen.findByLabelText("Email");
    expect(screen.getByRole("group", { name: "theme" })).toBeTruthy();
    expect(screen.getByRole("group", { name: "language" })).toBeTruthy();
    unmount();
    // 登录后壳态:同一对切换器在场(头排右缘)
    mockFetch.mockResolvedValueOnce(me200);
    renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    expect(screen.getByRole("group", { name: "theme" })).toBeTruthy();
    expect(screen.getByRole("group", { name: "language" })).toBeTruthy();
  });

  it("fourth tab 运营 renders OpsPage (sub-tabs + round trigger); other tabs yield", async () => {
    mockFetch.mockResolvedValueOnce(me200);
    renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    const tabOps = screen.getByRole("tab", { name: "Operations" });
    expect(tabOps).toHaveAttribute("aria-selected", "false");
    fireEvent.click(tabOps);
    // 票 #815 PR①:顶 tab 接地址栏(点 Operations → ?tab=ops)
    expect(window.location.search).toBe("?tab=ops");
    // 票 #142:运营页子页导航 = SubNav 真链接(#815 PR①),默认面 = 触发按钮在场
    expect(await screen.findByRole("button", { name: "Run health round" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Rounds" })).toHaveAttribute("aria-current", "page");
    // 票 #742:待处理两键面(两键 + 裁完即消);点链接 → 地址栏跟跳
    fireEvent.click(screen.getByRole("link", { name: "Pending" }));
    expect(screen.getByRole("heading", { name: /^Pending( \(\d+\))?$/ })).toBeTruthy();
    expect(window.location.search).toBe("?tab=ops&sub=pending");
    expect(tabOps).toHaveAttribute("aria-selected", "true");
    // 非活动 tab 不渲染:sources 空态让位
    expect(screen.queryByText(/no sources discovered/i)).toBeNull();
    // 默认 tab 仍是 sources(ops tab 挂载不影响默认选中)
    expect(screen.getByRole("tab", { name: "Sources" })).toHaveAttribute("aria-selected", "false");
  });

  // 票 #142:ops 轮在飞(任务链 running)→ 壳层 ops nav tab 红点;空闲无点。
  // 轮次可观察性入口——不看运营页也能知道 agent 在跑。
  it("ops nav tab shows a red dot while an ops round task is running (idle: none)", async () => {
    // 空闲(任务链空):无红点
    mockFetch.mockResolvedValueOnce(me200);
    const { unmount } = renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    expect(screen.queryByTitle("An ops round is running")).toBeNull();
    unmount();
    // 在飞(source=ops state=running):红点亮(title 语义可查)
    vi.mocked(getTasks).mockResolvedValueOnce({
      tasks: [{ id: "t9", source: "ops", host: null, state: "running", error: null, batch_id: null }],
      batch: null,
    });
    mockFetch.mockResolvedValueOnce(me200);
    renderWithI18n(<AdminPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy());
    expect(await screen.findByTitle("An ops round is running")).toBeTruthy();
    // 红点旁的 sr-only 文字(#842 H3;修批 S-5 可读名钉一行)
    expect(screen.getByText("An ops round is running")).toBeTruthy();
    // 红点挂在 ops tab 内(与 Operations 同按钮)
    expect(screen.getByTitle("An ops round is running").closest("button")?.textContent).toContain("Operations");
  });

  // #885:信封 message 不再原样上屏——未识别形态兜底通用句,原文进 title(D-05)
  it("falls back to the generic login-failed text for unrecognized envelope messages, original kept in title", async () => {
    mockFetch
      .mockResolvedValueOnce(me401)
      .mockResolvedValueOnce({
        ok: false, status: 400,
        json: async () => ({ error: { code: "bad_request", message: "Bad credentials" } }),
      });
    renderWithI18n(<AdminPage />);
    await screen.findByLabelText("Email");
    fireEvent.change(screen.getByLabelText("Email"), { target: { value: "admin@ipradar.local" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.getByText("Login failed — please try again later")).toBeTruthy());
    // 未识别的英文原话不直出;title 保原文(D-05「人话化 + title 保原文」)
    expect(screen.queryByText(/Bad credentials/)).toBeNull();
    expect(screen.getByRole("alert")).toHaveAttribute("title", "Bad credentials");
  });

  // #885:凭据错人话化——后端 _http_error_handler 把枚举 detail 翻成
  // "<原码>: <可读句>"(修批 P1-1),前端按 LOGIN_BAD_CREDENTIALS 子串识别,
  // 翻「邮箱或密码不对」,原码留在 title(D-05)。旧 "ErrorCode." 前缀/裸枚举
  // 两形态保留作回归(后端没再发,但识别式子串两形态都接住)
  it("humanizes bad credentials (wire form with the original code, plus legacy enum shapes), raw readable never on screen", async () => {
    // 第三个形态与 backend/tests/auth/test_login.py 是同一契约的两端:
    // 那边钉后端真实发出的 wire 串,这边钉前端按它命中人话句
    for (const message of ["LOGIN_BAD_CREDENTIALS: email or password is incorrect", "ErrorCode.LOGIN_BAD_CREDENTIALS", "LOGIN_BAD_CREDENTIALS"]) {
      mockFetch
        .mockResolvedValueOnce(me401)
        .mockResolvedValueOnce({
          ok: false, status: 400,
          json: async () => ({ error: { code: "bad_request", message } }),
        });
      const { unmount } = renderWithI18n(<AdminPage />);
      await screen.findByLabelText("Email");
      fireEvent.change(screen.getByLabelText("Email"), { target: { value: "admin@ipradar.local" } });
      fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
      fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
      await waitFor(() => expect(screen.getByText("Login failed: incorrect email or password")).toBeTruthy());
      // 后端可读原句不直出(人话化文案与原句措辞不同);原码只进 title
      expect(screen.queryByText(/email or password is incorrect/)).toBeNull();
      expect(screen.getByRole("alert")).toHaveAttribute("title", message);
      unmount(); // 登录失败停在表单,无登出钮;卸载防两实例同屏(getByText 多命中)
    }
  });

  // #885 修批 P2-2:admin_disabled(503 配置错)不走通用句——message 是给运维的
  // 可操作句,原样上屏(通用「稍后重试」对永久性配置错误是错的下一步)
  it("shows the admin_disabled operational message as-is instead of the generic retry text", async () => {
    mockFetch
      .mockResolvedValueOnce(me401)
      .mockResolvedValueOnce({
        ok: false, status: 503,
        json: async () => ({ error: { code: "admin_disabled", message: "admin not configured: set IP_RADAR_ADMIN_PASSWORD and restart" } }),
      });
    renderWithI18n(<AdminPage />);
    await screen.findByLabelText("Email");
    fireEvent.change(screen.getByLabelText("Email"), { target: { value: "admin@ipradar.local" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.getByText("admin not configured: set IP_RADAR_ADMIN_PASSWORD and restart")).toBeTruthy());
    expect(screen.queryByText("Login failed — please try again later")).toBeNull();
    expect(screen.getByRole("alert")).toHaveAttribute("title", "admin not configured: set IP_RADAR_ADMIN_PASSWORD and restart");
  });

  // #885 修批 P2-1:失败后改任一字段,错误条即清(不再挂到下次提交)
  it("clears the error row as soon as either field changes after a failed login", async () => {
    mockFetch
      .mockResolvedValueOnce(me401)
      .mockResolvedValueOnce({
        ok: false, status: 400,
        json: async () => ({ error: { code: "bad_request", message: "LOGIN_BAD_CREDENTIALS: email or password is incorrect" } }),
      });
    renderWithI18n(<AdminPage />);
    await screen.findByLabelText("Email");
    fireEvent.change(screen.getByLabelText("Email"), { target: { value: "admin@ipradar.local" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.getByText("Login failed: incorrect email or password")).toBeTruthy());
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong2" } });
    expect(screen.queryByText(/Login failed/)).toBeNull();
  });

  // #885:422 request validation 也不直出英文原话,兜底通用句 + title 原文
  it("shows the generic text for a 422 validation envelope instead of the raw English", async () => {
    mockFetch
      .mockResolvedValueOnce(me401)
      .mockResolvedValueOnce({
        ok: false, status: 422,
        json: async () => ({ error: { code: "validation_error", message: "request validation failed" } }),
      });
    renderWithI18n(<AdminPage />);
    await screen.findByLabelText("Email");
    fireEvent.change(screen.getByLabelText("Email"), { target: { value: "admin@ipradar.local" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.getByText("Login failed — please try again later")).toBeTruthy());
    expect(screen.queryByText(/request validation failed/)).toBeNull();
    expect(screen.getByRole("alert")).toHaveAttribute("title", "request validation failed");
  });

  // #885:空邮箱/空密码就地提示,不发登录请求(HIG entering-data 动态校验)
  it("shows an inline hint and sends no request when email is empty", async () => {
    mockFetch.mockResolvedValueOnce(me401);
    renderWithI18n(<AdminPage />);
    await screen.findByLabelText("Email");
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(screen.getByText("Enter your email")).toBeTruthy();
    expect(screen.getByLabelText("Email")).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByLabelText("Email")).toHaveAttribute("aria-describedby", "admin-email-hint");
    // 只发过 /api/users/me,登录端点未打
    expect(mockFetch.mock.calls.every((c) => c[0] === "/api/users/me")).toBe(true);
    expect(screen.queryByText(/Login failed/)).toBeNull();
  });

  it("shows an inline hint and sends no request when password is empty", async () => {
    mockFetch.mockResolvedValueOnce(me401);
    renderWithI18n(<AdminPage />);
    await screen.findByLabelText("Email");
    fireEvent.change(screen.getByLabelText("Email"), { target: { value: "admin@ipradar.local" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(screen.getByText("Enter your password")).toBeTruthy();
    expect(screen.getByLabelText("Password")).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByLabelText("Password")).toHaveAttribute("aria-describedby", "admin-password-hint");
    expect(mockFetch.mock.calls.every((c) => c[0] === "/api/users/me")).toBe(true);
  });

  // #885 E5:邮箱框 placeholder 提示系统自动建的管理员账号;打开登录页初始焦点落邮箱框
  it("email field has the admin placeholder and initial focus", async () => {
    mockFetch.mockResolvedValueOnce(me401);
    renderWithI18n(<AdminPage />);
    const email = await screen.findByLabelText("Email");
    expect(email).toHaveAttribute("placeholder", "admin@ipradar.local");
    // D-12:placeholder 一律 text-muted-foreground(对比度门不扫登出态登录页,
    // 该面颜色靠这条断言钉住)
    expect(email.className).toContain("placeholder:text-muted-foreground");
    expect(email).toHaveAttribute("autocomplete", "username");
    expect(screen.getByLabelText("Password")).toHaveAttribute("autocomplete", "current-password");
    expect(document.activeElement).toBe(email);
  });

  it("shows the rate-limit message with retry seconds on 429", async () => {
    mockFetch
      .mockResolvedValueOnce(me401)
      .mockResolvedValueOnce({
        ok: false, status: 429,
        json: async () => ({ error: { code: "rate_limited", message: "rate limit exceeded", retry_after: 42 } }),
      });
    renderWithI18n(<AdminPage />);
    await screen.findByLabelText("Email");
    fireEvent.change(screen.getByLabelText("Email"), { target: { value: "admin@ipradar.local" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.getByText(/Too many attempts/)).toBeTruthy());
    expect(screen.getByText(/42/)).toBeTruthy();
  });
});
