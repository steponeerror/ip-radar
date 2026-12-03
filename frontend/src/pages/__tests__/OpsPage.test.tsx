import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { ReactElement } from "react";
import { useState } from "react";
import { screen, fireEvent, waitFor, act, within } from "@testing-library/react";
import OpsPage from "../OpsPage";
import { resetAgentConfigCacheForTests } from "../agentConfigCache";
import { TasksContext, type TasksCtxValue } from "../../tasks/useTasks";
import type { TaskState } from "../../api";
import { renderWithI18n } from "../../test/i18nTestUtils";
import {
  startOpsRound, readOpsLedger, listOpsPrecedents, readOpsPrecedent, exportOpsPrecedents,
  getOpsAgentConfig, putOpsAgentConfig, clearOpsApiKey, listOpsPackages,
  getOpsItems, decideOpsItem,
} from "../../api";

// P4 admin 第四 tab「运营」(票 #136):渲染面 + 轮次触发 + 历史/规则只读 +
// 导出 + 错误信封可读呈现(不裸抛 code)。审阅面四键交互见
// OpsReviewSection.test.tsx;旧包报告只读渲染见 OpsPackagesSection.test.tsx。
// 任务链面(tasks/logs)经 TasksContext 直供——SSE 装配归 TaskProvider 自有测试。
// 票 #142:二级子 tab 重组(轮次/审阅/档案/设置)+ 驾驶舱卡(状态/耗时/
// 最后一行/可折叠日志/上一轮摘要)+ 过去轮次(历史末 N 行+包目录合并)。
// 票 #156(ADR 0006 术语双层):裁决→审阅/台账→历史/判例→规则/包→报告。
vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    startOpsRound: vi.fn(),
    listOpsPackages: vi.fn().mockResolvedValue([]),
    readOpsPackage: vi.fn(),
    readOpsLedger: vi.fn().mockResolvedValue(""),
    listOpsPrecedents: vi.fn().mockResolvedValue([]),
    readOpsPrecedent: vi.fn(),
    postOpsRuling: vi.fn(),
    exportOpsPrecedents: vi.fn(),
    getOpsAgentConfig: vi.fn(),
    putOpsAgentConfig: vi.fn(),
    clearOpsApiKey: vi.fn(),
    getOpsItems: vi.fn().mockResolvedValue([]),
    readOpsItem: vi.fn(),
    postOpsReview: vi.fn(),
    decideOpsItem: vi.fn(),
  };
});

const LEDGER_MD = [
  "# 运营轮次台账",
  "",
  "| 日期 | 轮次 | model | 用量 | 备注 |",
  "|---|---|---|---|---|",
  "| 2026-10-19 | health | glm-5.3-flash | in=10 out=2 total=12 cost=0.00000012 | tools=1 sdk=pi-agent-core |",
  "| 2026-10-20 | discover | glm-4.7 | in=1 out=2 total=3 cost=0.00000045 | tools=2 sdk=pi-agent-core |",
].join("\n");

function wrapCtx(overrides: Partial<TasksCtxValue>, ui: ReactElement): ReactElement {
  const ctx: TasksCtxValue = {
    tasks: [], batch: null, connection: "connected",
    enqueueSingle: vi.fn(), enqueueBatch: vi.fn(), cancelTask: vi.fn(),
    cancelBatch: vi.fn(), pause: vi.fn(), resume: vi.fn(),
    logs: {}, ...overrides,
  };
  return <TasksContext.Provider value={ctx}>{ui}</TasksContext.Provider>;
}

// OpsPage 壳(#815 PR①:subTab 由地址栏 props 供给)——测试里用一座小壳
// 持有 sub state 模拟 AdminShell(onSubChange → setState → 重渲染),
// 点 SubNav 链接才会真的换面板。onUnauthorized 必须恒定:banner / 待处理面
// 的 load useCallback 以它为依赖,换新引用会多打一次 getOpsItems,
// 弄歪 Once 序列。
const handleUnauthorized = vi.fn();

function OpsHost({ overrides }: { overrides: Partial<TasksCtxValue> }) {
  const [sub, setSub] = useState<string | null>(null);
  return wrapCtx(overrides, <OpsPage sub={sub} onSubChange={setSub} onUnauthorized={handleUnauthorized} />);
}

function renderOps(overrides: Partial<TasksCtxValue> = {}) {
  const { rerender, ...rest } = renderWithI18n(<OpsHost overrides={overrides} />);
  return {
    ...rest,
    rerenderOps: (next: Partial<TasksCtxValue>) =>
      rerender(<OpsHost overrides={next} />),
  };
}

const opsTask = (state: TaskState["state"]): TaskState => ({
  id: "t1", source: "ops", host: null, state, error: null, batch_id: null,
});

// 子 tab 切换助手(#815 PR①:子页导航 = SubNav 真链接,role=link;
// 顶 tab 仍是 role=tab 不受影响)
const goSubTab = (name: string | RegExp) =>
  fireEvent.click(screen.getByRole("link", { name }));

beforeEach(() => {
  vi.clearAllMocks();
  resetAgentConfigCacheForTests(); // #742 模块级缓存跨用例隔离
  vi.mocked(readOpsLedger).mockResolvedValue(LEDGER_MD);
  vi.mocked(listOpsPrecedents).mockResolvedValue(["2026-10-18-a-case.md"]);
});

// ── 票 #142:二级子 tab 重组 ─────────────────────────────────────────────

describe("OpsPage — 子 tab 重组(票 #142)", () => {
  it("默认子 tab=轮次:驾驶舱+过去轮次在场;待处理/档案/设置内容不在 DOM", () => {
    renderOps();
    expect(screen.getByRole("heading", { name: "Cockpit" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Past rounds" })).toBeTruthy();
    // 票 #148:触发动作入驾驶舱单卡,独立「轮次」节头撤除
    expect(screen.queryByRole("heading", { name: "Rounds" })).toBeNull();
    // 非活动子 tab 不渲染(顶 tab 同款范式;#742 审阅面退役,待处理顶上)
    expect(screen.queryByRole("heading", { name: /^Pending( \(\d+\))?$/ })).toBeNull();
    expect(screen.queryByRole("heading", { name: "History" })).toBeNull();
    expect(screen.queryByRole("heading", { name: /Precedents/ })).toBeNull();
    expect(screen.queryByRole("combobox", { name: /health-round model/i })).toBeNull();
    // 子页导航(#815 PR①:SubNav 真链接 + aria-current;通知子页已搬去设置顶 tab)
    const rounds = screen.getByRole("link", { name: "Rounds" });
    expect(rounds).toHaveAttribute("aria-current", "page");
    // 子页导航可访问名有真键(评审 P1-1:缺键会退成裸键名 ops.subnav.label)
    expect(screen.getByRole("navigation", { name: "Operations sub-pages" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Pending" }).getAttribute("aria-current")).toBeNull();
    expect(screen.getByRole("link", { name: "Archive" })).toBeTruthy();
    // ①→② 过渡:设置子页暂留运营页(设计稿 §F);通知不在(搬设置页)
    expect(screen.getByRole("link", { name: "Settings" })).toBeTruthy();
    expect(screen.queryByRole("link", { name: "Notifications" })).toBeNull();
    expect(screen.queryByRole("tab", { name: "Review" })).toBeNull(); // #742 审阅退役
  });

  it("切「待处理」→ active 条目列表让位其余子 tab 面板(#742 两键面)", async () => {
    renderOps();
    goSubTab("Pending");
    expect(await screen.findByRole("heading", { name: /^Pending( \(\d+\))?$/ })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "Cockpit" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Run health round" })).toBeNull();
  });

  it("切「档案」→ 历史只读表 + 规则库 + 导出 + 报告(旧包档案化)(原 section 逻辑原样搬迁;#149 标题去「(只读)」)", async () => {
    renderOps();
    goSubTab("Archive");
    expect(await screen.findByRole("heading", { name: /^History( \(\d+\))?$/ })).toBeTruthy();
    expect(screen.getByRole("heading", { name: /^Precedents( \(\d+\))?$/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Export precedents (.zip)" })).toBeTruthy();
    // 票 #156:旧包档案化——报告区驻档案 tab(只读;裁决交互已移除)
    expect(screen.getByRole("heading", { name: /^Reports( \(\d+\))?$/ })).toBeTruthy();
    // 票 #148:台账表统一件列名(与轮次表同集 ops.col.*)+ 相对时间 title 完整戳
    expect(await screen.findByRole("columnheader", { name: "Round" })).toBeTruthy();
    for (const h of ["Time", "Model", "Usage", "Cost", "Note"]) {
      expect(screen.getByRole("columnheader", { name: h })).toBeTruthy();
    }
    expect(screen.getByTitle("2026-10-20")).toBeTruthy();
    expect(screen.getByRole("cell", { name: "discover" })).toBeTruthy();
  });

  it("切「设置」→ 配置面(#140 ConfigSection 移入,票 #143 多供应商形状;#150 保存全部)", async () => {
    vi.mocked(getOpsAgentConfig).mockResolvedValue({
      model_health: "zai-coding-cn/glm-5.3", model_discover: "zai-coding-cn/glm-5.3",
      api_keys: {}, tool_keys: {},
      catalog: { "zai-coding-cn": [{ id: "glm-5.3", name: "GLM-5.3", cost: null }] },
      catalog_source: "dynamic" as const,
    });
    renderOps();
    goSubTab("Settings");
    expect(await screen.findByRole("combobox", { name: /health-round model/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Save all" })).toBeTruthy();
  });

  it("恒挂注记不撤(#742 措辞改两键/Lark/判例库)", () => {
    renderOps();
    expect(screen.getByText(/Lark card or right here/i)).toBeTruthy();
  });
});

// ── 票 #147:壳层视觉修约(underline 子 tab / 注记降级 / 节头行规范)──────

describe("OpsPage — 壳层视觉修约(票 #147)", () => {
  beforeEach(() => {
    // 恒挂/aria 用例会切到「设置」:最小目录配置防 cfg=undefined 崩面
    vi.mocked(getOpsAgentConfig).mockResolvedValue({
      model_health: "zai-coding-cn/glm-5.3-flash",
      model_discover: "zai-coding-cn/glm-5.3-flash",
      api_keys: {}, tool_keys: {},
      catalog: { "zai-coding-cn": [{ id: "glm-5.3-flash", name: "GLM-5.3-Flash", cost: null }] },
      catalog_source: "fallback" as const,
    });
  });

  it("注记降级不撤除:一行注记恒挂于全部子页(#742 措辞改两键/Lark;#815 PR① 通知搬设置后四个)", () => {
    renderOps();
    const names = ["Rounds", "Pending", "Archive", "Settings"] as const;
    for (const name of names) {
      if (name !== "Rounds") goSubTab(name);
      expect(screen.getByText(/Lark card or right here/i)).toBeTruthy();
    }
  });

  it("SubNav 子页导航:切换后 aria-current 仅激活项为 page(真链接语义,设计稿 §B)", () => {
    renderOps();
    const names = ["Rounds", "Pending", "Archive", "Settings"] as const;
    for (const active of names) {
      if (active !== "Rounds") goSubTab(active);
      for (const name of names) {
        const link = screen.getByRole("link", { name });
        if (name === active) expect(link).toHaveAttribute("aria-current", "page");
        else expect(link.getAttribute("aria-current")).toBeNull();
      }
    }
  });

  it("节头计数:孤儿折叠时口径如实「可见行数 + N 包」;展开后计入行数;空表如实显 (0)(票 #742;视觉门 G-05)", async () => {
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-10-21-health-0800.md", size: 512, modified: "2026-10-21T08:00:00Z" },
    ]);
    const withData = renderOps();
    // 孤儿折叠:可见行 = 2 台账行,计数如实写「2 + 1 pkgs」(不谎报不隐藏,G-05/D-04)
    expect(await withData.findByRole("heading", { name: /Past rounds \(2 \+ 1 pkgs\)/ })).toBeTruthy();
    // 展开:孤儿行入场,计数收敛为可见行数 3
    fireEvent.click(screen.getByRole("button", { name: /1 unrecorded round package/ }));
    expect(withData.getByRole("heading", { name: "Past rounds (3)" })).toBeTruthy();
    withData.unmount();
    // 无数据(台账空+包空):计数如实显 (0)(空表不谎报 = 显真 0,非隐藏)
    vi.mocked(readOpsLedger).mockResolvedValue("");
    vi.mocked(listOpsPackages).mockResolvedValue([]);
    const empty = renderOps();
    expect(await empty.findByText(/No rounds recorded/i)).toBeTruthy();
    expect(empty.getByRole("heading", { name: "Past rounds (0)" })).toBeTruthy();
  });
});

// ── 票 #148:驾驶舱单卡 + 伪表头修复落地 + 表格统一件 ──────────────

describe("OpsPage — 驾驶舱单卡(票 #148)", () => {
  it("状态 chip 内联节头(标题同排)+ 健康/发现触发动作与上一轮结果同卡", () => {
    renderOps({ tasks: [], logs: {} });
    const cockpit = screen.getByRole("region", { name: "Cockpit" });
    // 状态 chip 在节头左簇:chip 所在容器含「驾驶舱」标题
    const chip = within(cockpit).getByText("Idle");
    expect(chip.closest("div")).toContainElement(
      within(cockpit).getByRole("heading", { name: "Cockpit" }));
    // 触发动作入卡(单卡:状态/上一轮结果/触发同卡)
    expect(within(cockpit).getByRole("button", { name: "Run health round" })).toBeTruthy();
    expect(within(cockpit).getByRole("button", { name: "Run discover round" })).toBeTruthy();
    // #558 切桥:发现轮输入框下线(新引擎不收输入文本,提示词自含基准面)
    expect(within(cockpit).queryByRole("searchbox")).toBeNull();
  });
});

describe("OpsPage — 伪表头修复与表格统一件(票 #148)", () => {
  it("台账夹具(含表头行)渲染后表体零表头行:表 = 列头 + 2 数据行", async () => {
    renderOps();
    const table = await screen.findByRole("table");
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(within(table).queryByText("日期")).toBeNull();
    expect(within(table).queryByText("model")).toBeNull();
  });

  it("备注人话化 + 时间相对且 title 完整戳 + 结果码「—」附宁少算 title", async () => {
    vi.mocked(readOpsLedger).mockResolvedValue([
      "# 运营轮次台账", "",
      "| 日期 | 轮次 | model | 用量 | 备注 |",
      "|---|---|---|---|---|",
      "| 2026-10-21 | health | — | — | spawn error_code=model_face |",
    ].join("\n"));
    renderOps();
    // spawn error_code=model_face → 人话;title = 台账原文(证据不灭失)
    expect(await screen.findByRole("cell", { name: "Start failed: model provider" })).toBeTruthy();
    expect(screen.getByTitle("spawn error_code=model_face")).toBeTruthy();
    // 时间相对 + title 完整戳(台账行精度即日期)
    const timeCell = screen.getByTitle("2026-10-21");
    expect(timeCell.textContent ?? "").toMatch(/ago$|^just now/);
    // 结果码「—」:台账行不载成败;无证据≠成功
    expect(
      screen.getAllByTitle("History rows carry no outcome — absence of evidence is not success").length,
    ).toBeGreaterThan(0);
  });
});

// ── 票 #149:档案+裁决列表修约(列头逐字一致/计数/空态/标题收尾/行元数据)──

describe("OpsPage — 台账倒序(票 #403)", () => {
  it("两行台账(文件序=旧在前)渲染新在前:首行=2026-10-20 discover,次行=2026-10-19 health", async () => {
    renderOps(); // beforeEach 夹具 LEDGER_MD 两行:10-19 health 旧,10-20 discover 新(追加序)
    goSubTab("Archive");
    const table = await screen.findByRole("table");
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3); // 列头 + 2 数据行(计数不变,只翻序)
    expect(within(rows[1]).getByTitle("2026-10-20")).toBeTruthy(); // 首数据行=最新轮
    expect(within(rows[1]).getByText("discover")).toBeTruthy();
    expect(within(rows[2]).getByTitle("2026-10-19")).toBeTruthy(); // 次行=最旧轮
    expect(within(rows[2]).getByText("health")).toBeTruthy();
  });
});

describe("OpsPage — 档案面修约(票 #149)", () => {
  it("历史表与轮次表列头逐字一致:共享基列(6)文本相等,追列仅轮次表(审计面不补结果码/包列)", async () => {
    renderOps();
    const roundsTable = await screen.findByRole("table");
    const roundsHeads = within(roundsTable)
      .getAllByRole("columnheader").map((th) => th.textContent);
    expect(roundsHeads).toHaveLength(8); // 基列6 + 追列2(结果码/包)
    goSubTab("Archive");
    const ledgerTable = await screen.findByRole("table");
    const ledgerHeads = within(ledgerTable)
      .getAllByRole("columnheader").map((th) => th.textContent);
    expect(ledgerHeads).toHaveLength(6);
    // 逐字一致断言:台账列头 = 轮次表前 6 列列头(同一套 ops.col.* 词条)
    expect(ledgerHeads).toEqual(roundsHeads.slice(0, 6));
  });

  it("节头计数:历史 N 行/规则 N 篇(非零显计数;空不显)", async () => {
    renderOps(); // LEDGER_MD 2 行;beforeEach 判例 1 篇
    goSubTab("Archive");
    expect(await screen.findByRole("heading", { name: "History (2)" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Precedents (1)" })).toBeTruthy();
  });

  it("空列表显基准「暂无」式空态(历史空/规则空),不留纯空白;空表计数如实显 (0)(视觉门 2026-10-21 微5)", async () => {
    vi.mocked(readOpsLedger).mockResolvedValue("# 运营轮次台账\n");
    vi.mocked(listOpsPrecedents).mockResolvedValue([]);
    renderOps();
    goSubTab("Archive");
    expect(await screen.findByText("No history entries yet")).toBeTruthy();
    expect(await screen.findByText("No precedents yet")).toBeTruthy();
    // 空表不谎报 = 如实显 (0)(基准「数据源 (60)」式在空态同样成立)
    expect(screen.getByRole("heading", { name: "History (0)" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Precedents (0)" })).toBeTruthy();
  });

  it("「(只读)」限定词移出标题:标题无括号限定词,只读声明入档案面副注(一次,不逐节重复)", async () => {
    renderOps();
    goSubTab("Archive");
    expect(await screen.findByRole("heading", { name: "History (2)" })).toBeTruthy();
    // 副注一次覆盖两节(反噪音纪律,同 #150 占位说明只现一次)
    expect(screen.getAllByText(/read-only audit face/i)).toHaveLength(1);
    expect(screen.queryByText(/\(read-only\)/)).toBeNull();
  });

  it("判例库页顶一句(票 #742):agent 消费方与配额(DEEP ≤3/假设、SYNTH ≤8)一次说明", async () => {
    renderOps();
    goSubTab("Archive");
    expect(await screen.findByText(/reads these every round/i)).toBeTruthy();
    expect(screen.getByText(/reads these every round/i).textContent).toMatch(/≤3/);
    expect(screen.getByText(/reads these every round/i).textContent).toMatch(/≤8/);
  });

  it("判例行元数据:文件名日期派生相对时间(title=日期原文,证据不灭失);无日期名不显时间(零大小 = API 降级,零后端红线)", async () => {
    vi.mocked(listOpsPrecedents).mockResolvedValue([
      "2026-10-17-a-case.md",
      "notes-plain.md",
    ]);
    renderOps();
    goSubTab("Archive");
    const list = await screen.findByRole("list");
    const timed = within(list).getByTitle("2026-10-17");
    expect(timed.textContent ?? "").toMatch(/ago$|^just now/);
    // 无日期前缀名:行内无相对时间元素(宁少算不猜)
    const plain = within(list).getByRole("button", { name: /notes-plain\.md/ });
    expect(within(plain).queryByTitle(/\d{4}-\d{2}-\d{2}/)).toBeNull();
  });
});

// ── 票 #142:驾驶舱卡(状态徽章/耗时走字/最后一行/可折叠日志/上一轮摘要)──

describe("OpsPage — 驾驶舱卡(票 #142)", () => {
  it("空闲:空闲徽章 + 台账兜底的上一轮摘要(无内存面时 readOpsLedger 兜底)", async () => {
    renderOps({ tasks: [], logs: {} });
    expect(screen.getByText("Idle")).toBeTruthy();
    // 台账末行(discover/glm-4.7/cost)兜底呈现,不留白
    expect(await screen.findAllByText("discover")).not.toHaveLength(0);
    expect(await screen.findAllByText("glm-4.7")).not.toHaveLength(0);
    expect(await screen.findAllByText(/0\.00000045/)).not.toHaveLength(0);
    expect(screen.getByRole("button", { name: "Open reports" })).toBeTruthy();
  });

  it("空闲且台账空:显式「尚无已完成轮次」占位,不留白", async () => {
    vi.mocked(readOpsLedger).mockResolvedValue("");
    renderOps({ tasks: [], logs: {} });
    expect(await screen.findByText(/No completed round yet/i)).toBeTruthy();
  });

  it("在飞:进行中徽章 + 耗时走字(每秒前进)+ 最后一行活动", async () => {
    vi.useFakeTimers();
    try {
      renderOps({
        tasks: [opsTask("running")],
        logs: { t1: ["[turn 1] stopReason=toolUse usage(in=100 out=20)", "[tool] search_precedents(call_sp1) 排他率", "[tool-result] search_precedents(call_sp1) ok hits=1"] },
      });
      expect(screen.getByText("Running")).toBeTruthy();
      // 耗时走字:初始 00:00,前进 2 秒 → 00:02(自本页首见该轮起计)
      expect(screen.getByText("00:00")).toBeTruthy();
      act(() => { vi.advanceTimersByTime(2000); });
      expect(screen.getByText("00:02")).toBeTruthy();
      // 最后一行活动 = 日志末行(票 #142 修约后的完成行原样可见)
      expect(screen.getByText("[tool-result] search_precedents(call_sp1) ok hits=1")).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });

  it("在飞:可折叠全量日志(展开见早先行,收起只见末行)", () => {
    renderOps({
      tasks: [opsTask("running")],
      logs: { t1: ["[turn 1] stopReason=toolUse usage(in=100 out=20)", "[tool-result] search_precedents(call_sp1) ok hits=1"] },
    });
    // 收起:只显末行,早先行不在
    expect(screen.queryByText("[turn 1] stopReason=toolUse usage(in=100 out=20)")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /show full log/i }));
    expect(screen.getByText("[turn 1] stopReason=toolUse usage(in=100 out=20)")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /collapse log/i }));
    expect(screen.queryByText("[turn 1] stopReason=toolUse usage(in=100 out=20)")).toBeNull();
  });

  it("在飞:展开钮带行数计数(单行时展开/收起也有可见差,2026-10-26 修)", () => {
    renderOps({
      tasks: [opsTask("running")],
      logs: { t1: ["[stage] TRIAGE start", "[stage] TRIAGE done gate=PASS"] },
    });
    const btn = screen.getByRole("button", { name: /show full log/i });
    expect(btn.textContent).toMatch(/2/); // 计数 = 尾里还有多少行
    fireEvent.click(btn);
    expect(screen.getByRole("button", { name: /collapse log/i }).textContent).toMatch(/2/);
  });

  it("新一轮起跑:展开态复位收起(全新日志面不跨轮携带,2026-10-26 修)", () => {
    const { rerenderOps } = renderOps({
      tasks: [opsTask("running")],
      logs: { t1: ["[turn 1] l1", "[tool] l2"] },
    });
    fireEvent.click(screen.getByRole("button", { name: /show full log/i }));
    expect(screen.getByText("[turn 1] l1")).toBeTruthy(); // 展开在
    // 轮终(下降沿)→ 新轮起跑(上升沿 t2):展开复位,只显末行
    rerenderOps({ tasks: [opsTask("failed")], logs: {} });
    const t2 = { ...opsTask("running"), id: "t2" };
    rerenderOps({ tasks: [t2], logs: { t2: ["[stage] PROBE start"] } });
    expect(screen.getByRole("button", { name: /show full log/i })).toBeTruthy();
    expect(screen.queryByRole("button", { name: /collapse log/i })).toBeNull();
    expect(screen.getByText("[stage] PROBE start")).toBeTruthy(); // 收起面=末行
  });

  it("轮结束(done,内存日志优先):摘要卡 = 包名 + usage/cost + 跳「档案·报告」", () => {
    const done = opsTask("done");
    renderOps({
      tasks: [done],
      logs: {
        t1: [
          "[turn 2] stopReason=end usage(in=3076 out=854)",
          "round: discover 完成 → /app/data/ops/packages/2026-10-20-discover-1126.md",
          "usage: in=3076 out=854 total=3930 cost=0.00095",
        ],
      },
    });
    expect(screen.getAllByText("2026-10-20-discover-1126.md").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/in=3076 out=854/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/cost=0\.00095/).length).toBeGreaterThan(0);
    // 包名跳「档案·报告」:点击切档案子 tab,报告区在场(轮次产物 = 只读报告)
    fireEvent.click(screen.getByRole("button", { name: "Open reports" }));
    expect(screen.getByRole("heading", { name: /^Reports( \(\d+\))?$/ })).toBeTruthy();
  });

  it("轮结束(failed):人话化错误短语 + 可展开原始信封(证据不灭失),不裸抛 code", () => {
    const failed = {
      ...opsTask("failed"),
      error: '模型失败面 stopReason=error:401 {"code":"401","message":"令牌已过期或验证不正确"}',
      error_code: "model_face",
    } as TaskState;
    renderOps({ tasks: [failed], logs: { t1: ["round 失败:模型失败面 stopReason=error:401"] } });
    // 人话主行(票 #148):上游令牌过期(401),不再裸奔原始 JSON
    expect(screen.getByText("Upstream token expired (401)")).toBeTruthy();
    expect(screen.queryByText(/model_face/)).toBeNull();
    // 原始信封可展开:完整原始 message 原样在场(证据不灭失)
    expect(screen.getByText("Raw envelope")).toBeTruthy();
    expect(screen.getByText(/stopReason=error:401/)).toBeTruthy();
  });

  it("轮结束(failed,信封不可人话化):回退可读 code 名,信封仍可展开", () => {
    const failed = {
      ...opsTask("failed"),
      error: "stopReason=aborted", error_code: "infra",
    } as TaskState;
    renderOps({ tasks: [failed], logs: { t1: [] } });
    expect(screen.getByText(/Infrastructure error/i)).toBeTruthy();
    expect(screen.getByText("Raw envelope")).toBeTruthy();
    expect(screen.getByText("stopReason=aborted")).toBeTruthy();
  });

  it("轮结束(cancelled):摘要卡显已取消", () => {
    renderOps({ tasks: [opsTask("cancelled")], logs: {} });
    expect(screen.getByText("Cancelled")).toBeTruthy();
  });
});

// ── 票 #142:过去轮次(台账末 N 行 + 包目录合并,零新后端存储)───────────

describe("OpsPage — 过去轮次(票 #142)", () => {
  it("历史行渲染(时间/轮次/model/usage/cost 拆列)+ 同日同型包挂跳报告按钮", async () => {
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-10-20-discover-1126.md", size: 2048, modified: "2026-10-20T11:26:00Z" },
      { name: "2026-10-18-health-0912.md", size: 1024, modified: "2026-10-18T09:12:00Z" },
    ]);
    renderOps();
    await waitFor(() => expect(screen.getByTitle("2026-10-20")).toBeTruthy());
    // usage 与 cost 拆列呈现(台账用量串 cost= 段独立成列);视觉门 2026-10-21
    // 低2:用量列人话化「in 1 · out 2 · total 3」,title 挂台账原始串(证据不灭失)
    expect(screen.getByRole("cell", { name: "in 1 · out 2 · total 3" })).toBeTruthy();
    expect(screen.getByTitle("in=1 out=2 total=3")).toBeTruthy();
    expect(screen.getByRole("cell", { name: "0.00000045" })).toBeTruthy();
    expect(screen.getByRole("cell", { name: "glm-4.7" })).toBeTruthy();
    expect(screen.getByRole("columnheader", { name: "Result" })).toBeTruthy();
    expect(screen.getByRole("columnheader", { name: "Report" })).toBeTruthy();
    // 匹配包(日期+轮型前缀)挂为跳包按钮且与该台账行同列;异日包不入该行(孤行)
    const discBtn = screen.getByRole("button", { name: "2026-10-20-discover-1126.md" });
    expect(discBtn.closest("tr")?.textContent).toContain("glm-4.7");
    // 异日包 = 孤儿 → 折叠行(#742),点开后再断言其独立成行不挂 glm-4.7 行
    fireEvent.click(screen.getByRole("button", { name: /1 unrecorded round package/ }));
    const healthBtn = screen.getByRole("button", { name: "2026-10-18-health-0912.md" });
    expect(healthBtn.closest("tr")?.textContent).not.toContain("glm-4.7");
    fireEvent.click(discBtn);
    // 跳包按钮 → 档案子 tab 报告区(票 #156:旧包驻档案,审阅面另立)
    expect(screen.getByRole("heading", { name: /^Reports( \(\d+\))?$/ })).toBeTruthy();
  });

  it("无台账行的包(失败先于记账等)不灭失:折一行「点开看」,展开后逐行全出缺列显 —(#742)", async () => {
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-10-21-health-0800.md", size: 512, modified: "2026-10-21T08:00:00Z" },
    ]);
    renderOps();
    // 默认折叠:孤儿包名不在表里,只有折叠行(证据不灭失——展开即全出)
    expect(screen.queryByRole("button", { name: "2026-10-21-health-0800.md" })).toBeNull();
    fireEvent.click(await screen.findByRole("button", { name: /1 unrecorded round package/ }));
    const orphan = await screen.findByRole("button", { name: "2026-10-21-health-0800.md" });
    expect(orphan).toBeTruthy();
  });

  it("孤儿判定对全量台账算,不限于可见窗口(票 #742 生产读数:33「孤儿」全在台账)——窗口外行的包不算孤儿", async () => {
    vi.mocked(listOpsPackages).mockResolvedValue([
      // 属于窗口外第一行(2026-10-10)的包:窗口(末10行)看不到它,但它有账,不是孤儿
      { name: "2026-10-10-health-0800.md", size: 512, modified: "2026-10-10T08:00:00Z" },
    ]);
    vi.mocked(readOpsLedger).mockResolvedValue([
      "# 运营轮次台账", "",
      "| 日期 | 轮次 | model | 用量 | 备注 |",
      "|---|---|---|---|---|",
      ...Array.from({ length: 12 }, (_, i) => {
        const d = `2026-10-${String(10 + i).padStart(2, "0")}`;
        return `| ${d} | health | m | in=1 out=1 total=2 cost=0.1 | n |`;
      }),
    ].join("\n"));
    renderOps();
    expect(await screen.findByRole("button", { name: "Show 20 more rows" })).toBeTruthy();
    // 窗口外包不被误判孤儿:折叠行不存在;计数=可见行数 10,如实
    expect(screen.queryByRole("button", { name: /unrecorded round package/ })).toBeNull();
    expect(screen.getByRole("heading", { name: "Past rounds (10)" })).toBeTruthy();
  });

  it("表末「再显示 20 行」(#742):12 行台账先显 10,点击后全显且按钮消失", async () => {
    vi.mocked(readOpsLedger).mockResolvedValue([
      "# 运营轮次台账", "",
      "| 日期 | 轮次 | model | 用量 | 备注 |",
      "|---|---|---|---|---|",
      ...Array.from({ length: 12 }, (_, i) => {
        const d = `2026-10-${String(10 + i).padStart(2, "0")}`;
        return `| ${d} | health | m | in=1 out=1 total=2 cost=0.1 | n |`;
      }),
    ].join("\n"));
    renderOps();
    expect(await screen.findByRole("button", { name: "Show 20 more rows" })).toBeTruthy();
    // 可见行 = 10(表头行不入计数;时间列 title=日期)
    expect(screen.getAllByRole("row")).toHaveLength(11); // 列头 + 10 数据行
    fireEvent.click(screen.getByRole("button", { name: "Show 20 more rows" }));
    expect(screen.getAllByRole("row")).toHaveLength(13); // 列头 + 12 数据行
    expect(screen.queryByRole("button", { name: "Show 20 more rows" })).toBeNull();
  });

  it("结果码列:仅最新行在有内存证据(ok 且包名日期+轮型对上)时标 ok,其余 —", async () => {
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-10-20-discover-1126.md", size: 2048, modified: "2026-10-20T11:26:00Z" },
    ]);
    const done = opsTask("done");
    renderOps({
      tasks: [done],
      logs: {
        t1: [
          "round: discover 完成 → /app/data/ops/packages/2026-10-20-discover-1126.md",
          "usage: in=1 out=2 total=3 cost=0.00000045",
        ],
      },
    });
    await waitFor(() => expect(screen.getByTitle("2026-10-20")).toBeTruthy());
    // 最新行(discover 2026-10-20)与摘要卡包名对上 → ok;旧行(health 2026-10-19)无证据 → —
    expect(screen.getByRole("cell", { name: "ok" })).toBeTruthy();
    expect(screen.getAllByText("—").length).toBeGreaterThan(0);
  });

  it("台账空:显式空态文案", async () => {
    vi.mocked(readOpsLedger).mockResolvedValue("");
    renderOps();
    expect(await screen.findByText(/No rounds recorded/i)).toBeTruthy();
  });
});

// ── 轮次触发面(票 #136 原行为,票 #142 后仍驻「轮次」子 tab)───────────

describe("OpsPage — round trigger panel", () => {
  it("#558 返工记一笔 19:health is one click → startOpsRound('health', 空串占位)", async () => {
    vi.mocked(startOpsRound).mockResolvedValue({ task_id: "t1" });
    renderOps();
    fireEvent.click(screen.getByRole("button", { name: "Run health round" }));
    await waitFor(() => expect(vi.mocked(startOpsRound)).toHaveBeenCalledWith("health", ""));
  });

  it("#558 切桥+返工记一笔 19:discover 无输入框,点击发空串占位(引擎忽略 input)", async () => {
    vi.mocked(startOpsRound).mockResolvedValue({ task_id: "t2" });
    renderOps();
    // 输入框已下线:无 searchbox 可输入
    expect(screen.queryByRole("searchbox", { name: /discover input/i })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Run discover round" }));
    await waitFor(() => expect(vi.mocked(startOpsRound)).toHaveBeenCalledWith("discover", ""));
  });

  it("409 eval_busy envelope → readable lane-busy text, raw code never shown", async () => {
    vi.mocked(startOpsRound).mockRejectedValue(Object.assign(new Error("an ops round is already in flight"), {
      status: 409, code: "eval_busy",
    }));
    renderOps();
    fireEvent.click(screen.getByRole("button", { name: "Run health round" }));
    await waitFor(() => expect(screen.getByText(/serial lane is busy/i)).toBeTruthy());
    expect(screen.queryByText(/eval_busy/)).toBeNull();
  });
});

// ── 票 #767:设置页重做(可搜 combobox + 密钥跟供应商走;取代 #143/#150/#742
// 旧面)。目录由后端 GET catalog 驱动(单一真相源:node 子调用 dump,失败
// 兜底闭集,catalog_source 显式不伪装);qualified "provider/model" 现值驱动
// 选中;key write-only 不回显,状态只显 configured+tail4;保存后下一轮即生效
// (后端每次 spawn 现读)。设计稿 docs/reports/2026-12-02-settings-ux/design.md
// §1/§8.1:四个可搜下拉(shadcn base-nova combobox,Base UI 内建过滤/键盘)+
// 每供应商密钥格(放第一个用到该供应商的轮块下,两轮同一家只一格,§9 分叉 J
// 裁)+ 工具密钥行(jina);「全部厂商网格 + 搜索框 + API 密钥节头」删。
// jsdom 弹层注记(设计稿 §11.5 实测落点):Base UI Positioner/Portal 在 jsdom
// 能渲染,但 click/pointerDown 不触发开弹(aria-expanded 恒 false,实测),
// keyDown ArrowDown 可开——开弹统一走 openCombobox 助手;输入过滤/点选/
// 空态在 jsdom 全部真实走到(非打桩)。弹层开着时点弹层外的钮会被 Base UI
// 的 aria-hidden 外层面吞掉(实测),凡点「保存全部」前先以选中选项收起弹层。
const CFG_MOCK = {
  model_health: "zai-coding-cn/glm-5.3-flash",
  model_discover: "zai-coding-cn/glm-5.3",
  api_keys: { "zai-coding-cn": { configured: true, tail4: "9988" } },
  tool_keys: { jina: { configured: true, tail4: "abcd" } },
  catalog: {
    "zai-coding-cn": [
      { id: "glm-4.6v", name: "GLM-4.6V", cost: null },
      { id: "glm-5.3", name: "GLM-5.3", cost: { input: 1.4, output: 4.4, cacheRead: 0.26, cacheWrite: 0 } },
      { id: "glm-5.3-flash", name: "GLM-5.3-Flash", cost: null },
      { id: "glm-5.3-highspeed", name: "GLM-5.3-Highspeed", cost: null },
      { id: "glm-5.3-flashx", name: "GLM-5.3-FlashX", cost: null },
    ],
    "fake-prov": [
      { id: "fake-7b", name: "Fake 7B", cost: { input: 0.1, output: 0.2, cacheRead: 0, cacheWrite: 0 } },
      { id: "glm-5.3", name: "同名家", cost: null },
    ],
  },
  catalog_source: "dynamic" as const,
};

// 开弹助手:Base UI 的 open 交互在 jsdom 只响应 keyDown ArrowDown(见上方注记);
// await 确认选项经 Portal 挂载后再继续。
async function openCombobox(input: HTMLElement) {
  fireEvent.keyDown(input, { key: "ArrowDown" });
  await screen.findAllByRole("option");
}

// 字段容器助手(G-08 基线断言用):标签 span + 控件同入一个 flex-col 容器
const fieldOf = (el: HTMLElement) => el.closest("div.flex.flex-col.gap-1") as HTMLElement;

describe("OpsPage — 设置页 combobox + 密钥跟供应商走(票 #767)", () => {
  beforeEach(() => {
    vi.mocked(getOpsAgentConfig).mockResolvedValue(CFG_MOCK);
  });

  it("S1:四个可搜下拉在场,aria-label = 四个词条;值 = 现值拆 provider/model", async () => {
    renderOps();
    goSubTab("Settings");
    const healthProvider = await screen.findByRole("combobox", { name: /health-round provider/i });
    const healthModel = screen.getByRole("combobox", { name: /health-round model/i });
    const discoverProvider = screen.getByRole("combobox", { name: /discover-round provider/i });
    const discoverModel = screen.getByRole("combobox", { name: /discover-round model/i });
    expect((healthProvider as HTMLInputElement).value).toBe("zai-coding-cn");
    expect((healthModel as HTMLInputElement).value).toBe("glm-5.3-flash");
    expect((discoverProvider as HTMLInputElement).value).toBe("zai-coding-cn");
    expect((discoverModel as HTMLInputElement).value).toBe("glm-5.3");
    // 已配置密钥只显尾 4(S8 在场半边)
    expect(screen.getByText(/Configured \(•••• 9988\)/)).toBeTruthy();
  });

  it("S2:供应商下拉选项 = 目录键;缺 key 家带「needs key first」标注(零硬闸,ADR 0005 裁③)", async () => {
    renderOps();
    goSubTab("Settings");
    await openCombobox(await screen.findByRole("combobox", { name: /health-round provider/i }));
    const opts = await screen.findAllByRole("option");
    expect(opts.map((o) => o.textContent)).toEqual([
      "zai-coding-cn",
      "fake-prov (needs key first)",
    ]);
  });

  it("S3:切供应商级联模型落该家首项;保存 PUT 发 qualified 值(跨家同名按 provider 作用域)", async () => {
    vi.mocked(putOpsAgentConfig).mockResolvedValue(CFG_MOCK);
    renderOps();
    goSubTab("Settings");
    const provider = await screen.findByRole("combobox", { name: /health-round provider/i });
    await openCombobox(provider);
    fireEvent.click(screen.getByRole("option", { name: /^fake-prov/ }));
    const model = screen.getByRole("combobox", { name: /health-round model/i });
    expect((model as HTMLInputElement).value).toBe("fake-7b"); // 级联落首家
    await openCombobox(model);
    expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual(["fake-7b", "glm-5.3"]);
    fireEvent.click(screen.getByRole("option", { name: "glm-5.3" })); // 点选即收起弹层
    fireEvent.click(screen.getByRole("button", { name: "Save all" }));
    await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
      model_health: "fake-prov/glm-5.3",
      model_discover: "zai-coding-cn/glm-5.3",
    }));
  });

  it("S4:现值不在目录 → 补项「(current, not in catalog)」在、可选中、可保存", async () => {
    vi.mocked(getOpsAgentConfig).mockResolvedValue({
      ...CFG_MOCK,
      model_health: "legacy-llc/old-model",
      catalog: { "zai-coding-cn": CFG_MOCK.catalog["zai-coding-cn"] },
    });
    renderOps();
    goSubTab("Settings");
    const provider = await screen.findByRole("combobox", { name: /health-round provider/i });
    // combobox 输入框回显 = 选项文字(装饰后),含现值 id
    expect((provider as HTMLInputElement).value).toMatch(/legacy-llc/);
    await openCombobox(provider);
    const opts = screen.getAllByRole("option");
    expect(opts[0].textContent).toContain("legacy-llc");
    expect(opts[0].textContent).toMatch(/current, not in catalog/);
    fireEvent.click(opts[0]); // 可选中
    fireEvent.click(screen.getByRole("button", { name: "Save all" }));
    await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
      model_health: "legacy-llc/old-model", // 补项可保存(级联无目录回落现值模型)
      model_discover: "zai-coding-cn/glm-5.3",
    }));
  });

  it("S5:过滤 = 大小写不敏感子串,只剩匹配项;无匹配显「No matches」空态(G-06)", async () => {
    renderOps();
    goSubTab("Settings");
    const model = await screen.findByRole("combobox", { name: /health-round model/i });
    await openCombobox(model);
    expect(screen.getAllByRole("option")).toHaveLength(5);
    fireEvent.change(model, { target: { value: "Flash" } });
    expect((await screen.findAllByRole("option")).map((o) => o.textContent))
      .toEqual(["glm-5.3-flash", "glm-5.3-flashx"]);
    fireEvent.change(model, { target: { value: "zzz" } });
    await waitFor(() => expect(screen.queryAllByRole("option")).toHaveLength(0));
    expect(screen.getByText("No matches")).toBeTruthy();
  });

  it("S6:两轮同一供应商 → 密钥格只出一格(健康块),另一块显归属指引(§9 分叉 J 裁)", async () => {
    vi.mocked(getOpsAgentConfig).mockResolvedValue({ ...CFG_MOCK, api_keys: {} });
    renderOps();
    goSubTab("Settings");
    expect(await screen.findByLabelText("zai-coding-cn")).toBeTruthy();
    expect(screen.getAllByLabelText("zai-coding-cn")).toHaveLength(1); // 两轮同一家只一格
    expect(screen.getByText(/entered in the Health-round block/)).toBeTruthy(); // 发现块一行指引(S-2 与 modelHealth 同形)
  });

  it("S7:未配置格 placeholder「Enter the API key …」;填后保存 → api_keys[pid];成功后框收起(草稿清空)", async () => {
    vi.mocked(putOpsAgentConfig).mockResolvedValue({
      ...CFG_MOCK,
      api_keys: {
        "zai-coding-cn": { configured: true, tail4: "9988" },
        "fake-prov": { configured: true, tail4: "4321" },
      },
    });
    renderOps();
    goSubTab("Settings");
    // fake-prov 不在任一轮:先切健康轮供应商到 fake-prov(密钥格跟供应商走)
    const provider = await screen.findByRole("combobox", { name: /health-round provider/i });
    await openCombobox(provider);
    fireEvent.click(screen.getByRole("option", { name: /^fake-prov/ }));
    const key = await screen.findByPlaceholderText("Enter the API key for fake-prov");
    fireEvent.change(key, { target: { value: "sk-ant-4321" } });
    fireEvent.click(screen.getByRole("button", { name: "Save all" }));
    await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
      model_health: "fake-prov/fake-7b",
      model_discover: "zai-coding-cn/glm-5.3",
      api_keys: { "fake-prov": "sk-ant-4321" },
    }));
    expect(await screen.findByText(/Saved — the next round picks it up/i)).toBeTruthy();
    // write-only:配置落地后该格转「已配置」态,输入框收起(有值也不会回填)
    // 写后已配置 → 无输入框(mock 返回值造成的拉回不是生产行为)
    expect(screen.queryByLabelText("fake-prov")).toBeNull();
    expect(screen.getByText(/Configured \(•••• 9988\)/)).toBeTruthy();
  });

  it("S8:已配置格 = 尾 4 + 更换 + 清除,无输入框", async () => {
    renderOps();
    goSubTab("Settings");
    await screen.findByText(/Configured \(•••• 9988\)/);
    expect(screen.queryByLabelText("zai-coding-cn")).toBeNull();
    expect(screen.getAllByRole("button", { name: "Replace" })).toHaveLength(2); // zai(api)+ jina(tool)
    expect(screen.getAllByRole("button", { name: "Clear" })).toHaveLength(2);
  });

  it("S9:更换 = 点「更换」出恒空输入框,填后保存走 PUT;保存收起;「取消更换」收起", async () => {
    vi.mocked(putOpsAgentConfig).mockResolvedValue(CFG_MOCK);
    renderOps();
    goSubTab("Settings");
    fireEvent.click((await screen.findAllByRole("button", { name: "Replace" }))[0]); // 健康块 zai 格
    const key = screen.getByLabelText("zai-coding-cn") as HTMLInputElement;
    expect(key.value).toBe(""); // 更换框恒空(write-only,永不回填)
    fireEvent.change(key, { target: { value: "sk-new-1" } });
    fireEvent.click(screen.getByRole("button", { name: "Save all" }));
    await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
      model_health: "zai-coding-cn/glm-5.3-flash",
      model_discover: "zai-coding-cn/glm-5.3",
      api_keys: { "zai-coding-cn": "sk-new-1" },
    }));
    // 保存成功:草稿清空 + 更换面收起
    expect(await screen.findByText(/Saved — the next round picks it up/i)).toBeTruthy();
    expect(screen.queryByLabelText("zai-coding-cn")).toBeNull();
    // 取消更换路径
    fireEvent.click(screen.getAllByRole("button", { name: "Replace" })[0]);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByLabelText("zai-coding-cn")).toBeNull();
  });

  it("S10·204:清除调 clearOpsApiKey(kind,id) 后重拉(回落读数由后端返回)", async () => {
    vi.mocked(clearOpsApiKey).mockResolvedValue(undefined);
    renderOps();
    goSubTab("Settings");
    await screen.findByText(/Configured \(•••• 9988\)/);
    fireEvent.click(screen.getAllByRole("button", { name: "Clear" })[0]); // 健康块 zai(api)
    await waitFor(() => expect(vi.mocked(clearOpsApiKey)).toHaveBeenCalledWith("api_keys", "zai-coding-cn"));
    await waitFor(() => expect(vi.mocked(getOpsAgentConfig).mock.calls.length).toBeGreaterThan(1));
  });

  it("S10·清除中:同格「更换」与「清除」都禁用(评审修 S-6)", async () => {
    let release!: () => void;
    vi.mocked(clearOpsApiKey).mockReturnValue(new Promise<void>((r) => { release = r; }));
    renderOps();
    goSubTab("Settings");
    await screen.findByText(/Configured \(•••• 9988\)/);
    fireEvent.click(screen.getAllByRole("button", { name: "Clear" })[0]); // 健康块 zai(api)
    // 清除在飞:同格更换钮与清除钮都禁用
    expect((screen.getAllByRole("button", { name: "Replace" })[0] as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getAllByRole("button", { name: "Clear" })[0] as HTMLButtonElement).disabled).toBe(true);
    release();
    await waitFor(() => expect((screen.getAllByRole("button", { name: "Replace" })[0] as HTMLButtonElement).disabled).toBe(false));
  });

  it("S10·404:该格变灰「not supported by the backend yet」贴格子,不弹全局错(#741 前的优雅降级)", async () => {
    vi.mocked(clearOpsApiKey).mockRejectedValue(
      Object.assign(new Error("Not Found"), { status: 404, code: "not_found" }));
    renderOps();
    goSubTab("Settings");
    fireEvent.click((await screen.findAllByRole("button", { name: "Clear" }))[0]); // zai 格
    // 断言用 /supported by the backend yet/i:文案是「isn't supported」,
    // 不能写成 /not supported…/(子串永不命中,曾在此空转多轮)
    expect(await screen.findByText(/supported by the backend yet/i)).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    // 该格清除钮被 404 文案替换;其他格(jina)不受牵连
    expect(screen.getAllByRole("button", { name: "Clear" })).toHaveLength(1);
    // 评审④:后续 load() 成功(#741 上线重拉)→ 变灰复位,清除钮回来
    vi.mocked(clearOpsApiKey).mockResolvedValue(undefined);
    fireEvent.click(screen.getAllByRole("button", { name: "Clear" })[0]); // 剩下的一格 = jina
    await waitFor(() =>
      expect(screen.queryByText(/supported by the backend yet/i)).toBeNull());
    expect(screen.getAllByRole("button", { name: "Clear" })).toHaveLength(2);
  });

  it("S10·422:env 兜底键显「nothing to clear here」解释(无按钮),重拉复位(#767 §1.3 新分支)", async () => {
    vi.mocked(clearOpsApiKey).mockRejectedValue(
      Object.assign(new Error("api_keys[zai-coding-cn] 不在配置里"), { status: 422, code: "validation_error" }));
    renderOps();
    goSubTab("Settings");
    fireEvent.click((await screen.findAllByRole("button", { name: "Clear" }))[0]); // zai 格
    expect(await screen.findByText(/nothing to clear here/i)).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull(); // 事后解释贴格子,不弹全局红条
    expect(screen.getAllByRole("button", { name: "Clear" })).toHaveLength(1); // 该格无按钮;jina 不受牵连
    // 重拉成功复位(apply 内)
    vi.mocked(clearOpsApiKey).mockResolvedValue(undefined);
    fireEvent.click(screen.getAllByRole("button", { name: "Clear" })[0]); // jina
    await waitFor(() => expect(screen.getAllByRole("button", { name: "Clear" })).toHaveLength(2));
    expect(screen.queryByText(/nothing to clear here/i)).toBeNull();
  });

  it("S10·500:全局红条人话化「Clear failed: boom」,不静默吞(评审③)", async () => {
    vi.mocked(clearOpsApiKey).mockRejectedValue(new Error("boom"));
    renderOps();
    goSubTab("Settings");
    fireEvent.click((await screen.findAllByRole("button", { name: "Clear" }))[0]);
    expect(await screen.findByText(/Clear failed: boom/)).toBeTruthy();
  });

  it("S11:jina 工具密钥行;未配置可填,保存走 tool_keys 分捅", async () => {
    vi.mocked(getOpsAgentConfig).mockResolvedValue({ ...CFG_MOCK, tool_keys: {} });
    vi.mocked(putOpsAgentConfig).mockResolvedValue({ ...CFG_MOCK, tool_keys: { jina: { configured: true, tail4: "9999" } } });
    renderOps();
    goSubTab("Settings");
    const key = await screen.findByLabelText("jina");
    expect((key as HTMLInputElement).placeholder).toBe("Enter the API key for jina");
    fireEvent.change(key, { target: { value: "jina_xyz_9" } });
    fireEvent.click(screen.getByRole("button", { name: "Save all" }));
    await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
      model_health: "zai-coding-cn/glm-5.3-flash",
      model_discover: "zai-coding-cn/glm-5.3",
      tool_keys: { jina: "jina_xyz_9" }, // 槽闭集 {"jina"} 在后端
    }));
    expect(await screen.findByText(/Configured \(•••• 9999\)/)).toBeTruthy();
  });

  it("S12+#399:密钥框 new-password、type=password(搜索框已随网格删除)", async () => {
    vi.mocked(getOpsAgentConfig).mockResolvedValue({ ...CFG_MOCK, api_keys: {} });
    renderOps();
    goSubTab("Settings");
    const key = (await screen.findByLabelText("zai-coding-cn")) as HTMLInputElement;
    // #399:密码框上的 off 被 Chromium 历来忽略,new-password = 「非登录表单
    // 勿灌已存凭据」的标准契约(登录页 AdminPage 的 current-password 语义不动)
    expect(key.autocomplete).toBe("new-password");
    expect(key.type).toBe("password");
  });

  // 票 #781 孤儿草稿(review S-1 / 设计稿 §1.3):草稿按供应商 id 存、不清,
  // 某家两轮都不用时草稿页面看不见但「保存全部」照提交——加提示行列名,
  // 点名字把健康轮切到那家让草稿可见(默认健康轮;已在任一轮选中就不是孤儿)。
  it("#781·a:选 A 填 key → 切 B → 保存前提示行显 A 的名字;无孤儿时不显", async () => {
    vi.mocked(getOpsAgentConfig).mockResolvedValue({ ...CFG_MOCK, api_keys: {} });
    renderOps();
    goSubTab("Settings");
    const provider = await screen.findByRole("combobox", { name: /health-round provider/i });
    // 无草稿无孤儿 → 行不在
    expect(screen.queryByText(/Unsaved key drafts:/i)).toBeNull();
    await openCombobox(provider);
    fireEvent.click(screen.getByRole("option", { name: /^fake-prov/ }));
    const key = await screen.findByPlaceholderText("Enter the API key for fake-prov");
    fireEvent.change(key, { target: { value: "sk-ant-4321" } });
    // 切回 zai:fake-prov 的草稿变孤儿(页面看不见),提示行显名字
    await openCombobox(provider);
    fireEvent.click(screen.getByRole("option", { name: /^zai-coding-cn/ }));
    expect(await screen.findByText(/Unsaved key drafts:/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: "fake-prov" })).toBeTruthy();
  });

  it("#781·b:点名字把健康轮切到那家,草稿值随选可见", async () => {
    vi.mocked(getOpsAgentConfig).mockResolvedValue({ ...CFG_MOCK, api_keys: {} });
    renderOps();
    goSubTab("Settings");
    const provider = await screen.findByRole("combobox", { name: /health-round provider/i });
    await openCombobox(provider);
    fireEvent.click(screen.getByRole("option", { name: /^fake-prov/ }));
    const key = await screen.findByPlaceholderText("Enter the API key for fake-prov");
    fireEvent.change(key, { target: { value: "sk-ant-4321" } });
    await openCombobox(provider);
    fireEvent.click(screen.getByRole("option", { name: /^zai-coding-cn/ }));
    fireEvent.click(await screen.findByRole("button", { name: "fake-prov" }));
    expect((screen.getByRole("combobox", { name: /health-round provider/i }) as HTMLInputElement).value).toMatch(/fake-prov/);
    expect(((await screen.findByLabelText("fake-prov")) as HTMLInputElement).value).toBe("sk-ant-4321");
    // 草稿随选可见 → 孤儿行消失
    await waitFor(() => expect(screen.queryByText(/Unsaved key drafts:/i)).toBeNull());
  });

  // P1(#792 评审):已配置格「更换 → 填新值 → 取消更换」输入框收起但草稿
  // 还在、保存照提交——提示行列出该家;点名字撐开更换框让草稿可见;
  // 保存载荷里确有新值。修前(判据只看「不在两轮选中集合」)红。
  it("#781·c:已配置→更换→填→取消更换 → 提示行列出;点名字撐开更换框;保存载荷有新值", async () => {
    vi.mocked(putOpsAgentConfig).mockResolvedValue(CFG_MOCK);
    renderOps();
    goSubTab("Settings");
    // 修前:行不在(判据漏了这个形态)
    expect(screen.queryByText(/Unsaved key drafts:/i)).toBeNull();
    fireEvent.click((await screen.findAllByRole("button", { name: "Replace" }))[0]); // 健康块 zai 格
    const key = screen.getByLabelText("zai-coding-cn") as HTMLInputElement;
    fireEvent.change(key, { target: { value: "sk-new-777" } });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" })); // 取消更换:输入框收起,草稿还在
    expect(screen.queryByLabelText("zai-coding-cn")).toBeNull();
    expect(await screen.findByText(/Unsaved key drafts:/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: "zai-coding-cn" })).toBeTruthy();
    // 点名字:撐开更换框,草稿值随选可见
    fireEvent.click(screen.getByRole("button", { name: "zai-coding-cn" }));
    expect(((await screen.findByLabelText("zai-coding-cn")) as HTMLInputElement).value).toBe("sk-new-777");
    fireEvent.click(screen.getByRole("button", { name: "Save all" }));
    await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
      model_health: "zai-coding-cn/glm-5.3-flash",
      model_discover: "zai-coding-cn/glm-5.3",
      api_keys: { "zai-coding-cn": "sk-new-777" },
    }));
  });

  it("#781·d:S-3:只打空格的草稿不列;jina 已配置+取消更换的草稿列进提示行", async () => {
    renderOps();
    goSubTab("Settings");
    fireEvent.click((await screen.findAllByRole("button", { name: "Replace" }))[1]); // jina 格
    fireEvent.change(screen.getByLabelText("jina"), { target: { value: "   " } });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    // 只打空格 = 空草稿(save() 同口径跳过):行不出现
    expect(screen.queryByText(/Unsaved key drafts:/i)).toBeNull();
    fireEvent.click(screen.getAllByRole("button", { name: "Replace" })[1]);
    fireEvent.change(screen.getByLabelText("jina"), { target: { value: "jina_new_9" } });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    // jina 草稿有值、输入框已收起 → 列进提示行(工具密钥同判)
    expect(await screen.findByText(/Unsaved key drafts:/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: "jina" })).toBeTruthy();
  });

  it("S13:成本提示有价显 / 无价隐(目录可得才显)", async () => {
    renderOps();
    goSubTab("Settings");
    const model = await screen.findByRole("combobox", { name: /health-round model/i });
    // 初始:健康轮 glm-5.3-flash 无价 → 健康块无提示(发现轮 glm-5.3 有价,其提示不掺断言)
    expect(within(fieldOf(model)).queryByText(/Reference cost/i)).toBeNull();
    await openCombobox(model);
    fireEvent.click(screen.getByRole("option", { name: "glm-5.3" }));
    const hint = await within(fieldOf(model)).findByText(/Reference cost/i);
    expect(hint.textContent).toMatch(/1\.4/);
    expect(hint.textContent).toMatch(/4\.4/);
    await openCombobox(model);
    fireEvent.click(screen.getByRole("option", { name: "glm-5.3-flash" }));
    await waitFor(() => expect(within(fieldOf(model)).queryByText(/Reference cost/i)).toBeNull());
  });

  it("S14:删除的面不在 = 无 searchbox、无「API Keys」节头;Model config / Tool keys 节头在", async () => {
    renderOps();
    goSubTab("Settings");
    await screen.findByRole("combobox", { name: /health-round provider/i });
    expect(screen.queryByRole("searchbox")).toBeNull();
    expect(screen.queryByRole("heading", { name: "API Keys" })).toBeNull();
    expect(screen.getByRole("heading", { name: "Model config" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Tool keys" })).toBeTruthy();
  });

  it("S15:「只写不回显」说明全节只出现一次(D-08)", async () => {
    renderOps();
    goSubTab("Settings");
    await screen.findByText(/write-only/i);
    expect(screen.getAllByText(/write-only/i)).toHaveLength(1);
  });

  it("blank key inputs omit api_keys from the payload (保持不改)", async () => {
    vi.mocked(putOpsAgentConfig).mockResolvedValue(CFG_MOCK);
    renderOps();
    goSubTab("Settings");
    const model = await screen.findByRole("combobox", { name: /discover-round model/i });
    await openCombobox(model);
    fireEvent.click(screen.getByRole("option", { name: "glm-5.3-flashx" }));
    fireEvent.click(screen.getByRole("button", { name: "Save all" }));
    await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
      model_health: "zai-coding-cn/glm-5.3-flash", model_discover: "zai-coding-cn/glm-5.3-flashx",
    }));
  });

  it("save failure shows readable text, never the raw code", async () => {
    vi.mocked(putOpsAgentConfig).mockRejectedValue(Object.assign(
      new Error("model_health 未在 zai-coding-cn 装载目录内(glm-4.6v/…): zai-coding-cn/gpt-4o"),
      { status: 422, code: "validation_error" },
    ));
    renderOps();
    goSubTab("Settings");
    fireEvent.click(await screen.findByRole("button", { name: "Save all" }));
    await waitFor(() => expect(screen.getByText(/未在 zai-coding-cn 装载目录内/)).toBeTruthy());
    expect(screen.queryByText(/validation_error/)).toBeNull();
  });

  it("catalog fallback is surfaced, not disguised (catalog_source=fallback)", async () => {
    vi.mocked(getOpsAgentConfig).mockResolvedValue({
      model_health: "zai-coding-cn/glm-5.3", model_discover: "zai-coding-cn/glm-5.3",
      api_keys: {}, tool_keys: {},
      catalog: { "zai-coding-cn": [{ id: "glm-5.3", name: "GLM-5.3", cost: null }] },
      catalog_source: "fallback" as const,
    });
    renderOps();
    goSubTab("Settings");
    expect(await screen.findByText(/fell back/i)).toBeTruthy();
  });
});

// ── 表单基线与保存全部(票 #150 G-08 保留面,#767 载体换 combobox)──────

describe("OpsPage — 设置页基线与节头(票 #150 保留,#767 载体换)", () => {
  beforeEach(() => {
    vi.mocked(getOpsAgentConfig).mockResolvedValue(CFG_MOCK);
  });

  it("G-08:块内 provider+model 同一基线行容器;标签在上/控件在下;成本帮助行在控件下方", async () => {
    renderOps();
    goSubTab("Settings");
    const healthProv = await screen.findByRole("combobox", { name: /health-round provider/i });
    const healthModel = screen.getByRole("combobox", { name: /health-round model/i });
    const discProv = screen.getByRole("combobox", { name: /discover-round provider/i });
    const discModel = screen.getByRole("combobox", { name: /discover-round model/i });
    // 块内同容器(两块分立:#767 §1.1 两轮各一块,四控件跨块不再同格)
    const rowOf = (el: HTMLElement) => fieldOf(el).parentElement!;
    expect(rowOf(healthProv)).toBe(rowOf(healthModel));
    expect(rowOf(discProv)).toBe(rowOf(discModel));
    expect(rowOf(healthProv)).not.toBe(rowOf(discProv));
    // 标签在上、控件在下(同一字段容器内,标签 span 先于 combobox)
    expect(fieldOf(healthProv).firstChild?.textContent).toMatch(/health-round provider/i);
    // 帮助行在控件下方:选中带价模型后,成本提示位于同字段控件之后(不抬标签)
    const model = healthModel;
    await openCombobox(model);
    fireEvent.click(screen.getByRole("option", { name: "glm-5.3" }));
    const hint = await within(fieldOf(model)).findByText(/Reference cost/i);
    expect(hint.compareDocumentPosition(model) & Node.DOCUMENT_POSITION_PRECEDING)
      .toBeTruthy();
  });

  it("保存全部上移节头:与节标题同排 + 一行说明;契约不变 = 单次 PUT 同交模型与 key", async () => {
    vi.mocked(putOpsAgentConfig).mockResolvedValue(CFG_MOCK);
    renderOps();
    goSubTab("Settings");
    const saveAll = await screen.findByRole("button", { name: "Save all" });
    // 节头行:按钮的容器行同排着节标题 h2(不再是表单下随行按钮)
    const headRow = saveAll.closest("div")?.parentElement;
    expect(headRow?.querySelector("h2")?.textContent).toMatch(/model config/i);
    // 一行说明:同时提交模型与 key(单次提交)
    expect(screen.getByText(/in one request/i)).toBeTruthy();
    // 契约不变:填 key 后单次 PUT 同交 model_* 与 api_keys(ADR 0005 面)
    const provider = await screen.findByRole("combobox", { name: /health-round provider/i });
    await openCombobox(provider);
    fireEvent.click(screen.getByRole("option", { name: /^fake-prov/ }));
    fireEvent.change(screen.getByLabelText("fake-prov"), { target: { value: "sk-1" } });
    fireEvent.click(saveAll);
    await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledTimes(1));
    expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
      model_health: "fake-prov/fake-7b",
      model_discover: "zai-coding-cn/glm-5.3",
      api_keys: { "fake-prov": "sk-1" },
    });
  });

  it("zh-CN:节标题纯中文(「模型配置」「工具密钥」)+「保存全部」", async () => {
    renderWithI18n(<OpsHost overrides={{}} />, { locale: "zh-CN" });
    fireEvent.click(screen.getByRole("link", { name: "设置" }));
    expect(await screen.findByRole("heading", { name: "模型配置" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "工具密钥" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "保存全部" })).toBeTruthy();
  });
});

// ── 模块级缓存(票 #742 立,#767 沿用;key 格子交互测试已并入上两 describe)──

describe("OpsPage — agent config 模块缓存(票 #742)", () => {
  beforeEach(() => {
    vi.mocked(getOpsAgentConfig).mockResolvedValue(CFG_MOCK);
  });

  it("模块级缓存:第二次挂载先显缓存再后台刷新(fetch 在飞也立即可见)", async () => {
    // 第一挂载正常加载 → 缓存落盘
    const first = renderOps();
    goSubTab("Settings");
    await screen.findByText(/Configured \(•••• 9988\)/);
    first.unmount();
    // 第二挂载:fetch 挂起(手动 Promise 不解),缓存即刻呈现(切 tab 零等待)
    let resolveSecond!: (c: typeof CFG_MOCK) => void;
    vi.mocked(getOpsAgentConfig).mockReturnValue(new Promise((res) => { resolveSecond = res; }));
    renderOps();
    goSubTab("Settings");
    expect(screen.getByText(/Configured \(•••• 9988\)/)).toBeTruthy(); // 同步断言:缓存先行
    resolveSecond(CFG_MOCK);
  });
});

// ── 视觉门 2026-10-21 同根因补收口:搜索输入统一件(另两处原生 search)──

describe("OpsPage — 搜索输入统一件(视觉门同根因补收口)", () => {
  it("#558 切桥:驾驶舱无 searchbox(发现轮输入框下线;判例检索面另案保留)", () => {
    renderOps();
    // 驾驶舱面不再有搜索输入件(OpsSearchInput 其余调用面:档案检索/别名查询不受影响)
    expect(screen.queryByRole("searchbox", { name: /discover input/i })).toBeNull();
  });

  it("档案判例检索:清除钮输入后在扬、点击清空;Enter 即查行为经统一件透传不回归", async () => {
    renderOps();
    goSubTab("Archive");
    const box = await screen.findByRole("searchbox", { name: /keywords/i });
    fireEvent.change(box, { target: { value: "mirror" } });
    fireEvent.click(screen.getByRole("button", { name: /clear search/i }));
    expect((box as HTMLInputElement).value).toBe("");
    // Enter 即查(onKeyDown 透传):检索词直达 listOpsPrecedents
    fireEvent.change(box, { target: { value: "sunset" } });
    fireEvent.keyDown(box, { key: "Enter" });
    await waitFor(() => expect(vi.mocked(listOpsPrecedents)).toHaveBeenCalledWith("sunset"));
  });
});

// ── 档案子 tab:判例检索/详情/导出(原 PrecedentsSection 行为搬迁)──────

describe("OpsPage — archive: precedents & export", () => {
  it("precedent list renders names; search box drives kws query; detail opens read-only", async () => {
    vi.mocked(readOpsPrecedent).mockResolvedValue("# 判例:人裁同意\n\nfrontmatter…\n");
    renderOps();
    goSubTab("Archive");
    // #149:行含文件名日期派生相对时间 → 可访问名为「文件名 + N days ago」,
    // 按含文件名匹配(行为断言不变:点名开全文)
    const item = await screen.findByRole("button", { name: /2026-10-18-a-case\.md/ });
    fireEvent.click(item);
    expect(vi.mocked(readOpsPrecedent)).toHaveBeenCalledWith("2026-10-18-a-case.md");
    expect(await screen.findByText(/# 判例:人裁同意/)).toBeTruthy();
    // 关弹窗(Base UI 对话框会把背景置 inert,不关则背景不可查)
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    // 检索:kws 输入 → listOpsPrecedents(kws)
    fireEvent.change(screen.getByRole("searchbox", { name: /keywords/i }), {
      target: { value: "sunset mirror" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => expect(vi.mocked(listOpsPrecedents)).toHaveBeenCalledWith("sunset mirror"));
  });

  it("export button downloads the zip blob", async () => {
    const createObjectURL = vi.fn(() => "blob:mock");
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { value: createObjectURL, configurable: true });
    Object.defineProperty(URL, "revokeObjectURL", { value: revokeObjectURL, configurable: true });
    vi.mocked(exportOpsPrecedents).mockResolvedValue(new Blob(["zip"]));
    renderOps();
    goSubTab("Archive");
    fireEvent.click(await screen.findByRole("button", { name: "Export precedents (.zip)" }));
    await waitFor(() => expect(createObjectURL).toHaveBeenCalled());
    expect(vi.mocked(exportOpsPrecedents)).toHaveBeenCalled();
  });
});

// ── 票 #742:待处理横幅 + 待处理两键面 + 裁完即消 ───────────────────

const PENDING_ITEM = {
  id: "2026-12-01-item-aaaa000001", action: "retry_download",
  args: { source: "spamhaus_drop" },
  evidence: { consecutive_failures: 3, error_code: "HTTP 403" },
  impact: "spamhaus_drop 数据停更,威胁覆盖面收缩",
  rollback: "重新触发下载即可恢复;无不可逆变更",
  dedup_key: { source: "spamhaus_drop", probe_class: "download", error_signature: "http_403" },
  severity: "high", cause_group: "download_failure", status: "active",
  supersedes: null, modified: "2026-12-01T10:00:00Z",
};

describe("OpsPage — 待处理横幅与裁完即消(票 #742;视觉门 G-05)", () => {
  it("横幅:N>0 显「N 条等你裁」(琥珀只给事件,硬规⑤);点击进待处理子 tab", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([
      PENDING_ITEM,
      { ...PENDING_ITEM, id: "2026-12-01-item-bbbb000002", args: { source: "greensnow" } },
    ]);
    renderOps();
    fireEvent.click(await screen.findByRole("button", { name: /2 items awaiting your ruling/ }));
    expect(screen.getByRole("heading", { name: /^Pending( \(\d+\))?$/ })).toBeTruthy();
  });

  it("N=0 不显横幅(默认 mock 空列表;琥珀不挂恒态,硬规⑤)", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([]);
    renderOps();
    await screen.findByRole("heading", { name: "Past rounds" });
    expect(screen.queryByRole("button", { name: /awaiting your ruling/ })).toBeNull();
  });

  it("裁完即消:点「停用」→ 行即时移除 + 回执 + 横幅重拉归零消失(变异①锚:去掉 onDecided 重拉本用例红)", async () => {
    // 前两次调用 = 挂载横幅 + 待处理面各自 load(同一条目);之后 = 裁完重拉(空)
    vi.mocked(getOpsItems).mockResolvedValueOnce([PENDING_ITEM])
      .mockResolvedValueOnce([PENDING_ITEM]).mockResolvedValue([]);
    vi.mocked(decideOpsItem).mockResolvedValue({
      item: PENDING_ITEM.id, decision: "disable", status: "done", executed: true,
      precedent: "2026-12-01-ruling-abc.md", wake_at: null, already_done: false,
    });
    renderOps();
    // 横幅先在场(1 条 active);切进待处理
    await screen.findByRole("button", { name: /1 items awaiting your ruling/ });
    goSubTab("Pending");
    expect(await screen.findByRole("heading", { name: "Pending (1)" })).toBeTruthy();
    // 问句一句 + 后果随键 + 两键并排
    expect(screen.getByText("Source spamhaus_drop keeps failing")).toBeTruthy();
    expect(screen.getByText(/stops downloading and disappears from lookups/)).toBeTruthy();
    expect(screen.getByText(/no reminders for 7 days/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Disable" }));
    expect(vi.mocked(decideOpsItem)).toHaveBeenCalledWith(PENDING_ITEM.id, "disable", undefined);
    // 回执(role=status)+ 行即时移除(裁完即消)
    expect(await screen.findByText("Disabled spamhaus_drop")).toBeTruthy();
    expect(screen.queryByText("Source spamhaus_drop keeps failing")).toBeNull();
    expect(screen.getByRole("heading", { name: "Pending (0)" })).toBeTruthy();
    // 横幅重拉:第二次 getOpsItems 返回空 → 横幅消失(与 Lark 卡片同一份状态)
    await waitFor(() => expect(
      screen.queryByRole("button", { name: /awaiting your ruling/ }),
    ).toBeNull());
  });

  it("继续观察:decide 带 days:7;回执「继续观察到 {date}」", async () => {
    vi.mocked(getOpsItems).mockResolvedValueOnce([PENDING_ITEM])
      .mockResolvedValueOnce([PENDING_ITEM]).mockResolvedValue([]);
    vi.mocked(decideOpsItem).mockResolvedValue({
      item: PENDING_ITEM.id, decision: "watch", status: "snoozed", executed: false,
      precedent: null, wake_at: "2026-12-08T10:00:00Z", already_done: false,
    });
    renderOps();
    goSubTab("Pending");
    fireEvent.click(await screen.findByRole("button", { name: "Watch for 7 more days" }));
    expect(vi.mocked(decideOpsItem)).toHaveBeenCalledWith(PENDING_ITEM.id, "watch", { days: 7 });
    expect(await screen.findByText(/Watching until 2026-12-08/)).toBeTruthy();
  });

  it("decide 失败:红条 alert 人话化,行不消失", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([PENDING_ITEM]);
    vi.mocked(decideOpsItem).mockRejectedValue(Object.assign(
      new Error("unknown source"), { status: 500, code: "internal" }));
    renderOps();
    goSubTab("Pending");
    fireEvent.click(await screen.findByRole("button", { name: "Disable" }));
    await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());
    expect(screen.getByRole("alert").textContent).toMatch(/Action failed/);
    expect(screen.getByText("Source spamhaus_drop keeps failing")).toBeTruthy();
  });
});

afterEach(() => {
  vi.useRealTimers();
});
