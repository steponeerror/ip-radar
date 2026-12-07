import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { ReactElement } from "react";
import { useState } from "react";
import { screen, fireEvent, waitFor, act, within } from "@testing-library/react";
import OpsPage from "../OpsPage";
import { TasksContext, type TasksCtxValue } from "../../tasks/useTasks";
import type { TaskState } from "../../api";
import { renderWithI18n } from "../../test/i18nTestUtils";
import {
  startOpsRound, readOpsLedger, listOpsPrecedents, readOpsPrecedent, exportOpsPrecedents,
  listOpsPackages, readOpsPackage,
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

function OpsHost({ overrides, initReport, initView }: { overrides: Partial<TasksCtxValue>; initReport?: string | null; initView?: string | null }) {
  const [sub, setSub] = useState<string | null>(null);
  const [report, setReport] = useState<string | null>(initReport ?? null);
  const [view, setView] = useState<string | null>(initView ?? null);
  return wrapCtx(overrides, <OpsPage sub={sub} report={report} view={view} onSubChange={setSub}
    onReportChange={setReport} onViewChange={setView} onUnauthorized={handleUnauthorized} />);
}

function renderOps(overrides: Partial<TasksCtxValue> = {}, opts: { initReport?: string | null; initView?: string | null } = {}) {
  const { rerender, ...rest } = renderWithI18n(<OpsHost overrides={overrides} initReport={opts.initReport} initView={opts.initView} />);
  return {
    ...rest,
    rerenderOps: (next: Partial<TasksCtxValue>) =>
      rerender(<OpsHost overrides={next} initReport={opts.initReport} initView={opts.initView} />),
  };
}

const opsTask = (state: TaskState["state"]): TaskState => ({
  id: "t1", source: "ops", host: null, state, error: null, batch_id: null,
});

// 子 tab 切换助手(#815 PR①:子页导航 = SubNav 真链接,role=link;
// 顶 tab 仍是 role=tab 不受影响)
const goSubTab = (name: string | RegExp) =>
  fireEvent.click(screen.getByRole("link", { name }));

// 档案视图切换助手(#961 修批第 1 条:闭集三选;#961 评审 P2-3 改真链接,
// role=link + aria-current,与 SubNav 同款)
const goArchiveView = (name: string | RegExp) =>
  fireEvent.click(screen.getByRole("link", { name }));

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(readOpsLedger).mockResolvedValue(LEDGER_MD);
  vi.mocked(listOpsPrecedents).mockResolvedValue(["2026-10-18-a-case.md"]);
});

// ── 票 #142:二级子 tab 重组 ─────────────────────────────────────────────

describe("OpsPage — 子 tab 重组(票 #142)", () => {
  it("默认子 tab=轮次:驾驶舱+过去轮次在场;待处理/档案内容不在 DOM(#815 PR② 设置子页拆走)", () => {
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
    // #815 PR②:设置子页拆走(模型配置/密钥管理 = 设置顶 tab providers/models)
    expect(screen.queryByRole("link", { name: "Settings" })).toBeNull();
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

  it("切「档案」→ 报告缺省;历史视图=台账表(列名/时间戳);判例视图=规则库+导出(#961 第 1 条:三段只渲染选中的一段;#149 标题去「(只读)」)", async () => {
    renderOps();
    goSubTab("Archive");
    // 缺省 = 报告视图(票 #156:旧包档案化——报告区驻档案 tab,只读;裁决交互已移除)
    expect(await screen.findByRole("heading", { name: /^Reports( \(\d+\))?$/ })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: /^History/ })).toBeNull();
    // 历史视图:台账表 + 票 #148 统一件列名(与轮次表同集 ops.col.*)+ 相对时间 title 完整戳
    goArchiveView("History");
    expect(await screen.findByRole("heading", { name: /^History( \(\d+\))?$/ })).toBeTruthy();
    expect(await screen.findByRole("columnheader", { name: "Round" })).toBeTruthy();
    for (const h of ["Time", "Model", "Usage", "Cost", "Note"]) {
      expect(screen.getByRole("columnheader", { name: h })).toBeTruthy();
    }
    expect(screen.getByTitle("2026-10-20")).toBeTruthy();
    expect(screen.getByRole("cell", { name: "discover" })).toBeTruthy();
    // 判例视图:规则库 + 导出
    goArchiveView("Precedents");
    expect(await screen.findByRole("heading", { name: /^Precedents( \(\d+\))?$/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Export precedents (.zip)" })).toBeTruthy();
  });

  it("恒挂注记不撤(#742 措辞改两键/Lark/判例库)", () => {
    renderOps();
    expect(screen.getByText(/Lark card or right here/i)).toBeTruthy();
  });
});

// ── 票 #147:壳层视觉修约(underline 子 tab / 注记降级 / 节头行规范)──────

describe("OpsPage — 壳层视觉修约(票 #147)", () => {
  it("注记降级不撤除:一行注记恒挂于全部子页(#742 措辞改两键/Lark;#815 PR② 起三张子页)", () => {
    renderOps();
    const names = ["Rounds", "Pending", "Archive"] as const;
    for (const name of names) {
      if (name !== "Rounds") goSubTab(name);
      expect(screen.getByText(/Lark card or right here/i)).toBeTruthy();
    }
  });

  it("SubNav 子页导航:切换后 aria-current 仅激活项为 page(真链接语义,设计稿 §B)", () => {
    renderOps();
    const names = ["Rounds", "Pending", "Archive"] as const;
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
    goArchiveView("History"); // #961 第 1 条:台账驻历史执行视图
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
    goArchiveView("History"); // #961 第 1 条:台账驻历史执行视图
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
    goArchiveView("History");
    expect(await screen.findByRole("heading", { name: "History (2)" })).toBeTruthy();
    goArchiveView("Precedents");
    expect(await screen.findByRole("heading", { name: "Precedents (1)" })).toBeTruthy();
    // 切换件计数(#961 第 1 条):访问过的两段计数如实;报告列表未访问不谎报
    expect(screen.getByRole("link", { name: "History (2)" })).toBeTruthy();
    // 计数上提在节渲染 commit 后一拍,用 findBy 等待
    expect(await screen.findByRole("link", { name: "Precedents (1)" })).toBeTruthy();
    expect(screen.getByRole("link", { name: /^Reports$/ })).toBeTruthy();
  });

  it("空列表显基准「暂无」式空态(历史空/规则空),不留纯空白;空表计数如实显 (0)(视觉门 2026-10-21 微5)", async () => {
    vi.mocked(readOpsLedger).mockResolvedValue("# 运营轮次台账\n");
    vi.mocked(listOpsPrecedents).mockResolvedValue([]);
    renderOps();
    goSubTab("Archive");
    goArchiveView("History");
    expect(await screen.findByText("No history entries yet")).toBeTruthy();
    // 空表不谎报 = 如实显 (0)(基准「数据源 (60)」式在空态同样成立)
    expect(screen.getByRole("heading", { name: "History (0)" })).toBeTruthy();
    goArchiveView("Precedents");
    expect(await screen.findByText("No precedents yet")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Precedents (0)" })).toBeTruthy();
  });

  it("「(只读)」限定词移出标题:标题无括号限定词,只读声明入档案面副注(一次,不逐节重复)", async () => {
    renderOps();
    goSubTab("Archive");
    goArchiveView("History");
    expect(await screen.findByRole("heading", { name: "History (2)" })).toBeTruthy();
    // 副注一次覆盖档案面(反噪音纪律,同 #150 占位说明只现一次)
    expect(screen.getAllByText(/read-only audit face/i)).toHaveLength(1);
    expect(screen.queryByText(/\(read-only\)/)).toBeNull();
  });

  it("判例库页顶一句(票 #742):agent 消费方与配额(DEEP ≤3/假设、SYNTH ≤8)一次说明", async () => {
    renderOps();
    goSubTab("Archive");
    goArchiveView("Precedents");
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
    goArchiveView("Precedents");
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

// ── 票 #767 设置页已在 #815 PR② 退役:combobox + 密钥格用例随 ConfigSection
// 删除,行为面在 SettingsProviders.test.tsx / SettingsModels.test.tsx /
// modelOptions.test.ts 重写(jsdom 弹层注记:Base UI 弹层 click 不开、
// keyDown ArrowDown 可开,沿用 openCombobox 助手,见 SettingsModels.test.tsx)。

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
    // #961 修批第 1 条:三段只渲染选中的一段;判例检索要先切到「判例」视图
    goArchiveView("Precedents");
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
    // #961 修批第 1 条:档案缺省「报告」视图;判例面要先切到「判例」
    goArchiveView("Precedents");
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
    goArchiveView("Precedents");
    fireEvent.click(await screen.findByRole("button", { name: "Export precedents (.zip)" }));
    await waitFor(() => expect(createObjectURL).toHaveBeenCalled());
    expect(vi.mocked(exportOpsPrecedents)).toHaveBeenCalled();
  });
});

// ── #961 修批第 1 条:档案页摆法——顶部闭集切换(报告/历史执行/判例),
// 三段只渲染选中的一段;报告详情整块替换内容区 ──────────────────

describe("OpsPage — 档案视图切换(#961 修批第 1 条)", () => {
  it("缺省「报告」:只渲染报告列表,历史/判例不在场;切换件计数如实", async () => {
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-12-06-1900-health.md", size: 8192, modified: "2026-12-06T19:00:00Z" },
    ]);
    renderOps();
    goSubTab("Archive");
    expect(await screen.findByRole("link", { name: /^Reports/ })).toHaveAttribute("aria-current", "page");
    // 三段只渲染选中的一段:历史/判例节不渲染(只看得到切换件上的 tab)
    expect(screen.queryByRole("searchbox", { name: /keywords/i })).toBeNull();
    expect(screen.queryByText("Refresh")).toBeNull(); // 台账刷新钮(历史段独有)不在场
    // 切换件计数:报告计数已到(1);历史/判例未访问不显数(宁少算)
    expect(await screen.findByRole("link", { name: "Reports (1)" })).toBeTruthy();
    expect(screen.getByRole("link", { name: /^History$/ })).not.toHaveAttribute("aria-current");
    expect(screen.getByRole("link", { name: /^Precedents$/ })).toBeTruthy();
  });

  it("切「历史执行」:只渲染台账节,报告列表撤下;再切回报告恢复", async () => {
    renderOps();
    goSubTab("Archive");
    await screen.findByRole("link", { name: /^Reports/ });
    goArchiveView("History");
    // 台账行在场(2 行 mock);报告列表不在场
    await screen.findByTitle("2026-10-20");
    expect(screen.queryByRole("heading", { name: /^Reports/ })).toBeNull();
    // 切回:报告列表恢复(计数已到,名带 (0) → 用正则点名)
    goArchiveView(/^Reports/);
    expect(await screen.findByRole("heading", { name: /^Reports/ })).toBeTruthy();
    expect(screen.getByRole("link", { name: "History (2)" })).toBeTruthy();
  });

  it("切「判例」:只渲染判例库节", async () => {
    renderOps();
    goSubTab("Archive");
    goArchiveView("Precedents");
    expect(await screen.findByRole("heading", { name: /^Precedents \(/ })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: /^Reports/ })).toBeNull();
  });

  it("报告详情(?report=)整块替换内容区:列表不显,切换件仍在;返回清 report 留 view", async () => {
    vi.mocked(readOpsPackage).mockResolvedValue("# 健康轮 12-06 19:00 — 不用管。x\n\n**结论:不用管。** x\n\n## 门\n\n门全过,不影响本轮结论。\n\n| 门 | 相位 | 结果 | 这轮实测 | 读取 |\n|---|---|---|---|---|\n");
    renderOps({}, { initReport: "2026-12-06-1900-health.md", initView: "ledger" });
    goSubTab("Archive");
    // 深链:详情在屏,报告列表/台账都不显;切换件仍在
    // (#961 评审 S-12:带 report= 时切换件选中「报告」,内容与选中态一致)
    await screen.findByRole("button", { name: /← Back to reports/ });
    // 详情态仍带「Reports」节头(无计数);列表行不在场 = 整块替换
    expect(screen.queryByTitle("2026-10-20")).toBeNull(); // 台账行不在场
    expect(screen.queryByRole("button", { name: "No history entries yet" })).toBeNull();
    // 详情态计数不显(detail 态 onCount(null))→ 链接名裸「Reports」
    expect(screen.getByRole("link", { name: /^Reports$/ })).toHaveAttribute("aria-current", "page");
    // 返回:清 report 留 view → 回到历史执行
    fireEvent.click(screen.getByRole("button", { name: /← Back to reports/ }));
    await screen.findByTitle("2026-10-20");
    expect(screen.queryByRole("heading", { name: /^Reports/ })).toBeNull();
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

// #844:包名(=en ops.col.pkg「报告」)列不折行——单元格 whitespace-nowrap,
// 窄容器由表容器 overflow-auto 真横滚兜底,不再右缘裁字。
describe("OpsPage — 报告(包名)列不折行(#844)", () => {
  it("包名单元格 whitespace-nowrap", async () => {
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-12-04-0800-health.md", size: 512, modified: "2026-12-04T08:00:00Z" },
    ]);
    renderOps();
    expect(await screen.findByRole("heading", { name: /Past rounds/ })).toBeTruthy();
    // 孤儿包折叠行展开,包名按钮才入场(同 #147 计数用例的展开路径)
    fireEvent.click(screen.getByRole("button", { name: /unrecorded round package/ }));
    const pkgBtn = await screen.findByRole("button", { name: "2026-12-04-0800-health.md" });
    expect(pkgBtn.closest("td")).toHaveClass("whitespace-nowrap");
  });

  // #853 评审修批 P2-2:数据行包名 td(OpsCockpit.tsx:476)同钉 nowrap——
  // 上例只走孤儿包路径,数据行挂包路径删 nowrap 会全绿(评审原话)
  it("数据行挂包的包名 td 也 whitespace-nowrap(#853 P2-2)", async () => {
    vi.mocked(readOpsLedger).mockResolvedValue([
      "| 日期 | 轮次 | model | 用量 | 备注 |",
      "|---|---|---|---|---|",
      "| 2026-12-04 | full | glm-5.3-flash | in=2870 out=801 total=3671 cost=0.00000012 | tools=1 |",
    ].join("\n"));
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-12-04-0800-full.md", size: 512, modified: "2026-12-04T08:00:00Z" },
    ]);
    renderOps();
    expect(await screen.findByRole("heading", { name: /Past rounds/ })).toBeTruthy();
    // 新写口包名(日期-HHMM-轮次.md)按 pkgMatchesRow 挂到数据行,
    // 无孤儿 → 不出现折叠行,按钮直接在数据行 td 里
    const pkgBtn = await screen.findByRole("button", { name: "2026-12-04-0800-full.md" });
    expect(pkgBtn.closest("td")).toHaveClass("whitespace-nowrap");
    // 顺手钉数字列 nowrap(tdNumClass,同批 P2-2 面内)
    const usageCell = pkgBtn.closest("tr")!.querySelector("td.text-right.whitespace-nowrap");
    expect(usageCell).not.toBeNull();
    expect(usageCell!.textContent).toContain("2870");
  });
});
