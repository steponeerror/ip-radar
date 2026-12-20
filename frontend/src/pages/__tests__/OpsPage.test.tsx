import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { ReactElement } from "react";
import { useState } from "react";
import { screen, fireEvent, waitFor, act, within } from "@testing-library/react";
import OpsPage from "../OpsPage";
import { LedgerRecordRow } from "../OpsLedgerTable";
import { TasksContext, type TasksCtxValue } from "../../tasks/useTasks";
import type { TaskState, OpsLedgerOverview, OpsLedgerRecord } from "../../api";
import { renderWithI18n } from "../../test/i18nTestUtils";
import {
  startOpsRound, readOpsLedgerRecords, readOpsRoundsSummary, listOpsPrecedents,
  readOpsPrecedent, exportOpsPrecedents,
  listOpsPackages, readOpsPackage,
  getOpsItems, decideOpsItem,
} from "../../api";
import overviewSample from "../../__fixtures__/ops-ledger/overview.json";

// 夹具再生命令(P2-7:冻结件重排为一行一条后,原值可随时回算;后端解析器
// = master 9be29c6d 的 backend/ipdb/_ops_read.py):
//   cd backend && .venv/bin/python -c "import json; from ipdb._ops_read import \
//     ledger_overview; print(json.dumps(ledger_overview(open('fixtures/ops_archive_sample_ledger.md').read()), ensure_ascii=False))"
// 重排 = 纯序列化(每条记录一行,值零改动;refmt 脚本带回读校验后即删)。

// P4 admin 第四 tab「运营」。历史执行大表(档案页第 2 步·T4):数据 =
// readOpsLedgerRecords 结构化接口(解析/折叠/聚合在后端);样本夹具 =
// T2 样本台账(backend/fixtures/ops_archive_sample_ledger.md)经后端
// ledger_overview 的返回冻结(frontend/src/__fixtures__/ops-ledger/overview.json,
// 缺省 148 行 = 折叠 7 组 + 141 单行)。任务链面(tasks/logs)经 TasksContext
// 直供。vi.mock 本文件只 mock api 层——组件测试不打网络。
vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    startOpsRound: vi.fn(),
    listOpsPackages: vi.fn().mockResolvedValue([]),
    readOpsPackage: vi.fn(),
    readOpsLedgerRecords: vi.fn(),
    readOpsRoundsSummary: vi.fn().mockResolvedValue({}),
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

// 样本总览(T2 对账读数:148 = 129 成功 + 5 失败 + 30 启动失败折 11 行 +
// 3 断路器;其他记录 92 = 内存峰值 85 + 早期直跑 7)
const SAMPLE = overviewSample as unknown as OpsLedgerOverview;

const EMPTY_AGG = {
  by_month: {}, by_day: {},
  total: {
    ok_by_type: {}, failed_by_code: {}, spawn_failed_by_code: {},
    cancelled: 0, breaker_events: 0, cost_ok: null, cost_failed: null,
    cost_other: null, cost_total: null, cost_missing_rows: 0,
    usage_totals: { in: null, out: null, total: null },
  },
};
const EMPTY_OV: OpsLedgerOverview = {
  records: [], other_records: [], fold_groups: [], aggregates: EMPTY_AGG, n: 0,
};

// 记录工厂(后端 OpsLedgerRecordOut 形;只填测试关心的字段)
const rec = (over: Partial<OpsLedgerRecord> & { line_no: number }): OpsLedgerRecord => ({
  raw: `| row ${over.line_no} |`,
  date: "2026-12-01", kind: "round_ok", event: "round_ok", round_type: "health",
  round_id: "", start_hhmm: "", model_label: "glm-5.3-flash", usage: null,
  note_raw: "", error_code: "", channel: "", breaker_code: "", consec: null,
  threshold: null, malformed: false, extra_note: "",
  ...over,
});
const ovFix = (over: Partial<OpsLedgerOverview>): OpsLedgerOverview => ({ ...EMPTY_OV, ...over });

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
// 持有 sub/report/view/filter state 模拟 AdminShell。onUnauthorized 必须恒定:
// banner / 待处理面的 load useCallback 以它为依赖,换新引用会多打一次
// getOpsItems,弄歪 Once 序列。
const handleUnauthorized = vi.fn();

function OpsHost({ overrides, initReport, initView, initFilter, initSub }: {
  overrides: Partial<TasksCtxValue>;
  initReport?: string | null;
  initView?: string | null;
  initFilter?: string | null;
  initSub?: string | null;
}) {
  const [sub, setSub] = useState<string | null>(initSub ?? null);
  const [report, setReport] = useState<string | null>(initReport ?? null);
  const [view, setView] = useState<string | null>(initView ?? null);
  const [filter, setFilter] = useState<string | null>(initFilter ?? null);
  return wrapCtx(overrides, <OpsPage sub={sub} report={report} view={view} filter={filter as "all" | "health" | "discover" | "failed" | "breaker" | null} onSubChange={setSub}
    onReportChange={setReport} onViewChange={setView} onFilterChange={setFilter} onUnauthorized={handleUnauthorized} />);
}

function renderOps(overrides: Partial<TasksCtxValue> = {}, opts: { initReport?: string | null; initView?: string | null; initFilter?: string | null; initSub?: string | null } = {}) {
  const { rerender, ...rest } = renderWithI18n(<OpsHost overrides={overrides} initReport={opts.initReport} initView={opts.initView} initFilter={opts.initFilter} initSub={opts.initSub} />);
  return {
    ...rest,
    rerenderOps: (next: Partial<TasksCtxValue>) =>
      rerender(<OpsHost overrides={next} initReport={opts.initReport} initView={opts.initView} initFilter={opts.initFilter} initSub={opts.initSub} />),
  };
}

const opsTask = (state: TaskState["state"]): TaskState => ({
  id: "t1", source: "ops", host: null, state, error: null, batch_id: null,
});

// 子 tab 切换助手(#815 PR①:子页导航 = SubNav 真链接,role=link)
const goSubTab = (name: string | RegExp) =>
  fireEvent.click(screen.getByRole("link", { name }));

// 档案视图切换助手(#961 修批第 1 条:闭集三选;真链接 role=link)
const goArchiveView = (name: string | RegExp) =>
  fireEvent.click(screen.getByRole("link", { name }));

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(readOpsLedgerRecords).mockResolvedValue(EMPTY_OV);
  vi.mocked(readOpsRoundsSummary).mockResolvedValue({});
  // mockResolvedValue 不被 clearAllMocks 清实现——逐用例重置,防前用例包列渗漏
  vi.mocked(listOpsPackages).mockResolvedValue([]);
  vi.mocked(readOpsPackage).mockResolvedValue("");
  vi.mocked(listOpsPrecedents).mockResolvedValue(["2026-10-18-a-case.md"]);
});

// P2-6c 用 vi.setSystemTime 钉「月份不取浏览器时钟」——用例后还原,防泄到后续用例
afterEach(() => {
  vi.useRealTimers();
});

// ── 票 #142:二级子 tab 重组 ─────────────────────────────────────────────

describe("OpsPage — 子 tab 重组(票 #142)", () => {
  it("默认子 tab=轮次:驾驶舱+过去轮次在场;待处理/档案内容不在 DOM(#815 PR② 设置子页拆走)", () => {
    renderOps();
    expect(screen.getByRole("heading", { name: "Cockpit" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Past rounds" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "Rounds" })).toBeNull();
    expect(screen.queryByRole("heading", { name: /^Pending( \(\d+\))?$/ })).toBeNull();
    expect(screen.queryByRole("heading", { name: "History" })).toBeNull();
    expect(screen.queryByRole("heading", { name: /Precedents/ })).toBeNull();
    expect(screen.queryByRole("combobox", { name: /health-round model/i })).toBeNull();
    const rounds = screen.getByRole("link", { name: "Rounds" });
    expect(rounds).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("navigation", { name: "Operations sub-pages" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Pending" }).getAttribute("aria-current")).toBeNull();
    expect(screen.getByRole("link", { name: "Archive" })).toBeTruthy();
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

  it("切「档案」→ 报告缺省;历史视图=一轮一行大表(六列);判例视图=规则库+导出(#961 第 1 条:三段只渲染选中的一段)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [rec({ line_no: 1, date: "2026-12-01", round_id: "2026-12-01-0800-health", start_hhmm: "0800" })],
    }));
    renderOps();
    goSubTab("Archive");
    expect(await screen.findByRole("heading", { name: /^Reports( \(\d+\))?$/ })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: /^History/ })).toBeNull();
    // 历史视图:六列大表(时间/类型/结果/耗时/成本/报告,ops.col.* 词条)
    goArchiveView("History");
    expect(await screen.findByRole("heading", { name: /^History( \(\d+\))?$/ })).toBeTruthy();
    for (const h of ["Time", "Type", "Result", "Duration", "Cost", "Report"]) {
      expect(screen.getByRole("columnheader", { name: h })).toBeTruthy();
    }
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

// ── 票 #147:壳层视觉修约 ────────────────────────────────────────────────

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
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [
        rec({ line_no: 1, round_id: "2026-10-19-0800-health", start_hhmm: "0800", date: "2026-10-19" }),
        rec({ line_no: 2, round_id: "2026-10-20-0800-health", start_hhmm: "0800", date: "2026-10-20" }),
      ],
    }));
    const withData = renderOps();
    // 孤儿折叠:可见行 = 2 轮次行,计数如实写「2 + 1 pkgs」(G-05/D-04)
    expect(await withData.findByRole("heading", { name: /Past rounds \(2 \+ 1 pkgs\)/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /1 unrecorded round package/ }));
    expect(withData.getByRole("heading", { name: "Past rounds (3)" })).toBeTruthy();
    withData.unmount();
    // 无数据:计数如实显 (0)(空表不谎报)
    vi.mocked(listOpsPackages).mockResolvedValue([]);
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(EMPTY_OV);
    const empty = renderOps();
    expect(await empty.findByText(/No rounds recorded/i)).toBeTruthy();
    expect(empty.getByRole("heading", { name: "Past rounds (0)" })).toBeTruthy();
  });
});

// ── 驾驶舱单卡(票 #148)──────────────────────────────────────────────

describe("OpsPage — 驾驶舱单卡(票 #148)", () => {
  it("状态 chip 内联节头(标题同排)+ 健康/发现触发动作与上一轮结果同卡", () => {
    renderOps({ tasks: [], logs: {} });
    const cockpit = screen.getByRole("region", { name: "Cockpit" });
    const chip = within(cockpit).getByText("Idle");
    expect(chip.closest("div")).toContainElement(
      within(cockpit).getByRole("heading", { name: "Cockpit" }));
    expect(within(cockpit).getByRole("button", { name: "Run health round" })).toBeTruthy();
    expect(within(cockpit).getByRole("button", { name: "Run discover round" })).toBeTruthy();
    expect(within(cockpit).queryByRole("searchbox")).toBeNull();
  });
});

describe("OpsPage — 驾驶舱卡台账兜底(票 #142;T4 起读结构化接口)", () => {
  it("空闲:台账末条兜底的上一轮摘要(日期 · 轮型 · 模型 · usage/cost)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [
        rec({ line_no: 1, date: "2026-10-19", round_type: "health", round_id: "2026-10-19-0800-health", start_hhmm: "0800", usage: { in: "10", out: "2", total: "12", cost: "0.00000001" } }),
        rec({ line_no: 2, date: "2026-10-20", round_type: "discover", round_id: "2026-10-20-1126-discover", start_hhmm: "1126", model_label: "glm-4.7", usage: { in: "1", out: "2", total: "3", cost: "0.00000045" } }),
      ],
    }));
    renderOps({ tasks: [], logs: {} });
    expect(screen.getByText("Idle")).toBeTruthy();
    // 台账末行兜底摘要:一段落里 date · 轮型 · 模型 · usage · cost
    expect(await screen.findAllByText(/discover/)).not.toHaveLength(0);
    expect(await screen.findAllByText(/glm-4\.7/)).not.toHaveLength(0);
    expect(await screen.findAllByText(/0\.00000045/)).not.toHaveLength(0);
    expect(screen.getByRole("button", { name: "Open reports" })).toBeTruthy();
  });

  it("空闲且台账空:显式「尚无已完成轮次」占位,不留白", async () => {
    renderOps({ tasks: [], logs: {} });
    expect(await screen.findByText(/No completed round yet/i)).toBeTruthy();
  });
});

// ── 历史执行大表(T4)───────────────────────────────────────────────────

// 进历史执行视图的助手(自渲染:大表各用例直接 await goHistory())
async function goHistory() {
  renderOps();
  goSubTab("Archive");
  goArchiveView("History");
  await screen.findByRole("heading", { name: /History \(/ });
}

describe("OpsPage — 历史执行大表(T4 样本夹具:计数与筛选)", () => {
  it("样本缺省视图 148 行(折叠 7 组收行;设计 §3 验收口径),节头计数如实", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(SAMPLE);
    await goHistory();
    expect(screen.getByRole("heading", { name: "History (148)" })).toBeTruthy();
    // 表体行数 = 列头 1 + 148(折叠组各一行)
    const table = screen.getByRole("table");
    expect(within(table).getAllByRole("row")).toHaveLength(149);
    // 顶部切换件计数(裁决 4)= 同一个数(onCount 上提异步落,用 findBy)
    expect(await screen.findByRole("link", { name: "History (148)" })).toBeTruthy();
  });

  it("筛选 chips(闭集五个,aria-pressed;样本计数:健康 129 / 发现 16 / 失败 16 / 断路器 3;选中进地址栏回调;选中态不只靠颜色 P2-5/D-14)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(SAMPLE);
    await goHistory();
    const group = screen.getByRole("group", { name: "History filter" });
    const chips = within(group).getAllByRole("button");
    expect(chips.map((c) => c.textContent)).toEqual(["All", "Health", "Discover", "Failed", "Breaker"]);
    expect(chips[0]).toHaveAttribute("aria-pressed", "true");
    // 健康 129 = 114 成功 + 5 失败 + 10 启动失败行(含折叠行);发现 16 = 15 + 1 折叠
    fireEvent.click(within(group).getByRole("button", { name: "Health" }));
    expect(screen.getByRole("heading", { name: "History (129)" })).toBeTruthy();
    const sel = within(group).getByRole("button", { name: "Health" });
    expect(sel).toHaveAttribute("aria-pressed", "true");
    // P2-5/D-14:选中态 = emerald 底色之外,还有 Check 图标(aria-hidden)+ 字重
    expect(sel).toHaveClass("font-medium");
    expect(sel.querySelector("svg[aria-hidden]")).toBeTruthy();
    const unsel = within(group).getByRole("button", { name: "All" });
    expect(unsel).toHaveAttribute("aria-pressed", "false");
    expect(unsel.querySelector("svg")).toBeNull();
    fireEvent.click(within(group).getByRole("button", { name: "Discover" }));
    expect(screen.getByRole("heading", { name: "History (16)" })).toBeTruthy();
    // 失败 16 = 轮内失败 5 + 折叠 7 组 + 启动单行 4;断路器 3
    fireEvent.click(within(group).getByRole("button", { name: "Failed" }));
    expect(screen.getByRole("heading", { name: "History (16)" })).toBeTruthy();
    fireEvent.click(within(group).getByRole("button", { name: "Breaker" }));
    expect(screen.getByRole("heading", { name: "History (3)" })).toBeTruthy();
    // 筛选进地址栏(props 回调,T4 真路由 ?filter=)
    fireEvent.click(within(group).getByRole("button", { name: "Failed" }));
    // 顶部切换件计数(裁决 4)恒 = 「全部」筛选下的 N,不随筛选漂移
    expect(screen.getByRole("link", { name: "History (148)" })).toBeTruthy();
  });

  it("折叠行:同日同型启动失败 ≥2 折一行「这天失败 N 次」,点开明细逐条带错误码人话(裁决 2;变异①锚;P1-3 人话 title 留原文)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(SAMPLE);
    await goHistory();
    // 10-26 health 折 10 次(infra 8 + model_face 2)——组行(tr,aria-expanded)在,
    // 被折明细不在主表;另有一组同日折 3 次
    const foldRow = screen.getByText(/failed to start 10 times/).closest("tr")!;
    expect(foldRow).toHaveAttribute("aria-expanded", "false");
    expect(screen.getAllByText(/failed to start 3 times/).length).toBeGreaterThan(0);
    // 展开:明细行逐条带错误码人话(10 次 = 8 基础设施 + 2 模型面);
    // P1-3:人话 span 的 title = 原始行全文,原始行不再并排渲染
    fireEvent.click(foldRow);
    expect(foldRow).toHaveAttribute("aria-expanded", "true");
    const detail = foldRow.nextElementSibling!;
    const infra = within(detail as HTMLElement).getAllByText("infrastructure");
    expect(infra).toHaveLength(8);
    expect(within(detail as HTMLElement).getAllByText("model provider")).toHaveLength(2);
    for (const el of infra) expect(el).toHaveAttribute("title");
    expect(infra[0].getAttribute("title")).toMatch(/^\| 2026-10-26 \|/);
    expect(within(detail as HTMLElement).queryByText(/spawn error_code=/)).toBeNull();
    // 再点收起(相邻还有别的折叠组行,断言明细 tr 消失而非空兄弟)
    fireEvent.click(foldRow);
    expect(foldRow).toHaveAttribute("aria-expanded", "false");
    expect(foldRow.nextElementSibling!.querySelector("td[colSpan]")).toBeNull();
  });

  it("断路器行单独一类(裁决 3):断开/再次断开/已恢复 + 通道人话,amber 带文字(D-14;变异②锚)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(SAMPLE);
    await goHistory();
    expect(screen.getByText("Opened: web read, 3 consecutive failures")).toBeTruthy();
    expect(screen.getByText("Reopened: web read, 1 consecutive failures")).toBeTruthy();
    expect(screen.getByText("Recovered: web read")).toBeTruthy();
    // title = 备注原文(证据不灭失)
    expect(
      screen.getByTitle(
        "breaker_opened channel=web_read code=channel_auth consec=3(OPS_BREAKER_THRESHOLD=3)",
      ),
    ).toBeTruthy();
    // P1-5:断路器行带的 round_id 是关联轮的——耗时列「—」+ title 指回关联轮,
    // 不串关联轮的数据(SAMPLE 三条断路器行各带自己的关联轮 ID)
    expect(
      screen.getAllByTitle(/Breaker event; related round 2026-12-0[345]-0500-discover/),
    ).toHaveLength(3);
  });

  it("结果列状态词与错误码人话映射(D-05;变异③锚):失败 destructive + 人话,title 原文;预算拒跑 → 本月预算到顶", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [
        rec({ line_no: 1, kind: "round_failed", event: "round_failed", round_type: "health", round_id: "2026-11-27-0300-health", start_hhmm: "0300", error_code: "model_face", usage: { in: "982", out: "288", total: "1270", cost: "0.00029130" }, note_raw: "pipeline-failed:2026-11-27-0300-health error_code=model_face" }),
        rec({ line_no: 2, kind: "spawn_failed", event: "spawn_error", round_type: "health", date: "2026-12-02", error_code: "budget_monthly", note_raw: "spawn error_code=budget_monthly" }),
        // P2-2:无 error_code 的启动失败(spawn 拒跑给空串)显「失败」,不再落「未识别」
        rec({ line_no: 3, kind: "spawn_failed", event: "spawn_error", round_type: "health", date: "2026-12-03", error_code: "", note_raw: "spawn 拒跑" }),
      ],
    }));
    await goHistory();
    expect(screen.getByText("Failed: model provider")).toBeTruthy();
    expect(screen.getByTitle("pipeline-failed:2026-11-27-0300-health error_code=model_face")).toBeTruthy();
    expect(screen.getByText("Failed: monthly budget reached")).toBeTruthy();
    // 无码启动失败显「失败」(P2-2):结果格 span 文本逐字(用 title 定格区分 chips 的「Failed」钮)
    expect(within(screen.getByTitle("spawn 拒跑") as HTMLElement).getByText("Failed")).toBeTruthy();
  });

  it("结果列其余分支(P2-2):内存峰值「峰值 N MB」/ 未破纪录 emerald;早期直跑「完成」title 整行;系统留痕「—」带 title;「未知」改「未识别」", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [],
      other_records: [
        rec({ line_no: 1, kind: "memory_peak", event: "memory_peak", date: "2026-12-04", round_type: "health", note_raw: "memory_peak_bytes=470687744" }),
        rec({ line_no: 2, kind: "memory_peak", event: "memory_peak_unchanged", date: "2026-12-04", round_type: "health", note_raw: "memory_peak_bytes=713728000(=轮始基线 713728000,容器累计高水位,轮内未破)" }),
        rec({ line_no: 3, kind: "legacy_direct", event: "legacy_direct", date: "2026-10-23", round_type: "health", model_label: "glm-5.3-flash", note_raw: "tools=1 sdk=pi-agent-core", raw: "| 2026-10-23 | health | glm-5.3-flash | tools=1 sdk=pi-agent-core |" }),
        rec({ line_no: 4, kind: "system_note", event: "boot_scan", date: "2026-12-04", round_type: "", note_raw: "boot 扫描:孤儿轮次已恢复" }),
        rec({ line_no: 5, kind: "unknown", event: "unknown", date: "2026-12-04", round_type: "", note_raw: "看不懂的一行" }),
      ],
    }));
    await goHistory();
    const toggle = screen.getByRole("button", { name: "Show other records (5)" });
    fireEvent.click(toggle);
    // 新峰值:人话 MB 换算(470687744 B ≈ 449 MB),title = 备注原文
    const peak = screen.getByText("Peak 449 MB");
    expect(peak.closest("td")).toHaveAttribute("title", "memory_peak_bytes=470687744");
    // 未破纪录 = 好消息,emerald 点(同 Done);文字照显
    expect(screen.getByText("No new peak")).toBeTruthy();
    // 早期直跑 emerald「完成」,title = 整行原文(用量证据住在原文里)
    const done = screen.getByText("Done");
    expect(done.closest("td")).toHaveAttribute("title", "| 2026-10-23 | health | glm-5.3-flash | tools=1 sdk=pi-agent-core |");
    // 系统留痕:「—」带 title(证据不灭失,不冒充正常)
    expect(screen.getByTitle("boot 扫描:孤儿轮次已恢复").textContent).toBe("—");
    // 兜底词收窄:「未识别」(修批 P2-2;类型列 + 结果列两处),不再是「未知」
    expect(screen.getAllByText("Unrecognized")).toHaveLength(2);
    expect(screen.queryByText("Unknown")).toBeNull();
  });

  it("行内钮不吃行的开合(P1-6):焦点在「查看报告」上按 Enter/点击都不开合详情", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [rec({ line_no: 1, date: "2026-12-05", round_id: "2026-12-05-1900-health", start_hhmm: "1900" })],
    }));
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-12-05-1900-health.md", size: 8192, modified: "2026-12-05T19:00:20Z" },
    ]);
    await goHistory();
    const btn = await screen.findByRole("button", { name: "View report" });
    const row = btn.closest("tr")!;
    expect(row).toHaveAttribute("aria-expanded", "false");
    fireEvent.keyDown(btn, { key: "Enter" });
    expect(row).toHaveAttribute("aria-expanded", "false");
    // 点行内非交互位置(td 文字)仍开合(行可点面 = 整行减去交互件)
    fireEvent.click(row.querySelector("td")!);
    expect(row).toHaveAttribute("aria-expanded", "true");
    fireEvent.click(row.querySelector("td")!);
    expect(row).toHaveAttribute("aria-expanded", "false");
    // 点击 = 开报告(深链导航),也不该顺手把行翻开(整块替换即证行未开)
    fireEvent.click(btn);
    await waitFor(() => expect(screen.getByRole("button", { name: /← Back to reports/ })).toBeTruthy());
  });

  it("非「全部」筛选下隐藏「其他记录」开关(S-4):其他记录不进 chips,带筛选叠加会让计数口径分叉", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(SAMPLE);
    renderOps({}, { initSub: "archive", initView: "ledger", initFilter: "breaker" });
    await screen.findByRole("heading", { name: "History (3)" });
    expect(screen.queryByRole("button", { name: /Show other records/ })).toBeNull();
  });

  it("记录未回时 5 行占位(S-8/G-12):接口悬着不留白,骨架行在场;回来后真行替换", async () => {
    let resolveOv!: (v: ReturnType<typeof ovFix>) => void;
    vi.mocked(readOpsLedgerRecords).mockReturnValue(
      new Promise((res) => { resolveOv = res as never; }),
    );
    renderOps({}, { initSub: "archive", initView: "ledger" });
    await waitFor(() => expect(document.querySelectorAll("tbody tr")).toHaveLength(5));
    expect(document.querySelector("tbody td .animate-pulse")).toBeTruthy();
    resolveOv(SAMPLE);
    await screen.findByRole("heading", { name: "History (148)" });
  });

  it("报告列三情形(设计 §1 第 4 条):新名精确 / 旧名三段重排 / 早期同日同型「可能的报告」;挂不上 — 带 title", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [
        rec({ line_no: 1, date: "2026-12-05", round_type: "health", round_id: "2026-12-05-1900-health", start_hhmm: "1900", usage: { in: "8765", out: "689", total: "9454", cost: "0.00165925" } }),
        rec({ line_no: 2, date: "2026-11-22", round_type: "health", round_id: "2026-11-22-1125-health", start_hhmm: "1125" }),
        rec({ line_no: 3, kind: "legacy_direct", event: "legacy_direct", date: "2026-10-23", round_type: "health" }),
        rec({ line_no: 4, date: "2026-12-01", round_type: "health", round_id: "2026-12-01-0300-health", start_hhmm: "0300" }),
      ],
    }));
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-12-05-1900-health.md", size: 8192, modified: "2026-12-05T19:00:20Z" }, // 新名:逐字
      { name: "2026-12-05-1900-health-r2.md", size: 8192, modified: "2026-12-05T19:30:00Z" }, // 新名:回放后缀(-rN)
      { name: "2026-11-22-health-1125.md", size: 1024, modified: "2026-11-22T11:25:00Z" }, // 旧名:三段重排
      { name: "2026-10-23-health-0304.md", size: 512, modified: "2026-10-23T03:04:00Z" }, // 早期:同日同型
    ]);
    await goHistory();
    // 新名逐字 + 回放后缀 + 旧名三行 =「View report」;早期行 =「Possible report」;
    // P2-4:精确分支 title 带包名 + 关联方式(逐字/回放 = 精确,旧名 = 重排),同名钮分得清
    const viewBtns = screen.getAllByRole("button", { name: "View report" });
    expect(viewBtns).toHaveLength(3);
    // 行序 = 文件序倒序(新在前):11-22 行先于 12-05 行
    expect(viewBtns.map((b) => b.getAttribute("title"))).toEqual([
      "Legacy filename, matched by date + type + time · 2026-11-22-health-1125.md",
      "Exact match by round ID · 2026-12-05-1900-health.md",
      "Exact match by round ID · 2026-12-05-1900-health-r2.md",
    ]);
    const possible = screen.getByRole("button", { name: "Possible report" });
    expect(possible.getAttribute("title")).toMatch(/matched by date and type/i);
    // 挂不上的一行 = — 带「没有归档报告」title
    expect(screen.getByTitle("No archived report for this round")).toBeTruthy();
    // 点「View report」→ 深链回调(onReportChange → ?report= 真)
    fireEvent.click(screen.getAllByRole("button", { name: "View report" })[0]);
    await waitFor(() => expect(screen.getByRole("button", { name: /← Back to reports/ })).toBeTruthy());
  });

  it("耗时列(裁决 1):汇总回来前骨架;回来后各步人话 + title 精确 ms·墙钟(S-7);断路器行不串关联轮(P1-5);成本人话值 + title 精确值·用量原文(P1-4);时间列冒号(P1-1)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [
        rec({ line_no: 1, date: "2026-12-05", round_id: "2026-12-05-1900-health", start_hhmm: "1900", usage: { in: "8765", out: "689", total: "9454", cost: "0.00165925" } }),
        rec({ line_no: 2, date: "2026-12-05", round_id: "2026-12-05-0500-discover", start_hhmm: "0500" }),
        rec({ line_no: 3, date: "2026-12-05", kind: "breaker", event: "breaker_opened", round_type: "", round_id: "2026-12-05-0500-discover", start_hhmm: "0500", channel: "web_read", breaker_code: "channel_auth", consec: 3, threshold: 3, note_raw: "breaker_opened channel=web_read" }),
      ],
    }));
    // 汇总先悬着:骨架占位可断言(不把「还没到」显示成「没有」,G-12)
    vi.mocked(readOpsRoundsSummary).mockReturnValue(new Promise(() => {}));
    await goHistory();
    expect(document.querySelector("td .animate-pulse")).toBeTruthy();
    vi.mocked(readOpsRoundsSummary).mockResolvedValue({
        "2026-12-05-1900-health": {
          steps_s: 61.3, wall_s: 79.5, model_calls: 12, cost: 0.00165925,
          status: "done", stage: null, error_code: null,
          started_at: null, updated_at: null, has_budget: true,
          steps: null, monthly: null,
        },
        // P1-5:关联轮的汇总有数,断路器行也不许串——同一 ID 的真轮次行照显
        "2026-12-05-0500-discover": {
          steps_s: 30, wall_s: null, model_calls: null, cost: null,
          status: "done", stage: null, error_code: null,
          started_at: null, updated_at: null, has_budget: false,
          steps: null, monthly: null,
        },
    });
    // 重拉(刷新钮)走同一 mock
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("1 min 01 s")).toBeTruthy();
    const durCell = screen.getByText("1 min 01 s").closest("td")!;
    // S-7:显示值精确 ms 进 title;有墙钟再拼墙钟原文
    expect(durCell).toHaveAttribute("title", "61300 ms · Wall clock 79.5 s (incl. startup)");
    // P1-1:时间列 HHMM 加冒号(格内另有 S-16 sr-only 可及名,断尾部)
    expect(screen.getByTitle("2026-12-05 · 2026-12-05-1900-health").textContent).toMatch(/12-05 19:00$/);
    // 同一 round_id:真轮次行显 30 s,断路器行「—」带关联轮 title(P1-5)
    expect(screen.getByText("30 s")).toBeTruthy();
    const breakerDur = screen.getByTitle("Breaker event; related round 2026-12-05-0500-discover");
    expect(breakerDur.textContent).toBe("—");
    const breakerRow = breakerDur.closest("tr")!;
    // P1-5 主会话裁:断路器行时间列只留日期、报告列「—」(轮次自己的行已有那份证据)
    expect(within(breakerRow as HTMLElement).getByRole("cell", { name: /12-05/ })).toBeTruthy();
    expect(within(breakerRow as HTMLElement).queryByRole("button")).toBeNull();
    // 成本列(P1-4):人话值 4 位小数(与报告同一套 cnyHuman),title = 精确值 · 用量串原文
    const costCell = screen.getByText("¥0.0017").closest("td")!;
    expect(costCell).toHaveAttribute("title", "¥0.00165925 · in=8765 out=689 total=9454 cost=0.00165925");
  });

  it("汇总读失败(P2-3):耗时格 title 换「重试」,表下 role=alert;不再冒充「没有耗时记录」", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [rec({ line_no: 1, date: "2026-12-05", round_id: "2026-12-05-1900-health", start_hhmm: "1900" })],
    }));
    vi.mocked(readOpsRoundsSummary).mockRejectedValue(new Error("boom"));
    await goHistory();
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toMatch(/click Refresh to retry/);
    expect(screen.getByTitle("Failed to load durations; click Refresh to retry")).toBeTruthy();
    expect(screen.queryByTitle("No duration record for this round")).toBeNull();
  });

  it("轮次目录不在:耗时 — 带肯定句 title;细节「没有留下轮次记录」独立句(S-17)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [rec({ line_no: 1, date: "2026-12-05", round_id: "2026-12-05-1900-health", start_hhmm: "1900" })],
    }));
    await goHistory();
    await waitFor(() => expect(screen.getAllByTitle("No duration record for this round").length).toBeGreaterThan(0));
    const row = screen.getByTitle(/2026-12-05 · 2026-12-05-1900-health/).closest("tr")!;
    fireEvent.click(row);
    const detail = row.nextElementSibling!;
    expect(within(detail as HTMLElement).getByText("No round directory was left behind")).toBeTruthy();
  });

  it("展开成功轮细节:轮次 ID/模型面/用量/墙钟/各步用时/模型调用 + 原始行(aria-expanded;Enter 可开)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [
        rec({
          line_no: 1, date: "2026-12-05", round_id: "2026-12-05-1900-health", start_hhmm: "1900",
          model_label: "pipeline-real", usage: { in: "8765", out: "689", total: "9454", cost: "0.00165925" },
          raw: "| 2026-12-05 | 2026-12-05-1900-health | pipeline-real | in=8765 out=689 total=9454 cost=0.00165925 | tools=13 |",
        }),
      ],
    }));
    vi.mocked(readOpsRoundsSummary).mockResolvedValue({
        "2026-12-05-1900-health": {
          steps_s: 61.3, wall_s: 79.5, model_calls: 12, cost: 0.00165925,
          status: "done", stage: null, error_code: null,
          started_at: "2026-12-05T19:00:20Z", updated_at: "2026-12-05T19:01:39Z", has_budget: true,
          // P2-1:T2 给的逐步时序与月度准入,细节真用上
          steps: [
            { name: "TRIAGE", dur_ms: 12000 },
            { name: "VERIFY", dur_ms: 49300 },
          ],
          monthly: { spend: 0.044, cap: 30 },
        },
    });
    await goHistory();
    await screen.findByText("1 min 01 s");
    const row = screen.getByTitle(/2026-12-05 · 2026-12-05-1900-health/).closest("tr")!;
    fireEvent.keyDown(row, { key: "Enter" });
    const detail = row.nextElementSibling!;
    expect(within(detail as HTMLElement).getByText("2026-12-05-1900-health")).toBeTruthy(); // 轮次 ID
    expect(within(detail as HTMLElement).getByText("pipeline-real")).toBeTruthy(); // 模型面
    expect(within(detail as HTMLElement).getByText("in=8765 out=689 total=9454 cost=0.00165925")).toBeTruthy();
    expect(within(detail as HTMLElement).getByText("79.5 s")).toBeTruthy(); // 墙钟
    expect(within(detail as HTMLElement).getByText("12")).toBeTruthy(); // 模型调用
    expect(within(detail as HTMLElement).getByText(/tools=13/)).toBeTruthy(); // 原始行
    // P2-1:各步用时逐步列(TRIAGE 12 s / VERIFY 49 s);月度准入复用报告页词
    expect(within(detail as HTMLElement).getByText("TRIAGE")).toBeTruthy();
    expect(within(detail as HTMLElement).getByText("12 s")).toBeTruthy();
    expect(within(detail as HTMLElement).getByText("VERIFY")).toBeTruthy();
    expect(within(detail as HTMLElement).getByText("49 s")).toBeTruthy();
    expect(within(detail as HTMLElement).getByText("¥0.044 of ¥30")).toBeTruthy();
  });

  it("展开失败轮细节(P2-1):status / 错误码人话 / 开始·更新时间(faulted 词经 codeHuman 出口)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [
        rec({ line_no: 1, kind: "round_failed", event: "round_failed", date: "2026-11-27", round_type: "health", round_id: "2026-11-27-0300-health", start_hhmm: "0300", error_code: "model_face", note_raw: "pipeline-failed:2026-11-27-0300-health error_code=model_face" }),
      ],
    }));
    vi.mocked(readOpsRoundsSummary).mockResolvedValue({
        "2026-11-27-0300-health": {
          steps_s: 42, wall_s: null, model_calls: null, cost: null,
          status: "failed", stage: "VERIFY", error_code: "model_face",
          started_at: "2026-11-27T03:00:00Z", updated_at: "2026-11-27T03:00:42Z", has_budget: false,
          steps: null, monthly: null,
        },
    });
    await goHistory();
    await screen.findByTitle(/2026-11-27 · 2026-11-27-0300-health/);
    const tr = screen.getByTitle(/2026-11-27 · 2026-11-27-0300-health/).closest("tr")!;
    fireEvent.click(tr);
    const detail = tr.nextElementSibling!;
    expect(within(detail as HTMLElement).getByText("failed")).toBeTruthy(); // status
    expect(within(detail as HTMLElement).getByText("model provider")).toBeTruthy(); // 错误码人话
    expect(within(detail as HTMLElement).getByText("2026-11-27T03:00:00Z")).toBeTruthy(); // 开始
    expect(within(detail as HTMLElement).getByText("2026-11-27T03:00:42Z")).toBeTruthy(); // 更新
  });

  it("格式损坏行:结果照判出显示 +「格式损坏」小标签;断表行的原文不灭失(T1 遗产)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(SAMPLE);
    await goHistory();
    const malformed = screen.getByText("Malformed row");
    expect(malformed).toBeTruthy();
    // 该行判为启动失败 + infra:结果词在场
    const tr = malformed.closest("tr")!;
    expect(within(tr as HTMLElement).getByText("Failed: infrastructure")).toBeTruthy();
  });

  it("整表零「\\|」字面量(T1 评审 S-8 验收;P2-6a 重写;#997 全记录逐条渲染展开态行 + 抽代表行点开,删 30s 帽)", async () => {
    const pipeRow = rec({ line_no: 99999, date: "2026-12-06", round_id: "2026-12-06-1900-health", start_hhmm: "1900", note_raw: "pipe | test", raw: "| 2026-12-06 | row | with | pipes |" });
    const fullRecords = [...SAMPLE.records, pipeRow];
    // 全部记录的覆盖面:对夹具每条记录用导出的 LedgerRecordRow 渲染一次展开态行
    // (细节块唯一原文出口 = LedgerDetails 的 kv(rec.raw),OpsLedgerTable.tsx:385),
    // 渲染文本里若出现转义「\|」即红。note_raw 不进断言——细节块只取「; 」
    // 尾段人话,不原样输出它(#997 评审 P1)。
    const perRecord = renderWithI18n(
      <table><tbody>
        {fullRecords.map((r) => (
          <LedgerRecordRow key={r.line_no} rec={r} open onToggle={() => {}} loaded={false} summError={false} exact={[]} possible={[]} onOpenReport={() => {}} />
        ))}
      </tbody></table>,
    );
    expect(perRecord.container.textContent).not.toMatch(/\\\|/);
    perRecord.unmount();
    // 点开抽验:管道人造行 + 一条 round_ok + 一条 failed(渲染路径与整表相同,
    // 都走 LedgerDetails 的 kv(rec.raw) 原样出口)
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [
        pipeRow,
        ...fullRecords.filter((r) => r.kind === "round_ok" && r.line_no !== 99999).slice(0, 1),
        ...fullRecords.filter((r) => r.kind === "round_failed").slice(0, 1),
      ],
    }));
    await goHistory();
    const table = screen.getByRole("table");
    const expandables = within(table).getAllByRole("row").filter((r) => r.hasAttribute("aria-expanded"));
    expect(expandables.length).toBe(3); // 本夹具可展开行恰好 3 条,.slice(-2) 取的就是另两条
    const pipeRowEl = expandables.find((r) => r.querySelector('[title="2026-12-06 · 2026-12-06-1900-health"]'));
    expect(pipeRowEl).toBeTruthy();
    await act(async () => {
      for (const row of [pipeRowEl!, ...expandables.filter((r) => r !== pipeRowEl).slice(-2)]) fireEvent.click(row);
    });
    // 三条都真的点开了(评审 #997 P2:点开没生效时用例必须红)
    expect(expandables.filter((r) => r.getAttribute("aria-expanded") === "true").length).toBe(3);
    // 原文 raw 在细节块里逐字呈现(证据不灭失);转义「\|」不出现在显示层
    expect(screen.getByText("| 2026-12-06 | row | with | pipes |")).toBeTruthy();
    expect(screen.queryByText(/\\\|/)).toBeNull();
  });

  it("摘要行(P2-6c/S-6):月份取最新记录所在月,不取浏览器时钟;三个数写死(样本 2026-12:25 轮 / 3 败 / 3 断)", async () => {
    vi.setSystemTime(new Date("2027-05-10T00:00:00Z")); // 若取浏览器月份则 2027-05 无月键 → 0,用例红;轮次 = ok+failed+spawn+cancelled = 25
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(SAMPLE);
    await goHistory();
    expect(screen.getByText("This month: 25 rounds · 3 failed · 3 breaker")).toBeTruthy();
  });

  it("其他记录开关(表尾,缺省关):打开后 +92 行计数如实(裁决 3;内存峰值/早期直跑)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(SAMPLE);
    await goHistory();
    const toggle = screen.getByRole("button", { name: "Show other records (92)" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByRole("heading", { name: "History (148)" })).toBeTruthy();
    fireEvent.click(toggle);
    expect(screen.getByRole("heading", { name: "History (240)" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Hide other records" })).toBeTruthy();
    expect(screen.getAllByText("Memory peak")).toHaveLength(85);
    expect(screen.getAllByText("Early direct run")).toHaveLength(7);
  });

  it("空态两态各有下一步(B3;G-06):全空 →「Run a round」;筛选空 →「See all」;读失败 role=alert", async () => {
    // 全空
    await goHistory();
    expect(screen.getByText("No history entries yet")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Run a round" }));
    expect(screen.getByRole("heading", { name: "Cockpit" })).toBeTruthy();
    // 筛选空:记录在但该筛选无行
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [rec({ line_no: 1, date: "2026-12-01", round_id: "2026-12-01-0800-health", start_hhmm: "0800" })],
    }));
    const { unmount } = renderOps({}, { initSub: "archive", initView: "ledger", initFilter: "breaker" });
    await screen.findByText("Nothing in this filter");
    expect(screen.getByRole("heading", { name: "History (0)" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "See all" }));
    expect(screen.getByRole("heading", { name: "History (1)" })).toBeTruthy();
    unmount();
    // 读失败:就地一行 role=alert
    vi.mocked(readOpsLedgerRecords).mockRejectedValue(Object.assign(new Error("boom"), { status: 500 }));
    renderOps({}, { initSub: "archive", initView: "ledger" });
    await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());
  });
});

// ── 票 #149:档案面修约(列头逐字一致/空态/标题收尾/判例行元数据)────────

describe("OpsPage — 档案面修约(票 #149)", () => {
  it("历史表与轮次表列头逐字一致(裁决 7:同一套行组件/列头,六列)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [rec({ line_no: 1, date: "2026-12-01", round_id: "2026-12-01-0800-health", start_hhmm: "0800" })],
    }));
    renderOps();
    const roundsTable = await screen.findByRole("table");
    const roundsHeads = within(roundsTable).getAllByRole("columnheader").map((th) => th.textContent);
    expect(roundsHeads).toHaveLength(6);
    goSubTab("Archive");
    goArchiveView("History");
    const ledgerTable = await screen.findByRole("table");
    const ledgerHeads = within(ledgerTable).getAllByRole("columnheader").map((th) => th.textContent);
    expect(ledgerHeads).toHaveLength(6);
    expect(ledgerHeads).toEqual(roundsHeads);
  });

  it("节头计数:历史 N 行(裁决 4 口径)/规则 N 篇(非零显计数)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [
        rec({ line_no: 1, date: "2026-12-01", round_id: "2026-12-01-0800-health", start_hhmm: "0800" }),
        rec({ line_no: 2, date: "2026-12-02", round_id: "2026-12-02-0800-health", start_hhmm: "0800" }),
      ],
    }));
    renderOps();
    goSubTab("Archive");
    goArchiveView("History");
    expect(await screen.findByRole("heading", { name: "History (2)" })).toBeTruthy();
    goArchiveView("Precedents");
    expect(await screen.findByRole("heading", { name: "Precedents (1)" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "History (2)" })).toBeTruthy();
    expect(await screen.findByRole("link", { name: "Precedents (1)" })).toBeTruthy();
    expect(screen.getByRole("link", { name: /^Reports$/ })).toBeTruthy();
  });

  it("空列表显基准「暂无」式空态(历史空/规则空),空表计数如实显 (0)", async () => {
    vi.mocked(listOpsPrecedents).mockResolvedValue([]);
    renderOps();
    goSubTab("Archive");
    goArchiveView("History");
    expect(await screen.findByText("No history entries yet")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "History (0)" })).toBeTruthy();
    goArchiveView("Precedents");
    expect(await screen.findByText("No precedents yet")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Precedents (0)" })).toBeTruthy();
  });

  it("「(只读)」限定词移出标题:只读声明入档案面副注(一次,不逐节重复)", async () => {
    renderOps();
    goSubTab("Archive");
    goArchiveView("History");
    expect(await screen.findByRole("heading", { name: /History \(0\)/ })).toBeTruthy();
    expect(screen.getAllByText(/read-only audit face/i)).toHaveLength(1);
    expect(screen.queryByText(/\(read-only\)/)).toBeNull();
  });

  it("判例行元数据:文件名日期派生相对时间(title=日期原文);无日期名不显时间", async () => {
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
    const plain = within(list).getByRole("button", { name: /notes-plain\.md/ });
    expect(within(plain).queryByTitle(/\d{4}-\d{2}-\d{2}/)).toBeNull();
  });

  it("判例库页顶一句(#742;修批 P2-6b 加回):消费方与配额一次说明(ops.prec.note)", async () => {
    renderOps();
    goSubTab("Archive");
    goArchiveView("Precedents");
    expect(await screen.findByText(/≤3 per hypothesis, ≤8 in the report phase/)).toBeTruthy();
  });
});

// ── 票 #142:过去轮次(裁决 7 重写:结构化接口 + 共用行组件)──────────────

describe("OpsPage — 过去轮次(T4 重写)", () => {
  it("真轮次行渲染(round_ok/round_failed/cancelled;启动失败行不进此页),结果列按行类", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [
        rec({ line_no: 1, date: "2026-10-19", round_type: "health", round_id: "2026-10-19-0800-health", start_hhmm: "0800" }),
        rec({ line_no: 2, kind: "spawn_failed", event: "spawn_error", date: "2026-10-20", round_type: "health", error_code: "infra", note_raw: "spawn error_code=infra" }),
        rec({ line_no: 3, date: "2026-10-21", round_type: "discover", round_id: "2026-10-21-0500-discover", start_hhmm: "0500" }),
      ],
    }));
    renderOps();
    // 新在前:首行 10-21 discover,末行 10-19 health;启动失败行(10-20)不在
    await waitFor(() => expect(screen.getByTitle("2026-10-21 · 2026-10-21-0500-discover")).toBeTruthy());
    const rows = within(screen.getByRole("table")).getAllByRole("row");
    expect(rows).toHaveLength(3); // 列头 + 2 轮次行
    expect(screen.getAllByRole("cell", { name: "Done" })).toHaveLength(2);
    expect(screen.queryByTitle(/2026-10-20/)).toBeNull();
  });

  it("报告列:轮次 ID 精确挂包(新名逐字/旧名重排),点包按钮真开那一份(P2-4:轮次页传真 onReportChange → ?report= 深链)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [rec({ line_no: 1, date: "2026-12-05", round_id: "2026-12-05-1900-health", start_hhmm: "1900" })],
    }));
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-12-05-1900-health.md", size: 8192, modified: "2026-12-05T19:00:20Z" },
    ]);
    renderOps();
    fireEvent.click(await screen.findByRole("button", { name: "View report" }));
    // 原只跳报告列表;P2-4 后 = 报告详情真打开(返回钮在场;节头「Reports」
    // 详情态也挂——OpsPackagesSection SectionHead 恒在,不算回到列表的证据面)
    await waitFor(() => expect(screen.getByRole("button", { name: /← Back to reports/ })).toBeTruthy());
  });

  it("样本 + 全量包名(P1-2):orphanPkgs 关联面含 other_records——早期直跑包挂得上,孤儿折叠行不出现", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(SAMPLE);
    // 台账里每个轮次 ID + 每条早期直跑行都能生成一个包名(pkgsForRecord 应全挂上)
    const samplePkgs = [
      ...new Set(SAMPLE.records.filter((r) => r.round_id).map((r) => `${r.round_id}.md`)),
      ...SAMPLE.other_records
        .filter((r) => r.kind === "legacy_direct")
        .map((r) => `${r.date}-${r.round_type}-0304.md`),
    ];
    expect(samplePkgs.length).toBeGreaterThanOrEqual(61); // 评审样本口径:61 个存量包
    vi.mocked(listOpsPackages).mockResolvedValue(
      samplePkgs.map((name) => ({ name, size: 1024, modified: "2026-12-05T19:00:20Z" })),
    );
    renderOps();
    await screen.findByRole("heading", { name: /Past rounds/ });
    expect(screen.queryByRole("button", { name: /unrecorded round package/ })).toBeNull();
  });

  it("无台账行的包不灭失:折一行「点开看」,展开后逐行全出(#742)", async () => {
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-10-21-health-0800.md", size: 512, modified: "2026-10-21T08:00:00Z" },
    ]);
    renderOps();
    expect(screen.queryByRole("button", { name: "2026-10-21-health-0800.md" })).toBeNull();
    fireEvent.click(await screen.findByRole("button", { name: /1 unrecorded round package/ }));
    expect(screen.getByRole("button", { name: "2026-10-21-health-0800.md" })).toBeTruthy();
  });

  it("孤儿判定对全量台账算,不限于可见窗口(票 #742);轮次 ID 精确关联,窗口外包不算孤儿", async () => {
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-10-10-0800-health.md", size: 512, modified: "2026-10-10T08:00:00Z" },
    ]);
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: Array.from({ length: 12 }, (_, i) => rec({
        line_no: i + 1,
        date: `2026-10-${String(10 + i).padStart(2, "0")}`,
        round_id: `2026-10-${String(10 + i).padStart(2, "0")}-0800-health`,
        start_hhmm: "0800",
      })),
    }));
    renderOps();
    expect(await screen.findByRole("button", { name: "Show 20 more rows" })).toBeTruthy();
    // 窗口(末 10 行)外的首行包按轮次 ID 挂得上 → 非孤儿,折叠行不存在
    expect(screen.queryByRole("button", { name: /unrecorded round package/ })).toBeNull();
    expect(screen.getByRole("heading", { name: "Past rounds (10)" })).toBeTruthy();
  });

  it("表末「再显示 20 行」(#742):12 行先显 10,点击后全显且按钮消失", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: Array.from({ length: 12 }, (_, i) => rec({
        line_no: i + 1,
        date: `2026-10-${String(10 + i).padStart(2, "0")}`,
        round_id: `2026-10-${String(10 + i).padStart(2, "0")}-0800-health`,
        start_hhmm: "0800",
      })),
    }));
    renderOps();
    expect(await screen.findByRole("button", { name: "Show 20 more rows" })).toBeTruthy();
    expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(11); // 列头 + 10
    fireEvent.click(screen.getByRole("button", { name: "Show 20 more rows" }));
    expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(13); // 列头 + 12
    expect(screen.queryByRole("button", { name: "Show 20 more rows" })).toBeNull();
  });

  it("台账空:显式空态文案", async () => {
    renderOps();
    expect(await screen.findByText(/No rounds recorded/i)).toBeTruthy();
  });

  it("报告列钮 ≥24px 且不折行(#844/#853 精神:新表 ReportCell 钮 whitespace-nowrap + min-h-6)", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [rec({ line_no: 1, date: "2026-12-05", round_id: "2026-12-05-1900-health", start_hhmm: "1900" })],
    }));
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-12-05-1900-health.md", size: 8192, modified: "2026-12-05T19:00:20Z" },
    ]);
    renderOps();
    const btn = await screen.findByRole("button", { name: "View report" });
    expect(btn).toHaveClass("whitespace-nowrap");
    expect(btn).toHaveClass("min-h-6");
  });
});

// ── 轮次触发面(票 #136 原行为)────────────────────────────────────────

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

// ── 搜索输入统一件 ─────────────────────────────────────────────────────

describe("OpsPage — 搜索输入统一件(视觉门同根因补收口)", () => {
  it("#558 切桥:驾驶舱无 searchbox(判例检索面另案保留)", () => {
    renderOps();
    expect(screen.queryByRole("searchbox", { name: /discover input/i })).toBeNull();
  });

  it("档案判例检索:清除钮输入后在扬、点击清空;Enter 即查行为经统一件透传不回归", async () => {
    renderOps();
    goSubTab("Archive");
    goArchiveView("Precedents");
    const box = await screen.findByRole("searchbox", { name: /keywords/i });
    fireEvent.change(box, { target: { value: "mirror" } });
    fireEvent.click(screen.getByRole("button", { name: /clear search/i }));
    expect((box as HTMLInputElement).value).toBe("");
    fireEvent.change(box, { target: { value: "sunset" } });
    fireEvent.keyDown(box, { key: "Enter" });
    await waitFor(() => expect(vi.mocked(listOpsPrecedents)).toHaveBeenCalledWith("sunset"));
  });
});

// ── 档案子 tab:判例检索/详情/导出 ─────────────────────────────────────

describe("OpsPage — archive: precedents & export", () => {
  it("precedent list renders names; search box drives kws query; detail opens read-only", async () => {
    vi.mocked(readOpsPrecedent).mockResolvedValue("# 判例:人裁同意\n\nfrontmatter…\n");
    renderOps();
    goSubTab("Archive");
    goArchiveView("Precedents");
    const item = await screen.findByRole("button", { name: /2026-10-18-a-case\.md/ });
    fireEvent.click(item);
    expect(vi.mocked(readOpsPrecedent)).toHaveBeenCalledWith("2026-10-18-a-case.md");
    expect(await screen.findByText(/# 判例:人裁同意/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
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

// ── #961 修批第 1 条:档案页摆法 + 报告深链 ──────────────────────────────

describe("OpsPage — 档案视图切换(#961 修批第 1 条)", () => {
  it("缺省「报告」:只渲染报告列表,历史/判例不在场;切换件计数如实", async () => {
    vi.mocked(listOpsPackages).mockResolvedValue([
      { name: "2026-12-06-1900-health.md", size: 8192, modified: "2026-12-06T19:00:00Z" },
    ]);
    renderOps();
    goSubTab("Archive");
    expect(await screen.findByRole("link", { name: /^Reports/ })).toHaveAttribute("aria-current", "page");
    expect(screen.queryByRole("searchbox", { name: /keywords/i })).toBeNull();
    expect(screen.queryByText("Refresh")).toBeNull(); // 台账刷新钮(历史段独有)不在场
    expect(await screen.findByRole("link", { name: "Reports (1)" })).toBeTruthy();
    expect(screen.getByRole("link", { name: /^History$/ })).not.toHaveAttribute("aria-current");
    expect(screen.getByRole("link", { name: /^Precedents$/ })).toBeTruthy();
  });

  it("切「历史执行」:只渲染大表节,报告列表撤下;再切回报告恢复", async () => {
    vi.mocked(readOpsLedgerRecords).mockResolvedValue(ovFix({
      records: [rec({ line_no: 1, date: "2026-12-01", round_id: "2026-12-01-0800-health", start_hhmm: "0800" })],
    }));
    renderOps();
    goSubTab("Archive");
    await screen.findByRole("link", { name: /^Reports/ });
    goArchiveView("History");
    await screen.findByRole("heading", { name: "History (1)" });
    expect(screen.queryByRole("heading", { name: /^Reports/ })).toBeNull();
    goArchiveView(/^Reports/);
    expect(await screen.findByRole("heading", { name: /^Reports/ })).toBeTruthy();
    expect(screen.getByRole("link", { name: "History (1)" })).toBeTruthy();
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
    await screen.findByRole("button", { name: /← Back to reports/ });
    expect(screen.queryByRole("heading", { name: /History \(/ })).toBeNull();
    expect(screen.getByRole("link", { name: /^Reports$/ })).toHaveAttribute("aria-current", "page");
    // 返回:清 report 留 view → 回到历史执行
    fireEvent.click(screen.getByRole("button", { name: /← Back to reports/ }));
    await screen.findByRole("heading", { name: /History \(/ });
    expect(screen.queryByRole("heading", { name: /^Reports/ })).toBeNull();
  });
});

// ── 票 #742:待处理横幅 + 待处理两键面 + 裁完即消 ───────────────────────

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
  it("横幅:N>0 显「N 条等你裁」;点击进待处理子 tab", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([
      PENDING_ITEM,
      { ...PENDING_ITEM, id: "2026-12-01-item-bbbb000002", args: { source: "greensnow" } },
      // digest_ignore(低危已消化)不进横幅计数(#1218 评审 P2-2:只数需裁决)
      { ...PENDING_ITEM, id: "2026-11-20-item-dddd000003", action: "digest_ignore", severity: "low", cause_group: "refuted", args: { source: "otx" } },
    ]);
    renderOps();
    fireEvent.click(await screen.findByRole("button", { name: /2 items awaiting your ruling/ }));
    expect(screen.getByRole("heading", { name: /^Pending( \(\d+\))?$/ })).toBeTruthy();
  });

  it("N=0 不显横幅(默认 mock 空列表)", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([]);
    renderOps();
    await screen.findByRole("heading", { name: "Past rounds" });
    expect(screen.queryByRole("button", { name: /awaiting your ruling/ })).toBeNull();
  });

  it("裁完即消:点「停用」→ 行即时移除 + 回执 + 横幅重拉归零消失(变异①锚:去掉 onDecided 重拉本用例红)", async () => {
    vi.mocked(getOpsItems).mockResolvedValueOnce([PENDING_ITEM])
      .mockResolvedValueOnce([PENDING_ITEM]).mockResolvedValue([]);
    vi.mocked(decideOpsItem).mockResolvedValue({
      item: PENDING_ITEM.id, decision: "disable", status: "done", executed: true,
      precedent: "2026-12-01-ruling-abc.md", wake_at: null, already_done: false,
    });
    renderOps();
    await screen.findByRole("button", { name: /1 items awaiting your ruling/ });
    goSubTab("Pending");
    expect(await screen.findByRole("heading", { name: "Pending (1)" })).toBeTruthy();
    expect(screen.getByText("Source spamhaus_drop needs your ruling")).toBeTruthy();
    expect(screen.getByText(/stops downloading and disappears from lookups/)).toBeTruthy();
    expect(screen.getByText(/no reminders for 7 days/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Disable" }));
    expect(vi.mocked(decideOpsItem)).toHaveBeenCalledWith(PENDING_ITEM.id, "disable", undefined);
    expect(await screen.findByText("Disabled spamhaus_drop")).toBeTruthy();
    expect(screen.queryByText("Source spamhaus_drop needs your ruling")).toBeNull();
    expect(screen.getByRole("heading", { name: "Pending (0)" })).toBeTruthy();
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
    expect(screen.getByText("Source spamhaus_drop needs your ruling")).toBeTruthy();
  });
});

afterEach(() => {
  vi.useRealTimers();
});

// ── 驾驶舱卡其余行为(在飞/日志/失败摘要,票 #142)────────────────────

describe("OpsPage — 驾驶舱卡在飞与失败摘要(票 #142)", () => {
  it("在飞:进行中徽章 + 耗时走字(每秒前进)+ 最后一行活动", async () => {
    vi.useFakeTimers();
    try {
      renderOps({
        tasks: [opsTask("running")],
        logs: { t1: ["[turn 1] stopReason=toolUse usage(in=100 out=20)", "[tool-result] search_precedents(call_sp1) ok hits=1"] },
      });
      expect(screen.getByText("Running")).toBeTruthy();
      expect(screen.getByText("00:00")).toBeTruthy();
      act(() => { vi.advanceTimersByTime(2000); });
      expect(screen.getByText("00:02")).toBeTruthy();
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
    expect(btn.textContent).toMatch(/2/);
    fireEvent.click(btn);
    expect(screen.getByRole("button", { name: /collapse log/i }).textContent).toMatch(/2/);
  });

  it("新一轮起跑:展开态复位收起(全新日志面不跨轮携带,2026-10-26 修)", () => {
    const { rerenderOps } = renderOps({
      tasks: [opsTask("running")],
      logs: { t1: ["[turn 1] l1", "[tool] l2"] },
    });
    fireEvent.click(screen.getByRole("button", { name: /show full log/i }));
    expect(screen.getByText("[turn 1] l1")).toBeTruthy();
    rerenderOps({ tasks: [opsTask("failed")], logs: {} });
    const t2 = { ...opsTask("running"), id: "t2" };
    rerenderOps({ tasks: [t2], logs: { t2: ["[stage] PROBE start"] } });
    expect(screen.getByRole("button", { name: /show full log/i })).toBeTruthy();
    expect(screen.queryByRole("button", { name: /collapse log/i })).toBeNull();
    expect(screen.getByText("[stage] PROBE start")).toBeTruthy();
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
    expect(screen.getByText("Upstream token expired (401)")).toBeTruthy();
    expect(screen.queryByText(/model_face/)).toBeNull();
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
