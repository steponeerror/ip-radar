import { describe, it, expect, vi } from "vitest";
import { screen, waitFor, fireEvent } from "@testing-library/react";
import { DbStatusBar } from "../DbStatusBar";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { getDbStatus } from "../../api";

// Task 9:公开底栏收敛为只读状态(计数/警告/过期,GET /api/db-status 公开);
// 管理控件(Update DB/Retry 与活动面板)移入 /admin 的 BatchPanel。
// 活动面板测试已迁移至 admin/__tests__/BatchPanel.test.tsx(update-not-delete)。

vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    getDbStatus: vi.fn().mockResolvedValue({
      last_updated: "2026-09-21T00:00:00Z", total_records: 100,
      scalar_records: 60, threat_records: 30, asset_records: 10,
      is_stale: false, warming_up: false, warnings: [],
    }),
  };
});

describe("DbStatusBar read-only public bar", () => {
  it("renders record counts and updated time, with NO Update button", async () => {
    renderWithI18n(<DbStatusBar />);
    expect(await screen.findByText(/100 records/i)).toBeInTheDocument();
    expect(screen.getByText(/60 scalar/i)).toBeInTheDocument();
    expect(screen.getByText(/30 threat/i)).toBeInTheDocument();
    expect(screen.getByText(/10 asset/i)).toBeInTheDocument();
    // 管理按钮已移入 /admin(POST /api/update-db 超管门)
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("shows the pre-first-scan note when last_scan_age_s is null and scheduler_age_s is present (#890)", async () => {
    // 重启后短窗:扫描线程已起跑但首扫未到 → last_scan null + scheduler_age
    // 数值 → 状态栏说明「重启后 N 分钟,首扫未到(每 M 一次)」
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: false, warming_up: false, warnings: [],
      auto_refresh: { enabled: true, running: true, interval_s: 1800,
        last_scan_age_s: null, scheduler_age_s: 600 },
    });
    renderWithI18n(<DbStatusBar />);
    // 600s → 10 分钟;interval_s 1800s → 30 分钟(M 从既有 interval_s 取)
    expect(await screen.findByText(
      /Restarted 10 min ago; first scan not yet due \(every 30 min\)/i))
      .toBeInTheDocument();
  });

  it("writes the interval in hours once it reaches an hour (#890)", async () => {
    // 间隔配成 12 小时时写「每 12 小时一次」,不写「每 720 分钟一次」;
    // 起跑不到一分钟如实写「不到 1 分钟」,不进位。
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: false, warming_up: false, warnings: [],
      auto_refresh: { enabled: true, running: true, interval_s: 43200,
        last_scan_age_s: null, scheduler_age_s: 20 },
    });
    renderWithI18n(<DbStatusBar />);
    expect(await screen.findByText(
      /Restarted under 1 min ago; first scan not yet due \(every 12 h\)/i))
      .toBeInTheDocument();
  });

  it("keeps the legacy bar with no pre-first-scan note when the backend omits auto_refresh (#890)", async () => {
    // 老后端不回 auto_refresh 段 → 维持现状,不显句
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: false, warming_up: false, warnings: [],
    });
    renderWithI18n(<DbStatusBar />);
    expect(await screen.findByText(/1 records/i)).toBeInTheDocument();
    expect(screen.queryByText(/first scan not yet due/i)).toBeNull();
  });

  it("renders the stale marker fallback when old backend omits stale_sources (#860)", async () => {
    // 老后端不回 stale_sources/stale_source_count → 回退旧词「(stale)」
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: true, warming_up: false, warnings: [],
    });
    renderWithI18n(<DbStatusBar />);
    expect(await screen.findByText(/\(stale\)/i)).toBeInTheDocument();
  });

  it("renders 'N stale sources (names)' when stale_sources is present (#860)", async () => {
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: true, warming_up: false, warnings: [],
      stale_sources: ["interserver", "x_src"],
      stale_source_count: 2,
    });
    renderWithI18n(<DbStatusBar />);
    // ≤5 全列名单;不再出现旧的整库口径「(stale)」
    expect(await screen.findByText(/2 stale sources \(interserver, x_src\)/i))
      .toBeInTheDocument();
    expect(screen.queryByText(/\(stale\)/i)).toBeNull();
  });

  it("lists shown names + etc. and title says the total when the list is incomplete (#860, #861 P2-1)", async () => {
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: true, warming_up: false, warnings: [],
      stale_sources: ["s0", "s1", "s2", "s3", "s4"],
      stale_source_count: 7,
    });
    renderWithI18n(<DbStatusBar />);
    // 「不全」由 staleCount > staleNames.length 判(不与后端「前 5」耦合):
    // 列已有名字 + 「等」;title = 已列名字 + 「等共 N 个」(非「完整名单」)
    expect(await screen.findByText(/7 stale sources \(s0, s1, s2, s3, s4 etc\.\)/i))
      .toBeInTheDocument();
    expect(screen.getByTitle("s0, s1, s2, s3, s4 etc., 7 in total")).toBeInTheDocument();
  });

  it("treats a short list as complete: no etc. and plain-name title (#861 P2-1)", async () => {
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: true, warming_up: false, warnings: [],
      stale_sources: ["interserver", "x_src"],
      stale_source_count: 2,
    });
    renderWithI18n(<DbStatusBar />);
    expect(await screen.findByText(/2 stale sources \(interserver, x_src\)/i))
      .toBeInTheDocument();
    expect(screen.getByTitle("interserver, x_src")).toBeInTheDocument();
  });

  it("shows 'N source(s) queued for rebuild' when rebuild_pending_count > 0 (#1985)", async () => {
    // 物化落后源数(= sources_needing_rebuild 长度;与 stale 不同谓词)。
    // 文案规范源(zh/en): "{n} 个源等待重建" / "{n} source(s) queued for rebuild"
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: false, warming_up: false, warnings: [],
      rebuild_pending_count: 45,
    });
    renderWithI18n(<DbStatusBar />);
    expect(await screen.findByText(/45 source\(s\) queued for rebuild/i))
      .toBeInTheDocument();
  });

  it("shows 'N 个源等待重建' in zh when rebuild_pending_count > 0 (#1985)", async () => {
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: false, warming_up: false, warnings: [],
      rebuild_pending_count: 88,
    });
    renderWithI18n(<DbStatusBar />, { locale: "zh-CN" });
    // 数字用登记表派生值 88(check_source_counts 通扫拦非派生源数字面量
    // 与「N 个源等待重建」邻接;88 是派生集成员 [6, 9, 88, 97, 98],不进闸;
    // 2026-12-28 myip_ms 撤源 #1802,89→88)
    expect(await screen.findByText(/88 个源等待重建/)).toBeInTheDocument();
  });

  it("hides the rebuild-pending note when old backend omits rebuild_pending_count (#1985)", async () => {
    // 老后端不回 rebuild_pending_count → undefined 不显
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: false, warming_up: false, warnings: [],
    });
    renderWithI18n(<DbStatusBar />);
    expect(await screen.findByText(/1 records/i)).toBeInTheDocument();
    expect(screen.queryByText(/queued for rebuild/i)).toBeNull();
  });

  it("hides the rebuild-pending note when rebuild_pending_count is 0 (review-1990 P2-1)", async () => {
    // 计数为 0 = 无物化落后 → 该句不显(不进「零个源」分支)
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: false, warming_up: false, warnings: [],
      rebuild_pending_count: 0,
    });
    renderWithI18n(<DbStatusBar />);
    expect(await screen.findByText(/1 records/i)).toBeInTheDocument();
    expect(screen.queryByText(/queued for rebuild/i)).toBeNull();
  });

  it("shows the rebuild-pending note in the warning bar when warnings are non-empty (review-1990 P2-1)", async () => {
    // 告警态(黄条)同样显示该句 —— 变异(删黄条分支 pendingLabel 段)本用例红
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-21T00:00:00Z", total_records: 100,
      scalar_records: 60, threat_records: 30, asset_records: 10,
      is_stale: false, warming_up: false,
      warnings: ["feodo stale", "tor failed"],
      rebuild_pending_count: 45,
    });
    renderWithI18n(<DbStatusBar />);
    expect(await screen.findByText(/feodo stale; tor failed/i)).toBeInTheDocument();
    expect(screen.getByText(/45 source\(s\) queued for rebuild/i)).toBeInTheDocument();
  });

  it("renders a warning bar (no Retry button) when db-status reports warnings", async () => {
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-21T00:00:00Z", total_records: 100,
      scalar_records: 60, threat_records: 30, asset_records: 10,
      is_stale: false, warming_up: false, warnings: ["feodo stale", "tor failed"],
    });
    renderWithI18n(<DbStatusBar />);
    expect(await screen.findByText(/feodo stale; tor failed/i)).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("renders the error bar with exactly one control — Retry — when db-status fails entirely (U9)", async () => {
    vi.mocked(getDbStatus).mockRejectedValueOnce(new Error("network down"));
    renderWithI18n(<DbStatusBar />);
    // 错误文案优先信封 message(e.message),与旧行为一致
    expect(await screen.findByText(/network down/i)).toBeInTheDocument();
    // 失败态现在有就地重试入口(不再需要整页刷新);也是唯一按钮
    expect(screen.getByRole("button", { name: /Retry/i })).toBeInTheDocument();
    expect(screen.getAllByRole("button")).toHaveLength(1);
  });

  it("Retry refetches db-status and recovers the bar to read-only (U9)", async () => {
    vi.mocked(getDbStatus)
      .mockRejectedValueOnce(new Error("network down"))
      .mockResolvedValueOnce({
        last_updated: "2026-09-21T00:00:00Z", total_records: 100,
        scalar_records: 60, threat_records: 30, asset_records: 10,
        is_stale: false, warming_up: false, warnings: [],
      });
    renderWithI18n(<DbStatusBar />);
    expect(await screen.findByText(/network down/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Retry/i }));
    expect(await screen.findByText(/100 records/i)).toBeInTheDocument();
    expect(screen.queryByText(/network down/i)).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();   // 恢复后回纯只读
  });

  it("renders nothing before the first db-status response lands", () => {
    vi.mocked(getDbStatus).mockReturnValueOnce(new Promise(() => {}));
    const { container } = renderWithI18n(<DbStatusBar />);
    expect(container.textContent).toBe("");
    waitFor(() => {});
  });
});

// #844:768 窄容器下「(过期)」被拆行、状态栏挤成 49px——时间戳+「(过期)」
// 成组 whitespace-nowrap,外层 flex-wrap 落第二行。jsdom 量不了布局,钉类名。
describe("DbStatusBar narrow-width two-line layout (#844)", () => {
  it("groups updated-time + stale marker in a nowrap group inside a flex-wrap bar", async () => {
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: true, warming_up: false, warnings: [],
    });
    const { container } = renderWithI18n(<DbStatusBar />);
    // 等 stale 态上屏(状态请求落地后再查结构)
    await screen.findByText(/\(stale\)/i);
    // 外层条 flex-wrap(窄容器换两行)
    expect(container.querySelector("div.flex-wrap")).not.toBeNull();
    // 「(过期)」与时间戳同处一个 whitespace-nowrap 组(要拆一起拆)。
    // #853 修批 S-6:组不再经 stale 文本反向定位(那样 toContain("(stale)")
    // 恒真),直接取组元素按内容断言——变异(删 nowrap 组)本用例即红
    const group = container.querySelector("div.whitespace-nowrap");
    expect(group).not.toBeNull();
    expect(group).toHaveTextContent(/\(stale\)|\(过期\)/);
    expect(group!.textContent).toContain("2026-09-01");
  });

  it("wraps the stale-names span outside the nowrap group (#861 P1-1: 时间戳不拆、名单可折)", async () => {
    vi.mocked(getDbStatus).mockResolvedValueOnce({
      last_updated: "2026-09-01T00:00:00Z", total_records: 1,
      scalar_records: 1, threat_records: 0, asset_records: 0,
      is_stale: true, warming_up: false, warnings: [],
      stale_sources: ["gaoyifan_china_operator_ip", "insightflare_asn_blocklist"],
      stale_source_count: 2,
    });
    const { container } = renderWithI18n(<DbStatusBar />);
    const names = await screen.findByText(/2 stale sources/i);
    // 名单词条可折:whitespace-normal + break-words(jsdom 量不了布局,钉类名)
    expect(names).toHaveClass("whitespace-normal", "break-words");
    // 时间戳子组保持 nowrap,名单词条不在其中(变异:塞回 nowrap 组本用例红)
    const group = container.querySelector("div.whitespace-nowrap");
    expect(group).not.toBeNull();
    expect(group!.textContent).not.toContain("stale sources");
    // 名单词条的父组也是 flex-wrap(名单长时先折词条,再折组)
    expect(names.parentElement!.className).toContain("flex-wrap");
  });
});
