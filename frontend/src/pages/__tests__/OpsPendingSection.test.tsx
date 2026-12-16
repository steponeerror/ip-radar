import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, fireEvent } from "@testing-library/react";
import OpsPendingSection from "../OpsPendingSection";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { getOpsItems, decideOpsItem } from "../../api";

// #1218 前端切片 ③:条目时间从 id 日期前缀派生创建日(>30 天显绝对日期),
// 不再吃被迁机/批量重写刷过的 mtime(_ops_items.py:443 已知问题的前端消费侧)。
// 切片 ②:watch 天数档位下拉 7/30/90(后端 decide 1–90 本就支持),缺省仍 7 天。
vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    getOpsItems: vi.fn(),
    decideOpsItem: vi.fn(),
  };
});

function mkItem(over: Partial<Record<string, unknown>> = {}) {
  return {
    id: "2026-12-10-item-aaaa000001", action: "retry_download",
    args: { source: "spamhaus_drop" },
    evidence: {}, impact: "数据停更", rollback: "无不可逆变更",
    dedup_key: {}, severity: "high", cause_group: "download_failure",
    status: "active", supersedes: null,
    // mtime 被批量重写刷到近期(_ops_items.py:443 已知问题)——展示不该用它
    modified: "2026-12-15T00:00:00Z",
    ...over,
  };
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(getOpsItems).mockResolvedValue([]);
});

function renderSection() {
  return renderWithI18n(<OpsPendingSection onUnauthorized={vi.fn()} onDecided={vi.fn()} />);
}

describe("OpsPendingSection — #1218 ② watch 天数档位", () => {
  it("下拉选 30 天 → decide 带 { days: 30 },键与后果文案随档位", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem()]);
    vi.mocked(decideOpsItem).mockResolvedValue({
      item: "2026-12-10-item-aaaa000001", decision: "watch", status: "snoozed",
      executed: false, precedent: null, wake_at: "2027-01-09T00:00:00Z", already_done: false,
    });
    renderSection();
    fireEvent.change(await screen.findByRole("combobox", { name: "Watch days" }), { target: { value: "30" } });
    expect(screen.getByRole("button", { name: "Watch for 30 more days" })).toBeTruthy();
    expect(screen.getByText(/no reminders for 30 days/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Watch for 30 more days" }));
    expect(vi.mocked(decideOpsItem)).toHaveBeenCalledWith("2026-12-10-item-aaaa000001", "watch", { days: 30 });
  });

  it("缺省档位仍 7 天(旧行为不改口,只加口)", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem()]);
    vi.mocked(decideOpsItem).mockResolvedValue({
      item: "2026-12-10-item-aaaa000001", decision: "watch", status: "snoozed",
      executed: false, precedent: null, wake_at: "2026-12-17T00:00:00Z", already_done: false,
    });
    renderSection();
    fireEvent.click(await screen.findByRole("button", { name: "Watch for 7 more days" }));
    expect(vi.mocked(decideOpsItem)).toHaveBeenCalledWith("2026-12-10-item-aaaa000001", "watch", { days: 7 });
  });
});

describe("OpsPendingSection — #1218 ③ 时间从 id 前缀派生", () => {
  it("创建日 >30 天 → 绝对日期「opened {date}」,不显被刷过的 mtime 相对时间", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem({ id: "2026-10-24-item-cccc000003" })]);
    renderSection();
    await screen.findByText("Source spamhaus_drop keeps failing");
    // mtime 2026-12-15 = 1天前;创建日 2026-10-24 >30 天 → 绝对日期
    expect(screen.getByText(/^opened 2026-10-24$/)).toBeTruthy();
    expect(screen.queryByText(/^1d ago$/)).toBeNull();
    expect(screen.getByText(/^opened 2026-10-24$/).getAttribute("title")).toBe("2026-12-15T00:00:00Z");
  });

  it("创建日 ≤30 天 → 按创建日算相对时间(而非 mtime)", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem({ id: "2026-12-10-item-aaaa000001" })]);
    renderSection();
    await screen.findByText("Source spamhaus_drop keeps failing");
    // 创建日 12-10 = 6 天前;mtime 12-15 = 1 天前,不采用
    expect(screen.getByText(/^6d ago$/)).toBeTruthy();
  });
});
