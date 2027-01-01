import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, fireEvent, waitFor } from "@testing-library/react";
import OpsPendingSection from "../OpsPendingSection";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { getOpsItems, decideOpsItem, closeRecoveredOpsItems, postOpsReview } from "../../api";

// #1218 前端切片:待处理面三件——① digest_ignore 分 tab「需裁决 / 低危已
// 消化」(主树不再吃 active-but-digested 条目);② watch 天数档位下拉
// 7/30/90(后端 decide 1–90 本就支持);③ 条目时间从 id 日期前缀派生
// (>30 天显绝对日期)。本文件只测展示与时间口径,动作端点契约不在此面。
vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    getOpsItems: vi.fn(),
    decideOpsItem: vi.fn(),
    closeRecoveredOpsItems: vi.fn(),
    postOpsReview: vi.fn(),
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

const DIGEST_ITEM = mkItem({
  id: "2026-11-20-item-dddd000004",
  action: "digest_ignore",
  severity: "low",
  cause_group: "refuted",
  args: { source: "otx" },
});

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(getOpsItems).mockResolvedValue([]);
});

function renderSection() {
  return renderWithI18n(<OpsPendingSection onUnauthorized={vi.fn()} onDecided={vi.fn()} />);
}

describe("OpsPendingSection — #1218 ① digest_ignore 分 tab", () => {
  it("主树(需裁决)不含 digest_ignore;条目进「低危已消化」tab,低危 tab 无裁决两键", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem(), DIGEST_ITEM]);
    renderSection();
    expect(await screen.findByText("Source spamhaus_drop needs your ruling")).toBeTruthy();
    // 主树 -1:digest 条目标题不在需裁决 tab
    expect(screen.queryByText("Source otx needs your ruling")).toBeNull();
    // 计数:需裁决 (1) / 低危已消化 (1)
    expect(screen.getByRole("button", { name: /Needs ruling \(1\)/ })).toBeTruthy();
    const digestBtn = screen.getByRole("button", { name: /Digest \(low\) \(1\)/ });
    fireEvent.click(digestBtn);
    expect(await screen.findByText("Source otx needs your ruling")).toBeTruthy();
    expect(screen.queryByText("Source spamhaus_drop needs your ruling")).toBeNull();
    // 已消化条目只留证,不给停用/观察两键(#1218 设计稿 §痛点3)
    expect(screen.queryByRole("button", { name: "Disable" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Watch for/ })).toBeNull();
    expect(screen.getByText(/already digested by the health round/)).toBeTruthy();
  });

  it("digest 条目裁掉后回需裁决 tab:主树计数与低危计数各自归位(裁完即消两 tab 共用)", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem(), DIGEST_ITEM]);
    vi.mocked(decideOpsItem).mockResolvedValue({
      item: "2026-12-10-item-aaaa000001", decision: "disable", status: "done",
      executed: true, precedent: null, wake_at: null, already_done: false,
    });
    renderSection();
    fireEvent.click(await screen.findByRole("button", { name: "Disable" }));
    await waitFor(() => expect(screen.getByRole("button", { name: /Needs ruling \(0\)/ })).toBeTruthy());
    expect(screen.getByRole("button", { name: /Digest \(low\) \(1\)/ })).toBeTruthy();
  });
});

describe("OpsPendingSection — PR #2321 二审 P2:盘账本条目无停用键", () => {
  it("disk_usage 条目显标题/impact 但不显停用键与后果行,观察键保留(伪源不可停用,decide 会 422;关单出口是「关」键,watch 是暂缓出口)", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem({
      action: "review_disk_ledger",
      cause_group: "capacity",
      severity: "medium",
      args: { ratio: 0.85, headroom_bytes: 100 },
      dedup_key: { source: "disk_ledger", probe_class: "disk_usage", error_signature: "data_gt_80pct" },
      impact: "数据目录已分配 51.2 GiB，离 60 GB 线 8.8 GiB",
    })]);
    renderSection();
    // args 无 source → 标题显「—」(二审评审同款读数);条目仍在需裁决 tab
    expect(await screen.findByText("Source — needs your ruling")).toBeTruthy();
    // 只隐藏停用键及其后果行(OCR-2321-3:关单出口是「关」键,watch 是盘账本条目的暂缓出口)
    expect(screen.queryByRole("button", { name: "Disable" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Watch for/ })).not.toBeNull();
    expect(screen.queryByText(/stops downloading/)).toBeNull();
    expect(screen.queryByText(/no reminders for/)).not.toBeNull();
  });
});

describe("OpsPendingSection — #1218 ② watch 天数档位", () => {
  it("下拉选 30 天 → decide 带 { days: 30 },键与后果文案随档位", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem()]);
    vi.mocked(decideOpsItem).mockResolvedValue({
      item: "2026-12-10-item-aaaa000001", decision: "watch", status: "snoozed",
      executed: false, precedent: null, wake_at: "2027-01-09T00:00:00Z", already_done: false,
    });
    renderSection();
    // 普通条目(noDisable 门外)不显「关」键——若门失效、所有条目都出关键,这里红
    expect(await screen.findByRole("button", { name: "Disable" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Close" })).toBeNull();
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

describe("OpsPendingSection — #2324 容量条目「关」键", () => {
  const CAPACITY_ITEM = mkItem({
    action: "review_disk_ledger",
    cause_group: "capacity",
    severity: "medium",
    args: { ratio: 0.85, headroom_bytes: 100 },
    dedup_key: { source: "disk_ledger", probe_class: "disk_usage", error_signature: "data_gt_80pct" },
  });

  it("点「关」→ postOpsReview(id, ignore, 固定 reason),行移除 + 节级回执", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([CAPACITY_ITEM]);
    vi.mocked(postOpsReview).mockResolvedValue({
      item: CAPACITY_ITEM.id, verdict: "ignore", status: "dismissed",
      executed: false, proposal_only: false, precedent: null,
      created: null, superseded: null, queue_appended: null, wake_at: null,
    });
    renderSection();
    // 后果随键(ui-guidelines B 组):「关」旁必带后果行
    expect(await screen.findByText("Close = dismiss the ticket and record a precedent; no more reminders")).toBeTruthy();
    fireEvent.click(await screen.findByRole("button", { name: "Close" }));
    expect(vi.mocked(postOpsReview)).toHaveBeenCalledWith(
      CAPACITY_ITEM.id, "ignore", { reason: "运营页人工关闭:容量条目" },
    );
    // 裁完即消:行移除 + role=status 回执(不随行消失,#156)
    await waitFor(() => expect(screen.queryByRole("button", { name: "Close" })).toBeNull());
    const notice = screen.getByRole("status");
    expect(notice.textContent).toContain("Capacity item closed (recorded as a precedent)");
  });

  it("关单失败 → role=alert 错误行,行不移除", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([CAPACITY_ITEM]);
    vi.mocked(postOpsReview).mockRejectedValue(new Error("boom"));
    renderSection();
    fireEvent.click(await screen.findByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());
    expect(screen.queryByRole("button", { name: "Close" })).not.toBeNull();
  });
});

describe("OpsPendingSection — #1218 ③ 时间从 id 前缀派生", () => {
  // 相对时间断言依赖「今天」——钉死时钟(评审 P1:真时钟明天就红;
  // OpsPage.test.tsx:700 同款,shouldAdvanceTime 让 findBy 的定时器照走)
  it("创建日 >30 天 → 绝对日期「opened {date}」,不显被刷过的 mtime 相对时间", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-16T12:00:00Z"));
    try {
      vi.mocked(getOpsItems).mockResolvedValue([mkItem({ id: "2026-10-24-item-cccc000003" })]);
      renderSection();
      await screen.findByText("Source spamhaus_drop needs your ruling");
      // mtime 2026-12-15 = 1天前;创建日 2026-10-24 >30 天 → 绝对日期
      expect(screen.getByText(/^opened 2026-10-24$/)).toBeTruthy();
      expect(screen.queryByText(/^1d ago$/)).toBeNull();
      expect(screen.getByText(/^opened 2026-10-24$/).getAttribute("title")).toBe("2026-12-15T00:00:00Z");
    } finally {
      vi.useRealTimers();
    }
  });

  it("创建日 ≤30 天 → 按创建日算相对时间(而非 mtime)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-16T12:00:00Z"));
    try {
      vi.mocked(getOpsItems).mockResolvedValue([mkItem({ id: "2026-12-10-item-aaaa000001" })]);
      renderSection();
      await screen.findByText("Source spamhaus_drop needs your ruling");
      // 创建日 12-10 = 6 天前;mtime 12-15 = 1 天前,不采用
      expect(screen.getByText(/^6d ago$/)).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("OpsPendingSection — #1245 一键关已恢复项", () => {
  // 契约真源 = POST /api/ops/items/close-recovered(_api_models.py
  // OpsCloseRecoveredOut {checked, closed})。哪些条目可关由后端判定
  // (源不 stale + 无在飞坏键;digest_ignore 一律不碰是后端语义,前端
  // 只钉「不管 tab 里有什么,都只调这一个端点一次」的调用契约)。
  function renderWithHooks() {
    const onUnauthorized = vi.fn();
    const onDecided = vi.fn();
    renderWithI18n(<OpsPendingSection onUnauthorized={onUnauthorized} onDecided={onDecided} />);
    return { onUnauthorized, onDecided };
  }

  it("有 active 条目才显按钮;无条目不显(无条目无可关)", async () => {
    vi.mocked(getOpsItems).mockResolvedValueOnce([mkItem()]);
    renderWithHooks();
    expect(await screen.findByRole("button", { name: "Close recovered" })).toBeTruthy();
  });

  it("空清单不显一键关按钮", async () => {
    vi.mocked(getOpsItems).mockResolvedValueOnce([]);
    renderWithHooks();
    await screen.findByText("Nothing is awaiting your ruling");
    expect(screen.queryByRole("button", { name: "Close recovered" })).toBeNull();
  });

  it("点按钮先开确认弹层(写清只关单不执行建议动作),取消不调端点", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem()]);
    const { onDecided } = renderWithHooks();
    fireEvent.click(await screen.findByRole("button", { name: "Close recovered" }));
    expect(screen.getByText(/only closes the tickets/)).toBeTruthy();
    expect(screen.getByText(/does NOT disable sources/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" })); // Modal 自带次按钮(closeLabel = modal.cancel,#893 同款退次钮)
    expect(screen.queryByText(/only closes the tickets/)).toBeNull();
    expect(vi.mocked(closeRecoveredOpsItems)).not.toHaveBeenCalled();
    expect(onDecided).not.toHaveBeenCalled();
  });

  it("确认后调 close-recovered 一次;closed>0 → 回执 + 列表重拉 + onDecided 通知横幅", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem()]);
    vi.mocked(closeRecoveredOpsItems).mockResolvedValue({
      checked: 1,
      closed: [{ item: "2026-12-10-item-aaaa000001", source: "spamhaus_drop" }],
    });
    const { onDecided } = renderWithHooks();
    fireEvent.click(await screen.findByRole("button", { name: "Close recovered" }));
    fireEvent.click(screen.getByRole("button", { name: "Close recovered" })); // 弹层确认键同名
    await waitFor(() => expect(vi.mocked(closeRecoveredOpsItems)).toHaveBeenCalledTimes(1));
    expect(await screen.findByText("Closed 1 recovered item(s): spamhaus_drop")).toBeTruthy();
    // 列表重拉 + 横幅同源重拉
    await waitFor(() => expect(vi.mocked(getOpsItems)).toHaveBeenCalledTimes(2));
    expect(onDecided).toHaveBeenCalledTimes(1);
  });

  it("closed=0 → 「无可关条目」中性回执(非成功绿),不重拉不通知横幅", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem()]);
    vi.mocked(closeRecoveredOpsItems).mockResolvedValue({ checked: 1, closed: [] });
    const { onDecided } = renderWithHooks();
    fireEvent.click(await screen.findByRole("button", { name: "Close recovered" }));
    fireEvent.click(screen.getByRole("button", { name: "Close recovered" }));
    const receipt = await screen.findByText(/No items are eligible to close right now/);
    // 中性样式(评审 P1-2:非错误非成功,不配 emerald)
    expect(receipt.className).toContain("text-muted-foreground");
    expect(receipt.className).not.toContain("text-emerald-400");
    await waitFor(() => expect(vi.mocked(getOpsItems)).toHaveBeenCalledTimes(1));
    expect(onDecided).not.toHaveBeenCalled();
  });

  it("成功回执列出关掉的源(去重)", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem()]);
    vi.mocked(closeRecoveredOpsItems).mockResolvedValue({
      checked: 2,
      closed: [
        { item: "2026-12-10-item-aaaa000001", source: "spamhaus_drop" },
        { item: "2026-12-10-item-aaaa000002", source: "spamhaus_drop" },
        { item: "2026-12-10-item-aaaa000003", source: "threatfox" },
      ],
    });
    renderWithHooks();
    fireEvent.click(await screen.findByRole("button", { name: "Close recovered" }));
    fireEvent.click(screen.getByRole("button", { name: "Close recovered" }));
    expect(await screen.findByText("Closed 3 recovered item(s): spamhaus_drop, threatfox")).toBeTruthy();
  });

  it("500 → 错误条 + 弹层关", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem()]);
    vi.mocked(closeRecoveredOpsItems).mockRejectedValueOnce(new Error("boom"));
    renderWithHooks();
    fireEvent.click(await screen.findByRole("button", { name: "Close recovered" }));
    fireEvent.click(screen.getByRole("button", { name: "Close recovered" }));
    expect(await screen.findByText(/Action failed/)).toBeTruthy();
    // 弹层已关(finally 里 setConfirmOpen(false))
    expect(screen.queryByText(/only closes the tickets/)).toBeNull();
  });

  it("401 → onUnauthorized,不显本地错误条", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem()]);
    // isUnauthorized 判定 = (e as {status?}).status === 401(api.ts:30),
    // 构造同形状对象即走 401 通路
    vi.mocked(closeRecoveredOpsItems).mockRejectedValueOnce({ status: 401 });
    const { onUnauthorized } = renderWithHooks();
    fireEvent.click(await screen.findByRole("button", { name: "Close recovered" }));
    fireEvent.click(screen.getByRole("button", { name: "Close recovered" }));
    await waitFor(() => expect(vi.mocked(closeRecoveredOpsItems)).toHaveBeenCalled());
    expect(screen.queryByText(/Action failed/)).toBeNull();
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it("digest_ignore 条目在场不改调用契约:仍只调这一个端点(后端语义不碰 digest)", async () => {
    vi.mocked(getOpsItems).mockResolvedValue([mkItem(), DIGEST_ITEM]);
    vi.mocked(closeRecoveredOpsItems).mockResolvedValue({ checked: 1, closed: [] });
    renderWithHooks();
    fireEvent.click(await screen.findByRole("button", { name: "Close recovered" }));
    fireEvent.click(screen.getByRole("button", { name: "Close recovered" }));
    await waitFor(() => expect(vi.mocked(closeRecoveredOpsItems)).toHaveBeenCalledTimes(1));
    expect(vi.mocked(decideOpsItem)).not.toHaveBeenCalled();
  });
});
