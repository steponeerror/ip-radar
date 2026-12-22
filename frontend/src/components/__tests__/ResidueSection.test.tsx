import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor, fireEvent, within } from "@testing-library/react";
import ResidueSection from "../ResidueSection";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { I18nProvider } from "../../i18n/I18nProvider";
import { getResidue, purgeResidue } from "../../api";
import type { ResidueEntry, ResidueItem, ResidueList, PurgeResult } from "../../api";

// #1799 单元 2:来源页「已移除源留下的数据」一节。契约消费 design-T5 的
// 两条接口(GET /api/sources/residue、POST /api/sources/residue/{name}/purge
// 两段式 apply),全部经 vi.mock 打桩,不碰 backend/。

vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    getResidue: vi.fn(),
    purgeResidue: vi.fn(),
  };
});

function entry(path: string, bytes: number, kind = "file"): ResidueEntry {
  return { path, kind, bytes };
}

function item(name: string, entries: ResidueEntry[]): ResidueItem {
  return { name, entries, total_bytes: entries.reduce((a, e) => a + e.bytes, 0) };
}

const TWO_ITEMS: ResidueList = {
  enabled: true,
  residue: [
    item("ziyadnz.csv", [entry("ziyadnz.csv.lmdb.ptr", 8), entry("ziyadnz.csv.lmdb.3", 1048576, "dir")]),
    item("sblam", [entry("sblam.lmdb.ptr", 8), entry("sblam.lmdb.3", 524288, "dir")]),
  ],
};

function renderSection(
  props: Partial<{ onUnauthorized: () => void; refreshKey: number; lastName: string | null; locale: "en" | "zh-CN" }> = {},
) {
  return renderWithI18n(
    <ResidueSection
      onUnauthorized={props.onUnauthorized ?? vi.fn()}
      refreshKey={props.refreshKey ?? 0}
      lastName={props.lastName}
    />,
    { locale: props.locale },
  );
}

/** 等清单载入后取行(同 OpsNotifySection 测试的 listRows 做法) */
async function awaitRows(container: HTMLElement): Promise<HTMLElement[]> {
  await waitFor(() => expect(container.querySelectorAll("ul > li").length).toBeGreaterThan(0));
  return Array.from(container.querySelectorAll("ul > li")) as HTMLElement[];
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(getResidue).mockResolvedValue(TWO_ITEMS);
  vi.mocked(purgeResidue).mockResolvedValue({
    name: "ziyadnz.csv",
    applied: true,
    entries: TWO_ITEMS.residue[0].entries,
    total_bytes: TWO_ITEMS.residue[0].total_bytes,
  } satisfies PurgeResult);
});

describe("#1799 ResidueSection", () => {
  it("F1 enabled=false → 不渲染任何东西,也不发清盘请求(评审 P1-5:桩带残留,守卫被删就红)", async () => {
    vi.mocked(getResidue).mockResolvedValue({ enabled: false, residue: TWO_ITEMS.residue });
    const { container } = renderSection();
    await waitFor(() => expect(getResidue).toHaveBeenCalledTimes(1));
    expect(container.textContent).toBe("");
    expect(purgeResidue).not.toHaveBeenCalled();
  });

  it("F2 清单为空 → 不渲染", async () => {
    vi.mocked(getResidue).mockResolvedValue({ enabled: true, residue: [] });
    const { container } = renderSection();
    await waitFor(() => expect(getResidue).toHaveBeenCalledTimes(1));
    expect(container.textContent).toBe("");
  });

  it("F3 清单两条 → 渲染两行的源文件名、条目数、大小;固定说明在;节头带项数与合计", async () => {
    const { container } = renderSection();
    await waitFor(() => expect(getResidue).toHaveBeenCalledTimes(1));
    // 节头:项数 + 人类可读合计(1048576+524288+16 B = 1.5 MB)
    expect(screen.getByText(/Data left by removed sources \(2 items, 1\.5 MB in total\)/)).toBeTruthy();
    // 固定说明:保留四样
    expect(screen.getByText(/Hash retention, alert log, ops ledger and eval history are kept\./)).toBeTruthy();
    const rows = Array.from(container.querySelectorAll("ul > li")) as HTMLElement[];
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByText("ziyadnz.csv")).toBeTruthy();
    expect(within(rows[0]).getByText(/2 entries/)).toBeTruthy();
    expect(within(rows[0]).getByText(/1 MB/)).toBeTruthy();
    expect(within(rows[1]).getByText("sblam")).toBeTruthy();
    expect(within(rows[1]).getByRole("button", { name: "Purge" })).toBeTruthy();
  });

  it("F4 点「清盘」→ 确认框出现,标题是源文件名、正文列出条目;取消 → 不发清盘请求", async () => {
    const { container } = renderSection();
    const rows = await awaitRows(container);
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Purge" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("ziyadnz.csv")).toBeTruthy();
    // 评审 P2-3:焦点落标题(回车不误删)
    expect(within(dialog).getByText("ziyadnz.csv")).toHaveFocus();
    // 正文逐条列出将删的条目和大小
    expect(within(dialog).getByText(/ziyadnz\.csv\.lmdb\.ptr/)).toBeTruthy();
    expect(within(dialog).getByText(/ziyadnz\.csv\.lmdb\.3/)).toBeTruthy();
    // 正文说清不可恢复与「执行时服务端重算」(评审 P1-6)
    expect(
      within(dialog).getByText(
        /permanently deleted.*irreversible.*recomputed by the server at execution time/s,
      ),
    ).toBeTruthy();
    // 取消 = Modal 关闭钮;不触发任何清盘
    fireEvent.click(within(dialog).getByRole("button", { name: "Close" }));
    expect(purgeResidue).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("F5 确认 → 发出的请求体是 apply=true、路径带对的源文件名;成功后重拉清单并显示「已清盘」", async () => {
    const { container } = renderSection();
    const rows = await awaitRows(container);
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Purge" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm purge" }));
    await waitFor(() => expect(purgeResidue).toHaveBeenCalledWith("ziyadnz.csv", true));
    // 成功后重拉清单
    await waitFor(() => expect(getResidue).toHaveBeenCalledTimes(2));
    expect(await screen.findByText(/Purged, freed 1 MB/)).toBeTruthy();
  });

  it("F6 接口回 409 → 节里显示错误消息,清单重拉", async () => {
    const err = Object.assign(new Error("source is still registered"), { status: 409, code: "source_still_registered" });
    vi.mocked(purgeResidue).mockRejectedValue(err);
    const { container } = renderSection();
    const rows = await awaitRows(container);
    fireEvent.click(within(rows[1]).getByRole("button", { name: "Purge" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm purge" }));
    await waitFor(() => expect(getResidue).toHaveBeenCalledTimes(2));
    expect(await screen.findByText("source is still registered")).toBeTruthy();
    // 错误消息带 role=alert,行还在(清单重拉)
    expect(container.querySelectorAll("ul > li")).toHaveLength(2);
  });

  it("F7 refreshKey 变化 → 重拉清单", async () => {
    const { rerender } = renderSection();
    await waitFor(() => expect(getResidue).toHaveBeenCalledTimes(1));
    rerender(
      <I18nProvider defaultLocale="en">
        <ResidueSection onUnauthorized={vi.fn()} refreshKey={1} />
      </I18nProvider>,
    );
    await waitFor(() => expect(getResidue).toHaveBeenCalledTimes(2));
  });

  it("P1-2: 清盘后清单变空 → 「已清盘」提示仍可见,节头与列表退场;lastName 提示行随清单空而消失(r2 N1)", async () => {
    vi.mocked(getResidue)
      .mockResolvedValueOnce(TWO_ITEMS)
      .mockResolvedValueOnce({ enabled: true, residue: [] });
    const { container } = renderSection({ lastName: "foo.csv" });
    const rows = await awaitRows(container);
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Purge" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm purge" }));
    expect(await screen.findByText("Purged, freed 1 MB")).toBeTruthy();
    expect(container.textContent).toContain("Purged, freed 1 MB");
    expect(screen.queryByText(/Data left by removed sources/)).toBeNull();
    expect(container.querySelectorAll("ul > li")).toHaveLength(0);
    // r2 N1:清单空后「数据还在盘上」提示行不再与「已清盘」同时出现(两句话相反)
    expect(screen.queryByText(/still on disk/)).toBeNull();
  });

  it("P1-2: refreshKey 变化清掉上一条「已清盘」提示", async () => {
    const { container, rerender } = renderSection();
    const rows = await awaitRows(container);
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Purge" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm purge" }));
    await screen.findByText(/Purged, freed/);
    rerender(
      <I18nProvider defaultLocale="en">
        <ResidueSection onUnauthorized={vi.fn()} refreshKey={1} lastName={null} />
      </I18nProvider>,
    );
    await waitFor(() => expect(getResidue).toHaveBeenCalledTimes(3)); // 清盘后重拉 1 次 + refreshKey 重拉 1 次
    expect(screen.queryByText(/Purged, freed/)).toBeNull();
  });

  it("r2 N1 正向: 清单有残留时 lastName 提示行出现在节内", async () => {
    const { container } = renderSection({ lastName: "foo.csv" });
    const rows = await awaitRows(container);
    expect(rows.length).toBeGreaterThan(0);
    expect(
      screen.getByText("Data for foo.csv is still on disk — purge it to free the space."),
    ).toBeTruthy();
  });

  it("r2 N1: 节不渲染(enabled=false)时 lastName 提示行不出现(en)", async () => {
    vi.mocked(getResidue).mockResolvedValue({ enabled: false, residue: [] });
    const { container } = renderSection({ lastName: "foo.csv" });
    await waitFor(() => expect(getResidue).toHaveBeenCalledTimes(1));
    expect(container.textContent).toBe("");
    expect(screen.queryByText(/still on disk/)).toBeNull();
  });

  it("P1-4: 中文现文案双向钉住(zh locale 走一遍清盘流)", async () => {
    const { container } = renderSection({ locale: "zh-CN" });
    const rows = await awaitRows(container);
    expect(screen.getByText("已移除源留下的数据（2 项，共 1.5 MB）")).toBeTruthy();
    expect(screen.getByText("哈希留档、告警流水、运营台账、评估历史都会保留。")).toBeTruthy();
    expect(within(rows[0]).getByRole("button", { name: "清盘" })).toBeTruthy();
    fireEvent.click(within(rows[0]).getByRole("button", { name: "清盘" }));
    const dialog = await screen.findByRole("dialog");
    expect(
      within(dialog).getByText(
        /将永久删除以下原始数据与库，不可恢复；清单来自上次拉取，执行时服务端会重算（哈希留档、告警流水、运营台账、评估历史不在其中）：/,
      ),
    ).toBeTruthy();
    fireEvent.click(within(dialog).getByRole("button", { name: "确认清盘" }));
    expect(await screen.findByText("已清盘，释放 1 MB")).toBeTruthy();
  });

  it("r2 N1: 节不渲染(enabled=false)时 lastName 提示行不出现(zh)", async () => {
    vi.mocked(getResidue).mockResolvedValue({ enabled: false, residue: [] });
    const { container } = renderSection({ lastName: "foo.csv", locale: "zh-CN" });
    await waitFor(() => expect(getResidue).toHaveBeenCalledTimes(1));
    expect(container.textContent).toBe("");
    expect(screen.queryByText("〈foo.csv〉的数据还在盘上，要释放空间点清盘。")).toBeNull();
  });

  it("r2 N2: 首次载入失败 → 节里显示信封错误消息(role=alert),不再是空白", async () => {
    const err = Object.assign(new Error("residue listing failed"), { status: 500, code: "internal" });
    vi.mocked(getResidue).mockRejectedValue(err);
    const { container } = renderSection();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("residue listing failed");
    expect(container.querySelector("ul")).toBeNull();
  });

  it("401 → onUnauthorized 回调,不发清盘", async () => {
    const err = Object.assign(new Error("unauthorized"), { status: 401 });
    vi.mocked(getResidue).mockRejectedValue(err);
    const onUnauthorized = vi.fn();
    renderSection({ onUnauthorized });
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalledTimes(1));
    // 评审 P2-5:401 路径不发清盘
    expect(purgeResidue).not.toHaveBeenCalled();
  });
});
