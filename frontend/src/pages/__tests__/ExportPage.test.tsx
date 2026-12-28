import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, fireEvent, waitFor } from "@testing-library/react";
import ExportPage from "../ExportPage";
import { exportUrl, getExportStatus, getSources, countExportIps, type ExportStatus, type ExportIpFilters, type SourceInfo } from "../../api";
import { renderWithI18n } from "../../test/i18nTestUtils";

// #2135 U3:导出页(任务书测试计划 3–12)。数据层函数在模块 mock 中接管,
// 不打真后端(U2 端点不在本分支)。
vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    getExportStatus: vi.fn(),
    getSources: vi.fn().mockResolvedValue([]),
    countExportIps: vi.fn(),
  };
});

const STATUS_OK: ExportStatus = {
  available: true,
  error: null,
  last_attempt: {
    started_at: "2026-12-27T21:30:00Z",
    finished_at: "2026-12-27T23:15:00Z",
    ok: true,
    stage: "done",
    error: null,
  },
  table: { date: "2026-12-27", bytes: 1024, geo: { state: "filled", reason: null } },
  retained: ["2026-12-27", "2026-12-26"],
  retained_bytes: 2048,
  keep_days: 7,
  max_bytes: 1000,
  retention_over_cap: false,
  counts: { units: 100, malicious: 40 },
};

const mkSource = (over: Record<string, unknown>): SourceInfo =>
  ({
    enabled: true, archetype: "offline", fields: [], reliability: 5,
    authoritative_for: [], url: null, stale_days: null, eval: null,
    health: { ok: true, last_success: null, last_error: null },
    ...over,
  } as unknown as SourceInfo);

const SOURCES: SourceInfo[] = [
  mkSource({ name: "firehol_level1", category: "threat", classification_type: "blacklist", private: false, key_types: ["hash"] }),
  mkSource({ name: "urlhaus", category: "threat", classification_type: "malware_distribution", private: false, key_types: ["domain", "url"] }),
  mkSource({ name: "geo_asn", category: "geo_asn", classification_type: null, private: false }),
  mkSource({ name: "my_priv", category: "threat", classification_type: "malware", private: true }),
  mkSource({ name: "no_class", category: "threat", classification_type: null, private: false }),
];

beforeEach(() => {
  vi.mocked(getExportStatus).mockReset();
  vi.mocked(getSources).mockReset();
  vi.mocked(countExportIps).mockReset();
  vi.mocked(getSources).mockResolvedValue(SOURCES);
});

function renderPage(onUnauthorized = () => {}) {
  return renderWithI18n(<ExportPage onUnauthorized={onUnauthorized} />);
}

// 测试 3:没有表 —— 状态行是「还没有扫描出来的表」,两块表单的下载都禁用
it("unavailable table: status line says no table yet and both downloads are disabled", async () => {
  vi.mocked(getExportStatus).mockResolvedValue({ ...STATUS_OK, available: false, table: null, counts: null });
  renderPage();
  expect(await screen.findByText("No scanned table yet.")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Count rows" })).toHaveProperty("disabled", true);
  // 没勾源时 keys 下载是禁用 <a>(无 href,无 link role)——按文本找
  const keysLink = screen.getByText("Download txt").closest("a")!;
  expect(keysLink).toHaveAttribute("aria-disabled", "true");
  expect(keysLink).not.toHaveAttribute("href");
});

// 测试 4:扫描进行中 —— 状态行写「扫描进行中」和开始时间
it("running scan: status line shows 'Scan in progress' and the start time", async () => {
  vi.mocked(getExportStatus).mockResolvedValue({
    ...STATUS_OK,
    last_attempt: { started_at: "2026-12-28T01:00:00Z", finished_at: null, ok: true, stage: "scanning", error: null },
  });
  renderPage();
  const line = await screen.findByText(/Scan in progress/);
  expect(line.textContent).toContain("2026-12-28T01:00:00Z");
});

// 测试 5:上一轮失败 —— 状态行写失败原因,当前表日期照旧显示
it("failed last attempt: status line shows the reason, table date still shown", async () => {
  vi.mocked(getExportStatus).mockResolvedValue({
    ...STATUS_OK,
    last_attempt: { started_at: "2026-12-27T21:30:00Z", finished_at: "2026-12-27T22:00:00Z", ok: false, stage: "scan", error: "boom" },
  });
  renderPage();
  expect(await screen.findByText("Last scan failed: boom")).toBeTruthy();
  expect(screen.getByText("Table date: 2026-12-27")).toBeTruthy();
});

// 测试 6:exportUrl 拼法 —— 多值参数一个键一个值;缺省值不出现;format 恒在;
// country 转大写;keys 出 key_type 与逐源 sources
describe("exportUrl", () => {
  const base: ExportIpFilters = {
    classes: [], minConfidence: 0, minSources: 1, sources: [],
    country: [], asn: [], family: "all", includeCidr: false,
  };
  it("two classes → two classes keys", () => {
    const url = exportUrl("ips", { ...base, classes: ["malware", "phishing"] }, "txt");
    expect(url).toContain("classes=malware&classes=phishing");
    expect(url.startsWith("/api/admin/export/ips?")).toBe(true);
  });
  it("defaults are omitted; format is always present", () => {
    const url = exportUrl("ips", { ...base }, "csv");
    expect(url).not.toContain("min_confidence");
    expect(url).not.toContain("min_sources");
    expect(url).not.toContain("family");
    expect(url).not.toContain("include_cidr");
    expect(url.endsWith("format=csv")).toBe(true);
  });
  it("country is uppercased and trimmed; non-default numbers are written", () => {
    const url = exportUrl("ips", { ...base, country: [" cn ", "us"], asn: [" 123 "], minConfidence: 70, minSources: 2, family: "4", includeCidr: true }, "txt");
    expect(url).toContain("country=CN&country=US");
    expect(url).toContain("asn=123");
    expect(url).toContain("min_confidence=70");
    expect(url).toContain("min_sources=2");
    expect(url).toContain("family=4");
    expect(url).toContain("include_cidr=true");
  });
  it("keys: key_type=hash&sources=a&sources=b", () => {
    expect(exportUrl("keys", "hash", ["a", "b"])).toBe("/api/admin/export/keys?key_type=hash&sources=a&sources=b");
  });
});

// 测试 7:点「查看行数」→ 数行数 → 「将导出 N 行」+ 下载链接;0 行 → 提示、无链接
it("count rows: shows 'Will export N rows' with a download link; zero rows shows hint without link", async () => {
  vi.mocked(getExportStatus).mockResolvedValue(STATUS_OK);
  renderPage();
  await screen.findByText("Table date: 2026-12-27");
  vi.mocked(countExportIps).mockResolvedValueOnce({ table_date: "2026-12-27", rows: 42 });
  fireEvent.click(screen.getByRole("button", { name: "Count rows" }));
  expect(await screen.findByText("Will export 42 rows")).toBeTruthy();
  const link = screen.getByRole("link", { name: "Download txt" });
  expect(link.getAttribute("href")).toBeTruthy();
  // 0 行:提示出现,下载链接消失
  vi.mocked(countExportIps).mockResolvedValueOnce({ table_date: "2026-12-27", rows: 0 });
  fireEvent.click(screen.getByRole("button", { name: "Count rows" }));
  expect(await screen.findByText("No rows match these filters")).toBeTruthy();
  expect(screen.queryByRole("link", { name: /Download/ })).toBeNull();
});

// 测试 8:数行数回 401 → onUnauthorized 被调
it("count 401 → onUnauthorized", async () => {
  vi.mocked(getExportStatus).mockResolvedValue(STATUS_OK);
  const onUnauthorized = vi.fn();
  renderPage(onUnauthorized);
  await screen.findByText("Table date: 2026-12-27");
  vi.mocked(countExportIps).mockRejectedValueOnce(Object.assign(new Error("unauthorized"), { status: 401 }));
  fireEvent.click(screen.getByRole("button", { name: "Count rows" }));
  await waitFor(() => expect(onUnauthorized).toHaveBeenCalled());
});

// 测试 9:下载链接的 href 等于 exportUrl 的结果,带 download 属性
it("download link href equals exportUrl result and carries download", async () => {
  vi.mocked(getExportStatus).mockResolvedValue(STATUS_OK);
  renderPage();
  await screen.findByText("Table date: 2026-12-27");
  vi.mocked(countExportIps).mockResolvedValueOnce({ table_date: "2026-12-27", rows: 7 });
  fireEvent.click(screen.getByRole("button", { name: "Count rows" }));
  const link = await screen.findByRole("link", { name: "Download txt" });
  expect(link).toHaveAttribute("download");
  // 缺省筛选 + txt:与 exportUrl 纯函数对拍
  expect(link.getAttribute("href")).toBe(exportUrl("ips", {
    classes: [], minConfidence: 0, minSources: 1, sources: [],
    country: [], asn: [], family: "all", includeCidr: false,
  }, "txt"));
});

// 测试 10:geo.state = skipped → 国家 / ASN 禁用 + 说明;filled → 可用
it("geo skipped disables country/ASN with a note; filled enables them", async () => {
  vi.mocked(getExportStatus).mockResolvedValue({
    ...STATUS_OK,
    table: { date: "2026-12-27", bytes: 1, geo: { state: "skipped", reason: "no quota" } },
  });
  const { unmount } = renderPage();
  await screen.findByText(/country\/ASN columns are incomplete/);
  expect((screen.getByLabelText("Countries (comma-separated 2-letter codes)") as HTMLInputElement).disabled).toBe(true);
  expect((screen.getByLabelText("ASNs (comma-separated numbers)") as HTMLInputElement).disabled).toBe(true);
  unmount();
  vi.mocked(getExportStatus).mockResolvedValue(STATUS_OK);
  renderPage();
  await screen.findByText("Table date: 2026-12-27");
  expect((screen.getByLabelText("Countries (comma-separated 2-letter codes)") as HTMLInputElement).disabled).toBe(false);
});

// 测试 11:键型切到 hash → 来源列表只剩 key_types 含 hash 的源;没勾时下载禁用
it("key type hash: only hash-capable sources listed; none picked → download disabled", async () => {
  vi.mocked(getExportStatus).mockResolvedValue(STATUS_OK);
  renderPage();
  await screen.findByText("Table date: 2026-12-27");
  // 缺省 domain:urlhaus 在场(带条数),firehol_level1 不在场
  expect(screen.getByText("urlhaus")).toBeTruthy();
  expect(screen.queryByText("firehol_level1")).toBeNull();
  const keysLink = screen.getByText("Download txt").closest("a")!;
  expect(keysLink).toHaveAttribute("aria-disabled", "true");
  fireEvent.click(screen.getByLabelText("Hash"));
  // 切到 hash:firehol_level1 在场,urlhaus 不在场
  expect(await screen.findByText("firehol_level1")).toBeTruthy();
  expect(screen.queryByText("urlhaus")).toBeNull();
  expect(screen.getByText("Download txt").closest("a")!).toHaveAttribute("aria-disabled", "true");
  // 勾一个源 → 下载可用,href 是 keys 直链
  fireEvent.click(screen.getByText("firehol_level1").closest("label")!.querySelector("input")!);
  const link = screen.getByText("Download txt").closest("a")!;
  expect(link).toHaveAttribute("href", exportUrl("keys", "hash", ["firehol_level1"]));
});

// 测试 12:IP 清单来源列表不含 geo_asn 类、不含私源、不含没有 classification_type 的源
it("IP source list excludes geo_asn, private and class-less sources", async () => {
  vi.mocked(getExportStatus).mockResolvedValue(STATUS_OK);
  renderPage();
  await screen.findByText("Table date: 2026-12-27");
  fireEvent.click(screen.getByRole("switch", { name: "All sources" }));
  expect(await screen.findByText("firehol_level1")).toBeTruthy();
  // urlhaus 同时在 keys 清单(IP 面所有源列表里也有)——按出现次数断言
  expect(screen.getAllByText("firehol_level1").length).toBeGreaterThanOrEqual(1);
  expect(screen.getAllByText("urlhaus").length).toBeGreaterThanOrEqual(1);
  expect(screen.queryByText("geo_asn")).toBeNull();
  expect(screen.queryByText("my_priv")).toBeNull();
  expect(screen.queryByText("no_class")).toBeNull();
});
