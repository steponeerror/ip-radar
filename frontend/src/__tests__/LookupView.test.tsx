import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, waitFor, fireEvent } from "@testing-library/react";
import LookupView from "../LookupView";
import { resetLookupKeyCache } from "../components/lookupKeyCache";
import { resetRelatedCache } from "../components/relatedCache";
import { renderWithI18n } from "../test/i18nTestUtils";
import { getDbStatus, lookupKey, lookupRelated, queryIpsStream, type DbStatus, type ObservableResult, type LookupResult, type RowResult, type StreamOutcome } from "../api";

// Task 9:公开查询页不再包 TaskProvider(任务上下文收敛到 /admin)
vi.mock("../api", async () => {
  const real = await vi.importActual<typeof import("../api")>("../api");
  return {
    ...real,
    getDbStatus: vi.fn(),
    queryIpsStream: vi.fn(),
    uploadFileStream: vi.fn(),
    lookupKey: vi.fn(),
    lookupRelated: vi.fn(),   // #1103 R4:面板挂 RelationsSection 即发统一端点
  };
});

// #304-⑦:显式复位——工厂是裸 vi.fn,各用例自种实现,reset 只断跨用例泄漏链
afterEach(() => { vi.resetAllMocks(); });

function renderLookup() {
  return renderWithI18n(<LookupView />);
}

describe("LookupView warmup integration", () => {
  it("renders WarmupBanner above the query controls while warming", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: true, total_records: 0 } as DbStatus);
    const { container } = renderLookup();
    await waitFor(() => expect(container.querySelector("[data-warmup]")).not.toBeNull());
    const banner = container.querySelector("[data-warmup]")!;
    const textarea = container.querySelector("textarea")!;
    // 横幅在查询控件之前(文档顺序)
    expect(
      banner.compareDocumentPosition(textarea) & Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();
  });

  it("disables IP input, file upload and query button while warming", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: true, total_records: 0 } as DbStatus);
    const { container } = renderLookup();
    // text tab: textarea + 查询按钮置灰
    await waitFor(() => expect((container.querySelector("textarea") as HTMLTextAreaElement).disabled).toBe(true));
    expect(screen.getByRole("button", { name: "Query" })).toBeDisabled();
    // file tab: 文件选择置灰(#845 起输入方式是 role=tab 分段控件)
    fireEvent.click(screen.getByRole("tab", { name: "File Upload" }));
    const fileInput = await screen.findByLabelText("Choose File");
    expect(fileInput).toBeDisabled();
  });

  it("keeps controls enabled and hides banner when not warming", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    const { container } = renderLookup();
    await waitFor(() => expect(container.querySelector("textarea")).not.toBeNull());
    expect((container.querySelector("textarea") as HTMLTextAreaElement).disabled).toBe(false);
    expect(screen.getByRole("button", { name: "Query" })).toBeEnabled();
    expect(container.querySelector("[data-warmup]")).toBeNull();
  });
});

describe("LookupView 503 self-correction", () => {
  it("a warming 503 from a query suppresses the generic error and reveals the banner + disables controls", async () => {
    // 所有 getDbStatus 调用共享一个 deferred:挂载期轮询保持 pending
    // (控件可用);查询撞 503 后 resolve warming_up=true,LookupView 的
    // 重拉与 WarmupBanner 的轮询拿到同一份结果(横幅不必等 5s 轮询)。
    let resolveStatus!: (v: DbStatus) => void;
    const pending = new Promise<DbStatus>(r => { resolveStatus = r; });
    vi.mocked(getDbStatus).mockReturnValue(pending);
    const err503 = Object.assign(new Error("database is warming up"), { status: 503, code: "warming" });
    vi.mocked(queryIpsStream).mockRejectedValue(err503);

    const { container } = renderLookup();
    const textarea = await waitFor(() => {
      const el = container.querySelector("textarea") as HTMLTextAreaElement;
      expect(el).not.toBeNull();
      return el;
    });
    fireEvent.change(textarea, { target: { value: "1.1.1.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));

    resolveStatus({ warming_up: true, total_records: 0 } as DbStatus);

    await waitFor(() => expect(container.querySelector("[data-warmup]")).not.toBeNull());
    expect(screen.queryByText("database is warming up")).toBeNull();
    expect(screen.getByRole("button", { name: "Query" })).toBeDisabled();
    // 仍在 warming → 不重试(横幅接管,查询就此打住)
    expect(queryIpsStream).toHaveBeenCalledTimes(1);
  });

  it("retries the query once when the gate closed between the 503 and the db-status refetch", async () => {
    // review #4: 重拉说 warming 已结束(503 与重拉之间的竞态窗口)时,
    // 旧实现只 setWarming(false) 静默丢弃查询;现在原样重试一次成功。
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    const err503 = Object.assign(new Error("database is warming up"), { status: 503, code: "warming" });
    const mf = <T,>(value: T, confidence = 95) => ({
      value, confidence, algorithm: "cascade", sources: [],
    });
    const outcome = {
      results: [{
        ip: "1.1.1.1",
        country: mf("US"), city: mf("N/A", 0), asn: mf(13335, 90),
        as_name: mf("Cloudflare", 90), ip_range: mf("1.1.1.0/24", 90),
        is_isp: false, classifications: {},
      }],
      csvDownloaded: false, invalidLines: 0, total: 1,
    };
    vi.mocked(queryIpsStream).mockRejectedValueOnce(err503).mockResolvedValueOnce(outcome);

    const { container } = renderLookup();
    const textarea = await waitFor(() => {
      const el = container.querySelector("textarea") as HTMLTextAreaElement;
      expect(el).not.toBeNull();
      return el;
    });
    fireEvent.change(textarea, { target: { value: "1.1.1.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));

    await waitFor(() => expect(screen.getByText("1.1.1.1")).not.toBeNull());
    expect(queryIpsStream).toHaveBeenCalledTimes(2);   // 一次 503 + 一次重试
    expect(screen.queryByText("database is warming up")).toBeNull();
    expect(container.querySelector("[data-warmup]")).toBeNull();
  });

  it("gives up with the generic error when the retried attempt 503s again (no ping-pong)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    const err503 = Object.assign(new Error("database is warming up"), { status: 503, code: "warming" });
    vi.mocked(queryIpsStream).mockRejectedValue(err503);   // 每次都 503

    const { container } = renderLookup();
    const textarea = await waitFor(() => {
      const el = container.querySelector("textarea") as HTMLTextAreaElement;
      expect(el).not.toBeNull();
      return el;
    });
    fireEvent.change(textarea, { target: { value: "1.1.1.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));

    await waitFor(() => expect(screen.getByText("database is warming up")).not.toBeNull());
    expect(queryIpsStream).toHaveBeenCalledTimes(2);   // 恰好重试一次,不再多
    expect(container.querySelector("[data-warmup]")).toBeNull();
  });

  it("a no-sources 503 shows the localized message once, without retrying (F3)", async () => {
    // 全源禁用的 503 是配置态而非瞬时门:不重试(16MB 上传不再重发),
    // 用户看到本地化文案而非后端裸英文串。
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 0 } as DbStatus);
    const errNoSources = Object.assign(
      new Error("no data sources enabled"), { status: 503, code: "no_sources" });
    vi.mocked(queryIpsStream).mockRejectedValue(errNoSources);

    const { container } = renderLookup();
    const textarea = await waitFor(() => {
      const el = container.querySelector("textarea") as HTMLTextAreaElement;
      expect(el).not.toBeNull();
      return el;
    });
    fireEvent.change(textarea, { target: { value: "1.1.1.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));

    await waitFor(() => expect(screen.getByText(/No data sources enabled/)).not.toBeNull());
    expect(screen.queryByText("no data sources enabled")).toBeNull();  // 非裸串
    expect(queryIpsStream).toHaveBeenCalledTimes(1);   // 不重试
    expect(container.querySelector("[data-warmup]")).toBeNull();
  });

  it("a non-warming error still shows the generic error box without the banner", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockRejectedValue(new Error("boom"));

    const { container } = renderLookup();
    const textarea = await waitFor(() => {
      const el = container.querySelector("textarea") as HTMLTextAreaElement;
      expect(el).not.toBeNull();
      return el;
    });
    fireEvent.change(textarea, { target: { value: "1.1.1.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));

    await waitFor(() => expect(screen.getByText("boom")).not.toBeNull());
    expect(container.querySelector("[data-warmup]")).toBeNull();
    expect(screen.getByRole("button", { name: "Query" })).toBeEnabled();
    // #854:错误红条补 role=alert(#852 评审范围外观察;条内无按钮,role 挂容器)
    expect(screen.getByRole("alert")).toHaveTextContent("Query failed");
  });

  it("a 400 invalid_ip from a single query surfaces the backend message (信封迁移)", async () => {
    // 单查询无前端 IP 校验,非法 IP 直接打到后端:400 invalid_ip 走通用
    // 错误分支展示后端 message,不触发 warming 自纠。
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockRejectedValue(
      Object.assign(new Error("not a valid IP: 999.1.1.1"), { status: 400, code: "invalid_ip" }));

    const { container } = renderLookup();
    const textarea = await waitFor(() => {
      const el = container.querySelector("textarea") as HTMLTextAreaElement;
      expect(el).not.toBeNull();
      return el;
    });
    fireEvent.change(textarea, { target: { value: "999.1.1.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));

    await waitFor(() => expect(screen.getByText("not a valid IP: 999.1.1.1")).not.toBeNull());
    expect(container.querySelector("[data-warmup]")).toBeNull();
    expect(queryIpsStream).toHaveBeenCalledTimes(1);   // 非瞬时门,不重试
  });
});

describe("LookupView stream done.error", () => {
  it("shows error banner when queryIpsStream resolves with error (no throw)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockResolvedValue({
      results: [], csvDownloaded: false, invalidLines: 0,
      total: 1, error: "boom",
    });
    renderLookup();

    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i);
    fireEvent.change(textarea, { target: { value: "8.8.8.8" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));

    expect(await screen.findByText("boom")).toBeInTheDocument();
    // #827 起 queryIpsStream 第三参为 onRow 回调(流式上屏接线)
    expect(queryIpsStream).toHaveBeenCalledWith(["8.8.8.8"], expect.anything(), expect.anything());
  });

  it("shows error banner alongside CSV modal in csv mode (csvDownloaded + error)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockResolvedValue({
      results: [], csvDownloaded: true, invalidLines: 0,
      total: 60000, error: "boom",
    });
    renderLookup();

    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i);
    fireEvent.change(textarea, { target: { value: "8.8.8.8" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));

    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(screen.getByText("Results exported as CSV")).toBeInTheDocument();
    expect(await screen.findByText("boom")).toBeInTheDocument();
  });
});

describe("LookupView error banner i18n (U1)", () => {
  // 主行必为 t() 键,信封 message 不再裸上屏;retry_after 追加「约 Ns 后可重试」
  it("429 rate_limited renders localized main line + retry-after hint, not the raw envelope message", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockRejectedValue(Object.assign(
      new Error("rate limit exceeded"),
      { status: 429, code: "rate_limited", retry_after: 30 }));

    renderWithI18n(<LookupView />, { locale: "zh-CN" });
    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i);
    fireEvent.change(textarea, { target: { value: "8.8.8.8" } });
    fireEvent.click(screen.getByRole("button", { name: "查询" }));

    expect(await screen.findByText("查询过于频繁，请稍后重试")).toBeInTheDocument();
    expect(screen.getByText("约 30 秒后可重试")).toBeInTheDocument();
    expect(screen.queryByText("rate limit exceeded")).toBeNull();   // 非裸 e.message
  });

  it("truncated stream outcome renders the localized truncation line, not the frontend sentinel", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockResolvedValue({
      results: [], csvDownloaded: false, invalidLines: 0, total: 2,
      error: "stream ended before done", error_code: "stream_truncated",
    });

    renderWithI18n(<LookupView />, { locale: "zh-CN" });
    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i);
    fireEvent.change(textarea, { target: { value: "8.8.8.8" } });
    fireEvent.click(screen.getByRole("button", { name: "查询" }));

    expect(await screen.findByText("响应流意外中断，结果可能不完整，请重试")).toBeInTheDocument();
    expect(screen.queryByText("stream ended before done")).toBeNull();
  });

  it("422 validation_error renders the localized line, not the backend message", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockRejectedValue(Object.assign(
      new Error("request validation failed"),
      { status: 422, code: "validation_error" }));

    renderWithI18n(<LookupView />, { locale: "zh-CN" });
    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i);
    fireEvent.change(textarea, { target: { value: "8.8.8.8" } });
    fireEvent.click(screen.getByRole("button", { name: "查询" }));

    expect(await screen.findByText("请求参数无效")).toBeInTheDocument();
    expect(screen.queryByText("request validation failed")).toBeNull();
  });

  it("400 invalid_ip keeps the envelope message as the secondary detail line (en)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockRejectedValue(Object.assign(
      new Error("not a valid IP: 999.1.1.1"),
      { status: 400, code: "invalid_ip" }));

    renderLookup();
    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i);
    fireEvent.change(textarea, { target: { value: "999.1.1.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));

    expect(await screen.findByText("The input contains an invalid IP address")).toBeInTheDocument();
    expect(screen.getByText("not a valid IP: 999.1.1.1")).toBeInTheDocument();
  });

  // #1372:单查 403 key_type_disabled 横幅(裁决 Q2=A 单句,定稿④)——类型名
  // 来自信封 detail.key_type(词条与页签/开关名同源),message 照 invalid_ip
  // 保留作次要行
  it("403 key_type_disabled renders the finalized sentence with the type from detail.key_type (zh)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockRejectedValue(Object.assign(
      new Error("url queries are disabled by the site administrator"),
      { status: 403, code: "key_type_disabled", key_type: "url" }));

    renderWithI18n(<LookupView />, { locale: "zh-CN" });
    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i);
    fireEvent.change(textarea, { target: { value: "evil.com" } });
    fireEvent.click(screen.getByRole("button", { name: "查询" }));

    expect(await screen.findByText("URL查询已关闭：本站管理员暂停了这一类查询，可以改查 IP 或联系管理员。")).toBeInTheDocument();
    expect(screen.getByText("url queries are disabled by the site administrator")).toBeInTheDocument();
  });

  it("403 key_type_disabled without key_type falls back to the generic sentence (zh)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockRejectedValue(Object.assign(
      new Error("queries are disabled by the site administrator"),
      { status: 403, code: "key_type_disabled" }));

    renderWithI18n(<LookupView />, { locale: "zh-CN" });
    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i);
    fireEvent.change(textarea, { target: { value: "evil.com" } });
    fireEvent.click(screen.getByRole("button", { name: "查询" }));

    expect(await screen.findByText("该类型的查询已关闭：本站管理员暂停了这一类查询，可以改查 IP 或联系管理员。")).toBeInTheDocument();
  });

  // #1372 D8:批量 done.key_type_disabled >0 → 跳过横幅第三行(定稿⑤,只带行数)
  it("batch done.key_type_disabled renders the skipped line with the count (zh)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockResolvedValue({
      results: [], csvDownloaded: false, invalidLines: 0, total: 5, keyTypeDisabledLines: 2,
    });

    renderWithI18n(<LookupView />, { locale: "zh-CN" });
    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i);
    fireEvent.change(textarea, { target: { value: "10.0.0.0" } });
    fireEvent.click(screen.getByRole("button", { name: "查询" }));

    expect(await screen.findByText("已跳过 2 行：该类型的查询已被站点管理员关闭。")).toBeInTheDocument();
  });
});

describe("LookupView streaming rows (#827)", () => {
  const mf = <T,>(value: T, confidence = 95) => ({
    value, confidence, algorithm: "cascade", sources: [],
  });
  const mk = (ip: string) => ({
    ip,
    country: mf("US"), city: mf("N/A", 0), asn: mf(64500, 90),
    as_name: mf("Example", 90), ip_range: mf(`${ip}/24`, 90),
    is_isp: false, classifications: {},
  });
  const fillTextareaAndQuery = async (ips: string[]) => {
    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i);
    fireEvent.change(textarea, { target: { value: ips.join("\n") } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));
  };

  it("renders rows as they arrive before done, placeholders for pending slots, export disabled (#827-①⑤)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    let resolveStream!: () => void;
    vi.mocked(queryIpsStream).mockImplementation(async (_ips, onProgress, onRow) => {
      // 第 2 条先回(乱序到达),共 3 条 row、done 未推
      onRow?.(1, mk("2.2.2.2"));
      onRow?.(0, mk("1.1.1.1"));
      onRow?.(2, mk("3.3.3.3"));
      onProgress({ done: 3, total: 5 });
      return new Promise((resolve) => {
        resolveStream = () => resolve({
          results: [mk("1.1.1.1"), mk("2.2.2.2"), mk("3.3.3.3"), mk("4.4.4.4"), mk("5.5.5.5")],
          csvDownloaded: false, invalidLines: 0, total: 5,
        });
      });
    });

    renderLookup();
    await fillTextareaAndQuery(["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"]);

    // done 前:3 条已回来的行已在屏上(ASN 单元格 64500 每行一个;
    // 不能等 IP 文本——占位行的首列标签也是 IP,先于行数据出现)
    await waitFor(() => expect(screen.getAllByText("64500")).toHaveLength(3));
    // 剩 2 个占位行(「查询中」;S-3 省略号与既有键统一为 ASCII 三点)
    expect(screen.getAllByText("Querying...")).toHaveLength(2);
    // ② 行按输入顺序原位:第 1 列顺序 = 输入顺序(2.2.2.2 先回也排第 2 位)
    const firstCells = screen.getAllByRole("row").slice(1).map(
      (r) => r.querySelector("td")?.textContent,
    );
    expect(firstCells).toEqual(["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"]);
    // ⑤ done 前 Export CSV 禁用(避免导出半截)
    expect(screen.getByRole("button", { name: /Export CSV/ })).toBeDisabled();

    resolveStream();
    // done 后:占位清空,导出可用
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Export CSV/ })).toBeEnabled(),
    );
    expect(screen.queryByText("Querying...")).not.toBeInTheDocument();
  });

  it("does not label placeholders from the input list when input contains CIDR (#827 fix P1-1)", async () => {
    // 后端 row 的 idx 是展开后的地址序号(1.2.3.0/28 按 16 个地址展开计数,
    // 8.8.8.8 是第 17 个),不是输入行号——含 "/" 时占位标签必须退到 #N,
    // 否则短暂上屏错误 IP(占位行 1 标着「8.8.8.8」,实际是 1.2.3.1)。
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    let resolveStream!: () => void;
    vi.mocked(queryIpsStream).mockImplementation(async (_ips, onProgress) => {
      onProgress?.({ done: 0, total: 17 });
      return new Promise((resolve) => {
        resolveStream = () => resolve({
          results: [], csvDownloaded: false, invalidLines: 0, total: 17,
        });
      });
    });

    renderLookup();
    await fillTextareaAndQuery(["1.2.3.0/28", "8.8.8.8"]);

    // 占位表已出(17 槽),但不得把输入行号当标签:无「8.8.8.8」,末槽「#17」
    await waitFor(() => expect(screen.getByText("#17")).toBeInTheDocument());
    expect(screen.queryByText("8.8.8.8")).not.toBeInTheDocument();

    resolveStream();
  });

  it("falls back to #N labels when lengths match but input contains CIDR (#827 fix P1-1)", async () => {
    // /32 展开仍是 1 个地址:行数与输入行数相等,但含 "/" 就降级——宁少标
    // (cidr/32 文本行号与地址序号重合是巧合,不是不变量)。
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    let resolveStream!: () => void;
    vi.mocked(queryIpsStream).mockImplementation(async (_ips, onProgress) => {
      onProgress?.({ done: 0, total: 2 });
      return new Promise((resolve) => {
        resolveStream = () => resolve({
          results: [], csvDownloaded: false, invalidLines: 0, total: 2,
        });
      });
    });

    renderLookup();
    await fillTextareaAndQuery(["1.2.3.4/32", "5.6.7.8"]);

    await waitFor(() => expect(screen.getByText("#2")).toBeInTheDocument());
    expect(screen.queryByText("5.6.7.8")).not.toBeInTheDocument();

    resolveStream();
  });

  it("keeps rows already received when the stream is truncated (#827-③⑥, fix P2-2 real streaming path)", async () => {
    // 修批 P2-2:mock 真走流式路径——row/progress 先到,再 resolve 截断
    // outcome;删掉全部流式逻辑这条必红(此前 mock 直接 resolve,没碰流)。
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockImplementation(async (_ips, onProgress, onRow) => {
      onRow?.(0, mk("1.1.1.1"));
      onRow?.(1, mk("2.2.2.2"));
      onProgress?.({ done: 2, total: 3 });
      return {
        results: [mk("1.1.1.1"), mk("2.2.2.2")],
        csvDownloaded: false, invalidLines: 0, total: 3,
        error: "stream ended before done", error_code: "stream_truncated",
      };
    });

    renderWithI18n(<LookupView />, { locale: "zh-CN" });
    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i);
    fireEvent.change(textarea, { target: { value: "1.1.1.1\n2.2.2.2\n3.3.3.3" } });
    fireEvent.click(screen.getByRole("button", { name: "查询" }));

    // done 后:已回来的 2 行留在页面上,占位行清空,截断横幅出
    await waitFor(() => expect(screen.getByText("1.1.1.1")).toBeInTheDocument());
    expect(screen.getByText("2.2.2.2")).toBeInTheDocument();
    expect(screen.queryByText("查询中...")).not.toBeInTheDocument();
    expect(await screen.findByText("响应流意外中断，结果可能不完整，请重试")).toBeInTheDocument();
  });

  it("csv mode (>50000) downloads without rendering a table (#827-④⑤, fix P1-2 real onProgress path)", async () => {
    // 修批 P1-2:csv 模式不发 row 但 progress 照发(api.ts readStream 不分
    // 模式)——TABLE_THRESHOLD 守卫必须不激活占位表;去掉守卫这条红。
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    let resolveDone!: () => void;
    vi.mocked(queryIpsStream).mockImplementation(async (_ips, onProgress) => {
      onProgress?.({ done: 0, total: 60000 });
      // 流挂起由测试控制:保证中途断言窗口真实存在(真实流里 done 距
      // progress 秒级;变异:去 TABLE_THRESHOLD 守卫 → 中途假表渲染,这里红)
      return new Promise((resolve) => {
        resolveDone = () => resolve({ results: [], csvDownloaded: true, invalidLines: 0, total: 60000 });
      });
    });

    renderLookup();
    await fillTextareaAndQuery(["10.0.0.0/20"]);

    // 流进行中:进度条在、占位表不许在
    await waitFor(() => expect(screen.getByText(/Looking up/)).toBeInTheDocument());
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(screen.queryByText("Querying...")).not.toBeInTheDocument();

    resolveDone();
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(screen.queryByText("Querying...")).not.toBeInTheDocument();
  });

  it("drops rows and outcome of a superseded query (sequence guard, #827 fix S-1)", async () => {
    // UI 层连发不可达(loading 禁用)——fireEvent 直发绕过 disabled,专测
    // 代次守卫:第一轮的 row 在第二轮开始后到达,第一轮的 outcome/收尾在
    // 第二轮完成后到达,都不得触碰第二轮的视图。
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    const streams: Array<{
      onProgress: NonNullable<Parameters<typeof queryIpsStream>[1]>;
      onRow: NonNullable<Parameters<typeof queryIpsStream>[2]>;
    }> = [];
    let resolveFirst!: () => void;
    let resolveSecond!: () => void;
    vi.mocked(queryIpsStream).mockImplementation(async (_ips, onProgress, onRow) => {
      streams.push({ onProgress: onProgress!, onRow: onRow! });
      return new Promise((resolve) => {
        if (streams.length === 1) {
          resolveFirst = () => resolve({ results: [], csvDownloaded: false, invalidLines: 0, total: 1 });
        } else {
          resolveSecond = () => resolve({ results: [mk("2.2.2.2")], csvDownloaded: false, invalidLines: 0, total: 1 });
        }
      });
    });

    renderLookup();
    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i);
    const form = textarea.closest("form")!;
    fireEvent.change(textarea, { target: { value: "1.1.1.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));
    // 第二轮:按钮已随 loading 改名/禁用(UI 层连发不可达),直接派发 submit
    fireEvent.submit(form);
    expect(queryIpsStream).toHaveBeenCalledTimes(2);

    // 第一轮的 row 在第二轮开始后才到达 → 不得写进表(留过 50ms 批量窗,
    // 若代次守卫失效,这行会在 flush 后真上屏)
    streams[0].onRow(0, mk("1.1.1.1"));
    await new Promise((r) => setTimeout(r, 60));
    expect(screen.queryByText("1.1.1.1")).not.toBeInTheDocument();

    // 第二轮完成上屏
    resolveSecond();
    await waitFor(() => expect(screen.getByText("2.2.2.2")).toBeInTheDocument());

    // 第一轮才收尾:outcome 与 finally 都不得清掉第二轮的结果
    resolveFirst();
    await waitFor(() => expect(screen.getByText("2.2.2.2")).toBeInTheDocument());
    expect(screen.queryByText("1.1.1.1")).not.toBeInTheDocument();
  });
});

describe("LookupView 空态(#845)", () => {
  it("0 行时空态给下一步：提示文案 + 粘贴示例钮，无导出 CSV 钮", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    renderLookup();
    await waitFor(() => expect(screen.getByPlaceholderText(/1\.1\.1\.1/i)).toBeInTheDocument());
    expect(screen.getByText("Enter IPs above, one per line, or switch to file upload")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Export CSV/ })).toBeNull();
  });

  it("粘贴示例：填 3 个公共 DNS IP 到 #ips 并聚焦（变异：删 onClick 此条红）", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    renderLookup();
    await waitFor(() => expect(screen.getByPlaceholderText(/1\.1\.1\.1/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: "Paste sample" }));
    const textarea = screen.getByPlaceholderText(/1\.1\.1\.1/i) as HTMLTextAreaElement;
    expect(textarea.value).toBe("8.8.8.8\n1.1.1.1\n9.9.9.9");
    expect(document.activeElement).toBe(textarea);
  });

  it("修批 P1-1 选法 (a)：文件 tab 下不渲染文本空态与「粘贴示例」钮（上传面板自带提示）", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    renderLookup();
    await waitFor(() => expect(screen.getByPlaceholderText(/1\.1\.1\.1/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("tab", { name: "File Upload" }));
    expect(await screen.findByLabelText("Choose File")).toBeInTheDocument();
    // 旧码下空态不看 tab 恒渲染：这条在修前会红（文案失实 + 钮点了没反应）
    expect(screen.queryByText("Enter IPs above, one per line, or switch to file upload")).toBeNull();
    expect(screen.queryByRole("button", { name: "Paste sample" })).toBeNull();
  });

  it("修批 P2-4：结果区头部 min-h-9，0 行时也在（导出钮出现/消失不再抖）", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    renderLookup();
    await waitFor(() => expect(screen.getByPlaceholderText(/1\.1\.1\.1/i)).toBeInTheDocument());
    const header = screen.getByText("Results").closest("div");
    expect(header).toHaveClass("min-h-9");
  });
});

// #678 F1b:相关键点击接线——键回填输入框(#ips 直写,#845 pasteSample 同法)
// 并以该键发起一次查询(现有查询流程,handleQuery 入口)。
describe("LookupView related-key wiring (#678 F1b)", () => {
  // 修批 P2-1:面板的模块级查询缓存跨用例泄漏,每个用例先清;
  // #1103 R4:关系段缓存同一口径。
  beforeEach(() => { resetLookupKeyCache(); resetRelatedCache(); });
  const obsRow: ObservableResult = {
    key: "evil.com", key_type: "domain", raw: "EVIL.com.",
    classifications: {}, error: null,
  };
  // #1103 R4:按钮数据改由关系段端点提供(domain 组形状);旧段已收并。
  const relatedMock = () =>
    vi.mocked(lookupRelated).mockResolvedValue({
      key: { type: "domain", value: "evil.com", raw: "EVIL.com." },
      groups: [{ kind: "subdomain-of", status: "ok", source_kind: "derived",
        total: 1, offset: 0, limit: 20, returned: 1,
        items: [{ direction: "out", relation: "subdomain-of", source: "psl",
          target: { type: "domain", value: "example.com" } }] }],
    });

  it("点击相关键:回填输入框并以该键再发起一次查询", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockImplementation(async (_ips, _onProgress, onRow) => {
      onRow?.(0, obsRow);
      return { results: [obsRow], csvDownloaded: false, invalidLines: 0, total: 1 };
    });
    relatedMock();
    vi.mocked(lookupKey).mockResolvedValue({
      key: { type: "domain", value: "evil.com", raw: "EVIL.com." },
      result: obsRow,
      related: [{ type: "domain", value: "example.com", relation: "subdomain-of", first_seen: null, last_seen: null, observations: null, trigger: null }],
      resolver: { configured: false, reachable: null, state: "off", checked_at: null, next_round_at: null, index: { state: "ready", window_days: 30, names: 0, entries: 0 }, last_round: null },
    });
    const { container } = renderLookup();
    await waitFor(() => expect((container.querySelector("textarea") as HTMLTextAreaElement).disabled).toBe(false));
    fireEvent.change(container.querySelector("textarea")!, { target: { value: "evil.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));
    fireEvent.click(await screen.findByText("evil.com"));   // 展开行 → 面板调 lookupKey
    fireEvent.click(await screen.findByRole("button", { name: /example\.com/ }));
    await waitFor(() => expect(queryIpsStream).toHaveBeenLastCalledWith(
      ["example.com"], expect.anything(), expect.anything(),
    ));
    expect(queryIpsStream).toHaveBeenCalledTimes(2);
    expect((container.querySelector("textarea") as HTMLTextAreaElement).value).toBe("example.com");
  });

  it("流式期间点相关键:等待期在旧表上翻的页不带进新结果(第一批上屏回第 1 页)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    const mf = <T,>(value: T, confidence = 95) => ({
      value, confidence, algorithm: "cascade" as const,
      sources: [{ source: "geo", value, reliability: 0.9, authoritative: true }],
    });
    const rows120: LookupResult[] = Array.from({ length: 120 }, (_, i) => ({
      ip: `10.0.0.${i + 1}`, country: mf("US"), city: mf("Anytown"), asn: mf(64500),
      as_name: mf("Example Net"), ip_range: mf(`10.0.0.${i + 1}/24`), is_isp: false, classifications: {},
    }));
    const firstIp = () => document.querySelector("tbody tr td")?.textContent;
    const fillTextareaAndQuery = (text: string) => {
      fireEvent.change(screen.getByPlaceholderText(/1\.1\.1\.1/i), { target: { value: text } });
      fireEvent.click(screen.getByRole("button", { name: "Query" }));
    };
    let calls = 0;
    let onRowB!: ((idx: number, r: RowResult) => void) | null;
    let onRowC!: ((idx: number, r: RowResult) => void) | null;
    vi.mocked(queryIpsStream).mockImplementation(async (_ips, _onProgress, onRow) => {
      calls++;
      if (calls === 1) {
        rows120.forEach((r, i) => onRow?.(i, r));
        return { results: rows120, csvDownloaded: false, invalidLines: 0, total: 120 } as StreamOutcome;
      }
      if (calls === 2) onRowB = onRow ?? null; else onRowC = onRow ?? null;
      return new Promise<StreamOutcome>(() => {});
    });
    relatedMock();
    renderLookup();
    // 第一次查询:120 行完成
    fillTextareaAndQuery(rows120.map((r) => r.ip).join("\n"));
    await waitFor(() => expect(firstIp()).toBe("10.0.0.1"));
    await waitFor(() => expect(screen.getByRole("button", { name: "Query" })).toBeEnabled());
    // 第二次查询流式中(上一轮结果 120 行仍在屏,页码已在第一批上屏时归零)
    fillTextareaAndQuery("10.8.8.1");
    for (let i = 0; i < 60; i++) onRowB?.(i, { ...rows120[i], ip: `10.8.8.${i + 1}` });
    // 流式期间展开一行,点它关系里的相关键 → 发起第三次查询
    fireEvent.click(await screen.findByText("10.8.8.1"));
    fireEvent.click(await screen.findByRole("button", { name: /example\.com/ }));
    // 第三次查询等待期:屏上回到上一轮的 120 行,在它上面翻到第 2 页
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(firstIp()).toBe("10.0.0.51");
    // 新结果第一批上屏:必须回第 1 页
    for (let i = 0; i < 60; i++) onRowC?.(i, { ...rows120[i], ip: `10.9.9.${i + 1}` });
    await waitFor(() => expect(firstIp()).toBe("10.9.9.1"));
    expect(queryIpsStream).toHaveBeenCalledTimes(3);
  });

  it("文件 tab 下点相关键:先切回文本 tab 再回填输入框(修批 P2-3)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    vi.mocked(queryIpsStream).mockImplementation(async (_ips, _onProgress, onRow) => {
      onRow?.(0, obsRow);
      return { results: [obsRow], csvDownloaded: false, invalidLines: 0, total: 1 };
    });
    relatedMock();
    vi.mocked(lookupKey).mockResolvedValue({
      key: { type: "domain", value: "evil.com", raw: "EVIL.com." },
      result: obsRow,
      related: [{ type: "domain", value: "example.com", relation: "subdomain-of", first_seen: null, last_seen: null, observations: null, trigger: null }],
      resolver: { configured: false, reachable: null, state: "off", checked_at: null, next_round_at: null, index: { state: "ready", window_days: 30, names: 0, entries: 0 }, last_round: null },
    });
    const { container } = renderLookup();
    await waitFor(() => expect((container.querySelector("textarea") as HTMLTextAreaElement).disabled).toBe(false));
    fireEvent.change(container.querySelector("textarea")!, { target: { value: "evil.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));
    fireEvent.click(await screen.findByText("evil.com"));   // 展开行 → 面板调 lookupKey
    expect(await screen.findByRole("button", { name: /example\.com/ })).toBeInTheDocument();
    // 切到文件 tab 后相关键仍在(结果表不随 tab 拆),点它
    fireEvent.click(screen.getByRole("tab", { name: "File Upload" }));
    expect(screen.getByRole("tab", { name: "File Upload" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByText("example.com")).not.toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /example\.com/ }));
    await waitFor(() => expect(queryIpsStream).toHaveBeenLastCalledWith(
      ["example.com"], expect.anything(), expect.anything(),
    ));
    // tab 回到文本、输入框被回填成新键(文本 tab 下 #ips 才在 DOM)
    expect(screen.getByRole("tab", { name: "Text Input" })).toHaveAttribute("aria-selected", "true");
    expect((container.querySelector("textarea") as HTMLTextAreaElement).value).toBe("example.com");
  });
});

describe("LookupView pagination reset across queries (#2195 P3, 评审 R1-1/R1-2)", () => {
  const mf = <T,>(value: T, confidence = 95) => ({
    value, confidence, algorithm: "cascade", sources: [],
  });
  const mk = (ip: string): RowResult & LookupResult => ({
    ip,
    country: mf("US"), city: mf("N/A", 0), asn: mf(64500, 90),
    as_name: mf("Example", 90), ip_range: mf(`${ip}/24`, 90),
    is_isp: false, classifications: {},
  });
  const firstIp = () => document.querySelector("tbody tr td")?.textContent;
  const fillTextareaAndQuery = (ips: string[]) => {
    fireEvent.change(screen.getByPlaceholderText(/1\.1\.1\.1/i), { target: { value: ips.join("\n") } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));
  };

  it("第二次查询起手旧表可翻页且保留页码,新结果第一批上屏回第 1 页;后续新数组页码保持", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    const rows120 = Array.from({ length: 120 }, (_, i) => mk(`10.0.0.${i + 1}`));
    let calls = 0;
    // 第二次查询:流保持未完成,由测试逐批驱动 row 事件(definite assignment
    // 断言:赋值发生在 mock 回调里,TS 控制流分析不到,会被窄化成 null)
    let secondOnRow!: ((idx: number, r: RowResult) => void) | null;
    vi.mocked(queryIpsStream).mockImplementation(async (_ips, _onProgress, onRow) => {
      calls++;
      if (calls === 1) {
        rows120.forEach((r, i) => onRow?.(i, r));
        return { results: rows120, csvDownloaded: false, invalidLines: 0, total: 120 } as StreamOutcome;
      }
      secondOnRow = onRow ?? null;
      return new Promise<StreamOutcome>(() => {});
    });

    renderLookup();
    fillTextareaAndQuery(rows120.map((r) => r.ip));
    // 页面只渲染当前页切片(50 行),首行到位即第一批已上屏
    await waitFor(() => expect(firstIp()).toBe("10.0.0.1"));

    // 第二次查询起手(lastQuerySeq 换代次、旧表仍在屏):在旧表上翻到第 2 页
    fillTextareaAndQuery(["10.9.9.1", "10.9.9.2", "10.9.9.3"]);
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(firstIp()).toBe("10.0.0.51");

    // 第一批新结果上屏(60 行,两个流式 flush 之外的一次上屏也回第 1 页)
    for (let i = 0; i < 60; i++) secondOnRow?.(i, mk(`10.9.9.${i + 1}`));
    await waitFor(() => expect(firstIp()).toBe("10.9.9.1"));

    // 流式期间用户翻到第 2 页,再上几行新数组:页码保持(不回第 1 页)
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(firstIp()).toBe("10.9.9.51");
    for (let i = 60; i < 65; i++) secondOnRow?.(i, mk(`10.9.9.${i + 1}`));
    await waitFor(() => expect(screen.getByText("10.9.9.65")).toBeInTheDocument());
    expect(firstIp()).toBe("10.9.9.51");
    expect(queryIpsStream).toHaveBeenCalledTimes(2);
  });

  it("已上屏过行的查询失败,屏上换回上一批结果时回第 1 页(N2-1 新行为,评审裁 (a))", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    const rows120 = Array.from({ length: 120 }, (_, i) => mk(`10.0.0.${i + 1}`));
    let calls = 0;
    let rejectB!: (e: unknown) => void;
    let onRowB!: ((idx: number, r: RowResult) => void) | null;
    vi.mocked(queryIpsStream).mockImplementation(async (_ips, _onProgress, onRow) => {
      calls++;
      if (calls === 1) {
        rows120.forEach((r, i) => onRow?.(i, r));
        return { results: rows120, csvDownloaded: false, invalidLines: 0, total: 120 } as StreamOutcome;
      }
      onRowB = onRow ?? null;
      return new Promise<StreamOutcome>((_resolve, reject) => { rejectB = reject; });
    });

    renderLookup();
    fillTextareaAndQuery(rows120.map((r) => r.ip));
    await waitFor(() => expect(firstIp()).toBe("10.0.0.1"));
    // 在 A 的结果上翻到第 2 页
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(firstIp()).toBe("10.0.0.51");

    // 第二次查询流式中上了屏(第 1 页),用户翻到第 2 页
    fillTextareaAndQuery(["10.9.9.1"]);
    for (let i = 0; i < 60; i++) onRowB?.(i, mk(`10.9.9.${i + 1}`));
    await waitFor(() => expect(firstIp()).toBe("10.9.9.1"));
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(firstIp()).toBe("10.9.9.51");

    // B 失败:屏上换回 A 的 120 行,页码回第 1 页(新行为;改前保留第 2 页)
    rejectB(new Error("boom"));
    await waitFor(() => expect(firstIp()).toBe("10.0.0.1"));
    expect(queryIpsStream).toHaveBeenCalledTimes(2);
  });

  it("还没上屏就失败的查询不清页:旧表页码保持(占位表也算上屏,这里连 progress 都不喂)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 100 } as DbStatus);
    const rows120 = Array.from({ length: 120 }, (_, i) => mk(`10.0.0.${i + 1}`));
    let calls = 0;
    let rejectB!: (e: unknown) => void;
    vi.mocked(queryIpsStream).mockImplementation(async (_ips, _onProgress, onRow) => {
      calls++;
      if (calls === 1) {
        rows120.forEach((r, i) => onRow?.(i, r));
        return { results: rows120, csvDownloaded: false, invalidLines: 0, total: 120 } as StreamOutcome;
      }
      return new Promise<StreamOutcome>((_resolve, reject) => { rejectB = reject; });
    });

    renderLookup();
    fillTextareaAndQuery(rows120.map((r) => r.ip));
    await waitFor(() => expect(firstIp()).toBe("10.0.0.1"));
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(firstIp()).toBe("10.0.0.51");

    // B 起手后一行都没上屏(不喂 row/progress)就失败:屏上仍是 A 的旧表,页码保持第 2 页
    fillTextareaAndQuery(["10.9.9.1"]);
    rejectB(new Error("boom"));
    await waitFor(() => expect(screen.getByRole("button", { name: "Query" })).toBeEnabled());
    expect(firstIp()).toBe("10.0.0.51");
    expect(queryIpsStream).toHaveBeenCalledTimes(2);
  });
});
