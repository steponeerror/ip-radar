import { readFileSync } from "node:fs";
import { fileURLToPath, URL as NodeUrl } from "node:url";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, fireEvent, waitFor } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ErrorBoundary, AppErrorFallback, RegionErrorFallback } from "../ErrorBoundary";
import { ResultTable } from "../ResultTable";
import LookupView from "../../LookupView";
import App from "../../App";
import { getDbStatus, lookupKey, queryIpsStream, type LookupResult, type DbStatus, type Progress, type RowResult, type StreamOutcome, type LookupKeyResponse, type ObservableResult } from "../../api";

// #1019 错误边界测试。四个 mock 都是「可控透传」:默认走真实现,个别用例
// 打开开关让目标件抛错(经 vi.hoisted 共享,工厂与用例同读一份状态)。
const mockState = vi.hoisted(() => ({
  resultTableThrows: false,
  ipDetailThrowsFor: null as string | null,
  observablePanelThrowsFor: null as string | null,
}));

vi.mock("../ResultTable", async () => {
  const real = await vi.importActual<typeof import("../ResultTable")>("../ResultTable");
  return {
    ...real,
    ResultTable: (props: Parameters<typeof real.ResultTable>[0]) => {
      if (mockState.resultTableThrows) throw new Error("result table boom");
      const Real = real.ResultTable;
      return <Real {...props} />;
    },
  };
});

vi.mock("../IpDetailPanel", async () => {
  const real = await vi.importActual<typeof import("../IpDetailPanel")>("../IpDetailPanel");
  return {
    ...real,
    IpDetailPanel: ({ r }: { r: LookupResult }) => {
      if (mockState.ipDetailThrowsFor === r.ip) throw new Error("panel boom");
      const Real = real.IpDetailPanel;
      return <Real r={r} />;
    },
  };
});

// 修批 P2-4:非 IP 行(域名/URL/哈希)的展开面板,可控透传同上。
vi.mock("../ObservableDetailPanel", async () => {
  const real = await vi.importActual<typeof import("../ObservableDetailPanel")>("../ObservableDetailPanel");
  return {
    ...real,
    ObservableDetailPanel: (props: Parameters<typeof real.ObservableDetailPanel>[0]) => {
      if (mockState.observablePanelThrowsFor === props.r.key) throw new Error("observable panel boom");
      const Real = real.ObservableDetailPanel;
      return <Real {...props} />;
    },
  };
});

// 应用级用例:App 一渲染就抛(边界在 I18nProvider 之内,与 main.tsx 同形)。
vi.mock("../../App", () => ({
  default: () => {
    throw new Error("app boom");
  },
}));

vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    getDbStatus: vi.fn(),
    queryIpsStream: vi.fn(),
    uploadFileStream: vi.fn(),
    lookupKey: vi.fn(),
  };
});

const mf = <T,>(value: T, confidence = 95) => ({
  value, confidence, algorithm: "cascade" as const,
  sources: [{ source: "geo", value, reliability: 0.9, authoritative: true }],
});

const rowA: LookupResult = {
  ip: "203.0.113.5", country: mf("US", 50), city: mf("Mountain View", 50), asn: mf(64500, 50),
  as_name: mf("Example", 50), ip_range: mf("203.0.113.0/24", 50),
  is_isp: false, classifications: {},
};

// 「heal 旗子打开前一直抛错」的子组件(React 在并发渲染出错时会同步重试
// 一遍——旗子在抛错那帧翻转会让重试蒙混过关、边界接不住,所以只从外部翻)。
let healAfterThrow = false;
function BoomThenHeal() {
  if (!healAfterThrow) {
    throw new Error("boom once");
  }
  return <div>recovered</div>;
}

beforeEach(() => {
  healAfterThrow = false;
  mockState.resultTableThrows = false;
  mockState.ipDetailThrowsFor = null;
  mockState.observablePanelThrowsFor = null;
  vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 0 } as DbStatus);
  // React 与 ErrorBoundary.componentDidCatch 都会往 console.error 刷错误,
  // 压掉;afterEach 里 restoreAllMocks 还原。
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ErrorBoundary basic behavior", () => {
  it("shows the fallback when a child throws, and recovers after reset()", () => {
    const { container } = renderWithI18n(
      <ErrorBoundary fallback={(error, reset) => <RegionErrorFallback error={error} reset={reset} />}>
        <BoomThenHeal />
      </ErrorBoundary>,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("Something went wrong displaying this section");
    expect(container).not.toHaveTextContent("recovered");

    // 子组件修好(旗子从外部翻)→ 点重试即恢复
    healAfterThrow = true;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(container).toHaveTextContent("recovered");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("auto-recovers when resetKey changes", () => {
    function AlwaysBoom(): never {
      throw new Error("boom until key changes");
    }
    let key = 0;
    let heal = false;
    const { rerender } = renderWithI18n(
      <ErrorBoundary
        resetKey={key}
        fallback={(error, reset) => <RegionErrorFallback error={error} reset={reset} />}
      >
        {heal ? <div>recovered</div> : <AlwaysBoom />}
      </ErrorBoundary>,
    );
    expect(screen.getByRole("alert")).toBeInTheDocument();

    // 修批 P2-6:子组件已恢复、同一把钥匙不复位——复位只认钥匙变化,
    // 不是「子内容还坏就再接一次」
    heal = true;
    rerender(
      <ErrorBoundary
        resetKey={key}
        fallback={(error, reset) => <RegionErrorFallback error={error} reset={reset} />}
      >
        {heal ? <div>recovered</div> : <AlwaysBoom />}
      </ErrorBoundary>,
    );
    expect(screen.getByRole("alert")).toBeInTheDocument();

    // 钥匙换了 → 错误清掉、子内容重新渲染
    key = 1;
    rerender(
      <ErrorBoundary
        resetKey={key}
        fallback={(error, reset) => <RegionErrorFallback error={error} reset={reset} />}
      >
        {heal ? <div>recovered</div> : <AlwaysBoom />}
      </ErrorBoundary>,
    );
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByText("recovered")).toBeInTheDocument();
  });

  it("child still broken: clicking Retry keeps the fallback and does not crash (修批 P2-6)", () => {
    function AlwaysBoom(): never {
      throw new Error("boom forever");
    }
    const { container } = renderWithI18n(
      <ErrorBoundary fallback={(error, reset) => <RegionErrorFallback error={error} reset={reset} />}>
        <AlwaysBoom />
      </ErrorBoundary>,
    );
    expect(screen.getByRole("alert")).toBeInTheDocument();
    // 子组件没修好直接点重试:兜底提示仍在、错误仍被边界接住(不外抛崩页)
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(container).not.toHaveTextContent("recovered");
  });

  it("renders nothing extra when no error occurs", () => {
    const { container } = renderWithI18n(
      <ErrorBoundary fallback={() => <div role="alert">fallback</div>}>
        <div data-testid="child">ok</div>
      </ErrorBoundary>,
    );
    expect(container.innerHTML).toBe('<div data-testid="child">ok</div>');
  });
});

describe("result region boundary (LookupView integration)", () => {
  const outcome: StreamOutcome = {
    results: [rowA], csvDownloaded: false, invalidLines: 0, error: null, error_code: null, total: 1,
  };

  beforeEach(() => {
    vi.mocked(queryIpsStream).mockImplementation(async (
      _ips: string[],
      onProgress: (p: Progress) => void,
      onRow?: (idx: number, result: RowResult) => void,
    ) => {
      onProgress({ done: 1, total: 1 });
      onRow?.(0, rowA);
      return outcome;
    });
  });

  it("table failure keeps the input usable and shows the hint; a new query resets the region", async () => {
    mockState.resultTableThrows = true;
    const { container } = renderWithI18n(<LookupView />);
    const textarea = await waitFor(() => {
      const el = container.querySelector("textarea") as HTMLTextAreaElement;
      expect(el).not.toBeNull();
      return el;
    });
    fireEvent.change(textarea, { target: { value: "203.0.113.5" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));

    // 表格抛错 → 结果区原位提示;输入框还在,可以再发起新查询
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("Something went wrong displaying this section");
    });
    expect(container.querySelector("textarea")).not.toBeNull();

    // 修好内容后发起新查询 → 查询代次变 → 边界自动复位,提示消失
    mockState.resultTableThrows = false;
    fireEvent.change(textarea, { target: { value: "203.0.113.5" } });
    fireEvent.click(screen.getByRole("button", { name: "Query" }));
    await waitFor(() => {
      expect(screen.queryByText("Something went wrong displaying this section")).toBeNull();
    });
    expect(screen.getByRole("columnheader", { name: "City" })).toBeInTheDocument();
  });
});

describe("row-level boundary (ResultTable integration)", () => {
  const rowB: LookupResult = { ...rowA, ip: "198.51.100.7" };

  it("one row's panel failing shows the hint only in that row's expanded cell", async () => {
    mockState.ipDetailThrowsFor = "203.0.113.5";
    renderWithI18n(<ResultTable results={[rowA, rowB]} />);
    fireEvent.click(screen.getByText("203.0.113.5").closest("tr")!);
    fireEvent.click(screen.getByText("198.51.100.7").closest("tr")!);

    // 坏行:展开格里出现提示;好行:面板照常渲染(「Threat details」标题在场)
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Something went wrong displaying this section",
    );
    expect(screen.getByText("Threat details")).toBeInTheDocument();
    // 提示只出现一处(坏行的展开格)
    expect(screen.getAllByRole("alert")).toHaveLength(1);
  });

  // 修批 P2-4:域名 · URL 视图两行都展开,其中一行面板抛错——坏行出兜底条、
  // 好行照常展开。数据形状照同目录 ResultTable.test.tsx 的域名/URL 夹具。
  const obsDomain: ObservableResult = {
    key: "evil.com", key_type: "domain", raw: "EVIL.com.", classifications: {}, error: null,
  };
  const obsUrl: ObservableResult = {
    key: "http://cdn.example.net/a.js", key_type: "url", raw: "HTTP://Cdn.Example.NET/a.js",
    classifications: {}, error: null,
  };

  it("domain view: one row's ObservableDetailPanel failing keeps the other row's panel working", async () => {
    // 好行的真面板展开时会发单键查询(api mock 里的 lookupKey),给个可解析的回包
    vi.mocked(lookupKey).mockResolvedValue({
      key: { type: "domain", value: "evil.com", raw: "EVIL.com." },
      result: { key: "evil.com", key_type: "domain", raw: "EVIL.com.", classifications: {}, attributes: {}, threat: {}, error: null },
      related: [],
      resolver: { configured: false, reachable: null },
    } as unknown as LookupKeyResponse);
    mockState.observablePanelThrowsFor = "evil.com";
    renderWithI18n(<ResultTable results={[obsDomain, obsUrl]} />);
    // 只有域名 · URL 一种内容 → 不出视图标签,直接就是该视图(kinds<2 无标签)
    fireEvent.click(screen.getByText("evil.com"));
    fireEvent.click(screen.getByText("http://cdn.example.net/a.js"));

    // 坏行:展开格里出现兜底条;好行:面板照常(「Intel evidence」段标题在场)
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Something went wrong displaying this section",
    );
    expect(screen.getByText("Intel evidence")).toBeInTheDocument();
    // 提示只出现一处(坏行的展开格)
    expect(screen.getAllByRole("alert")).toHaveLength(1);
  });
});

describe("app-level fallback (AppErrorFallback)", () => {
  it("App throwing shows the full-page card; reload button calls window.location.reload once", async () => {
    const reload = vi.fn();
    const original = window.location;
    vi.stubGlobal("location", { ...original, reload } as unknown as Location);
    try {
      renderWithI18n(
        <ErrorBoundary fallback={(error) => <AppErrorFallback error={error} />}>
          <App />
        </ErrorBoundary>,
      );
      expect(await screen.findByText("Something went wrong displaying this page")).toBeInTheDocument();

      // 详情默认收起 → 展开可见 → 再收起
      expect(screen.queryByText("app boom")).toBeNull();
      fireEvent.click(screen.getByRole("button", { name: "View details" }));
      expect(screen.getByText(/app boom/)).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Hide details" }));
      expect(screen.queryByText(/app boom/)).toBeNull();

      fireEvent.click(screen.getByRole("button", { name: "Reload page" }));
      expect(reload).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  // 修批 P2-5:直接读 main.tsx 源码钉住包裹——上面的用例自搭边界,就算有人
  // 把 main.tsx 里 <ErrorBoundary> 包 <App /> 的包裹删了也照绿,这条防那个缺口。
  it("main.tsx source still wraps <App /> in <ErrorBoundary>", () => {
    const src = readFileSync(fileURLToPath(new NodeUrl("../../main.tsx", import.meta.url)), "utf8");
    expect(src).toContain("<ErrorBoundary");
    expect(src).toContain("<App />");
    expect(src.indexOf("<ErrorBoundary")).toBeLessThan(src.indexOf("<App />"));
  });
});
