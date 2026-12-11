import { describe, it, expect, vi, afterEach } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ReverseLookupSection } from "../ReverseLookupSection";
import { setReverseCooldown } from "../reverseLookup";
import type { ReverseLookupResponse } from "../../api";

// #1033 K3:反查段的组件钉子。fetch 桩照 ResultTable.test.tsx 的 routeFetch
// 做法(URL 前缀分流);冷却(reverseLookup.ts)是模块级共享状态,429 用例
// 放在本文件最后,免得污染前面用例。

const base: ReverseLookupResponse = {
  mode: "registrable_domain",
  group: { name: "example.com" },
  status: "ok",
  total: 2,
  offset: 0,
  limit: 50,
  returned: 2,
  items: [
    { key_type: "domain", key: "a.example.com", source: "threatfox", last_seen: "2026-12-01" },
    { key_type: "url", key: "http://b.example.net/x.js", source: "urlhaus", last_seen: "" },
  ],
  sources: [
    { source: "threatfox", indexed: true, count: 2 },
    { source: "urlhaus", indexed: true, count: 1 },
  ],
};

const body = (over: Partial<ReverseLookupResponse>): ReverseLookupResponse => ({ ...base, ...over });

type FetchLike = (input: string) => Promise<{ ok: boolean; status?: number; json: () => Promise<unknown> }>;

// 桩统一走这里:mock.calls 的元组类型才带 input 参数(tsc 严格模式下
// calls[0][0] 才可索引)。收尾 vi.unstubAllGlobals()(afterEach)。
const stubFetch = (impl: FetchLike) => {
  const fetchMock = vi.fn((input: RequestInfo | URL) => impl(String(input)));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
};

const ok200 = (page: Partial<ReverseLookupResponse>): FetchLike =>
  () => Promise.resolve({ ok: true, json: async () => body(page) });

// 按 offset 出不同页的分页桩(数字自洽:returned = items 条数;第一页排除
// 自己后比 total 少,下一页 offset = 0 + limit = 50,修批偏离-15)
const paged = () => stubFetch((url: string) => {
  const offset = Number(new URL(url, "http://x").searchParams.get("offset") ?? "0");
  const page: ReverseLookupResponse = offset === 0
    ? body({ offset: 0, limit: 50, returned: 2, total: 53,
             items: [
               { key_type: "domain", key: "first.example.com", source: "threatfox", last_seen: "" },
               { key_type: "domain", key: "second.example.com", source: "urlhaus", last_seen: "" },
             ] })
    : body({ offset: 50, limit: 50, returned: 1, total: 53,
             items: [{ key_type: "hash", key: "sha256:abc", source: "threatfox", last_seen: "" }] });
  return Promise.resolve({ ok: true, json: async () => page });
});

afterEach(() => {
  vi.unstubAllGlobals();
  setReverseCooldown(0); // 429 用例写的模块级冷却清掉,不污染别的文件顺序
});

const renderFamily = (onPick?: (key: string) => void) =>
  renderWithI18n(
    <ReverseLookupSection mode="family" entry="Akira" exclude="ransom.example.com"
      sectionClass="sc" onRelatedKeyQuery={onPick} />,
  );

const renderDomain = (onPick?: (key: string) => void) =>
  renderWithI18n(
    <ReverseLookupSection mode="domain" entry="blog.example.com" exclude="blog.example.com"
      sectionClass="sc" onRelatedKeyQuery={onPick} />,
  );

const clickShow = async () => {
  fireEvent.click(await screen.findByRole("button", { name: "Show" }));
};

describe("ReverseLookupSection", () => {
  it("ok:按来源分组、每条有类型标记和查询对象、点一条调用 onRelatedKeyQuery(参数 = 标准写法)", async () => {
    const onPick = vi.fn();
    const fetchMock = stubFetch(ok200({}));
    renderFamily(onPick);
    // 家族模式挂载即取:GET /api/lookup/by-family?name=<原串>&exclude=<r.key>
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(String(fetchMock.mock.calls[0][0])).toBe(
      "/api/lookup/by-family?name=Akira&offset=0&exclude=ransom.example.com",
    );
    expect(await screen.findByText("Other keys carrying the family name Akira")).toBeInTheDocument();
    expect(screen.getByText(/^threatfox/)).toBeInTheDocument();          // 组标题
    expect(screen.getByText(/2 in total/)).toBeInTheDocument();         // 组计数(取 sources[].count)
    expect(screen.getByText("Domain")).toBeInTheDocument();             // 类型标记
    expect(screen.getByTitle("a.example.com")).toBeInTheDocument();     // 查询对象全文在 title
    expect(screen.getByText(/Last seen 2026-12-01/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /a\.example\.com/ }));
    expect(onPick).toHaveBeenCalledWith("a.example.com");
  });

  it("blocked:出说明、不出列表,数字用 total", async () => {
    stubFetch(ok200({ status: "blocked", total: 5319, items: [], returned: 0 }));
    renderDomain();
    await clickShow();
    expect(await screen.findByText(/has 5319 reported keys/)).toBeInTheDocument();
    expect(screen.queryByText("Showing 0 of 5319")).not.toBeInTheDocument();
    expect(screen.queryByRole("list")).not.toBeInTheDocument();
  });

  it("not_built:出「更新一次之后才有」那句", async () => {
    stubFetch(ok200({ status: "not_built", total: 0, items: [], returned: 0 }));
    renderDomain();
    await clickShow();
    expect(await screen.findByText(/click Update for the sources/)).toBeInTheDocument();
  });

  it("partial:列表照出 + 源没建的那句(带源名)", async () => {
    stubFetch(ok200({
      status: "partial",
      sources: [{ source: "threatfox", indexed: true, count: 2 }, { source: "otx", indexed: false, reason: "not_built" }],
    }));
    renderFamily();
    expect(await screen.findByText(/The list may be incomplete/)).toBeInTheDocument();
    expect(screen.getByText(/otx/)).toBeInTheDocument();
    expect(screen.getByText("a.example.com")).toBeInTheDocument();      // 列表照常出
    expect(screen.queryByText(/failed the read-time check/)).not.toBeInTheDocument();
  });

  it("index_matches_current=false:出公共后缀列表那句,不出「被丢掉」那句", async () => {
    stubFetch(ok200({
      status: "partial",
      psl_version: { current: "20261201", index_matches_current: false },
    }));
    renderDomain();
    await clickShow();
    expect(await screen.findByText(/public suffix list/)).toBeInTheDocument();
    expect(screen.queryByText(/failed the read-time check/)).not.toBeInTheDocument();
  });

  it("partial 且一条没回:不出 selfOnly 那句(它会说假话),只出「不全」的说明", async () => {
    stubFetch(ok200({ status: "partial", total: 1, items: [], returned: 0 }));
    renderDomain();
    await clickShow();
    expect(await screen.findByText(/failed the read-time check/)).toBeInTheDocument();
    expect(screen.queryByText(/Apart from this key itself/)).not.toBeInTheDocument();
  });

  it("no_domain:标题用不带名字的那句(后端把查询对象自己放进 group.name)", async () => {
    stubFetch(ok200({
      status: "no_domain", group: { name: "http://1.2.3.4/x" }, total: 0, items: [], returned: 0,
      sources: [], psl_version: { current: "20261201" },
    }));
    renderDomain();
    await clickShow();
    expect(await screen.findByText("Other reported keys under the same registrable domain")).toBeInTheDocument();
    expect(screen.queryByText(/under http:\/\/1\.2\.3\.4\/x/)).not.toBeInTheDocument();
    expect(screen.getByText(/no registrable domain/)).toBeInTheDocument();
  });

  it("分页:下一页 offset = 0 + limit(不是 + returned);「还有 N 条」= total − offset − limit;新条目追加", async () => {
    const fetchMock = paged();
    renderDomain();
    await clickShow();
    expect(await screen.findByText("Showing 2 of 53")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Load the next page (3 more)" }));
    expect(await screen.findByText("sha256:abc")).toBeInTheDocument();  // 新条目追加在后面
    expect(await screen.findByText("Showing 3 of 53")).toBeInTheDocument();
    // 下一页请求的 offset = 0 + 50(不是 returned 2)
    expect(String(fetchMock.mock.calls[1][0])).toContain("offset=50");
    // remaining 归 0 后按钮收起
    expect(screen.queryByRole("button", { name: /Load the next page/ })).not.toBeInTheDocument();
  });

  it("翻页 429:第一页条目还在屏上,冷却句出现在列表下面,「再取一页」还在", async () => {
    stubFetch((url: string) => {
      const offset = Number(new URL(url, "http://x").searchParams.get("offset") ?? "0");
      if (offset === 0) {
        return Promise.resolve({ ok: true, json: async () => body({
          offset: 0, limit: 50, returned: 2, total: 53,
          items: [
            { key_type: "domain", key: "first.example.com", source: "threatfox", last_seen: "" },
            { key_type: "domain", key: "second.example.com", source: "urlhaus", last_seen: "" },
          ],
        }) });
      }
      return Promise.resolve({
        ok: false, status: 429,
        json: async () => ({ error: { code: "rate_limited", message: "slow", retry_after: 30 } }),
      });
    });
    renderDomain();
    await clickShow();
    expect(await screen.findByText("first.example.com")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Load the next page/ }));
    expect(await screen.findByText(/Try again in 30 seconds/)).toBeInTheDocument();
    // 列表不消失:第一页的条目和计数句都还在
    expect(screen.getByText("first.example.com")).toBeInTheDocument();
    expect(screen.getByText("Showing 2 of 53")).toBeInTheDocument();
    // 「再取一页」不被拿掉(键盘焦点不丢)
    expect(screen.getByRole("button", { name: /Load the next page/ })).toBeInTheDocument();
  });

  it("翻页 500 后点重试:重发的 offset 是 50(不是 0),成功后新条目追加", async () => {
    let page2Calls = 0;
    const fetchMock = stubFetch((url: string) => {
      const offset = Number(new URL(url, "http://x").searchParams.get("offset") ?? "0");
      if (offset === 0) {
        return Promise.resolve({ ok: true, json: async () => body({
          offset: 0, limit: 50, returned: 1, total: 53,
          items: [{ key_type: "domain", key: "first.example.com", source: "threatfox", last_seen: "" }],
        }) });
      }
      page2Calls += 1;
      if (page2Calls === 1) {
        return Promise.resolve({ ok: false, status: 500, json: async () => ({ error: { code: "internal", message: "boom" } }) });
      }
      return Promise.resolve({ ok: true, json: async () => body({
        offset: 50, limit: 50, returned: 1, total: 53,
        items: [{ key_type: "hash", key: "sha256:abc", source: "threatfox", last_seen: "" }],
      }) });
    });
    renderDomain();
    await clickShow();
    expect(await screen.findByText("first.example.com")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Load the next page/ }));
    expect(await screen.findByText(/could not be loaded/)).toBeInTheDocument();
    expect(screen.getByText("first.example.com")).toBeInTheDocument();  // 第一页不消失
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(String(fetchMock.mock.calls[2][0])).toContain("offset=50"));
    expect(await screen.findByText("sha256:abc")).toBeInTheDocument();
    expect(screen.getByText("Showing 2 of 53")).toBeInTheDocument();
  });

  it("首屏 500 后点重试:第二次成功,列表出现(重发 offset 还是 0)", async () => {
    const fetchMock = stubFetch(() => {
      if (fetchMock.mock.calls.length <= 1) {
        return Promise.resolve({ ok: false, status: 500, json: async () => ({ error: { code: "internal", message: "boom" } }) });
      }
      return Promise.resolve({ ok: true, json: async () => body({}) });
    });
    renderDomain();
    await clickShow();
    expect(await screen.findByText(/could not be loaded/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("a.example.com")).toBeInTheDocument();
    expect(String(fetchMock.mock.calls[1][0])).toContain("offset=0");
  });

  it("两页有重复条目:只列一条、计数不重复(按来源 + 查询对象去重)", async () => {
    stubFetch((url: string) => {
      const offset = Number(new URL(url, "http://x").searchParams.get("offset") ?? "0");
      const dup = { key_type: "domain" as const, key: "first.example.com", source: "threatfox", last_seen: "" };
      const page: ReverseLookupResponse = offset === 0
        ? body({ offset: 0, limit: 50, returned: 2, total: 53, items: [dup,
            { key_type: "domain", key: "x.example.com", source: "urlhaus", last_seen: "" }] })
        : body({ offset: 50, limit: 50, returned: 2, total: 53, items: [dup,
            { key_type: "hash", key: "sha256:abc", source: "threatfox", last_seen: "" }] });
      return Promise.resolve({ ok: true, json: async () => page });
    });
    renderDomain();
    await clickShow();
    expect(await screen.findByText("first.example.com")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Load the next page/ }));
    expect(await screen.findByText("sha256:abc")).toBeInTheDocument();
    // 重复的那条只列一遍、计数不把第二遍算进去
    expect(screen.getAllByText("first.example.com")).toHaveLength(1);
    expect(screen.getByText("Showing 3 of 53")).toBeInTheDocument();
  });

  it("第二页 total 变了:段尾出「列表可能不全」那句", async () => {
    stubFetch((url: string) => {
      const offset = Number(new URL(url, "http://x").searchParams.get("offset") ?? "0");
      const page: ReverseLookupResponse = offset === 0
        ? body({ offset: 0, limit: 50, returned: 2, total: 53, items: [
            { key_type: "domain", key: "first.example.com", source: "threatfox", last_seen: "" }] })
        : body({ offset: 50, limit: 50, returned: 2, total: 54, items: [
            { key_type: "hash", key: "sha256:abc", source: "threatfox", last_seen: "" }] });
      return Promise.resolve({ ok: true, json: async () => page });
    });
    renderDomain();
    await clickShow();
    expect(await screen.findByText("first.example.com")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Load the next page/ }));
    expect(await screen.findByText(/A source was updated between pages/)).toBeInTheDocument();
  });

  it("第二页才 partial:「不全」的说明照出,没建的源名从各页合并着取", async () => {
    stubFetch((url: string) => {
      const offset = Number(new URL(url, "http://x").searchParams.get("offset") ?? "0");
      const page: ReverseLookupResponse = offset === 0
        ? body({ offset: 0, limit: 50, returned: 2, total: 53, items: [
            { key_type: "domain", key: "first.example.com", source: "threatfox", last_seen: "" }] })
        : body({ offset: 50, limit: 50, returned: 1, total: 53, status: "partial", items: [
            { key_type: "hash", key: "sha256:abc", source: "threatfox", last_seen: "" }],
          sources: [{ source: "otx", indexed: false, reason: "not_built" }] });
      return Promise.resolve({ ok: true, json: async () => page });
    });
    renderDomain();
    await clickShow();
    expect(await screen.findByText("first.example.com")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Load the next page/ }));
    expect(await screen.findByText(/The list may be incomplete/)).toBeInTheDocument();
    expect(screen.getByText(/otx/)).toBeInTheDocument();
  });

  it("没有 handler 时条目是纯文本(没有动作的按钮不该可聚焦)", async () => {
    stubFetch(ok200({}));
    renderFamily();
    expect(await screen.findByTitle("a.example.com")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /a\.example\.com/ })).not.toBeInTheDocument();
  });

  it("excluded / no_domain / total=0 / selfOnly 各出对应文案", async () => {
    const cases: [Partial<ReverseLookupResponse>, RegExp][] = [
      [{ status: "excluded" }, /is not looked up as a family name/],
      [{ status: "no_domain", group: { name: "sha256:abc" }, items: [], returned: 0, total: 1 }, /no registrable domain/],
      [{ status: "ok", total: 0, items: [], returned: 0 }, /No other keys were found/],
      [{ status: "ok", total: 1, items: [], returned: 0 }, /Apart from this key itself/],
    ];
    for (const [over, pattern] of cases) {
      stubFetch(ok200(over));
      const { unmount } = renderDomain();
      await clickShow();
      expect(await screen.findByText(pattern)).toBeInTheDocument();
      unmount();
      vi.unstubAllGlobals();
    }
  });

  it("请求在途时再点不发第二次(读取中按钮禁用 + 在途守卫)", async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => { release = r; });
    const fetchMock = stubFetch(() => gate.then(() => ({ ok: true, json: async () => body({}) })));
    renderDomain();
    const show = await screen.findByRole("button", { name: "Show" });
    fireEvent.click(show);
    expect(await screen.findByText("Loading...")).toBeInTheDocument();
    // 在途再点:不靠任何接在禁用按钮上的死代码,只靠「在途不发第二发」本身
    fireEvent.click(screen.getByRole("button", { name: "Show" }));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    release();
    expect(await screen.findByText("a.example.com")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("429:带 retry_after 出秒数、写冷却;之后另一个段不发请求、直接出提示(本文件最后,防冷却残留)", async () => {
    const fetchMock = stubFetch(() => Promise.resolve({
      ok: false,
      status: 429,
      json: async () => ({ error: { code: "rate_limited", message: "slow", retry_after: 30 } }),
    }));
    renderFamily();
    expect(await screen.findByText(/Try again in 30 seconds/)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // 另一个段:发请求前先看冷却,不发、直接出同一句
    renderDomain();
    fireEvent.click(screen.getByRole("button", { name: "Show" }));
    await waitFor(() => expect(screen.getAllByText(/Try again in \d+ seconds/).length).toBe(2));
    expect(fetchMock).toHaveBeenCalledTimes(1);   // 冷却期内没有第二发
  });
});
