import { describe, it, expect, vi, afterEach } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ErrorBoundary } from "../ErrorBoundary";
import { RelationsSection } from "../RelationsSection";
import { getReverseCooldown, setReverseCooldown } from "../reverseLookup";
import { resetRelatedCache } from "../relatedCache";
import type { RelatedGroup, RelatedLookupResponse, RelatedItem } from "../../api";

// #1055 R3:关系段的组件钉子。fetch 桩照 ReverseLookupSection.test.tsx 的
// 做法(URL 前缀分流);冷却(reverseLookup.ts)与关系缓存(relatedCache.ts)
// 都是模块级共享状态,afterEach 统一复位,防跨用例污染。

const g = (over: Partial<RelatedGroup>): RelatedGroup => ({
  kind: "urls-at", status: "ok", source_kind: "revindex",
  offset: 0, limit: 20, returned: 0, items: [], ...over,
});

const item = (over: Partial<RelatedItem> & { target: RelatedItem["target"] }): RelatedItem => ({
  direction: "in", relation: "hosted-on", source: "urlhaus", ...over,
});

const resp = (groups: RelatedGroup[]): RelatedLookupResponse => ({
  key: { type: "ipv4", value: "1.2.3.4", raw: "1.2.3.4" },
  groups,
});

type FetchLike = (input: string) => Promise<{ ok: boolean; status?: number; json: () => Promise<unknown> }>;

// 桩统一走这里(收尾 vi.unstubAllGlobals() 在 afterEach)。
const stubFetch = (impl: FetchLike) => {
  const fetchMock = vi.fn((input: RequestInfo | URL) => impl(String(input)));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
};

const okJson = (r: unknown): FetchLike => () =>
  Promise.resolve({ ok: true, json: async () => r });

const serverError: FetchLike = () => Promise.resolve({
  ok: false, status: 500, json: async () => ({ error: { code: "internal", message: "boom" } }),
});

const renderSection = (
  onPick?: (key: string) => void,
  opts: { locale?: "en" | "zh-CN"; queryKey?: string } = {},
) =>
  renderWithI18n(
    <RelationsSection
      queryKey={opts.queryKey ?? "1.2.3.4"}
      kind="ip"
      onRelatedKeyQuery={onPick}
    />,
    { locale: opts.locale },
  );

afterEach(() => {
  vi.unstubAllGlobals();
  setReverseCooldown(0);   // 429 用例写的模块级冷却清掉
  resetRelatedCache();     // 关系缓存跨用例泄漏清掉
});

describe("RelationsSection", () => {
  it("ok:组标题按回应顺序出(带总数);条目有方向、动词、类型标记、截断值(title 全文)、来源、末见;点击回调;坏组状态各出各句", async () => {
    const onPick = vi.fn();
    const long = "http://185.220.101.1/a-very-long-path-that-exceeds-forty-characters-indeed.js";
    const fetchMock = stubFetch(okJson(resp([
      g({ kind: "resolved-by", status: "off" }),
      g({ kind: "urls-at", total: 25, returned: 2, items: [
        item({ target: { type: "url", value: long }, last_seen: "2026-12-10" }),
        item({ relation: "resolves-to", direction: "out", target: { type: "ipv4", value: "9.9.9.9" },
          source: "ip-radar:resolver", first_seen: "2026-12-01", last_seen: "2026-12-11",
          current: true, observations: 3 }),
      ] }),
      g({ kind: "family", total: 0 }),
    ])));
    renderSection(onPick);
    expect(await screen.findByText("URLs hosted on it · 25")).toBeInTheDocument();
    // 组序 = 回应序:resolved-by(off)在前、family 垫底
    const urls = screen.getByText("URLs hosted on it · 25");
    const fam = screen.getByText("Objects in the same family · 0");
    expect(urls.compareDocumentPosition(fam) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByText("Domains resolving to it")).toBeInTheDocument();
    expect(screen.getByText("Resolver not configured")).toBeInTheDocument();
    expect(screen.getByText(
      "Data exists for this relation, but nothing points here — that does not mean none exists.",
    )).toBeInTheDocument();
    // 条目:类型标记、截断值、全文 title、来源、末见
    expect(screen.getByText("URL")).toBeInTheDocument();
    expect(screen.getByTitle(long)).toBeInTheDocument();
    expect(screen.getByText(long.slice(0, 40) + "…")).toBeInTheDocument();
    expect(screen.getByText(/urlhaus/)).toBeInTheDocument();
    expect(screen.getByText(/Last seen 2026-12-10/)).toBeInTheDocument();
    expect(screen.getByText("IPv4")).toBeInTheDocument();
    expect(screen.getByText(/First seen 2026-12-01 → Last seen 2026-12-11/)).toBeInTheDocument();
    expect(screen.getByText(/Current/)).toBeInTheDocument();
    expect(screen.getByText(/seen 3 times/)).toBeInTheDocument();
    // 方向箭头与 title(dirOut/dirIn,评审 R3 P2-4 细缝):in → ←、out → →
    expect(screen.getByTitle("points to it").textContent).toContain("←");
    expect(screen.getByTitle("points out from it").textContent).toContain("→");
    // 点一条把目标值交回回调
    fireEvent.click(screen.getByRole("button", { name: /9\.9\.9\.9/ }));
    expect(onPick).toHaveBeenCalledWith("9.9.9.9");
    expect(fetchMock).toHaveBeenCalledTimes(1); // 概览一次拿全部组
  });

  it("无 handler:条目是纯文本(没有动作的按钮不该可聚焦)", async () => {
    stubFetch(okJson(resp([
      g({ total: 1, returned: 1, items: [item({ target: { type: "url", value: "http://x/a.js" } })] }),
    ])));
    renderSection();
    expect(await screen.findByTitle("http://x/a.js")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /http:\/\/x\/a\.js/ })).not.toBeInTheDocument();
  });

  it("九种单组状态各出对应文案(优先级命中即止;blocked 带总数;partial 条目照列 + 组尾提示)", async () => {
    const longItem = item({ target: { type: "url", value: "http://x/p.js" } });
    const cases: [Partial<RelatedGroup>, RegExp][] = [
      [{ status: "off" }, /Resolver not configured/],
      [{ status: "invalid" }, /not ready yet/],
      [{ status: "loading" }, /not ready yet/],
      [{ status: "pending" }, /not ready yet/],
      [{ status: "not_built" }, /not ready yet/],
      [{ status: "not_applicable" }, /No data source currently provides/],
      [{ status: "ok", total: 0, returned: 0 }, /nothing points here/],
      [{ status: "blocked", total: 5001, returned: 0 }, /over 5,000 objects[\s\S]*5001 in total/],
      [{ status: "ok", total: 1, returned: 0 }, /contains only this object itself/],
    ];
    for (const [over, pattern] of cases) {
      stubFetch(okJson(resp([g(over)])));
      const { unmount } = renderSection();
      expect(await screen.findByText(pattern)).toBeInTheDocument();
      unmount();
      vi.unstubAllGlobals();
      resetRelatedCache();
    }
    // partial 且有条目:列表照出 + 组尾「不全」提示
    stubFetch(okJson(resp([g({ status: "partial", total: 3, returned: 1, items: [longItem] })])));
    const a = renderSection();
    expect(await a.findByText("http://x/p.js")).toBeInTheDocument();
    expect(a.getByText(/The list may be incomplete/)).toBeInTheDocument();
    a.unmount();
    vi.unstubAllGlobals();
    resetRelatedCache();
    // partial 且 0 条:空态与「不全」提示同时出
    stubFetch(okJson(resp([g({ kind: "family", status: "partial", total: 0, returned: 0 })])));
    const b = renderSection();
    expect(await b.findByText(/nothing points here/)).toBeInTheDocument();
    expect(b.getByText(/The list may be incomplete/)).toBeInTheDocument();
  });

  it("ok 且 total=0:中英两语都不出现误导词(没有数据来源/还没准备好/干净/安全)", async () => {
    for (const locale of ["en", "zh-CN"] as const) {
      stubFetch(okJson(resp([g({ kind: "family", total: 0, returned: 0 })])));
      const { unmount } = renderSection(undefined, { locale, queryKey: locale === "en" ? "1.2.3.4" : "2.2.2.2" });
      expect(await screen.findByText(/nothing points here|没有一条指向它/)).toBeInTheDocument();
      const text = document.body.textContent ?? "";
      expect(text).not.toMatch(/No data source|not ready|clean|safe/i);
      expect(text).not.toMatch(/没有数据来源|还没准备好|干净|安全/);
      unmount();
      vi.unstubAllGlobals();
      resetRelatedCache();
    }
  });

  it("段底固定声明在屏;resolved-by 有条目时出共享地址提示,无条目时不出", async () => {
    stubFetch(okJson(resp([
      g({ kind: "resolved-by", total: 1, returned: 1, items: [
        item({ relation: "resolves-to", target: { type: "domain", value: "a.example.com" }, source: "threatfox" }),
      ] }),
    ])));
    const u = renderSection();
    expect(await screen.findByText("a.example.com")).toBeInTheDocument();
    expect(screen.getByText(/Relations only state observed facts/)).toBeInTheDocument();
    expect(screen.getByText(/Shared addresses/)).toBeInTheDocument();
    u.unmount();
    vi.unstubAllGlobals();
    resetRelatedCache();
    // 无条目:不出共享地址提示(换 queryKey 避开成功缓存)
    stubFetch(okJson(resp([g({ kind: "resolved-by", status: "ok", total: 0, returned: 0 })])));
    const v = renderSection(undefined, { queryKey: "2.2.2.2" });
    expect(await v.findByText(/nothing points here/)).toBeInTheDocument();
    expect(v.queryByText(/Shared addresses/)).not.toBeInTheDocument();
  });

  it("来源别名映射:resolver/psl/url 渲染成固定文案,urlhaus 原样展示", async () => {
    stubFetch(okJson(resp([
      g({ total: 4, returned: 4, items: [
        item({ relation: "resolves-to", target: { type: "domain", value: "a.example.com" }, source: "ip-radar:resolver" }),
        item({ relation: "resolves-to", target: { type: "domain", value: "b.example.com" }, source: "ip-radar:psl" }),
        item({ relation: "resolves-to", target: { type: "domain", value: "c.example.com" }, source: "ip-radar:url" }),
        item({ relation: "resolves-to", target: { type: "domain", value: "d.example.com" }, source: "urlhaus" }),
      ] }),
    ])));
    renderSection();
    expect(await screen.findByText(/This instance's resolver/)).toBeInTheDocument();
    expect(screen.getAllByText(/Derived from syntax/)).toHaveLength(2);
    expect(screen.getByText(/urlhaus/)).toBeInTheDocument();
    // 原串不上屏
    expect(screen.queryByText("ip-radar:resolver")).not.toBeInTheDocument();
    expect(screen.queryByText("ip-radar:psl")).not.toBeInTheDocument();
    expect(screen.queryByText("ip-radar:url")).not.toBeInTheDocument();
  });

  it("9 kind + 4 relation + 5 目标类型全覆盖(中英标签都解析,不露原始键名);元数据齐全", async () => {
    const mk = (
      kind: string, relation: string,
      type: "domain" | "url" | "hash" | "ipv4" | "ipv6", value: string,
      extra: Partial<RelatedItem> = {},
    ) => g({ kind, total: 1, returned: 1, items: [item({ relation, direction: "out", target: { type, value }, ...extra })] });
    stubFetch(okJson(resp([
      mk("resolved-by", "resolves-to", "domain", "r1.example.com"),
      mk("urls-at", "hosted-on", "url", "http://x/u"),
      mk("family", "same-family", "hash", "sha256:abc"),
      mk("subdomain-of", "subdomain-of", "domain", "sub.example.com"),
      mk("hosted-on", "hosted-on", "ipv4", "9.9.9.9"),
      mk("resolves-to", "resolves-to", "ipv6", "::1"),
      mk("alias", "resolves-to", "domain", "al.example.com"),
      mk("subdomains", "subdomain-of", "domain", "sd.example.com"),
      mk("aliased-by", "same-family", "domain", "ab.example.com",
        { first_seen: "2026-01-01", last_seen: "2026-02-02", current: true, observations: 3 }),
    ])));
    const en = renderSection();
    // 9 组标题
    for (const title of [
      "Domains resolving to it", "URLs hosted on it", "Objects in the same family",
      "Registrable domain", "Host", "Resolves to", "Aliases to",
      "Objects under this registrable domain", "Names aliasing to it",
    ]) {
      expect(await screen.findByText(new RegExp(`^${title} · `))).toBeInTheDocument();
    }
    // 4 动词(多处出现,只断存在)+ 5 类型标记
    expect(screen.getAllByText(/resolves to/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/hosted on/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/belongs to/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/same family as/).length).toBeGreaterThan(0);
    expect(screen.getAllByText("Domain").length).toBeGreaterThan(0);
    expect(screen.getByText("URL")).toBeInTheDocument();
    expect(screen.getByText("Hash")).toBeInTheDocument();
    expect(screen.getByText("IPv4")).toBeInTheDocument();
    expect(screen.getByText("IPv6")).toBeInTheDocument();
    expect(screen.getByText(/First seen 2026-01-01 → Last seen 2026-02-02/)).toBeInTheDocument();
    expect(screen.getByText(/Current/)).toBeInTheDocument();
    expect(screen.getByText(/seen 3 times/)).toBeInTheDocument();
    // 不露 i18n 键名
    expect(document.body.textContent).not.toMatch(/kinds\.|verbs\.|keyType\./);
    en.unmount(); // 英文侧断言完先卸载,两份 DOM 不混在 document.body(评审 R3 P2-4)
    // 中文侧:同一份 9/4/5 合成回应全量再过一遍(换 queryKey 避开成功缓存)。
    // 断言定位到列表项内精确节点文本,不用会被组标题子串遮蔽的 body 检查。
    vi.unstubAllGlobals();
    stubFetch(okJson(resp([
      mk("resolved-by", "resolves-to", "domain", "r1.example.com"),
      mk("urls-at", "hosted-on", "url", "http://x/u"),
      mk("family", "same-family", "hash", "sha256:abc"),
      mk("subdomain-of", "subdomain-of", "domain", "sub.example.com"),
      mk("hosted-on", "hosted-on", "ipv4", "9.9.9.9"),
      mk("resolves-to", "resolves-to", "ipv6", "::1"),
      mk("alias", "resolves-to", "domain", "al.example.com"),
      mk("subdomains", "subdomain-of", "domain", "sd.example.com"),
      mk("aliased-by", "same-family", "domain", "ab.example.com"),
    ])));
    const zh = renderSection(undefined, { locale: "zh-CN", queryKey: "2.2.2.2" });
    // 9 个组标题(正则 ^ 定在开头,不被别的标题或条目子串遮蔽)
    for (const title of [
      "解析到它的域名", "它上面的 URL", "同一家族的对象", "所属主域名", "主机",
      "解析到", "别名指向", "主域名名下的对象", "别名指向它的名字",
    ]) {
      expect(await zh.findByText(new RegExp(`^${title} · `))).toBeInTheDocument();
    }
    // 4 个动词 + 5 个目标类型标签:逐条在列表项内按精确文本断言
    const liOf = (value: string) => zh.getByTitle(value).closest("li") as HTMLElement;
    expect(within(liOf("r1.example.com")).getByText((_, el) => el?.textContent === "→ 解析到")).toBeInTheDocument();
    expect(within(liOf("r1.example.com")).getByText("域名")).toBeInTheDocument();
    expect(within(liOf("http://x/u")).getByText((_, el) => el?.textContent === "→ 主机是")).toBeInTheDocument();
    expect(within(liOf("http://x/u")).getByText("URL")).toBeInTheDocument();
    expect(within(liOf("sha256:abc")).getByText((_, el) => el?.textContent === "→ 同一家族")).toBeInTheDocument();
    expect(within(liOf("sha256:abc")).getByText("哈希")).toBeInTheDocument();
    expect(within(liOf("sub.example.com")).getByText((_, el) => el?.textContent === "→ 属于")).toBeInTheDocument();
    expect(within(liOf("9.9.9.9")).getByText((_, el) => el?.textContent === "→ 主机是")).toBeInTheDocument();
    expect(within(liOf("9.9.9.9")).getByText("IPv4")).toBeInTheDocument();
    expect(within(liOf("::1")).getByText((_, el) => el?.textContent === "→ 解析到")).toBeInTheDocument();
    expect(within(liOf("::1")).getByText("IPv6")).toBeInTheDocument();
    expect(within(liOf("al.example.com")).getByText((_, el) => el?.textContent === "→ 解析到")).toBeInTheDocument();
    expect(within(liOf("sd.example.com")).getByText((_, el) => el?.textContent === "→ 属于")).toBeInTheDocument();
    expect(within(liOf("ab.example.com")).getByText((_, el) => el?.textContent === "→ 同一家族")).toBeInTheDocument();
    const zhBody = document.body.textContent ?? "";
    expect(zhBody).toContain("关系只说明两个对象之间见过的事实"); // 段底声明
    expect(zhBody).not.toMatch(/kinds\.|verbs\.|keyType\./);
  });

  it("缓存:成功命中不发第二次;loading 组不缓存(重挂重发);失败缓存 10 秒、拨快 11 秒后重发;点重试立即清失败记账重发", async () => {
    const okBody = resp([g({ total: 1, returned: 1, items: [item({ target: { type: "url", value: "http://x/a.js" } })] })]);
    // 成功 → 缓存
    const f1 = stubFetch(okJson(okBody));
    const v1 = renderSection();
    expect(await v1.findByText("http://x/a.js")).toBeInTheDocument();
    expect(f1).toHaveBeenCalledTimes(1);
    v1.unmount();
    const f2 = stubFetch(okJson(resp([g({})])));
    const v2 = renderSection();
    expect(await v2.findByText("http://x/a.js")).toBeInTheDocument(); // 缓存命中
    expect(f2).not.toHaveBeenCalled();
    v2.unmount();
    // loading 组:不缓存,重挂重发
    resetRelatedCache();
    stubFetch(okJson(resp([g({ status: "loading", returned: 0 })])));
    const v3 = renderSection();
    expect(await v3.findByText(/not ready yet/)).toBeInTheDocument();
    v3.unmount();
    const f4 = stubFetch(okJson(resp([g({ status: "loading", returned: 0 })])));
    renderSection();
    await waitFor(() => expect(f4).toHaveBeenCalledTimes(1));
    vi.unstubAllGlobals();
    // 失败:10 秒内重挂不发
    resetRelatedCache();
    stubFetch(serverError);
    const v5 = renderSection();
    expect(await v5.findByText(/Relations could not be loaded/)).toBeInTheDocument();
    v5.unmount();
    const f6 = stubFetch(serverError);
    const v6 = renderSection();
    expect(await v6.findByText(/Relations could not be loaded/)).toBeInTheDocument();
    expect(f6).not.toHaveBeenCalled();
    v6.unmount();
    // 拨快 11 秒:失败记账过期,重挂重发
    const spy = vi.spyOn(Date, "now").mockReturnValue(Date.now() + 11_000);
    const f7 = stubFetch(okJson(okBody));
    const v7 = renderSection();
    expect(await v7.findByText("http://x/a.js")).toBeInTheDocument();
    expect(f7).toHaveBeenCalledTimes(1);
    spy.mockRestore();
    vi.unstubAllGlobals();
    // 点重试:清失败记账立即重发(不等 10 秒)
    resetRelatedCache();
    stubFetch(serverError);
    const v8 = renderSection();
    expect(await v8.findByText(/Relations could not be loaded/)).toBeInTheDocument();
    stubFetch(okJson(okBody));
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("http://x/a.js")).toBeInTheDocument();
  });

  it("翻页:请求带 kind&offset=20&limit=20;追加按来源+目标去重;已有组标题照旧", async () => {
    const page1 = resp([g({ kind: "urls-at", total: 25, returned: 2, items: [
      item({ target: { type: "url", value: "http://x/a.js" } }),
      item({ target: { type: "url", value: "http://x/b.js" } }),
    ] })]);
    const page2 = resp([g({ kind: "urls-at", total: 25, offset: 20, limit: 20, returned: 2, items: [
      item({ target: { type: "url", value: "http://x/a.js" } }),
      item({ target: { type: "url", value: "http://x/c.js" } }),
    ] })]);
    const fetchMock = stubFetch((url: string) => {
      const offset = Number(new URL(url, "http://x").searchParams.get("offset") ?? "0");
      return Promise.resolve({ ok: true, json: async () => (offset === 0 ? page1 : page2) });
    });
    renderSection();
    expect(await screen.findByText("http://x/a.js")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Show more (5 more)" }));
    expect(await screen.findByText("http://x/c.js")).toBeInTheDocument();
    expect(String(fetchMock.mock.calls[1][0])).toBe(
      "/api/lookup/related?q=1.2.3.4&kind=urls-at&offset=20&limit=20",
    );
    // 重复的那条只列一遍
    expect(screen.getAllByText("http://x/a.js")).toHaveLength(1);
    expect(screen.getByText("URLs hosted on it · 25")).toBeInTheDocument();
    // 剩余归 0 后按钮收起
    expect(screen.queryByRole("button", { name: /Show more/ })).not.toBeInTheDocument();
  });

  it("翻页 500:已有条目不消失、单组重试出现;点重试重发同一 offset=20", async () => {
    let page2 = 0;
    const fetchMock = stubFetch((url: string) => {
      const offset = Number(new URL(url, "http://x").searchParams.get("offset") ?? "0");
      if (offset === 0) {
        return Promise.resolve({ ok: true, json: async () => resp([g({ total: 25, returned: 1, items: [
          item({ target: { type: "url", value: "http://x/a.js" } }),
        ] })]) });
      }
      page2 += 1;
      if (page2 === 1) return Promise.resolve({ ok: false, status: 500, json: async () => ({ error: { code: "internal", message: "boom" } }) });
      return Promise.resolve({ ok: true, json: async () => resp([g({ total: 25, offset: 20, limit: 20, returned: 1, items: [
        item({ target: { type: "url", value: "http://x/c.js" } }),
      ] })]) });
    });
    renderSection();
    expect(await screen.findByText("http://x/a.js")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Show more (5 more)" }));
    expect(await screen.findByText(/Relations could not be loaded/)).toBeInTheDocument();
    expect(screen.getByText("http://x/a.js")).toBeInTheDocument();          // 已有条目不清
    expect(screen.getByRole("button", { name: "Show more (5 more)" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(String(fetchMock.mock.calls[2][0])).toContain("offset=20"));
    expect(await screen.findByText("http://x/c.js")).toBeInTheDocument();
  });

  it("翻页 429:冷却句出在该组下面,条目与「再看更多」都还在", async () => {
    stubFetch((url: string) => {
      const offset = Number(new URL(url, "http://x").searchParams.get("offset") ?? "0");
      if (offset === 0) {
        return Promise.resolve({ ok: true, json: async () => resp([g({ total: 25, returned: 1, items: [
          item({ target: { type: "url", value: "http://x/a.js" } }),
        ] })]) });
      }
      return Promise.resolve({
        ok: false, status: 429,
        json: async () => ({ error: { code: "rate_limited", message: "slow", retry_after: 30 } }),
      });
    });
    renderSection();
    expect(await screen.findByText("http://x/a.js")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Show more (5 more)" }));
    expect(await screen.findByText(/Try again in 30 seconds/)).toBeInTheDocument();
    expect(screen.getByText("http://x/a.js")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Show more (5 more)" })).toBeInTheDocument();
  });

  it("429 写共享冷却;提前置冷却再挂载,直接显示限流句且不发请求", async () => {
    const f1 = stubFetch(() => Promise.resolve({
      ok: false, status: 429,
      json: async () => ({ error: { code: "rate_limited", message: "slow", retry_after: 42 } }),
    }));
    const v1 = renderSection();
    expect(await screen.findByText(/Try again in 42 seconds/)).toBeInTheDocument();
    expect(getReverseCooldown()).toBeGreaterThan(0);
    expect(f1).toHaveBeenCalledTimes(1);
    v1.unmount();
    // 清缓存但不清冷却:重挂载不发请求,直接出限流句(重试按钮在)
    resetRelatedCache();
    const f2 = stubFetch(okJson(resp([])));
    const v2 = renderSection();
    expect(await v2.findByText(/Try again in \d+ seconds/)).toBeInTheDocument();
    expect(f2).not.toHaveBeenCalled();
    expect(v2.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });

  it("坏形状容错:{} / groups 非数组 / 组缺 status → 失败行,无 alert,不进 ErrorBoundary", async () => {
    const bads: unknown[] = [
      {},
      { groups: "bad" },
      { groups: [{ kind: "urls-at" }] },
    ];
    for (const bad of bads) {
      stubFetch(okJson(bad));
      const { unmount } = renderWithI18n(
        <ErrorBoundary fallback={() => <div>boom-fallback</div>}>
          <RelationsSection queryKey="1.2.3.4" kind="ip" />
        </ErrorBoundary>,
      );
      expect(await screen.findByText(/Relations could not be loaded/)).toBeInTheDocument();
      expect(screen.queryByRole("alert")).toBeNull();
      expect(screen.queryByText("boom-fallback")).toBeNull();
      unmount();
      vi.unstubAllGlobals();
      resetRelatedCache();
    }
  });

  it("多源同目标:两条来源不同、方向与目标相同的记录都渲染,无 React 重复 key 告警(P1-1)", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    stubFetch(okJson(resp([
      g({ total: 2, returned: 2, items: [
        item({ source: "urlhaus", relation: "resolves-to", direction: "out",
          target: { type: "url", value: "http://185.220.101.1/dup.bin" } }),
        item({ source: "threatfox", relation: "resolves-to", direction: "out",
          target: { type: "url", value: "http://185.220.101.1/dup.bin" } }),
      ] }),
    ])));
    renderSection();
    // 去重口径(来源+目标)保住两条,都必须正常渲染
    const hits = await screen.findAllByText("http://185.220.101.1/dup.bin");
    expect(hits).toHaveLength(2);
    const dupKeyWarnings = errSpy.mock.calls.filter((args) =>
      args.some((a) => typeof a === "string" && /same key|duplicate key/i.test(a)),
    );
    expect(dupKeyWarnings).toHaveLength(0); // key 缺 it.source 时这里必红
    errSpy.mockRestore();
  });

  it("多组并发翻页:loading 与错误按组独立,组 1 完成不抹掉组 0 的错误(P2-2)", async () => {
    type FetchResult = { ok: boolean; json: () => Promise<unknown> };
    let resolve0!: (v: FetchResult) => void;
    let resolve1!: (v: FetchResult) => void;
    const p0 = new Promise<FetchResult>((r) => { resolve0 = r; });
    const p1 = new Promise<FetchResult>((r) => { resolve1 = r; });
    stubFetch((url: string) => {
      const u = new URL(url, "http://x");
      const offset = Number(u.searchParams.get("offset") ?? "0");
      if (offset === 0) {
        return Promise.resolve({ ok: true, json: async () => resp([
          g({ kind: "urls-at", total: 25, returned: 1, items: [
            item({ target: { type: "url", value: "http://x/zero-a.js" } }),
          ] }),
          g({ kind: "resolved-by", total: 25, returned: 1, items: [
            item({ relation: "resolves-to", direction: "out",
              target: { type: "domain", value: "one.example.com" } }),
          ] }),
        ]) });
      }
      return u.searchParams.get("kind") === "urls-at" ? p0 : p1;
    });
    renderSection();
    expect(await screen.findByText("http://x/zero-a.js")).toBeInTheDocument();
    const g0 = screen.getByTestId("relations-group-0");
    const g1 = screen.getByTestId("relations-group-1");
    // 两组同时翻页
    fireEvent.click(within(g0).getByRole("button", { name: /Show more/ }));
    fireEvent.click(within(g1).getByRole("button", { name: /Show more/ }));
    // 组 0 先报错:此刻组 1 仍应在途(disabled + aria-busy),组 0 错误已在
    resolve0({ ok: false, json: async () => ({ error: { code: "internal", message: "boom" } }) });
    expect(await within(g0).findByText(/Relations could not be loaded/)).toBeInTheDocument();
    const more1 = within(g1).getByRole("button", { name: /Show more/ });
    expect(more1).toBeDisabled();
    expect(more1).toHaveAttribute("aria-busy", "true");
    // 组 1 成功:条目追加、无错误,且组 0 的错误没被抹掉
    resolve1({ ok: true, json: async () => resp([g({ kind: "resolved-by", total: 25,
      offset: 20, limit: 20, returned: 1, items: [
        item({ relation: "resolves-to", direction: "out",
          target: { type: "domain", value: "two.example.com" } }),
      ] })]) });
    expect(await within(g1).findByText("two.example.com")).toBeInTheDocument();
    expect(within(g1).queryByText(/Relations could not be loaded/)).toBeNull();
    expect(within(g0).getByText(/Relations could not be loaded/)).toBeInTheDocument();
  });

  it("queryKey 原位切换:组件干净重挂,立即切到新 key 内容且不残留旧条目(P2-3)", async () => {
    stubFetch(okJson(resp([g({ total: 1, returned: 1, items: [
      item({ target: { type: "url", value: "http://one.example/a.js" } }),
    ] })])));
    const view = renderWithI18n(<RelationsSection queryKey="1.1.1.1" kind="ip" />);
    expect(await view.findByText("http://one.example/a.js")).toBeInTheDocument();
    // 预热 2.2.2.2 的缓存(旧实现:rerender 后 effect 见缓存命中提前返回,
    // 旧内容永驻 → 本用例必红;key 重挂实现:初值直接读缓存)
    stubFetch(okJson(resp([g({ total: 1, returned: 1, items: [
      item({ target: { type: "url", value: "http://two.example/b.js" } }),
    ] })])));
    const warm = renderWithI18n(<RelationsSection queryKey="2.2.2.2" kind="ip" />);
    expect(await warm.findByText("http://two.example/b.js")).toBeInTheDocument();
    warm.unmount();
    // 原位 rerender 换 queryKey
    view.rerender(<RelationsSection queryKey="2.2.2.2" kind="ip" />);
    expect(await view.findByText("http://two.example/b.js")).toBeInTheDocument();
    expect(view.queryByText("http://one.example/a.js")).not.toBeInTheDocument();
  });
});
