import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, fireEvent, waitFor, within } from "@testing-library/react";
import KeysSection from "../KeysSection";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { translate } from "../../i18n/translate";

// 契约 = Task 5 FROZEN:POST 201 {key, meta}(snake_case,完整 key 仅此一次);
// GET → [meta...] desc;PATCH {disabled:true} → 200 meta;DELETE → 204。
const mockFetch = vi.fn();
vi.stubGlobal("fetch", mockFetch);
beforeEach(() => mockFetch.mockReset());

const META = (over: Partial<Record<string, unknown>> = {}) => ({
  sub: "abc123def4567890",
  name: "old",
  created_at: "2026-09-01T00:00:00Z",
  last_used_at: null,
  disabled: false,
  sources: null,
  web: false,
  ...over,
});

// 源目录(/api/sources)最小形状 —— 选择器只用 name + category;
// #1372 补类型分组要读的字段(health.ip_rows / key_types),缺省 = 有 IP 行、
// 无类型声明 → 只进 IP 组(与旧版单组行为一致)。
const SRC = (name: string, category: string, over: { key_types?: string[]; health?: { ip_rows?: boolean } } = {}) =>
  ({ name, category, health: { ip_rows: true }, ...over });

describe("KeysSection", () => {
  it("lists keys, creates one, and shows the full key exactly once", async () => {
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => [META()] }) // GET list
      .mockResolvedValueOnce({
        ok: true, status: 201,
        json: async () => ({
          key: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJuZXcifQ.sig",
          meta: META({ sub: "new", name: "for-curl", created_at: "2026-09-21T00:00:00Z" }),
        }),
      }); // POST create
    renderWithI18n(<KeysSection />);
    await waitFor(() => expect(screen.getByText("old")).toBeTruthy());
    expect(screen.getByText("never")).toBeTruthy(); // last_used_at: null

    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    // #399(评审 P3-1):两输入框 autocomplete=off 防密码管理器把站点已存
    // 登录凭据灌进管理面表单(DOM 契约断言)
    expect((screen.getByLabelText("Name") as HTMLInputElement).autocomplete).toBe("off");
    expect((screen.getByLabelText("Expires in days (optional)") as HTMLInputElement).autocomplete).toBe("off");
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "for-curl" } });
    fireEvent.change(screen.getByLabelText("Expires in days (optional)"), { target: { value: "30" } });
    fireEvent.click(screen.getByRole("button", { name: "Create" }));

    // 完整 key 一次性展示 + 警示
    await waitFor(() => expect(screen.getByText(/eyJhbGciOiJIUzI1NiJ9\.eyJzdWIiOiJuZXcifQ\.sig/)).toBeTruthy());
    expect(screen.getByText(/will not be shown again/i)).toBeTruthy();
    expect(mockFetch).toHaveBeenNthCalledWith(2, "/api/admin/keys", expect.objectContaining({
      method: "POST",
      body: JSON.stringify({ name: "for-curl", expires_days: 30, sources: null }),
    }));
  });

  it("revokes a key via PATCH and shows the disabled badge", async () => {
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => [META({ sub: "s1", name: "k" })] })
      .mockResolvedValueOnce({
        ok: true, status: 200,
        json: async () => META({ sub: "s1", name: "k", disabled: true }),
      });
    renderWithI18n(<KeysSection />);
    await waitFor(() => screen.getByText("k"));
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(screen.getByText("Disabled")).toBeTruthy());
    expect(mockFetch).toHaveBeenNthCalledWith(2, "/api/admin/keys/s1", expect.objectContaining({
      method: "PATCH",
      body: JSON.stringify({ disabled: true }),
    }));
  });

  it("disabled rows (normal + web) show Enable; click PATCHes disabled:false and re-activates", async () => {
    mockFetch
      .mockResolvedValueOnce({ // GET list
        ok: true,
        json: async () => [
          META({ sub: "s1", name: "k", disabled: true }),
          META({ sub: "demoweb", name: "demo-web", web: true, disabled: true }),
          META({ sub: "s2", name: "live" }), // 启用行:无 Enable
        ],
      })
      .mockResolvedValueOnce({ // PATCH enable s1
        ok: true, status: 200,
        json: async () => META({ sub: "s1", name: "k", disabled: false }),
      });
    renderWithI18n(<KeysSection />);
    await waitFor(() => screen.getByText("k"));

    // 仅两个禁用行(普通 + web,无 k.web 特判)显示 Enable
    expect(screen.getAllByRole("button", { name: "Enable" })).toHaveLength(2);

    fireEvent.click(screen.getAllByRole("button", { name: "Enable" })[0]);
    await waitFor(() => expect(mockFetch).toHaveBeenNthCalledWith(2, "/api/admin/keys/s1",
      expect.objectContaining({
        method: "PATCH",
        body: JSON.stringify({ disabled: false }),
      })));
    // 行翻回 active(k + live 两个 Active 徽标),该行 Enable 消失(仅剩 web 行)
    await waitFor(() => expect(screen.getAllByText("Active")).toHaveLength(2));
    expect(screen.getAllByRole("button", { name: "Enable" })).toHaveLength(1);
  });

  it("deletes a key only after a second confirming click (two-click confirm)", async () => {
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => [META({ sub: "s1", name: "k" })] })
      .mockResolvedValueOnce({ ok: true, status: 204 });
    renderWithI18n(<KeysSection />);
    await waitFor(() => screen.getByText("k"));
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    // 第一击只换文案,不删除
    expect(mockFetch).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Confirm delete" }));
    await waitFor(() => expect(screen.queryByText("k")).toBeNull());
    expect(mockFetch).toHaveBeenNthCalledWith(2, "/api/admin/keys/s1", { method: "DELETE" });
  });

  it("create modal submit carries the picked sources (toggle-off reveals multiselect)", async () => {
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => [] }) // GET list (empty)
      .mockResolvedValueOnce({ // GET source catalog (lazy: revealed on toggle-off)
        ok: true,
        json: async () => [SRC("dbip", "geo_asn"), SRC("dshield", "threat")],
      })
      .mockResolvedValueOnce({ // POST create
        ok: true, status: 201,
        json: async () => ({
          key: "eyJkIjoiNyJ9.sig",
          meta: META({ sub: "new", name: "t", sources: ["dbip"] }),
        }),
      });
    renderWithI18n(<KeysSection />);
    await waitFor(() => expect(screen.getByText("No API keys yet")).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "t" } });
    // 关掉"全部源"开关 → 懒加载目录并出现分组多选
    fireEvent.click(screen.getByLabelText("All sources"));
    fireEvent.click(await waitFor(() => screen.getByLabelText("dbip")));
    fireEvent.click(screen.getByRole("button", { name: "Create" }));

    await waitFor(() => expect(screen.getByText(/eyJkIjoiNyJ9\.sig/)).toBeTruthy());
    expect(mockFetch).toHaveBeenNthCalledWith(3, "/api/admin/keys", expect.objectContaining({
      method: "POST",
      body: JSON.stringify({ name: "t", sources: ["dbip"] }),
    }));
  });

  it("web badge renders; web row has Edit sources + Revoke, Delete hidden", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      json: async () => [META({ sub: "demoweb", name: "demo-web", web: true })],
    });
    renderWithI18n(<KeysSection />);
    expect(await screen.findByText("Web")).toBeInTheDocument();
    // 终审 fix 2:运营商须能 PATCH sources(钦定 demo 集合)+ PATCH disabled
    // (fail-closed kill switch);仅 Delete 隐藏(backend 403)。无 key 材料 → 无复制。
    expect(screen.getByRole("button", { name: "Edit sources" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Revoke" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
  });

  it("row edit saves picked sources via PATCH setAdminKeySources", async () => {
    mockFetch
      .mockResolvedValueOnce({ // GET list
        ok: true,
        json: async () => [META({ sub: "s1", name: "k", sources: ["dbip"] })],
      })
      .mockResolvedValueOnce({ // GET source catalog (edit modal opens with explicit set)
        ok: true,
        json: async () => [SRC("dbip", "geo_asn"), SRC("dshield", "threat")],
      })
      .mockResolvedValueOnce({ // PATCH sources
        ok: true, status: 200,
        json: async () => META({ sub: "s1", name: "k", sources: ["dshield"] }),
      });
    renderWithI18n(<KeysSection />);
    await waitFor(() => screen.getByText("k"));

    fireEvent.click(screen.getByRole("button", { name: "Edit sources" }));
    // 初始集合预填:dbip 勾、dshield 空;换成 dshield 后保存
    const dbip = await waitFor(() => screen.getByLabelText("dbip"));
    expect((dbip as HTMLInputElement).checked).toBe(true);
    fireEvent.click(dbip);
    fireEvent.click(screen.getByLabelText("dshield"));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() => expect(mockFetch).toHaveBeenNthCalledWith(3, "/api/admin/keys/s1", expect.objectContaining({
      method: "PATCH",
      body: JSON.stringify({ sources: ["dshield"] }),
    })));
  });

  it("create modal: empty picked set disables submit + shows hint; non-empty re-enables", async () => {
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => [] }) // GET list (empty)
      .mockResolvedValueOnce({ // GET source catalog (lazy: revealed on toggle-off)
        ok: true,
        json: async () => [SRC("dbip", "geo_asn"), SRC("dshield", "threat")],
      });
    renderWithI18n(<KeysSection />);
    await waitFor(() => expect(screen.getByText("No API keys yet")).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "t" } });
    const submit = screen.getByRole("button", { name: "Create" });
    expect((submit as HTMLButtonElement).disabled).toBe(false); // 默认全部源 → 可提交

    fireEvent.click(screen.getByLabelText("All sources")); // 关掉 → 空选集
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    expect(await screen.findByText("Pick at least one source, or switch back to all sources"))
      .toBeInTheDocument();

    fireEvent.click(await screen.findByLabelText("dbip"));
    expect((submit as HTMLButtonElement).disabled).toBe(false); // 非空 → 可用
    expect(screen.queryByText("Pick at least one source, or switch back to all sources")).toBeNull();
  });

  it("edit modal: empty picked set disables Save; non-empty re-enables", async () => {
    mockFetch
      .mockResolvedValueOnce({ // GET list
        ok: true,
        json: async () => [META({ sub: "s1", name: "k", sources: ["dbip"] })],
      })
      .mockResolvedValueOnce({ // GET source catalog (edit modal opens with explicit set)
        ok: true,
        json: async () => [SRC("dbip", "geo_asn")],
      });
    renderWithI18n(<KeysSection />);
    await waitFor(() => screen.getByText("k"));

    fireEvent.click(screen.getByRole("button", { name: "Edit sources" }));
    const save = screen.getByRole("button", { name: "Save" });
    const dbip = await waitFor(() => screen.getByLabelText("dbip"));
    expect((save as HTMLButtonElement).disabled).toBe(false); // 预填非空 → 可保存

    fireEvent.click(dbip); // 取消唯一勾选 → 空选集
    expect((save as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText("Pick at least one source, or switch back to all sources"))
      .toBeInTheDocument();

    fireEvent.click(screen.getByLabelText("dbip"));
    expect((save as HTMLButtonElement).disabled).toBe(false); // 非空 → 可用
  });

  it("edit modal shows inline save error (not behind overlay); success clears it", async () => {
    // R2 修波 F3 可复现路径：web 行选私源 → Save 422 → 页面横幅在 Modal
    // z-50 遮罩后“看不见” → 错误必须内联在弹窗内。
    const PRIV_ERR = "private sources cannot be granted to the web seed row";
    mockFetch
      .mockResolvedValueOnce({ // GET list
        ok: true,
        json: async () => [META({ sub: "demoweb", name: "demo-web", web: true, sources: ["dbip"] })],
      })
      .mockResolvedValueOnce({ // GET source catalog (edit modal opens with explicit set)
        ok: true,
        json: async () => [SRC("dbip", "geo_asn"), SRC("priv_x", "threat")],
      })
      .mockResolvedValueOnce({ // PATCH sources → 422
        ok: false, status: 422,
        json: async () => ({ error: { code: "validation_error", message: PRIV_ERR } }),
      })
      .mockResolvedValueOnce({ // PATCH sources → 200
        ok: true, status: 200,
        json: async () => META({ sub: "demoweb", name: "demo-web", web: true, sources: ["priv_x"] }),
      });
    renderWithI18n(<KeysSection />);
    await waitFor(() => screen.getByText("demo-web"));

    fireEvent.click(screen.getByRole("button", { name: "Edit sources" }));
    await waitFor(() => screen.getByLabelText("dbip"));
    fireEvent.click(screen.getByLabelText("dbip"));   // 换成私源
    fireEvent.click(screen.getByLabelText("priv_x"));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    // 失败：错误内联在弹窗面板内（role=dialog），不在遮罩后
    const dialog = screen.getByRole("dialog");
    await waitFor(() =>
      expect(within(dialog).getByText(PRIV_ERR)).toBeInTheDocument());
    expect(screen.getByRole("dialog")).toBeInTheDocument();  // 弹窗不关，可重试

    // 重试成功：弹窗关闭，无错误残留
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(screen.queryByText(PRIV_ERR)).toBeNull();
    expect(mockFetch).toHaveBeenNthCalledWith(4, "/api/admin/keys/demoweb", expect.objectContaining({
      method: "PATCH",
      body: JSON.stringify({ sources: ["priv_x"] }),
    }));
  });

  it("picker Select all materializes the full catalog (explicit list, not the all-sources null)", async () => {
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => [] }) // GET list (empty)
      .mockResolvedValueOnce({ // GET source catalog (lazy: revealed on toggle-off)
        ok: true,
        json: async () => [SRC("dbip", "geo_asn"), SRC("dshield", "threat"), SRC("tor", "asset")],
      })
      .mockResolvedValueOnce({ // POST create
        ok: true, status: 201,
        json: async () => ({
          key: "eyJzIjoiNyJ9.sig",
          meta: META({ sub: "new", name: "t", sources: ["dbip", "dshield", "tor"] }),
        }),
      });
    renderWithI18n(<KeysSection />);
    await waitFor(() => expect(screen.getByText("No API keys yet")).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "t" } });
    fireEvent.click(screen.getByLabelText("All sources")); // 关掉 → 多选显现
    fireEvent.click(await screen.findByRole("button", { name: "Select all" }));
    // 全目录勾选(物化清单,非 null)
    for (const n of ["dbip", "dshield", "tor"]) {
      expect((screen.getByLabelText(n) as HTMLInputElement).checked).toBe(true);
    }
    fireEvent.click(screen.getByRole("button", { name: "Create" }));

    await waitFor(() => expect(mockFetch).toHaveBeenNthCalledWith(3, "/api/admin/keys", expect.objectContaining({
      method: "POST",
      body: JSON.stringify({ name: "t", sources: ["dbip", "dshield", "tor"] }),
    })));
  });

  it("picker Invert selection flips the current materialized set", async () => {
    mockFetch
      .mockResolvedValueOnce({ // GET list
        ok: true,
        json: async () => [META({ sub: "s1", name: "k", sources: ["dbip"] })],
      })
      .mockResolvedValueOnce({ // GET source catalog (edit modal opens with explicit set)
        ok: true,
        json: async () => [SRC("dbip", "geo_asn"), SRC("dshield", "threat"), SRC("tor", "asset")],
      })
      .mockResolvedValueOnce({ // PATCH sources
        ok: true, status: 200,
        json: async () => META({ sub: "s1", name: "k", sources: ["dshield", "tor"] }),
      });
    renderWithI18n(<KeysSection />);
    await waitFor(() => screen.getByText("k"));

    fireEvent.click(screen.getByRole("button", { name: "Edit sources" }));
    await waitFor(() => screen.getByLabelText("dbip"));
    fireEvent.click(screen.getByRole("button", { name: "Invert selection" })); // {dbip} → {dshield, tor}
    expect((screen.getByLabelText("dbip") as HTMLInputElement).checked).toBe(false);
    expect((screen.getByLabelText("dshield") as HTMLInputElement).checked).toBe(true);
    expect((screen.getByLabelText("tor") as HTMLInputElement).checked).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() => expect(mockFetch).toHaveBeenNthCalledWith(3, "/api/admin/keys/s1", expect.objectContaining({
      method: "PATCH",
      body: JSON.stringify({ sources: ["dshield", "tor"] }),
    })));
  });

  it("key copy falls back to execCommand when the clipboard API is absent (http LAN, U10)", async () => {
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => [] }) // GET list (empty)
      .mockResolvedValueOnce({ // POST create
        ok: true, status: 201,
        json: async () => ({
          key: "eyJhbGciOiJIUzI1NiJ9.http-fallback.sig",
          meta: META({ sub: "new", name: "t" }),
        }),
      });
    renderWithI18n(<KeysSection />);
    await waitFor(() => expect(screen.getByText("No API keys yet")).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "t" } });
    fireEvent.click(screen.getByRole("button", { name: "Create" }));
    expect(await screen.findByTestId("created-key")).toBeInTheDocument();

    // jsdom 无 navigator.clipboard —— 与自托管 http://LAN-IP 非安全上下文同型;
    // 捕获降级路径:临时 textarea 携带完整密钥 + execCommand("copy")
    expect(navigator.clipboard).toBeUndefined();
    const placed: string[] = [];
    const selectSpy = vi
      .spyOn(HTMLTextAreaElement.prototype, "select")
      .mockImplementation(function (this: HTMLTextAreaElement) { placed.push(this.value); });
    const exec = vi.fn(() => true);
    document.execCommand = exec;
    try {
      fireEvent.click(screen.getByRole("button", { name: "Copy" }));
      await waitFor(() => expect(exec).toHaveBeenCalledWith("copy"));
      expect(placed).toEqual(["eyJhbGciOiJIUzI1NiJ9.http-fallback.sig"]);
      expect(screen.getByRole("button", { name: "Copied!" })).toBeInTheDocument();
    } finally {
      selectSpy.mockRestore();
      delete (document as { execCommand?: unknown }).execCommand;
    }
  });

  it("localizes the Status column header (no hard-coded English, zh-CN)", async () => {
    mockFetch.mockResolvedValueOnce({ ok: true, json: async () => [META({ sub: "s1", name: "k" })] });
    renderWithI18n(<KeysSection />, { locale: "zh-CN" });
    await waitFor(() => screen.getByText("k"));
    expect(screen.getByRole("columnheader", { name: "状态" })).toBeInTheDocument();
  });

  it("401 on list kicks to login via onUnauthorized (spec §9)", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: false, status: 401,
      json: async () => ({ error: { code: "unauthorized", message: "Not authenticated" } }),
    });
    const onUnauthorized = vi.fn();
    renderWithI18n(<KeysSection onUnauthorized={onUnauthorized} />);
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalledTimes(1));
  });

  // #486 行为钉面:非 401 不得误踢登录,错误横幅落原地。
  it("does NOT call onUnauthorized on non-401 failure; banner instead", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: false, status: 500,
      json: async () => ({ error: { code: "internal", message: "key store unavailable" } }),
    });
    const onUnauthorized = vi.fn();
    renderWithI18n(<KeysSection onUnauthorized={onUnauthorized} />);
    await waitFor(() => expect(screen.getByText("key store unavailable")).toBeInTheDocument());
    expect(onUnauthorized).not.toHaveBeenCalled();
  });
});

// ── #1372:源选择器按查询类型分组(组序 D1 / 成员规则 D2 / 跨组同步 D3 /
// Q3=B 裁决不加组级按钮)。夹具:iponly = 纯 IP 源;adware_list = 域名+URL
// 行(也有 IP 行);phishsuite = URL+文件哈希行(无 IP 行 → 不进 IP 组)。──
describe("KeysSection source picker type groups (#1372)", () => {
  const CATALOG = [
    SRC("iponly", "geo_asn"),
    SRC("adware_list", "threat", { key_types: ["domain", "url"] }),
    SRC("phishsuite", "threat", { key_types: ["url", "hash"], health: { ip_rows: false } }),
  ];

  const openPicker = async () => {
    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    fireEvent.click(screen.getByLabelText("All sources")); // 关掉 → 多选显现 + 目录懒加载
    await waitFor(() => expect(screen.getByLabelText("iponly")).toBeInTheDocument());
  };

  const cb = (group: string, name: string) =>
    within(document.querySelector(`[data-picker-group="${group}"]`)!).getByLabelText(name) as HTMLInputElement;

  it("groups by IP/Domain/URL/File hash with the access note on top (finalized ⑥, D1/B1)", async () => {
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce({ ok: true, json: async () => CATALOG });
    renderWithI18n(<KeysSection />);
    await waitFor(() => expect(screen.getByText("No API keys yet")).toBeInTheDocument());
    await openPicker();
    // 说明行(定稿⑥)
    expect(screen.getByText("Access is per source: picking a source lets this key query every type it provides.")).toBeInTheDocument();
    // 成员(D2):IP 组 = iponly + adware_list;域名组 = adware_list;
    // URL 组 = adware_list + phishsuite;文件哈希组 = phishsuite
    expect(cb("ip", "iponly")).toBeInTheDocument();
    expect(cb("ip", "adware_list")).toBeInTheDocument();
    expect(within(document.querySelector('[data-picker-group="ip"]')!).queryByLabelText("phishsuite")).toBeNull();
    expect(cb("domain", "adware_list")).toBeInTheDocument();
    expect(cb("url", "adware_list")).toBeInTheDocument();
    expect(cb("url", "phishsuite")).toBeInTheDocument();
    expect(cb("hash", "phishsuite")).toBeInTheDocument();
  });

  it("a source with IP + domain rows appears in both groups; checking one syncs the other (D3)", async () => {
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce({ ok: true, json: async () => CATALOG });
    renderWithI18n(<KeysSection />);
    await waitFor(() => expect(screen.getByText("No API keys yet")).toBeInTheDocument());
    await openPicker();
    fireEvent.click(cb("ip", "adware_list")); // IP 组勾选
    expect(cb("ip", "adware_list").checked).toBe(true);
    expect(cb("domain", "adware_list").checked).toBe(true); // 域名组同步
    expect(cb("url", "adware_list").checked).toBe(true);    // URL 组同步
    fireEvent.click(cb("domain", "adware_list"));           // 域名组取消
    expect(cb("ip", "adware_list").checked).toBe(false);    // 同步回去
  });

  it("Select all / invert act on the whole catalog across groups; no group-level buttons (Q3=B)", async () => {
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce({ ok: true, json: async () => CATALOG });
    renderWithI18n(<KeysSection />);
    await waitFor(() => expect(screen.getByText("No API keys yet")).toBeInTheDocument());
    await openPicker();
    fireEvent.click(screen.getByRole("button", { name: "Select all" }));
    // 全目录物化:每个源都勾上(它 appearing 的每组都同步)
    expect(cb("ip", "iponly").checked).toBe(true);
    expect(cb("domain", "adware_list").checked).toBe(true);
    expect(cb("url", "phishsuite").checked).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Invert selection" }));
    expect(cb("ip", "iponly").checked).toBe(false);
    expect(cb("hash", "phishsuite").checked).toBe(false);
    // 无组级按钮:组容器内只有 checkbox(Q3=B 裁决)
    expect(document.querySelectorAll("[data-picker-group] button")).toHaveLength(0);
  });

  it("empty type groups are not rendered (catalog with only IP sources)", async () => {
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce({ ok: true, json: async () => [SRC("iponly", "geo_asn")] });
    renderWithI18n(<KeysSection />);
    await waitFor(() => expect(screen.getByText("No API keys yet")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    fireEvent.click(screen.getByLabelText("All sources"));
    await waitFor(() => expect(screen.getByLabelText("iponly")).toBeInTheDocument());
    expect(document.querySelector('[data-picker-group="ip"]')).toBeInTheDocument();
    expect(document.querySelector('[data-picker-group="domain"]')).toBeNull();
    expect(document.querySelector('[data-picker-group="url"]')).toBeNull();
    expect(document.querySelector('[data-picker-group="hash"]')).toBeNull();
  });

  it("zh-CN verbatim for the picker access note (finalized ⑥)", () => {
    expect(translate("zh-CN", "sources.picker.accessNote")).toBe("按源授权：勾中一个源，这把 key 就能查它的所有类型。");
  });
});
