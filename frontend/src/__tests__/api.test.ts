import { fetchMock, installFetchMock } from "../test/fetchMock";
import type { ApiError, LookupResult, ObservableResult, RowResult } from "../api";
import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  enqueueBatch,
  enqueueSingle,
  getTasks,
  getDbStatus,
  cancelTask,
  cancelBatch,
  pauseBatch,
  resumeBatch,
  subscribeTasks,
  queryIpsStream,
  TABLE_THRESHOLD,
  isUnauthorized,
  isObservableResult,
  lookupKey,
} from "../api";
import { buildCsvRow, CSV_HEADER, CSV_HEADER_WITH_TYPE } from "../components/csvExport";

describe("api task functions", () => {
  beforeEach(() => {
    installFetchMock();
    (globalThis as { EventSource?: unknown }).EventSource = vi.fn(() => ({ close: () => {} }));
  });

  it("enqueueBatch posts /api/update-db", async () => {
    fetchMock().mockResolvedValue({
      ok: true,
      json: async () => ({ batch_id: "b1" }),
    });
    const r = await enqueueBatch();
    expect(r.batch_id).toBe("b1");
    expect(fetchMock().mock.calls[0][0]).toBe("/api/update-db");
    expect(fetchMock().mock.calls[0][1].method).toBe("POST");
  });

  it("enqueueSingle posts to source update", async () => {
    fetchMock().mockResolvedValue({
      ok: true,
      json: async () => ({ task_id: "t1" }),
    });
    const r = await enqueueSingle("feodo");
    expect(r.task_id).toBe("t1");
    const [url, init] = fetchMock().mock.calls[0];
    expect(url).toBe("/api/sources/feodo/update");
    expect(init.method).toBe("POST");
  });

  it("enqueueSingle encodes the source name", async () => {
    fetchMock().mockResolvedValue({
      ok: true,
      json: async () => ({ task_id: "t2" }),
    });
    await enqueueSingle("weird name");
    expect(fetchMock().mock.calls[0][0]).toBe(
      "/api/sources/weird%20name/update",
    );
  });

  it("getTasks returns snapshot", async () => {
    fetchMock().mockResolvedValue({
      ok: true,
      json: async () => ({ tasks: [], batch: null }),
    });
    const s = await getTasks();
    expect(s.tasks).toEqual([]);
    expect(s.batch).toBeNull();
    expect(fetchMock().mock.calls[0][0]).toBe("/api/tasks");
  });

  it("getTasks throws on non-ok response", async () => {
    fetchMock().mockResolvedValue({
      ok: false,
      statusText: "Server Error",
    });
    await expect(getTasks()).rejects.toThrow();
  });

  it("enqueueBatch throws on non-ok response", async () => {
    fetchMock().mockResolvedValue({
      ok: false,
      statusText: "Boom",
    });
    await expect(enqueueBatch()).rejects.toThrow();
  });

  it("cancelTask posts to /api/tasks/:id/cancel", async () => {
    fetchMock().mockResolvedValue({ ok: true });
    await cancelTask("t9");
    const [url, init] = fetchMock().mock.calls[0];
    expect(url).toBe("/api/tasks/t9/cancel");
    expect(init.method).toBe("POST");
  });

  it("cancelBatch posts to /api/update-db/cancel", async () => {
    fetchMock().mockResolvedValue({ ok: true });
    await cancelBatch();
    const [url, init] = fetchMock().mock.calls[0];
    expect(url).toBe("/api/update-db/cancel");
    expect(init.method).toBe("POST");
  });

  it("pauseBatch posts to /api/update-db/pause", async () => {
    fetchMock().mockResolvedValue({ ok: true });
    await pauseBatch();
    const [url, init] = fetchMock().mock.calls[0];
    expect(url).toBe("/api/update-db/pause");
    expect(init.method).toBe("POST");
  });

  it("resumeBatch posts to /api/update-db/resume", async () => {
    fetchMock().mockResolvedValue({ ok: true });
    await resumeBatch();
    const [url, init] = fetchMock().mock.calls[0];
    expect(url).toBe("/api/update-db/resume");
    expect(init.method).toBe("POST");
  });

  // U7:控制类端点非 ok 必须 reject(带 status+code 信封),不再静默吞掉
  it("control endpoints reject with envelope error on non-ok (U7)", async () => {
    fetchMock().mockResolvedValue(
      new Response(
        JSON.stringify({ error: { code: "task_not_found", message: "no such task" } }),
        { status: 404, headers: { "Content-Type": "application/json" } },
      ),
    );
    const err = (await cancelTask("t9").then(() => null, (e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(Error);
    expect(err.status).toBe(404);
    expect(err.code).toBe("task_not_found");
    expect(err.message).toBe("no such task");
  });

  it("cancelBatch / pauseBatch / resumeBatch all reject on non-ok (U7)", async () => {
    for (const fn of [cancelBatch, pauseBatch, resumeBatch]) {
      fetchMock().mockResolvedValue({ ok: false, statusText: "Boom" });
      await expect(fn()).rejects.toThrow();
    }
  });
});

describe("subscribeTasks", () => {
  beforeEach(() => {
    installFetchMock();
  });

  it("opens EventSource on /api/events, parses JSON, returns unsub that closes", () => {
    const close = vi.fn();
    let msgHandler: ((m: { data: string }) => void) | null = null;
    let openHandler: (() => void) | null = null;
    type MockEventSource = {
      onmessage: ((m: { data: string }) => void) | null;
      onopen: (() => void) | null;
      close: () => void;
    };
    (globalThis as { EventSource?: unknown }).EventSource = vi.fn(function (this: MockEventSource, url: string) {
      expect(url).toBe("/api/events");
      this.onmessage = null;
      this.onopen = null;
      Object.defineProperty(this, "onmessage", {
        set(f: (m: { data: string }) => void) { msgHandler = f; },
        get() { return msgHandler; },
      });
      Object.defineProperty(this, "onopen", {
        set(f: () => void) { openHandler = f; },
        get() { return openHandler; },
      });
      this.close = close;
    });

    const events: unknown[] = [];
    const onReconnect = vi.fn();
    const unsub = subscribeTasks((e) => events.push(e), onReconnect);

    // onopen fires → onReconnect
    openHandler!();
    expect(onReconnect).toHaveBeenCalledTimes(1);

    // valid JSON payload is parsed & forwarded
    msgHandler!({ data: JSON.stringify({ tasks: [], batch: null }) });
    expect(events).toHaveLength(1);
    expect(events[0]).toEqual({ tasks: [], batch: null });

    // invalid JSON is swallowed (no throw, no push)
    expect(() => msgHandler!({ data: "not-json" })).not.toThrow();
    expect(events).toHaveLength(1);

    // unsub closes the EventSource
    unsub();
    expect(close).toHaveBeenCalledTimes(1);
  });

  it("onReconnect is optional", () => {
    (globalThis as { EventSource?: unknown }).EventSource = vi.fn(function (this: {
      onmessage: unknown; onopen: unknown; close: () => void;
    }) {
      this.onmessage = null;
      this.onopen = null;
      this.close = () => {};
    });
    const unsub = subscribeTasks(() => {});
    expect(() => unsub()).not.toThrow();
  });
});

describe("queryIpsStream (row protocol v2)", () => {
  beforeEach(() => {
    installFetchMock();
    (globalThis as { EventSource?: unknown }).EventSource = vi.fn(() => ({ close: () => {} }));
  });

  // buildCsvRow 遍历 classifications/merged 字段,夹具须满足该形状
  // (#495 评审建议 6:两份拷贝提到 describe 层)
  const fakeRow = (i: number) => {
    const r: LookupResult = {
      ip: `10.0.0.${i}`,
      country: { value: "", confidence: 0, algorithm: "", sources: [] },
      city: { value: "", confidence: 0, algorithm: "", sources: [] },
      asn: { value: 0, confidence: 0, algorithm: "", sources: [] },
      as_name: { value: "", confidence: 0, algorithm: "", sources: [] },
      ip_range: { value: "", confidence: 0, algorithm: "", sources: [] },
      is_isp: false,
      classifications: {},
    };
    return `{"type":"row","idx":${i},"result":${JSON.stringify(r)}}`;
  };

  it("table mode: total ≤ threshold → results sorted by idx", async () => {
    const ndjson = [
      `{"type":"start","total":2}`,
      `{"type":"row","idx":1,"result":{"ip":"1.1.1.1"}}`,
      `{"type":"row","idx":0,"result":{"ip":"8.8.8.8"}}`,
      `{"type":"progress","done":2,"total":2}`,
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0}`,
    ].join("\n");
    const reader = (async function* () {
      for (const line of ndjson.split("\n")) yield new TextEncoder().encode(line + "\n");
    })();
    fetchMock().mockResolvedValue({
      ok: true,
      body: { getReader: () => ({ read: () => reader.next() }) },
    });

    const out = await queryIpsStream(["8.8.8.8", "1.1.1.1"], () => {});
    expect(out.csvDownloaded).toBe(false);
    // #678 起 results 是 RowResult 并集,IP 行取 ip 前先窄化
    expect(out.results.map((r) => ("ip" in r ? r.ip : ""))).toEqual(["8.8.8.8", "1.1.1.1"]); // idx order
  });

  it("csv mode: total > threshold → csvDownloaded=true, results empty", async () => {
    // build N=threshold+1 fake rows(夹具形状见 describe 层 fakeRow)
    const n = TABLE_THRESHOLD + 1;
    const lines = [`{"type":"start","total":${n}}`];
    for (let i = 0; i < n; i++) lines.push(fakeRow(i));
    lines.push(`{"type":"done","invalid_lines":0,"ipv6_unsupported":0}`);
    const ndjson = lines.join("\n");
    const reader = (async function* () {
      yield new TextEncoder().encode(ndjson + "\n");
    })();
    fetchMock().mockResolvedValue({
      ok: true,
      body: { getReader: () => ({ read: () => reader.next() }) },
    });

    const URL_CREATE = globalThis.URL.createObjectURL;
    const REVOKE = globalThis.URL.revokeObjectURL;
    globalThis.URL.createObjectURL = () => "blob:x";
    globalThis.URL.revokeObjectURL = () => {};
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    try {
      const out = await queryIpsStream(["10.0.0.0/20"], () => {});
      expect(out.csvDownloaded).toBe(true);
      expect(out.results).toEqual([]);
      expect(clickSpy).toHaveBeenCalledTimes(1);
    } finally {
      globalThis.URL.createObjectURL = URL_CREATE;
      globalThis.URL.revokeObjectURL = REVOKE;
      clickSpy.mockRestore();
    }
  });

  it("csv mode: rows exported sorted by idx regardless of arrival order (#495)", async () => {
    // 乱序到达(idx 3,1,0,2)→ 导出文件按 idx 排:手册「到达后按 idx 重排」
    // 对 CSV 生效(#495)。total 超阈值进 csv 模式,实际只发 4 行。
    const n = TABLE_THRESHOLD + 4;
    const lines = [`{"type":"start","total":${n}}`];
    for (const i of [3, 1, 0, 2]) lines.push(fakeRow(i));
    lines.push(`{"type":"done","invalid_lines":0,"ipv6_unsupported":0}`);
    const ndjson = lines.join("\n");
    const reader = (async function* () {
      yield new TextEncoder().encode(ndjson + "\n");
    })();
    fetchMock().mockResolvedValue({
      ok: true,
      body: { getReader: () => ({ read: () => reader.next() }) },
    });

    const URL_CREATE = globalThis.URL.createObjectURL;
    const REVOKE = globalThis.URL.revokeObjectURL;
    let captured: Blob | undefined;
    globalThis.URL.createObjectURL = (blob: Blob | MediaSource) => {
      captured = blob as Blob;
      return "blob:x";
    };
    globalThis.URL.revokeObjectURL = () => {};
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    try {
      const out = await queryIpsStream(["10.0.0.0/29"], () => {});
      expect(out.csvDownloaded).toBe(true);
      expect(captured).toBeDefined();   // 先断言下载确实发生,再读 Blob 文本
      // 文本 = BOM + 表头行 + 数据行;数据行的首列是 ip,断言按 idx(= ip 尾数)排
      const parts = (await captured!.text()).split("\n");
      const ips = parts.slice(1, 5).map((l) => l.split(",")[0]);
      expect(ips).toEqual(["10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"]);
    } finally {
      globalThis.URL.createObjectURL = URL_CREATE;
      globalThis.URL.revokeObjectURL = REVOKE;
      clickSpy.mockRestore();
    }
  });

  it("csv mode: stream truncated before done → partial file sorted by idx, error_code stream_truncated (#495)", async () => {
    // 流在 done 之前断掉(代理截断/进程被杀):已到达的行仍按 idx 排
    // (缺 0、2,收拢为 1、3),错误码为哨兵 stream_truncated
    // (字段名以 StreamOutcome.error_code 为准,#495)。
    const n = TABLE_THRESHOLD + 4;
    const lines = [`{"type":"start","total":${n}}`];
    for (const i of [3, 1]) lines.push(fakeRow(i));   // 没有 done 事件
    const ndjson = lines.join("\n");
    const reader = (async function* () {
      yield new TextEncoder().encode(ndjson + "\n");
    })();
    fetchMock().mockResolvedValue({
      ok: true,
      body: { getReader: () => ({ read: () => reader.next() }) },
    });

    const URL_CREATE = globalThis.URL.createObjectURL;
    const REVOKE = globalThis.URL.revokeObjectURL;
    let captured: Blob | undefined;
    globalThis.URL.createObjectURL = (blob: Blob | MediaSource) => {
      captured = blob as Blob;
      return "blob:x";
    };
    globalThis.URL.revokeObjectURL = () => {};
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    try {
      const out = await queryIpsStream(["10.0.0.0/29"], () => {});
      expect(out.error_code).toBe("stream_truncated");
      expect(out.csvDownloaded).toBe(true);
      expect(captured).toBeDefined();
      const ips = (await captured!.text()).split("\n").slice(1, 3).map((l) => l.split(",")[0]);
      expect(ips).toEqual(["10.0.0.1", "10.0.0.3"]);
    } finally {
      globalThis.URL.createObjectURL = URL_CREATE;
      globalThis.URL.revokeObjectURL = REVOKE;
      clickSpy.mockRestore();
    }
  });

  it("done surfaces invalid_lines and ignores ipv6_unsupported (v6 supported)", async () => {
    const ndjson = [
      `{"type":"start","total":1}`,
      `{"type":"row","idx":0,"result":{"ip":"8.8.8.8"}}`,
      `{"type":"done","invalid_lines":2,"ipv6_unsupported":1}`,
    ].join("\n");
    const reader = (async function* () {
      yield new TextEncoder().encode(ndjson + "\n");
    })();
    fetchMock().mockResolvedValue({
      ok: true,
      body: { getReader: () => ({ read: () => reader.next() }) },
    });
    const out = await queryIpsStream(["8.8.8.8"], () => {});
    expect(out.invalidLines).toBe(2);
    expect(out).not.toHaveProperty("ipv6Unsupported");
  });

  it("done surfaces error into outcome", async () => {
    const ndjson = [
      `{"type":"start","total":2}`,
      `{"type":"row","idx":0,"result":{"ip":"8.8.8.8"}}`,
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0,"error":"boom"}`,
    ].join("\n");
    const reader = (async function* () {
      yield new TextEncoder().encode(ndjson + "\n");
    })();
    fetchMock().mockResolvedValue({
      ok: true,
      body: { getReader: () => ({ read: () => reader.next() }) },
    });

    const out = await queryIpsStream(["8.8.8.8"], () => {});
    expect(out.error).toBe("boom");
  });

  // U1:backend done 事件带 code(internal)时透传 error_code 供视图层 i18n
  it("done.error + code → outcome.error_code passthrough (U1)", async () => {
    const ndjson = [
      `{"type":"start","total":2}`,
      `{"type":"row","idx":0,"result":{"ip":"8.8.8.8"}}`,
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0,"error":"boom","code":"internal"}`,
    ].join("\n");
    const reader = (async function* () {
      yield new TextEncoder().encode(ndjson + "\n");
    })();
    fetchMock().mockResolvedValue({
      ok: true,
      body: { getReader: () => ({ read: () => reader.next() }) },
    });

    const out = await queryIpsStream(["8.8.8.8"], () => {});
    expect(out.error).toBe("boom");
    expect(out.error_code).toBe("internal");
  });

  // #2243:整条流总时长帽到点,服务端发 done-error(code=total_deadline)
  // 收尾——读侧透传,读法与 U1 同路;done 键集不变,StreamEvent 不动。
  it("#2243:done code total_deadline → outcome.error_code 透传", async () => {
    const ndjson = [
      `{"type":"start","total":2}`,
      `{"type":"row","idx":0,"result":{"ip":"8.8.8.8"}}`,
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0,"error":"stream exceeded total time cap","code":"total_deadline"}`,
    ].join("\n");
    const reader = (async function* () {
      yield new TextEncoder().encode(ndjson + "\n");
    })();
    fetchMock().mockResolvedValue({
      ok: true,
      body: { getReader: () => ({ read: () => reader.next() }) },
    });

    const out = await queryIpsStream(["8.8.8.8"], () => {});
    expect(out.error_code).toBe("total_deadline");
  });

  it("clean EOF without done → error 'stream ended before done'", async () => {
    // 代理截断/进程被杀的干净关闭: start+row 已到但 done 永不到来
    const ndjson = [
      `{"type":"start","total":2}`,
      `{"type":"row","idx":0,"result":{"ip":"8.8.8.8"}}`,
    ].join("\n");
    const reader = (async function* () {
      yield new TextEncoder().encode(ndjson + "\n");
    })();
    fetchMock().mockResolvedValue({
      ok: true,
      body: { getReader: () => ({ read: () => reader.next() }) },
    });

    const out = await queryIpsStream(["8.8.8.8", "1.1.1.1"], () => {});
    expect(out.error).toBe("stream ended before done");
    expect(out.error_code).toBe("stream_truncated");   // U1:哨兵码供视图层 i18n
  });

  // U1:连接守卫超时的 AbortError 转结构化 ApiError(code=timeout),供横幅 i18n
  it("connect timeout abort → structured code 'timeout' (U1)", async () => {
    vi.useFakeTimers();
    try {
      fetchMock().mockImplementation((_url: string, init?: RequestInit) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () =>
            reject(new DOMException("Aborted", "AbortError")));
        }),
      );
      const p = queryIpsStream(["8.8.8.8"], () => {});
      const assertion = p.then(
        () => { throw new Error("expected rejection"); },
        (e: unknown) => {
          const err = e as ApiError;
          expect(err).toBeInstanceOf(Error);
          expect(err.code).toBe("timeout");
          expect(err.status).toBe(0);
        },
      );
      await vi.advanceTimersByTimeAsync(30_000);   // streamFetchTimeout connectMs
      await assertion;
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("apiError status attachment (review #10)", () => {
  beforeEach(() => {
    installFetchMock();
  });

  it("getDbStatus throws an error carrying status + envelope code (信封即真相,无 reason 头)", async () => {
    fetchMock().mockResolvedValue(
      new Response(
        JSON.stringify({ error: { code: "warming", message: "database is warming up", retry_after: 30 } }),
        { status: 503, headers: { "Content-Type": "application/json" } },
      ),
    );
    const err = (await getDbStatus().then(() => null, (e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(Error);
    expect(err.status).toBe(503);
    expect(err.code).toBe("warming");
    expect(err.reason).toBe("warming");   // 过渡兼容:reason 同 code
    expect(err.message).toBe("database is warming up");
  });

  it("400 invalid_ip envelope → code/status/message 齐上", async () => {
    fetchMock().mockResolvedValue(
      new Response(
        JSON.stringify({ error: { code: "invalid_ip", message: "not a valid IP: foo" } }),
        { status: 400, headers: { "Content-Type": "application/json" } },
      ),
    );
    const err = (await getDbStatus().then(() => null, (e: unknown) => e)) as ApiError;
    expect(err.status).toBe(400);
    expect(err.code).toBe("invalid_ip");
    expect(err.message).toBe("not a valid IP: foo");
  });

  // P2-2(#1377 评审)——HTTP 403 key_type_disabled 的真实信封形状:key_type 在
  // detail 里(#1371 约定),apiError 读 env?.detail?.key_type;读错时静默退
  // 通用句,这里钉住解析。
  it("403 key_type_disabled envelope → detail.key_type lands on err.key_type", async () => {
    fetchMock().mockResolvedValue(
      new Response(
        JSON.stringify({ error: { code: "key_type_disabled", message: "URL lookups are disabled", detail: { key_type: "url" } } }),
        { status: 403, headers: { "Content-Type": "application/json" } },
      ),
    );
    const err = (await getDbStatus().then(() => null, (e: unknown) => e)) as ApiError;
    expect(err.key_type).toBe("url");
    expect(err.status).toBe(403);
    expect(err.code).toBe("key_type_disabled");
    expect(err.message).toBe("URL lookups are disabled");
  });

  it("falls back and still carries status when the body is not JSON", async () => {
    fetchMock().mockResolvedValue(
      new Response("gateway hiccup", { status: 502 }),
    );
    const err = (await getDbStatus().then(() => null, (e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(Error);
    expect(err.status).toBe(502);
  });
});


// #486 收编:「回 401 踢回登录」判定唯一入口。此前 13 处手抄
// `(e as ApiError).status === 401`,只有 1 处有测试;守卫测试另见
// conventions.test.ts(源码文本巡检)。
describe("isUnauthorized(401 判定唯一入口,#486)", () => {
  it("status=401 的错误对象 → true(真 ApiError 与裸形状同判)", () => {
    const real = new Error("Not authenticated") as ApiError;
    real.status = 401;
    expect(isUnauthorized(real)).toBe(true);
    expect(isUnauthorized({ status: 401 })).toBe(true);
  });

  it("403 及其他 status → false(踢登录只认 401)", () => {
    expect(isUnauthorized({ status: 403 })).toBe(false);
    expect(isUnauthorized({ status: 500 })).toBe(false);
    expect(isUnauthorized({ status: 0 })).toBe(false);
  });

  it("普通错误/非对象 → false,不炸(null/undefined/字符串/数字)", () => {
    expect(isUnauthorized(new Error("plain"))).toBe(false);
    expect(isUnauthorized({})).toBe(false);
    expect(isUnauthorized(null)).toBe(false);
    expect(isUnauthorized(undefined)).toBe(false);
    expect(isUnauthorized("401")).toBe(false);
    expect(isUnauthorized(401)).toBe(false);
  });
});

describe("queryIpsStream onRow (#827 streaming rows)", () => {
  beforeEach(() => {
    installFetchMock();
    (globalThis as { EventSource?: unknown }).EventSource = vi.fn(() => ({ close: () => {} }));
  });

  it("table mode: onRow fires per row event in arrival order; outcome still idx-sorted", async () => {
    const ndjson = [
      `{"type":"start","total":2}`,
      `{"type":"row","idx":1,"result":{"ip":"1.1.1.1"}}`,
      `{"type":"row","idx":0,"result":{"ip":"8.8.8.8"}}`,
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0}`,
    ].join("\n");
    const reader = (async function* () {
      for (const line of ndjson.split("\n")) yield new TextEncoder().encode(line + "\n");
    })();
    fetchMock().mockResolvedValue({
      ok: true,
      body: { getReader: () => ({ read: () => reader.next() }) },
    });

    const seen: { idx: number; ip: string }[] = [];
    // #678 起 onRow/result 面是 RowResult 并集,IP 行取 ip 前先窄化
    const out = await queryIpsStream(["8.8.8.8", "1.1.1.1"], () => {}, (idx, r) => seen.push({ idx, ip: "ip" in r ? r.ip : "" }));
    expect(seen).toEqual([{ idx: 1, ip: "1.1.1.1" }, { idx: 0, ip: "8.8.8.8" }]);   // 到达序
    expect(out.results.map((r) => ("ip" in r ? r.ip : ""))).toEqual(["8.8.8.8", "1.1.1.1"]); // 返回值仍按 idx
  });

  it("csv mode: onRow is never invoked (no table to stream into)", async () => {
    const n = TABLE_THRESHOLD + 1;
    const lines = [`{"type":"start","total":${n}}`];
    for (let i = 0; i < n; i++) {
      const r = { ip: `10.0.0.${i}`, country: { value: "", confidence: 0, algorithm: "", sources: [] },
        city: { value: "", confidence: 0, algorithm: "", sources: [] },
        asn: { value: 0, confidence: 0, algorithm: "", sources: [] },
        as_name: { value: "", confidence: 0, algorithm: "", sources: [] },
        ip_range: { value: "", confidence: 0, algorithm: "", sources: [] },
        is_isp: false, classifications: {} };
      lines.push(`{"type":"row","idx":${i},"result":${JSON.stringify(r)}}`);
    }
    lines.push(`{"type":"done","invalid_lines":0,"ipv6_unsupported":0}`);
    const ndjson = lines.join("\n");
    const reader = (async function* () {
      yield new TextEncoder().encode(ndjson + "\n");
    })();
    fetchMock().mockResolvedValue({
      ok: true,
      body: { getReader: () => ({ read: () => reader.next() }) },
    });

    const URL_CREATE = globalThis.URL.createObjectURL;
    const REVOKE = globalThis.URL.revokeObjectURL;
    globalThis.URL.createObjectURL = () => "blob:x";
    globalThis.URL.revokeObjectURL = () => {};
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const onRow = vi.fn();
    try {
      const out = await queryIpsStream(["10.0.0.0/20"], () => {}, onRow);
      expect(out.csvDownloaded).toBe(true);
      expect(onRow).not.toHaveBeenCalled();
    } finally {
      globalThis.URL.createObjectURL = URL_CREATE;
      globalThis.URL.revokeObjectURL = REVOKE;
      clickSpy.mockRestore();
    }
  });
});

// ── #678 切法一 F1a:非 IP 键(docs/reports/2026-12-07-day-batch/678-nonip-keys/cut1/api-contract.md)──
describe("#678 切法一 F1a:非 IP 键", () => {
  beforeEach(() => {
    installFetchMock();
    (globalThis as { EventSource?: unknown }).EventSource = vi.fn(() => ({ close: () => {} }));
  });

  const fakeIpLine = (idx: number) => {
    const r = { ip: `10.0.0.${idx}`, country: { value: "", confidence: 0, algorithm: "", sources: [] },
      city: { value: "", confidence: 0, algorithm: "", sources: [] },
      asn: { value: 0, confidence: 0, algorithm: "", sources: [] },
      as_name: { value: "", confidence: 0, algorithm: "", sources: [] },
      ip_range: { value: "", confidence: 0, algorithm: "", sources: [] },
      is_isp: false, classifications: {} };
    return `{"type":"row","idx":${idx},"result":${JSON.stringify(r)}}`;
  };
  const obsLine = (idx: number, key_type: string, key: string) =>
    `{"type":"row","idx":${idx},"result":${JSON.stringify({ key, key_type, raw: key, classifications: {}, attributes: {}, error: null })}}`;

  const streamMock = (ndjson: string) => {
    const reader = (async function* () {
      for (const line of ndjson.split("\n")) yield new TextEncoder().encode(line + "\n");
    })();
    fetchMock().mockResolvedValue({
      ok: true,
      body: { getReader: () => ({ read: () => reader.next() }) },
    });
  };

  it("isObservableResult 两侧:IP 行 false / 非 IP 行 true(判别字段 key_type)", () => {
    const ipRow: RowResult = {
      ip: "8.8.8.8",
      country: { value: "", confidence: 0, algorithm: "", sources: [] },
      city: { value: "", confidence: 0, algorithm: "", sources: [] },
      asn: { value: 0, confidence: 0, algorithm: "", sources: [] },
      as_name: { value: "", confidence: 0, algorithm: "", sources: [] },
      ip_range: { value: "", confidence: 0, algorithm: "", sources: [] },
      is_isp: false,
      classifications: {},
    };
    const obsRow: RowResult = { key: "evil.com", key_type: "domain", raw: "evil.com", classifications: {}, error: null };
    expect(isObservableResult(ipRow)).toBe(false);
    expect(isObservableResult(obsRow)).toBe(true);
  });

  it("混合批 table 模式:observable 行按 idx 进 results,done.recognized 读入", async () => {
    streamMock([
      `{"type":"start","total":3}`,
      fakeIpLine(0),
      obsLine(1, "domain", "evil.com"),
      obsLine(2, "url", "http://evil.com/payload"),
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0,"recognized":2}`,
    ].join("\n"));

    const out = await queryIpsStream(["8.8.8.8", "evil.com", "http://evil.com/payload"], () => {});
    expect(out.recognized).toBe(2);
    expect(out.results.length).toBe(3);
    expect(isObservableResult(out.results[0])).toBe(false);   // IP 行透传
    expect((out.results[0] as { ip: string }).ip).toBe("10.0.0.0");
    expect(isObservableResult(out.results[1])).toBe(true);
    expect((out.results[1] as ObservableResult).key).toBe("evil.com");
    expect((out.results[1] as ObservableResult).key_type).toBe("domain");
    expect(isObservableResult(out.results[2])).toBe(true);
    expect((out.results[2] as ObservableResult).key_type).toBe("url");
  });

  it("#991 评审 P2-a:done.csv_truncated_lines 读入 outcome.csvTruncatedLines", async () => {
    streamMock([
      `{"type":"start","total":1}`,
      fakeIpLine(0),
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0,"csv_truncated_lines":3}`,
    ].join("\n"));

    const out = await queryIpsStream(["10.0.0.0"], () => {});
    expect(out.csvTruncatedLines).toBe(3);
  });

  it("#991:纯单列批 done 不带 csv_truncated_lines → outcome.csvTruncatedLines 为 undefined", async () => {
    streamMock([
      `{"type":"start","total":1}`,
      fakeIpLine(0),
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0}`,
    ].join("\n"));

    const out = await queryIpsStream(["10.0.0.0"], () => {});
    expect(out.csvTruncatedLines).toBeUndefined();
  });

  // #1372:站点级类型开关拦下的行数 >0 才进 done(接口约定:插在
  // csv_truncated_lines 之后);纯 IP 批不带此键 → undefined(字节不变)
  it("#1372:done.key_type_disabled 读入 outcome.keyTypeDisabledLines", async () => {
    streamMock([
      `{"type":"start","total":1}`,
      fakeIpLine(0),
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0,"csv_truncated_lines":2,"key_type_disabled":3}`,
    ].join("\n"));

    const out = await queryIpsStream(["10.0.0.0"], () => {});
    expect(out.keyTypeDisabledLines).toBe(3);
  });

  it("#1372:done 不带 key_type_disabled → outcome.keyTypeDisabledLines 为 undefined", async () => {
    streamMock([
      `{"type":"start","total":1}`,
      fakeIpLine(0),
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0}`,
    ].join("\n"));

    const out = await queryIpsStream(["10.0.0.0"], () => {});
    expect(out.keyTypeDisabledLines).toBeUndefined();
  });

  it("纯 IP 批:done 不带 recognized → outcome.recognized 为 undefined(IP 批字节不变)", async () => {
    streamMock([
      `{"type":"start","total":1}`,
      fakeIpLine(0),
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0}`,
    ].join("\n"));

    const out = await queryIpsStream(["10.0.0.0"], () => {});
    expect(out.recognized).toBeUndefined();
    expect(isObservableResult(out.results[0])).toBe(false);
  });

  it("csv 混合批:导出带 type 列,IP 行 type 字段留空、非 IP 行第 2 列 key_type", async () => {
    const n = TABLE_THRESHOLD + 2;
    streamMock([
      `{"type":"start","total":${n}}`,
      fakeIpLine(0),
      obsLine(1, "hash", "d41d8cd98f00b204e9800998ecf8427e"),
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0,"recognized":1}`,
    ].join("\n"));

    const URL_CREATE = globalThis.URL.createObjectURL;
    const REVOKE = globalThis.URL.revokeObjectURL;
    let captured: Blob | undefined;
    globalThis.URL.createObjectURL = (blob: Blob | MediaSource) => {
      captured = blob as Blob;
      return "blob:x";
    };
    globalThis.URL.revokeObjectURL = () => {};
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    try {
      const out = await queryIpsStream(["10.0.0.0", "d41d8cd98f00b204e9800998ecf8427e"], () => {});
      expect(out.csvDownloaded).toBe(true);
      const content = await captured!.text();
      // 头第 2 列 type(紧跟 ip);#1488:IP 行 ip 列带值、type 列留空;哈希行第 2 列 hash
      expect(content).toContain("ip,type,asn,country,as_name");
      expect(content).toContain("\n10.0.0.0,,");
      expect(content).toContain("\nd41d8cd98f00b204e9800998ecf8427e,hash,");
    } finally {
      globalThis.URL.createObjectURL = URL_CREATE;
      globalThis.URL.revokeObjectURL = REVOKE;
      clickSpy.mockRestore();
    }
  });

  // #1488:流式 CSV 模式同真解析器逐列断言(IP 行 ip 列带值、type 列留空;
  // 行列数 = 表头列数)。不能用 split(","),值可含引号包裹的逗号。
  it("csv 混合批:RFC 4180 解析器断言 IP 行第 1 列 = ip、第 2 列空(#1488)", async () => {
    const n = TABLE_THRESHOLD + 2;
    streamMock([
      `{"type":"start","total":${n}}`,
      fakeIpLine(0),
      obsLine(1, "domain", "example.com"),
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0,"recognized":1}`,
    ].join("\n"));

    const URL_CREATE = globalThis.URL.createObjectURL;
    const REVOKE = globalThis.URL.revokeObjectURL;
    let captured: Blob | undefined;
    globalThis.URL.createObjectURL = (blob: Blob | MediaSource) => {
      captured = blob as Blob;
      return "blob:x";
    };
    globalThis.URL.revokeObjectURL = () => {};
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const parseCsvLine = (line: string): string[] => {
      const out: string[] = [];
      let cur = "";
      let inQ = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (inQ) {
          if (ch === '"') {
            if (line[i + 1] === '"') { cur += '"'; i++; } else inQ = false;
          } else cur += ch;
        } else if (ch === '"') inQ = true;
        else if (ch === ",") { out.push(cur); cur = ""; }
        else cur += ch;
      }
      out.push(cur);
      return out;
    };
    try {
      const out = await queryIpsStream(["10.0.0.0", "example.com"], () => {});
      expect(out.csvDownloaded).toBe(true);
      const content = await captured!.text();
      // 去 BOM(测试环境的 Blob.text() 可能丢 BOM,故有则去之);第一行后
      // 紧跟署名段与否不影响数据行查找。
      const lines = content.replace(/^\uFEFF/, "").split("\n");
      const headerCols = parseCsvLine(lines[0]);
      const ipRow = parseCsvLine(lines.find((l) => l.startsWith("10.0.0.0"))!);
      const domRow = parseCsvLine(lines.find((l) => l.startsWith("example.com"))!);
      expect(headerCols[0]).toBe("ip");
      expect(headerCols[1]).toBe("type");
      expect(ipRow[0]).toBe("10.0.0.0");
      expect(ipRow[1]).toBe("");
      expect(domRow[0]).toBe("example.com");
      expect(domRow[1]).toBe("domain");
      expect(ipRow.length).toBe(headerCols.length);
      expect(domRow.length).toBe(headerCols.length);
    } finally {
      globalThis.URL.createObjectURL = URL_CREATE;
      globalThis.URL.revokeObjectURL = REVOKE;
      clickSpy.mockRestore();
    }
  });

  it("csv 混合批:哈希行带 conclusion → verdict 列=结论、verdict_confidence 留空(#1041)", async () => {
    const n = TABLE_THRESHOLD + 2;
    const hashResult = {
      key: "d41d8cd98f00b204e9800998ecf8427e", key_type: "hash",
      raw: "d41d8cd98f00b204e9800998ecf8427e",
      classifications: {
        c2_server: {
          type: "c2_server", verdict: "malicious", detected: true, confidence: null,
          algorithm: "none", corroborated: false, reporter_total: 1,
          verdict_conflict: false, has_archive: false, malware_names: [],
          details: [], sources: [],
        },
      },
      attributes: {},
      conclusion: "malicious", reporting_source_count: 1, error: null,
    };
    streamMock([
      `{"type":"start","total":${n}}`,
      fakeIpLine(0),
      `{"type":"row","idx":1,"result":${JSON.stringify(hashResult)}}`,
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0,"recognized":1}`,
    ].join("\n"));

    const URL_CREATE = globalThis.URL.createObjectURL;
    const REVOKE = globalThis.URL.revokeObjectURL;
    let captured: Blob | undefined;
    globalThis.URL.createObjectURL = (blob: Blob | MediaSource) => {
      captured = blob as Blob;
      return "blob:x";
    };
    globalThis.URL.revokeObjectURL = () => {};
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    try {
      const out = await queryIpsStream(["10.0.0.0", "d41d8cd98f00b204e9800998ecf8427e"], () => {});
      expect(out.csvDownloaded).toBe(true);
      const content = await captured!.text();
      const header = content.split("\n")[0].split(",");
      const row = content.split("\n").find((l) => l.startsWith("d41d8cd98f00b204e9800998ecf8427e"))!.split(",");
      expect(row[header.indexOf("verdict")]).toBe("malicious");
      expect(row[header.indexOf("verdict_confidence")]).toBe("");
    } finally {
      globalThis.URL.createObjectURL = URL_CREATE;
      globalThis.URL.revokeObjectURL = REVOKE;
      clickSpy.mockRestore();
    }
  });
  // #1017 修批评审 P1-1:csv 模式(>5 万行)是用户拿到的唯一一份导出,
  // 也要带署名;行带本源证据 → Blob 文本末行是署名行(补齐到表头列数)。
  it("csv 模式署名:行带 ransomware_live 证据 → 表头后一行与末行都是补齐列数的 Source 行(#1079 头尾各一份)", async () => {
    const n = TABLE_THRESHOLD + 2;
    const rwRow = {
      ip: "10.0.0.7",
      country: { value: "", confidence: 0, algorithm: "", sources: [] },
      city: { value: "", confidence: 0, algorithm: "", sources: [] },
      asn: { value: 0, confidence: 0, algorithm: "", sources: [] },
      as_name: { value: "", confidence: 0, algorithm: "", sources: [] },
      ip_range: { value: "", confidence: 0, algorithm: "", sources: [] },
      is_isp: false,
      classifications: {
        blacklist: {
          type: "blacklist", verdict: "malicious", detected: true, confidence: 80,
          algorithm: "logodds", corroborated: false, reporter_total: 1,
          verdict_conflict: false, has_archive: false, malware_names: [],
          details: [{ source: "ransomware_live", verdict: "malicious", reliability: 0.9 }],
          sources: [{ source: "ransomware_live", value: "10.0.0.7", reliability: 0.9, authoritative: true }],
        },
      },
    };
    streamMock([
      `{"type":"start","total":${n}}`,
      `{"type":"row","idx":0,"result":${JSON.stringify(rwRow)}}`,
      obsLine(1, "hash", "d41d8cd98f00b204e9800998ecf8427e"),
      `{"type":"done","invalid_lines":0,"ipv6_unsupported":0,"recognized":1}`,
    ].join("\n"));

    const URL_CREATE = globalThis.URL.createObjectURL;
    const REVOKE = globalThis.URL.revokeObjectURL;
    let captured: Blob | undefined;
    globalThis.URL.createObjectURL = (blob: Blob | MediaSource) => {
      captured = blob as Blob;
      return "blob:x";
    };
    globalThis.URL.revokeObjectURL = () => {};
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    try {
      const out = await queryIpsStream(["10.0.0.7", "d41d8cd98f00b204e9800998ecf8427e"], () => {});
      expect(out.csvDownloaded).toBe(true);
      const content = await captured!.text();
      const lines = content.split("\n");
      // 末行 = 署名行(混合批 → type+popular_host 列头 31 列,后补 29 个空单元格)
      const attributionLine =
        `Source: Ransomware.live,https://www.ransomware.live${",".repeat(CSV_HEADER_WITH_TYPE.trim().split(",").length - 2)}`;
      expect(lines[lines.length - 1]).toBe(attributionLine);
      // #1079 评审批 P1:流式路径头部也写一份——表头行(lines[0],带 BOM)之后、第一条数据行之前
      expect(lines[1]).toBe(attributionLine);
      expect(lines[2]).toContain("10.0.0.7,");
      // 末行前一行仍是数据行
      expect(lines[lines.length - 2]).toContain("d41d8cd98f00b204e9800998ecf8427e,hash,");
    } finally {
      globalThis.URL.createObjectURL = URL_CREATE;
      globalThis.URL.revokeObjectURL = REVOKE;
      clickSpy.mockRestore();
    }
  });

  it("csv 纯 IP 批:导出头保持 master 原文(无 type 列)", async () => {
    const n = TABLE_THRESHOLD + 1;
    const fakeIpResult = (idx: number): LookupResult => ({
      ip: `10.0.0.${idx}`, country: { value: "", confidence: 0, algorithm: "", sources: [] },
      city: { value: "", confidence: 0, algorithm: "", sources: [] },
      asn: { value: 0, confidence: 0, algorithm: "", sources: [] },
      as_name: { value: "", confidence: 0, algorithm: "", sources: [] },
      ip_range: { value: "", confidence: 0, algorithm: "", sources: [] },
      is_isp: false, classifications: {} });
    const fixtures = Array.from({ length: n }, (_, i) => fakeIpResult(i % 256));
    const lines = [`{"type":"start","total":${n}}`];
    for (let i = 0; i < n; i++)
      lines.push(`{"type":"row","idx":${i},"result":${JSON.stringify(fixtures[i])}}`);
    lines.push(`{"type":"done","invalid_lines":0,"ipv6_unsupported":0}`);
    streamMock(lines.join("\n"));

    const URL_CREATE = globalThis.URL.createObjectURL;
    const REVOKE = globalThis.URL.revokeObjectURL;
    let captured: Blob | undefined;
    globalThis.URL.createObjectURL = (blob: Blob | MediaSource) => {
      captured = blob as Blob;
      return "blob:x";
    };
    globalThis.URL.revokeObjectURL = () => {};
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    try {
      const out = await queryIpsStream(["10.0.0.0"], () => {});
      expect(out.csvDownloaded).toBe(true);
      // jsdom 的 Blob.text() 会丢 BOM(jsdom 已知怪癖),BOM 归 ExportCsv.test.ts
      // 的字符串路径钉;这里只钉「纯 IP 批头不带 type 列」。
      const content = await captured!.text();
      expect(content.startsWith("ip,asn,country")).toBe(true);
      expect(content).not.toContain("ip,type,");
      // 无本源证据 → 无署名行(P1-1:csv 模式与表格模式同一契约)
      expect(content).not.toContain("Source:");
      // #1488 评审 P1-1:纯 IP 大批逐字节钉住——去 BOM 后整段 = 头 +
      // 逐行 buildCsvRow + 尾换行(流式路径的插入/摘掉往返不得改变字节);
      // 若逆函数回归失效(如变回行首剥格),此断言必红。
      const stripped = content.startsWith("\uFEFF") ? content.slice(1) : content;
      expect(stripped).toBe(
        CSV_HEADER + fixtures.map(buildCsvRow).join("\n") + "\n");
    } finally {
      globalThis.URL.createObjectURL = URL_CREATE;
      globalThis.URL.revokeObjectURL = REVOKE;
      clickSpy.mockRestore();
    }
  });

  it("lookupKey 请求路径与查询参数编码(带演示守卫头)", async () => {
    fetchMock().mockResolvedValue({
      ok: true,
      json: async () => ({
        key: { type: "domain", value: "evil.com", raw: "evil.com" },
        result: { key: "evil.com", key_type: "domain", raw: "evil.com", classifications: {}, error: null },
        related: [],
        resolver: { configured: false, reachable: null },
      }),
    });

    const r = await lookupKey("evil.com");
    expect(r.key.value).toBe("evil.com");
    expect(fetchMock().mock.calls[0][0]).toBe("/api/lookup?q=evil.com");
    expect(fetchMock().mock.calls[0][1].headers["x-ipradar-client"]).toBe("web");

    await lookupKey("http://evil.com/a b?q=1");
    expect(fetchMock().mock.calls[1][0]).toBe(
      "/api/lookup?q=" + encodeURIComponent("http://evil.com/a b?q=1"),
    );
  });

  it("lookupKey 400 invalid_key → 错误对象带 status + code", async () => {
    fetchMock().mockResolvedValue(
      new Response(
        JSON.stringify({ error: { code: "invalid_key", message: "not a recognizable key" } }),
        { status: 400, headers: { "Content-Type": "application/json" } },
      ),
    );
    const err = (await lookupKey("???").then(() => null, (e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(Error);
    expect(err.status).toBe(400);
    expect(err.code).toBe("invalid_key");
    expect(err.message).toBe("not a recognizable key");
  });
});
