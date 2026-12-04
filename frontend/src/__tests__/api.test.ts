import { fetchMock, installFetchMock } from "../test/fetchMock";
import type { ApiError, LookupResult } from "../api";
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
} from "../api";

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
    expect(out.results.map((r) => r.ip)).toEqual(["8.8.8.8", "1.1.1.1"]); // idx order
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
    const out = await queryIpsStream(["8.8.8.8", "1.1.1.1"], () => {}, (idx, r) => seen.push({ idx, ip: r.ip }));
    expect(seen).toEqual([{ idx: 1, ip: "1.1.1.1" }, { idx: 0, ip: "8.8.8.8" }]);   // 到达序
    expect(out.results.map((r) => r.ip)).toEqual(["8.8.8.8", "1.1.1.1"]);           // 返回值仍按 idx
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
