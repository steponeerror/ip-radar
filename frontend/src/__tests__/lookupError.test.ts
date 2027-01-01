import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { errorToBanner, outcomeToBanner } from "../lib/lookupError";
import type { ApiError } from "../api";

const apiErr = (partial: Partial<ApiError> & { message: string }) =>
  Object.assign(new Error(partial.message), partial) as ApiError;

describe("errorToBanner (U1 错误映射)", () => {
  it("429 rate_limited → i18n 键 + retry_after,信封 message 不作次要行", () => {
    const b = errorToBanner(
      apiErr({ message: "rate limit exceeded", status: 429, code: "rate_limited", retry_after: 30 }),
      "lookup.queryFailed",
    );
    expect(b).toEqual({ key: "lookup.error.rate_limited", retryAfter: 30 });
  });

  it("前端超时哨兵 code=timeout → timeout 键,无冗余 detail", () => {
    const b = errorToBanner(
      apiErr({ message: "Request timed out (120s idle)", status: 0, code: "timeout" }),
      "lookup.queryFailed",
    );
    expect(b).toEqual({ key: "lookup.error.timeout" });
  });

  it("422 validation_error → validation_error 键,无冗余 detail", () => {
    const b = errorToBanner(
      apiErr({ message: "request validation failed", status: 422, code: "validation_error" }),
      "lookup.queryFailed",
    );
    expect(b).toEqual({ key: "lookup.error.validation_error" });
  });

  it("400 bad_request → bad_request 键(HTTP phrase 与文案重复,无 detail)", () => {
    const b = errorToBanner(
      apiErr({ message: "Bad Request", status: 400, code: "bad_request" }),
      "lookup.queryFailed",
    );
    expect(b).toEqual({ key: "lookup.error.bad_request" });
  });

  // #1769:全局上传体帽超限 413 → 主行复用 fileUpload.tooLarge(与前端
  // 预检同文案),信封 message 冗余不上次要行
  it("413 payload_too_large → fileUpload.tooLarge 键,无冗余 detail", () => {
    const b = errorToBanner(
      apiErr({ message: "Request body exceeds 16MB limit", status: 413, code: "payload_too_large" }),
      "lookup.queryFailed",
    );
    expect(b).toEqual({ key: "fileUpload.tooLarge" });
  });

  it("400 invalid_ip → invalid_ip 键,保留含具体 IP 的 message 作次要行", () => {
    const b = errorToBanner(
      apiErr({ message: "not a valid IP: 999.1.1.1", status: 400, code: "invalid_ip" }),
      "lookup.queryFailed",
    );
    expect(b).toEqual({ key: "lookup.error.invalid_ip", detail: "not a valid IP: 999.1.1.1" });
  });

  // #678 切法一(契约 §3):单键查询认不出来的键;message 带原串,保留次要行
  it("400 invalid_key → invalid_key 键,保留含原串的 message 作次要行", () => {
    const b = errorToBanner(
      apiErr({ message: "unrecognized key: ???", status: 400, code: "invalid_key" }),
      "lookup.queryFailed",
    );
    expect(b).toEqual({ key: "lookup.error.invalid_key", detail: "unrecognized key: ???" });
  });

  // #1372:查询类型被站点管理员关闭的 403;类型名进主行 {type} 占位(词条与
  // 页签/开关名同源),message 写明哪一类被关,照 invalid_ip 保留次要行
  it("403 key_type_disabled → 类型名词条填占位 + message 保留作次要行", () => {
    const b = errorToBanner(
      apiErr({ message: "url queries are disabled by the site administrator", status: 403, code: "key_type_disabled", key_type: "url" }),
      "lookup.queryFailed",
    );
    expect(b).toEqual({
      key: "lookup.error.keyTypeDisabled",
      typeKey: "sources.keys.typeUrl",
      detail: "url queries are disabled by the site administrator",
    });
  });

  it("403 key_type_disabled 的 key_type 缺席或非法 → 退通用句(不猜类型)", () => {
    const missing = errorToBanner(
      apiErr({ message: "queries are disabled", status: 403, code: "key_type_disabled" }),
      "lookup.queryFailed",
    );
    expect(missing.key).toBe("lookup.error.keyTypeDisabledGeneric");
    expect(missing.typeKey).toBeUndefined();
    const invalid = errorToBanner(
      apiErr({ message: "queries are disabled", status: 403, code: "key_type_disabled", key_type: "ipv4" }),
      "lookup.queryFailed",
    );
    expect(invalid.key).toBe("lookup.error.keyTypeDisabledGeneric");
    expect(invalid.typeKey).toBeUndefined();
  });

  it("未映射码(warming)与裸 Error → fallback 键 + message 次要行", () => {
    expect(
      errorToBanner(
        apiErr({ message: "database is warming up", status: 503, code: "warming" }),
        "lookup.queryFailed",
      ),
    ).toEqual({ key: "lookup.queryFailed", detail: "database is warming up" });
    expect(errorToBanner(new Error("boom"), "lookup.uploadFailed")).toEqual({
      key: "lookup.uploadFailed",
      detail: "boom",
    });
  });

  it("retry_after 缺省或非正数不产出 retryAfter", () => {
    expect(
      errorToBanner(
        apiErr({ message: "rate limit exceeded", status: 429, code: "rate_limited" }),
        "lookup.queryFailed",
      ).retryAfter,
    ).toBeUndefined();
    expect(
      errorToBanner(
        apiErr({ message: "rate limit exceeded", status: 429, code: "rate_limited", retry_after: 0 }),
        "lookup.queryFailed",
      ).retryAfter,
    ).toBeUndefined();
  });
});

describe("outcomeToBanner (流式 done.error 映射)", () => {
  it("EOF 截断哨兵 → stream_truncated 键,前端哨兵串不上屏", () => {
    expect(
      outcomeToBanner(
        { error: "stream ended before done", error_code: "stream_truncated" },
        "lookup.queryFailed",
      ),
    ).toEqual({ key: "lookup.error.stream_truncated" });
  });

  it("#2243 done.code=total_deadline → 专门句键,信封串不上屏", () => {
    expect(
      outcomeToBanner(
        { error: "stream exceeded total time cap", error_code: "total_deadline" },
        "lookup.queryFailed",
      ),
    ).toEqual({ key: "lookup.error.total_deadline" });
  });

  it("backend done.error(internal)→ fallback 键 + 错误串次要行", () => {
    expect(outcomeToBanner({ error: "boom", error_code: "internal" }, "lookup.queryFailed")).toEqual({
      key: "lookup.queryFailed",
      detail: "boom",
    });
  });

  it("error 为空 → null", () => {
    expect(outcomeToBanner({ error: null, error_code: null }, "lookup.queryFailed")).toBeNull();
  });
});

// #678 F1b:invalid_key 两份 locale 句子钉死(文案来自任务书原文;
// parity.test 只比键集,不比句子内容)
describe("lookup.error.invalid_key locale 句子(#678 F1b)", () => {
  const readLocale = (name: string): Record<string, string> =>
    JSON.parse(readFileSync(join(import.meta.dirname, "../i18n/locales", name), "utf8"));

  it("en/zh 句子与任务书逐字一致", () => {
    expect(readLocale("en.json")["lookup.error.invalid_key"])
      .toBe("Unrecognized key: not an IP address, domain, URL or file hash");
    expect(readLocale("zh-CN.json")["lookup.error.invalid_key"])
      .toBe("认不出这个查询对象：它不是 IP、域名、URL 或文件哈希");
  });
});

// #1372:公开页单查 403 与批量提示的定稿句(决定记录「文案定稿」④⑤)——
// #2243:整条流总时长帽的两份 locale 句子钉死(不复用 lookup.error.timeout
// ——那描述的是前端 30s/120s 守卫;parity.test 只比键集,不比句子内容)
describe("lookup.error.total_deadline locale 句子(#2243)", () => {
  const readLocale = (name: string): Record<string, string> =>
    JSON.parse(readFileSync(join(import.meta.dirname, "../i18n/locales", name), "utf8"));

  it("en/zh 句子与任务书逐字一致", () => {
    expect(readLocale("en.json")["lookup.error.total_deadline"])
      .toBe("The query exceeded the total time cap (10 minutes) and was terminated early — try a smaller batch");
    expect(readLocale("zh-CN.json")["lookup.error.total_deadline"])
      .toBe("查询超过总时长上限（10 分钟），服务端已提前收尾，请缩小批量后重试");
  });
});

// 照 invalid_key 先例直接读 locale 逐字钉住,改词典即红。
describe("#1372 locale 句子(定稿④⑤ + 通用退路)", () => {
  const readLocale = (name: string): Record<string, string> =>
    JSON.parse(readFileSync(join(import.meta.dirname, "../i18n/locales", name), "utf8"));

  it("zh/en 单查横幅句与定稿④逐字一致(类型名走 {type}/{Type} 占位)", () => {
    expect(readLocale("zh-CN.json")["lookup.error.keyTypeDisabled"])
      .toBe("{type}查询已关闭：本站管理员暂停了这一类查询，可以改查 IP 或联系管理员。");
    expect(readLocale("en.json")["lookup.error.keyTypeDisabled"])
      .toBe("{Type} lookups are off: the site administrator paused this query type. Try an IP query or contact the administrator.");
  });

  it("zh/en 通用退路句(key_type 缺席/非法时不猜类型)", () => {
    expect(readLocale("zh-CN.json")["lookup.error.keyTypeDisabledGeneric"])
      .toBe("该类型的查询已关闭：本站管理员暂停了这一类查询，可以改查 IP 或联系管理员。");
    expect(readLocale("en.json")["lookup.error.keyTypeDisabledGeneric"])
      .toBe("This query type is off: the site administrator paused it. Try an IP query or contact the administrator.");
  });

  it("zh/en 批量跳过提示与定稿⑤逐字一致(不带类型名,只带行数)", () => {
    expect(readLocale("zh-CN.json")["csvExport.keyTypeDisabledLines"])
      .toBe("已跳过 {n} 行：该类型的查询已被站点管理员关闭。");
    expect(readLocale("en.json")["csvExport.keyTypeDisabledLines"])
      .toBe("Skipped {n} line(s): that query type is disabled by the site administrator.");
  });
});
