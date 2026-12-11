import { describe, it, expect } from "vitest";
import type { ClassificationAssessment, LookupResult, ObservableResult } from "../../api";
import {
  kindOf, splitByKind, groupDomainUrl, urlParts, hashAlgo, firstLastSeen,
} from "../resultKinds";

// MergedField 字段工厂(与 ResultTable.test.tsx 同形;本文件只做纯函数断言,
// 不渲染组件,就地本地一份,不跨测试文件引依赖)。
const mf = <T,>(value: T, confidence = 95) => ({
  value, confidence, algorithm: "cascade" as const,
  sources: [{ source: "geo", value, reliability: 0.9, authoritative: true }],
});
const mkIp = (ip: string): LookupResult => ({
  ip, country: mf("US"), city: mf(""), asn: mf(15169),
  as_name: mf("Google"), ip_range: mf(""), is_isp: false, classifications: {},
});

// resultKinds.ts(#1018)纯函数单元测试:每个函数空 / 正常 / 解析不了各一条。
// 夹具与 ResultTable.test.tsx 同形(ObservableResult,契约 §2)。

const mkObs = (key: string, key_type: ObservableResult["key_type"]): ObservableResult => ({
  key,
  key_type,
  raw: key.toUpperCase(),
  classifications: {},
  error: null,
});

describe("kindOf", () => {
  it("IP 行 → ip;domain/url → domainUrl;hash → hash", () => {
    expect(kindOf(mkIp("8.8.8.8"))).toBe("ip");
    expect(kindOf(mkObs("evil.com", "domain"))).toBe("domainUrl");
    expect(kindOf(mkObs("http://x.test/", "url"))).toBe("domainUrl");
    expect(kindOf(mkObs("sha256:ab", "hash"))).toBe("hash");
  });
});

describe("splitByKind", () => {
  it("分流且各类内部保持原顺序;空批三组全空", () => {
    const empty = splitByKind([]);
    expect(empty).toEqual({ ip: [], domainUrl: [], hash: [] });
    const a = mkObs("a.com", "domain");
    const b = mkObs("http://b.test/", "url");
    const c = mkObs("sha256:ab", "hash");
    const out = splitByKind([mkIp("8.8.8.8"), a, c, b, a]);
    expect(out.domainUrl.map((r) => (r as ObservableResult).key)).toEqual(["a.com", "http://b.test/", "a.com"]);
    expect(out.hash.map((r) => (r as ObservableResult).key)).toEqual(["sha256:ab"]);
    expect(out.ip.map((r) => (r as LookupResult).ip)).toEqual(["8.8.8.8"]);
  });
});

describe("groupDomainUrl", () => {
  it("先域名后 URL 分组;只有一组时另一组为空", () => {
    const d = mkObs("a.com", "domain");
    const u = mkObs("http://b.test/", "url");
    const both = groupDomainUrl([u, d, u]);
    expect(both.domains.map((r) => r.key)).toEqual(["a.com"]);
    expect(both.urls.map((r) => r.key)).toEqual(["http://b.test/", "http://b.test/"]);
    expect(groupDomainUrl([d]).urls).toEqual([]);
  });
});

describe("urlParts", () => {
  it("解析不了返回 null", () => {
    expect(urlParts("not a url")).toBeNull();
    expect(urlParts("evil.com")).toBeNull();
  });
  it("主机 / 路径 / 查询串各就各位;查询串去头 ?,无查询为空串;路径空记 /", () => {
    expect(urlParts("https://cdn.example.net/a.js?x=1&y=2")).toEqual({
      host: "cdn.example.net", path: "/a.js", query: "x=1&y=2",
    });
    expect(urlParts("http://cdn.example.net")).toEqual({
      host: "cdn.example.net", path: "/", query: "",
    });
  });
});

describe("hashAlgo", () => {
  it("对不上已知前缀返回空串", () => {
    expect(hashAlgo("evil.com")).toBe("");
    expect(hashAlgo("crc32:abcd")).toBe("");
  });
  it("算法名转大写(四种已知前缀)", () => {
    expect(hashAlgo("sha256:d41d8cd9")).toBe("SHA256");
    expect(hashAlgo("md5:d41d8cd9")).toBe("MD5");
    expect(hashAlgo("sha1:d41d8cd9")).toBe("SHA1");
    expect(hashAlgo("sha512:d41d8cd9")).toBe("SHA512");
  });
});

describe("firstLastSeen", () => {
  it("无时间戳 → 双 null", () => {
    expect(firstLastSeen(mkObs("evil.com", "domain"))).toEqual({ first: null, last: null });
  });
  it("各组取最早首见 / 最晚末见,只留日期部分", () => {
    // 分类评查字段面照 api.ts ClassificationAssessment(必填字段全给,
    // 与 ResultTable.test.tsx 的 malBlacklist 夹具同形)
    const seenCa = (first: string | null, last: string | null): ClassificationAssessment => ({
      type: "blacklist", verdict: "malicious", detected: true, confidence: 80,
      algorithm: "logodds", corroborated: false, reporter_total: 1,
      verdict_conflict: false, has_archive: false, malware_names: [],
      details: [], sources: [],
      detail_first_seen: first, detail_last_seen: last,
    });
    const r: ObservableResult = {
      ...mkObs("evil.com", "domain"),
      classifications: {
        a: seenCa("2024-03-05T10:00:00Z", "2024-06-01T00:00:00Z"),
        b: seenCa("2024-01-01T00:00:00Z", "2024-05-20T00:00:00Z"),
      },
    };
    expect(firstLastSeen(r)).toEqual({ first: "2024-01-01", last: "2024-06-01" });
  });
});
