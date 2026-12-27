import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  isFamilyEntry, nextOffset, remaining,
  getReverseCooldown, setReverseCooldown, FAMILY_EXCLUDED,
} from "../reverseLookup";
import type { ReverseLookupResponse } from "../../api";

// #1033 K3:反查纯函数的钉子。nextOffset 用 limit 不用 returned(后端
// 「排除自己」在切页之后做,某页可能少回一条,backend/routers/query.py 同口径)。
const resp = (over: Partial<ReverseLookupResponse>): ReverseLookupResponse => ({
  mode: "family",
  group: { name: "Akira" },
  status: "ok",
  total: 53,
  offset: 0,
  limit: 50,
  returned: 49,
  items: [],
  sources: [],
  ...over,
});

describe("reverseLookup pure helpers", () => {
  it("isFamilyEntry:两个排除名单里的名字是 false(与 _revindex.py FAMILY_EXCLUDED 一致)", () => {
    expect(isFamilyEntry("unknown")).toBe(false);
    expect(isFamilyEntry("unknown_loader")).toBe(false);
    expect(isFamilyEntry("Akira")).toBe(true);
    expect(isFamilyEntry("unknown_loader.exe")).toBe(true);
  });

  // 排除名单前后端各抄一份(K3 修批 P2-8),哪边加了名字另一边不会跟着变 ——
  // 直接读后端源文件逐个比(先例:warmReasonNail.test.ts 跨栈读 _coldstart.py)
  it("FAMILY_EXCLUDED 与后端 _revindex.py 对拍(逐个名字)", async () => {
    const { readFileSync } = await import("node:fs");
    const { dirname, join } = await import("node:path");
    const { fileURLToPath } = await import("node:url");
    // __tests__ → components → src → frontend → 仓根
    const root = join(dirname(fileURLToPath(import.meta.url)), "../../../..");
    const src = readFileSync(join(root, "backend/ipdb/_revindex.py"), "utf8");
    const m = src.match(/FAMILY_EXCLUDED[^=]*=\s*frozenset\(\{([^}]*)\}\)/);
    expect(m).not.toBeNull();
    const backendNames = m![1]!.split(",")
      .map((s) => s.trim().replace(/^["']+|["']+$/g, ""))
      .filter((s) => s.length > 0)
      .sort();
    expect([...FAMILY_EXCLUDED].sort()).toEqual(backendNames);
  });

  it("nextOffset 用 limit 不用 returned", () => {
    expect(nextOffset(resp({ offset: 0, limit: 50, returned: 49 }))).toBe(50);
    expect(nextOffset(resp({ offset: 50, limit: 50, returned: 2 }))).toBe(100);
  });

  it("remaining 不为负;等于 total − offset − limit", () => {
    expect(remaining(resp({ total: 53, offset: 0, limit: 50 }))).toBe(3);
    expect(remaining(resp({ total: 53, offset: 50, limit: 50 }))).toBe(0);
    expect(remaining(resp({ total: 5, offset: 0, limit: 50 }))).toBe(0);
  });

  describe("429 cooldown", () => {
    beforeEach(() => vi.useFakeTimers());
    afterEach(() => vi.useRealTimers());

    it("setReverseCooldown 记秒数;到期后清空(getReverseCooldown 回 0)", () => {
      setReverseCooldown(30);
      expect(getReverseCooldown()).toBeGreaterThan(0);
      expect(getReverseCooldown()).toBeLessThanOrEqual(30);
      vi.advanceTimersByTime(31_000);
      expect(getReverseCooldown()).toBe(0);
    });
  });

  it("zh-CN 里所有 result.reverse.* 的值不含「键」(词汇表用「查询对象」)", async () => {
    const zh = (await import("../../i18n/locales/zh-CN.json")).default as Record<string, string>;
    const hits = Object.entries(zh)
      .filter(([k, v]) => k.startsWith("result.reverse.") && v.includes("键"))
      .map(([k]) => k);
    expect(hits).toEqual([]);
  });
});
