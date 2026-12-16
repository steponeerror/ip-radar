import { describe, it, expect } from "vitest";
import { translate } from "../../i18n/translate";
import type { TFn } from "../../i18n";
import { tArgs } from "../../test/tArgs";
import { relTime, precDate, itemIdDate, itemCreatedTime } from "../opsTable";

// 表格统一件余件(票 #148 首创;T4 起台账切列/备注人话化退役,纯函数面 =
// 相对时间 + 判例日期)。t 注入 zh-CN 真词典(断言中文人话串,与 en 词条同 key)。
const t: TFn = (key, vars) => translate("zh-CN", key, vars);

describe("precDate — 判例文件名日期前缀(#149 判例行相对时间源)", () => {
  it("YYYY-MM-DD-<slug>.md 命名约定 → 提取日期(day 精度,同台账行)", () => {
    expect(precDate("2026-10-19-ustc-myip-incremental-queue-signoff.md")).toBe("2026-10-19");
    expect(precDate("2026-10-20-ruling-abc123def0.md")).toBe("2026-10-20");
  });

  it("无日期前缀名 → null(宁少算:不猜,调用方不显时间)", () => {
    expect(precDate("notes-plain.md")).toBeNull();
    expect(precDate("2026-10-19.md")).toBeNull(); // 约定形 = 日期后必有 slug 段
    expect(precDate("")).toBeNull();
  });
});

describe("relTime — 相对时间 + title 完整戳", () => {
  const NOW = Date.parse("2026-10-21T12:00:00Z");

  it("台账日期(YYYY-MM-DD)→ 天前,title = 日期原样(台账行精度即日期)", () => {
    const r = relTime("2026-10-20", NOW);
    expect(t(r.key, r.vars)).toBe("1天前");
    expect(r.title).toBe("2026-10-20");
  });

  it("包 modified(ISO)→ 小时/分钟级;悬停 title = ISO 完整戳", () => {
    expect(t(...tArgs(relTime("2026-10-21T11:30:00Z", NOW)))).toBe("30分钟前");
    expect(t(...tArgs(relTime("2026-10-21T05:00:00Z", NOW)))).toBe("7小时前");
    expect(relTime("2026-10-21T05:00:00Z", NOW).title).toBe("2026-10-21T05:00:00Z");
  });

  it("不可解析串 → 未知,title 原样不灭失", () => {
    const r = relTime("not-a-date", NOW);
    expect(t(r.key, r.vars)).toBe("未知");
    expect(r.title).toBe("not-a-date");
  });
});

describe("itemIdDate — 条目 id 日期前缀(#1218 痛点4:创建日真源)", () => {
  it("YYYY-MM-DD-item-<hash> 命名约定 → 提取创建日", () => {
    expect(itemIdDate("2026-11-29-item-aaaa000001")).toBe("2026-11-29");
    expect(itemIdDate("2026-10-24-item-bbbb000002")).toBe("2026-10-24");
  });

  it("无日期前缀 id → null(宁少算:不猜,调用方回落 mtime)", () => {
    expect(itemIdDate("item-plain")).toBeNull();
    expect(itemIdDate("2026-10-19-other-abc")).toBeNull(); // 约定形 = 日期后是 item- 段
    expect(itemIdDate("")).toBeNull();
  });
});

describe("itemCreatedTime — 条目时间显示(#1218 痛点4:>30 天显绝对日期)", () => {
  const NOW = Date.parse("2026-12-16T12:00:00Z");

  it("创建日 ≤30 天 → 相对时间(与 relTime 同一套词条),title = 创建日戳", () => {
    const r = itemCreatedTime("2026-12-10-item-aaaa000001", "2026-12-02T00:00:00Z", NOW);
    expect(t(r.key, r.vars)).toBe("6天前"); // 按创建日 12-10 算,不按被刷过的 mtime
    expect(r.title).toBe("2026-12-10T00:00:00Z");
  });

  it("创建日 >30 天 → 绝对日期「{date} 开单」,title 留 mtime 完整戳旁证", () => {
    const r = itemCreatedTime("2026-10-24-item-cccc000003", "2026-12-02T08:00:00Z", NOW);
    expect(t(r.key, r.vars)).toBe("2026-10-24 开单");
    expect(r.title).toBe("2026-12-02T08:00:00Z");
  });

  it("id 无日期前缀 → 回落 mtime(原口径,宁少算不猜)", () => {
    const r = itemCreatedTime("item-noprefix", "2026-12-15T00:00:00Z", NOW);
    expect(t(r.key, r.vars)).toBe("1天前");
    expect(r.title).toBe("2026-12-15T00:00:00Z");
  });
});
