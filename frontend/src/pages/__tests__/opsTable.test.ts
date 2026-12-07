import { describe, it, expect } from "vitest";
import { translate } from "../../i18n/translate";
import type { TFn } from "../../i18n";
import { tArgs } from "../../test/tArgs";
import { relTime, precDate } from "../opsTable";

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
