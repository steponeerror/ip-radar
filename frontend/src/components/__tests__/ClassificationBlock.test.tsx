import { describe, it, expect, vi } from "vitest";
import { fireEvent, screen } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ClassificationBlock } from "../ClassificationBlock";
import type { ClassificationAssessment } from "../../api";

const ca: ClassificationAssessment = {
  type: "c2_server",
  verdict: "malicious",
  detected: true,
  confidence: 92,
  algorithm: "corroboration",
  corroborated: true,
  reporter_total: 4,
  verdict_conflict: false,
  has_archive: false,
  malware_names: ["win.vidar"],
  details: [
    { source: "otx", verdict: "suspicious", reliability: 0.9, malware_name: "remcos" },
    { source: "threatfox", verdict: "informational", reliability: 0.7 },
  ],
  sources: [],
};

// 详情增量票 4:汇总行 fixture(后端 _detail_summary 三键出海形状)
const caSummary: ClassificationAssessment = {
  ...ca,
  // malware_names = 原始名(上方既有 chips);detail_families = 归一词元(汇总行)
  malware_names: ["win.vidar", "elf.nymaim"],
  detail_families: ["vidar", "nymaim"],
  detail_first_seen: "2026-01-05T08:30:00",
  detail_last_seen: "2026-07-12T22:01:00",
};

describe("ClassificationBlock", () => {
  it("renders Z2 header with label, verdict, and reporter_total", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={ca} />);
    expect(screen.getByText("C2")).toBeInTheDocument();
    expect(screen.getByText("Malicious")).toBeInTheDocument();
    expect(screen.getByText(/4 reporters/)).toBeInTheDocument();
    expect(screen.getByText(/Corroborated/)).toBeInTheDocument();
    // 检出点可读名(#842 H3;修批 S-5 各新可读名钉一行)
    expect(screen.getByText("Detected")).toBeInTheDocument();
  });

  it("检出点 sr-only 文案随 detected 翻转(修批 S-5:未检出可读名钉一行)", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={{ ...ca, detected: false }} />);
    expect(screen.getByText("Not detected")).toBeInTheDocument();
  });

  it("algorithm marker renders via AlgorithmIcon (修批 P2-3c:调用点删除本条红)", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={ca} />);
    expect(screen.getByRole("img", { name: "Corroboration (legacy)" })).toBeInTheDocument();
  });

  it("renders aggregated malware family chips", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={ca} />);
    expect(screen.getByText("win.vidar")).toBeInTheDocument();
  });

  it("renders one SourceDetailRow per detail entry", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={ca} />);
    expect(screen.getAllByText(/otx/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/threatfox/)).toBeInTheDocument();
  });

  it("omits the 上报 suffix when reporter_total is 0", () => {
    const zero = { ...ca, reporter_total: 0 };
    renderWithI18n(<ClassificationBlock type="c2_server" ca={zero} />);
    expect(screen.queryByText(/reporters/)).not.toBeInTheDocument();
  });

  it("shows 判定冲突 badge when verdict_conflict (benign × accusation mix)", () => {
    // spec 2026-09-06: conflict 只在 benign×指控真对立时为真 — benign 明细在场驱动
    const conflicted = { ...ca, verdict_conflict: true,
      details: [...ca.details, { source: "vouch", verdict: "benign", reliability: 0.6 }] };
    renderWithI18n(<ClassificationBlock type="c2_server" ca={conflicted} />);
    expect(screen.getByText("Conflict")).toBeInTheDocument();
  });

  it("shows amber incl. archive badge when has_archive", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={{ ...ca, has_archive: true }} />);
    expect(screen.getByText("incl. archive")).toBeInTheDocument();
    expect(screen.getByTitle(
      "This classification also has archive-only records (not accused, not scored); expand details for per-source verdicts and dates",
    )).toBeInTheDocument();
  });

  it("omits archive badge when has_archive is false", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={ca} />);
    expect(screen.queryByText("incl. archive")).not.toBeInTheDocument();
  });

  // --- 详情增量票 4:汇总行(逐源行之上一条;设计稿 §5.1 方案 1)---

  it("renders summary line with normalized family tokens and day-precision dates", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={caSummary} />);
    expect(screen.getByText("Families")).toBeInTheDocument();
    // 词元 = 后端归一 token(剥前缀、小写),每个词元 chip 唯一
    expect(screen.getByText("vidar")).toBeInTheDocument();
    expect(screen.getByText("nymaim")).toBeInTheDocument();
    // 到天:ISO 时刻截到日期段
    expect(screen.getByText(/First seen — Last seen/)).toBeInTheDocument();
    expect(screen.getByText("2026-01-05")).toBeInTheDocument();
    expect(screen.getByText("2026-07-12")).toBeInTheDocument();
    expect(screen.queryByText("2026-01-05T08:30:00")).not.toBeInTheDocument();
  });

  it("renders summary line above the per-source rows", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={caSummary} />);
    const summary = screen.getByText("Families").closest("div")!;
    // 汇总行在逐源行容器之前(同一父节点的先前兄弟)
    const rows = summary.parentElement!;
    const children = Array.from(rows.children);
    expect(children.indexOf(summary)).toBeLessThan(
      children.findIndex((c) => c.textContent!.includes("otx")),
    );
  });

  it("shows only the present side when one date is missing", () => {
    renderWithI18n(<ClassificationBlock type="c2_server"
      ca={{ ...ca, detail_first_seen: null, detail_last_seen: "2026-07-12T00:00:00" }} />);
    expect(screen.getByText("2026-07-12")).toBeInTheDocument();
    expect(screen.queryByText("—")).not.toBeInTheDocument();
  });

  it("renders nothing when all three summary keys are empty", () => {
    renderWithI18n(<ClassificationBlock type="c2_server"
      ca={{ ...ca, detail_families: [], detail_first_seen: null, detail_last_seen: null }} />);
    expect(screen.queryByText("Families")).not.toBeInTheDocument();
    expect(screen.queryByText(/First seen — Last seen/)).not.toBeInTheDocument();
  });

  it("renders nothing when summary keys absent (pre-summary payload)", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={ca} />);
    expect(screen.queryByText("Families")).not.toBeInTheDocument();
  });

  // --- #1033 K3:家族名 chip 变反查入口(只在传了 onFamilyNameClick 时)---

  it("不传 onFamilyNameClick 时 chips 都是 span(IP 面板,不出现新入口)", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={ca} />);
    expect(screen.getByText("win.vidar").tagName).toBe("SPAN");
    expect(screen.queryByRole("button", { name: "win.vidar" })).not.toBeInTheDocument();
  });

  it("传了 onFamilyNameClick:win.vidar 是切换按钮(aria-pressed / aria-controls),点击回调带原串", () => {
    const onPick = vi.fn();
    renderWithI18n(<ClassificationBlock type="c2_server" ca={ca}
      onFamilyNameClick={onPick} openFamilyName={null} familySectionId="reverse-family-section" />);
    const chip = screen.getByRole("button", { name: "win.vidar" });
    expect(chip).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(chip);
    expect(onPick).toHaveBeenCalledWith("win.vidar");
  });

  it("排除名单里的名字(unknown)传了回调也仍是 span(与 _revindex.py FAMILY_EXCLUDED 一致)", () => {
    const withUnknown: ClassificationAssessment = { ...ca, malware_names: ["win.vidar", "unknown"] };
    renderWithI18n(<ClassificationBlock type="c2_server" ca={withUnknown}
      onFamilyNameClick={() => {}} familySectionId="reverse-family-section" />);
    expect(screen.getByRole("button", { name: "win.vidar" })).toBeInTheDocument();
    expect(screen.getByText("unknown").tagName).toBe("SPAN");
    expect(screen.queryByRole("button", { name: "unknown" })).not.toBeInTheDocument();
  });
});

// ── #1059:同发布者归并小字 ──────────────────────────────────────

describe("ClassificationBlock same-publisher line (#1059)", () => {
  const caMerged: ClassificationAssessment = {
    ...ca,
    sources: [],
    same_publisher: [{ publisher: "abuse.ch", sources: ["threatfox", "urlhaus"] }],
  };

  it("renders one same-publisher line per merged publisher", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={caMerged} />);
    expect(screen.getByText(
      /threatfox, urlhaus are published by abuse\.ch and count as one witness/,
    )).toBeInTheDocument();
  });

  it("renders no same-publisher line without the key", () => {
    renderWithI18n(<ClassificationBlock type="c2_server" ca={ca} />);
    expect(screen.queryByText(/count as one witness/)).not.toBeInTheDocument();
    renderWithI18n(
      <ClassificationBlock
        type="c2_server"
        ca={{ ...ca, same_publisher: [] }}
      />,
    );
    expect(screen.queryByText(/count as one witness/)).not.toBeInTheDocument();
  });
});

// ── 哈希留档(#1045 H4):前端不排序,渲染顺序 = details 数组顺序 ──

describe("ClassificationBlock hash retention order (#1045)", () => {
  it("details 给 [留档行, 现在的行] → Retained 在现在的行之前(不重排)", () => {
    const caRetained: ClassificationAssessment = {
      ...ca,
      details: [
        { source: "threatfox", verdict: "malicious", reliability: 0.8,
          extra: { retention: { retained: true, first_seen: null,
                                last_listed: "2026-12-11T04:10:00Z", rounds_listed: 1, over_5y: true } } },
        { source: "urlhaus", verdict: "malicious", reliability: 0.8 },
      ],
    };
    renderWithI18n(<ClassificationBlock type="c2_server" ca={caRetained} />);
    const text = document.body.textContent ?? "";
    expect(text.indexOf("Retained")).toBeGreaterThanOrEqual(0);
    expect(text.indexOf("Retained")).toBeLessThan(text.indexOf("urlhaus"));
  });
});
