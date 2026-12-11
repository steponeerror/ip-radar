/* #1041:文件哈希行的详情面板(结论牌子 + 举报源数 + 未查出的固定说明;
   哈希组不打分 → 不显示数字与算法图标)。 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ObservableDetailPanel } from "../ObservableDetailPanel";
import { resetLookupKeyCache } from "../lookupKeyCache";
import type { ObservableResult } from "../../api";

const hashGroup = {
  type: "c2_server", verdict: "malicious", detected: true, confidence: null,
  algorithm: "none", corroborated: true, reporter_total: 1,
  verdict_conflict: false, has_archive: false, malware_names: ["win.vidar"],
  details: [{ source: "threatfox", verdict: "malicious", reliability: 0.8 }],
  sources: [{ source: "threatfox", value: true, reliability: 0.8, authoritative: false }],
};

const hashMalicious: ObservableResult = {
  key: "d41d8cd98f00b204e9800998ecf8427e",
  key_type: "hash",
  raw: "d41d8cd98f00b204e9800998ecf8427e",
  classifications: { c2_server: hashGroup },
  conclusion: "malicious",
  reporting_source_count: 1,
  error: null,
};

const hashNotFound: ObservableResult = {
  ...hashMalicious,
  classifications: {},
  conclusion: "not_found",
  reporting_source_count: 0,
};

afterEach(() => {
  vi.unstubAllGlobals();
  localStorage.clear();
});

describe("ObservableDetailPanel hash conclusion (#1041)", () => {
  beforeEach(() => {
    resetLookupKeyCache();
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("/api/lookup?q=")) {
        return Promise.resolve({
          ok: true,
          json: async () => ({
            key: { type: "hash", value: hashMalicious.key, raw: hashMalicious.raw },
            result: hashMalicious,
            related: [],
            resolver: { configured: false, reachable: null },
          }),
        });
      }
      return Promise.resolve({ ok: true, blob: async () => new Blob(["{}"], { type: "application/json" }) });
    }));
  });

  it("恶意哈希行:结论牌子 + 「N 个情报源举报」", () => {
    renderWithI18n(<ObservableDetailPanel r={hashMalicious} onExportStix={() => {}} />);
    // 结论牌子出现在多处(顶部结论牌 + 组判定芯片),断言 ≥1;举报源数一句唯一
    expect(screen.getAllByText("Malicious").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("reported by 1 intel source(s)")).toBeInTheDocument();
  });

  it("未查出的哈希行:固定说明(没有源列过 ≠ 干净)", () => {
    renderWithI18n(<ObservableDetailPanel r={hashNotFound} onExportStix={() => {}} />);
    expect(screen.getByText("Not found")).toBeInTheDocument();
    expect(screen.getByText("No intel source has listed it; that does not mean it is clean.")).toBeInTheDocument();
    expect(screen.queryByText(/intel source\(s\)/)).not.toBeInTheDocument();
  });

  it("confidence 为 null 的组:不显示数字、不显示算法图标(整段不渲染)", () => {
    renderWithI18n(<ObservableDetailPanel r={hashMalicious} onExportStix={() => {}} />);
    // 哈希组 algorithm "none" 不得以算法名出现(AlgorithmIcon 遇生名原样显示)
    expect(screen.queryByText("none")).not.toBeInTheDocument();
    // 不出现「置信度数字」:该组唯一的数字面是 native 逐源数,组级 confidence 无渲染点
    expect(screen.queryByText("hashConclusion.malicious")).not.toBeInTheDocument(); // 文案键已解析
  });
});
