import { describe, it, expect } from "vitest";
import {
  classLabel, familyShort, threatSummary, confTextColor, normType, CLASS_KEYS,
  conclusionLabelKey, isThreatChip,
} from "../threatDisplay";
import { translate } from "../../i18n/translate";
import enLocales from "../../i18n/locales/en.json";
import zhLocales from "../../i18n/locales/zh-CN.json";
import type { LookupResult } from "../../api";

const enT = (k: string) => translate("en", k);

const mf = (value: string, confidence = 95) => ({
  value, confidence, algorithm: "cascade" as const,
  sources: [{ source: "geo", value, reliability: 0.9, authoritative: true }],
});

const dirty: LookupResult = {
  ip: "1.1.1.1",
  country: mf("US"), city: mf("Mountain View"), asn: mf("1"), as_name: mf("X"), ip_range: mf("1.0.0.0/24"),
  is_isp: false,
  classifications: {
    scanner: { type: "scanner", verdict: "suspicious", detected: true, confidence: 50,
      algorithm: "corroboration", corroborated: false, reporter_total: 0,
      verdict_conflict: false, has_archive: false, malware_names: [], details: [],
      sources: [{ source: "a", value: true, reliability: 0.5, authoritative: false }] },
    // spec 2026-09-06: verdict_conflict 只在 benign×指控真对立时为真 — benign 明细在场才语义成立
    c2_server: { type: "c2_server", verdict: "malicious", detected: true, confidence: 90,
      algorithm: "corroboration", corroborated: true, reporter_total: 2,
      verdict_conflict: true, has_archive: false, malware_names: ["win.x"],
      details: [{ source: "vouch", reliability: 0.6, verdict: "benign" }],
      sources: [{ source: "b", value: true, reliability: 0.8, authoritative: false }] },
  },
  attributes: {},
};

describe("threatDisplay", () => {
  it("classLabel maps known types and normalizes hyphens", () => {
    expect(classLabel("c2_server", enT)).toBe("C2");
    expect(classLabel("brute-force", enT)).toBe("Brute force");
    expect(classLabel("novel_thing", enT)).toBe("novel thing");
  });
  it("normType replaces hyphens with underscores", () => {
    expect(normType("brute-force")).toBe("brute_force");
  });
  it("familyShort strips os prefix", () => {
    expect(familyShort("win.vidar")).toBe("vidar");
    expect(familyShort("remcos")).toBe("remcos");
  });
  it("confTextColor thresholds", () => {
    expect(confTextColor(95)).toBe("text-emerald-400");
    expect(confTextColor(50)).toBe("text-amber-400");
    expect(confTextColor(10)).toBe("text-red-400");
  });
  it("threatSummary picks worst verdict, counts sources, flags corroborated+conflict", () => {
    const s = threatSummary(dirty);
    expect(s.verdict).toBe("malicious");
    expect(s.confidence).toBe(90);
    expect(s.sourceCount).toBe(2);
    expect(s.corroborated).toBe(true);
    expect(s.conflict).toBe(true);
    expect(s.archive).toBe(false);
    expect(s.hasThreats).toBe(true);
  });
  it("threat 在场时消费后端单一真相:confidence 取后端融合分而非本地最坏组选角", () => {
    // 回归 66.132.186.179:本地组内 max=90,后端证据级重融合=94
    const withThreat: LookupResult = {
      ...dirty,
      threat: { verdict: "malicious", confidence: 94, types: ["c2_server", "scanner"], is_cdn: false },
    };
    const s = threatSummary(withThreat);
    expect(s.verdict).toBe("malicious");
    expect(s.confidence).toBe(94);
    expect(s.hasThreats).toBe(true);
  });
  it("threat 在场时 verdict 也以后端为准(即便与本地最坏组选角不同)", () => {
    const backendSaysSuspicious: LookupResult = {
      ...dirty,
      threat: { verdict: "suspicious", confidence: 77, types: ["scanner"], is_cdn: false },
    };
    const s = threatSummary(backendSaysSuspicious);
    expect(s.verdict).toBe("suspicious");
    expect(s.confidence).toBe(77);
  });
  it("旗标不受 threat 在场影响,继续本地推导", () => {
    const withThreat: LookupResult = {
      ...dirty,
      threat: { verdict: "malicious", confidence: 94, types: ["c2_server"], is_cdn: false },
    };
    const s = threatSummary(withThreat);
    // 字段不在 = 旧后端 → 0(评审后裁决,退路已删;本地 sources.size 不再兜底)
    expect(s.sourceCount).toBe(0);
    expect(s.corroborated).toBe(true);
    expect(s.conflict).toBe(true);
    expect(s.archive).toBe(false);
  });
  it("threat 在场时 sourceCount 取后端 first_hand_source_count(#521 第一手口径)", () => {
    // 后端数 3 ≠ 本地 sources.size 2:源数也走后端单一真相
    const withCount: LookupResult = {
      ...dirty,
      threat: { verdict: "malicious", confidence: 94, types: ["c2_server"],
        is_cdn: false, first_hand_source_count: 3 },
    };
    expect(threatSummary(withCount).sourceCount).toBe(3);
    // 字段不在 = 旧后端 → 当 0(评审后裁决:退路删掉;ResultTable 对 0
    // 不显示徽标,不会把另一个口径的数挂在「N源」标签下)
    const legacy: LookupResult = {
      ...dirty,
      threat: { verdict: "malicious", confidence: 94, types: ["c2_server"], is_cdn: false },
    };
    expect(threatSummary(legacy).sourceCount).toBe(0);
  });
  it("无指控组但 threat 在场:verdict/confidence 同样取后端,旗标照旧本地", () => {
    const cleanWithThreat: LookupResult = {
      ...dirty,
      classifications: {},
      threat: { verdict: "benign", confidence: 0, types: [], is_cdn: false },
    };
    const s = threatSummary(cleanWithThreat);
    expect(s.verdict).toBe("benign");
    expect(s.confidence).toBe(0);
    expect(s.hasThreats).toBe(false);
  });
  it("threat 缺失时原样回退本地推导(旧缓存 payload 兼容)", () => {
    const s = threatSummary(dirty);
    expect(s.verdict).toBe("malicious");
    expect(s.confidence).toBe(90);
  });
  it("archive flag reflects has_archive across classifications", () => {
    const withArchive = {
      ...dirty,
      classifications: {
        ...dirty.classifications,
        scanner: { ...dirty.classifications.scanner, has_archive: true },
      },
    };
    expect(threatSummary(withArchive).archive).toBe(true);
    expect(threatSummary(dirty).archive).toBe(false);
  });
  it("threatSummary reports clean when nothing detected", () => {
    const clean = { ...dirty, classifications: {} };
    const s = threatSummary(clean);
    expect(s.hasThreats).toBe(false);
    expect(s.verdict).toBe("clean");
    expect(s.archive).toBe(false);
  });
  it("threatSummary reports reserved when is_reserved", () => {
    const reserved = { ...dirty, is_reserved: true, classifications: {} };
    const s = threatSummary(reserved);
    expect(s.verdict).toBe("reserved");
    expect(s.hasThreats).toBe(false);
    expect(s.archive).toBe(false);
  });
});

  it("classLabel covers every classification type the backend can emit", () => {
    // 手抄清单已删(2026-11-26,#451 卡 12 词表对拍):清单换成被测模块 CLASS_KEYS 本身
    // ——后端全集 ⊆ CLASS_KEYS 由 backend/tests/core/test_vocab_contract.py 钉死;
    // 这里钉「CLASS_KEYS 每个键双语都有文案」(i18n 缺键时 translate 返回键名原串,
    // zh-CN 缺键会静默回退 en,所以两份词典都要直接查键)。
    for (const [ty, key] of Object.entries(CLASS_KEYS)) {
      expect(key in enLocales, `missing en label for ${ty} (${key})`).toBe(true);
      expect(key in zhLocales, `missing zh-CN label for ${ty} (${key})`).toBe(true);
      expect(classLabel(ty, enT)).toBe(translate("en", key));
    }
  });

// ── #1041:文件哈希行(threatSummary 的哈希段;结论由后端算,前端不自己推)──
describe("threatSummary hash conclusion (#1041)", () => {
  const hashGroup = (overrides: Record<string, unknown> = {}) => ({
    type: "c2_server", verdict: "malicious", detected: true, confidence: null,
    algorithm: "none", corroborated: true, reporter_total: 1,
    verdict_conflict: false, has_archive: false, malware_names: ["win.vidar"],
    details: [],
    sources: [{ source: "threatfox", value: true, reliability: 0.8, authoritative: false }],
    ...overrides,
  });
  const hashRow = (conclusion: string, extra: Record<string, unknown> = {}) => ({
    key: "d41d8cd98f00b204e9800998ecf8427e", key_type: "hash",
    raw: "D41D8CD98F00B204E9800998ECF8427E",
    classifications: { c2_server: hashGroup() },
    conclusion, reporting_source_count: 1, error: null,
    ...extra,
  }) as unknown as LookupResult;

  it("malicious: verdict = conclusion, confidence null, sourceCount from backend", () => {
    const s = threatSummary(hashRow("malicious"));
    expect(s.verdict).toBe("malicious");
    expect(s.confidence).toBeNull();
    expect(s.sourceCount).toBe(1);
    expect(s.fromConclusion).toBe(true);
    expect(s.hasThreats).toBe(true);
    expect(s.corroborated).toBe(true);
  });

  it("not_found: reported group with confidence null is not clean (conclusion rules)", () => {
    const s = threatSummary(hashRow("not_found", { classifications: {} }));
    expect(s.verdict).toBe("not_found");
    expect(s.confidence).toBeNull();
    expect(s.hasThreats).toBe(false);
    expect(s.fromConclusion).toBe(true);
  });

  it("benign: verdict = conclusion", () => {
    const s = threatSummary(hashRow("benign"));
    expect(s.verdict).toBe("benign");
    expect(s.confidence).toBeNull();
    expect(s.fromConclusion).toBe(true);
  });

  it("suspicious: only-suspicious hash row keeps the tier (#1667)", () => {
    const s = threatSummary(hashRow("suspicious"));
    expect(s.verdict).toBe("suspicious");
    expect(s.confidence).toBeNull();          // 哈希不打分,不出置信度
    expect(s.fromConclusion).toBe(true);
    expect(s.hasThreats).toBe(true);
    expect(s.sourceCount).toBe(1);            // 举报源数照数指控章发布方
  });

  it("non-hash rows keep fromConclusion false and numeric confidence", () => {
    const s = threatSummary(dirty);
    expect(s.fromConclusion).toBe(false);
    expect(s.confidence).toBe(90);
  });

  it("isThreatChip: numeric confidence needs > 0; hash group (null) counts when detected", () => {
    expect(isThreatChip(hashGroup() as never)).toBe(true);            // 哈希组:检出就算
    expect(isThreatChip({ ...hashGroup(), detected: false } as never)).toBe(false);
    expect(isThreatChip({ ...hashGroup(), confidence: 0 } as never)).toBe(false);
    expect(isThreatChip({ ...hashGroup(), confidence: 50 } as never)).toBe(true);
  });

  it("conclusionLabelKey routes to hashConclusion namespace with bilingual copy", () => {
    expect(conclusionLabelKey("not_found")).toBe("hashConclusion.not_found");
    expect(translate("en", conclusionLabelKey("malicious"))).toBe("Malicious");
    expect(translate("en", conclusionLabelKey("not_found"))).toBe("Not found");
    expect(translate("en", conclusionLabelKey("benign"))).toBe("Not malicious");
    expect(translate("en", conclusionLabelKey("suspicious"))).toBe("Suspicious");
    expect(translate("zh-CN", conclusionLabelKey("not_found"))).toBe("未查出");
    expect(translate("zh-CN", conclusionLabelKey("suspicious"))).toBe("可疑");
  });
});
