import type { ClassificationAssessment, ResultEvidence, ThreatSummary } from "../api";

// scanner_ranges 自报段标签本地化(2026-10-26 用户裁定):后端冻结格式
// 「研究扫描 · <厂商>(自报段)」(scanner_ranges 批 #214 契约钉死,简体数据直出)
// 在 zh-TW/en 界面须跟语言走。模式命中 → 拆厂商名经 t() 重组;不命中
// (sw_scanners 计数形「12 · X(3)」等)原样透传——数据面零改,展示面本地化。
const SELF_DECLARED_RE = /^研究扫描 · (.+)\(自报段\)$/;

export function localizeScannerLabel(
  label: string,
  t: (key: string, vars?: Record<string, string | number>) => string,
): string {
  const m = label.match(SELF_DECLARED_RE);
  if (!m) return label;
  return t("class.scannerSelfDeclared", { vendor: m[1] });
}

// confColor(色点底色)已随 #854 色点退役删除——emerald 是唯一强调色、amber 是
// 降级警告色,不做装饰(规范 §四 原则 2);置信度语义由 confTextColor 数字承担。

export function confTextColor(conf: number): string {
  if (conf >= 70) return "text-emerald-400";
  if (conf >= 30) return "text-amber-400";
  return "text-red-400";
}

export const VERDICT_STYLE: Record<string, string> = {
  malicious: "bg-red-500/15 text-red-300 ring-1 ring-red-500/30",
  suspicious: "bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30",
  benign: "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30",
  informational: "bg-zinc-500/15 text-zinc-400 ring-1 ring-zinc-500/25",
  // #842:text-muted-foreground(muted-foreground)两轨都不过 4.5:1(深色 3.04、浅色 4.11,实测),
  // 换 zinc-400:深色 5.96、浅色 6.54(经 .light 标尺反转)双过线。
  clean: "bg-zinc-700/40 text-zinc-400 ring-1 ring-zinc-600/40",
  reserved: "bg-zinc-600/30 text-zinc-300 ring-1 ring-zinc-500/40",
};

export const VERDICT_RANK: Record<string, number> = {
  malicious: 3, suspicious: 2, benign: 1, informational: 0, clean: 0, reserved: 0,
};

// 算法图标与名词条已并入 AlgorithmIcon.tsx 的单一 ALGORITHMS 表
// (#854 评审修批 S-3/P2-3b:旧两张平行表键集相同,合成一张搬进出口组件,
// cascade/pcr6 统一 algorithm.legacy;本文件不再依赖 lucide-react)。

// C1 legend-grade semantics: what each merge algorithm's confidence number
// MEANS. Covers exactly the four live algorithms; legacy cascade/pcr6
// (retired three-stage merge, removed 2026-07) are deliberately absent —
// R9: legend shows live algorithms only.
// #846 M3:badge 字段(σ P / ▮ share / ★ r / ◇ fixed 几何符号混排)退役,改 key 人话句子。
// #852 评审修批 P2-3:#846 曾配的 dot 色点也退役——emerald/amber 不作装饰,
// 表格与展开面板里也没有对应标记,语义全在文案。
export const SCORE_SEMANTICS: Record<string, { key: string }> = {
  logodds:     { key: "semantics.posterior" },
  voting:      { key: "semantics.consensus" },
  authority:   { key: "semantics.calibration" },
  specificity: { key: "semantics.anchor" },
};

// 导出仅供对拍测试消费(__tests__/threatDisplay.test.ts、
// backend/tests/core/test_vocab_contract.py 读源文件另算);无运行时语义变化。
export const CLASS_KEYS: Record<string, string> = {
  "c2_server": "class.c2_server",
  botnet_cc: "class.botnet_cc",
  scanner: "class.scanner",
  brute_force: "class.brute_force",
  malware: "class.malware",
  malware_distribution: "class.malware_distribution",
  infected_system: "class.infected_system",
  exploit: "class.exploit",
  phishing: "class.phishing",
  ddos: "class.ddos",
  blacklist: "class.blacklist",
  abuse_reports: "class.abuse_reports",
  spam: "class.spam",
  other: "class.other",
  tor: "class.tor",
  proxy: "class.proxy",
  hosting: "class.hosting",
  vpn: "class.vpn",
  // 后端全集对拍(2026-11-26,#451 卡 12):CLASSIFICATION_TYPES 每个值(normalize 的
  // - → _ 形态)在此都必须有键,backend/tests/core/test_vocab_contract.py 钉死。
  // dns/ntp = 2026-10-24(#188)后端加型时前端漏跟的补齐;vulnerable_system/
  // misconfiguration = 词表里早就有的空位(NEEDS.md「词表死槽」,今天没有源产出),
  // 同样一直没有表项。文案缺键时 classLabel 回退原始串。
  dns: "class.dns",
  misconfiguration: "class.misconfiguration",
  ntp: "class.ntp",
  offensive_ai_agent: "class.offensive_ai_agent",
  vulnerable_system: "class.vulnerable_system",
};

export function normType(type: string): string {
  return type.replace(/-/g, "_");
}

export function verdictLabelKey(code: string): string {
  return `verdict.${code}`;
}

export function classLabel(type: string, t: (key: string, vars?: Record<string, string | number>) => string): string {
  const key = CLASS_KEYS[normType(type)];
  return key ? t(key) : normType(type).replace(/_/g, " ");
}

export function familyShort(name: string): string {
  return name.replace(/^(win|linux|mac|osx|android|ios|trojan|worm|backdoor)[._-]/i, "");
}

// 单一真相(2026-10-04):后端 threat 在场 → verdict/confidence 取后端值(证据级重融合,
// 见 backend/ipdb/_types.py threat_summary),旗标照旧本地;threat 缺失(防御性路径)
// → 本地推导原样回退。源数同法(#521 出海数字统一,评审后裁决:退路删掉):
// first_hand_source_count 字段不在 = 旧后端,当 0(ResultTable 对 0 本来就不
// 显示徽标;前端与后端打在同一镜像里,生产走不到这个分支)。
function consumeBackendThreat(
  local: ReturnType<typeof threatSummary>,
  threat?: ThreatSummary,
): ReturnType<typeof threatSummary> {
  if (!threat) return local;
  return {
    ...local,
    verdict: threat.verdict,
    confidence: threat.confidence,
    sourceCount: threat.first_hand_source_count ?? 0,
  };
}

// 参数取同形证据面(#678 切法一 F1a,api.ts ResultEvidence):IP 行与非 IP 行
// 共有 classifications/is_reserved/threat,本函数只读这三个字段。
export function threatSummary(r: ResultEvidence): {
  verdict: string;
  confidence: number | null;
  sourceCount: number;
  corroborated: boolean;
  conflict: boolean;
  archive: boolean;
  hasThreats: boolean;
  fromConclusion: boolean;
} {
  if (r.is_reserved) {
    // 保留地址分支原样在前:reserved 是展示层概念,后端 threat 无此 verdict
    return { verdict: "reserved", confidence: 0, sourceCount: 0,
      corroborated: false, conflict: false, archive: false, hasThreats: false,
      fromConclusion: false };
  }
  if (r.conclusion !== undefined) {
    // 文件哈希行(#1041):结论由后端算好放在 conclusion 里,这里不筛组、
    // 不比大小、不取最大值 —— confidence 恒 null(哈希不打分)
    const groups = Object.values(r.classifications);
    return {
      verdict: r.conclusion, confidence: null,
      sourceCount: r.reporting_source_count ?? 0,
      corroborated: groups.some((c) => c.corroborated),
      conflict: groups.some((c) => c.verdict_conflict),
      archive: groups.some((c) => c.has_archive),
      hasThreats: groups.length > 0,
      fromConclusion: true,
    };
  }
  const cas = Object.values(r.classifications).filter(
    (c): c is ClassificationAssessment & { confidence: number } =>
      c.detected && c.confidence !== null && c.confidence > 0);
  if (cas.length === 0) {
    return {
      ...consumeBackendThreat(
        { verdict: "clean", confidence: 0, sourceCount: 0, corroborated: false, conflict: false, archive: false, hasThreats: false, fromConclusion: false },
        r.threat,
      ),
      fromConclusion: false,
    };
  }
  let worst = cas[0];
  for (const c of cas) {
    if ((VERDICT_RANK[c.verdict] ?? 0) > (VERDICT_RANK[worst.verdict] ?? 0)) worst = c;
  }
  const worstVerdict = worst.verdict;
  const confidence = Math.max(...cas.filter((c) => c.verdict === worstVerdict).map((c) => c.confidence));
  const sources = new Set<string>();
  for (const c of cas) for (const s of c.sources) sources.add(s.source);
  return consumeBackendThreat(
    {
      verdict: worstVerdict,
      confidence,
      sourceCount: sources.size,
      corroborated: cas.some((c) => c.corroborated),
      conflict: cas.some((c) => c.verdict_conflict),
      archive: cas.some((c) => c.has_archive),
      hasThreats: true,
      fromConclusion: false,
    },
    r.threat,
  );
}

export function conclusionLabelKey(code: string): string {
  return `hashConclusion.${code}`;
}

// 这一组要不要在标签列出芯片(#1041):IP / 域名 / URL 行看置信度大于 0;
// 哈希行不打分,检出就算。
export function isThreatChip(ca: ClassificationAssessment): boolean {
  return ca.detected && (ca.confidence === null || ca.confidence > 0);
}
