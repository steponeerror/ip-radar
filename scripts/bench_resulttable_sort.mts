#!/usr/bin/env node
/**
 * 结果表排序微基准(#1320,#1308 评审 P2-2 的尾巴:当时写进 CHANGELOG 的
 * 「同构微基准复测 25.3 → 4.1 毫秒」没有留下脚本,性能结论没法被人重算,
 * 本脚本把它变成可重跑的件)。
 *
 * 量什么:#1308 把 frontend/src/components/ResultTable.tsx 的 sorted useMemo
 * 从「每一对元素现场调取值函数」(逐对版)改成「先给每行算好排序键再比较」
 * (decorate 版)。本脚本合成 5 万行结果,走真实的 threatSummary /
 * VERDICT_RANK / isThreatChip(直接 import frontend 的 threatDisplay.ts),
 * 逐对版与 decorate 版各跑 7 轮取中位,输出两边耗时,并校验两种排法
 * 得到的行顺序逐行相同(#1308 的承诺是零行为变化,这个校验就是它的门)。
 *
 * 诚实边界(与 #1308 当时那份一次性脚本同口径):取值函数里 fieldValue 和
 * lowestConfidence 在组件内部、拿不到,脚本是照组件里的同名函数一句句抄的
 * 镜像(改组件排序取值时这两处要同步改);threatSummary 是真件。所以耗时
 * 绝对值和真组件不完全一样,看趋势和两版比值。
 *
 * 跑法(在仓根,要 Node 22.6 以上,--experimental-strip-types 才认):
 *   node --experimental-strip-types scripts/bench_resulttable_sort.mts
 * 退出码 0 = 顺序校验过;1 = 两版排序结果不一致(那 #1308 的前提塌了,先停下查)。
 */
import { threatSummary, VERDICT_RANK, isThreatChip } from "../frontend/src/components/threatDisplay.ts";

const ROWS = 50_000;
const ROUNDS = 7;

// ── 合成行(形状照 ResultTable 的 RowResult:IP 行 + 文件哈希行)──
// classification 形状照 frontend/src/api.ts 的 ClassificationAssessment:
// threatSummary 是真件,它读 sources / corroborated / verdict_conflict / has_archive。
interface FakeClassification {
  type?: string;
  detected: boolean;
  verdict: string;
  confidence: number | null;
  sources: { source: string; value: boolean; reliability: number; authoritative: boolean }[];
  details: { source: string; verdict: string; reliability: number }[];
  corroborated: boolean;
  verdict_conflict: boolean;
  has_archive: boolean;
}
interface FakeRow {
  ip: string;
  key_type?: "hash";
  conclusion?: string;
  country: { value: string; confidence: number };
  asn: { value: number | string; confidence: number };
  as_name: { value: string; confidence: number };
  ip_range: { value: string; confidence: number };
  classifications: Record<string, FakeClassification>;
}

// 简单的可重复随机:同一台机器上多次跑,行集固定才能比。
function makeRng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 0x100000000;
  };
}

function makeRows(n: number): FakeRow[] {
  const rng = makeRng(1320);
  const verdicts = ["malicious", "suspicious", "benign"];
  const rows: FakeRow[] = [];
  const group = (detected: boolean, verdict: string, confidence: number | null): FakeClassification => ({
    detected,
    verdict,
    confidence,
    sources: detected
      ? [{ source: "bench_src", value: true, reliability: 0.8, authoritative: false }]
      : [],
    details: detected ? [{ source: "bench_src", verdict, reliability: 0.8 }] : [],
    corroborated: false,
    verdict_conflict: false,
    has_archive: false,
  });
  for (let i = 0; i < n; i++) {
    if (i % 50 === 0) {
      // 文件哈希行:不打分(conclusion 行,置信度恒 null),给「低置信优先
      // 排到队尾」和 verdict/threat 排序都添上真实混型输入。
      rows.push({
        ip: `hash-${i}`,
        key_type: "hash",
        conclusion: i % 100 === 0 ? "malicious" : "not_found",
        country: { value: "", confidence: 0 },
        asn: { value: 0, confidence: 0 },
        as_name: { value: "", confidence: 0 },
        ip_range: { value: "", confidence: 0 },
        classifications: {
          c2_server: group(i % 100 === 0, "malicious", null),
        },
      });
      continue;
    }
    const conf = Math.floor(rng() * 100);
    const v = verdicts[Math.floor(rng() * verdicts.length)]!;
    rows.push({
      ip: `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`,
      country: { value: "US", confidence: conf },
      // 故意混进一部分字符串 ASN:fieldValue 的 asn 分支把非数字落 0,
      // 所以字符串行的排序值一律是 0,真实批里有这个形状。
      asn: { value: i % 20 === 0 ? `AS${64500 + (i % 500)}` : 64500 + (i % 500), confidence: conf },
      as_name: { value: `AS Name ${i % 97}`, confidence: conf },
      ip_range: { value: `10.0.0.0/8`, confidence: conf },
      classifications: {
        c2_server: group(rng() < 0.3, v, conf),
        scanner: group(rng() < 0.2, "suspicious", Math.floor(rng() * 100)),
      },
    });
  }
  return rows;
}

// ── 取值函数(镜像 frontend/src/components/ResultTable.tsx 里的
// lowestConfidence / fieldValue;组件里拿不到,这里照抄语义)──
function lowestConfidenceMirror(r: FakeRow): number | null {
  const numeric = Object.values(r.classifications)
    .map((c) => c.confidence)
    .filter((c): c is number => c !== null);
  if ("key_type" in r && r.conclusion !== undefined) return null;
  const confs = [...numeric];
  if (!("key_type" in r)) {
    confs.push(r.country.confidence, r.asn.confidence, r.as_name.confidence, r.ip_range.confidence);
  }
  return confs.length ? Math.min(...confs) : 0;
}

function fieldValueMirror(r: FakeRow, key: "verdict" | "threat" | "asn"): string | number {
  const obs = "key_type" in r;
  switch (key) {
    case "asn":
      return obs ? 0 : typeof r.asn.value === "number" ? r.asn.value : 0;
    case "verdict":
      return VERDICT_RANK[threatSummary(r).verdict] ?? 0;
    case "threat":
      return Object.keys(r.classifications).filter((t) => isThreatChip(r.classifications[t]!)).length;
  }
}

// ── 两种排法 ──
// decorate 版(现在组件里的做法):先给每行算好排序键,比较器只看键。
function sortDecorate(arr: FakeRow[], key: "verdict" | "threat" | "asn"): FakeRow[] {
  const out = [...arr];
  const keys = new Map<FakeRow, string | number>(out.map((r) => [r, fieldValueMirror(r, key)]));
  return out.sort((a, b) => {
    const va = keys.get(a)!;
    const vb = keys.get(b)!;
    if (typeof va === "number" && typeof vb === "number") return va - vb;
    return String(va).localeCompare(String(vb));
  });
}

// 逐对版(#1308 之前的做法):每一对元素现场调取值函数。
function sortPairwise(arr: FakeRow[], key: "verdict" | "threat" | "asn"): FakeRow[] {
  return [...arr].sort((a, b) => {
    const va = fieldValueMirror(a, key);
    const vb = fieldValueMirror(b, key);
    if (typeof va === "number" && typeof vb === "number") return va - vb;
    return String(va).localeCompare(String(vb));
  });
}

// 「低置信优先」分支(disagreementsFirst):null(哈希行不打分)排最后。
function sortLowConfFirst(arr: FakeRow[], decorate: boolean): FakeRow[] {
  const out = [...arr];
  const keys = decorate
    ? new Map<FakeRow, number>(out.map((r) => [r, lowestConfidenceMirror(r) ?? Infinity]))
    : null;
  return out.sort((a, b) => {
    const va = keys ? keys.get(a)! : (lowestConfidenceMirror(a) ?? Infinity);
    const vb = keys ? keys.get(b)! : (lowestConfidenceMirror(b) ?? Infinity);
    return va - vb;
  });
}

function medianMs(fn: () => unknown, rounds: number): number {
  const times: number[] = [];
  for (let i = 0; i < rounds; i++) {
    const t0 = performance.now();
    fn();
    times.push(performance.now() - t0);
  }
  times.sort((a, b) => a - b);
  return times[Math.floor(rounds / 2)]!;
}

function main(): number {
  const rows = makeRows(ROWS);
  let failed = false;
  for (const key of ["verdict", "threat", "asn"] as const) {
    const dec = medianMs(() => sortDecorate(rows, key), ROUNDS);
    const pair = medianMs(() => sortPairwise(rows, key), ROUNDS);
    const identical = rowsIdentical(sortDecorate(rows, key), sortPairwise(rows, key));
    if (!identical) failed = true;
    console.log(
      `sortKey=${key}  decorate ${dec.toFixed(1)} ms  pairwise ${pair.toFixed(1)} ms  `
        + `逐行相同=${identical ? "yes" : "NO(!)"}`,
    );
  }
  const decLow = medianMs(() => sortLowConfFirst(rows, true), ROUNDS);
  const pairLow = medianMs(() => sortLowConfFirst(rows, false), ROUNDS);
  const lowIdentical = rowsIdentical(sortLowConfFirst(rows, true), sortLowConfFirst(rows, false));
  if (!lowIdentical) failed = true;
  console.log(
    `low-confidence-first  decorate ${decLow.toFixed(1)} ms  pairwise ${pairLow.toFixed(1)} ms  `
      + `逐行相同=${lowIdentical ? "yes" : "NO(!)"}`,
  );
  // 顺手验一个真实顺序断言面(与 ResultTable.test.tsx 新用例同一条性质):
  // 开低置信优先后,打分的行按分数升序,不打分的哈希行排在所有有数字的行后面。
  // 三视图拆分后组件里哈希行与 IP 行不同批排序,这条性质只在脚本里单独验。
  const ordered = sortLowConfFirst(rows, true);
  const firstHashAt = ordered.findIndex((r) => r.conclusion !== undefined);
  const scoredConfs = ordered.slice(0, firstHashAt).map((r) => lowestConfidenceMirror(r) as number);
  const ascending = scoredConfs.every((c, i) => i === 0 || scoredConfs[i - 1]! <= c);
  const tailAllHash = ordered.slice(firstHashAt).every((r) => r.conclusion !== undefined);
  if (!ascending || scoredConfs.some((c) => Number.isNaN(c)) || !tailAllHash) failed = true;
  console.log(
    `哈希行首索引=${firstHashAt}(其前 ${scoredConfs.length} 行全是打分行且升序=${ascending},其行全是哈希行=${tailAllHash})`,
  );
  console.log(failed ? "RESULT: FAIL" : `RESULT: OK(${ROWS} 行,${ROUNDS} 轮取中位)`);
  return failed ? 1 : 0;
}

function rowsIdentical(a: FakeRow[], b: FakeRow[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

process.exit(main());
