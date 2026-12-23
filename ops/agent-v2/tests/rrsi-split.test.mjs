// rrsi-split.test.mjs — RRSI 劈分不变式(票 #325;裁决 #322 R1 第一次劈分 53=40+13;之后随 roster 演进
// 再冻结,现值=data/split.jsonl 冻结件 meta——#437:原头注把第一次劈分的数当现值写。类别分层、固定种子、
// 名单钉死)。劈分是盲测的答案分发面:名单一旦漂移,演化集成绩与
// 留出集验收就不再可比——本测试把结构不变式钉进 v2 套件(CI 恒跑,零 python 零网络),
// roster 交叉面(需要真 roster dump)按 smoke-glm.test.mjs 判例条件 skip。
//
// 生成器 gen-split.mjs 的确定性(同种子同输入 → 字节级同输出)用 fixture roster 双跑
// 比对钉住——答案名单可复算 = 「证据永不灭失」在劈分层的落点。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { parseRoster } from "../bench/roster.mjs";
import { runLeakCheck, loadRosterText, EXEMPT_MARKER } from "../bench/leak-check.mjs";
import { largestRemainder, mulberry32, shuffled } from "../bench/rrsi-domain/split-lib.mjs"; // #325 F2:分席算法单源对账;#339 ④ 对拍面

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DOMAIN_DIR = path.resolve(HERE, "..", "bench", "rrsi-domain");
const SPLIT_PATH = path.join(DOMAIN_DIR, "data", "split.jsonl");
const GEN_PATH = path.join(DOMAIN_DIR, "gen-split.mjs");
const EXAM_RULES_PATH = path.resolve(HERE, "..", "bench", "exam-rules.json");
const EXEMPTION = EXEMPT_MARKER;

function loadSplit() {
  const lines = fs.readFileSync(SPLIT_PATH, "utf8").split("\n").filter(Boolean);
  const meta = JSON.parse(lines[0]);
  const rows = lines.slice(1).map((l) => JSON.parse(l));
  return { meta, rows, nameLines: lines.slice(1) };
}

function countsBy(rows, key) {
  const m = new Map();
  for (const r of rows) m.set(r[key], (m.get(r[key]) ?? 0) + 1);
  return m;
}

test("split.jsonl 结构不变式:63 演化 + 23 留出,类别分层覆盖,名单行全带行级豁免标记", () => {
  const { meta, rows, nameLines } = loadSplit();
  assert.equal(meta.kind, "ipradar-rrsi-split");
  assert.equal(meta.frozen, true, "名单钉死:meta.frozen 必须为真(重生成须重走裁决)");
  assert.equal(meta.evolve, 63);  // 2026-12-23 #1845 撤源 iptoasn 重冻 64→63(2026-12-23 并 #1807 后 master;2026-12-23 #1805 unit42_timely_iocs 接入重冻演化 64 不变(2026-12-22 #1803 sapics_origin_asn 接入重冻 63→64;#1768 撤 protonvpn 重冻 64→63;#1461 malwarebazaar 接入重冻 63→64   // #1448 spamdomains 接入重冻 53→54;2026-12-02 撤源 data_shield/ziyadnz 重冻 50→48;2026-12-07 #949 rir_org 接入重冻 48→49;2026-12-11 #1039 netapi 接入重冻 49→50
  assert.equal(meta.heldout, 23);   // 2026-12-23 #1845 撤源 iptoasn 重冻留出 23 不变(并 #1807 后 master;2026-12-23 #1807 dnsbunker_cti 接入重冻 22→23(基于 #1805 后的 master 合并树;2026-12-23 #1805 unit42_timely_iocs 接入重冻 21→22(2026-12-22 #1806 codelake_hashes 接入重冻 20→21(#1768 撤源腾出的是演化席 64→63,留出 20 不变);2026-12-12 #1069 netapi_domains 接入重冻 +1;2026-12-10 threatbook_aiagent 接入重冻 16→17(#1020);2026-12-09 ransomware_live 接入重冻 15→16(#1017)

  assert.equal(rows.length, 86, "考题总数 = 86(98 源 − 12 免考;2026-12-23 #1845 撤源 iptoasn 重冻 87→86,并 #1807 后 master;2026-12-23 #1807 dnsbunker_cti 接入重冻 86→87;2026-12-23 #1805 unit42_timely_iocs 接入重冻 85→86;2026-12-22 #1803 sapics_origin_asn 接入重冻 84→85,基于 #1806/#1768 后 master;2026-12-22 #1768 撤 protonvpn 重冻 84→83;2026-12-22 #1806 codelake_hashes 接入重冻 83→84;2026-12-20 #1461 malwarebazaar 接入重冻 83→84;2026-12-19 #1448 spamdomains 接入重冻 +1;2026-12-12 #1069 netapi_domains 接入重冻 +1;2026-12-10 #1020 threatbook_aiagent 接入重冻 +1;2026-12-11 合并 master 后重冻 65→66:#1039 与 #1017 两题并存;2026-12-11 #1039 netapi 接入重冻 +1;2026-12-09 #1017 ransomware_live 接入重冻 +1;2026-12-07 #949 接入重冻 +1;#829 vps_geofeeds 免考重裁 9→10,主会话裁 2026-12-04 多 host 源同 cloud_ranges 先例;#824 vps_providers 免考重裁 8→9,主会话裁 2026-12-04;2026-12-02 撤源 data_shield/ziyadnz 重冻:−2;2026-11-30 #685 maltrail_mass_scanner 接入重冻:+1;2026-11-29 #642 voipbl 接入重冻:+1;2026-11-22 #414 再冻结:撤 sblam #404 − 1,echelon/blocklist_netua/nerd_medconf #397 + 3;2026-12-16 再冻结;2026-12-18 再冻结;2026-12-18 再冻结;2026-12-18 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-20 再冻结;2026-12-20 再冻结;2026-12-20 再冻结;2026-12-20 再冻结;2026-12-20 再冻结;2026-12-20 再冻结;2026-12-20 再冻结;2026-12-22 再冻结;2026-12-24 再冻结;2026-12-24 #1910 再冻结;2026-12-24 再冻结)");
  const evolve = rows.filter((r) => r.set === "evolve");
  const heldout = rows.filter((r) => r.set === "heldout");
  assert.equal(evolve.length, 63);  // 2026-12-23 #1845 撤源 iptoasn 重冻 64→63(2026-12-23 并 #1807 后 master;2026-12-23 #1805 unit42_timely_iocs 接入重冻演化 64 不变(2026-12-22 #1803 接入重冻 63→64;#1768 撤 protonvpn 重冻 64→63; 撤 protonvpn 重冻 64→63;#1461 重冻 63→64
  assert.equal(heldout.length, 23);  // 2026-12-23 #1845 撤源 iptoasn 重冻留出 23 不变;2026-12-23 #1807 dnsbunker_cti 接入重冻 22→23;#1805 unit42_timely_iocs 接入重冻 21→22
  for (const r of rows) assert.ok(r.set === "evolve" || r.set === "heldout");

  const names = rows.map((r) => r.name);
  assert.equal(new Set(names).size, 86, "无重复");  // 2026-12-23 #1845 撤源 iptoasn 重冻 87→86;2026-12-23 #1807 dnsbunker_cti 接入重冻 86→87;#1805 unit42_timely_iocs 接入重冻 85→86(2026-12-22 #1803 接入重冻 84→85;#1768 撤 protonvpn 重冻 84→83;#1806 codelake_hashes 接入重冻 83→84

  const evoSet = new Set(evolve.map((r) => r.name));
  const heldSet = new Set(heldout.map((r) => r.name));
  for (const n of evoSet) assert.ok(!heldSet.has(n), `跨集重复:${n}`);

  // 类别分层:两个集合内 threat/geo_asn/asset 三类都非空(类别覆盖率双侧成立)
  for (const [label, subset] of [["evolve", evolve], ["heldout", heldout]]) {
    const cats = countsBy(subset, "category");
    for (const c of ["threat", "geo_asn", "asset"]) assert.ok(cats.get(c) >= 1, `${label} 缺类别 ${c}`);
  }

  // 行级豁免标记(#308 判例):答案键载体文件,名字行逐行带「禁词引用」豁免,leak 闸放行
  for (const line of nameLines) assert.ok(line.includes(EXEMPTION), `豁免标记缺失:${line.slice(0, 60)}`);
});

test("gen-split.mjs 确定性:同种子同输入双跑字节级一致;最大余数法分层与豁免标记正确", () => {
  // fixture roster:3 类共 10 行 + 2 行免考(download_host '-' → exam-rules exempt 形状),
  // 与真 roster 同列形(name | category | download_host | fields)
  const fixtureRoster = [
    "za1 | threat | z1.example | f",
    "zb2 | threat | z2.example | f",
    "zc3 | threat | z3.example | f",
    "zd4 | threat | z4.example | f",
    "ze5 | threat | z5.example | f",
    "zf6 | geo_asn | z6.example | f",
    "zg7 | geo_asn | z7.example | f",
    "zh8 | asset | z8.example | f",
    "zi9 | asset | z9.example | f",
    "zj0 | asset | z0.example | f",
    "exempt1 | threat | - | f",
    "exempt2 | asset | - | f",
  ].join("\n");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rrsi-split-"));
  const rosterPath = path.join(tmp, "roster.txt");
  const rulesPath = path.join(tmp, "exam-rules.json");
  fs.writeFileSync(rosterPath, fixtureRoster + "\n");
  fs.writeFileSync(
    rulesPath,
    JSON.stringify({ exempt: [
      { name: "exempt1", reason: "fixture 免考形状" },
      { name: "exempt2", reason: "fixture 免考形状" },
    ] }, null, 2),
  );

  // 双跑同种子:heldout=3(threat 2 + geo_asn 1 或按余数),evolve=7
  const run = (out) =>
    execFileSync(process.execPath, [
      GEN_PATH,
      "--roster-file", rosterPath,
      "--exam-rules", rulesPath,
      "--out", out,
      "--evolve", "7",
      "--heldout", "3",
      "--seed", "20261108",
    ]);
  const a = path.join(tmp, "a.jsonl");
  const b = path.join(tmp, "b.jsonl");
  run(a);
  run(b);
  const aText = fs.readFileSync(a, "utf8");
  const bText = fs.readFileSync(b, "utf8");
  assert.equal(aText, bText, "同种子双跑必须字节级一致");

  const { meta, rows, nameLines } = {
    meta: JSON.parse(aText.split("\n")[0]),
    rows: aText.split("\n").slice(1).filter(Boolean).map((l) => JSON.parse(l)),
    nameLines: aText.split("\n").slice(1).filter(Boolean),
  };
  assert.equal(meta.frozen, false, "生成器产物未裁决前 frozen=false;入仓冻结件由人改写 meta");
  assert.equal(rows.length, 10);
  assert.equal(rows.filter((r) => r.set === "heldout").length, 3);
  // 免考剔除:download_host '-' 的 fixture 行不得出现在任何集合
  for (const r of rows) assert.notEqual(r.host, "-");
  // 分层数断言总数与上界(逐类手算勿抄——实现以生成器为准,这里只钉总量与不越界)
  const hc = countsBy(rows.filter((r) => r.set === "heldout"), "category");
  let hsum = 0;
  for (const [c, n] of hc) {
    hsum += n;
    const total = fixtureRoster.split("\n").filter((l) => l.includes(`| ${c} |`) && !l.includes("| - |")).length;
    assert.ok(n <= total, `类别 ${c} 留出数超类内考题数`);
  }
  assert.equal(hsum, 3);
  for (const line of nameLines) assert.ok(line.includes(EXEMPTION), "生成行必须带豁免标记(冻结件同律)");
  fs.rmSync(tmp, { recursive: true, force: true });
});

// #437:生成器缺省席位数 = 现冻结件 meta。原手写缺省 40/13 是裁决当时的值,#414 再冻结(63 题)后
// 不带 --evolve/--heldout 跑生成器会直接撞「考题宇宙 63 ≠ evolve+heldout 53」。行为面:按冻结件 meta
// 的题数造一份合成 roster(考题 meta.total 行 + 免考 meta.exemptTotal 行),不带席位数参数真跑生成器,
// 产物 meta 的席位数/种子须与冻结件一致;用法面:--help 文案里的缺省值同一来源(常量单源)。
// 产物落临时目录——仓内冻结件 data/split.jsonl 不被本测触碰(重劈须重走裁决)。
test("gen-split.mjs 缺省入参 = 冻结件 meta(#437):不带 --evolve/--heldout 真跑,席位/种子与冻结件一致;--help 缺省值同源", () => {
  const frozen = loadSplit().meta;
  const cats = ["threat", "geo_asn", "asset"];
  const lines = [];
  for (let i = 0; i < frozen.total; i++) lines.push(`q${String(i).padStart(3, "0")} | ${cats[i % cats.length]} | q${i}.example | f`);
  for (let i = 0; i < frozen.exemptTotal; i++) lines.push(`xexempt${String(i).padStart(2, "0")} | ${cats[i % cats.length]} | - | f`);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rrsi-split-default-"));
  try {
    const rosterPath = path.join(tmp, "roster.txt");
    const rulesPath = path.join(tmp, "exam-rules.json");
    const outPath = path.join(tmp, "split.jsonl");
    fs.writeFileSync(rosterPath, lines.join("\n") + "\n");
    fs.writeFileSync(rulesPath, JSON.stringify({
      exempt: lines.filter((l) => l.includes("| - |")).map((l) => ({ name: l.split(" | ")[0], reason: "fixture 免考形状" })),
    }));
    let genErr = null;
    try {
      execFileSync(process.execPath, [GEN_PATH, "--roster-file", rosterPath, "--exam-rules", rulesPath, "--out", outPath]);
    } catch (e) {
      genErr = e;
    }
    assert.ok(genErr === null, `不带席位数参数须能跑(缺省席位数 ≠ 冻结件题数):${String(genErr?.stderr ?? genErr?.message ?? "").slice(0, 400)}`);
    const out = JSON.parse(fs.readFileSync(outPath, "utf8").split("\n")[0]);
    const pick = (m) => ({ total: m.total, evolve: m.evolve, heldout: m.heldout, rosterTotal: m.rosterTotal, exemptTotal: m.exemptTotal, seed: m.seed });
    assert.deepEqual(pick(out), pick(frozen), "缺省席位数/种子 = 冻结件 meta");
    assert.equal(out.frozen, false, "生成器只产未冻结件");
    const help = spawnSync(process.execPath, [GEN_PATH, "--help"], { encoding: "utf8" });
    assert.equal(help.status, 0, "--help 退出码 0");
    assert.ok(
      help.stderr.includes(`[--evolve ${frozen.evolve}] [--heldout ${frozen.heldout}] [--seed ${frozen.seed}]`),
      `--help 文案的缺省值须 = 冻结件 meta:${help.stderr}`,
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ── mulberry32/shuffled 跨实现对拍(#339 ④;Standards 终审判断 2)──
// split-lib.mjs 导出款(gen-universe 消费)与 gen-split.mjs 内联款(输出由本文件冻结钉住)
// 是两份独立拷贝,header 有「逐字节同算法」之约无牙;本测双钉:源码逐字对拍 + 同种子
// 同序列行为对拍。钉住现状型守测(两实现当前一致,无红相可先观察——防的是单方漂移)。
function extractFn(src, name) {
  const start = src.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `gen-split.mjs 缺内联 function ${name}`);
  const open = src.indexOf("{", start);
  let depth = 0;
  for (let i = open; i < src.length; i++) {
    if (src[i] === "{") depth += 1;
    else if (src[i] === "}") { depth -= 1; if (depth === 0) return src.slice(start, i + 1); }
  }
  assert.fail(`function ${name} 花括号不闭合`);
}

test("mulberry32/shuffled 跨实现对拍(#339 ④):split-lib 导出款与 gen-split 内联款同种子同序列", () => {
  const genSrc = fs.readFileSync(GEN_PATH, "utf8");
  const seq = (fn, seed) => { const r = fn(seed); return Array.from({ length: 1000 }, () => r()); };
  const shuffle = (fn, seed) => fn(["a", "b", "c", "d", "e", "f", "g", "h"], mulberry32(seed));
  for (const name of ["mulberry32", "shuffled"]) {
    const inlineSrc = extractFn(genSrc, name);
    const inlineFn = new Function(`${inlineSrc}; return ${name};`)();
    const libFn = name === "mulberry32" ? mulberry32 : shuffled;
    // 源码逐字对拍(toString 不含 export 前缀;逐字节同=header 之约落机检)
    assert.equal(inlineSrc, String(libFn), `${name}:gen-split 内联款与 split-lib 导出款源码须逐字节同`);
    // 行为对拍:同种子同序列逐值相同(多种子)
    if (name === "mulberry32")
      for (const seed of [0, 1, 42, 20261108, 0xdeadbeef])
        assert.deepEqual(seq(inlineFn, seed), seq(libFn, seed), `mulberry32 种子 ${seed} 序列漂移`);
    else
      for (const seed of [0, 7, 20261108])
        assert.deepEqual(shuffle(inlineFn, seed), shuffle(libFn, seed), `shuffled 种子 ${seed} 序列漂移`);
  }
});

test("gen-split.mjs 冻结件拒绝覆盖:目标已存在且 frozen=true 时 exit 1(#325 F2)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rrsi-split-frozen-"));
  const rosterPath = path.join(tmp, "roster.txt");
  const rulesPath = path.join(tmp, "exam-rules.json");
  const outPath = path.join(tmp, "split.jsonl");
  // 10 考题 fixture(与确定性测试同形),先跑一次生成,再把产物首行改 frozen=true 模拟冻结件
  fs.writeFileSync(rosterPath, [
    "za1 | threat | z1.example | f", "zb2 | threat | z2.example | f",
    "zc3 | threat | z3.example | f", "zd4 | threat | z4.example | f",
    "ze5 | threat | z5.example | f", "zf6 | geo_asn | z6.example | f",
    "zg7 | geo_asn | z7.example | f", "zh8 | asset | z8.example | f",
    "zi9 | asset | z9.example | f", "zj0 | asset | z0.example | f",
  ].join("\n") + "\n");
  fs.writeFileSync(rulesPath, JSON.stringify({ exempt: [] }, null, 2));
  const gen = (out) => execFileSync(process.execPath, [
    GEN_PATH, "--roster-file", rosterPath, "--exam-rules", rulesPath,
    "--out", out, "--evolve", "7", "--heldout", "3", "--seed", "20261108",
  ]);
  gen(outPath);
  const frozen = fs.readFileSync(outPath, "utf8").split("\n");
  frozen[0] = frozen[0].replace("\"frozen\":false", "\"frozen\":true");
  fs.writeFileSync(outPath, frozen.join("\n"));
  const before = fs.readFileSync(outPath, "utf8");
  // 覆盖已冻结件 → exit 1 + 提示(答案分发面禁静默重写)
  let rc = 0, stderr = "";
  try {
    gen(outPath);
  } catch (e) {
    rc = e.status ?? 0;
    stderr = String(e.stderr ?? "");
  }
  assert.equal(rc, 1, "冻结件覆盖须 exit 1");
  assert.ok(stderr.includes("拒绝覆盖"), "提示须写明拒绝覆盖与须先手工改回 false");
  assert.equal(fs.readFileSync(outPath, "utf8"), before, "冻结件不得被改动");
  // frozen=false(或首行非 JSON)→ 正常覆盖,不拦
  frozen[0] = frozen[0].replace("\"frozen\":true", "\"frozen\":false");
  fs.writeFileSync(outPath, frozen.join("\n"));
  gen(outPath);
  assert.ok(fs.readFileSync(outPath, "utf8").split("\n")[0].includes("\"frozen\":false"), "未冻结件重生成正常覆写");
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("split.jsonl 分席重算复现(#325 F2):行计数经 largestRemainder(·, 留出席位) = meta.heldoutSeats;留出行各类计数 = 分席值", () => {
  // 劈分是盲测的答案分发面,meta 自称「类别分层最大余数法」就必须可重算复现——
  // 冻结件若是旧逻辑/手工调过的产物(席位与当前生成器对当前考题计数不符),此处红。
  const { meta, rows } = loadSplit();
  const counts = {};
  for (const r of rows) counts[r.category] = (counts[r.category] ?? 0) + 1;
  const seats = largestRemainder(counts, meta.heldout);
  const seatsObj = Object.fromEntries([...seats.entries()]);
  assert.deepEqual(seatsObj, meta.heldoutSeats,
    `meta.heldoutSeats 不是当前生成器对考题计数的分席产物:重算 ${JSON.stringify(seatsObj)} ≠ meta ${JSON.stringify(meta.heldoutSeats)}(#325 F2:出处链断裂)`);
  const held = countsBy(rows.filter((r) => r.set === "heldout"), "category");
  for (const [c, n] of Object.entries(meta.heldoutSeats))
    assert.equal(held.get(c) ?? 0, n, `留出行类别 ${c} 计数 ≠ 分席值`);
});

// roster 交叉面:考题宇宙随 roster 演进而漂移时,冻结名单必须红——CI 无 roster 取数面
// (无 python 解释器/无 BENCH_ROSTER_FILE)按 smoke-glm 判例 skip;本地/验收跑必绿。
let rosterText = null;
try {
  // loadRosterText 单源取数面(优先 env BENCH_ROSTER_FILE,退 spawn python)——失败
  // (无解释器/无 ipdb)= 环境 frontier,skip 而非红(smoke-glm.test.mjs 判例)
  rosterText = loadRosterText({ env: process.env });
} catch {
  rosterText = null;
}
const SKIP_ROSTER = rosterText ? false : "无 roster 取数面(BENCH_ROSTER_FILE 未设且 spawn 失败)";

test("split.jsonl 名单 ⊆ 真 roster 考题集,类别一致,且域目录过 leak 闸", { skip: SKIP_ROSTER }, () => {
  const { meta, rows } = loadSplit();
  const examRules = JSON.parse(fs.readFileSync(EXAM_RULES_PATH, "utf8"));
  const roster = parseRoster(rosterText);
  // 免考面单源:exam-rules.json exempt[].name(票面 8 内部/派生源免考,#824 8→9,#829 9→10,#1178 10→11,#1355 11→12;判据=download_host '-')
  const exemptNames = new Set((examRules.exempt ?? []).map((e) => e.name));
  const exam = roster.filter((r) => !exemptNames.has(r.name));
  assert.equal(exam.length, 86, `真 roster 考题数漂移:${exam.length} ≠ 86——冻结名单须重裁(2026-12-23 #1845 撤源 iptoasn 重冻 87→86,并 #1807 后 master;2026-12-23 #1807 dnsbunker_cti 接入重冻 86→87,基于 #1805 后的 master 合并树;2026-12-23 #1805 unit42_timely_iocs 接入重冻 85→86;2026-12-22 #1803 sapics_origin_asn 接入重冻 84→85,基于 #1806/#1768 后 master;2026-12-22 #1806 codelake_hashes 接入重冻 83→84;2026-12-22 #1768 撤 protonvpn 重冻 84→83;2026-12-20 #1461 malwarebazaar 接入重冻 83→84;2026-12-19 #1448 spamdomains 接入重冻 70→71;2026-12-12 #1069 netapi_domains 接入重冻 +1;2026-12-10 #1020 threatbook_aiagent 接入重冻 66→67;2026-12-11 合并 master 后重冻 65→66:#1039 与 #1017 两题并存;2026-12-11 #1039 netapi 接入重冻 64→65;2026-12-09 #1017 ransomware_live 接入重冻 64→65;2026-12-07 #949 rir_org 接入重冻 63→64;#829 vps_geofeeds 免考重裁 9→10,主会话裁 2026-12-04;#824 vps_providers 免考重裁 8→9,主会话裁 2026-12-04;2026-12-02 撤源 data_shield/ziyadnz 重冻;2026-11-30 #685 maltrail_mass_scanner 接入重冻;2026-11-29 #642 voipbl 接入重冻;2026-11-22 #414 再冻结;2026-12-16 再冻结;2026-12-18 再冻结;2026-12-18 再冻结;2026-12-18 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-19 再冻结;2026-12-20 再冻结;2026-12-20 再冻结;2026-12-20 再冻结;2026-12-20 再冻结;2026-12-20 再冻结;2026-12-20 再冻结;2026-12-20 再冻结;2026-12-22 再冻结;2026-12-24 再冻结;2026-12-24 #1910 再冻结;2026-12-24 再冻结)`);

  const byName = new Map(exam.map((r) => [r.name, r]));
  for (const r of rows) {
    const src = byName.get(r.name);
    assert.ok(src, `名单成员不在考题宇宙:${r.name}`);
    assert.equal(src.category, r.category, `类别漂移:${r.name}`);
    assert.notEqual(src.host, "-", `免考源混入:${r.name}`);
  }
  const members = new Set(rows.map((r) => r.name));
  for (const src of exam) assert.ok(members.has(src.name), `考题缺席劈分:${src.name}`);
  assert.equal(meta.ticket, "#325");

  // 域目录整体过 leak 闸(缺省面之外把域文件全量点名:adapter/SKILL/PATTERNS/rrsi.json
  // 不在 leak 缺省面 bench/** 的载体豁免名单里,split.jsonl 靠行级豁免标记放行)
  const files = [];
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      // __pycache__ 跳过(#325 F1 判例):pyc 是源码的编译派生物,行级豁免标记不随编译
      // 存活(critic_needles 的共享基建豁免词汇表会以字面量进 pyc)——扫 authored 源即可。
      if (e.name === "node_modules" || e.name === "__pycache__") continue;
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else files.push(p);
    }
  };
  walk(DOMAIN_DIR);
  const result = runLeakCheck({ rosterText, files });
  assert.deepEqual(result.hits, [], `域目录 leak 命中:${result.hits.map((h) => h.text.slice(0, 60)).join("; ")}`);
  assert.equal(result.scannedFiles.length, files.length, "扫描覆盖不足:域文件必须全量入面");
});
