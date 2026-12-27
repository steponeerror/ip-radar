// refreeze.test.mjs — #1075 步骤 5:脱离加源轮的重冻入口。
// refreezeBench({ sandbox, python, log, exec, tag, heldout }) = runLift 第 4、4b、5 步里
// 与加源轮无关的重冻段(解冻→gen-universe→复冻→gen-split→复冻 + 基准说明纯数字同步 +
// rrsi 两处测试钉同步)抽成导出函数,函数体逐字节搬(不重构);它自己跑 rosterDump 取
// roster、自己从 exam-rules.json 取免考面,席位数走 heldoutSeatsFor(examN)(形状律单源),
// --heldout 可覆盖(免考重裁场次席位是人裁)。加源才有的语义不在此函数:发现冒烟钉与 metadata 快照行
// 由 scripts/check_source_counts.py --fix 同步(lift 第 3 步);EFU 清单行数钉仍在 runLift。refreeze.mjs = CLI 入口:调 refreezeBench、
// 跑 ops 门(lib-sh + npm test)、结尾打印「人要确认的钉数」(不 commit/push/开 PR)。
// 测试写法照 lift-refreeze-sync.test.mjs:合成面钉行为 + 真仓件只读回归钉钉面在场。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { refreezeBench, collectPinLocations, heldoutSeatsFor } from "../refreeze.mjs";
import { setFrozenFlag } from "../add-lift.mjs";

const HERE = import.meta.dirname;
const REPO = path.resolve(HERE, "..", "..", "..");
const read = (p) => fs.readFileSync(path.join(REPO, p), "utf8");

// ── 夹具沙箱:最小重冻面(universe/split 冻结件 + exam-rules + gen-split/rrsi.json + 两个钉测试)──
function fixtureSandbox({ roster = 72, exempt = 8 } = {}) {
  const sb = fs.mkdtempSync(path.join(os.tmpdir(), "refreeze-sb-"));
  const av = path.join(sb, "ops", "agent-v2");
  for (const d of [
    path.join(av, "bench", "add-domain", "data"),
    path.join(av, "bench", "rrsi-domain", "data"),
    path.join(av, "tests"),
    path.join(sb, "backend"),
  ]) fs.mkdirSync(d, { recursive: true });
  const examN = roster - exempt;
  fs.writeFileSync(path.join(av, "bench", "add-domain", "data", "universe.jsonl"),
    JSON.stringify({ total: examN, rosterTotal: roster, frozen: true }) + "\n" +
    Array.from({ length: examN }, (_, i) => JSON.stringify({ name: `s${i}` })).join("\n") + "\n");
  fs.writeFileSync(path.join(av, "bench", "rrsi-domain", "data", "split.jsonl"),
    JSON.stringify({ total: examN, evolve: examN - 15, heldout: 15, rosterTotal: roster, exemptTotal: exempt, frozen: true }) + "\n");
  const exemptNames = Array.from({ length: exempt }, (_, i) => `{"name":"x${i}"}`).join(",");
  fs.writeFileSync(path.join(av, "bench", "exam-rules.json"), `{"exempt":[${exemptNames}]}`);
  fs.writeFileSync(path.join(av, "bench", "rrsi-domain", "gen-split.mjs"),
    ["// gen-split.mjs — fixture",
     "function parseArgs(argv) {",
     "  const out = { rosterFile: null, examRules: null, out: null, evolve: 48, heldout: 15, seed: DEFAULT_SEED };",
     '    console.error("用法:node gen-split.mjs --roster-file <dump> [--exam-rules PATH] [--out PATH] [--evolve 48] [--heldout 15] [--seed 20261108]");',
     "}",
     "//                      [--evolve 48] [--heldout 15] [--seed 20261108](缺省=现冻结件 meta)",
    ].join("\n") + "\n");
  fs.writeFileSync(path.join(av, "bench", "rrsi-domain", "rrsi.json"),
    '{\n  "_doc": "ipradar 域:#322 RRSI 盲测演化(64 题 = 72 源 − 8 免考,49 演化 / 15 留出,冻结在 data/split.jsonl;2099-01-01 按冻结件核对)。粒度说明留人工。",\n  "T": 25\n}\n');
  fs.writeFileSync(path.join(av, "tests", "rrsi-split.test.mjs"),
    ['test("rrsi split 结构不变式:49 演化 + 15 留出", () => {',
     "  assert.equal(meta.evolve, 49);",
     "  assert.equal(meta.heldout, 15);",
     '  assert.equal(rows.length, 64, "考题总数 = 64(72 源 − 8 免考;旧注记)");',
     "  assert.equal(evolve.length, 49);",
     "  assert.equal(heldout.length, 15);",
     '  assert.equal(new Set(names).size, 64, "无重复");',
     "  assert.equal(exam.length, 64, `真 roster 考题数漂移:${exam.length} ≠ 64——冻结名单须重裁(旧注记)`);",
    ].join("\n") + "\n");
  fs.writeFileSync(path.join(av, "tests", "rrsi-domain.test.mjs"),
    '  assert.equal(criticProbe.total, 64, "每考题一行一针(64 行;旧注记)");\n');
  return { sb, av, examN, roster, exempt };
}

function fakeExec(log2, { rosterNames, onGenSplit, onGenUniverse } = {}) {
  const calls = [];
  const exec = async (cmd, args, opts = {}) => {
    const key = `${cmd} ${args.join(" ")}`;
    calls.push({ cmd, args, opts });
    if (args[0] === "-m" && args[1] === "ipdb._registry") {
      return { stdout: (rosterNames ?? []).map((n) => `${n} | threat | h.example | ip`).join("\n") + "\n", stderr: "" };
    }
    if (args[0] === "bench/add-domain/gen-universe.mjs") {
      onGenUniverse?.(opts);
      return { stdout: "ok", stderr: "" };
    }
    if (args[0] === "bench/rrsi-domain/gen-split.mjs") {
      // 假 gen-split:按收到的 --evolve/--heldout 重写 split.jsonl meta(冻结位解开时;复冻位由 refreezeBench 翻)
      const i = args.indexOf("--roster-file");
      const dump = fs.readFileSync(args[i + 1], "utf8");
      const n = dump.trim().split("\n").length;
      const evolve = Number(args[args.indexOf("--evolve") + 1]);
      const heldout = Number(args[args.indexOf("--heldout") + 1]);
      const sp = path.join(opts.cwd ?? "", "bench", "rrsi-domain", "data", "split.jsonl");
      // 真 gen-split 的形状:total=exam 数(真 roster − 免考);从 exam-rules.json 取免考面
      const examRules = JSON.parse(fs.readFileSync(path.join(opts.cwd ?? "", "bench", "exam-rules.json"), "utf8"));
      const total = n - examRules.exempt.length;
      fs.writeFileSync(sp, JSON.stringify({ total, evolve, heldout, rosterTotal: n, exemptTotal: examRules.exempt.length, frozen: false }) + "\n");
      onGenSplit?.(args);
      return { stdout: "ok", stderr: "" };
    }
    throw new Error(`fake exec 未处理:${key}`);
  };
  return { exec, calls };
}

// ── ② 调用序列 + 冻结位翻转真文件行为 ──
test("refreezeBench 调用序列(#1075 步骤 5):解冻→gen-universe→复冻→gen-split→复冻;冻结件 meta 跟上", async () => {
  const { sb, av, examN, roster, exempt } = fixtureSandbox();
  const rosterNames = Array.from({ length: roster }, (_, i) => `src${i}`);
  const { exec, calls } = fakeExec(null, { rosterNames });
  const logs = [];
  const uniPath = path.join(av, "bench", "add-domain", "data", "universe.jsonl");
  const spPath = path.join(av, "bench", "rrsi-domain", "data", "split.jsonl");
  assert.equal(JSON.parse(fs.readFileSync(spPath, "utf8").split("\n")[0]).frozen, true, "夹具初始冻结");
  const seats = heldoutSeatsFor(examN);
  const r = await refreezeBench({ sandbox: sb, python: "py3", log: (m) => logs.push(m), exec, tag: "2026-12-16" });
  // 调用序列:roster dump → gen-universe → gen-split(各恰一次;dump 含 split 用的 roster-file 写盘)
  const genU = calls.filter((c) => c.args[0] === "bench/add-domain/gen-universe.mjs");
  const genS = calls.filter((c) => c.args[0] === "bench/rrsi-domain/gen-split.mjs");
  assert.equal(genU.length, 1, "gen-universe 恰一次");
  assert.equal(genS.length, 1, "gen-split 恰一次");
  assert.ok(calls.findIndex((c) => c.args[0] === "bench/add-domain/gen-universe.mjs")
          < calls.findIndex((c) => c.args[0] === "bench/rrsi-domain/gen-split.mjs"), "gen-universe 在 gen-split 前");
  assert.deepEqual(genS[0].args.slice(argsIdxOf(genS[0].args, "--evolve")), ["--evolve", String(examN - seats), "--heldout", String(seats)], "席位数=heldoutSeatsFor(examN)");
  // 冻结位:两件复冻后都是 true(setFrozenFlag 真文件翻转过)
  assert.equal(JSON.parse(fs.readFileSync(uniPath, "utf8").split("\n")[0]).frozen, true, "universe 复冻");
  assert.equal(JSON.parse(fs.readFileSync(spPath, "utf8").split("\n")[0]).frozen, true, "split 复冻");
  // 返回面:runLift 接 PR 正文用的四行数
  assert.equal(r.rosterTotalAfter, roster);
  assert.equal(r.seats, seats);
  assert.equal(r.splitAfter.total, examN);
  // 假 gen-split 停在未冻形被复冻=refreezeBench 第二步 setFrozenFlag(true) 真的执行过
  assert.ok(logs.some((m) => m.includes("rrsi.json")), "4b 同步日志在场");
  fs.rmSync(sb, { recursive: true, force: true });
});

function argsIdxOf(args, flag) { return args.indexOf(flag); }

// ── M4 变异面在测试 ②:漏掉 split 复冻(第二步 setFrozenFlag(true))→ 上面的「split 复冻」断言红 ──

// ── ③ 席位缺省=heldoutSeatsFor(examN);--heldout 覆盖时 gen-split 与 4b 同步都按覆盖值 ──
test("refreezeBench --heldout 覆盖(#1075 步骤 5):gen-split --heldout 与缺省席位同步都按覆盖值", async () => {
  const { sb, av, examN } = fixtureSandbox();
  const rosterNames = Array.from({ length: 72 }, (_, i) => `src${i}`);
  const { exec } = fakeExec(null, { rosterNames });
  const override = 3;
  const r = await refreezeBench({ sandbox: sb, python: "py3", log: () => {}, exec, tag: "2026-12-16", heldout: override });
  assert.equal(r.seats, override, "返回席位=覆盖值");
  const gen = fs.readFileSync(path.join(av, "bench", "rrsi-domain", "gen-split.mjs"), "utf8");
  assert.ok(gen.includes(`evolve: ${examN - override}, heldout: ${override}, seed: DEFAULT_SEED`), "4b 缺省席位按覆盖值写");
  fs.rmSync(sb, { recursive: true, force: true });
});

test("refreezeBench 缺省席位(#1075 步骤 5)=heldoutSeatsFor(examN)(形状律单源)", async () => {
  const { sb, av, examN } = fixtureSandbox();
  const { exec } = fakeExec(null, { rosterNames: Array.from({ length: 72 }, (_, i) => `src${i}`) });
  const r = await refreezeBench({ sandbox: sb, python: "py3", log: () => {}, exec, tag: "2026-12-16" });
  assert.equal(r.seats, heldoutSeatsFor(examN), "缺省=heldoutSeatsFor");
  const gen = fs.readFileSync(path.join(av, "bench", "rrsi-domain", "gen-split.mjs"), "utf8");
  assert.ok(gen.includes(`evolve: ${examN - heldoutSeatsFor(examN)}, heldout: ${heldoutSeatsFor(examN)}, seed: DEFAULT_SEED`), "4b 缺省席位跟 heldoutSeatsFor");
  fs.rmSync(sb, { recursive: true, force: true });
});

// ── ④ 重冻之后 gen-split 缺省席位与 rrsi.json 首句被同步(复用 lift-refreeze-sync 断言)──
test("refreezeBench 4b 同步(#1075 步骤 5):重冻后 gen-split 三处席位面与 rrsi.json 首句跟新 meta;_doc 首句之后不动", async () => {
  const { sb, av, examN } = fixtureSandbox();
  const { exec } = fakeExec(null, { rosterNames: Array.from({ length: 72 }, (_, i) => `src${i}`) });
  await refreezeBench({ sandbox: sb, python: "py3", log: () => {}, exec, tag: "2026-12-16" });
  const gen = fs.readFileSync(path.join(av, "bench", "rrsi-domain", "gen-split.mjs"), "utf8");
  const seats = heldoutSeatsFor(examN);
  assert.ok(gen.includes(`evolve: ${examN - seats}, heldout: ${seats}, seed: DEFAULT_SEED`), "缺省席位面跟新 meta");
  assert.ok(gen.includes(`[--evolve ${examN - seats}] [--heldout ${seats}]`), "--help/头注面跟新 meta");
  const doc = fs.readFileSync(path.join(av, "bench", "rrsi-domain", "rrsi.json"), "utf8");
  assert.ok(doc.includes(`${examN} 题 = 72 源 − 8 免考,${examN - seats} 演化 / ${seats} 留出`), "_doc 首句数字串跟新 meta");
  assert.ok(doc.includes("粒度说明留人工。"), "_doc 首句之后逐字不变");
  // rrsi 两处测试钉也同步到新 meta + tag 注记
  const split = fs.readFileSync(path.join(av, "tests", "rrsi-split.test.mjs"), "utf8");
  assert.ok(split.includes(`assert.equal(rows.length, ${examN},`), "rows.length 钉同步");
  assert.ok(split.includes(`assert.equal(meta.heldout, ${seats});`), "meta.heldout 钉同步");
  assert.ok(split.includes("2026-12-16 再冻结"), "钉注记带 tag");
  const domain = fs.readFileSync(path.join(av, "tests", "rrsi-domain.test.mjs"), "utf8");
  assert.ok(domain.includes(`assert.equal(criticProbe.total, ${examN},`), "critic 针数钉同步");
  fs.rmSync(sb, { recursive: true, force: true });
});

// ── ① 真仓只读回归:collectPinLocations 找到的行号与钉数和冻结件 meta 一致 ──
test("collectPinLocations(#1075 步骤 5):真仓钉数现找,行号与值和冻结件 meta 一致(只读)", () => {
  const splitMeta = JSON.parse(read("ops/agent-v2/bench/rrsi-domain/data/split.jsonl").split("\n")[0]);
  const uniMeta = JSON.parse(read("ops/agent-v2/bench/add-domain/data/universe.jsonl").split("\n")[0]);
  const pins = collectPinLocations(REPO);
  const byWhat = Object.fromEntries(pins.map((p) => [p.what, p]));
  assert.equal(byWhat["rows.length 钉"].value, splitMeta.total, "rows.length=split meta total");
  assert.equal(byWhat["meta.heldout 钉"].value, splitMeta.heldout, "meta.heldout=split meta heldout");
  assert.equal(byWhat["critic 针数钉"].value, splitMeta.total, "criticProbe.total=split meta total");
  assert.ok(byWhat["EFU_BASELINE 钉"].value > 0, "EFU_BASELINE 在场");
  assert.equal(byWhat["发现冒烟计数钉"].value, splitMeta.rosterTotal, "发现冒烟计数=rosterTotal(#1449 phishunt 接入重冻 82→83)");
  assert.ok(byWhat["OLD_CATEGORIES 快照行数"].value > 0, "OLD_CATEGORIES 块行数在场");
  // 行号现算:拿真文件按行号核对内容确实含钉形
  const splitSrc = read("ops/agent-v2/tests/rrsi-split.test.mjs").split("\n");
  assert.ok(splitSrc[byWhat["rows.length 钉"].line - 1].includes(`assert.equal(rows.length, ${splitMeta.total},`), "rows.length 行号准");
  const uni = byWhat["universe.jsonl meta"], sp = byWhat["split.jsonl meta"];
  assert.equal(uni.value.rosterTotal, uniMeta.rosterTotal, "universe meta rosterTotal 一致");
  assert.equal(sp.value.heldout, splitMeta.heldout, "split meta heldout 一致");
  // 只读:重跑同结果
  assert.deepEqual(collectPinLocations(REPO), pins, "只读幂等");
});

// ── 加源才有的语义不在 refreezeBench:夹具树上没有发现冒烟钉/metadata 快照面也能跑完 ──
test("refreezeBench 不碰加源语义面(#1075 步骤 5):无 backend/tests 钉文件也跑完,不报钉面漂移", async () => {
  const { sb } = fixtureSandbox();
  const { exec } = fakeExec(null, { rosterNames: Array.from({ length: 72 }, (_, i) => `src${i}`) });
  const r = await refreezeBench({ sandbox: sb, python: "py3", log: () => {}, exec, tag: "2026-12-16" });
  assert.ok(r.splitAfter.total > 0, "重冻链跑完");
  assert.ok(read("ops/agent-v2/refreeze.mjs").includes("本次未改;增删源后请跑 scripts/check_source_counts.py --fix(快照多出的行手改)"), "钉提醒文案指向 scripts/check_source_counts.py --fix,并带上增删源后要做什么(卡 2 U4 #2029)");
  assert.ok(!read("ops/agent-v2/refreeze.mjs").includes("本次未改,如有增删源请核对"), "旧钉提醒文案已退场(卡 2 U4 #2029)");
  fs.rmSync(sb, { recursive: true, force: true });
});
