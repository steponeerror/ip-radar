// round-id-after-lock.test.mjs — 定时轮轮号锁内生成(票 #601)。
// 面:①formatRoundId 形状律 + UTC 钟(钉死 `YYYY-MM-DD-HHMM-<type>`,报告件名换算律
// 不变;活面与 `date -u` 对钟)②roundIdTaken 只读占用查(盘上镜像件/库 tasks.record 两眼,
// 桥 _ops_rounds._round_id_taken 同款;查不了=未占不猜)③nextFreeRoundId 撞号重试
// (被占等下一分钟,3 次仍占=null;now/taken/wait 注入缝零等待)④⑤真进程端到端:
// ④手触轮占住当前分钟并跑完 → 薄壳链拿到锁后生成新轮号起跑,不重放(票面验收;
// 变异靶:生成挪回拿锁前 / 占用查拿掉 → 本测红)⑤连续 3 分钟被占 → exit 17 +
// [round-id-busy](ENVELOPE.md 码表 #601 行)。载具=db-lock.test.mjs 同款 seedWorld
// faux 面,零网络零花费;④⑤含真实分钟边界等待,是套件里最慢的两条(各 ≤70s/≤150s 帽内)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, execFileSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { seedWorld } from "./helpers/seed-world.mjs";
import { formatRoundId, roundIdTaken, nextFreeRoundId, ROUND_ID_TYPES } from "../round-id.mjs";

const HERE = import.meta.dirname;
const AGENT = path.resolve(HERE, "..", "..", "pipeline-core");
const FIXTURES = path.join(AGENT, "fixtures", "pipeline");
const RUN_HEALTH = path.join(HERE, "..", "run-health.mjs");
const LOCK_PROXY = path.join(HERE, "..", "lock-proxy.mjs");

// ── ①形状律 + UTC 钟 ──
test("①formatRoundId:形状 YYYY-MM-DD-HHMM-<type>(P2-5 律;引擎两入口校验同式),UTC 钟(钉死 Date.UTC 锚点)", () => {
  assert.deepEqual(ROUND_ID_TYPES, ["health", "discover"]);
  assert.equal(formatRoundId("health", new Date(Date.UTC(2026, 10, 29, 3, 7))), "2026-11-29-0307-health"); // 月位 0 起:10=11 月
  assert.equal(formatRoundId("discover", new Date(Date.UTC(2026, 0, 1, 0, 0))), "2026-01-01-0000-discover");
  for (const id of [formatRoundId("health"), formatRoundId("discover")]) {
    assert.match(id, /^\d{4}-\d{2}-\d{2}-\d{4}-(health|discover)$/, `活面形状:${id}`);
  }
});

test("①活面对钟:formatRoundId 与 date -u 同钟同形(跨分钟边界重试 10 次)", () => {
  for (let i = 0; i < 10; i++) {
    const sh = execFileSync("date", ["-u", "+%Y-%m-%d-%H%M"], { encoding: "utf8" }).trim();
    if (formatRoundId("health") === `${sh}-health`) return;
    execFileSync("sleep", ["0.3"]);
  }
  assert.fail("formatRoundId 与 date -u 不同钟(getUTC* 漂了?)——10 次重试仍不一致");
});

// ── ②roundIdTaken 只读占用查 ──
test("②roundIdTaken:盘上镜像件/库 record 两眼;库缺/表缺/record 非法=未占不猜", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-roundid-taken-"));
  const opsRoot = path.join(tmp, "ops");
  const dbPath = path.join(tmp, "v2.sqlite");
  const id = "2026-01-01-0307-health";
  try {
    // 双眼全无:未占
    assert.equal(roundIdTaken(id, { dbPath, opsRoot }), false, "无镜像件无库行=未占");
    assert.equal(roundIdTaken(id, { dbPath: path.join(tmp, "absent.sqlite"), opsRoot }), false, "库缺席=未占(不猜)");
    // 第一眼:盘上镜像件
    fs.mkdirSync(path.join(opsRoot, "rounds", id), { recursive: true });
    fs.writeFileSync(path.join(opsRoot, "rounds", id, "state.json"), "{}\n");
    assert.equal(roundIdTaken(id, { dbPath, opsRoot }), true, "镜像件在=占");
    // 第二眼:库 tasks.record 含 roundId(桥同款 LIKE;live/终态都算)。
    // 用无镜像件的另一轮号 id2:第一眼 false、库行补上后 true,两眼互不掩护。
    const id2 = "2026-01-01-0307-discover";
    assert.equal(roundIdTaken(id2, { dbPath, opsRoot }), false, "id2 双眼全无=未占");
    const db = new DatabaseSync(dbPath);
    db.exec("CREATE TABLE tasks (id INTEGER PRIMARY KEY, record TEXT)");
    db.prepare("INSERT INTO tasks (record) VALUES (?)").run(JSON.stringify({ input: { roundId: id2 }, startedAt: 1767229620000 }));
    db.close();
    assert.equal(roundIdTaken(id2, { dbPath, opsRoot }), true, "库行含 roundId=占");
    // 查不了的形态:表缺/库坏=未占不猜(引擎同号复用兜底)
    const db2Path = path.join(tmp, "notasks.sqlite");
    const dbBad = new DatabaseSync(db2Path); dbBad.exec("CREATE TABLE other (x TEXT)"); dbBad.close();
    assert.equal(roundIdTaken(id2, { dbPath: db2Path, opsRoot }), false, "表缺=未占不猜");
    fs.writeFileSync(path.join(tmp, "garbage.sqlite"), "not a sqlite file");
    assert.equal(roundIdTaken(id2, { dbPath: path.join(tmp, "garbage.sqlite"), opsRoot }), false, "库打不开=未占不猜");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ── ③nextFreeRoundId 撞号重试(注入缝:冻结时钟+罐装占用+零等待)──
test("③nextFreeRoundId:当前分钟被占→等下一分钟换号;连续 3 次被占→null(等待恰 2 次);分钟/小时边界换号形状不变", async () => {
  const MIN = 60_000;
  const run = async ({ clock, takenIds }) => {
    const waitCalls = [];
    const id = await nextFreeRoundId({
      type: "health", dbPath: "/nonexistent.sqlite", opsRoot: "/nonexistent-ops",
      now: () => clock, taken: (rid) => takenIds.has(rid),
      wait: async () => { waitCalls.push(clock); clock += MIN; },
    });
    return { id, waitCalls };
  };
  const at = (utcMs) => formatRoundId("health", new Date(utcMs));
  // 空闲:首候选即用,零等待
  const t0 = Date.UTC(2026, 0, 1, 3, 7);
  const free = await run({ clock: t0, takenIds: new Set() });
  assert.equal(free.id, at(t0));
  assert.equal(free.waitCalls.length, 0);
  // 撞一号:等下一分钟换号(等待恰 1 次)
  const bump = await run({ clock: t0, takenIds: new Set([at(t0)]) });
  assert.equal(bump.id, at(t0 + MIN));
  assert.equal(bump.waitCalls.length, 1);
  // 连撞三号:null,等待恰 2 次(末次不再等)
  const busy = await run({ clock: t0, takenIds: new Set([at(t0), at(t0 + MIN), at(t0 + 2 * MIN)]) });
  assert.equal(busy.id, null);
  assert.equal(busy.waitCalls.length, 2);
  // 小时边界:0359 被占 → 0400(形状律不变)
  const roll = await run({ clock: Date.UTC(2026, 0, 1, 3, 59), takenIds: new Set([at(Date.UTC(2026, 0, 1, 3, 59))]) });
  assert.equal(roll.id, "2026-01-01-0400-health");
});

// ── ④真进程端到端(票面验收;变异靶):手触轮占住当前 UTC 分钟(盘上镜像件)→ 薄壳链
//    拿到锁后在锁内生成新轮号起引擎。引擎=桩脚本(录 argv+HELD 标记后即退),不起真
//    faux 轮——真轮的相位前置工件随轮号目录走(TRIAGE 形须 seedWorld 对号预置),桩面
//    直接钉「引擎拿到的轮号 ≠ 被占号」这条验收本身,分钟边界滚动天然免疫。──
test("④手触占住当前分钟 → 薄壳锁内生成新轮号起引擎,引擎拿到的不是被占号", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-roundid-e2e-"));
  const docs = path.join(tmp, "docs");
  const opsRoot = path.join(docs, "ops");
  const db = path.join(tmp, "s.sqlite");
  const id0 = formatRoundId("health"); // 薄壳锁内的首候选=当前 UTC 分钟(先占住它)
  try {
    fs.mkdirSync(path.join(opsRoot, "rounds", id0), { recursive: true });
    fs.writeFileSync(path.join(opsRoot, "rounds", id0, "state.json"), "{}\n"); // 手触轮终态镜像件=占用第一眼
    assert.equal(roundIdTaken(id0, { dbPath: db, opsRoot }), true, "前置:当前分钟轮号已占");
    // 引擎桩:录「薄壳递来的 argv(首位=锁内生成的轮号,次位=seenFile,余=原引擎参数)
    // + HELD 标记」后即退 0
    const seenFile = path.join(tmp, "engine-seen.json");
    const stub = path.join(tmp, "stub-engine.mjs");
    fs.writeFileSync(stub, `import fs from "node:fs";
const [, , roundId, seenFileArg, ...rest] = process.argv;
fs.writeFileSync(seenFileArg, JSON.stringify({ roundId, argv: rest, held: process.env.OPS_V2_DB_LOCK_HELD ?? null }));
`);
    const env = { ...process.env, DOCS_ROOT: docs };
    const p = await new Promise((resolve) => {
      const c = spawn("node", [LOCK_PROXY, "--round-id-template", "health", stub, seenFile, "--db", db], { env, cwd: path.resolve(HERE, "..", "..") });
      let err = "";
      c.stderr.on("data", (d) => (err += d));
      c.on("close", (code) => resolve({ code, err }));
    });
    assert.equal(p.code, 0, `薄壳链应零码收(引擎桩退出码透传):\n${p.err}`);
    const seen = JSON.parse(fs.readFileSync(seenFile, "utf8"));
    assert.equal(seen.held, "1", "引擎桩在 flock 链内被起(HELD=1)=轮号确是锁内生成");
    const roundId = seen.roundId;
    assert.notEqual(roundId, id0, "引擎拿到的是新轮号,不是被占的手触号(变异靶:拿锁前生成/占用查拿掉→roundId==id0 本断言红)");
    assert.match(roundId, /^\d{4}-\d{2}-\d{2}-\d{4}-health$/, "新轮号形状律不变");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ── ⑤真进程弃跑:连续 3 个候选分钟都被占(盘上镜像件预占)→ exit 17 + [round-id-busy]。
//    预占 t0..t4 五个分钟位:t0..t2 供三次撞号,t3/t4 是「测试算位与薄壳首候选跨了分钟
//    边界」的缓冲(边界滚动后候选后移,占用仍在场,弃跑结论不变)。真等待 ≤2 个分钟边界。
test("⑤连续 3 次候选被占:薄壳 exit 17,stderr [round-id-busy] 留痕,引擎不起", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-roundid-busy-"));
  const docs = path.join(tmp, "docs");
  const opsRoot = path.join(docs, "ops");
  try {
    const base = Date.now();
    const base0 = base - (base % 60_000); // 对齐当前 UTC 分钟(=薄壳首候选)
    for (let k = 0; k < 5; k++) {
      const id = formatRoundId("health", new Date(base0 + k * 60_000));
      fs.mkdirSync(path.join(opsRoot, "rounds", id), { recursive: true });
      fs.writeFileSync(path.join(opsRoot, "rounds", id, "state.json"), "{}\n");
    }
    const p = await new Promise((resolve) => {
      // 引擎给空转脚本:弃跑路径绝不应起引擎——若起了会挂住,靠断言 exit 17 兜底
      const sleeper = path.join(tmp, "sleeper.mjs");
      fs.writeFileSync(sleeper, "setTimeout(() => {}, 10 ** 9);\n");
      const c = spawn("node", [LOCK_PROXY, "--round-id-template", "health", sleeper], {
        env: { ...process.env, DOCS_ROOT: docs }, cwd: path.resolve(HERE, "..", ".."),
      });
      let err = "", out = "";
      c.stdout.on("data", (d) => (out += d));
      c.stderr.on("data", (d) => (err += d));
      const cap = setTimeout(() => c.kill("SIGKILL"), 240_000); // 4 分钟帽:两个真分钟边界+余量
      c.on("close", (code, signal) => { clearTimeout(cap); resolve({ code, signal, err, out }); });
    });
    assert.equal(p.code, 17, `连续被占应 exit 17(ENVELOPE 码表 #601 行),实得 ${p.code}:\n${p.err}`);
    assert.match(p.err, /\[round-id-busy\]/, "弃跑 stderr 留痕(cron 日志面)");
    assert.equal(p.out.trim(), "", "弃跑 stdout 零信封(拒跑发生在轮次开始前,同 16 族)");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
