// round-id-after-lock.test.mjs — 定时轮轮号锁内生成(票 #601;返工按评审 M1/M4/S1/S3/S4)。
// 面:①formatRoundId 形状律 + UTC 钟(钉死 `YYYY-MM-DD-HHMM-<type>`,报告件名换算律
// 不变;活面与 `date -u` 对钟)+ waitNextMinute 50ms 护栏(S1,桥 _ops_rounds.py:145
// 同款)②roundIdTaken 只读占用查(盘上镜像件/库 tasks.record 两眼,桥
// _ops_rounds._round_id_taken 同款;查不了=未占不猜,stderr 留痕)③nextFreeRoundId
// 撞号重试(被占等下一分钟,3 次仍占=null;now/taken/wait 注入缝零等待)④真进程
// **持锁形**(返工 M4:替换原「预占即起」形——裸 flock 占住锁 → 薄壳 flock -w 上等 →
// 等锁期间写当前分钟镜像件(=手触轮在 cron 等锁窗内跑完)→ 断言引擎拿到 ≠ 该分钟;
// 钉「号是拿锁**之后**算的」,拿锁前生成(查占用保留)的变异本测红)+ 慢桩引擎 1.5s
// 后独特码退出,钉退出码透传与「等满引擎生命周期再退」⑤真进程弃跑:连续 3 分钟被占
// → exit 18 + [round-id-busy](ENVELOPE.md 码表 #601 行;首版 17 撞 abort-round.mjs,
// 返工 M2 改 18)⑥不带模板 + 环境 HELD=1 → 仍走 flock 面起引擎(返工 M1:#583「永远
// 当代理」不变量)。④⑤独立临时目录与库,test.concurrent 并行(S4);真进程失败路径
// 按临时目录路径整链收掉(killMatching / killOnAbort;防 flock/held 再入/空转引擎过继成孤儿)。
import test, { describe, mock } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, execFileSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { formatRoundId, roundIdTaken, nextFreeRoundId, waitNextMinute, ROUND_ID_TYPES } from "../round-id.mjs";
import { dbLockPath, DB_LOCK_WAIT_ENV } from "../db-lock.mjs";
import { waitFor, flockPids, holdLock, killMatching, killOnAbort } from "./helpers/wait-for.mjs"; // 等条件不等时长(卡4 U9 起建,卡 9 扩)

const HERE = import.meta.dirname;
const LOCK_PROXY = path.join(HERE, "..", "lock-proxy.mjs");

// 失败路径整链清理(S3):薄壳 detached 起组。现在靠 tests/helpers/wait-for.mjs 的两个函数收链:
// killMatching 按临时目录路径找齐 argv 带它的进程和后代一起杀(不留过继孤儿);killOnAbort 在测试级
// 超时时做同一件事。旧形只 SIGKILL 链首,sleeper 过继活 10⁹ms 握着临时锁。

// ── ①形状律 + UTC 钟 ──
test("①formatRoundId:形状 YYYY-MM-DD-HHMM-<type>(P2-5 律;引擎两入口校验同式),UTC 钟(钉死 Date.UTC 锚点)", { timeout: 10_000 }, () => {
  assert.deepEqual(ROUND_ID_TYPES, ["health", "discover"]);
  assert.equal(formatRoundId("health", new Date(Date.UTC(2026, 10, 29, 3, 7))), "2026-11-29-0307-health"); // 月位 0 起:10=11 月
  assert.equal(formatRoundId("discover", new Date(Date.UTC(2026, 0, 1, 0, 0))), "2026-01-01-0000-discover");
  for (const id of [formatRoundId("health"), formatRoundId("discover")]) {
    assert.match(id, /^\d{4}-\d{2}-\d{2}-\d{4}-(health|discover)$/, `活面形状:${id}`);
  }
});

test("①活面对钟:formatRoundId 与 date -u 同钟同形(跨分钟边界重试 10 次)", { timeout: 10_000 }, () => {
  for (let i = 0; i < 10; i++) {
    const sh = execFileSync("date", ["-u", "+%Y-%m-%d-%H%M"], { encoding: "utf8" }).trim();
    if (formatRoundId("health") === `${sh}-health`) return;
    execFileSync("sleep", ["0.3"]);
  }
  assert.fail("formatRoundId 与 date -u 不同钟(getUTC* 漂了?)——10 次重试仍不一致");
});

// ── ①waitNextMinute 50ms 护栏(返工 S1;mock timers 零真等待)──
test("①waitNextMinute:整点时也至少等 50ms 护栏(桥 _ops_rounds.py:145 +0.05 同款;非整点=到边界+50)", { timeout: 10_000 }, async () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    const MIN = 60_000;
    const anchor = 1_767_225_600_000; // 任意锚，取 % MIN === 0（整点形）
    assert.equal(anchor % MIN, 0);
    const drain = () => new Promise((r) => setImmediate(r)); // tick 后排空微任务，再读旗标
    // 整点形：延迟 = 60_000 - 0 + 50 = 60050ms（到边界 + 50；首版无护栏 = 60000，
    // setTimeout 截断可早触发落回同一分钟——本测钉多出的 50ms 在）。
    let flag0 = { resolved: false };
    const w0 = waitNextMinute(() => anchor).then(() => { flag0.resolved = true; });
    mock.timers.tick(60_049);
    await drain();
    assert.equal(flag0.resolved, false, "整点差 1ms 不醒（护栏 50ms 在，首版 60000 形本断言红）");
    mock.timers.tick(1);
    await drain();
    assert.equal(flag0.resolved, true, "整点 = 到边界 + 50ms 醒");
    // 非整点形：延迟 = 60_000 - 1234 + 50 = 58816ms（tick 已累计 60050，与上一形无关）。
    let flag1 = { resolved: false };
    const w1 = waitNextMinute(() => anchor + 1234).then(() => { flag1.resolved = true; });
    mock.timers.tick(58_815);
    await drain();
    assert.equal(flag1.resolved, false, "非整点差 1ms 不醒");
    mock.timers.tick(1);
    await drain();
    assert.equal(flag1.resolved, true, "非整点 = 到边界 + 50ms");
    await Promise.all([w0, w1]);
  } finally { mock.timers.reset(); }
});

// ── ②roundIdTaken 只读占用查 ──
test("②roundIdTaken:盘上镜像件/库 record 两眼;库缺/表缺/record 非法=未占不猜(查不了 stderr 留痕,返工 S2)", { timeout: 10_000 }, () => {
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
    // 查不了的形态:表缺/库坏=未占不猜(引擎同号复用兜底)——各留一行 stderr(S2)
    const db2Path = path.join(tmp, "notasks.sqlite");
    const dbBad = new DatabaseSync(db2Path); dbBad.exec("CREATE TABLE other (x TEXT)"); dbBad.close();
    assert.equal(roundIdTaken(id2, { dbPath: db2Path, opsRoot }), false, "表缺=未占不猜");
    fs.writeFileSync(path.join(tmp, "garbage.sqlite"), "not a sqlite file");
    assert.equal(roundIdTaken(id2, { dbPath: path.join(tmp, "garbage.sqlite"), opsRoot }), false, "库打不开=未占不猜");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ── ③nextFreeRoundId 撞号重试(注入缝:冻结时钟+罐装占用+零等待)──
test("③nextFreeRoundId:当前分钟被占→等下一分钟换号;连续 3 次被占→null(等待恰 2 次);分钟/小时边界换号形状不变", { timeout: 10_000 }, async () => {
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

// ── ⑥真进程(#601 返工 M1):不带模板 + 环境 HELD=1 → 仍走 flock 面起引擎。
//    钉 #583「永远当代理」不变量:首版 heldDirect 不看模板,误在 HELD=1 环境里起会
//    静默 exit 0、不起引擎(seenFile 缺)——本测红;修后 flock 直包引擎、重打 HELD=1。──
test("⑥不带模板 + 环境 HELD=1:薄壳仍当代理走 flock 面起引擎(#583 不变量,返工 M1)", { timeout: 10_000 }, async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-roundid-notmpl-"));
  killOnAbort(t, tmp); // 测试超时时按这个临时目录的路径把本测试起的进程树杀干净
  const docs = path.join(tmp, "docs"); // DOCS_ROOT 指沙箱:库/锁文件落 tmp,不触仓内 docs
  const seenFile = path.join(tmp, "engine-seen.json");
  const stub = path.join(tmp, "stub-engine.mjs");
  try {
    // 桩:录 argv + HELD 标记后即退(无模板路径引擎首位置参=原 argv 首位,无轮号插入)
    fs.writeFileSync(stub, `import fs from "node:fs";
fs.writeFileSync(process.env.STUB_SEEN_FILE, JSON.stringify({ argv: process.argv.slice(2), held: process.env.OPS_V2_DB_LOCK_HELD ?? null }));
`);
    const p = await new Promise((resolve) => {
      const c = spawn("node", [LOCK_PROXY, stub, seenFile], {
        env: { ...process.env, DOCS_ROOT: docs, OPS_V2_DB_LOCK_HELD: "1", STUB_SEEN_FILE: seenFile },
        cwd: path.resolve(HERE, "..", ".."),
      });
      let err = "";
      c.stderr.on("data", (d) => (err += d));
      c.on("close", (code) => resolve({ code, err }));
    });
    assert.equal(p.code, 0, `薄壳链应零码收(引擎经 flock 面起):\n${p.err}`);
    const seen = JSON.parse(fs.readFileSync(seenFile, "utf8")); // 首版变异形:不起引擎,本行抛 ENOENT 红
    assert.equal(seen.held, "1", "引擎在 flock 链内被起(spawnFlock 重打 HELD=1)");
    assert.deepEqual(seen.argv, [seenFile], "无模板:引擎 argv 原样透传,不插轮号(#583 形)");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ── ④⑤ 真进程端到端(独立临时目录与库,并行跑;返工 S4)──
describe("④⑤真进程端到端(并行;独立沙箱互不共享库与锁)", { concurrency: 2 }, () => {
  // ④(返工 M4 持锁形):持锁人占住库锁 3 秒 → 起薄壳(flock -w 20 上等)→ 等到薄壳的等锁进程
  // 出现在 /proc 再写**当前分钟**轮号镜像件(=手触轮在 cron 等锁窗内跑完落痕)→ 断言引擎拿到的号 ≠ 它。
  // 拿锁前生成(查占用保留)的变异:链首起步即算号=手触同分钟 → 引擎拿到被占号 → 红;
  // 正确实现拿锁后才算 → 占用已在场 → 等下一分钟 → 绿。分钟滚动走 #787 假钟(env
  // OPS_V2_ROUND_ID_CLOCK_FILE,round-id.mjs clockSeamFromEnv 单源):真钟「等下一分钟」
  // 最长近 60s,与 3s 持锁人、节点链启动、1.5s 慢桩叠加最坏顶穿超时帽(CI
  // 首跑抖红,工单 #787)——假钟把「被占→等边界→边界后候选换号」语义原样保留、真钟
  // 零等待,子测对起跑秒点不敏感。变异靶不受缝影响:变异在拿锁**前**算号,镜像件尚未
  // 落 → 候选自由=手触同分钟 → 引擎拿到 handId → 仍红。测试级超时(30s)的算式:最坏路径 ≈
  // holdLock(持锁人拿稳)+ flockPids(薄壳的等锁进程出现)+ 3s(持锁释放)+ ≈0s(假钟跳分钟)+ 1.5s(慢桩)+ 链启动余量
  // ≈ 6s,帽给 5× 余量;去掉注入
  // (缝失效=真钟等待)时超时必到、killOnAbort 收链,证明帽是变量。桩引擎录
  // argv 后 1.5 秒以独特码 3 退出:钉退出码透传(首版只测 0 码)与「等满引擎生命周期再退」。
  test("④持锁形:等锁期间手触轮落痕当前分钟 → 锁内生成拿到新号;慢桩 1.5s 后退,退出码透传", { timeout: 30_000 }, async (t) => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-roundid-e2e-"));
    killOnAbort(t, tmp); // 测试超时时按这个临时目录的路径把本测试起的进程树杀干净
    const docs = path.join(tmp, "docs");
    const opsRoot = path.join(docs, "ops");
    const db = path.join(tmp, "s.sqlite");
    const seenFile = path.join(tmp, "engine-seen.json");
    const stub = path.join(tmp, "stub-engine.mjs");
    const clockFile = path.join(tmp, "clock.json"); // #787 假钟文件(缝见上方注)
    let holder = null;
    let p = null;
    let child = null;
    const t0 = Date.now();
    try {
      // 持锁人:flock 占住库锁,3 秒后自己放手。holdLock 等到锁真被持才返回,不用猜「400 毫秒够不够」;
      // 拿不稳会在它自己的 10 秒帽上报「等「持锁人拿稳」超时」。
      holder = await holdLock(dbLockPath(db), { holdForS: 3 });
      // 假钟锚点(#787):当前真分钟边界 +500ms → 手触号=假钟当前分钟(与真钟同分);
      // 锚后链内假钟只在 wait 时被拨,锁内首候选恒=手触分钟,与 flock 恰何时拿到无关。
      const anchorMs = Date.now() - (Date.now() % 60_000) + 500;
      const handId = formatRoundId("health", new Date(anchorMs));
      fs.writeFileSync(clockFile, JSON.stringify({ ms: anchorMs }));
      fs.writeFileSync(stub, `import fs from "node:fs";
const [, , roundId, seenFileArg, ...rest] = process.argv;
fs.writeFileSync(seenFileArg, JSON.stringify({ roundId, argv: rest, held: process.env.OPS_V2_DB_LOCK_HELD ?? null }));
setTimeout(() => process.exit(3), 1500); // 慢桩:活满 1.5s 再退(独特码 3,透传面钉住)
`);
      child = spawn("node", [LOCK_PROXY, "--round-id-template", "health", stub, seenFile, "--db", db], {
        env: { ...process.env, DOCS_ROOT: docs, [DB_LOCK_WAIT_ENV]: "20", OPS_V2_ROUND_ID_CLOCK_FILE: clockFile },
        cwd: path.resolve(HERE, "..", ".."),
        detached: true, // 历史遗留(原来为组杀);收链不靠它,超时由 killOnAbort 按临时目录路径整链收掉
      });
      // 等薄壳拉起的等锁进程出现在 /proc,再写手触轮镜像件。标记用薄壳自己的路径:测试的持锁人
      // (flock -n <锁> sleep 3)的 argv 里没有它,不会被认错。等到它,薄壳已经走完拿锁前的全部代码。
      // 卡 4 U9 之前的写法睡固定 1 秒:满载时薄壳启动超过 1 秒,镜像件落在「拿锁前算号」的变异版
      // 算完号之前,变异版就假绿(设计件 A.15)。持锁人还活着也要一起等:它先退了,薄壳的 flock
      // 一上来就拿到锁,不再有「等锁窗」(卡 4 U9 评审 F3)。假钟未拨,首候选恒=手触分钟。
      await waitFor(() => holder.child.exitCode === null && flockPids(dbLockPath(db), LOCK_PROXY)[0], { what: "薄壳已在 flock -w 上等锁(=cron 等锁窗)" });
      fs.mkdirSync(path.join(opsRoot, "rounds", handId), { recursive: true });
      fs.writeFileSync(path.join(opsRoot, "rounds", handId, "state.json"), "{}\n");
      assert.equal(roundIdTaken(handId, { dbPath: db, opsRoot }), true, "前置:手触轮镜像件已落=当前分钟已占");
      p = await new Promise((resolve) => {
        let err = "";
        child.stderr.on("data", (d) => (err += d));
        child.on("close", (code, signal) => resolve({ code, signal, err })); // 挂住由测试级超时兜(帽算式见上方注)
      });
      const wallS = (Date.now() - t0) / 1000;
      const seen = JSON.parse(fs.readFileSync(seenFile, "utf8")); // 变异形(拿锁前生成)→ roundId==handId,下行红
      assert.equal(seen.held, "1", "引擎桩在 flock 链内被起(HELD=1)=轮号确是锁内生成");
      assert.notEqual(seen.roundId, handId, `引擎拿到的是新轮号,不是等锁窗内落痕的手触号(返工 M4 变异靶:拿锁前生成+查占用保留→roundId==handId 本断言红;实得 ${seen.roundId})`);
      assert.match(seen.roundId, /^\d{4}-\d{2}-\d{2}-\d{4}-health$/, "新轮号形状律不变");
      assert.equal(p.code, 3, `慢桩退出码 3 应原样透传(返工 M4;首版只测 0 码),实得 ${p.code}:\n${p.err}`);
      assert.ok(wallS >= 1.5, `链路应等满引擎生命周期再退(慢桩 1.5s;实耗 ${wallS.toFixed(2)}s)`);
    } finally {
      killMatching(tmp); // 断言中途抛出:整链收掉,不留过继孤儿(S3);必须在删临时目录之前
      if (holder) holder.release(); // 整组 SIGKILL:flock 和它的 sleep 一起收
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  // ⑤真进程弃跑:连续 3 个候选分钟都被占(盘上镜像件预占)→ exit 18 + [round-id-busy]。
  // 预占 t0..t4 五个分钟位:t0..t2 供三次撞号,t3/t4 是「测试算位与薄壳首候选跨了分钟
  // 边界」的缓冲(边界滚动后候选后移,占用仍在场,弃跑结论不变)。真等待 ≤2 个分钟边界。
  test("⑤连续 3 次候选被占:薄壳 exit 18,stderr [round-id-busy] 留痕,引擎不起", { timeout: 240_000 }, async (t) => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-roundid-busy-"));
    killOnAbort(t, tmp); // 测试超时时按这个临时目录的路径把本测试起的进程树杀干净
    const docs = path.join(tmp, "docs");
    const opsRoot = path.join(docs, "ops");
    let child = null;
    let p = null;
    try {
      const base = Date.now();
      const base0 = base - (base % 60_000); // 对齐当前 UTC 分钟(=薄壳首候选)
      for (let k = 0; k < 5; k++) {
        const id = formatRoundId("health", new Date(base0 + k * 60_000));
        fs.mkdirSync(path.join(opsRoot, "rounds", id), { recursive: true });
        fs.writeFileSync(path.join(opsRoot, "rounds", id, "state.json"), "{}\n");
      }
      // 引擎给空转脚本:弃跑路径绝不应起引擎——若起了会挂住,靠断言 exit 18 兼底
      fs.writeFileSync(path.join(tmp, "sleeper.mjs"), "setTimeout(() => {}, 120_000);\n"); // 120s 自燃(S3 双保险:超时收链漏网也不拖 10⁹ms)
      child = spawn("node", [LOCK_PROXY, "--round-id-template", "health", path.join(tmp, "sleeper.mjs")], {
        env: { ...process.env, DOCS_ROOT: docs }, cwd: path.resolve(HERE, "..", ".."),
        detached: true, // 历史遗留(原来为组杀);收链不靠它,超时由 killOnAbort 按临时目录路径整链收掉
      });
      p = await new Promise((resolve) => {
        let err = "", out = "";
        child.stdout.on("data", (d) => (out += d));
        child.stderr.on("data", (d) => (err += d));
        child.on("close", (code, signal) => resolve({ code, signal, err, out })); // 挂住由测试级超时(240 秒)兜
      });
      assert.equal(p.code, 18, `连续被占应 exit 18(ENVELOPE 码表 #601 行;返工 M2 自 17 改 18),实得 ${p.code}:\n${p.err}`);
      assert.match(p.err, /\[round-id-busy\]/, "弃跑 stderr 留痕(cron 日志面)");
      assert.equal(p.out.trim(), "", "弃跑 stdout 零信封(拒跑发生在轮次开始前,同 16 族)");
    } finally {
      killMatching(tmp); // 断言中途抛出:整链收掉(S3);必须在删临时目录之前
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
