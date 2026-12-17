// round-state.test.mjs — #408 终态回写单源契约面(ops/agent-v2/tasks/round-state.mjs)。
// 钉三律:①盘上件为底=字段集稳定(discover 镜像 patch 只改值);②幂等——除 updated_at 外
// 字节级不变(#1310 起终态写刷新 updated_at=取代 #408 保盘值律,所有者 2026-12-18 裁;
// 结构幂等保留:重入 CLOSE 重写除钟外逐字节一致)——#1310 实测 56 秒轮从 state.json 量成
// 1 秒(终态不落钟);③镜像写败不掷错(v2 真源=checkpoint,终态 commit 在后;写败改判
// failed 才是真话反转——头注判例)。round 级接线面由 discover-round / health-e2e 两 E2E 钉,
// 本文件只钉单源契约。#415 加第四律:属主校验——discover/add 失败/中止出口的镜像写(writeOwnedRoundState)只落本任务的轮目录;轮级接线面由 discover-round /
// add-round E2E 钉。中止包装(writeAbortRoundState)单源契约同在本文件:轮级红→绿证据在
// discover-round E2E「中止镜像写尽力不掷错」。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { writeTerminalRoundState, writeOwnedRoundState, writeAbortRoundState } from "../tasks/round-state.mjs";

const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), "v2-round-state-"));
const MIRROR = { // discover v2 镜像同形(buildCtx state 面;bootstrap/advance 落)
  schema: 1, round_id: "2026-11-22-0500-discover", type: "discover", pipeline_mode: "pipeline",
  status: "running", stages: ["SCAN", "SHORTLIST"], budget_cny: 0.05, budget_knobs: { a: 1 },
  fixtures_dir: null, model_face: "faux", prompt_hashes: {}, started_at: "2026-11-22T05:00:00.000Z",
  updated_at: "2026-11-22T05:01:00.000Z", resume_count: 0, replay_of: null, monthly_admission: null,
};
const ctxOf = (dir, state) => ({ dir, state: { ...state }, log: () => {} });
// #1310:终态写落钟,new Date().toISOString() 毫秒精度——同毫秒两次写 updated_at 相等。
// 重入用例要新钟,忙等一毫秒(测试面,不进实现)。
const tickMs = () => { const t = Date.now(); while (Date.now() === t) { /* 自旋过毫秒 */ } };

test("#408 盘上件为底:patch 只改 status/stages 值;#1310 起终态写刷新 updated_at(不加字段不改键集)", () => {
  const tmp = tmpDir();
  try {
    fs.writeFileSync(path.join(tmp, "state.json"), JSON.stringify(MIRROR, null, 2) + "\n");
    const ok = writeTerminalRoundState(ctxOf(tmp, MIRROR), { status: "done", stages: ["SCAN", "SHORTLIST", "MEASURE", "ENQUEUE", "RETRO", "CLOSE"] });
    assert.equal(ok, true);
    const next = JSON.parse(fs.readFileSync(path.join(tmp, "state.json"), "utf8"));
    assert.equal(next.status, "done");
    assert.notEqual(next.updated_at, MIRROR.updated_at, "#1310:终态写刷新 updated_at(取代 #408 保盘值律;56 秒轮不再量成 1 秒)");
    assert.deepEqual(Object.keys(next), Object.keys(MIRROR), "字段集稳定(只改值不加键)");
    assert.equal(next.stages.length, 6);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1310 门败终态 updated_at 等于写入时刻(56 秒轮从 state.json 可回算真实时长)", () => {
  const tmp = tmpDir();
  try {
    const stale = { ...MIRROR, started_at: "2026-12-13T05:00:33.541Z", updated_at: "2026-12-13T05:00:34.514Z" }; // 门败轮实形:updated_at 停在建轮钟
    fs.writeFileSync(path.join(tmp, "state.json"), JSON.stringify(stale, null, 2) + "\n");
    const before = Date.now();
    assert.equal(writeTerminalRoundState(ctxOf(tmp, stale), { status: "failed" }), true);
    const after = Date.now();
    const next = JSON.parse(fs.readFileSync(path.join(tmp, "state.json"), "utf8"));
    const written = Date.parse(next.updated_at);
    assert.ok(written >= before && written <= after, `updated_at 落在本函数写入时刻窗内(${next.updated_at});修前保盘值=${stale.updated_at}`);
    assert.equal(next.status, "failed");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#408 重复 CLOSE:#1310 起 updated_at 随钟动,其余字段字节级不变(重入=新鲜 ctx 重建,结构幂等保留)", () => {
  const tmp = tmpDir();
  try {
    fs.writeFileSync(path.join(tmp, "state.json"), JSON.stringify(MIRROR, null, 2) + "\n");
    // 两次独立调用模拟崩溃重入 close:各自 buildCtx/rebuildRoundCtx 现读新钟
    const a = writeTerminalRoundState(ctxOf(tmp, { ...MIRROR, updated_at: "2026-11-22T06:00:00.000Z" }), { status: "done", stages: ["SCAN", "CLOSE"] });
    const b1 = fs.readFileSync(path.join(tmp, "state.json"), "utf8");
    tickMs(); // 同毫秒写会让两钟相等;重入用例要新钟(#1310)
    const b = writeTerminalRoundState(ctxOf(tmp, { ...MIRROR, updated_at: "2026-11-22T07:30:00.000Z" }), { status: "done", stages: ["SCAN", "CLOSE"] });
    const b2 = fs.readFileSync(path.join(tmp, "state.json"), "utf8");
    assert.ok(a && b);
    const stripClock = (s) => { const o = JSON.parse(s); delete o.updated_at; return JSON.stringify(o, null, 2); };
    assert.equal(stripClock(b2), stripClock(b1), "除 updated_at 外字节级一致(#1310 取代保盘值律;结构幂等保留)");
    assert.notEqual(JSON.parse(b2).updated_at, JSON.parse(b1).updated_at, "重入写落新钟(#1310)");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#408 无盘上件(health 首写):以 ctx.state 全形起底;stage/stages 覆写;再写仍幂等", () => {
  const tmp = tmpDir();
  try {
    const healthState = { ...MIRROR, type: "health", pipeline_mode: "pidurable", stage: "CLOSE",
      stages: [{ name: "RETRO", status: "done", attempts: 1, dur_ms: 3, usage: null }, { name: "CLOSE", status: "done", attempts: 1, dur_ms: 0, usage: null }] };
    const ctx = ctxOf(tmp, healthState);
    assert.equal(writeTerminalRoundState(ctx, { status: "done" }), true);
    const first = fs.readFileSync(path.join(tmp, "state.json"), "utf8");
    const st = JSON.parse(first);
    assert.equal(st.status, "done");
    assert.equal(st.stage, "CLOSE");
    assert.equal(st.stages[1].name, "CLOSE", "健康面 stages=全记录形(rebuildRoundCtx ctx.state)");
    tickMs(); // 同毫秒重写会让两钟相等;重入用例要新钟(#1310)
    // 重入(新鲜 ctx、新鲜钟):盘上件为底,除 updated_at 随钟动外字节不变(#1310)
    writeTerminalRoundState(ctxOf(tmp, { ...healthState, updated_at: "2026-11-22T09:00:00.000Z" }), { status: "done" });
    const again = fs.readFileSync(path.join(tmp, "state.json"), "utf8");
    const stripClock = (s) => { const o = JSON.parse(s); delete o.updated_at; return JSON.stringify(o, null, 2); };
    assert.equal(stripClock(again), stripClock(first), "除 updated_at 外重入字节一致");
    assert.notEqual(JSON.parse(again).updated_at, JSON.parse(first).updated_at);
    // 失败书挡覆写:stage=FAILED(v1 failStage 对)
    writeTerminalRoundState(ctx, { status: "failed", stage: "FAILED" });
    const fin = JSON.parse(fs.readFileSync(path.join(tmp, "state.json"), "utf8"));
    assert.equal(fin.status, "failed");
    assert.equal(fin.stage, "FAILED");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#408 镜像写败不掷错:只返 false(真源=checkpoint;终态写败改判 failed=真话反转,头注判例)", () => {
  const tmp = tmpDir();
  try {
    const dir = path.join(tmp, "rounds", "r1"); // 未 mkdir → 写败路径
    const ok = writeTerminalRoundState(ctxOf(dir, MIRROR), { status: "done" });
    assert.equal(ok, false);
    assert.equal(fs.existsSync(path.join(dir, "state.json")), false);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ── #415 属主校验:discover/add 失败/中止出口的镜像写只落本任务的轮目录 ──────────────
// 判据=建轮守卫(bootstrapRoundDir)同律:checkpoint 已提交相位,或盘上镜像=本轮自家建轮骨架。
test("#415 属主校验:已提交相位/自家建轮骨架=写终态;未建轮/异物树/同 id 旧轮终态件=不写(不改判别轮终态)", () => {
  const tmp = tmpDir();
  try {
    const ownedCtxOf = (dir, state) => ({ dir, roundId: state.round_id, state: { ...state }, log: () => {} }); // 真实 ctx 形(ctxShape/add buildCtx 带顶层 roundId;ctxOf 未带)
    const fileOf = (d) => path.join(d, "state.json");
    const textOf = (d) => fs.readFileSync(fileOf(d), "utf8");
    const seed = (d, mirror) => { fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(fileOf(d), JSON.stringify(mirror, null, 2) + "\n"); return textOf(d); };
    const skel = { ...MIRROR, stages: [] }; // 建轮骨架形(bootstrap 落;首相位未提交)
    // ① checkpoint 已提交相位(stages 非空)=属主:写 failed;盘上件为底=只改 status 值
    const a = path.join(tmp, "a");
    seed(a, MIRROR);
    writeOwnedRoundState(ownedCtxOf(a, MIRROR), "failed");
    const wa = JSON.parse(textOf(a));
    assert.equal(wa.status, "failed");
    assert.notEqual(wa.updated_at, MIRROR.updated_at, "终态写落钟(#1310;取代保盘值律)");
    assert.deepEqual(Object.keys(wa), Object.keys(MIRROR), "字段集稳定(不加 stage 键)");
    // ② 自家建轮骨架(checkpoint 零相位提交 + 盘上同轮 stages 空)=属主:首相位步抛也要写终态
    const b = path.join(tmp, "b");
    seed(b, skel);
    writeOwnedRoundState(ownedCtxOf(b, skel), "failed");
    const wb = JSON.parse(textOf(b));
    assert.equal(wb.status, "failed", "自家骨架不得停在 running(轮已终态失败)");
    assert.deepEqual(wb.stages, [], "零相位提交:stages 空不造名");
    // ③ 未建轮(无盘上件、零相位提交):不凭空造件
    const c = path.join(tmp, "c");
    fs.mkdirSync(c);
    writeOwnedRoundState(ownedCtxOf(c, skel), "failed");
    assert.equal(fs.existsSync(fileOf(c)), false, "未过建轮守卫的出口不得凭空造轮目录镜像");
    // ④ 同 id 旧轮终态件(盘上 stages 非空、checkpoint 零相位提交=异物任务撞轮目录):不改判
    const d = path.join(tmp, "d");
    const done = { ...MIRROR, status: "done", stages: [...MIRROR.stages, "MEASURE", "ENQUEUE", "RETRO", "CLOSE"] };
    const before = seed(d, done);
    writeOwnedRoundState(ownedCtxOf(d, skel), "failed");
    assert.equal(textOf(d), before, "异物任务的失败出口不得把别轮 done 改判(字节不变)");
    // ⑤ 异物树(盘上 round_id 不符):同上不写
    const e = path.join(tmp, "e");
    const other = seed(e, { ...skel, round_id: "2026-11-22-0501-discover" });
    writeOwnedRoundState(ownedCtxOf(e, skel), "failed");
    assert.equal(textOf(e), other);
    // ⑥ 中止出口同门同形:状态词透传(outcome 同词 aborted);重写除 updated_at 随钟动外不变(#1310)
    const f = path.join(tmp, "f");
    seed(f, MIRROR);
    writeOwnedRoundState(ownedCtxOf(f, { ...MIRROR, updated_at: "2026-11-22T08:00:00.000Z" }), "aborted");
    const f1 = textOf(f);
    tickMs(); // 同毫秒重写会让两钟相等;重入用例要新钟(#1310)
    writeOwnedRoundState(ownedCtxOf(f, { ...MIRROR, updated_at: "2026-11-22T09:00:00.000Z" }), "aborted");
    const stripClock = (s) => { const o = JSON.parse(s); delete o.updated_at; return JSON.stringify(o, null, 2); };
    assert.equal(stripClock(textOf(f)), stripClock(f1), "中止出口重写除 updated_at 外一致(#1310 取代字节级全同律)");
    assert.equal(JSON.parse(f1).status, "aborted");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ── #415 中止包装:abort handler 里的镜像写(含 ctx 重建)整体不掷错 ──────────────────
// 根由=abort handler 裸抛时框架把任务判 faulted、aborted outcome 丢失(pi-durable 1.4.0
// 实测);轮级红→绿证据在 discover-round.test.mjs「中止镜像写尽力不掷错」(abort 相位 ctx
// 重建抛的真实调用链)。本测只钉包装件契约:抛被吞+留注记、正常写照落。
test("#415 writeAbortRoundState:写函数抛不外抛且留 stderr 注记;正常写经它照落盘、零注记", () => {
  const tmp = tmpDir();
  const notes = [];
  const realWrite = process.stderr.write;
  process.stderr.write = (chunk) => { notes.push(String(chunk)); return true; };
  try {
    assert.doesNotThrow(() => writeAbortRoundState(() => { throw Object.assign(new Error("ctx 重建炸"), { usage: true }); }));
    assert.equal(notes.length, 1);
    assert.match(notes[0], /中止镜像写败:ctx 重建炸/);
    // 正常路:包装不改写入语义
    const dir = path.join(tmp, "rounds", "r1");
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, "state.json");
    fs.writeFileSync(file, JSON.stringify(MIRROR, null, 2) + "\n");
    writeAbortRoundState(() => writeTerminalRoundState(ctxOf(dir, MIRROR), { status: "aborted" }));
    assert.equal(JSON.parse(fs.readFileSync(file, "utf8")).status, "aborted");
    assert.equal(notes.length, 1, "正常写零注记");
  } finally { process.stderr.write = realWrite; fs.rmSync(tmp, { recursive: true, force: true }); }
});
