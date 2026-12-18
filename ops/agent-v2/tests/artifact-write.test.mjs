// artifact-write.test.mjs — #1341 轮工件原子写/宽容读单源契约面(ops/pipeline-core/artifact-write.mjs)。
// 钉四律:①写 tmp 阶段抛异常 → 旧目标字节原样、目标名下无撕口件、目录不留 .tmp;
// ②旧目标在场但坏 JSON → 改名 .corrupt.<UTC 时间戳> 保留(字节与原坏件相同)、stderr 一行、
// 新件完整可解析;③tmp 名不带 PID——同轮重写就覆盖旧 tmp(同路径串行写,无并发合法形态);
// ④宽容读:坏 JSON 打一行 stderr 回 null,缺席静默 null。round-state/round-report 接线面由
// 各自既有 E2E 钉,本文件只钉单源契约。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { writeFileAtomic, writeJsonAtomic, readJsonLenient } from "../../pipeline-core/artifact-write.mjs";

const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), "v2-artifact-write-"));
const CORRUPT_RE = /\.corrupt\.\d{8}T\d{6}Z$/; // YYYYMMDDTHHMMSSZ(UTC,无 PID 无毫秒)

test("#1341 写 tmp 阶段抛异常:旧目标字节原样、无撕口、目录无残留 tmp 文件", () => {
  const dir = tmpDir();
  try {
    const target = path.join(dir, "09-budget.json");
    const oldText = '{"old": true}\n';
    fs.writeFileSync(target, oldText);
    // 制造 tmp 写败:同名 .tmp 已被目录占位 → openSync 撞 EISDIR
    fs.mkdirSync(`${target}.tmp`);
    assert.throws(() => writeFileAtomic(target, '{"new": 2}\n'));
    assert.equal(fs.readFileSync(target, "utf8"), oldText); // 旧目标字节原样
    assert.equal(fs.readdirSync(dir).filter((n) => n.endsWith(".tmp") && fs.statSync(path.join(dir, n)).isFile()).length, 0); // 无残留 tmp 文件
    assert.equal(fs.readdirSync(dir).filter((n) => n.endsWith(".tmp")).length, 1); // 只剩我们造的占位目录本身
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("#1341 旧目标在场但坏 JSON:改名 .corrupt.<UTC> 字节相同、stderr 一行、新件完整", () => {
  const dir = tmpDir();
  try {
    const target = path.join(dir, "state.json");
    const corrupt = '{"status": "runn'; // 写到一半被杀的撕口形
    fs.writeFileSync(target, corrupt);
    const lines = [];
    const stderr = { write: (s) => lines.push(s) };
    writeJsonAtomic(target, { status: "done" }, stderr);
    const kept = fs.readdirSync(dir).filter((n) => CORRUPT_RE.test(n));
    assert.equal(kept.length, 1); // 恰一份撕口保留件
    assert.equal(fs.readFileSync(path.join(dir, kept[0]), "utf8"), corrupt); // 字节与原坏件相同
    assert.equal(lines.length, 1); // stderr 恰一行
    assert.ok(lines[0].startsWith("工件在场但坏,已改名保留:"));
    assert.equal(JSON.parse(fs.readFileSync(target, "utf8")).status, "done"); // 新件完整可解析
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("#1341 旧目标在场且是好 JSON:直接覆盖,不留 .corrupt 件", () => {
  const dir = tmpDir();
  try {
    const target = path.join(dir, "state.json");
    const lines = [];
    const stderr = { write: (s) => lines.push(s) };
    writeJsonAtomic(target, { v: 1 }, stderr);
    writeJsonAtomic(target, { v: 2 }, stderr);
    assert.equal(JSON.parse(fs.readFileSync(target, "utf8")).v, 2);
    assert.equal(fs.readdirSync(dir).filter((n) => n !== "state.json").length, 0); // 无 .tmp 无 .corrupt
    assert.equal(lines.length, 0); // 好件零告警
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("#1341 tmp 名不带 PID:同轮重写覆盖同名旧 tmp,不留孤儿", () => {
  const dir = tmpDir();
  try {
    const target = path.join(dir, "state.json");
    writeFileAtomic(target, "a\n");
    fs.writeFileSync(`${target}.tmp`, "孤儿占位"); // 模拟崩溃窗残留 tmp
    writeFileAtomic(target, "b\n");
    assert.equal(fs.readFileSync(target, "utf8"), "b\n"); // 新写成功
    assert.equal(fs.readdirSync(dir).length, 1); // 旧 tmp 被同路径覆盖,无 PID 后缀孤儿
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("#1341 返工 P3-2:beforeRename 或 write 在 fd 已开后败 → tmp 不留", () => {
  const dir = tmpDir();
  try {
    const target = path.join(dir, "state.json");
    // fd 已开、write 败:非 string/Buffer 的 data 参数在 openSync 之后抛 TypeError
    assert.throws(() => writeFileAtomic(target, 42));
    assert.equal(fs.readdirSync(dir).length, 0); // tmp 已被收尾删掉
    // fd 已开且已写完、beforeRename(守卫面)败:同样在「删 tmp 再抛」范内
    assert.throws(() => writeFileAtomic(target, "x\n", { beforeRename: () => { throw new Error("守卫面败"); } }));
    assert.equal(fs.readdirSync(dir).length, 0); // tmp 同样不留
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("#1341 宽容读:坏 JSON 一行 stderr 回 null;缺席静默 null", () => {
  const dir = tmpDir();
  try {
    const bad = path.join(dir, "bad.json");
    fs.writeFileSync(bad, "{oops");
    const lines = [];
    const stderr = { write: (s) => lines.push(s) };
    assert.equal(readJsonLenient(bad, stderr), null);
    assert.equal(lines.length, 1);
    assert.ok(lines[0].startsWith("工件在场但坏:"));
    assert.equal(lines[0].includes(bad), true); // 一行带路径
    assert.equal(readJsonLenient(path.join(dir, "missing.json"), stderr), null); // 缺席不打
    assert.equal(lines.length, 1);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
