import fs from "node:fs";

// artifact-write.mjs — 轮工件原子写/宽容读单源(#1341)。
// Why 新文件而不入 artifacts.mjs:那边是工件**名**表单源(#202 C1,名表改值=改磁盘名,
// 须过重放/位等价双门),写纪律是另一根关注线;混入会让名表闭包哨陪绑写路径改动。
// #1341 现象:同一轮目录两种落盘纪律并存(steps.mjs writeJson / discover/health 轮内联
// writeFileSync 是「打开、写、关」,round-state/round-report 走 tmp+rename)——轮在写入
// 中途被杀(超时帽/SIGTERM/OOM/部署重建)留撕口件,读侧把坏 JSON 当缺席(OpsPage 台账
// 耗时/成本列瞬空;#1309 candidates-gate-failed.json 是直接受害方)。
// #1341 返工(P2-1 评语实话化):本模块收编的是点名文件(轮工件 JSON 写点:steps 的
// writeJson/ANCHOR_SWEEP/SAME_START_AUDIT、discover/health/add/enqueue、round-state/
// round-report);pipeline-core 里六处自有 tmp+rename 已由 #1352 收编(gates.mjs appendGate、
// finding-exit.mjs、same-start-exit.mjs、ops-items.mjs、breaker.mjs、build-index.mjs)。
// #1364 再收:steps.mjs PROBE 步两处直写(01-probe-freshness.tsv / 01-probe-matrix.json,
// writeFileAtomic 文本形保字节:matrix 失败信封 1 空格缩进无尾换行,writeJsonAtomic 不匹配)
// 与 gate-fail-ledger.mjs 的 recordShortlistGate(writeJsonAtomic)。收编范围 = 轮任务主路径上
// 自有的 tmp+rename 写点;主路径仍有直写点未收:SYNTH 报告(steps.mjs)、门败候选 md
// (discover-round.mjs)、转录行(model-round.mjs)、wx 认领锁(health-round.mjs,刻意不走
// rename);清单与分类见 #1364 评论。收编目标:tmp → 写 →
// fsync → rename 覆盖。
// tmp 名不带 PID(`<文件名>.tmp`):同轮重写就是覆盖旧 tmp——轮目录内同工件串行写
// (管线相位推进),不存在并发写同一路径的合法形态;带 PID 反而会在崩溃窗留一堆孤儿 tmp。
export function writeFileAtomic(targetPath, text, { beforeRename = null } = {}) {
  const tmp = `${targetPath}.tmp`;
  let fd;
  try {
    fd = fs.openSync(tmp, "w");
    fs.writeFileSync(fd, text);
    fs.fsyncSync(fd); // #1341:落盘到盘(不是只到页缓存),掉电窗也不留空壳 tmp
    fs.closeSync(fd);
    fd = undefined; // 已关:下面抛出时收尾不再重复关(返工 P3-2:关 fd 与 beforeRename 都在「删 tmp 再抛」范内)
    // 守卫在 rename 前、tmp 写成功后跑:#1341 撕口改名若先行而 tmp 写败,目标反而被搬走。
    if (beforeRename) beforeRename(targetPath);
  } catch (e) {
    try { if (fd !== undefined) fs.closeSync(fd); } catch { /* 收尾尽力 */ }
    try { fs.unlinkSync(tmp); } catch { /* tmp 没建出来/已删=目标态 */ }
    throw e;
  }
  try {
    fs.renameSync(tmp, targetPath); // 同目录 rename=原子覆盖(POSIX;Windows 细节由部署面 Linux 定)
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch { /* 尽力 */ }
    throw e;
  }
}

// 旧撕口件保住(红线「证据永不灭失」):rename 覆盖前若目标在场且 JSON.parse 失败,
// 先改名 `<文件名>.corrupt.<UTC YYYYMMDDTHHMMSSZ>`(同目录)再写新件。只在写侧改名;
// 读侧不改名(后端读侧是只读进程,不在读路径上动盘)。
function preserveCorruptJson(targetPath, stderr) {
  let raw;
  try {
    raw = fs.readFileSync(targetPath, "utf8");
  } catch {
    return; // 缺席/读不到=没有撕口可保,照常写
  }
  try {
    JSON.parse(raw);
  } catch {
    const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
    const corruptPath = `${targetPath}.corrupt.${stamp}`;
    try {
      fs.renameSync(targetPath, corruptPath);
      stderr.write(`工件在场但坏,已改名保留:${corruptPath}\n`);
    } catch (e) {
      stderr.write(`工件在场但坏,改名保留失败(${e?.message ?? e}):${targetPath}\n`);
    }
  }
}

// JSON 工件原子写(steps.mjs 旧 writeJson 同格式:2 空格缩进 + 尾换行,字节面不变)。
export function writeJsonAtomic(targetPath, obj, stderr = process.stderr) {
  writeFileAtomic(targetPath, JSON.stringify(obj, null, 2) + "\n", {
    beforeRename: (p) => preserveCorruptJson(p, stderr),
  });
}

// 宽容读助手(j()/readJson 族「parse 失败吞成 null」同返回值,#1341 起坏件不静默):
// 坏 JSON(文件在场但 parse 不过)→ stderr 一行「工件在场但坏:<路径>」+ 返回 null;
// 文件缺席(ENOENT)不打——缺席是真实态(#562 判例:留痕显形只属「在场但坏」)。
export function readJsonLenient(p, stderr = process.stderr) {
  let raw;
  try {
    raw = fs.readFileSync(p, "utf8");
  } catch {
    return null; // 缺席/读不到:静默 null(与旧 j() 同)
  }
  try {
    return JSON.parse(raw);
  } catch {
    stderr.write(`工件在场但坏:${p}\n`);
    return null;
  }
}
