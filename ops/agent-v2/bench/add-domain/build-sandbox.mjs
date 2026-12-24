#!/usr/bin/env node
// build-sandbox.mjs — 加源重实现基准剥答案沙箱构建器(票 #333 P2a;spec
// docs/superpowers/specs/2026-11-11-add-round-reimplementation-bench-design.md
// §重实现基准协议「剥答案沙箱(防泄漏三件套)」前两条):
//   1. 剥离清单:backend/ipdb/_sources/<name>.py 或 sources.d/<name>.yaml(#1910
//      声明型;都不在 = 名单与现实分叉红)、backend/tests/sources/test_<name>.py、
//      _classification.py 内该源的顶层赋值块(机械派生 = 源文件 import 的 _classification
//      名单——含 <SRC>_MAP 与同源辅助表;有则剥,紧邻判据注释随块剥:注释即答案面);
//      声明型另剥 sources.d/<name>.yaml 本体 + 基线表(test_source_decls.py)里该源的
//      行(_DECL_BASELINE / _BASE_URL_FILENAME 必在,_DECL_EVIDENCE 见者才剥;
//      stripDeclaredTableRows,括号深度扫描);
//   2. 无历史检出:剥答案树 git init + 压缩单根提交——防 git log/git show 考古真实现
//      (工作树剥离挡不住历史面)。提交信息不含考题名。
// 第三件(轮提示词禁令)属加源轮(P2b)提示词面,不在本件。
//
// 检出面 = git archive <ref>(只含 ref 树内 tracked 文件,天然剔除 .git/node_modules/
// backend/data 等未跟踪面);目标目录须不存在或为空(fail-closed,禁复用旧沙箱)。
// 考题闸:题名须在冻结 universe.jsonl 名单内(frozen=true),防名单漂移期误开沙箱。
//
// 用法:
//   node build-sandbox.mjs --name <题名> [--repo DIR] [--ref HEAD] [--universe PATH]
//                          (--run-dir DIR | --out DIR) [--python BIN]
// 布局:--run-dir → <run-dir>/<题名>/sandbox(打分器 score.mjs 按此发现);--out → 沙箱根。
import fs from "node:fs";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import os from "node:os";

const ROOT = path.resolve(import.meta.dirname, "..", "..", "..", ".."); // add-domain → 仓根(4 层)

// ── 源文件 → _classification 剥离名单(机械派生,禁第二份清单)──
// 解析 `from [..|ipdb]._classification import X, Y` / 括号多行形;返回标识符数组
// (normalize 等共享函数名也会被解析出——剥块时按「顶层赋值」匹配,函数名不命中即自然保留)。
export function extractClassificationImports(sourceText) {
  const out = new Set();
  const re = /from\s+(?:\.{1,2}|ipdb\.)(_classification)\s+import\s+(\([^)]*\)|[^\n(]+)/g;
  for (const m of sourceText.matchAll(re)) {
    const clause = m[2].replace(/[()]/g, " ").split("#")[0];
    for (const part of clause.split(",")) {
      const name = part.trim().split(/\s+as\s+/)[0].trim();
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) out.add(name);
    }
  }
  return [...out];
}

// ── _classification.py 顶层赋值块剥离 ──
// 块 = 顶层的 `NAME = …` / `NAME: T = …` 赋值(括号深度回零收口);紧邻上方的连续 #
// 注释行随块剥(判据注释 = 答案面的一部分)。剥后:目标名不得再出现、3+ 连续空行折 2。
// import 面里的共享函数/类(def/class 定义,如 normalize)不形如赋值,自然保留——
// 留存判据 = 剥后文本仍含该名(可导入);完全消失 = absent 记账,调用方 throw:
// 那 .是「源文件 import 但 _classification 无此定义」的真漂移,静默半剥会留下假沙箱。
export function stripClassificationMaps(text, names) {
  const lines = text.split("\n");
  const targets = new Set(names);
  const stripped = [];
  const remove = new Set(); // 行下标
  let depth = 0;
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const m = depth === 0 ? line.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=/) : null;
    if (m && targets.has(m[1])) {
      // 紧邻上方连续注释行随块剥(注释即答案面)
      let start = i;
      while (start > 0 && lines[start - 1].trim().startsWith("#")) start -= 1;
      // 消费赋值块直至括号深度回零
      let j = i;
      let d = 0;
      do {
        for (const ch of lines[j]) {
          if (ch === "(" || ch === "[" || ch === "{") d += 1;
          else if (ch === ")" || ch === "]" || ch === "}") d -= 1;
        }
        remove.add(j);
        j += 1;
      } while (d > 0 && j < lines.length);
      for (let k = start; k < i; k++) remove.add(k);
      stripped.push(m[1]);
      i = j;
      continue;
    }
    // 深度跟踪仅在多行块内需要;顶层行重置
    depth = 0;
    i += 1;
  }
  const kept = lines.filter((_, idx) => !remove.has(idx));
  // 3+ 连续空行折 2(剥块后残缝整形,确定性)
  const squeezed = [];
  let blanks = 0;
  for (const l of kept) {
    if (l.trim() === "") blanks += 1;
    else blanks = 0;
    if (blanks <= 2) squeezed.push(l);
  }
  let out = squeezed.join("\n");
  if (!out.endsWith("\n")) out += "\n";
  // absent = 既没剥成赋值块、剥后文本也不再含的 import 名(共享 def/class 保留 → 不在列)
  const absent = [...targets].filter((n) => !stripped.includes(n) && !new RegExp(`\\b${n}\\b`).test(out));
  // 缩进定义面(#333 P2a 评审备忘硬化):目标名以缩进赋值形(条件块/嵌套定义)残留 =
  // 机械剥离盲区——既非 absent(名字还在)也非可静默保留(答案面在场);点名交调用方
  // throw(半剥沙箱禁用,人裁)。
  const indented = [...targets].filter((n) => !stripped.includes(n) && new RegExp(`^\\s+${n}\\s*(?::[^=\\n]+)?=`, "m").test(out));
  return { text: out, stripped, absent, indented };
}

// ── 声明基线表行剥离(#1910)──
// 声明型题的答案面 = sources.d/<name>.yaml + 基线表里该源的两行。剥法 = 括号
// 深度扫描(先例 stripClassificationMaps):字符串字面量与 # 注释跳过(字符串
// 里的 # 与 ) 不误判),顶层逗号分条目,紧邻键上方的注释/空行随条目剥。
// 剥后自验:重扫键集合 = 原集合去掉该名且顺序不变;该名在两表各恰好命中 1
// 次(少或多 = 名单与现实分叉,抛)。写端与验端共用同一套扫描函数。

const skipString = (text, i) => {
  const q = text[i];
  i += 1;
  while (i < text.length) {
    if (text[i] === "\\") { i += 2; continue; }
    if (text[i] === q) return i + 1;
    if (text[i] === "\n") return i + 1; // 未闭合串:行界兜底,不让扫描器跑飞
    i += 1;
  }
  return i;
};

const skipComment = (text, i) => {
  while (i < text.length && text[i] !== "\n") i += 1;
  return i + 1;
};

// 找 `NAME = {` 赋值块,返回 { openIdx, closeIdx };找不到 = null。
function scanTableBlock(text, tableName) {
  const m = new RegExp(`\\b${tableName}\\s*=\\s*\\{`).exec(text);
  if (!m) return null;
  const openIdx = m.index + m[0].length - 1;
  let i = openIdx + 1;
  let depth = 1;
  while (i < text.length && depth > 0) {
    const ch = text[i];
    if (ch === '"' || ch === "'") { i = skipString(text, i); continue; }
    if (ch === "#") { i = skipComment(text, i); continue; }
    if (ch === "{" || ch === "(" || ch === "[") depth += 1;
    else if (ch === "}" || ch === ")" || ch === "]") depth -= 1;
    i += 1;
  }
  if (depth !== 0) throw new Error(`基线表形状坏:${tableName} 括号不配对(须人裁)`);
  return { openIdx, closeIdx: i - 1 };
}

// 块内顶层(深度 0)逗号切条目;返回条目段数组 [{start,end}](end 含尾逗号除末条)。
function tableEntrySpans(text, block) {
  const commas = [];
  let depth = 0;
  for (let i = block.openIdx + 1; i < block.closeIdx; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'") { i = skipString(text, i) - 1; continue; }
    if (ch === "#") { i = skipComment(text, i) - 1; continue; }
    if (ch === "{" || ch === "(" || ch === "[") depth += 1;
    else if (ch === "}" || ch === ")" || ch === "]") depth -= 1;
    else if (ch === "," && depth === 0) commas.push(i);
  }
  const bounds = [block.openIdx + 1, ...commas.map((c) => c + 1), block.closeIdx];
  const spans = [];
  for (let k = 0; k + 1 < bounds.length; k++) spans.push({ start: bounds[k], end: bounds[k + 1] });
  return spans;
}

// 条目段 → 键名(剥掉前导空白与注释行后须是 "key": 形);非条目段 = null。
function entryKey(text, span) {
  let i = span.start;
  while (i < span.end) {
    const ch = text[i];
    if (ch === " " || ch === "\t" || ch === "\n") { i += 1; continue; }
    if (ch === "#") { i = skipComment(text, i); continue; }
    break;
  }
  const m = /^["']([A-Za-z0-9_]+)["']\s*:/.exec(text.slice(i, span.end));
  return m ? m[1] : null;
}

// 条目段起点向前扩到紧邻的注释/空行(注释即答案面,先例 stripClassificationMaps)。
function extendOverComments(text, start, floor) {
  let s = start;
  while (s > floor) {
    let lineStart = text.lastIndexOf("\n", s - 2) + 1;
    const line = text.slice(lineStart, text.indexOf("\n", lineStart) < 0 ? text.length : text.indexOf("\n", lineStart));
    const t = line.trim();
    if (t === "" || t.startsWith("#")) s = lineStart;
    else break;
  }
  return s;
}

// 读表:返回该表键序数组(只认 "key": 形条目;形状不对抛)。
function tableKeyOrder(text, tableName) {
  const block = scanTableBlock(text, tableName);
  if (!block) throw new Error(`基线表缺失:${tableName} 赋值块不在场(名单与现实分叉,须人裁)`);
  return tableEntrySpans(text, block)
    .map((sp) => ({ key: entryKey(text, sp), sp }))
    .filter((e) => e.key !== null)
    .map((e) => e.key);
}

// 剥三张基线表里该名的条目(_DECL_EVIDENCE 可缺席;#1922 P2-1 入面)。返回
// { text, removed: { decl, base, evidence } }。
// 自验不过就抛,不写文件。found 计数 = 剥前该名在两表各恰好 1 次(否则分叉)。
// 把 name 从沙箱内其他源声明面的 republishes 里清掉(#1910:剥 X 后悬空引用
// 会让注册表 build 抛「引用未登记源名」→ import ipdb 整体失败)。只动声明面
// (.py 元组 / yaml 流列表);基线表值位置的出现是 want 数据,合法保留。
// 返回清过的文件数;遇到不带括号的块列表形式 → fail-closed 抛错(现树无此形)。
export function purgeRepublishesRefs(sandbox, name) {
  const token = `"${name}"`;
  // 名字匹配(#1910 评审 P2-4):bare 与带引号("name")元素都要命中——只认 bare 会
  // 让带引号元素的流列表静默漏清(漏清后由 import 闸兜底抛,但检测就该命中)。
  // lookbehind 挡前缀粘连(gammafeed 不算 gamma),可选括号消费引号。
  const nameRe = () => new RegExp(`(?<![\\w-])["']?${name}["']?(?![-\\w])`);
  let purged = 0;
  const dirs = [
    path.join(sandbox, "backend", "ipdb", "_sources"),
    path.join(sandbox, "backend", "ipdb", "sources.d"),
  ];
  const fixCommas = (t) => t
    .replace(/^[\s,]+/, "") // 首元被删:inner 不带括号,前导空白+逗号直接去
    .replace(/\(\s*,/, "(")
    .replace(/\[\s*,/, "[")
    .replace(/,\s*,/g, ",")
    .replace(/,\s*\)/, ")")
    .replace(/,\s*\]/, "]")
    .replace(/,\s*$/, ""); // 尾元被删(inner 无闭括号):去尾逗号
  for (const dir of dirs) {
    if (!fs.existsSync(dir)) continue;
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(".py") && !f.endsWith(".yaml")) continue;
      const abs = path.join(dir, f);
      let text = fs.readFileSync(abs, "utf8");
      const wordRe2 = nameRe();
      const yamlWord = f.endsWith(".yaml") && wordRe2.test(text);
      if (!text.includes(token) && !yamlWord) continue;
      let touched = false;
      if (f.endsWith(".py")) {
        // republishes = (...):元组内只有字符串字面量,无嵌套括号(现树事实)。
        // 行首锚(#1910 评审 P2-4):只动非注释赋值行——注释掉的 republishes(仓内
        // 某源有此形)是死代码,改它没有意义,还会误触 touched。
        const out = text.replace(/^([ \t]*)(republishes\s*=\s*\()([^)]*)\)/gm, (m, ind, pre, inner) => {
          if (!inner.includes(token) && !nameRe().test(inner)) return m;
          touched = true;
          return `${ind}${pre}${fixCommas(inner.replace(nameRe(), "").replace(new RegExp(`['"]\\s*,\\s*['"]`), ", "))})`;
        });
        if (touched) { text = out; }
      } else {
        // yaml 流列表:republishes: [a, b] 或 [a, "b"](单行,元 bare/带引号都认;
        // 块列表形式 fail-closed)
        const wordRe = nameRe();
        const out = text.replace(/^(republishes:\s*)\[([^\]]*)\](.*)$/gm, (m, pre, inner, tail) => {
          if (!wordRe.test(inner)) return m;
          touched = true;
          return `${pre}[${fixCommas(inner.replace(wordRe, "").replace(new RegExp(`["']\\s*,\\s*["']`), ", "))}]${tail}`;
        });
        if (touched) text = out;
        if (!touched && new RegExp(`^republishes:`, "m").test(text))
          throw new Error(`republishes 非流列表(块列表?),剥 ${name} 的悬空引用清不掉:${abs} —— 须人裁扩展剥离器`);
      }
      if (touched) {
        // 残面自验(#1910 评审 P2-4):只扫 republishes 面(非注释赋值行/流列表行)——
        // 全文 token 子串会把文档串/注释里的同名字面量误判成漏清。
        if (f.endsWith(".py")
          ? [...text.matchAll(/^[ \t]*republishes\s*=\s*\(([^)]*)\)/gm)].some((mm) => mm[1].includes(token) || nameRe().test(mm[1]))
          : text.split("\n").some((l) => l.startsWith("republishes:") && wordRe2.test(l))) {
          // republishes 面之内仍有引用:正则没罩住 → fail-closed;面之外(文档串等)
          // 不是悬空引用,由 import 闸兜底真断言
          throw new Error(`剥 ${name} 后 ${abs} 仍含引用(声明面正则没罩住),须人裁`);
        }
        fs.writeFileSync(abs, text);
        purged += 1;
      }
    }
  }
  return purged;
}

export function stripDeclaredTableRows(text, name) {
  const removed = { decl: false, base: false, evidence: false };
  let out = text;
  const beforeKeys = {};
  for (const [table, flag] of [["_DECL_BASELINE", "decl"], ["_BASE_URL_FILENAME", "base"], ["_DECL_EVIDENCE", "evidence"]]) {
    const block = scanTableBlock(out, table);
    if (!block) continue; // 表不在场:removed 记 false,分叉由调用方按标志判
    const inner = out.slice(block.openIdx, block.closeIdx + 1);
    const hits = inner.split(new RegExp(`["']${name}["']\\s*:`)).length - 1;
    if (hits > 1)
      throw new Error(`名单与现实分叉:${name} 在 ${table} 出现 ${hits} 次(须恰 1 次),须人裁`);
    if (hits === 1) beforeKeys[table] = tableKeyOrder(out, table);
  }
  for (const [table, flag] of [["_DECL_BASELINE", "decl"], ["_BASE_URL_FILENAME", "base"], ["_DECL_EVIDENCE", "evidence"]]) {
    const block = scanTableBlock(out, table);
    if (!block) continue;
    const spans = tableEntrySpans(out, block)
      .map((sp) => ({ key: entryKey(out, sp), sp }))
      .filter((e) => e.key !== null);
    const hit = spans.find((e) => e.key === name);
    if (!hit) continue; // 表里没有该名(文件型常态)= 不剥
    const start = extendOverComments(out, hit.sp.start, block.openIdx);
    out = out.slice(0, start) + out.slice(hit.sp.end);
    removed[flag] = true;
  }
  if (removed.decl || removed.base) {
    // 验端:重扫键集合 = 原集合去掉该名且顺序不变;剥过的表块内该名不再出现
    // (表外局部钉——六源 cidr_rows 循环、DERIVED 镜像等——不在剥离面,附录 C,
    // 本票不剥;_DECL_EVIDENCE 已入面,#1922 P2-1:它是 evidence 答案面,留在沙箱
    // 里会让 test_declared_evidence_pinned 必红;全文件「不得再现」会误伤剩余局部钉)
    for (const table of ["_DECL_BASELINE", "_BASE_URL_FILENAME", "_DECL_EVIDENCE"]) {
      if (!(table in beforeKeys)) continue; // 该表不在场或该名不在表:验端跳过
      const block = scanTableBlock(out, table);
      if (!block) throw new Error(`基线表剥后不在场:${table}(须人裁)`);
      const after = tableKeyOrder(out, table);
      const expect = beforeKeys[table].filter((k) => k !== name);
      if (after.length !== expect.length || after.some((k, idx) => k !== expect[idx]))
        throw new Error(`基线表剥后漂移:${table} 键序变了(重扫验端,须人裁)`);
      // 注:块内值位置仍可能出现该名——合法(某源的 republishes 引另一源);
      // 键序相等已证行剥净,子串检查只会误伤,不做。
    }
  }
  return { text: out, removed };
}

// ── 沙箱构建 ──
// opts: { repo, ref=HEAD, name, outDir?|runDir?, universePath, python? }
// 返回 { sandbox, name, stripped: {source, test, maps} }
export function buildSandbox(opts) {
  const { repo, name, universePath, ref = "HEAD" } = opts;
  if (!opts.outDir && !opts.runDir) throw new Error("须给 --out DIR 或 --run-dir DIR 之一");
  if (opts.outDir && opts.runDir) throw new Error("--out 与 --run-dir 互斥");
  // 考题闸:钉死名单内才可开沙箱(防名单漂移期误开)
  const uniLines = fs.readFileSync(universePath ?? path.join(import.meta.dirname, "data", "universe.jsonl"), "utf8").split("\n").filter(Boolean);
  const uniMeta = JSON.parse(uniLines[0]);
  if (uniMeta.frozen !== true)
    throw new Error(`宇宙名单未冻结(frozen≠true):${universePath}——重劈须人裁,禁对未钉死名单开沙箱`);
  const uniNames = new Set(uniLines.slice(1).map((l) => { try { return JSON.parse(l).name; } catch { return null; } }));
  if (!uniNames.has(name))
    throw new Error(`考题闸:${name} 不在 universe 名单(须先入名单钉死才可开沙箱)`);

  const sandbox = opts.runDir ? path.join(opts.runDir, name, "sandbox") : opts.outDir;
  if (fs.existsSync(sandbox) && fs.readdirSync(sandbox).length)
    throw new Error(`目标沙箱目录非空:${sandbox}(旧沙箱禁复用,换新目录或先清理)`);
  fs.mkdirSync(path.dirname(sandbox), { recursive: true });

  // 无历史检出:git archive 只取 ref 树 tracked 文件(无 .git 历史/未跟踪数据面)
  const tarTmp = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "add-sbx-")), "tree.tar");
  execFileSync("git", ["-C", repo, "archive", "--format=tar", ref, "-o", tarTmp]);
  fs.mkdirSync(sandbox, { recursive: true });
  execFileSync("tar", ["-C", sandbox, "-xf", tarTmp]);
  fs.rmSync(path.dirname(tarTmp), { recursive: true, force: true });

  // 剥离清单 1/2:交付物(#1910:.py 或 sources.d/<name>.yaml 至少一个在场,
  // 都不在 = 名单与现实分叉红)+ 逐源测试(有则剥)。声明型多剥两样:声明
  // YAML 本体 + 基线表(test_source_decls.py)里该源的两行。
  const srcRel = path.join("backend", "ipdb", "_sources", `${name}.py`);
  const srcAbs = path.join(sandbox, srcRel);
  const declRel = path.join("backend", "ipdb", "sources.d", `${name}.yaml`);
  const declAbs = path.join(sandbox, declRel);
  const isDeclared = !fs.existsSync(srcAbs) && fs.existsSync(declAbs);
  if (!fs.existsSync(srcAbs) && !fs.existsSync(declAbs))
    throw new Error(`源文件缺失:${srcRel}(repo=${repo} ref=${ref})——名单与现实分叉,须人裁`);
  let sourceText = "";
  let declaration = false;
  let tableRows = { decl: false, base: false };
  let republishesPurged = 0;
  if (isDeclared) {
    // 声明型:YAML 本体剥出沙箱;基线表两行剥净 + py_compile
    fs.rmSync(declAbs);
    declaration = true;
    const tableRel = path.join("backend", "tests", "source_infra", "test_source_decls.py");
    const tableAbs = path.join(sandbox, tableRel);
    if (!fs.existsSync(tableAbs))
      throw new Error(`名单与现实分叉:声明源 ${name} 的基线表 ${tableRel} 不在树内,须人裁`);
    const stripped = stripDeclaredTableRows(fs.readFileSync(tableAbs, "utf8"), name);
    if (!stripped.removed.decl || !stripped.removed.base)
      throw new Error(`名单与现实分叉:${name} 在基线表缺行(decl=${stripped.removed.decl} base=${stripped.removed.base}),须人裁`);
    fs.writeFileSync(tableAbs, stripped.text);
    tableRows = stripped.removed;
    // 姊妹件(#1910 评审 P1-2):test_declared_bench_key.py 测的是钥匙渲染器(repo
    // 世界绝对钉:名单恰 N 个/含特定源名),不是候选人交付物;沙箱剥掉本题两表行后它
    // 必红 → GATE 第二条对声明型题必红。直接从沙箱删掉,不做字符串手术——replace 找
    // 不到模式不抛、含名钉需要名字面量(每进一个声明源都要改+加 leak 豁免),都脆。
    // repo 件不动(设计 D3 的 repo 面断言原样保留)。
    const keyTestAbs = path.join(sandbox, "backend", "tests", "source_infra", "test_declared_bench_key.py");
    if (fs.existsSync(keyTestAbs)) fs.rmSync(keyTestAbs);
    // 跨源转载引用清后(#1910 e2e 实錶):剥 X 后其他源 republishes 里的 X
    // 悬空 → 注册表 build 时 _lineage_anchor_table 抛「引用未登记源名」→
    // import ipdb 整体失败。把 X 从其余源的 republishes 元组/流列表里清掉
    // (只动引用面,不动 want 数据——基线表值位置的出现合法保留)。
    republishesPurged = purgeRepublishesRefs(sandbox, name);
    // 语法面:python 可用则 py_compile(剥坏文件当场红,不留给打分器)
    const python = opts.python;
    if (python) {
      const r = spawnSync(python, ["-m", "py_compile", tableAbs], { encoding: "utf8" });
      if (r.error) { /* 解释器缺场:文本断言已做,跳过编译面 */ }
      else if (r.status !== 0)
        throw new Error(`剥后基线表编译失败:${String(r.stderr ?? "").slice(0, 400)}`);
      // import 闸(#1910 评审 P1-1 最小修法②):剥后沙箱能 import ipdb 并建出注册表 =
      // 悬空 republishes/表剥离残留被机械面真断言(十沙箱手检变常设门)。无 ipdb 包的
      // fixture 世界跳过——闸只认真包(与 py_compile 的解释器缺场同律)。
      if (!r.error && fs.existsSync(path.join(sandbox, "backend", "ipdb", "__init__.py"))) {
        const g = spawnSync(python, ["-c", "from ipdb import _registry; _registry.sources()"],
          { cwd: path.join(sandbox, "backend"), encoding: "utf8" });
        if (g.error || g.status !== 0)
          throw new Error(`剥后沙箱 import ipdb/注册表建置失败(悬空引用或剥残面?须人裁):${String(g.stderr ?? g.error ?? "").trim().slice(0, 400)}`);
      }
    }

  } else {
    sourceText = fs.readFileSync(srcAbs, "utf8");
    fs.rmSync(srcAbs);
  }
  const testRel = path.join("backend", "tests", "sources", `test_${name}.py`);
  const testAbs = path.join(sandbox, testRel);
  const hadTest = fs.existsSync(testAbs);
  if (hadTest) fs.rmSync(testAbs);

  // 剥离清单 3:_classification 内该源顶层赋值块(机械派生自源文件 import 面;有则剥)
  let maps = [];
  const clsRel = path.join("backend", "ipdb", "_classification.py");
  const clsAbs = path.join(sandbox, clsRel);
  const wanted = sourceText ? extractClassificationImports(sourceText) : [];
  if (wanted.length && fs.existsSync(clsAbs)) {
    const cls = fs.readFileSync(clsAbs, "utf8");
    // 只剥顶层赋值名:import 面里的共享函数(normalize 等)不形如赋值,自然保留
    const { text, stripped, absent, indented } = stripClassificationMaps(cls, wanted);
    if (absent.length)
      throw new Error(`剥离清单漂移:${name} 源文件 import ${absent.join(", ")} 但 _classification.py 无此定义(赋值块/共享函数都非)——半剥沙箱禁用,须人裁`);
    if (indented.length)
      throw new Error(`剥离不净(缩进定义面):${name} 的映射 ${indented.join(", ")} 在 _classification.py 以缩进赋值形定义(条件块/嵌套),列 0 剥离器剥不到——半剥沙箱禁用,须人裁重构该映射或改判据`);
    // 剥后目标名不得再出现(引用面残留 = import 炸)
    for (const n of stripped)
      if (text.includes(n)) throw new Error(`剥后 _classification.py 仍含 ${n}(剥离不净,禁用)`);
    fs.writeFileSync(clsAbs, text);
    maps = stripped;
    // 语法面:python 可用则 py_compile(剥坏文件当场红,不留给打分器)
    const python = opts.python;
    if (python) {
      const r = spawnSync(python, ["-m", "py_compile", clsAbs], { encoding: "utf8" });
      if (r.error) { /* 解释器缺场:文本断言已做,跳过编译面 */ }
      else if (r.status !== 0)
        throw new Error(`剥后 _classification.py 编译失败:${String(r.stderr ?? "").slice(0, 400)}`);
    }
  }

  // 无历史单根提交(防 git log/git show 考古);信息不含考题名
  execFileSync("git", ["-C", sandbox, "init", "-q"]);
  execFileSync("git", ["-C", sandbox, "add", "-A", "-f"]); // -f:archive 只含 tracked 件,忽略规则不吞树内文件
  execFileSync("git", ["-C", sandbox, "-c", "user.name=ipradar-bench", "-c", "user.email=bench@ipradar.local",
    "-c", "commit.gpgsign=false", "commit", "-q", "-m", "基准沙箱基线(剥答案单根提交,#333 P2a)"]);

  return { sandbox, name, stripped: { source: true, test: hadTest, maps, declaration, tableRows, republishesPurged } };
}

// ── CLI ──
function parseArgs(argv) {
  const out = { name: null, repo: null, ref: "HEAD", universe: null, runDir: null, out: null, python: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === "--name") out.name = next();
    else if (a === "--repo") out.repo = next();
    else if (a === "--ref") out.ref = next();
    else if (a === "--universe") out.universe = next();
    else if (a === "--run-dir") out.runDir = next();
    else if (a === "--out") out.out = next();
    else if (a === "--python") out.python = next();
    else if (a === "--help" || a === "-h") out.help = true;
    else { console.error(`未知参数:${a}`); process.exit(2); }
  }
  if (out.help || !out.name) {
    console.error("用法:node build-sandbox.mjs --name <题名> [--repo DIR] [--ref HEAD] [--universe PATH] (--run-dir DIR | --out DIR) [--python BIN]");
    process.exit(out.help ? 0 : 2);
  }
  return out;
}

export function main(argv = process.argv.slice(2)) {
  const args = parseArgs(argv);
  const python = args.python ?? process.env.BENCH_PYTHON ?? "/home/huxiao/dev/pi-ip-lookup-tool/backend/.venv/bin/python";
  const res = buildSandbox({
    repo: args.repo ?? ROOT,
    ref: args.ref,
    name: args.name,
    outDir: args.out,
    runDir: args.runDir,
    universePath: args.universe,
    python,
  });
  console.log(JSON.stringify({ sandbox: res.sandbox, name: res.name, stripped: res.stripped }));
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  main();
}
