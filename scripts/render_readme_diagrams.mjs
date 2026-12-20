#!/usr/bin/env node
// render_readme_diagrams.mjs — README 两张示意图(数据管线、运营闭环)的生成器。
// 缘起(2026-12-08 用户令):GitHub 画 Mermaid 靠 viewscreen.githubusercontent.com 的内嵌
// 框架,用户那边一直是「Unable to render rich display」;换成提交进仓的静态 SVG,谁看都画
// 得出来。顺带把图的内容改成能看出「情报怎么筛、怎么运营」:管线图三行 = 采集 / 筛选与
// 入库 / 融合与结论,两处筛(载入期过滤、转载去重)画绿边;运营图画成 ①–⑤ 的环,「你裁」
// 填色。图里每个说法都对得上 README / MANUAL / GLOSSARY(见 SPEC 里的出处注释)。
// 零依赖(只用 node 内建)。输出自包含 SVG:只有 text/rect/line/circle/path/marker,样式
// 全写成元素属性,不用 <style>、不用 foreignObject、不引外链字体——GitHub raw 给 SVG 的
// 响应头是 `content-security-policy: default-src 'none'; style-src 'unsafe-inline';
// sandbox`(2026-12-08 curl 核),内联属性可用,外链一律不可用。
// 画布宽 820px:仓库首页 README 正文实测 838px(1440 视口)/ 823px(1280 视口),820 以内
// GitHub 不缩放,字保持设计字号(节点标题 13.5px、正文 12.5px、行标 12px;UI 规范地板 12px)。
// 用法:
//   node scripts/render_readme_diagrams.mjs          写 assets/diagrams/*.svg
//   node scripts/render_readme_diagrams.mjs --check  与盘上逐字节比,漂移退 1(ci.yml 接了)
//   node scripts/render_readme_diagrams.mjs --counts <file.json>   数从 JSON 文件吃(#1075 步骤 4)
// #1075 步骤 4:SPEC 里不再写死源数字面量,改 {public_total}/{keyless_public}/{keyed}
// 占位符,渲染时替换。数源:--counts 给的 JSON 文件;缺省兜底 exec
// `python3 scripts/check_source_counts.py --json`(登记表派生,同一事实源)。
// 缺键或任何取数失败 → 退出 2、不写任何文件(fail-loud,不静默填 0)。测试可用
// 环境变量 IPRADAR_DIAGRAMS_OUT 覆盖输出目录。
// 改图只改下面的 SPEC(中英各一份),重跑;别手改 SVG(--check 会红)。
// 字宽是估的(逐字分类 × 字号 × 1.03):CJK 1em,拉丁 0.53–0.62em。估宽只会偏保守(多折
// 一行),不会让字溢出框;节点标题放不下直接抛错提示改短,不悄悄缩字。
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OUT_DIR = process.env.IPRADAR_DIAGRAMS_OUT || path.join(ROOT, "assets", "diagrams");
const CHECK = process.argv.includes("--check");

// ── 计数装载(#1075 步骤 4)── 与 check_source_counts.py 同一事实源 ──────────
// 必查键与 COUNT_KEY_RE(:65)的占位符全集对齐(#1075 修批 P2-3):缺键 fail-loud,
// 免得将来 SPEC 写 {registered} 被渲染成「undefined」还不报错。
const REQUIRED_INT_KEYS = ["public_total", "keyless_public", "keyed"];
const REQUIRED_ARRAY_KEYS = ["key_envs", "registered"];   // --json 里是名单数组,substCounts 取 .length

function countsPathArgv() {
  const i = process.argv.indexOf("--counts");
  return i === -1 ? null : process.argv[i + 1];
}

function loadCounts() {
  const cp = countsPathArgv();
  let c;
  try {
    const raw = cp
      ? readFileSync(cp, "utf8")
      : execFileSync("python3",
          [path.join(ROOT, "scripts", "check_source_counts.py"), "--json"],
          { cwd: ROOT, encoding: "utf8" });
    c = JSON.parse(raw);
  } catch (e) {
    console.error(`[readme-diagrams] RED — 计数取数失败(${cp ?? "check_source_counts --json"}): ${String(e.message).split("\n")[0]}`);
    process.exit(2);
  }
  const missing = [...REQUIRED_INT_KEYS.filter((k) => !Number.isInteger(c[k])),
    ...REQUIRED_ARRAY_KEYS.filter((k) => !Array.isArray(c[k]))];
  if (missing.length) {
    console.error(`[readme-diagrams] RED — 计数缺键或非整数: ${missing.join(", ")}(fail-loud,不填 0)`);
    process.exit(2);
  }
  return c;
}

const COUNT_KEY_RE = /\{(public_total|keyless_public|keyed|registered|key_envs)\}/g;
function substCounts(v, counts) {
  if (typeof v === "string") {
    return v.replace(COUNT_KEY_RE, (_m, k) =>
      // registered 与 key_envs 同为名单数组,占位符取 .length(#1075 修批2:
      // 直接 String() 会渲染成逗号拼的源名列表,与 :39 必查键注释一致)
      String(k === "key_envs" || k === "registered" ? counts[k].length : counts[k]));
  }
  if (Array.isArray(v)) return v.map((x) => substCounts(x, counts));
  if (typeof v === "function") return v;   // build 函数原样保留
  if (v && typeof v === "object") {
    return Object.fromEntries(
      Object.entries(v).map(([k, x]) => [k, substCounts(x, counts)]));
  }
  return v;
}

// ── 画布与排版常量 ────────────────────────────────────────────────────────────
const W = 820, PAD = 20, INNER = W - 2 * PAD;
const NODE_PAD_X = 11, NODE_PAD_TOP = 10, NODE_PAD_BOTTOM = 12;
const BADGE_R = 8, BADGE_GAP = 8;
const TITLE_SIZE = 13.5, TITLE_LH = 20;
const DETAIL_SIZE = 12.5, DETAIL_LH = 18;
const LABEL_SIZE = 12, LABEL_LS = 0.6, LABEL_H = 24, ROW_GAP = 22;
const ARROW_GAP = 36;        // 同行相邻节点的间距(箭头画在这里)
const LOOP_V_GAP = 48;       // 运营环上下两行的间距(竖箭头画在这里)
const CAPTION_GAP = 16;

const C = {
  panel: "#09090b", panelBorder: "#27272a",   // 页面背景 / 边框(index.css 深色令牌)
  node: "#18181b", nodeBorder: "#3f3f46",     // 卡片 / 卡片描边(比 --border 亮一档,静态图里框才看得清)
  title: "#f4f4f5", text: "#a1a1aa",           // 正文 / 弱文本
  accent: "#10b981", onAccent: "#09090b",     // 强调色 emerald / 强调底上的字
  arrow: "#71717a", hair: "#27272a",
};
const FONT = `-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', 'PingFang SC', 'Hiragino Sans GB', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif`;

// ── 字宽估算与折行 ────────────────────────────────────────────────────────────
const isCJK = (ch) => /[\u2e80-\u9fff\uf900-\ufaff\uff00-\uffef\u3000-\u303f]/.test(ch);
function charEm(ch) {
  if (isCJK(ch) || ch === "\u2192" || ch === "\u2014") return 1.0;      // CJK、全角、→、—
  if (ch === "\u00b7") return 0.35;                                     // ·
  if (ch === " ") return 0.28;
  if (/[A-Z0-9]/.test(ch)) return 0.62;
  if (/[a-z]/.test(ch)) return 0.54;
  if (/[.,:;'"|`]/.test(ch)) return 0.27;
  return 0.6;                                                           // 其余拉丁符号、–、×、¥、θ、≥
}
function estWidth(s, size, weight = 400, letterSpacing = 0) {
  let em = 0;
  for (const ch of s) em += charEm(ch);
  return (em * size * 1.03 + s.length * letterSpacing) * (weight >= 600 ? 1.04 : 1);
}
const NO_LINE_START = /[\uff0c\u3002\u3001\uff1a\uff1b\uff09\u300d\u300f\uff1f\uff01%,.;:)\]]/;
function tokenize(s) {
  const out = [];
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (/\s/.test(ch)) { if (out.length) out[out.length - 1].space = true; i++; continue; }
    if (isCJK(ch)) { out.push({ t: ch, space: false }); i++; continue; }
    let j = i;
    while (j < s.length && !/\s/.test(s[j]) && !isCJK(s[j])) j++;
    out.push({ t: s.slice(i, j), space: false }); i = j;
  }
  return out;
}
/** 一句话按估宽贪心折行;CJK 逐字可断,拉丁按词断;行首不许落标点(宁可使上一行略超)。 */
function wrapLine(s, max, size, weight = 400) {
  const lines = [];
  let cur = "";
  for (const tk of tokenize(s)) {
    const piece = tk.t + (tk.space ? " " : "");
    if (cur && estWidth(cur + piece, size, weight) > max && !NO_LINE_START.test(tk.t[0])) {
      lines.push(cur.trimEnd()); cur = piece;
    } else cur += piece;
  }
  if (cur.trim()) lines.push(cur.trimEnd());
  return lines.length ? lines : [""];
}
/** 若干句各自起新行,再各自折行。 */
function wrapSentences(sentences, max, size) {
  return sentences.flatMap((s) => wrapLine(s, max, size));
}

// ── SVG 小件 ──────────────────────────────────────────────────────────────────
const fx = (n) => (Math.round(n * 100) / 100).toString();
const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const baseline = (top, lh, size) => top + lh / 2 + size * 0.36;

function text(x, y, s, { size, weight = 400, fill, ls = 0, anchor = "start" } = {}) {
  return `<text x="${fx(x)}" y="${fx(y)}" font-size="${size}" font-weight="${weight}" fill="${fill}"${anchor !== "start" ? ` text-anchor="${anchor}"` : ""}${ls ? ` letter-spacing="${ls}"` : ""}>${esc(s)}</text>`;
}
function hArrow(x1, x2, y) {
  const [a, b] = x1 <= x2 ? [x1, x2 - 1] : [x1, x2 + 1];
  return `<line x1="${fx(a)}" y1="${fx(y)}" x2="${fx(b)}" y2="${fx(y)}" stroke="${C.arrow}" stroke-width="1.5" marker-end="url(#arw)"/>`;
}
function vArrow(x, y1, y2) {
  const [a, b] = y1 <= y2 ? [y1, y2 - 1] : [y1, y2 + 1];
  return `<line x1="${fx(x)}" y1="${fx(a)}" x2="${fx(x)}" y2="${fx(b)}" stroke="${C.arrow}" stroke-width="1.5" marker-end="url(#arw)"/>`;
}
function rowLabel(label, y) {
  const tw = estWidth(label, LABEL_SIZE, 600, LABEL_LS);
  return text(PAD, baseline(y, LABEL_H, LABEL_SIZE), label, { size: LABEL_SIZE, weight: 600, fill: C.accent, ls: LABEL_LS })
    + `<line x1="${fx(PAD + tw + 14)}" y1="${fx(y + LABEL_H / 2)}" x2="${W - PAD}" y2="${fx(y + LABEL_H / 2)}" stroke="${C.hair}" stroke-width="1"/>`;
}

/**
 * 排一行节点并画出来。nodes 按流程顺序给;dir="rtl" 时第一个节点落在最右、箭头朝左
 * (运营环的下行)。同行节点等宽、等高(取最高者),箭头画在节点之间的 ARROW_GAP 里。
 * 返回 { y2: 行底, parts: svg, boxes: [{x,y,w,h,cx}] 按流程顺序 }。
 */
function layoutRow(nodes, y, { dir = "ltr" } = {}) {
  const n = nodes.length;
  const nw = (INNER - ARROW_GAP * (n - 1)) / n;
  const textW = nw - 2 * NODE_PAD_X - 5;         // 按 accent 节点(文字右移 5)算可用宽
  const titleAvail = textW - 2 * BADGE_R - BADGE_GAP;
  const measured = nodes.map((nd) => {
    const tw = estWidth(nd.title, TITLE_SIZE, 600);
    if (tw > titleAvail) {
      throw new Error(`节点标题太宽:「${nd.title}」估 ${Math.round(tw)}px,可用 ${Math.round(titleAvail)}px——改短标题,别缩字`);
    }
    return { nd, lines: wrapSentences(nd.detail, textW, DETAIL_SIZE) };
  });
  const h = Math.max(...measured.map((m) => NODE_PAD_TOP + TITLE_LH + 4 + m.lines.length * DETAIL_LH + NODE_PAD_BOTTOM));
  const parts = [];
  const boxes = [];
  measured.forEach((m, i) => {
    const slot = dir === "rtl" ? n - 1 - i : i;
    const x = PAD + slot * (nw + ARROW_GAP);
    const nd = m.nd;
    const emph = nd.emph === true;
    const fill = emph ? C.accent : C.node;
    const stroke = emph ? C.accent : C.nodeBorder;
    const titleFill = emph ? C.onAccent : C.title;
    const textFill = emph ? C.onAccent : C.text;
    parts.push(`<rect x="${fx(x)}" y="${fx(y)}" width="${fx(nw)}" height="${fx(h)}" rx="8" fill="${fill}" stroke="${stroke}" stroke-width="1"/>`);
    if (nd.accent) parts.push(`<rect x="${fx(x)}" y="${fx(y + 10)}" width="3" height="${fx(h - 20)}" rx="1.5" fill="${C.accent}"/>`);
    const shift = nd.accent ? 5 : 0;              // 绿边条让出位置,编号和文字右移
    const bcx = x + NODE_PAD_X + BADGE_R + shift;
    const bcy = y + NODE_PAD_TOP + TITLE_LH / 2;
    parts.push(`<circle cx="${fx(bcx)}" cy="${fx(bcy)}" r="${BADGE_R}" fill="${emph ? C.onAccent : C.hair}"/>`);
    parts.push(text(bcx, baseline(bcy - TITLE_LH / 2, TITLE_LH, 11.5), String(nd.n), { size: 11.5, weight: 600, fill: emph ? C.accent : C.title, anchor: "middle" }));
    parts.push(text(bcx + BADGE_R + BADGE_GAP, baseline(y + NODE_PAD_TOP, TITLE_LH, TITLE_SIZE), nd.title, { size: TITLE_SIZE, weight: 600, fill: titleFill }));
    m.lines.forEach((ln, li) => {
      parts.push(text(x + NODE_PAD_X + shift, baseline(y + NODE_PAD_TOP + TITLE_LH + 4 + li * DETAIL_LH, DETAIL_LH, DETAIL_SIZE), ln, { size: DETAIL_SIZE, fill: textFill }));
    });
    boxes.push({ x, y, w: nw, h, cx: x + nw / 2 });
  });
  for (let i = 0; i + 1 < n; i++) {
    const a = boxes[i], b = boxes[i + 1];
    const yy = y + h / 2;
    parts.push(dir === "rtl" ? hArrow(a.x - 7, b.x + b.w + 6, yy) : hArrow(a.x + a.w + 6, b.x - 7, yy));
  }
  return { y2: y + h, parts, boxes };
}

function wrapSvg(title, desc, parts, H) {
  return `<!-- Generated by scripts/render_readme_diagrams.mjs (edit its SPEC and re-run; do not hand-edit, the CI drift check fails) -->\n`
    + `<svg xmlns="http://www.w3.org/2000/svg" width="${fx(W)}" height="${fx(H)}" viewBox="0 0 ${fx(W)} ${fx(H)}" role="img" aria-labelledby="t d" font-family="${FONT}">`
    + `<title id="t">${esc(title)}</title><desc id="d">${esc(desc)}</desc>`
    + `<defs><marker id="arw" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0.5 L9.5,5 L0,9.5 z" fill="${C.arrow}"/></marker></defs>`
    + `<rect x="0.5" y="0.5" width="${W - 1}" height="${fx(H - 1)}" rx="12" fill="${C.panel}" stroke="${C.panelBorder}" stroke-width="1"/>`
    + parts.join("\n") + `\n</svg>\n`;
}

// ── 两种图 ────────────────────────────────────────────────────────────────────
/** 管线图:若干行,每行 = 行标 + 一串节点(行内左→右,行与行之间靠编号 ①②… 接续)。 */
function buildPipeline(spec) {
  const parts = [];
  let y = PAD;
  spec.rows.forEach((row, ri) => {
    parts.push(rowLabel(row.label, y));
    y += LABEL_H;
    const laid = layoutRow(row.nodes, y);
    parts.push(...laid.parts);
    y = laid.y2 + (ri < spec.rows.length - 1 ? ROW_GAP : 0);
  });
  return wrapSvg(spec.title, spec.desc, parts, y + PAD);
}

/** 运营环:上行左→右,右侧竖箭头向下,下行右→左,左侧竖箭头向上回到起点;底下一行说明。 */
function buildLoop(spec) {
  const parts = [];
  let y = PAD;
  parts.push(rowLabel(spec.label, y));
  y += LABEL_H;
  const top = layoutRow(spec.top, y);
  const bottom = layoutRow(spec.bottom, top.y2 + LOOP_V_GAP, { dir: "rtl" });
  const tFirst = top.boxes[0], tLast = top.boxes[top.boxes.length - 1];
  const bFirst = bottom.boxes[0], bLast = bottom.boxes[bottom.boxes.length - 1];
  parts.push(...top.parts, ...bottom.parts);
  parts.push(vArrow(tLast.cx, tLast.y + tLast.h + 6, bFirst.y - 7));     // ③ ↓ ④
  parts.push(vArrow(tFirst.cx, bLast.y - 6, tFirst.y + tFirst.h + 7));   // ⑤ ↑ ①
  y = bottom.y2 + CAPTION_GAP;
  const capLines = wrapSentences(spec.caption, INNER, DETAIL_SIZE);
  parts.push(`<line x1="${PAD}" y1="${fx(y)}" x2="${W - PAD}" y2="${fx(y)}" stroke="${C.hair}" stroke-width="1"/>`);
  capLines.forEach((ln, i) => parts.push(text(PAD, baseline(y + 8 + i * DETAIL_LH, DETAIL_LH, DETAIL_SIZE), ln, { size: DETAIL_SIZE, fill: C.text })));
  y += 8 + capLines.length * DETAIL_LH;
  return wrapSvg(spec.title, spec.desc, parts, y + PAD);
}

// ── SPEC:图里说什么(中英各一份;改图改这里)────────────────────────────────────
// 源数字面量已换成 {public_total}/{keyless_public}/{keyed} 占位符(#1075 步骤 4,
// 数由 check_source_counts.py 派生);节拍 = README
// 「情报怎么运营」(日更 2 次 / 周更 1 次错峰,健康轮演示站 8 小时,月帽 ¥30、发现轮 ¥20);
// 载入期基础设施过滤 / 镜像对转载去重 / 佐证旗 = GLOSSARY 同名词条;60 天半衰期、native
// 标签原样保留、--anchors 回归门、权重只走评审 PR = MANUAL「读懂结果」与第 6 章。
const SPEC = {
  "pipeline.zh-CN.svg": {
    title: "数据管线:从 {public_total} 个公开源到一句话结论",
    desc: "三行:采集(公开情报源、按节拍下载、逐源解析)→ 筛选与入库(载入期过滤、LMDB 存储、转载去重)→ 融合与结论(按时间衰减、log-odds 融合、一句话结论与置信度,交 FastAPI 和 React 界面)。",
    build: buildPipeline,
    rows: [
      { label: "采集", nodes: [
        { n: 1, title: "公开情报源 · {public_total} 个", detail: ["威胁信誉、地理 ASN、网络资产", "{keyless_public} 个免密钥，{keyed} 个要密钥"] },
        { n: 2, title: "按节拍下载", detail: ["冷启动一次全量", "之后日更源每天 2 次、周更源每周 1 次，各源错峰"] },
        { n: 3, title: "逐源解析", detail: ["上游标签原样保留（证据不灭失）", "再译成统一受控词表，跨源可比"] },
      ] },
      { label: "筛选与入库", nodes: [
        { n: 4, title: "载入期过滤", accent: true, detail: ["聚合器转载的指控里，指向公共基础设施的（8.8.8.8 这类）不计"] },
        { n: 5, title: "LMDB 存储", detail: ["数据卷 + mmap", "存储、查询全在你本地"] },
        { n: 6, title: "转载去重", accent: true, detail: ["查询时做：镜像对、同一出版方的多个源只算一票", "回声不是印证"] },
      ] },
      { label: "融合与结论", nodes: [
        { n: 7, title: "按时间衰减", detail: ["威胁断言 60 天半衰期", "地理这类事实不衰减"] },
        { n: 8, title: "log-odds 融合", detail: ["逐源可靠度 r 加权", "去重后 ≥2 个独立一手源 = 多源佐证"] },
        { n: 9, title: "一句话结论 + 置信度", detail: ["0–100；0 = 没有证据，不等于清白", "逐源证据摊开给你看", "→ FastAPI · React 界面"] },
      ] },
    ],
  },
  "pipeline.svg": {
    title: "Data pipeline: from {public_total} public sources to one verdict",
    desc: "Three rows: ingest (public sources, scheduled downloads, per-source parsers) → filter and store (load-time filter, LMDB store, lineage dedup) → fuse and answer (time decay, log-odds fusion, verdict with confidence, served by FastAPI and the React UI).",
    build: buildPipeline,
    rows: [
      { label: "INGEST", nodes: [
        { n: 1, title: "{public_total} public sources", detail: ["threat reputation, geo & ASN, network assets", "{keyless_public} keyless, {keyed} keyed"] },
        { n: 2, title: "Download on schedule", detail: ["cold start fetches everything once", "then daily feeds 2×/day, weekly 1×/week, staggered"] },
        { n: 3, title: "Per-source parsers", detail: ["upstream labels kept verbatim", "(evidence is never lost)", "mapped to a shared vocabulary"] },
      ] },
      { label: "FILTER & STORE", nodes: [
        { n: 4, title: "Load-time filter", accent: true, detail: ["aggregator accusations against public infrastructure (8.8.8.8 and the like) don't count"] },
        { n: 5, title: "LMDB store", detail: ["data volume + mmap", "stored and queried locally,", "never leaves your machine"] },
        { n: 6, title: "Lineage dedup", accent: true, detail: ["query time: mirror pairs and", "republished lists count once,", "an echo is not corroboration"] },
      ] },
      { label: "FUSE & ANSWER", nodes: [
        { n: 7, title: "Time decay", detail: ["claims decay: 60-day half-life", "geo facts don't decay"] },
        { n: 8, title: "Log-odds fusion", detail: ["weighted by each source's reliability r", "≥2 independent first-hand sources = corroborated"] },
        { n: 9, title: "Verdict + confidence", detail: ["0 = no evidence, not \"clean\"", "confidence runs 0–100", "per-source evidence laid out", "→ FastAPI · React UI"] },
      ] },
    ],
  },
  "ops-loop.zh-CN.svg": {
    title: "运营闭环:更新、体检、找新源,你裁,再回到源",
    desc: "环:① 源按节拍更新 → ② 健康轮每 8 小时 → ③ 发现轮每天 → ④ 你裁 → ⑤ 加、评、调 → 回到 ①。每一轮都有报告和花费记录,月预算缺省 ¥30,发现轮另有 ¥20,到顶就停。",
    build: buildLoop,
    label: "运营闭环",
    top: [
      { n: 1, title: "源按节拍更新", detail: ["日更源每天 2 次、周更源每周 1 次，各源错峰"] },
      { n: 2, title: "健康轮 · 每 8 小时", detail: ["逐源体检；体检发现问题的进「待处理」", "查询结果与已知答案对不上，自动开工单并告警"] },
      { n: 3, title: "发现轮 · 每天", detail: ["先搜候选、再实测", "达标的自动开 needs-triage 工单，加不加由你定"] },
    ],
    bottom: [
      { n: 4, title: "你裁", emph: true, detail: ["停用 / 继续观察 / 加不加新源——都由你定", "系统只测量和给建议，最后拍板的是你"] },
      { n: 5, title: "加 → 评 → 调", detail: ["接入新源；eval 用 θ 对照声明的 r", "--anchors 回归门防止融合悄悄漂移", "权重只经评审 PR 变更"] },
    ],
    caption: ["每一轮做了什么、花了多少，管理台「运营」页都有报告。月预算缺省 ¥30，发现轮另有 ¥20，到顶就停。"],
  },
  "ops-loop.svg": {
    title: "Ops loop: refresh, check, discover, you decide, back to the sources",
    desc: "Loop: ① sources refresh on schedule → ② health round every 8h → ③ discovery round daily → ④ you decide → ⑤ add, evaluate, tune → back to ①. Every round reports what it did and spent; monthly budget defaults to ¥30, discovery has its own ¥20; hit the cap and it stops.",
    build: buildLoop,
    label: "THE OPS LOOP",
    top: [
      { n: 1, title: "Refresh on schedule", detail: ["daily feeds 2×/day, weekly 1×/week, each at its own offset"] },
      { n: 2, title: "Health round · every 8h", detail: ["probes every source; repeat failures land in \"pending\"", "lookups that miss known answers open a ticket + alert"] },
      { n: 3, title: "Discovery round · daily", detail: ["finds candidates, then measures them", "keepers get a needs-triage ticket; adding is your call"] },
    ],
    bottom: [
      { n: 4, title: "You decide", emph: true, detail: ["disable / keep watching / add or not — your call", "the system measures and advises; you rule"] },
      { n: 5, title: "Add → evaluate → tune", detail: ["wire it in; eval compares θ with the declared r", "--anchors keeps fusion from drifting", "weights change only via a reviewed PR"] },
    ],
    caption: ["Every round reports what it did and spent on the admin \"Ops\" page. Monthly budget defaults to ¥30, discovery has its own ¥20; hit the cap and it stops."],
  },
};

// ── 跑 ────────────────────────────────────────────────────────────────────────
// 先取数(#1075 步骤 4:失败在此退出 2,不写任何文件),再逐张替换占位符渲染。
const counts = loadCounts();
let drift = 0;
mkdirSync(OUT_DIR, { recursive: true });
for (const [name, rawSpec] of Object.entries(SPEC)) {
  const spec = substCounts(rawSpec, counts);
  const svg = spec.build(spec);
  const file = path.join(OUT_DIR, name);
  const dims = svg.match(/width="([\d.]+)" height="([\d.]+)"/);
  if (CHECK) {
    let onDisk = null;
    try { onDisk = readFileSync(file, "utf8"); } catch { onDisk = null; }
    if (onDisk !== svg) { drift++; console.error(`[readme-diagrams] DRIFT ${name}(盘上与 SPEC 生成的不一致,跑 node scripts/render_readme_diagrams.mjs)`); }
    else console.log(`[readme-diagrams] ok ${name} ${dims[1]}×${dims[2]} ${svg.length}B`);
  } else {
    writeFileSync(file, svg);
    console.log(`[readme-diagrams] wrote ${path.relative(ROOT, file)} ${dims[1]}×${dims[2]} ${svg.length}B`);
  }
}
if (drift) { console.error(`[readme-diagrams] RED — ${drift} 份漂移`); process.exit(1); }
