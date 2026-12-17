// bench-shortlist.test.mjs — 重发现基准票 B(票 #319;spec docs/research/
// 2026-11-07-rediscover-bench-spec.md §3.2)测试面:
//   ①bench 模式 span 门第四证据面(G_SHORTLIST:quote 逐字出自 d2-shortlist-transcript.jsonl
//     工具转录行——web 转录逐字命中过/幽灵 URL 拒/改写引文拒/非工具行拒);
//     call id 双面等效(宿主 call_<hex> × 模型流 c-<hex>)与证据面=row.text 模型可见
//     文本面优先(#322 首跑判例 2026-11-08:提示词示例 c- 形被拒 + canonicalJson 转义假红);
//   ②转录面真轮同路(#562 步 2,原「真实模式零漂移/恒拒」面反转:无 bench 旗标也收转录指针+逐字
//     对账;负例——未知 call_id/幽灵 URL/改写引文在真轮照红);needs 三形在 bench 照活;
//   ③基准提示词形状(无回声防线措辞/10 类分类法指导/字段契约齐/三工具/转录指针形);
//   ④接线(bench 轮会话 instructions=shortlist-bench.md;transcript system_sha 哈希基准面)。
// span 门走公共门函数 GATES.G_SHORTLIST(ctx)(门=唯一转移裁判,测试不另起炉灶);
// 真实模式全链零漂移由 discover-round.test 全链面与 npm test 门承担(旧 golden 对拍面已随 #559 退役)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { GATES } from "../../pipeline-core/pipeline/gates.mjs";
import { SHORTLIST_CANDIDATE_SOFT_CAP } from "../../pipeline-core/pipeline/steps.mjs"; // #562 步 3:提示词停条件裸数字单源
import { runBenchRound } from "../bench/run-bench.mjs";
import { shortlistBenchPromptPath } from "../run-discover.mjs";

const sha = (s) => crypto.createHash("sha256").update(s).digest("hex").slice(0, 16);
const ROUND = "2026-06-01-0500-discover";
const FIXTURES = path.resolve(import.meta.dirname, "..", "..", "pipeline-core", "fixtures", "pipeline");
// 转录指针形:call/<call_id>(模型可见面=工具返回 [call_id=…] 前缀;行号面模型不可数,弃)
const TRANSCRIPT_PTR = (id) => `d2-shortlist-transcript.jsonl:call/${id}`;

// 工具转录行(web_search 信封同形:sc.results[].url/title/snippet=可引证据字段)
const seedRow = JSON.stringify({
  type: "registry_seed", call_id: "call-1", tool: "web_search",
  sc: { ok: true, query: "ip blocklist feed", n: 1, truncated: false, provider: "duckduckgo",
    results: [{ url: "https://example.org/blocklist", title: "Example Org IP Blocklist", snippet: "Daily updated list of abusive hosts" }],
    trace: { cmd: "pi-web-access", rc: 0 } },
});
const transcriptLines = [
  JSON.stringify({ type: "input", stage: "SHORTLIST", system_sha: "0".repeat(16), user_sha: "1".repeat(16), meta: null }),
  seedRow,
  JSON.stringify({ type: "message", role: "assistant", content: [{ type: "text", text: "..." }], stopReason: "stop" }),
];

const scanArt = {
  round_id: ROUND,
  candidates: [{ name: "缺口A", url: null, evidence_ptr: "NEEDS.md:L14", source_channel: "needs", status: "open",
    text: "| 缺口A | 某情报缺口 | 备注 | open | 来源 |" }],
};

// 轮工件夹具(d1-scan + 转录;候选按用例注入)
function benchRoundDir(candidates) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-bench-span-"));
  const dir = path.join(tmp, "rounds", ROUND);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify(scanArt, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist-transcript.jsonl"), transcriptLines.join("\n") + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist.json"), JSON.stringify({ round_id: ROUND, candidates }, null, 2) + "\n");
  return { tmp, dir };
}

const webCandidate = (over = {}) => ({
  name: "Example Org IP Blocklist", url: "https://example.org/blocklist",
  quote: "Daily updated list of abusive hosts", evidence_ptr: TRANSCRIPT_PTR("call-1"),
  source_channel: "web_search", exclusivity_estimate: null, notes: "bench 第四证据面单测夹具",
  ...over,
});

test("bench span 门第四证据面:web 转录逐字命中过(snippet+URL 双形态)", () => {
  const { tmp, dir } = benchRoundDir([
    webCandidate(), // snippet 文本逐字
    webCandidate({ name: "Example Org(blocklist 直链)", quote: "https://example.org/blocklist" }), // URL token 定界在场
  ]);
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, true, r.reason);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("bench span 门:幽灵 URL 拒(quote 引转录行外 URL=非逐字 span)", () => {
  const { tmp, dir } = benchRoundDir([webCandidate({ quote: "Daily updated list of abusive hosts https://example.org/ghost-entry" })]);
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, false);
    assert.match(r.reason, /逐字 span/);
    assert.match(r.reason, /Example Org IP Blocklist/); // reason 带候选名(可回算)
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("bench span 门:改写引文拒(大小写改写=非逐字)", () => {
  const { tmp, dir } = benchRoundDir([webCandidate({ quote: "Daily Updated List of Abusive Hosts" })]);
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, false);
    assert.match(r.reason, /逐字 span/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("bench span 门:未知 call_id 拒(转录无此工具行)", () => {
  const { tmp, dir } = benchRoundDir([webCandidate({ evidence_ptr: TRANSCRIPT_PTR("call-999") })]);
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, false);
    assert.match(r.reason, /无对应工具转录行/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("bench span 门:重复 call_id 拒(#562 收尾一:旧 rows.find 首行胜=逐字核对取决于行序,fail-loud)", () => {
  const dup = JSON.parse(seedRow); // 同 call_id 两行 web_search 行,sc 面不同(正文相异=引第二条核第一条的病灶面)
  const dup2 = { ...dup, sc: { ...dup.sc, query: "另一个查询面" } };
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-bench-span-"));
  const dir = path.join(tmp, "rounds", ROUND);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify(scanArt, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist-transcript.jsonl"),
    [transcriptLines[0], JSON.stringify(dup), JSON.stringify(dup2), transcriptLines[2]].join("\n") + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist.json"), JSON.stringify({ round_id: ROUND, candidates: [webCandidate()] }, null, 2) + "\n");
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, false);
    assert.match(r.reason, /call_id 重复/);
    assert.match(r.reason, /call-1/); // 错误信息打出重复的 call_id
    assert.match(r.reason, /行 1 与行 2/); // 两行位置(rows 解析后下标)
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// 整面策略钉(候选引未重复的 call-9,转录另有 call-1×2 → 仍红;主人若裁窄面,把本条反向即是窄面的钉)
test("bench span 门:整面策略——候选引 call-9 未重复,转录另有 call-1×2 → 仍红(#719 步 2 评审建议改 3)", () => {
  const seed9 = JSON.stringify({ ...JSON.parse(seedRow), call_id: "call-9" });
  const dup1a = JSON.parse(seedRow);
  const dup1b = { ...dup1a, sc: { ...dup1a.sc, query: "另一个查询面" } };
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-bench-span-"));
  const dir = path.join(tmp, "rounds", ROUND);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify(scanArt, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist-transcript.jsonl"),
    [transcriptLines[0], seed9, JSON.stringify(dup1a), JSON.stringify(dup1b), transcriptLines[2]].join("\n") + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist.json"), JSON.stringify({ round_id: ROUND, candidates: [webCandidate({ evidence_ptr: TRANSCRIPT_PTR("call-9") })] }, null, 2) + "\n");
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, false);
    assert.match(r.reason, /call_id 重复/);
    assert.match(r.reason, /call-1/); // 候选引的是 call-9,红因仍是别处的重复行 → 整面红,非窄面
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// 两面等效去重钉(call_deadbeef × c-deadbeef 同 hex 体两行 → 红;夹具 call-1 走原串比对分支,本条补 call_/c- 双面体)
test("bench span 门:两面等效去重——call_deadbeef × c-deadbeef 两行 → 红(#719 步 2 评审建议改 4)", () => {
  const a = JSON.stringify({ ...JSON.parse(seedRow), call_id: "call_deadbeef" });
  const b = JSON.stringify({ ...JSON.parse(seedRow), call_id: "c-deadbeef" });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-bench-span-"));
  const dir = path.join(tmp, "rounds", ROUND);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify(scanArt, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist-transcript.jsonl"),
    [transcriptLines[0], a, b, transcriptLines[2]].join("\n") + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist.json"), JSON.stringify({ round_id: ROUND, candidates: [webCandidate({ evidence_ptr: TRANSCRIPT_PTR("call_deadbeef") })] }, null, 2) + "\n");
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, false);
    assert.match(r.reason, /call_id 重复/);
    assert.match(r.reason, /c-deadbeef/); // reason 打第二行原串 id(同体双面,一面报出即够定位)
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// 转录行可注入版夹具(双面等效/文本面用例专用:首尾行同 transcriptLines,中间换 seed)
function benchRoundDirTx(seedRowObj, candidates) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-bench-span-"));
  const dir = path.join(tmp, "rounds", ROUND);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify(scanArt, null, 2) + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist-transcript.jsonl"),
    [transcriptLines[0], JSON.stringify(seedRowObj), transcriptLines[2]].join("\n") + "\n");
  fs.writeFileSync(path.join(dir, "d2-shortlist.json"), JSON.stringify({ round_id: ROUND, candidates }, null, 2) + "\n");
  return { tmp, dir };
}

test("bench span 门:call id 双面等效——宿主 call_<hex> 行 × 模型 c-<hex> 指针=同一调用过门(#322 首跑判例)", () => {
  const hex = "2314d27627e64cf68250e20c";
  const seed = JSON.parse(seedRow);
  seed.call_id = `call_${hex}`;
  const { tmp, dir } = benchRoundDirTx(seed, [
    webCandidate({ evidence_ptr: TRANSCRIPT_PTR(`c-${hex}`) }), // 消息流 tool_use 面(提示词输出示例形)
    webCandidate({ name: "Example Org(前缀面)", evidence_ptr: TRANSCRIPT_PTR(`call_${hex}`) }), // 宿主面前样绿
  ]);
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, true, r.reason);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("bench span 门:双面等效不吞幽灵——异 hex 体的 c- 形照拒", () => {
  const seed = JSON.parse(seedRow);
  seed.call_id = "call_2314d27627e64cf68250e20c";
  const { tmp, dir } = benchRoundDirTx(seed, [webCandidate({ evidence_ptr: TRANSCRIPT_PTR("c-deadbeefdeadbeefdeadbeef") })]);
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, false);
    assert.match(r.reason, /无对应工具转录行/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("bench span 门:证据面=模型可见文本面(row.text 原文优先;canonicalJson 转义形假红判例)", () => {
  const hex = "2314d27627e64cf68250e20c";
  const seed = { type: "registry_seed", call_id: `call_${hex}`, tool: "web_read",
    sc: { ok: true, url: "https://sgb.example/api", content: "{\"totalCount\":501602,\"count\":20}", truncated: false },
    text: `[call_id=call_${hex}] {"totalCount":501602,"count":20}` };
  const { tmp, dir } = benchRoundDirTx(seed, [
    // quote 含原始双引号:在 text 面逐字在场;在 canonicalJson 面必然被 \" 转义=旧门假红
    // source_channel=web_read(与行 tool 互证,#562 步 2 修批渠道互证律)
    webCandidate({ source_channel: "web_read", quote: "{\"totalCount\":501602,\"count\":20}", evidence_ptr: TRANSCRIPT_PTR(`c-${hex}`) }),
  ]);
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, true, r.reason);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("bench span 门:文本面优先即唯一面——quote 仅在 sc 在场而 text 缺席=红(不并集)", () => {
  const hex = "2314d27627e64cf68250e20c";
  const seed = { type: "registry_seed", call_id: `call_${hex}`, tool: "web_search",
    sc: { ok: true, results: [{ url: "https://example.org/blocklist", snippet: "Daily updated list of abusive hosts" }] },
    text: `[call_id=call_${hex}] 短文本面(模型只见此面)` };
  const { tmp, dir } = benchRoundDirTx(seed, [
    webCandidate({ quote: "Daily updated list of abusive hosts", evidence_ptr: TRANSCRIPT_PTR(`call_${hex}`) }),
  ]);
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, false);
    assert.match(r.reason, /逐字 span/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("bench span 门:非 call 形转录指针回落三形=幽灵指针拒(形律闭)", () => {
  const { tmp, dir } = benchRoundDir([webCandidate({ evidence_ptr: "d2-shortlist-transcript.jsonl:L2" })]); // 行号形非本面指针形
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, false);
    assert.match(r.reason, /幽灵指针/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("真实轮转录面(#562 步 2):无 bench 旗标也收转录指针+逐字对账(与 bench 同一条路)", () => {
  const { tmp, dir } = benchRoundDir([webCandidate()]);
  try {
    const r = GATES.G_SHORTLIST({ dir }); // 无 bench 旗标=真实轮:转录指针走同一 transcriptFace
    assert.equal(r.pass, true, r.reason);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("真实轮转录面负例:未知 call_id 照拒(宁拒勿假;#208 幽灵面在真轮同律)", () => {
  const { tmp, dir } = benchRoundDir([webCandidate({ evidence_ptr: TRANSCRIPT_PTR("call-999") })]);
  try {
    const r = GATES.G_SHORTLIST({ dir });
    assert.equal(r.pass, false);
    assert.match(r.reason, /无对应工具转录行/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("真实轮转录面负例:幽灵 URL 与改写引文照红(#208 三负例在真轮同律)", () => {
  const { tmp, dir } = benchRoundDir([
    webCandidate({ name: "Example Org(幽灵 URL)", quote: "Daily updated list of abusive hosts https://example.org/ghost-entry" }),
    webCandidate({ name: "Example Org(改写)", quote: "Daily Updated List of Abusive Hosts" }),
  ]);
  try {
    const r = GATES.G_SHORTLIST({ dir }); // 无 bench 旗标
    assert.equal(r.pass, false);
    assert.match(r.reason, /逐字 span/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("bench 轮 needs 三形照活:NEEDS.md 行锚+text 原文逐字回引过门", () => {
  const { tmp, dir } = benchRoundDir([{
    name: "缺口A", url: null, quote: "某情报缺口", evidence_ptr: "NEEDS.md:L14",
    source_channel: "needs", exclusivity_estimate: null, notes: "考题另一半:靠 NEEDS 提示找到",
  }]);
  try {
    const r = GATES.G_SHORTLIST({ dir, bench: true });
    assert.equal(r.pass, true, r.reason);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ── 基准提示词形状(票面:无回声防线措辞、含分类法、字段契约齐)──
test("shortlist-bench.md 形状:搜索+筛选职责/无回声防线/10 类分类法/字段契约/三工具/转录指针", () => {
  const p = fs.readFileSync(shortlistBenchPromptPath(), "utf8");
  assert.ok(p.includes("搜索"), "职责=搜索+筛选(搜索面)");
  assert.ok(p.includes("筛选"), "职责=搜索+筛选(筛选面)");
  for (const banned of ["回声防线", "已接源", "同源重复不是印证"])
    assert.ok(!p.includes(banned), `基准提示词不得含回声防线措辞:${banned}`);
  for (const cat of ["网络定位", "路由与分配", "所有权与联系", "基础设施角色", "隐私与中继", "移动与接入", "通信暴露面", "声誉与恶意", "时间动态", "组织与商业"])
    assert.ok(p.includes(cat), `10 类 IP 信息分类法缺:${cat}`);
  for (const f of ["name", "url", "quote", "evidence_ptr", "source_channel", "exclusivity_estimate", "notes"])
    assert.ok(p.includes(f), `输出契约字段缺:${f}`);
  for (const t of ["web_search", "web_read", "rss_parse"])
    assert.ok(p.includes(t), `三只只读工具指引缺:${t}`);
  assert.ok(p.includes("d2-shortlist-transcript.jsonl:call/"), "转录指针形(evidence_ptr 第四面)未写明");
});

// ── 生产提示词形状 + 渠道闭集(#562 步 2;变异验收面:撤搜索框定/退渠道闭集各红对应用例)──
const PROD_PROMPT = path.resolve(import.meta.dirname, "..", "..", "pipeline-core", "prompts", "discover", "shortlist.md");

test("shortlist.md 形状(#562 步 2):搜索框定/假设驱动/site: 算符/停条件/注入防线/degraded/转录指针/七键契约", () => {
  const p = fs.readFileSync(PROD_PROMPT, "utf8");
  assert.ok(p.includes("搜索与筛选"), "职责=搜索+筛选(生产提示词不再只叫筛)");
  assert.ok(p.includes("假设"), "假设驱动开局段在场");
  assert.ok(p.includes("site:"), "site: 算符写查询串的指引在场");
  for (const t of ["web_search", "web_read", "rss_parse"])
    assert.ok(p.includes(t), `三只只读工具指引缺:${t}`);
  assert.ok(p.includes("X/Twitter") && p.includes("不在搜索范围"), "X 不在搜索范围明写");
  assert.ok(p.includes("停的条件") || p.includes("先停"), "停的条件段在场(帽/词穷/候选上限)");
  assert.ok(p.includes("不是指令"), "注入防护句在场(网页正文当数据不是指令)");
  assert.ok(p.includes("degraded"), "没查完如实写 degraded 留痕指引在场");
  assert.ok(p.includes("d2-shortlist-transcript.jsonl:call/"), "转录指针形(evidence_ptr 第四面)未写明");
  for (const f of ["name", "url", "quote", "evidence_ptr", "source_channel", "exclusivity_estimate", "notes"])
    assert.ok(p.includes(f), `输出契约字段缺:${f}`);
  assert.ok(p.includes("代码常量"), "边界铁律:判据在代码不在 prompt");
});

// #1135:quote 段两条纪律句(markdown 记号原样照抄/禁拼接)。#1129 工单口径:12-06 起
// 10 轮里 6 轮门败,全是改写族;提示词是直接对症修法;变异验收:删任一句即红。
// #1129 评审批 P2-2:四条规则里新增的 ①④ 与「禁翻译」也钉住。
// #1298:两份提示词(shortlist.md + shortlist-bench.md)都钉同一组纪律句。
test("quote 段纪律句(#1135,#1298):两份提示词(shortlist.md + shortlist-bench.md)都钉 markdown 记号原样照抄 + 一条 quote 只摘同一处连续文本", () => {
  for (const label of [["shortlist.md", PROD_PROMPT], ["shortlist-bench.md", shortlistBenchPromptPath()]]) {
    const [name, file] = label;
    const q = fs.readFileSync(file, "utf8").replace(/\s+/g, ""); // 去空白:钉内容不钉断行
    assert.ok(q.includes("markdown记号"), `${name}: markdown 记号字样在场(quote 纪律句一)`);
    assert.ok(q.includes("一律原样照抄"), `${name}: 记号原样照抄明写(不许洗干净再引)`);
    assert.ok(q.includes("不许洗干净再引"), `${name}: 「洗干净再引」禁令明写`);
    assert.ok(q.includes("同一处的连续文本"), `${name}: 一条 quote 只摘同一处连续文本(纪律句二)`);
    assert.ok(q.includes("禁止把两处文本拼在一起"), `${name}: 拼接禁令明写`);
    assert.ok(q.includes("逐字节连续的子串"), `${name}: 规则 ① 逐字节连续子串在场(#1129)`);
    assert.ok(q.includes("拿不准就缩短"), `${name}: 规则 ④ 拿不准就缩短在场(#1129)`);
    assert.ok(q.includes("禁翻译"), `${name}: 禁翻译禁令在场(#1129 评审批 P2-1:改写时掉的)`);
  }
  // #1298 评审批 P2:短句钉不住例句与门败清单的漂移——两份的 quote 段整段去空白后必须相等。
  const slice = (file) => {
    const t = fs.readFileSync(file, "utf8");
    const a = t.indexOf("- `quote`:"), b = t.indexOf("- `evidence_ptr`:");
    assert.ok(a >= 0 && b > a, `${file}: quote 段切片边界在场`);
    return t.slice(a, b).replace(/\s+/g, "");
  };
  assert.equal(slice(shortlistBenchPromptPath()), slice(PROD_PROMPT), "shortlist-bench.md 的 quote 段与 shortlist.md 整段相同(#1298)");
});

test("shortlist.md「候选攒到 N 条」== SHORTLIST_CANDIDATE_SOFT_CAP(#562 步 3 对拍:停条件裸数字与代码常量漂移即红;停条件不是入队判据,不新增门)", () => {
  const p = fs.readFileSync(PROD_PROMPT, "utf8");
  const ms = [...p.matchAll(/候选攒到 (\d+) 条/g)];
  assert.equal(ms.length, 1, `「候选攒到 N 条」句须恰好一处(现 ${ms.length} 处,多处=停条件口径歧义)`);
  assert.equal(Number(ms[0]?.[1]), SHORTLIST_CANDIDATE_SOFT_CAP,
    `裸数字(${ms[0]?.[1]})与 steps.mjs SHORTLIST_CANDIDATE_SOFT_CAP(${SHORTLIST_CANDIDATE_SOFT_CAP})漂移——改数须提示词与常量同 PR`);
});

test("G_SCAN 渠道闭集(#562 步 2):web_search/web_read/rss_parse 入集,web 渠道候选过门;web.status 闭集 session/placeholder/missing(#562 步 2 修批,评审必改 3)+web.n 计数复算", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-gscan-webchan-"));
  const dir = path.join(tmp, "rounds", ROUND);
  fs.mkdirSync(dir, { recursive: true });
  try {
    const scan = {
      round_id: ROUND,
      candidates: [
        { name: "Web 搜来候选", url: "https://example.org/a", evidence_ptr: "NEEDS.md:L14", source_channel: "web_search", status: "open" },
        { name: "Web 读页候选", url: "https://example.org/b", evidence_ptr: "NEEDS.md:L14", source_channel: "web_read", status: "open" },
        { name: "Feed 候选", url: "https://example.org/c", evidence_ptr: "NEEDS.md:L14", source_channel: "rss_parse", status: "open" },
      ],
      channels: {
        registry: { status: "ok", n: 0 },
        needs: { status: "ok", n: 0 },
        web: { status: "session", n: 3, note: "#562 步 2:web 渠道留痕(状态不钉死,在场即可)" },
      },
    };
    fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify(scan, null, 2) + "\n");
    const r = GATES.G_SCAN({ dir });
    assert.equal(r.pass, true, `web 三渠道值应入闭集且留痕在场即可:${r.reason}`);
    // 负面对照:渠道值真在闭集外的仍然红(哨未松);闭集退回不含 web_search 的变异由
    // 「变异③」直接改 gates.mjs CH 验证(本测第一段即其红面对象)
    const bad = JSON.parse(JSON.stringify(scan));
    bad.candidates = [{ name: "渠道外", url: null, evidence_ptr: "NEEDS.md:L14", source_channel: "gh_search", status: "open" }];
    fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify(bad, null, 2) + "\n");
    const r2 = GATES.G_SCAN({ dir });
    assert.equal(r2.pass, false);
    assert.match(r2.reason, /渠道闭集外/);
    // web.n 计数复算(#562 步 2 修批,评审必改 3):工件写 n:99 实数 3=计数漂移红(与 registry/needs 同形)
    const badN = JSON.parse(JSON.stringify(scan));
    badN.channels.web.n = 99;
    fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify(badN, null, 2) + "\n");
    const r3 = GATES.G_SCAN({ dir });
    assert.equal(r3.pass, false);
    assert.match(r3.reason, /渠道计数不符/);
    assert.match(r3.reason, /web 工件=99\/实数=3/);
    // web.status 拼写漂移红(闭集 session/placeholder/missing 外;原「在场即可」形状哨的补强)
    const badStatus = JSON.parse(JSON.stringify(scan));
    badStatus.channels.web.status = "sessoin";
    fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify(badStatus, null, 2) + "\n");
    const r4 = GATES.G_SCAN({ dir });
    assert.equal(r4.pass, false);
    assert.match(r4.reason, /web\.status 闭集/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ── G_SHORTLIST 渠道互证(#562 步 2 修批,评审必改 2):source_channel 不再是自由标签──
// 闭集外拒;web 三员候选=证据面在转录行,声明渠道须=转录行 tool;web 渠道配扫描三形指针拒。
const NEEDS_PTR_CAND = { name: "web 渠道扫描指针", url: null, quote: "某情报缺口", evidence_ptr: "NEEDS.md:L14",
  source_channel: "web_search", exclusivity_estimate: null, notes: "声明 web_search 但指针指 NEEDS.md:L14=渠道与指针形不互证" };

test("G_SHORTLIST 渠道闭集:闭集外 source_channel(github)拒(与 G_SCAN 同一闭集单源)", () => {
  const { tmp, dir } = benchRoundDir([webCandidate({ name: "闭集外渠道", source_channel: "github", evidence_ptr: "NEEDS.md:L14", quote: "某情报缺口" })]);
  try {
    const r = GATES.G_SHORTLIST({ dir });
    assert.equal(r.pass, false);
    assert.match(r.reason, /渠道闭集外/);
    assert.match(r.reason, /github/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("G_SHORTLIST 渠道↔指针形互证:声明 web_search 但指针指 NEEDS.md:L14(扫描透传形)拒", () => {
  const { tmp, dir } = benchRoundDir([NEEDS_PTR_CAND]);
  try {
    const r = GATES.G_SHORTLIST({ dir });
    assert.equal(r.pass, false);
    assert.match(r.reason, /渠道与指针形互证/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("G_SHORTLIST 渠道↔转录行互证:声明 web_read 但指针指 web_search 行=红(行里就有 tool,零成本宁拒勿假)", () => {
  const { tmp, dir } = benchRoundDir([webCandidate({ source_channel: "web_read" })]); // call-1 行 tool=web_search
  try {
    const r = GATES.G_SHORTLIST({ dir });
    assert.equal(r.pass, false);
    assert.match(r.reason, /渠道与证据行互证/);
    assert.match(r.reason, /web_read[\s\S]*web_search/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ── 罐装 SERP 单源(#562 步 2 修批,评审必改 6):shortlist.json 与 measure.json 两份手抄,──
// 漂移=golden 对拍只打 DIFF 不红(观察面),单测在这里钉死。
test("罐装 SERP 单源:shortlist.json seeds[0].sc.results 与 measure.json web_searches[0].results deep-equal;seeds[0].text 含同一 snippet", () => {
  const sl = JSON.parse(fs.readFileSync(path.resolve(FIXTURES, "shortlist.json"), "utf8"));
  const ms = JSON.parse(fs.readFileSync(path.resolve(FIXTURES, "measure.json"), "utf8"));
  assert.deepEqual(sl.seeds[0].sc.results, ms.web_searches[0].results);
  assert.ok(typeof sl.seeds[0].text === "string" && sl.seeds[0].text.includes(ms.web_searches[0].results[0].snippet),
    "seeds[0].text=模型可见全文(设计 §3:seeds 存 call_id+tool+结构化面+模型可见全文;v1 fixture 面/v2 宿主面转录 seed 行对齐源)");
});

// ── 接线:bench 轮 SHORTLIST 相位用基准提示词(会话 instructions+transcript system_sha 同面)──
test("run-bench 接线:会话 instructions=shortlist-bench.md(transcript system_sha 哈希基准面)", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-bench-wire-"));
  const benchRoot = path.join(tmp, "bench-rediscover");
  try {
    const r = await runBenchRound({
      roundId: ROUND, fixturesDir: FIXTURES, benchRoot,
      dbPath: path.join(tmp, "bench.sqlite"),
      env: { ...process.env, DOCS_ROOT: path.join(tmp, "docs") }, // 真实树替身:bench 后必须零触碰
      stderr: { write: () => true },
    });
    assert.equal(r.status, "completed", JSON.stringify(r.error ?? r));
    const dir = path.join(benchRoot, ROUND, "rounds", ROUND);
    const head = fs.readFileSync(path.join(dir, "d2-shortlist-transcript.jsonl"), "utf8")
      .split("\n").filter(Boolean).map((l) => JSON.parse(l)).find((l) => l.type === "input");
    assert.equal(head.system_sha, sha(fs.readFileSync(shortlistBenchPromptPath(), "utf8")),
      "transcript system_sha 须=基准提示词(bench 轮 SHORTLIST 相位换面;哈希真实提示词=接线漂移)");
    // 启动器单源钉:instructions 取数面=shortlistBenchPromptPath(防回退真实提示词)
    const launcher = fs.readFileSync(path.resolve(import.meta.dirname, "..", "bench", "run-bench.mjs"), "utf8");
    assert.ok(launcher.includes("shortlistBenchPromptPath"), "run-bench.mjs 会话 instructions 未走 shortlistBenchPromptPath");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
