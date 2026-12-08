// discovery-host-units.test.mjs — 发现轮 web 三工具宿主单元(#607 票 A;设计稿 §2.2:
// T3 组建后 v2 测试只经 discover-round 集成面覆盖,守卫链/配额/回放无直测)。
// ①守卫链序 dup→breaker→cap(与 tools.mjs beforeToolCall 同序),被拒=零执行零登记入
//   blocked 观察面;②配额帽/同参拦截/熔断拒面;③fixture 罐装方法面(零网络律);
// ④回放重算 replayDiscoverSeeds(transcript+d3 tool_seeds,坏行跳过宁少算);
// ⑤纯聚合 aggregateChannelCalls(坏行掷错不吞)+构造器 discoverChannelReadings
//   (ok+failed=calls 不变量掷错)+breakerFileOf 单源。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = import.meta.dirname;
const CORE = path.join(HERE, "../../pipeline-core");
const DH = await import(path.join(CORE, "pipeline/discovery-host.mjs"));
const { DISCOVERY_TOOLS, DEFAULT_DISCOVERY_BUDGETS, mkDiscoveryHost, fixtureDiscoveryMethods,
  replayDiscoverSeeds, aggregateChannelCalls, discoverChannelReadings, breakerFileOf } = DH;
const { B } = await import(path.join(CORE, "tools/shared.mjs"));

// 计数假实现面(数执行次数;this.finish 走适配器收口=登记+计数+熔断回写)
let execN = 0;
const fakeMethods = () => {
  execN = 0;
  return {
    webRead() {
      return {
        name: "web_read", label: "fake", description: "fake", annotations: {},
        parameters: {}, execute: async (callId, p) => { execN += 1;
          return this.finish(callId, "web_read", { ok: true, url: p.url, content: "x" }, `读 ${p.url}`); },
      };
    },
    webSearch() {
      return {
        name: "web_search", label: "fake", description: "fake", annotations: {},
        parameters: {}, execute: async (callId, p) => { execN += 1;
          return this.finish(callId, "web_search", { ok: false, code: "quota", reason: "假面失败信封" }, "搜败"); },
      };
    },
    rssParse() {
      return {
        name: "rss_parse", label: "fake", description: "fake", annotations: {},
        parameters: {}, execute: async (callId) => { execN += 1;
          return this.finish(callId, "rss_parse", { ok: true, entries_n: 2 }, "rss ok"); },
      };
    },
  };
};

test("mkDiscoveryHost:工具闭集三员;call() 登记种子+通道计数+call_id=measure-N 上翻", async () => {
  const host = mkDiscoveryHost({ methods: fakeMethods() });
  assert.deepEqual([...DISCOVERY_TOOLS], ["web_read", "web_search", "rss_parse"]);
  assert.deepEqual(DEFAULT_DISCOVERY_BUDGETS, { web_read: B.webReadPerRound, web_search: B.webSearchPerRound, rss_parse: B.rssParsePerRound },
    "每轮帽缺省=B 常量单源(tools.mjs:31 同一事实)");
  const r = await host.call("web_read", { url: "https://a.example.com/1" });
  assert.equal(r.structuredContent.ok, true);
  assert.match(r.content[0].text, /^\[call_id=measure-1\]/, "MEASURE 直调补发 measure-N");
  assert.deepEqual(host.seeds.map((s) => ({ call_id: s.call_id, tool: s.tool })), [{ call_id: "measure-1", tool: "web_read" }]);
  assert.deepEqual(host.channelCounts.web_read, { executed: 1, ok: 1, failed: 0, blocked: 0 });
  await host.call("web_search", { query: "q" });
  assert.deepEqual(host.channelCounts.web_search, { executed: 1, ok: 0, failed: 1, blocked: 0 }, "失败信封也登记(被引时门内识别)");
  await assert.rejects(host.call("gh_search", {}), /未知工具.*发现宿主闭集/, "gh_search 留 legacy 面不在闭集");
  await assert.rejects(host.call("nope", {}), /未知工具/);
  const id2 = host.seeds[1].call_id;
  await host.call("rss_parse", {});
  assert.equal(host.seeds[2].call_id, `measure-${Number(id2.split("-")[1]) + 1}`, "measure-N 递增不撞");
});

test("守卫链序 dup→breaker→cap:同参第 limit 次拒(repeat_storm)/熔断拒(channel_open)/帽拒(budget),被拒零执行零登记", async () => {
  // dup:dupLimit=2 → 同参第 2 次即拒
  const dup = mkDiscoveryHost({ dupLimit: 2, methods: fakeMethods() });
  await dup.call("web_read", { url: "https://d.example.com/x" });
  assert.equal(execN, 1);
  const rej = await dup.call("web_read", { url: "https://d.example.com/x" });
  assert.equal(execN, 1, "被拒零执行");
  assert.equal(rej.structuredContent.code, "repeat_storm");
  assert.match(rej.structuredContent.reason, /同参数重发不会出新读数.*改参数/);
  assert.deepEqual(dup.channelCounts.web_read, { executed: 1, ok: 1, failed: 0, blocked: 1 }, "被拒不入种子只入 blocked");
  assert.equal(dup.seeds.length, 1);
  // 改参数(换 URL)不撞
  const ok2 = await dup.call("web_read", { url: "https://d.example.com/y" });
  assert.equal(ok2.structuredContent.ok, true);
  // breaker:verdict block → channel_open,优先级在 cap 之前(挡在 executed 增长前)
  const brk = { verdict: () => ({ action: "block", retryAfterS: 42 }), record: () => null };
  const bb = mkDiscoveryHost({ breaker: brk, methods: fakeMethods() });
  const br = await bb.call("web_read", { url: "https://b.example.com/" });
  assert.equal(br.structuredContent.code, "channel_open");
  assert.match(br.structuredContent.reason, /熔断开断中.*零调用/);
  // cap:web_read 帽 1 → 第 2 次拒 budget
  const cap = mkDiscoveryHost({ budgets: { web_read: 1, web_search: 0, rss_parse: 0 }, methods: fakeMethods() });
  await cap.call("web_read", { url: "https://c.example.com/1" });
  const capRej = await cap.call("web_read", { url: "https://c.example.com/2" });
  assert.equal(capRej.structuredContent.code, "budget");
  assert.match(capRej.structuredContent.reason, /预算超限:web_read 每轮上限 1 次/);
  assert.deepEqual(cap.channelCounts.web_read, { executed: 1, ok: 1, failed: 0, blocked: 1 });
});

test("breaker 写侧:适配器 finish 回写 record(ok/code 仅布尔态);verdict probe/allow 放行", async () => {
  const recorded = [];
  const brk = { verdict: () => ({ action: "allow" }), record: (name, res) => recorded.push([name, res]) };
  const host = mkDiscoveryHost({ breaker: brk, methods: fakeMethods() });
  await host.call("web_read", { url: "https://w.example.com/" });
  assert.deepEqual(recorded, [["web_read", { ok: true, code: undefined }]]);
  await host.call("web_search", { query: "q" });
  assert.deepEqual(recorded[1], ["web_search", { ok: false, code: "quota" }]);
  // 只读假 breaker(verdict-only)不炸:record 缺省可选
  const host2 = mkDiscoveryHost({ breaker: { verdict: () => ({ action: "probe" }), record: () => null }, methods: fakeMethods() });
  const r = await host2.call("web_read", { url: "https://p.example.com/" });
  assert.equal(r.structuredContent.ok, true, "probe/allow 面放行");
});

// ③ fixture 罐装方法面(零网络律)
test("fixtureDiscoveryMethods:罐装读数/未罐装 io_error/罐 ok:false 罐装失败面;search/rss 恒未罐装", async () => {
  const host = mkDiscoveryHost({ methods: fixtureDiscoveryMethods({
    web_reads: [
      { url: "https://live.example.com/a", ok: true, title: "A 页", content: "正文" },
      { url: "https://dead.example.com/b", ok: false, code: "channel_auth", reason: "需登录" },
    ] }) });
  const a = await host.call("web_read", { url: "https://live.example.com/a" });
  assert.deepEqual(a.structuredContent, { ok: true, url: "https://live.example.com/a", title: "A 页", content: "正文", chars_n: 2, truncated: false, trace: { channel: "faux", status: 200 } });
  const dead = await host.call("web_read", { url: "https://dead.example.com/b" });
  assert.equal(dead.structuredContent.ok, false);
  assert.equal(dead.structuredContent.code, "channel_auth");
  const miss = await host.call("web_read", { url: "https://untracked.example.com/c" });
  assert.equal(miss.structuredContent.code, "io_error");
  assert.match(miss.structuredContent.reason, /未罐装该 URL/);
  for (const [tool, args] of [["web_search", { query: "q" }], ["rss_parse", { url: "https://r.example.com/rss" }]]) {
    const r = await host.call(tool, args);
    assert.equal(r.structuredContent.code, "io_error", `${tool} faux 恒未罐装(零网络律)`);
  }
});

// ④ 回放重算
test("replayDiscoverSeeds:transcript registry_seed+d3 tool_seeds 合流;闭集外工具/坏行/缺文件宁少算", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-dhost-replay-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const ctx = { dir };
  assert.deepEqual(replayDiscoverSeeds(ctx), [], "两工件缺席=零行(faux 轮常态)");
  fs.writeFileSync(path.join(dir, "d2-shortlist-transcript.jsonl"), [
    JSON.stringify({ type: "registry_seed", tool: "web_read", sc: { ok: true } }),
    JSON.stringify({ type: "registry_seed", tool: "probe_head", sc: { ok: true } }), // 闭集外(健康轮工具)过滤
    "not-json", // 坏行跳过
    JSON.stringify({ type: "registry_seed", tool: "rss_parse", sc: { ok: false, code: "io_error" } }),
    JSON.stringify({ type: "model_call", tool: "web_read", sc: { ok: true } }), // 非 registry_seed 行
  ].join("\n") + "\n");
  fs.writeFileSync(path.join(dir, "d3-measure.json"), JSON.stringify({
    tool_seeds: [{ tool: "web_read", sc: { ok: true } }, { tool: "fetch_url", sc: { ok: true } }],
  }));
  assert.deepEqual(replayDiscoverSeeds(ctx), [
    { tool: "web_read", ok: true }, { tool: "rss_parse", ok: false },
    { tool: "web_read", ok: true },
  ], "transcript 行 + d3 tool_seeds(闭集外 fetch_url 过滤)");
});

// #722:真面(v1 单 ctx 律,faux.mjs runRealStep SHORTLIST ensureDiscoverHost)SHORTLIST 与
// MEASURE 共用轮级宿主单例,d3 tool_seeds=宿主快照混入 SHORTLIST 种子,同 call_id 在 d2 转录
// 与 tool_seeds 各一行——回放不去重=重复登记,通道计数翻倍(变异:去掉 replayDiscoverSeeds
// 的 call_id 去重,本条红)。无 call_id 行不受去重影响的证据在上方既有用例(三行无 call_id
// 全留,含两条相同 web_read ok:true——若把 undefined 当键去重该例会少一行而红)。
test("replayDiscoverSeeds:SHORTLIST 种子 + MEASURE 回放不重复登记(call_id 首见胜出;#722)", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-dhost-replay-dup-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const ctx = { dir };
  const seed = { type: "registry_seed", call_id: "c-1a2b3c4d5e6f", tool: "web_search", sc: { ok: true, query: "q" } };
  fs.writeFileSync(path.join(dir, "d2-shortlist-transcript.jsonl"), JSON.stringify(seed) + "\n");
  fs.writeFileSync(path.join(dir, "d3-measure.json"), JSON.stringify({ tool_seeds: [
    { call_id: "c-1a2b3c4d5e6f", tool: "web_search", sc: { ok: false, code: "budget" } }, // 宿主快照混入的同一 SHORTLIST 种子;{tool,ok} 故意与 d2 行不同,首见胜出才可观测(#722 评审建议改 4)
    { call_id: "measure-1", tool: "web_read", sc: { ok: true } },
  ] }));
  assert.deepEqual(replayDiscoverSeeds(ctx), [
    { tool: "web_search", ok: true }, { tool: "web_read", ok: true },
  ], "同 call_id 只登记一次,d2 转录行首见胜出(tool_seeds 同 id ok:false 行被跳过);无 call_id 行不受去重影响的证据在上方无 call_id 夹具用例");
});

// ⑤ 纯聚合 + 构造器
test("aggregateChannelCalls:扁平行与 sc 行两形皆聚;坏行(缺 tool/ok 非布尔)掷错不吞", () => {
  const agg = aggregateChannelCalls([
    { tool: "web_read", ok: true }, { tool: "web_read", ok: false },
    { tool: "rss_parse", sc: { ok: true } },
  ]);
  assert.deepEqual(agg, { web_read: { calls: 2, ok: 1, failed: 1 }, rss_parse: { calls: 1, ok: 1, failed: 0 } });
  assert.throws(() => aggregateChannelCalls([{ ok: true }]), /计数行缺 tool/);
  assert.throws(() => aggregateChannelCalls([{ tool: "web_read", ok: "yes" }]), /ok 非布尔/);
  assert.throws(() => aggregateChannelCalls([{ tool: "web_read", sc: { ok: 1 } }]), /ok 非布尔/);
});

test("discoverChannelReadings:host 面与聚合面两词一义;不变量 ok+failed=calls 掷错;产出冻结", () => {
  const hostShape = discoverChannelReadings({ web_read: { executed: 2, ok: 1, failed: 1, blocked: 3 } });
  assert.deepEqual(hostShape.channels.web_read, { calls: 2, ok: 1, failed: 1, blocked: 3 });
  assert.equal(hostShape.calls_total, 2);
  assert.equal(hostShape.blocked_total, 3);
  const aggShape = discoverChannelReadings({ web_search: { calls: 4, ok: 3, failed: 1 } });
  assert.deepEqual(aggShape.channels.web_search, { calls: 4, ok: 3, failed: 1, blocked: 0 });
  assert.ok(Object.isFrozen(hostShape) && Object.isFrozen(hostShape.channels), "产出冻结(CLOSE 只读面)");
  assert.throws(() => discoverChannelReadings({ web_read: { calls: 2, ok: 1, failed: 2 } }), /不变量破/);
  assert.throws(() => discoverChannelReadings({ web_read: { calls: -1, ok: 0, failed: -1 } }), /非非负整数/);
});

test("breakerFileOf:opsRoot 优先,缺省 dirname(dir) 兜底(CLOSE 与宿主同文件单源)", () => {
  assert.equal(breakerFileOf({ opsRoot: "/ops/root", dir: "/ops/root/rounds/r" }), path.join("/ops/root", "breaker.json"));
  assert.equal(breakerFileOf({ dir: "/ops/root/rounds/r" }), path.join("/ops/root/rounds", "breaker.json"));
});

// ── 通道错误分类/各源返回体归一(tools/discovery.mjs + tools/envelope.mjs;sp/t4 迁移;
//    v2 discover-round.test 只轮级,不逐通道钉)──────────────────────────────
const DISC = await import(path.join(CORE, "tools/discovery.mjs"));
const ENV = await import(path.join(CORE, "tools/envelope.mjs"));

test("classifyChannelError:ENOENT/127→channel_missing;quota(402/balance/limit)先判;channel_auth(401/403/未登录);超时→transient;gh/rg 兕底两码", () => {
  const mk = (o) => Object.assign(new Error(o.m ?? "x"), o);
  assert.equal(ENV.classifyChannelError({ code: "ENOENT" }, "gh").code, "channel_missing");
  assert.equal(ENV.classifyChannelError(mk({ code: 127, message: "cmd not found" }), "rg").code, "channel_missing");
  assert.equal(ENV.classifyChannelError(mk({ code: 1, stderr: "API rate limit exceeded" }), "gh").code, "quota", "次级限流先判 quota");
  assert.equal(ENV.classifyChannelError(mk({ code: 1, stderr: "insufficient balance" }), "rg").code, "quota");
  assert.equal(ENV.classifyChannelError(mk({ code: 1, stderr: "gh: To get started with GitHub CLI, run: gh auth login" }), "gh").code, "channel_auth");
  assert.equal(ENV.classifyChannelError(mk({ code: 1, stderr: "**GH_TOKEN** is not set" }), "gh").code, "channel_auth");
  assert.equal(ENV.classifyChannelError(mk({ code: 1, stderr: "HTTP 403" }), "rg").code, "channel_auth");
  const to = mk({ killed: true, signal: "SIGTERM", message: "spawn timeout" });
  const cls = ENV.classifyChannelError(to, "gh");
  assert.equal(cls.code, "transient");
  assert.equal(cls.rc, 124, "超时 rc=124(语义码,非 e.code)");
  assert.equal(ENV.classifyChannelError(mk({ code: 1, stderr: "something else" }), "gh").code, "gh_error");
  assert.equal(ENV.classifyChannelError(mk({ code: 1, stderr: "something else" }), "rg").code, "rg_infra");
  // rc 值面:ENOENT→127;数字 code 原样
  assert.equal(ENV.classifyChannelError({ code: "ENOENT" }, "gh").rc, 127);
  assert.equal(ENV.classifyChannelError(mk({ code: 8, stderr: "x" }), "gh").rc, 8);
  // 信封带下一步合法动作 hint(勿轮内重试/勿补数)
  assert.match(ENV.classifyChannelError(mk({ code: 1, stderr: "HTTP 401" }), "gh").reason, /下一步/);
});

test("classifyWebStatus:429/402/余额文案→quota 先判;401/403→channel_auth;其余 http_error(rc=状态码)", () => {
  assert.equal(ENV.classifyWebStatus(429, "", "web_read").code, "quota");
  assert.equal(ENV.classifyWebStatus(402, "", "web_read").code, "quota");
  assert.equal(ENV.classifyWebStatus(200, "insufficient balance for plan", "web_read").code, "quota", "余额文案形态(200 状态体)亦归 quota");
  assert.equal(ENV.classifyWebStatus(401, "", "rss_parse").code, "channel_auth");
  assert.equal(ENV.classifyWebStatus(403, "", "web_read").code, "channel_auth");
  const he = ENV.classifyWebStatus(500, "boom", "web_read");
  assert.equal(he.code, "http_error");
  assert.equal(he.rc, 500);
  assert.match(he.reason, /HTTP 500.*boom/, "状态面 reason 带体摘要");
});

test("classifyWebStatus:403 + 体含 rate limit → quota(api.github.com 次级限流,与 gh 面同判例);无该文案的 403 仍 channel_auth(复审 S-b)", () => {
  const rl = ENV.classifyWebStatus(403, '{"message":"API rate limit exceeded for 1.2.3.4. (But here\'s the good news: Authenticated requests get a higher rate limit.)"}', "api.github.com");
  assert.equal(rl.code, "quota");
  assert.equal(ENV.classifyWebStatus(403, '{"message":"Forbidden"}', "api.github.com").code, "channel_auth");
});

test("classifyMcpSearchError:ENOENT/坏配置→channel_missing;超时词→transient;kinds quota/credential/network/config 词汇入判定;兕底 io_error", () => {
  assert.equal(ENV.classifyMcpSearchError({ code: "ENOENT" }).code, "channel_missing");
  assert.equal(ENV.classifyMcpSearchError("Failed to parse web-search.json").code, "channel_missing", "配置形坏=部署面");
  assert.equal(ENV.classifyMcpSearchError({ killed: true }).code, "transient");
  assert.equal(ENV.classifyMcpSearchError("request aborted due to timeout").code, "transient");
  assert.equal(ENV.classifyMcpSearchError("SearchProviderError: failed (quota)").code, "quota");
  assert.equal(ENV.classifyMcpSearchError("HTTP 402 from upstream").code, "quota");
  assert.equal(ENV.classifyMcpSearchError("failed (credential): not logged in").code, "channel_auth");
  assert.equal(ENV.classifyMcpSearchError("failed (network): ECONNRESET").code, "transient");
  const io = ENV.classifyMcpSearchError("weird protocol drift");
  assert.equal(io.code, "io_error");
  assert.match(io.reason, /勿替失败补数/);
});

test("normalizeJinaRead:元数据前缀族剥离(Title/URL Source/Published Time/Markdown Content);无前缀=整文正文宁少算;maxChars 截断", () => {
  const withMeta = ["Title: 页题", "URL Source: https://x/", "Published Time: 2026-06-01", "Markdown Content:", "", "正文首行", "正文次行"].join("\n");
  const r = DISC.normalizeJinaRead(withMeta);
  assert.equal(r.title, "页题");
  assert.equal(r.content, "正文首行\n正文次行");
  assert.equal(r.truncated, false);
  const noMeta = "上游形变整文";
  const r2 = DISC.normalizeJinaRead(noMeta);
  assert.equal(r2.title, null, "无前缀=title null");
  assert.equal(r2.content, noMeta);
  const trunc = DISC.normalizeJinaRead("Title: t\n\n" + "x".repeat(50), { maxChars: 10 });
  assert.equal(trunc.chars_n, 10);
  assert.equal(trunc.truncated, true);
  assert.equal(DISC.normalizeJinaRead("").content, "");
});

test("normalizeJinaRead:Final URL 行剥离(2026-12-08 真网实拍 ipverse.net,页面跳转时 Jina 在 URL Source 后多一行;不剥则它和 Markdown Content: 标记都漏进正文;复审 S-g)", () => {
  const raw = ["Title: ipverse", "", "URL Source: https://ipverse.net/", "", "Final URL: https://github.com/ipverse/", "", "Markdown Content:", "![Image 1: @ipverse](https://avatars.githubusercontent.com/u/93426228?s=200&v=4)", "", "*   [Overview](https://github.com/ipverse)"].join("\n");
  const r = DISC.normalizeJinaRead(raw);
  assert.equal(r.title, "ipverse");
  assert.ok(r.content.startsWith("![Image 1: @ipverse]"), r.content.slice(0, 80));
  assert.ok(!r.content.includes("Final URL:") && !r.content.includes("Markdown Content:"), "两行标记都不进正文");
});

test("parseSerp:顶层数组与 {data:[…]} 两形;坏行跳过宁少算;num 本地截断+truncated;非 JSON/非数组 io_error", () => {
  const row = (u, t) => ({ url: u, title: t, snippet: "s" });
  assert.deepEqual(DISC.parseSerp(JSON.stringify([row("https://a/1", "A"), null, { title: "no url" }, row("https://b/2", "B")]), { num: 5 }),
    { results: [row("https://a/1", "A"), row("https://b/2", "B")], n: 2, truncated: false });
  assert.equal(DISC.parseSerp(JSON.stringify({ data: [row("https://a/1", "A")] })).n, 1, "{data:[…]} 形");
  const t3 = DISC.parseSerp(JSON.stringify([1, 2, 3, 4, 5, 6].map((i) => row(`https://x/${i}`, `t${i}`))), { num: 5 });
  assert.equal(t3.n, 5);
  assert.equal(t3.truncated, true, "服务端多回本地截断");
  assert.throws(() => DISC.parseSerp("not json"), (e) => e.code === "io_error");
  assert.throws(() => DISC.parseSerp("{}"), /非数组\/data 数组/);
});

test("parseRss:RSS2.0 item 与 Atom entry 双面/CDATA 剥壳/最新发布与新鲜门/零条目 io_error/无可解析时间双 null/时钟偏移铳 0", () => {
  const now = Date.parse("2026-06-15T00:00:00Z");
  const rss = `<rss><channel>
    <item><title><![CDATA[条 一]]></title><link>https://a/1</link><pubDate>Mon, 01 Jun 2026 00:00:00 GMT</pubDate></item>
    <item><title>条 二</title><link>https://a/2</link><pubDate>Mon, 08 Jun 2026 00:00:00 GMT</pubDate></item>
  </channel></rss>`;
  const r = DISC.parseRss(rss, { freshDays: 30, now });
  assert.equal(r.items_n, 2);
  assert.equal(r.latest_pubdate, "Mon, 08 Jun 2026 00:00:00 GMT");
  assert.equal(r.fresh, true, "7 天 ≤30");
  assert.deepEqual(r.sample, ["条 一", "条 二"]);
  const atom = `<feed><entry><title>e1</title><link href="https://e/1"/><updated>2026-05-16T00:00:00Z</updated></entry></feed>`;
  const ra = DISC.parseRss(atom, { freshDays: 30, now });
  assert.equal(ra.fresh, true, "2026-05-16→06-15 恰 30 天 ≤30(边界内=鲜)");
  const edge = DISC.parseRss(atom.replace("2026-05-16", "2026-05-15"), { freshDays: 30, now });
  assert.equal(edge.fresh, false, "恰 31 天 >30(界外=陈)");
  assert.throws(() => DISC.parseRss("<html>非 feed</html>"), (e) => e.code === "io_error" && /非 RSS2\.0\/Atom/.test(e.message));
  const noTime = DISC.parseRss("<rss><item><title>无时间条</title><link>https://a/</link></item></rss>", { now });
  assert.equal(noTime.latest_pubdate, null);
  assert.equal(noTime.fresh, null, "缺读数≠过期(双 null,fetch_url NO-LM 同型)");
  const future = DISC.parseRss(rss.replace("08 Jun 2026", "01 Jan 2037"), { freshDays: 30, now });
  assert.equal(future.fresh, true, "未来时间 age 铳 0");
});

test("parseMcpSearchText:Provider 头+Sources 块+Source 尾行 snippet 回填;Error 行内嵌;三无=wire 漂移 io_error 掷", () => {
  const wire = [
    "**Provider:** duckduckgo",
    "搜索结果摘要段落:第一源说明文字 Source: 第一源标题 (https://one.example.com/a)",
    "",
    "**Sources:**",
    "1. 第一源标题",
    "   https://one.example.com/a",
    "2. 第二源标题",
    "   https://two.example.com/b",
    "",
    "---",
  ].join("\n");
  const p = DISC.parseMcpSearchText(wire);
  assert.equal(p.provider, "duckduckgo");
  assert.deepEqual(p.results.map((r) => [r.url, r.title]), [["https://one.example.com/a", "第一源标题"], ["https://two.example.com/b", "第二源标题"]]);
  assert.match(p.results[0].snippet, /第一源说明文字/, "Source 尾行前文=该源摘要回填");
  assert.equal(p.results[1].snippet, "", "无尾行=snippet 空(宁少算)");
  assert.equal(p.error, null);
  const errWire = "**Provider:** duckduckgo\nError: upstream quota exhausted\n**Sources:**\n---";
  const pe = DISC.parseMcpSearchText(errWire);
  assert.equal(pe.error, "Error: upstream quota exhausted", "Error: 块原样(2026-12-08 起含前缀,续行随块)");
  assert.equal(pe.results.length, 0);
  // 三无(非空文本)=wire 变形哨 → io_error(宁报通道异常不报假零)
  assert.throws(() => DISC.parseMcpSearchText("升级后的未知语法面"), (e) => e.code === "io_error" && /语法漂移/.test(e.message));
  assert.deepEqual(DISC.parseMcpSearchText("").results, [], "空文本不掷(零面零零假)");
});

test("parseMcpSearchText:exa 真网 wire(pi-web-access 0.44.0 实拍,2026-12-08 服务器出口)→ provider=exa 5 条 ≥3 snippet 非空 error=null", () => {
  // wire 从 dev/discover-search-diag/samples/sample-wire-exa-ok.txt 抄入(样本本身不入库);
  // 段落/Source 尾行/Sources 块/responseId 尾行均保真,仅省抄中间两段正文。
  const wire = [
    "**Provider:** exa",
    "",
    "Automated daily releases of free IP geolocation databases (MaxMind GeoLite2 & DB-IP Lite) in MMDB format ... ## README # MMDB Latest Update MMDB Databases MaxMind Latest DB-IP Latest Automated GitHub releases of free IP geolocation databases (MMDB format) for personal use.",
    "Source: jcjc-dev/mmdb-latest (https://github.com/jcjc-dev/mmdb-latest)",
    "",
    "The IPinfo Lite database is our ultimate free IP database combining both country and ASN information in a single database, updated daily to ensure the highest accuracy possible.",
    "Source: sample-database/IPinfo Lite at main · ipinfo/sample-database · GitHub (https://github.com/ipinfo/sample-database/tree/main/IPinfo%20Lite)",
    "",
    "A lightweight IPinfo CSV database, updated daily at 12:00 UTC.",
    "Source: Alice39s/ipinfo-csv-lite (https://github.com/Alice39s/ipinfo-csv-lite)",
    "",
    "Free IP geolocation and ASN databases (MaxMind DB, GeoLite2-compatible), rebuilt daily from public data by geoip-builder.",
    "Source: opengeoip/databases (https://github.com/opengeoip/databases)",
    "",
    "NetworkCats/Merged-IP-Data A free MMDB IP database, updated daily, with geolocation, ASN, and VPN/proxy detection merged from multiple sources.",
    "Source: NetworkCats/Merged-IP-Data (https://github.com/NetworkCats/Merged-IP-Data/)",
    "",
    "---",
    "",
    "**Sources:**",
    "1. jcjc-dev/mmdb-latest",
    "   https://github.com/jcjc-dev/mmdb-latest",
    "",
    "2. sample-database/IPinfo Lite at main · ipinfo/sample-database · GitHub",
    "   https://github.com/ipinfo/sample-database/tree/main/IPinfo%20Lite",
    "",
    "3. Alice39s/ipinfo-csv-lite",
    "   https://github.com/Alice39s/ipinfo-csv-lite",
    "",
    "4. opengeoip/databases",
    "   https://github.com/opengeoip/databases",
    "",
    "5. NetworkCats/Merged-IP-Data",
    "   https://github.com/NetworkCats/Merged-IP-Data/",
    "---",
    'Full search results are stored as responseId "mxe9hp7et7uk6v". Use get_search_content({ responseId: "mxe9hp7et7uk6v", queryIndex: 0, offset: 0, limit: 30000 }) to retrieve the first bounded page.',
  ].join("\n");
  const p = DISC.parseMcpSearchText(wire);
  assert.equal(p.provider, "exa");
  assert.equal(p.results.length, 5);
  assert.ok(p.results.filter((r) => r.snippet).length >= 3, "至少 3 条 snippet 非空(Source 尾行回填)");
  assert.equal(p.error, null);
});

test("parseMcpSearchText:链耗尽真网 wire → error 含逐 provider 两行原因;classifyMcpSearchError=quota 且 reason 双 provider 原因都进 detail 上限", () => {
  // wire 从 dev/discover-search-diag/samples/sample-wire-routing-exhausted.txt 抄入
  // (2026-12-08 服务器出口实拍:duckduckgo bot check + jina 未配 key);旧版只取
  // Error: 首行,「是谁为什么失败」两行被丢进不了台账——本钉锁住整块。
  const wire = [
    "**Provider:** unknown",
    "",
    "Error: Configured search routing exhausted:",
    "  - duckduckgo [quota]: DuckDuckGo blocked the request with a bot check (HTTP 202, rate limited); use another search provider",
    "  - jina: unavailable",
    "---",
    'Full search results are stored as responseId "mxe9hqly7hntpl". Use get_search_content({ responseId: "mxe9hqly7hntpl", queryIndex: 0, offset: 0, limit: 30000 }) to retrieve the first bounded page.',
  ].join("\n");
  const p = DISC.parseMcpSearchText(wire);
  assert.ok(p.error.includes("duckduckgo [quota]"), "error 含 duckduckgo 原因行");
  assert.ok(p.error.includes("jina: unavailable"), "error 含 jina 原因行");
  const cls = ENV.classifyMcpSearchError(p.error);
  assert.equal(cls.code, "quota", "[quota] 词抓取归 quota");
  assert.ok(cls.reason.includes("duckduckgo [quota]") && cls.reason.includes("jina: unavailable"), "detail 上限内双 provider 原因都进 reason");
});

// P2-2 终审修批(2026-12-08):detail 上限 300→600 的钉子——exa 免费档 429 文案单行
// 可达约 330 字(pi-web-access 0.44.0 dist/index.js:11804-11808),三段链压平后 exa 行
// 就把 300 吃满,duckduckgo/jina 两行被截丢;上限 600 才保证三段全进。变异:上限改回
// 300 本条红。
test("classifyMcpSearchError:三段链耗尽(exa 429 长文案 + duckduckgo + jina)→ 后两个 provider 原因都在 reason 内(上限 600)", () => {
  const exaCopy = "HTTP 429 from mcp.exa.ai: rate limit exceeded for free tier; please retry after the window resets, reduce request frequency, or upgrade your plan at https://dashboard.exa.ai/billing to increase your monthly quota and unlock higher throughput for web_search_exa queries.";
  const wire = [
    "**Provider:** unknown",
    "",
    "Error: Configured search routing exhausted:",
    `  - exa [quota]: ${exaCopy}`,
    "  - duckduckgo [quota]: DuckDuckGo blocked the request with a bot check (HTTP 202, rate limited); use another search provider",
    "  - jina: unavailable",
  ].join("\n");
  const flat = wire.replace(/\s+/g, " ");
  assert.ok(flat.indexOf("duckduckgo [quota]") > 300, "夹具前置:duckduckgo 行在压平后 300 字之外(旧上限必截)");
  const cls = ENV.classifyMcpSearchError(wire);
  assert.equal(cls.code, "quota");
  assert.ok(cls.reason.includes("exa [quota]"), "exa 原因在 reason");
  assert.ok(cls.reason.includes("duckduckgo [quota]"), "duckduckgo 原因未被 300 截丢(P2-2 钉子)");
  assert.ok(cls.reason.includes("jina: unavailable"), "jina 原因未被 300 截丢(P2-2 钉子)");
});
