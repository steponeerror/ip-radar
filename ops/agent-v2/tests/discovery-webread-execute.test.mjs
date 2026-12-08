// discovery-webread-execute.test.mjs — web_read().execute 真实胶水离线单测(P2-5 终审
// 修批 2026-12-08):此前全部测试注假 methods,execute 本体零覆盖,P1-1(trace 通道写死
// r.jina.ai)/P1-2(token 未校验字符集)正是漏在这里。注假 fetchImpl/guard/env 走真实
// 胶水(webRead({fetchImpl, guard, env}) 依赖缝,生产 discovery-host 不传参行为零变化);
// finish 经 Object.assign 适配器收口(discoveryMethods.execute 是箭头函数,this 已绑,
// 须把 finish 挂进同一对象再 .call 传导——与 discovery-host.mjs 注入协议同形)。零网络律。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = import.meta.dirname;
const CORE = path.join(HERE, "../../pipeline-core");
const { discoveryMethods, githubTokenOf, githubDirectHeaders, looksLikeText } = await import(path.join(CORE, "tools/discovery.mjs"));
const { mkDiscoveryHost } = await import(path.join(CORE, "pipeline/discovery-host.mjs"));
const { mkBreaker } = await import(path.join(CORE, "tools/breaker.mjs"));

// execute 胶水驾驶面:this.finish 收口登记(与 discovery-host 适配器 finish 同形)
const mkDriver = ({ fetchImpl, guard = async () => {}, env = {} } = {}) => {
  const finishes = [];
  const calls = [];
  const impl = (...a) => { calls.push({ url: a[0], opts: a[1] }); return fetchImpl(...a); };
  const host = Object.assign({}, discoveryMethods, {
    finish(callId, name, structured, contentText) {
      finishes.push({ structured, contentText });
      return { content: [{ type: "text", text: `[call_id=${callId}] ${contentText}` }], structuredContent: structured };
    },
  });
  const tool = host.webRead({ fetchImpl: impl, guard, env }); // webRead 须作 host 方法调:execute 箭头捕获此处的 this(host.finish)
  return { calls, finishes, run: async (p) => (await tool.execute.call(host, "t-glue", p)).structuredContent };
};
const fetchOk = (status, body, headers = { "content-type": "text/plain" }) => async () =>
  ({ finalUrl: "x", status, headers, body: Buffer.from(body, "utf8"), bytes: Buffer.byteLength(body) });

// ── 纯函数核(P1-2 / P2-4)───────────────────────────────────────────────
test("githubTokenOf:合法 PAT 字符集可用;含换行/空格/符号弃用但 present;缺席 present:false", () => {
  assert.deepEqual(githubTokenOf({ GH_TOKEN: "ghp_abc123" }), { present: true, usable: true, token: "ghp_abc123" });
  assert.equal(githubTokenOf({ GITHUB_TOKEN: "  github_pat_x9  " }).token, "github_pat_x9", "trim 后合法");
  const nl = githubTokenOf({ GH_TOKEN: "abc\ndef" });
  assert.deepEqual(nl, { present: true, usable: false, token: "" }, "换行弃用(P1-2:防 undici 回显整段值)");
  assert.equal(githubTokenOf({ GH_TOKEN: "a b" }).usable, false);
  assert.equal(githubTokenOf({ GH_TOKEN: "a-b!" }).usable, false);
  assert.deepEqual(githubTokenOf({}), { present: false, usable: false, token: "" });
  assert.equal(githubTokenOf({ GH_TOKEN: "   " }).present, false, "全空白=缺席");
});

test("githubDirectHeaders:readme/dir 形带 authorization;file 形恒不带;形状弃用 token 不带", () => {
  const readme = { kind: "readme", accept: "application/vnd.github.raw+json" };
  const file = { kind: "file", accept: "text/plain" };
  assert.deepEqual(githubDirectHeaders(readme, { GH_TOKEN: "tok_1" }), { accept: readme.accept, authorization: "Bearer tok_1" });
  assert.deepEqual(githubDirectHeaders(file, { GH_TOKEN: "tok_1" }), { accept: file.accept }, "raw.githubusercontent.com 永不带 token");
  assert.deepEqual(githubDirectHeaders(readme, { GH_TOKEN: "a\nb" }), { accept: readme.accept }, "形状弃用不带(值永不回显)");
  assert.deepEqual(githubDirectHeaders(readme, {}), { accept: readme.accept }, "无 token 不带");
});

test("looksLikeText:ct 在手 ct 决定(文本族过/二进制族拒);无 ct 体面决定(\\uFFFD+控制字符占比 ≥5% 拒;空串过)", () => {
  assert.equal(looksLikeText("text/plain; charset=utf-8", ""), true);
  assert.equal(looksLikeText("application/json", "{}"), true);
  assert.equal(looksLikeText("text/markdown", "# x"), true);
  assert.equal(looksLikeText("application/gzip", ""), false, "二进制 ct 拒(P2-4:x.csv.gz/图片)");
  assert.equal(looksLikeText("image/png", ""), false);
  assert.equal(looksLikeText("application/octet-stream", "纯文本"), false, "ct 不匹配即拒(ct 在手不看体)");
  assert.equal(looksLikeText("", "正常文本\n两行"), true, "无 ct 纯文本过");
  assert.equal(looksLikeText("", ""), true, "空串当文本(空文件不算二进制)");
  const gzipish = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]).toString("latin1");
  assert.equal(looksLikeText("", gzipish), false, "无 ct 二进制体拒(占比远超 5%)");
  assert.equal(looksLikeText("", "一段足够长的正常正文.".repeat(30) + "\ufffd还有更多正常文字跟在后面.".repeat(10)), true, "偶发坏字节 <5% 不触线");
});

// ── execute 真实胶水(P2-5 五条 + 假成功哨/二进制两条)───────────────────
test("胶水①:合法 token 读仓库根 → 请求头带 authorization,fetchUrl 在 api.github.com", async () => {
  const d = mkDriver({ env: { GH_TOKEN: "ghp_tok" }, fetchImpl: fetchOk(200, "# README") });
  const sc = await d.run({ url: "https://github.com/o/r" });
  assert.equal(d.calls.length, 1);
  assert.ok(d.calls[0].url.startsWith("https://api.github.com/repos/o/r/readme"), d.calls[0].url);
  assert.equal(d.calls[0].opts.headers.authorization, "Bearer ghp_tok");
  assert.equal(d.calls[0].opts.headers.accept, "application/vnd.github.raw+json");
  assert.equal(sc.ok, true);
  assert.deepEqual(sc.trace, { channel: "api.github.com", status: 200 });
});

test("胶水②:合法 token 读 blob → fetchUrl 在 raw.githubusercontent.com,请求头无 authorization", async () => {
  const d = mkDriver({ env: { GH_TOKEN: "ghp_tok" }, fetchImpl: fetchOk(200, "body") });
  const sc = await d.run({ url: "https://github.com/o/r/blob/main/x.txt" });
  assert.ok(d.calls[0].url.startsWith("https://raw.githubusercontent.com/o/r/main/x.txt"), d.calls[0].url);
  assert.equal(d.calls[0].opts.headers.authorization, undefined, "file 形不带 token");
  assert.equal(sc.ok, true);
  assert.deepEqual(sc.trace, { channel: "raw.githubusercontent.com", status: 200 });
});

test("胶水③:token 含换行 → 两域名都不带 authorization,转录文本行带 gh_token=形状不合法未带(不带值)", async () => {
  for (const url of ["https://github.com/o/r", "https://github.com/o/r/blob/main/x.txt"]) {
    const d = mkDriver({ env: { GH_TOKEN: "abc\ndef" }, fetchImpl: fetchOk(200, "body") });
    const sc = await d.run({ url });
    assert.equal(d.calls[0].opts.headers.authorization, undefined, `${url} 不带 token`);
    assert.equal(sc.ok, true);
    assert.ok(d.finishes[0].contentText.includes(";gh_token=形状不合法未带"), "转录行带形状弃用注记");
    assert.ok(!d.finishes[0].contentText.includes("abc"), "值不落转录");
    assert.ok(!JSON.stringify(sc).includes("gh_token"), "structuredContent 不动");
  }
});

test("胶水④:api.github.com 回 404 → 失败信封 http_error,trace {channel:api.github.com,status:404}", async () => {
  const d = mkDriver({ fetchImpl: fetchOk(404, JSON.stringify({ message: "Not Found" }), { "content-type": "application/json" }) });
  const sc = await d.run({ url: "https://github.com/o/r" });
  assert.equal(sc.ok, false);
  assert.equal(sc.code, "http_error");
  assert.deepEqual(sc.trace, { channel: "api.github.com", status: 404 });
});

test("胶水⑤:直读分支网络错 → 失败信封,trace 通道记真实域名 status 0(P1-1:不再挂 r.jina.ai 名下)", async () => {
  const netErr = () => { throw Object.assign(new Error("网络失败:ECONNRESET"), { code: "network" }); };
  const d1 = mkDriver({ fetchImpl: netErr });
  const sc1 = await d1.run({ url: "https://github.com/o/r" });
  assert.equal(sc1.ok, false);
  assert.equal(sc1.code, "network");
  assert.deepEqual(sc1.trace, { channel: "api.github.com", status: 0 });
  const d2 = mkDriver({ fetchImpl: netErr });
  const sc2 = await d2.run({ url: "https://github.com/o/r/blob/main/x.txt" });
  assert.deepEqual(sc2.trace, { channel: "raw.githubusercontent.com", status: 0 });
});

test("胶水⑥:P1-1 renderGitHubDir 形坏掷 io_error → catch 兑信封且 trace 记 HTTP 200/status 200", async () => {
  const d = mkDriver({ fetchImpl: fetchOk(200, "not-json", { "content-type": "application/json" }) });
  const sc = await d.run({ url: "https://github.com/o/r/tree/main" });
  assert.equal(sc.ok, false);
  assert.equal(sc.code, "io_error");
  assert.deepEqual(sc.trace, { channel: "api.github.com", status: 200 }, "形坏时 HTTP 是 200,trace 不再记 0");
});

test("胶水⑦:Jina 假成功哨 → http_error + trace.status=目标站码(P2-1:不再 classifyWebStatus 归 channel_auth)", async () => {
  const body = [
    "Title: 403 Forbidden",
    "",
    "URL Source: https://cinsarmy.com/list",
    "",
    "Warning: Target URL returned error 403: Forbidden",
    "",
    "Markdown Content:",
    "nginx",
  ].join("\n");
  const d = mkDriver({ fetchImpl: fetchOk(200, body, { "content-type": "text/plain" }) });
  const sc = await d.run({ url: "https://cinsarmy.com/list" });
  assert.equal(sc.ok, false);
  assert.equal(sc.code, "http_error", "目标站码一律 http_error(不计熔断计数)");
  assert.equal(sc.trace.channel, "r.jina.ai");
  assert.equal(sc.trace.status, 403, "trace.status 记目标站码");
  assert.match(sc.reason, /目标站 HTTP 403\(经 r\.jina\.ai 中继\)/);
});

test("胶水⑧:二进制 content-type 直读 → io_error 非文本内容(P2-4:不再 toString(utf8) 记 ok)", async () => {
  const d = mkDriver({ fetchImpl: fetchOk(200, "\x1f\x8b\x08binary", { "content-type": "application/gzip" }) });
  const sc = await d.run({ url: "https://github.com/o/r/blob/main/x.csv.gz" });
  assert.equal(sc.ok, false);
  assert.equal(sc.code, "io_error");
  assert.match(sc.reason, /非文本内容\(application\/gzip\)/);
  assert.deepEqual(sc.trace, { channel: "raw.githubusercontent.com", status: 200 });
});

// ── P2-1 host 层钉子:目标站连拒 3 次不开断 ────────────────────────────────
test("host 层:连续 3 次目标站 403(经 Jina 中继)后断路器仍闭,下一读不被 channel_open 拒", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-webread-breaker-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const body403 = "Title: x\n\nURL Source: https://waf.example.com/a\n\nWarning: Target URL returned error 403: Forbidden\n\nMarkdown Content:\n-";
  const fetchImpl = fetchOk(200, body403, { "content-type": "text/plain" });
  const env = {};
  const methods = Object.assign({}, discoveryMethods, {
    // 依赖缝经 methods 工厂注入(host 层 webRead() 无参调用,行内闭包带假 fetch);
    // call(this) 传导 adapter(execute 箭头捕获 this=adapter 的 finish 收口)
    webRead() { return discoveryMethods.webRead.call(this, { fetchImpl, guard: async () => {}, env }); },
  });
  const breaker = mkBreaker({
    file: path.join(dir, "breaker.json"), ledgerFile: path.join(dir, "ledger.md"), env: {}, round: "t", // ledgerFile 指临时件:红路径开断时不会写真台账(复审 P2-C)
    knobs: { threshold: 3, cooldownS: 21600 }, // 与生产缺省同值(BREAKER_COUNTED_CODES 三码计数)
  });
  const host = mkDiscoveryHost({ methods, breaker });
  for (let i = 0; i < 3; i++) {
    const r = await host.call("web_read", { url: `https://waf.example.com/page${i}` });
    assert.equal(r.structuredContent.code, "http_error", `第 ${i + 1} 次拒中继记 http_error`);
  }
  const next = await host.call("web_read", { url: "https://waf.example.com/page3" });
  assert.notEqual(next.structuredContent.code, "channel_open", "http_error 不计数,断路器仍闭");
  assert.equal(next.structuredContent.ok, false, "第 4 读照常执行(仍 403 信封)");
});

// ── 复审补钉(2026-12-08)──────────────────────────────────────────────
test("looksLikeText:OOXML 类型(串里含 xml 但是 zip 容器)拒;真 xml 与 +json 仍过(复审 P2-A)", () => {
  assert.equal(looksLikeText("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ""), false, "xlsx");
  assert.equal(looksLikeText("application/vnd.openxmlformats-officedocument.wordprocessingml.document", ""), false, "docx");
  assert.equal(looksLikeText("application/rss+xml", "<rss/>"), true, "真 xml 仍过");
  assert.equal(looksLikeText("application/vnd.github+json; charset=utf-8", "{}"), true, "+json 后缀类型仍过");
});

test("胶水⑨:Jina 分支带了合法 token 也不带 authorization(红线:token 只发 api.github.com;复审 S-c)", async () => {
  const jinaBody = "Title: t\n\nURL Source: https://ipverse.net/\n\nMarkdown Content:\nbody";
  const d = mkDriver({ env: { GH_TOKEN: "ghp_tok" }, fetchImpl: fetchOk(200, jinaBody) });
  const sc = await d.run({ url: "https://ipverse.net/" });
  assert.ok(sc.ok, sc.reason);
  assert.ok(d.calls[0].url.startsWith("https://r.jina.ai/https://ipverse.net/"), d.calls[0].url);
  assert.equal(d.calls[0].opts.headers?.authorization, undefined, "Jina 分支不带 token(Jina 请求本来就不设 headers)");
  assert.ok(!JSON.stringify(d.calls).includes("ghp_tok"), "整个请求参数里没有 token 值");
  assert.ok(!JSON.stringify(sc).includes("ghp_tok") && !d.finishes[0].contentText.includes("ghp_tok"), "结果与转录里没有 token 值");
});

test("胶水⑩:dir 形 URL 指向单个二进制文件(contents API 的 base64 正文,无 ct)→ io_error 非文本内容(复审 S-b)", async () => {
  const bin = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xfe, 0xfd, 0x01, 0x02]).toString("base64");
  const json = JSON.stringify({ type: "file", encoding: "base64", size: 13, content: bin });
  const d = mkDriver({ fetchImpl: fetchOk(200, json, { "content-type": "application/json" }) });
  const sc = await d.run({ url: "https://github.com/o/r/tree/main/x.bin" });
  assert.equal(sc.ok, false);
  assert.equal(sc.code, "io_error");
  assert.match(sc.reason, /非文本内容/);
  assert.deepEqual(sc.trace, { channel: "api.github.com", status: 200 });
});

test("胶水⑪:token 含换行且直读抛网络错 → catch 路径的转录行也带形状弃用注记,不带值(复审 S-f)", async () => {
  const d = mkDriver({ env: { GH_TOKEN: "abc\ndef" }, fetchImpl: () => { throw Object.assign(new Error("网络失败:ECONNRESET"), { code: "network" }); } });
  const sc = await d.run({ url: "https://github.com/o/r" });
  assert.equal(sc.ok, false);
  assert.ok(d.finishes[0].contentText.includes(";gh_token=形状不合法未带"), "catch 路径也带注记");
  assert.ok(!d.finishes[0].contentText.includes("abc"), "值不落转录");
});
