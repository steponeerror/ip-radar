// discover-cap-knob.test.mjs — 发现轮每轮帽旋钮「真落到守卫链」测试(#562 步 3)。
// env 是 import 期读一次(tools/shared.mjs B 单源,#528);node --test 每测试文件独立进程,
// 本文件顶层先设 env 再动态 import = 本进程内生效值 web_read=0 / web_search=2 / rss_parse=6
// (rss 不设=缺省)。缺省不变(6/8/6)的锁在 pipeline-core selftest-contract.mjs;垃圾值/
// 空串告警回退同样在彼处(五态子进程)。本文件只补两格:①帽生效——旋钮设 2,第三次
// web_search 被帽拒(code=budget,零执行零登记);②显式 0 合法=帽 0 全拒(#528 裁定语义,
// 任务书四格之「设 0」)。罐装 SERP 面 = fixtureDiscoveryMethods + fixtures/pipeline/
// measure.json(#562 步 2;零网络律)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

delete process.env.OPS_DISCOVER_RSS_PARSE_PER_ROUND; // 第三键先删净:开发机 shell 若带值会假红(同 selftest-contract.mjs mkEnv 先删净)
process.env.OPS_DISCOVER_WEB_SEARCH_PER_ROUND = "2";
process.env.OPS_DISCOVER_WEB_READ_PER_ROUND = "0"; // 0 合法=全拒(#528 shared.mjs discoverCapKnob 注)

const HERE = import.meta.dirname;
const CORE = path.join(HERE, "../../pipeline-core");
const { DEFAULT_DISCOVERY_BUDGETS, mkDiscoveryHost, fixtureDiscoveryMethods } =
  await import(path.join(CORE, "pipeline/discovery-host.mjs"));
const { B } = await import(path.join(CORE, "tools/shared.mjs"));
const FIXTURE = JSON.parse(fs.readFileSync(path.join(CORE, "fixtures/pipeline/measure.json"), "utf8"));

const cannedQuery = FIXTURE.web_searches[0].query; // 罐装 SERP 面(#562 步 2)

test("旋钮真读进 B:#562 步 3 生效值 read=0/search=2/rss=缺省 6(DEFAULT_DISCOVERY_BUDGETS 同源)", () => {
  assert.deepEqual([B.webReadPerRound, B.webSearchPerRound, B.rssParsePerRound], [0, 2, 6],
    "顶层 env 设 0/2、rss 不设 → B 生效值 0/2/6(import 期读一次)");
  assert.deepEqual(DEFAULT_DISCOVERY_BUDGETS, { web_read: 0, web_search: 2, rss_parse: 6 },
    "ensureDiscoverHost 透传面同源(旋钮改值即改帽,宿主不另立数字)");
});

test("帽生效:旋钮设 2,第三次 web_search 被帽拒(code=budget,零执行零登记;罐装 SERP 面)", async () => {
  const host = mkDiscoveryHost({ methods: fixtureDiscoveryMethods(FIXTURE), breaker: null });
  const first = await host.call("web_search", { query: cannedQuery });
  assert.equal(first.structuredContent.ok, true, "第 1 次罐装 SERP 正常执行");
  const second = await host.call("web_search", { query: "uncanned probe query" });
  assert.equal(second.structuredContent.code, "io_error", "第 2 次未罐装=io_error(已执行占帽,非帽拒)");
  const third = await host.call("web_search", { query: "third probe query" });
  assert.equal(third.structuredContent.ok, false);
  assert.equal(third.structuredContent.code, "budget", "第 3 次被帽拒,非 io_error");
  assert.match(third.structuredContent.reason, /每轮上限 2 次已用满/, "拒因带生效帽值 2");
  assert.match(third.content[0].text, /拒绝信封\(code=budget\)/, "文本面拒绝信封在场");
  assert.deepEqual(host.channelCounts.web_search, { executed: 2, ok: 1, failed: 1, blocked: 1 },
    "executed 停在 2;被拒入 blocked 观察面(零执行零登记,seeds 不收)");
  assert.equal(host.seeds.length, 2, "被帽拒调用零登记(seeds 只剩两次已执行)");
});

test("每相位各一份帽(#734 主裁 B):SHORTLIST 模型面与 MEASURE 探测面各建宿主,帽各从零计不互抢", async () => {
  const shortlistHost = mkDiscoveryHost({ methods: fixtureDiscoveryMethods(FIXTURE), breaker: null });
  await shortlistHost.call("web_search", { query: cannedQuery }); // ok,占帽 1
  await shortlistHost.call("web_search", { query: "uncanned shortlist probe" }); // io_error,已执行也占帽 2(帽用满)
  const measureHost = mkDiscoveryHost({ methods: fixtureDiscoveryMethods(FIXTURE), breaker: null }); // = MEASURE 相位新 ctx 另建宿主(steps.mjs ensureDiscoverHost 同缝)
  const first = await measureHost.call("web_search", { query: cannedQuery });
  assert.equal(first.structuredContent.ok, true,
    "SHORTLIST 面已用满帽 2,MEASURE 面首次调用照常执行——每相位各一份,探测不与模型面抢帽(#734 B)");
  assert.deepEqual(measureHost.channelCounts.web_search,
    { executed: 1, ok: 1, failed: 0, blocked: 0 }, "MEASURE 面计数从零起,不继承 SHORTLIST 面的账");
});

test("显式 0 合法=帽 0 全拒(#528 裁定语义;#562 步 3 补格)", async () => {
  const host = mkDiscoveryHost({ methods: fixtureDiscoveryMethods(FIXTURE), breaker: null });
  const r = await host.call("web_read", { url: "https://tor.example.org/exit-list" });
  assert.equal(r.structuredContent.ok, false);
  assert.equal(r.structuredContent.code, "budget", "帽 0=第一次即拒");
  assert.match(r.structuredContent.reason, /每轮上限 0 次已用满/);
  assert.deepEqual(host.channelCounts.web_read, { executed: 0, ok: 0, failed: 0, blocked: 1 },
    "帽 0 全拒:零执行,blocked 计 1");
});
