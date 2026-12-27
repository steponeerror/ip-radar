// steps-units.test.mjs — steps.mjs 纯函数面 + ops-items.mjs 折叠族/镜像 digest 单元
// (#607 票 A;设计稿 §2.2:被 VERIFY/RETRO 编排面消费,此前无独立单测)。六面:
// ①normalizeRules 闭集校验+review_at 缺省补采纳+90 天;②retroDiff 四产出(命中统计/
//   到点复审/机械误判候选/两通道矛盾);③hidSlug/LEDGER_TAGS/RULE_* 闭集派生面;
// ④跨语言字面量:foldErrorFamily FOLD_GOLDEN 全表 + mirrorDigestForTest 金常量
//   (Python 半 = backend/tests/ops/test_ops_mirror_literals.py,#559 票 B 已加,
//   对拍半边——2026-11-29 评审问题 7 改口径:现在还没有,不是已经有了);
//   ⑤itemSignature 查表(bucket 闭集外掷错);⑥classifyEnqueue 三判据分类
//   (#772:S-8 票 A 残留补钉——旧 selftest-pipeline 两例已退役)。
import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";

const HERE = import.meta.dirname;
const CORE = path.join(HERE, "../../pipeline-core");
const S = await import(path.join(CORE, "pipeline/steps.mjs"));
const { normalizeRules, retroDiff, hidSlug, LEDGER_TAGS, RULE_PREDICATES, RULE_ACTIONS, RETRO_ITEM_CAP } = S;
const OI = await import(path.join(CORE, "pipeline/ops-items.mjs"));
const { foldErrorFamily, itemSignature, fullDedupKey, mirrorDigestForTest, CAUSE_GROUP_BY_BUCKET } = OI;

// ① normalizeRules
const okRule = (over = {}) => ({
  id: "R1", adopted: "2026-06-01", adopted_via: "issue#1", action: "suppress", note: "死键",
  match: { bucket: "frozen", url_shape: "*dshield.org*" }, ...over,
});

test("normalizeRules:合法库规范化(review_at 缺省=adopted+90 天);version 缺省 0", () => {
  const r = normalizeRules({ rules: [okRule(), okRule({ id: "R2", action: "annotate", review_at: "2026-09-15" })] });
  assert.equal(r.version, 0);
  assert.equal(r.rules.length, 2);
  assert.equal(r.rules[0].review_at, "2026-08-30", "缺省=采纳日+90 天(2026-06-01→2026-08-30)");
  assert.equal(r.rules[1].review_at, "2026-09-15", "显式 review_at 原样");
  assert.deepEqual(normalizeRules({ version: 3, rules: [] }), { version: 3, rules: [] }, "零规则=空集照常过");
});

test("normalizeRules:闭集外/形状坏逐类 infra 掷(坏文件=infra 终态,不静默吞)", () => {
  const no = (raw, msg) => assert.throws(() => normalizeRules(raw), (e) => e.code === "infra" && (msg ? new RegExp(msg).test(e.message) : true));
  no(null); no({ rules: "x" }, /rules 数组缺/);
  no({ rules: ["x"] }, /规则项非对象/);
  no({ rules: [okRule({ id: undefined })] }, /缺字符串字段 id/);
  no({ rules: [okRule({ action: "drop" })] }, /规则动作闭集外:drop/);
  no({ rules: [okRule({ adopted: "2026/06/01" })] }, /adopted 形状非法/);
  no({ rules: [okRule({ review_at: "soon" })] }, /review_at 形状非法/);
  no({ rules: [okRule(), okRule()] }, /规则 id 重复:R1/);
  no({ rules: [okRule({ match: {} })] }, /match 空/);
  no({ rules: [okRule({ match: { phase: "moon" } })] }, /谓词闭集外:phase/);
  no({ rules: [okRule({ match: "x" })] }, /match 非对象/);
  assert.deepEqual([...RULE_ACTIONS], ["suppress", "annotate"]);
  assert.deepEqual([...RULE_PREDICATES], ["bucket", "url_shape", "source", "error_family"]);
});

// ② retroDiff
test("retroDiff:四产出——命中统计(suppress/annotate 分计)/到点复审/机械误判候选(去重+确定性序)/两通道矛盾", () => {
  const rules = normalizeRules({ rules: [
    okRule({ id: "RA", action: "suppress", review_at: "2026-06-10" }),
    okRule({ id: "RB", action: "annotate", review_at: "2026-01-01" }),
    okRule({ id: "RC", action: "suppress", review_at: "2027-01-01" }),
    okRule({ id: "RD", action: "annotate", review_at: "2026-06-15" }), // === today:当天边界算到点(steps.mjs:293 <=;2026-11-29 评审建议改 2 补钉)
  ] });
  const DK_C = "ciarm|staleness|age_gt_2x_refresh"; // survivor 的 dedup_key=三键拼串(steps.mjs:182 key=keyTriple(f))
  const survivors = [
    { signal_id: "s1", annotated_rule: "RB", dedup_key: DK_C },
    { signal_id: "s2", dedup_key: "dshield|download|network" },
    { signal_id: "s3", dedup_key: DK_C }, // 同签 dismissed 候选源
  ];
  const suppressed = [
    { rule_id: "RA", dedup_key: "x|p|e1" },
    { rule_id: "RA", dedup_key: "x|p|e2" },
    { rule_id: "in_flight", dedup_key: "x|p|e3" }, // 在飞面不计数
  ];
  const items = [
    { id: "i1", status: "dismissed", dedup_key: { source: "ciarm", probe_class: "staleness", error_signature: "age_gt_2x_refresh" } },
    { id: "i2", status: "done", dedup_key: { source: "ciarm", probe_class: "staleness", error_signature: "age_gt_2x_refresh" } }, // done 不算四键 ignore
    { id: "i3", status: "active", dedup_key: { source: "x", probe_class: "p", error_signature: "e1" } }, // 与 RA 抑制同签=通道矛盾
  ];
  const d = retroDiff({ survivors, suppressed, items, rules, today: "2026-06-15" });
  assert.deepEqual(d.rule_hits, [
    { id: "RA", action: "suppress", hits_n: 2, review_at: "2026-06-10" },
    { id: "RB", action: "annotate", hits_n: 1, review_at: "2026-01-01" },
    { id: "RC", action: "suppress", hits_n: 0, review_at: "2027-01-01" },
    { id: "RD", action: "annotate", hits_n: 0, review_at: "2026-06-15" },
  ]);
  assert.deepEqual(d.rules_due_review.map((r) => r.id), ["RA", "RB", "RD"],
    "review_at<=today 到点报复审(当天边界=算到点;RC 未到)");
  assert.equal(d.candidates.length, 1, "同签 ignore 而仍幸存→suppress 候选(done 条目不构成证据)");
  assert.deepEqual(d.candidates[0].match, { bucket: undefined }, "match 草案=谓词闭集内最窄面(s3 无源字段时仅 bucket 槽)");
  assert.equal(d.candidates[0].action, "suppress");
  assert.deepEqual(d.candidates[0].evidence.dismissed_items, ["i1"]);
  assert.equal(d.candidates[0].evidence.signal_id, "s1", "首条同签幸存者作证(按 survivor 序)");
  assert.equal(d.candidates[0].evidence.dedup_key, DK_C);
  assert.deepEqual(d.channel_conflicts, [{ dedup_key: "x|p|e1", rule_id: "RA", in_flight_items: ["i3"] }],
    "规则抑制×P1 探测器在飞同签=仅报复审不产候选(建言不裁决)");
});

test("retroDiff:同 match 形状去重(同源同族多条旗标=一条候选)+确定性序", () => {
  const rules = normalizeRules({ rules: [] });
  const dkS = (src) => `${src}|download|network`; // survivor 面=三键拼串
  const dkO = (src) => ({ source: src, probe_class: "download", error_signature: "network" }); // 条目树面=三键对象
  const survivors = [
    { signal_id: "a", dedup_key: dkS("src1"), source: "src1", bucket: "unreachable", error_family: "net_fail" },
    { signal_id: "b", dedup_key: dkS("src1"), source: "src1", bucket: "unreachable", error_family: "net_fail" }, // 同形状→去重
    { signal_id: "c", dedup_key: dkS("src2"), source: "src2", bucket: "unreachable", error_family: "net_fail" },
  ];
  const items = [
    { id: "i1", status: "dismissed", dedup_key: dkO("src1") },
    { id: "i2", status: "dismissed", dedup_key: dkO("src2") },
  ];
  const d = retroDiff({ survivors, suppressed: [], items, rules, today: "2026-06-15" });
  assert.equal(d.candidates.length, 2, "同 match 形状去重:src1 两条旗标=一条候选");
  assert.deepEqual(d.candidates.map((c) => c.match.source).sort(), ["src1", "src2"]);
});

// ③ 派生面
test("hidSlug/LEDGER_TAGS/RETRO_ITEM_CAP:标签单源与.slug 清洗", () => {
  assert.deepEqual(LEDGER_TAGS, { health: "pipeline", discover: "pipeline-discover" });
  assert.equal(hidSlug("https://x.example.com/a b?c=1"), "https-x.example.com-a-b-c-1");
  assert.equal(hidSlug("!!##"), "", "全非法字符=空串(端点剥离)");
  assert.equal(RETRO_ITEM_CAP, 1, "每轮至多一条待审条目(C稿 §2.2)");
});

// sp:1256 SYNTH 注入块闭合集(审后修 P1 抽出纯函数):命中行仅当 ∈ injected 才展示
// (未注入行无条件滤除——否则模型诚实引用注入块内文件名也会被 closure_check 误杀);
// 锚补行(anchoredExtra,锚选⊆injected 恒成立)直出不滤。
test("synthInjectionBlock:命中行 ∈ injected 才展示;未注入行滤除;锚补行直出", () => {
  const injStdout = [
    "注入判例(命中):",
    "- 2026-06-01-golden-aggregator.md",
    "- 2026-06-02-golden-matrix-nolayer.md",
    "(命中 2 条,注入 1 条——铁律⑦)",
  ].join("\n");
  const hitNames = ["2026-06-01-golden-aggregator.md", "2026-06-02-golden-matrix-nolayer.md"];
  const injected = ["2026-06-01-golden-aggregator.md"]; // 只注入第一条(铁律⑦截尾)
  const block = S.synthInjectionBlock(injStdout, ["锚补行:2026-05-20-anchor-fed.md"], hitNames, injected);
  assert.match(block, /2026-06-01-golden-aggregator\.md/, "注入闭集内命中行展示");
  assert.ok(!block.includes("2026-06-02-golden-matrix-nolayer.md"), "未注入行无条件滤除(closure_check 闭合集)");
  assert.match(block, /命中 2 条,注入 1 条/, "铁律⑦注记行非判例行形,直出不滤");
  assert.match(block, /锚补行:2026-05-20-anchor-fed\.md/, "锚补行直出");
  // 无锚补:无尾随空行
  const block2 = S.synthInjectionBlock("- 2026-06-01-golden-aggregator.md x", [], hitNames, injected);
  assert.equal(block2, "- 2026-06-01-golden-aggregator.md x");
});

// ④ 跨语言字面量:FOLD_GOLDEN 全表(金表自 selftest-pipeline.mjs:68 抄面;Python 半 =
// backend/tests/ops/test_ops_mirror_literals.py,#559 票 B 已加)
test("foldErrorFamily:折叠族金表逐行(401/403 单列;4xx/5xx 折叠;net 分腿;兜底 download)", () => {
  const FOLD_GOLDEN = [
    ["http_401", "http_401"], ["http_403", "http_403"], // 匿名撞鉴权墙单列
    ["http_404", "http_4xx"], ["http_429", "http_4xx"], ["http_400", "http_4xx"],
    ["http_500", "http_5xx"], ["http_503", "http_5xx"],
    ["net_fail", "network"], ["net_timeout", "timeout"],
    ["", "download"], ["weird_code", "download"], [undefined, "download"],
  ];
  for (const [inFam, want] of FOLD_GOLDEN) assert.equal(foldErrorFamily(inFam), want, `fold(${JSON.stringify(inFam)})=${want}`);
  assert.equal(foldErrorFamily("http_2xx"), "download", "非 4/5 位段=http_4xx 正则不中→兜底");
});

// ④ 跨语言字面量:镜像 digest 金常量(backend/.venv Python 预计算;Python 半 =
// backend/tests/ops/test_ops_mirror_literals.py,#559 票 B 已加;pyJson 仅扁平 args 与 json.dumps 同字节)
test("mirrorDigestForTest:金常量 flat a052743a5d / empty 1772523325(嵌套/浮点 args 即分叉,现调用面恒扁平)", () => {
  assert.equal(mirrorDigestForTest({ source: "ciarm", probe_class: "staleness", error_signature: "age_gt_2x_refresh",
    action: "human_ruling", args: { source: "ciarm" }, latest: "" }), "a052743a5d");
  assert.equal(mirrorDigestForTest({ source: "dshield", probe_class: "unreachable", error_signature: "net_fail",
    action: "human_ruling", args: {}, latest: "" }), "1772523325");
});

// ⑤ itemSignature 查表
test("itemSignature:unreachable→download 族/frozen→staleness age_gt_2x_refresh;闭集外掷错;fullDedupKey 三键拼", () => {
  assert.deepEqual(itemSignature({ bucket: "unreachable", error_family: "http_429" }), { probe_class: "download", error_signature: "http_4xx" });
  assert.deepEqual(itemSignature({ bucket: "frozen", error_family: undefined }), { probe_class: "staleness", error_signature: "age_gt_2x_refresh" });
  assert.throws(() => itemSignature({ bucket: "slow" }), (e) => e.code === "infra" && /bucket 闭集外/.test(e.message));
  assert.equal(fullDedupKey({ source: "ciarm", bucket: "frozen" }), "ciarm|staleness|age_gt_2x_refresh");
  assert.deepEqual(CAUSE_GROUP_BY_BUCKET, { frozen: "staleness", unreachable: "download_failure" });
});

// ⑥ classifyEnqueue 三判据分类纯函数(#384 提取;#772:S-8 票 A 残留补钉——旧
// selftest-pipeline 两例已退役,生产双消费:发现轮 ENQUEUE 步 steps.mjs:921 +
// v2 issue 出口 enqueue-issues.mjs:301)。判据=常量在代码(排他率门
// ENQUEUE_EXCLUSIVITY_GATE=0.25,模型无权改):门槛漂移(0.25→0.99)与 evidence
// 判式取反已由变异红证;control 判式有单项不过用例钉(ctrl_fail,#784 评审 P2-1
// 补——Ghost 走 !m 短路三因齐发,盖不住 !== true 改 === false 的「非布尔放行」)。#358 三出口面:enqueued / skipped(带 reasons) /
// flagged(仅排他单项不过+notes 声明质量案,不进 skipped=证据不静默丢)。
test("classifyEnqueue:全过=enqueued;缺判据=skipped 带 reasons;仅排他不过+质量案=flagged;缺席 measure=三因", () => {
  const shortlist = { candidates: [
    { name: "Example Feed ABC", notes: "" },             // 三判据全过 → enqueued
    { name: "Skipped_Evidence", notes: "" },             // 证据不过 → skipped["evidence"]
    { name: "Ctrl Fail", notes: "" },                    // 对照不过 → skipped["control"](P2-1)
    { name: "Ctrl Absent", notes: "" },                  // 对照非布尔(缺席)→ skipped["control"](P2-1:钉 !== true 严格判,!== true 改 === false 的变异即红)
    { name: "Flag Quality Case", notes: "同维度质量案" }, // 仅排他不过+质量案 → flagged
    { name: "No-Notes Excl", notes: "" },                // 仅排他不过无质量案 → skipped["exclusivity"]
    { name: "Ghost Candidate", notes: "" },              // measure 无此候选 → skipped 三因
  ] };
  const measure = { results: [
    { candidate: "example_feed_abc", evidence_local_ok: true, exclusivity_estimate: 0.4, control_executable: true },
    { candidate: "skipped_evidence", evidence_local_ok: false, exclusivity_estimate: 0.9, control_executable: true },
    { candidate: "ctrl_fail", evidence_local_ok: true, exclusivity_estimate: 0.4, control_executable: false },
    { candidate: "ctrl_absent", evidence_local_ok: true, exclusivity_estimate: 0.4 }, // control_executable 缺席=非布尔
    { candidate: "flag_quality_case", evidence_local_ok: true, exclusivity_estimate: 0.1, control_executable: true },
    { candidate: "no_notes_excl", evidence_local_ok: true, exclusivity_estimate: 0.1, control_executable: true },
  ] };
  const { enqueued, skipped, flagged } = S.classifyEnqueue(shortlist, measure);
  assert.deepEqual(enqueued,
    [{ candidate: "example_feed_abc", name: "Example Feed ABC", reasons: [] }], "全过候选入 enqueued 且零 reasons");
  assert.deepEqual(skipped, [
    { candidate: "skipped_evidence", name: "Skipped_Evidence", reasons: ["evidence"] },
    { candidate: "ctrl_fail", name: "Ctrl Fail", reasons: ["control"] },
    { candidate: "ctrl_absent", name: "Ctrl Absent", reasons: ["control"] },
    { candidate: "no_notes_excl", name: "No-Notes Excl", reasons: ["exclusivity"] },
    { candidate: "ghost_candidate", name: "Ghost Candidate", reasons: ["evidence", "exclusivity", "control"] },
  ], "skipped 行带 reasons(人裁可回算),缺席 measure=三因齐发");
  assert.deepEqual(flagged,
    [{ candidate: "flag_quality_case", name: "Flag Quality Case", reasons: ["exclusivity"], exclusivity_estimate: 0.1 }],
    "FLAG 面:仅排他单项不过+质量案声明,带排他率读数(不进 skipped)");
  assert.equal(S.ENQUEUE_EXCLUSIVITY_GATE, 0.25, "判据常量钉死(spec T1;T4 北星校准走旋钮前不动)");
});

// ⑦ #1487:impactTail 分类尾巴(文案表与 backend STOP_UPDATE_TAILS 同一套逐字
//   文案,rulings-2026-12-19;分类经 sourceCategoriesCli 取自注册表,禁手抄)
test("impactTail:冻结/不可达 × threat/geo_asn/asset 各按文案表;认不出的源名/分类 → other", () => {
  const m = new Map([["abuseipdb", "threat"], ["caida_asorg", "geo_asn"],
    ["vps_geofeeds", "asset"], ["weird_src", "weirdcls"]]);
  assert.equal(S.impactTail("frozen", "abuseipdb", m), "威胁情报新鲜度受损");
  assert.equal(S.impactTail("frozen", "caida_asorg", m), "归属与路由信息可能过期");
  assert.equal(S.impactTail("frozen", "vps_geofeeds", m), "基础设施角色信息可能过期");
  assert.equal(S.impactTail("frozen", "unknown_src", m), "该源提供的信息可能过期", "Map 里没有的源名 → other");
  assert.equal(S.impactTail("unreachable", "abuseipdb", m), "威胁覆盖面收缩");
  assert.equal(S.impactTail("unreachable", "caida_asorg", m), "归属与路由信息可能缺失");
  assert.equal(S.impactTail("unreachable", "vps_geofeeds", m), "基础设施角色信息可能缺失");
  assert.equal(S.impactTail("unreachable", "unknown_src", m), "该源提供的信息可能缺失");
  assert.equal(S.impactTail("unreachable", "weird_src", m), "该源提供的信息可能缺失", "认不出的分类 → other");
  assert.equal(S.impactTail("frozen", "x", null), "该源提供的信息可能过期", "无分类表(命令失败)→ 全 other");
});

test("sourceCategoriesCli:命令失败 → ok:false + 空 Map,不抛(ITEMIZE 降级全 other)", async () => {
  const M = await import(path.join(CORE, "tools/measurement.mjs"));
  const r = await M.sourceCategoriesCli({ evalPy: path.join(HERE, "no-such-python") });
  assert.equal(r.ok, false);
  assert.equal(r.map.size, 0);
});

// ── #2000:retentionStatusCli / retentionStatusReading(留档状态命令行读数面)──
// 桩是写到临时目录的小脚本(照 sourceCategoriesCli 用例的写法);退出码 1 是
// 读数不算故障;超时/非 JSON/解释器缺 = ok:false 三种 reason;永不抛。
test("#2000 retentionStatusCli:spawn/读数(rc1)/不可用(rc2)/bad_json/timeout 四面;retentionStatusReading no_data_dir", async (t) => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const M = await import(path.join(CORE, "tools/measurement.mjs"));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ipr-ret-cli-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const stub = (name, body) => {
    const p = path.join(dir, name);
    fs.writeFileSync(p, "#!/usr/bin/env bash\n" + body);
    fs.chmodSync(p, 0o755);
    return p;
  };
  // ① evalPy 不存在 → spawn
  const r1 = await M.retentionStatusCli({ evalPy: path.join(dir, "no-such-python"), dataDir: dir });
  assert.equal(r1.ok, false);
  assert.equal(r1.reason, "spawn");
  // ② 退 1 但 stdout 是约定 JSON → 读数(rc 1 = 有源要报,不是故障)
  const okJson = JSON.stringify({ schema: 1, rc: 1, unavailable: null, ptr_epoch: 4,
    sources: [{ name: "s", state: "behind", keys_epoch: 4, archived_epoch: 3, lag_age_s: 3600,
      round_at: null, round_age_s: null, owner_alive: null }], lag_file: false, stats_match: true });
  const r2 = await M.retentionStatusCli({ evalPy: stub("py-ok", `printf '%s\\n' '${okJson}'\nexit 1\n`), dataDir: dir });
  assert.equal(r2.ok, true);
  assert.equal(r2.rc, 1, "退出码 1 是读数");
  assert.equal(r2.report.sources[0].state, "behind");
  // ③ rc 2 + unavailable → 也是读数(ok:true,report.unavailable 非空)
  const unJson = JSON.stringify({ schema: 1, rc: 2, unavailable: "unavailable: no retention dir", ptr_epoch: null, sources: [], lag_file: false, stats_match: null });
  const r3 = await M.retentionStatusCli({ evalPy: stub("py-un", `printf '%s\\n' '${unJson}'\nexit 2\n`), dataDir: dir });
  assert.equal(r3.ok, true);
  assert.equal(r3.rc, 2);
  assert.equal(r3.report.unavailable, "unavailable: no retention dir");
  // ④ 非 JSON → bad_json
  const r4 = await M.retentionStatusCli({ evalPy: stub("py-bad", "printf 'not json\\n'\nexit 0\n"), dataDir: dir });
  assert.equal(r4.ok, false);
  assert.equal(r4.reason, "bad_json");
  // ⑤ sleep 5 + timeoutMs 200 → timeout
  const r5 = await M.retentionStatusCli({ evalPy: stub("py-slow", "sleep 5\n"), dataDir: dir, timeoutMs: 200 });
  assert.equal(r5.ok, false);
  assert.equal(r5.reason, "timeout");
  // ⑥ retentionStatusReading:env 无 OPS_DATA_DIR → ran:false
  const rr = await S.retentionStatusReading({ env: {} });
  assert.deepEqual(rr, { ran: false, reason: "no_data_dir" });
  // ⑦ reading 设了 OPS_DATA_DIR → ran:true;evalPy 用 shared.mjs import 时捕获的
  // OPS_EVAL_PY(子进程环境在 node 起动前定,单测注入不了)——透传面由
  // health-probe-chain 全链用例证(OPS_EVAL_PY 指桩,retention_status.ok === true)。
  const rr2 = await S.retentionStatusReading({ env: { OPS_DATA_DIR: dir } });
  assert.equal(rr2.ran, true);
});

// ── ⑦ ensureSandboxBaseline(#1783,review-1793 P2-3:ensure 层复用语义)────────
// 场景:轮始已拍基线,再调 ensure(RETRO/CLOSE 重入、resume)必须复用已有件字节不变——
// 重拍会把半程逃逸洗进基线(#167 幂等同律;lib 层同态重拍/轮中变更判红见 lib-sh §4b)。
// 本地零真仓注入:复用语义 = existsSync 短路,用哨兵件证「重入不重拍」(真仓造脏会污染
// 并行轮次测试的基线窗,2026-12-22 实测);首拍真落盘(真仓 git status 只读)。
test("ensureSandboxBaseline:首拍落盘;已有件(哨兵内容)重入复用字节不变(existsSync 短路不重拍)", async (t) => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ipr-ensure-bl-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const ctx = { dir, env: process.env };
  const f = await S.ensureSandboxBaseline(ctx);
  assert.equal(f, path.join(dir, "00-sandbox-baseline.txt"));
  assert.ok(fs.existsSync(f), "首拍应落盘(真仓 git status 只读)");
  const sentinel = "sentinel:#1783 哨兵件——存在即复用,重入不得重拍(重拍=洗掉半程逃逸)";
  fs.writeFileSync(f, `${sentinel}\n`);
  const again = await S.ensureSandboxBaseline(ctx);
  assert.equal(again, f, "已有件须复用同一路径");
  assert.equal(fs.readFileSync(f, "utf8"), `${sentinel}\n`, "重入字节不变:existsSync 短路,任何脏态变化都不会触发重拍");
});
