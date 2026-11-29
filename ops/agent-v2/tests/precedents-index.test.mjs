// precedents-index.test.mjs — 判例索引/锚域词表/升格检测三件共享模块单元(#607 票 A;
// 设计稿 §2.2:sp:1075/:1097/:1112 三旧例,build-index/promote-detect 删伞后无别测)。
// ①build-index:frontmatter 极简解析/关键词确定性派生(≥3 字 latin,剥日期/URL,≤8)/
//   索引文本字节稳定(同库状态两次构建逐字同——「索引是地图不是存储」ADR 0007)/锚表闭包;
// ②anchors.mjs:loadAnchors 形状校验 + anchorSelect 域词子串命中→判例路径闭包(HIT_CAP 8);
// ③promote-detect:归一键/源身份词/并查集候选(live 过滤+≥2+人裁一致)/候选文本三门槛 pending。
// 临时目录自建判例树,不读嵌套 docs 仓。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = import.meta.dirname;
const CORE = path.join(HERE, "../../pipeline-core");
const BI = await import(path.join(CORE, "build-index.mjs"));
const { parsePrecedentFm, deriveKeywords, buildIndexText, validateAnchors } = BI;
const AN = await import(path.join(CORE, "pipeline/anchors.mjs"));
const { HIT_CAP, loadAnchors, anchorSelect } = AN;
const PD = await import(path.join(CORE, "promote-detect.mjs"));
const { PROMOTION_GATES, parseRuling, causeKey, sourceTokens, detectCandidates, candidateText } = PD;

const precText = (over = {}) => `---
id: 2026-06-01-golden-aggregator
date: 2026-06-01
subject: fixture — 聚合器候选必须实测排他率
concept: 聚合器回声
${over.superseded_by ? `superseded_by: ${over.superseded_by}\n` : ""}context: >
  聚合器形状候选,上游映射推断重叠不可信,
  排他率必须实测(https://gist.example.com/x 冻结门线外另议)。
human_ruling: >
  实测排他率 50.0%,推翻 REJECT,立项。
reward:
  ruling_agreement: overruled
---

正文检索词:回声 冻结 违例。
`;

// ① build-index
test("parsePrecedentFm:subject/concept/superseded_by/context 块极简确定性解析", () => {
  const fm = parsePrecedentFm(precText());
  assert.equal(fm.subject, "fixture — 聚合器候选必须实测排他率");
  assert.equal(fm.concept, "聚合器回声");
  assert.equal(fm.superseded_by, null);
  assert.match(fm.context, /排他率必须实测/);
  const sup = parsePrecedentFm(precText({ superseded_by: "2026-07-01-newer.md" }));
  assert.equal(sup.superseded_by, "2026-07-01-newer.md");
  assert.equal(parsePrecedentFm("无 frontmatter").subject, null);
});

test("deriveKeywords:latin token ≥3 字/剥 URL/剥日期/停用词/≤8 上限/去重排序稳定", () => {
  const kw = deriveKeywords("Aggregator echo exclusion-rate", precText().split("context:")[1]);
  assert.ok(kw.every((t) => !t.includes("http")), "URL 剥除");
  assert.ok(kw.every((t) => !/^\d{4}-\d{2}-\d{2}$/.test(t)), "日期剥除");
  assert.ok(kw.length <= 8);
  assert.ok(kw.includes("aggregator") && kw.includes("echo"));
  assert.deepEqual(deriveKeywords("Same subject", "same context"), deriveKeywords("Same subject", "same context"), "确定性(无时钟/无集合序漂移)");
  assert.deepEqual(deriveKeywords("ab ab AB cd", ""), [], "两字符 token 不收({2,} 需 ≥3 字)");
  const short = deriveKeywords("ab cd efghij", "");
  assert.deepEqual(short, ["efghij"], "两字符 token 拒(≥3)");
});

test("buildIndexText:字节稳定(两次构建逐字同)+ 行形状(名/概念/主张/关键词/状态)+superseded 计数", () => {
  const files = [
    { name: "2026-06-01-a.md", fm: parsePrecedentFm(precText()) },
    { name: "2026-06-02-b.md", fm: parsePrecedentFm(precText({ superseded_by: "2026-06-01-a.md" })) },
  ];
  const t1 = buildIndexText(files);
  const t2 = buildIndexText(files);
  assert.equal(t1, t2, "同库状态字节一致(可再生缓存)");
  assert.match(t1, /^<!-- 派生物可再生:判例文件是唯一真源/);
  assert.match(t1, /\| 文件名 \| 概念词 \| 一行主张 \| 关键词 \| 状态 \|/);
  assert.match(t1, /\| 2026-06-01-a\.md \| 聚合器回声 \| .+ \| [a-z0-9- ]+ \| active \|/);
  assert.match(t1, /\| 2026-06-02-b\.md \| .+ \| superseded \|/);
  assert.match(t1, /superseded: 1 条\(沿革见各文件 superseded_by\)/);
  // 无 concept 字段:从 subject 首句确定性截取(≤16 字);主张内 | 转义
  const noConcept = buildIndexText([{ name: "c.md", fm: { subject: "plain subject with | pipe: detail", context: "" } }]);
  assert.match(noConcept, /\| plain subject with \\| pipe \|/, "主张列 | 转义");
  // ruling-* 留痕判例过滤发生在 main()(buildIndexText 只吃传入 files);此处钉纯函数面不混入
});

test("validateAnchors:锚条目形状坏/指向缺件即 throw(禁编造路径);返回锚域数", () => {
  assert.equal(validateAnchors({ anchors: [{ domain: "feed", keywords: ["dshield"], precedents: ["a.md"] }] }, ["a.md"]), 1);
  assert.throws(() => validateAnchors(null, []), /缺 anchors 数组/);
  assert.throws(() => validateAnchors({ anchors: [{ domain: "feed", keywords: [], precedents: ["a.md"] }] }, ["a.md"]), /形状坏/);
  assert.throws(() => validateAnchors({ anchors: [{ domain: "feed", keywords: ["k"], precedents: [] }] }, ["a.md"]), /形状坏/);
  assert.throws(() => validateAnchors({ anchors: [{ domain: "feed", keywords: ["k"], precedents: ["ghost.md"] }] }, ["a.md"]), /锚指向缺件:ghost\.md/);
});

// ② anchors.mjs
test("loadAnchors:形状校验(缺 anchors 数组/条目缺域词/判例即 throw);version 派生", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-anchors-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, "anchors.json");
  const good = { version: 2, anchors: [{ domain: "feed", keywords: ["dshield"], precedents: ["2026-06-01-a.md"] }] };
  fs.writeFileSync(file, JSON.stringify(good));
  const loaded = loadAnchors(file);
  assert.equal(loaded.version, 2);
  assert.deepEqual(loaded.anchors, good.anchors);
  fs.writeFileSync(file, JSON.stringify({ anchors: "x" }));
  assert.throws(() => loadAnchors(file), /缺 anchors 数组/);
  fs.writeFileSync(file, JSON.stringify({ anchors: [{ domain: "d" }] }));
  assert.throws(() => loadAnchors(file), /形状坏/);
});

test("anchorSelect:域词×旗标四字段子串命中(latin 忽略大小写)→判例闭包;同判例多域取一次;HIT_CAP=8;空旗标=空锚", () => {
  const anchors = [
    { domain: "feed", keywords: ["dshield"], precedents: ["p-feed-1.md", "p-feed-2.md"] },
    { domain: "auth", keywords: ["HTTP_401"], precedents: ["p-auth.md"] },
    { domain: "big", keywords: ["http"], precedents: ["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10"] },
  ];
  const flags = [{ url: "www.dshield.org/block.txt(镜像回声面)", source: "dshield", bucket: "frozen", error_family: null }];
  assert.deepEqual(anchorSelect(anchors, flags), ["p-feed-1.md", "p-feed-2.md"], "仅 feed 域命中(不含 http 词面)");
  assert.deepEqual(anchorSelect(anchors, [{ url: "https://x/401page", source: "s", bucket: "b", error_family: "http_401" }]), ["p-auth.md", "p1", "p2", "p3", "p4", "p5", "p6", "p7"],
    "关键词命中不区分大小写(latin);多域命中判例按序入,截 HIT_CAP=8");
  assert.equal(HIT_CAP, 8);
  assert.deepEqual(anchorSelect(anchors, []), [], "空旗标=空锚(静轮不注入,宁少算)");
  assert.deepEqual(anchorSelect(anchors, [{ url: "", source: "", bucket: "", error_family: "" }]), []);
  assert.deepEqual(anchorSelect([], flags), []);
});

// ③ promote-detect
test("causeKey:URL→host/摘括注/截分号/数字折叠 n/小写压空白", () => {
  assert.equal(causeKey("重试 https://urlhaus.abuse.ch/api/v1/download/ (条目 #12);附注 3 天后失效"), "重试 urlhaus.abuse.ch;附注 n 天后失效".replace(/;.*/, "").trim());
  assert.equal(causeKey("Abc (ID-42) def 123"), "abc def n");
  assert.equal(causeKey(null), "");
});

test("parseRuling:六字段面(superseded_by null 归一;ruling_agreement 子键)", () => {
  const r = parseRuling(precText({ superseded_by: "null" }));
  assert.equal(r.id, "2026-06-01-golden-aggregator");
  assert.equal(r.date, "2026-06-01");
  assert.match(r.subject, /聚合器/);
  assert.equal(r.superseded_by, null, "字面 null → null");
  const r2 = parseRuling(precText({ superseded_by: "2026-07-01-new.md" }));
  assert.equal(r2.superseded_by, "2026-07-01-new.md");
});

test("sourceTokens:host 首标(≥4,剔停词)+ 独立源名词;纯数字/噪声不收", () => {
  const toks = sourceTokens("重试 https://urlhaus.abuse.ch/api/v1/download/ ;落盘 5 次");
  assert.ok(toks.includes("urlhaus"), "host 首标");
  assert.ok(toks.includes("abuse"), "域内词按 [a-z0-9_-]{4,} 独立名词面也入(≥4 非停词)——归一键并查集的源词粒度即此");
  assert.ok(!toks.includes("http") && !toks.includes("com") && !toks.includes("download"), "停词剔(SRC_STOP)");
  assert.ok(!toks.some((t) => /^n+$/.test(t)), "数字折叠产物剔");
  assert.ok(toks.every((t) => t.length >= 4), "独立源名词 ≥4");
});

test("detectCandidates:live 过滤(superseded 不计)+键并集并查集+≥2+人裁一致才候选;同源/同文两类 cause_key;确定性序", () => {
  const mk = (name, recommendation, agreement, superseded_by = null) =>
    ({ name, recommendation, ruling_agreement: agreement, superseded_by });
  // 同文:a/b 推荐文本归一同键
  const sameText = [
    mk("r1", "重试 https://x.example.com/feed (see #1);note", "overruled"),
    mk("r2", "重试 https://x.example.com/feed (see #2)", "overruled"), // 括注/尾数不同但归一同键
    mk("r3", "另一桩独立死因:auth wall", "agreed"), // 独立组,<2 不候选
  ];
  let out = detectCandidates(sameText);
  assert.equal(out.length, 1);
  assert.equal(out[0].cause_key, "同源:example", "共享源身份词优先命名(sourceTokens 首个共词);归一同键在并查集先已并组");
  assert.deepEqual(out[0].rulings, ["r1", "r2"]);
  assert.equal(out[0].ruling_agreement, "overruled");
  // 同源:推荐文不同但共享源身份词
  out = detectCandidates([
    mk("r1", "urlhaus.abuse.ch 落盘失败应重试一次", "agreed"),
    mk("r2", "urlhaus.abuse.ch 限流窗口应等待", "agreed"),
  ]);
  assert.equal(out.length, 1);
  assert.equal(out[0].cause_key, "同源:urlhaus");
  // superseded 链上被取代者不计数(谱系回声)
  out = detectCandidates([
    mk("r1", "死因 A 描述一致文本", "agreed"),
    mk("r2", "死因 A 描述一致文本", "agreed", "r3"),
  ]);
  assert.equal(out.length, 0, "被取代者不入组:仅 1 条 live <2");
  // 人裁不一致 = 不立项(判例未稳)
  out = detectCandidates([
    mk("r1", "一致文本若干内容", "agreed"),
    mk("r2", "一致文本若干内容", "overruled"),
  ]);
  assert.equal(out.length, 0);
  assert.deepEqual([...PROMOTION_GATES.map((g) => g.id)], ["machine_checkable", "falsifiable", "non_env_specific"]);
});

test("candidateText:JSON 文本(status=proposed 仅立项/三门槛 verdict=pending/谱系注记)", () => {
  const c = detectCandidates([
    { name: "r1", recommendation: "一致文本若干内容", ruling_agreement: "agreed", superseded_by: null },
    { name: "r2", recommendation: "一致文本若干内容", ruling_agreement: "agreed", superseded_by: null },
  ])[0];
  const doc = JSON.parse(candidateText(c, "2026-06-01T00:00:00Z"));
  assert.equal(doc.schema, 1);
  assert.equal(doc.status, "proposed", "仅立项:人裁采纳才入概念判例;检测器永不写判例区");
  assert.equal(doc.cause_key, c.cause_key);
  assert.deepEqual(doc.rulings, ["r1", "r2"]);
  assert.deepEqual(doc.gates.map((g) => g.verdict), ["pending", "pending", "pending"], "三门槛待人裁逐项核");
  assert.match(doc.note, /仅立项/);
});
