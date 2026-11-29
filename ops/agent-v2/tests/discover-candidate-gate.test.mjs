// discover-candidate-gate.test.mjs — 发现轮结构化候选面单元(#607 票 A;设计稿 §2.2:
// 被 T3 组建后 v2 测试零直测的共享模块)。三面:①形状校验(七键闭集/来源三员/两形指针);
// ②证据存在性(工件指针走 JSON-pointer/url 逐字在场;幽灵 URL/缺指针=丢+留痕);
// ③候选卡写口(action=PROPOSE,flock 路径,判重幂等,只写不动作)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = import.meta.dirname;
const M = await import(path.join(HERE, "../../pipeline-core/pipeline/discover-candidate.mjs"));
const {
  CANDIDATE_FIELDS, SOURCE_CHANNELS, CANDIDATE_MAX, CANDIDATE_ACTION,
  evidencePtrForm, validateCandidate, validateCandidates,
  resolveEvidencePtr, filterCandidatesByEvidence, candidateSourceSlug, appendCandidateCard,
} = M;

const okCand = (over = {}) => ({
  name: "Example Threat Feed", url: "https://example.com/feed.txt", source_channel: "web",
  quote: "该源覆盖 XX 族样本", evidence_ptr: "d2-shortlist.json#/candidates/0/quote",
  exclusivity_estimate: 0.3, notes: "发现轮候选卡", ...over,
});

// ① 形状校验
test("evidencePtrForm:artifact 形/url 形两形收,其余 null", () => {
  assert.equal(evidencePtrForm("d2-shortlist.json#/candidates/0"), "artifact");
  assert.equal(evidencePtrForm("https://x.example.com/a?b=1"), "url");
  assert.equal(evidencePtrForm("d2-shortlist.json"), null, "无 # 指针=拒(整工件指认无法对账)");
  assert.equal(evidencePtrForm("a/b.json#/x"), null, "路径分隔=拒(裸文件名)");
  assert.equal(evidencePtrForm("ftp://x"), null);
  assert.equal(evidencePtrForm("x".repeat(601)), null, "超 evidence_ptr 上限=null");
});

test("validateCandidate:七键闭集,未知键/缺键/闭集外/区间外各点名拒", () => {
  const no = (c) => { const r = validateCandidate(c); assert.equal(r.ok, false); assert.equal(r.code, "shape"); return r.reason; };
  assert.match(no({ ...okCand(), extra: 1 }), /未知键 extra/);
  assert.match(no({ ...okCand(), quote: undefined }), /quote 缺失/);
  assert.match(no({ ...okCand(), source_channel: "twitter" }), /source_channel 必须在闭集内/);
  assert.match(no({ ...okCand(), url: "not-a-url" }), /url 须 http\(s\) 形/);
  assert.match(no({ ...okCand(), exclusivity_estimate: 1.5 }), /exclusivity_estimate 须为 \[0,1\] 数/);
  assert.match(no(okCand({ name: "x".repeat(201) })), /name 超 200 字/);
  assert.match(no([]), /非数组对象/);
  // notes 可缺省;合法候选原样透传
  const { notes, ...withoutNotes } = okCand();
  const r = validateCandidate(withoutNotes);
  assert.equal(r.ok, true);
  assert.equal(r.candidate, withoutNotes);
  assert.deepEqual([...CANDIDATE_FIELDS].sort(), ["evidence_ptr", "exclusivity_estimate", "name", "notes", "quote", "source_channel", "url"]);
  assert.deepEqual([...SOURCE_CHANNELS].sort(), ["needs", "registry", "web"]);
});

test("validateCandidates:批面分拣 valid/dropped 留痕带 index+reason", () => {
  const good = okCand();
  const bad = okCand({ name: "" });
  const r = validateCandidates([good, bad, null]);
  assert.deepEqual(r.valid, [good]);
  assert.equal(r.dropped.length, 2);
  assert.equal(r.dropped[0].index, 1);
  assert.match(r.dropped[0].reason, /name 缺失/);
  assert.equal(r.dropped[1].index, 2);
});

// ② 证据存在性(纯函数,零 IO)
test("resolveEvidencePtr:artifact 指针走键/下标(~0/~1 转义),url 形逐字在场", () => {
  const artifacts = { "d2-shortlist.json": { candidates: [{ quote: "a/b ~0 特殊字符" }], urls: ["https://live.example.com/x"] } };
  assert.deepEqual(resolveEvidencePtr("d2-shortlist.json#/candidates/0", artifacts), { ok: true, value: { quote: "a/b ~0 特殊字符" } });
  assert.equal(resolveEvidencePtr("d2-shortlist.json#/candidates/9", artifacts).ok, false, "数组下标不在场");
  assert.equal(resolveEvidencePtr("d2-shortlist.json#/nope", artifacts).ok, false, "键不在场");
  assert.equal(resolveEvidencePtr("absent.json#/x", artifacts).ok, false, "工件不在集合");
  assert.equal(resolveEvidencePtr("https://live.example.com/x", artifacts).ok, true, "URL 逐字在场");
  assert.equal(resolveEvidencePtr("https://live.example.com/x", artifacts).value, undefined, "url 形无 value(只证在场)");
  assert.equal(resolveEvidencePtr("https://ghost.example.com/y", artifacts).ok, false, "幽灵 URL(不在场)");
  assert.equal(resolveEvidencePtr("https://live.example.com", artifacts).ok, false, "半真 URL 前缀≠在场(深度逐字搜)");
  assert.match(resolveEvidencePtr("garbage", artifacts).reason, /形状坏/);
});

test("filterCandidatesByEvidence:证据不在场=丢+留痕(只丢不修,宁少算)", () => {
  const live = okCand();
  const ghost = okCand({ name: "Ghost", evidence_ptr: "https://ghost.example.com/y" });
  const r = filterCandidatesByEvidence([live, ghost], {
    "d2-shortlist.json": { candidates: [{ quote: live.quote }] },
  });
  assert.deepEqual(r.kept, [live]);
  assert.equal(r.dropped.length, 1);
  assert.equal(r.dropped[0].name, "Ghost");
  assert.equal(r.dropped[0].evidence_ptr, "https://ghost.example.com/y");
  assert.match(r.dropped[0].reason, /未在给定工件集合逐字在场/);
});

// ③ 候选卡写口(真 flock 子进程;判重幂等)
test("appendCandidateCard:PROPOSE 卡行落 queue.md,同候选重提案=dedup 幂等", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-candcard-"));
  try {
    const queueFile = path.join(dir, "queue.md");
    const first = await appendCandidateCard(okCand(), { round: "2026-06-01-0900-discover", queueFile });
    assert.equal(first.ok, true);
    assert.equal(first.appended, true);
    const text = fs.readFileSync(queueFile, "utf8");
    assert.match(text, /^\| 日期 \| 轮次 \| action \| source \| predicate \| evidence \| vetoable \|/m, "冻结表头首建");
    assert.match(text, /\| 2026-\d\d-\d\d \| 2026-06-01-0900-discover \| PROPOSE \| example_com_[0-9a-f]{6} \| — \| /);
    assert.match(text, /是\(否决=删除本行\) \|/);
    assert.match(text, /candidate:name=/, "evidence 面=指针卡字段(call_id=candidate)");
    const again = await appendCandidateCard(okCand(), { round: "2026-06-01-0900-discover", queueFile });
    assert.equal(again.ok, true);
    assert.equal(again.dedup, true, "同 action+source 判重跳过(跨轮幂等)");
    assert.equal(fs.readFileSync(queueFile, "utf8").split("\n").filter((l) => l.includes("| PROPOSE |")).length, 1);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("appendCandidateCard:形状坏候选零写;round/queueFile 缺=shape 拒", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-candcard-bad-"));
  try {
    const queueFile = path.join(dir, "queue.md");
    const r = await appendCandidateCard(okCand({ evidence_ptr: "garbage" }), { round: "r", queueFile });
    assert.equal(r.ok, false);
    assert.match(r.reason, /候选卡拒写\(形状\)/);
    assert.equal(fs.existsSync(queueFile), false, "坏候选零写(连表头都不落)");
    assert.equal((await appendCandidateCard(okCand(), { queueFile })).ok, false, "round 缺失");
    assert.equal((await appendCandidateCard(okCand(), { round: "r" })).ok, false, "queueFile 缺失");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("candidateSourceSlug:host slug + url md5 前 6(同 host 异 url 不互撞)", () => {
  const a = candidateSourceSlug("https://www.Example.com/feed.txt");
  const b = candidateSourceSlug("https://www.example.com/other.xml");
  const c = candidateSourceSlug("https://evil.example.com/feed.txt");
  assert.match(a, /^(www_)?example_com_[0-9a-f]{6}$/);
  assert.notEqual(a, b, "同 host 异 url 候选不互撞(判重键=action+source)");
  assert.notEqual(a, c);
  assert.notEqual(candidateSourceSlug("https://example.com/feed.txt"), a, "url 变体(hash 输入)=新 slug");
});

// ── 引文回引面(citation.mjs,sp:2414/:2436 迁移;与 T3 侧同件消费)──────────
const CIT = await import(path.join(HERE, "../../pipeline-core/pipeline/citation.mjs"));

// sp:2414 三负例(spanMatcher 逐字律+URL 边界律)
test("spanMatcher:幽灵 URL/半真 URL(前缀/超集)/改写引文即拒;逐字在处+URL 定界在场才过", () => {
  const ev = "扫描结果参考 https://live.example.com/a 覆盖面与 2026-06-01 快照一致";
  assert.equal(CIT.spanMatcher("https://live.example.com/a", ev), true, "逐字+URL 两侧非 URL 续字符=合法回引");
  assert.equal(CIT.spanMatcher("https://ghost.example.com/z", ev), false, "幽灵 URL(不在证据面)");
  assert.equal(CIT.spanMatcher("https://live.example.com", ev), false, "半真 URL:前缀子串非定界在场");
  assert.equal(CIT.spanMatcher("https://live.example.com/a/b", ev), false, "半真 URL:超集拼尾段");
  assert.equal(CIT.spanMatcher("与 2026-06-01 快照一致。", ev), false, "标点改写(证据面是半角逗点非句号处断言不同串)");
  assert.equal(CIT.spanMatcher("", ev), false);
  assert.equal(CIT.spanMatcher("覆盖面与 2026-06-01 快照一致", ev), true, "非 URL 纯文本逐字段合法");
  assert.equal(CIT.spanMatcher(null, ev), false);
});

// sp:2436 三形(scan 透传/artifact/url)
test("scanEvidenceFace:透传指针/工件形(须指 d1-scan.json)/URL 逐字在场三形;非候选宇宙拒", () => {
  const scan = { candidates: [
    { name: "needs-行", evidence_ptr: "NEEDS.md:L14", text: "缺口行原文快照" },
    { name: "registry 面", evidence_ptr: "backend/ipdb/_sources/x.py", meta: { slug: "x" } },
    { name: "web 面", evidence_ptr: "https://web.example.com/page" },
  ] };
  // ① 透传形:条目 evidence_ptr 逐字等于 ptr
  const s1 = CIT.scanEvidenceFace(scan, "NEEDS.md:L14");
  assert.equal(s1.ok, true);
  assert.equal(s1.text, "缺口行原文快照", "带 text 条目=原文行优先");
  // ② 工件形:d1-scan.json#/candidates/N;容器值=canonicalJson 面
  const s2 = CIT.scanEvidenceFace(scan, "d1-scan.json#/candidates/1");
  assert.equal(s2.ok, true);
  assert.match(s2.text, /registry 面/, "容器条目面=canonicalJson 键序稳定化");
  assert.equal(CIT.scanEvidenceFace(scan, "other.json#/a").ok, false, "工件形只许指 d1-scan.json");
  assert.equal(CIT.scanEvidenceFace(scan, "d1-scan.json#/candidates/9").ok, false, "指针不在场");
  // ③ URL 形:宇宙条目内逐字在场
  const s3 = CIT.scanEvidenceFace(scan, "https://web.example.com/page");
  assert.equal(s3.ok, true);
  assert.equal(CIT.scanEvidenceFace(scan, "https://ghost.example.com/x").ok, false, "幽灵 URL 拒");
  assert.equal(CIT.scanEvidenceFace(null, "NEEDS.md:L14").ok, false, "非候选宇宙拒");
  assert.equal(CIT.scanEvidenceFace(scan, "").ok, false);
});

test("transcriptPtrCall/benchTranscriptFace/canonicalJson:转录指针第四证据面(call_/c- 两形;未知 call_id 拒)", () => {
  assert.equal(CIT.transcriptPtrCall("d2-shortlist-transcript.jsonl:call/abcd1234ef56"), "abcd1234ef56");
  assert.equal(CIT.transcriptPtrCall("d2-shortlist-transcript.jsonl:call/c-deadbeef01"), "c-deadbeef01", "call_id 的 c- 词面在 call/ 之后(指针形只有 call/<id> 一形)");
  assert.equal(CIT.transcriptPtrCall("garbage"), null);
  const rows = [
    { type: "registry_seed", call_id: "call_abcd1234ef56", text: "搜索 q → 2 条\n- r1", sc: { ok: true, total: 2 } },
    { type: "input", call_id: "x", text: "用户输入行非工具证据" },
  ];
  const f = CIT.benchTranscriptFace(rows, "d2-shortlist-transcript.jsonl:call/abcd1234ef56");
  assert.equal(f.ok, true);
  assert.match(f.text, /搜索/);
  assert.equal(CIT.benchTranscriptFace(rows, "d2-shortlist-transcript.jsonl:call/000000000000").ok, false, "未知 call_id 拒(无对应工具转录行)");
  assert.match(CIT.benchTranscriptFace(rows, "junk").reason, /转录指针形外/);
  // canonicalJson 键序稳定(同对象异键序同字节)
  assert.equal(CIT.canonicalJson({ b: 1, a: [2, { y: 1, x: null }] }), CIT.canonicalJson({ a: [2, { x: null, y: 1 }], b: 1 }));
});
