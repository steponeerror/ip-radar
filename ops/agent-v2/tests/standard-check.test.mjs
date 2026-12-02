// standard-check.test.mjs — 门挂点核对器(standard-check.mjs)19 例移植(#607 票 A;
// 原伞面 §13 门(selftest-standard.mjs,#559 票 C 已删;本件自此是唯一机检面)。全例纯内存 fixture
// (DI 注入 exists/readFile),零依赖零网络。机检语义=票 #181 + #304④:
// ①条文(#### X-n)缺门挂点字段/空挂点值 → FAIL ②挂点路径不存在(死锚)→ FAIL
// ③挂点 path#fragment 片段不在文件内 → FAIL ④原语组成 token 不在原语表(伪条目)→ FAIL
// ⑤建议区条目必须显式「类:建议」⑥条文体(#### X-n)不得进建议区
// ⑦原语表计数/状态词表/重名 ⑧标准答案条目同受门挂点律 ⑨docs/(嵌套仓)不得作门挂点(CI 缺席判例)
// ⑩#304④:根 AGENTS.md(本地不入库)引用路径存在性腿——在场校验/缺席跳过/抽取面宁少算。
import test from "node:test";
import assert from "node:assert/strict";
import { checkAgentsRefs, checkStandard, extractAgentPathRefs } from "../../pipeline-core/standard-check.mjs";

// ---- fixture 环境:内存文件系统 ----
const mkFs = (files) => ({
  exists: (p) => Object.prototype.hasOwnProperty.call(files, p),
  readFile: (p) => (Object.prototype.hasOwnProperty.call(files, p) ? files[p] : null),
});

// 合成有效典章(最小四层;primitiveCount 用 opts 覆写为 2)
const VALID_DOC = `# STANDARD.md — 合成有效样例

## 一、原语层(22 词)

| # | 原语 | 2026 出处 | 内部状态 | 内部锚 / 补课 |
|---|---|---|---|---|
| P1 | 转载去重 | swarm tax 2026-05 | 已有 | backend/ipdb/_logodds.py |
| P2 | 标准答案集 | Anthropic 2026-01 | 已有 | ops/pipeline-core/anchors-health.json |

## 二、条文层(首批两维)

### 评估回归维(E)

#### E-1 合成头条
- 主张:先写失败评测再动 agent。
- 原语组成:标准答案集;转载去重
- 门挂点:ops/pipeline-core/standard-check.mjs;ops/pipeline-core/pipeline/definitions.mjs#HEALTH_PIPELINE
- 判例链:web.dev 2026-01-29;ADR 0008

### 开发过程维(D)

#### D-1 合成开发条
- 主张:门全机检,留痕可回算。
- 原语组成:转载去重
- 门挂点:ops/pipeline-core/gates.mjs
- 判例链:promptfoo 2026-10-02

## 三、门挂点层

挂口族:CI/selftest/ops 轮门。

## 四、标准答案层(首批)

#### G-1 合成标准答案
- 主张:8.8.8.8 判 clean。
- 原语组成:标准答案集
- 门挂点:backend/ipdb/_eval/anchors.py
- 判例链:ADR 0008 决策3

## 五、建议区(无门挂点,显式标类)

- 类:建议 OTel 投影——轮次结果单外发词汇对齐(补课后转正)。
`;

const VALID_FILES = { // #559 票 C:夹具路径字面量换活文件(旧入口路径会命中退役验收 grep;锚词 HEALTH_PIPELINE 随定义表迁 definitions.mjs)
  "ops/pipeline-core/standard-check.mjs": "export {}",
  "ops/pipeline-core/pipeline/definitions.mjs": "export const HEALTH_PIPELINE = [];",
  "ops/pipeline-core/gates.mjs": "export {}",
  "ops/pipeline-core/anchors-health.json": "{}",
  "backend/ipdb/_eval/anchors.py": "ANCHORS = []",
};

const run = (doc, files = {}, opts = {}) =>
  checkStandard(doc, { root: "/repo", primitiveCount: 2, ...mkFs({ ...VALID_FILES, ...files }), ...opts });

// ---- 1. 绿样例:有效典章全过 ----
test("1 合成有效典章全绿(四层齐/挂点活/建议标类)", () => {
  const r = run(VALID_DOC);
  assert.equal(r.exitCode, 0, `意外 FAIL:${r.results.filter((x) => !x.ok).map((f) => f.msg).join(" | ")}`);
  assert.ok(r.results.every((x) => x.ok));
});

// ---- 2-5. 门挂点字段/死锚/fragment ----
test("2 空挂点条目被拒(门挂点值空)", () => {
  const r = run(VALID_DOC.replace("门挂点:ops/pipeline-core/standard-check.mjs;ops/pipeline-core/pipeline/definitions.mjs#HEALTH_PIPELINE", "门挂点:"));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("空挂点")));
});

test("3 缺门挂点字段被拒(条文无门=伪标准形态)", () => {
  const r = run(VALID_DOC.replace("- 门挂点:ops/pipeline-core/standard-check.mjs;ops/pipeline-core/pipeline/definitions.mjs#HEALTH_PIPELINE\n", ""));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("缺门挂点")));
});

test("4 死锚挂点被拒(文件不存在)", () => {
  const r = run(VALID_DOC.replace("ops/pipeline-core/gates.mjs", "ops/pipeline-core/never-lands.mjs"));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("死锚")));
});

test("5 死锚fragment被拒(文件在而锚词不在)", () => {
  const r = run(VALID_DOC.replace("ops/pipeline-core/pipeline/definitions.mjs#HEALTH_PIPELINE", "ops/pipeline-core/pipeline/definitions.mjs#NO_SUCH_CONST"));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("fragment")));
});

// ---- 6-8. 原语闭集/建议区形制 ----
test("6 伪条目被拒(原语组成表外词)", () => {
  const r = run(VALID_DOC.replace("原语组成:标准答案集;转载去重", "原语组成:标准答案集;未铸原语"));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("伪条目")));
});

test("7 建议区未标类被拒(无门挂点必须显式「类:建议」)", () => {
  const r = run(VALID_DOC.replace("- 类:建议 OTel 投影——轮次结果单外发词汇对齐(补课后转正)。", "- OTel 投影——轮次结果单外发词汇对齐。"));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("类:建议")));
});

test("8 条文体混入建议区被拒(挂不上门不得称条文)", () => {
  const r = run(VALID_DOC.replace(
    "- 类:建议 OTel 投影——轮次结果单外发词汇对齐(补课后转正)。",
    "#### E-9 藏进建议区的伪条文\n- 主张:绕过门挂点。\n- 原语组成:标准答案集\n- 判例链:无"));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("建议区")));
});

// ---- 9-11. 原语表计数/状态词表/重名 ----
test("9 原语计数闭集被钉(22 词 v0 冻结;缺行被拒)", () => {
  const r = run(VALID_DOC.replace("| P2 | 标准答案集 | Anthropic 2026-01 | 已有 | ops/pipeline-core/anchors-health.json |", ""));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("原语计数")));
});

test("10 原语状态词表被钉(已有/半缺/缺之外被拒)", () => {
  const r = run(VALID_DOC.replace("| P2 | 标准答案集 | Anthropic 2026-01 | 已有 |", "| P2 | 标准答案集 | Anthropic 2026-01 | 想要 |"));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("状态")));
});

test("11 原语重名被拒(一词一义)", () => {
  const r = run(VALID_DOC.replace("| P2 | 标准答案集 |", "| P2 | 转载去重 |"));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("重名")));
});

// ---- 12-14. 标准答案同律/嵌套仓拒/必备节 ----
test("12 标准答案条目缺门挂点被拒(G-1 同受门挂点律)", () => {
  const r = run(VALID_DOC.replace("- 门挂点:backend/ipdb/_eval/anchors.py\n- 判例链:ADR 0008 决策3", "- 判例链:ADR 0008 决策3"));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("G-1")));
});

test("13 嵌套 docs 仓路径作门挂点被拒(CI checkout 缺席判例)", () => {
  const r = run(VALID_DOC.replace("ops/pipeline-core/gates.mjs", "docs/adr/0008-golden-standard-four-layer.md"));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("docs/")));
});

test("14 必备节缺失被拒(建议区不得静默消失)", () => {
  const r = run(VALID_DOC.replace("## 五、建议区(无门挂点,显式标类)\n\n- 类:建议 OTel 投影——轮次结果单外发词汇对齐(补课后转正)。\n", ""));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("建议区")));
});

// ---- 15. 计数面 ----
test("15 计数面:条文3(2条文+1标准答案)/建议1,建议不冒充条文", () => {
  const r = run(VALID_DOC);
  assert.equal(r.counts.articles, 3);
  assert.equal(r.counts.advice, 1);
  assert.equal(r.counts.primitives, 2);
});

// ---- 16-19. #304④ AGENTS.md 引用路径腿 ----
test("16 agents-ref:绿例(引用全在场,含空格命令 span 不认)", () => {
  const doc = "探码先 `ops/pipeline-core/STANDARD.md`,任务链 `frontend/src/tasks/TaskProvider.tsx`,命令 `gh pr checks --watch` 勿轮询。";
  const r = checkAgentsRefs(doc, mkFs({ "ops/pipeline-core/STANDARD.md": "x", "frontend/src/tasks/TaskProvider.tsx": "x" }));
  assert.equal(r.exitCode, 0, r.results.filter((x) => !x.ok).map((f) => f.msg).join(" | "));
  assert.equal(r.counts.refs, 2);
});

test("17 agents-ref:死引用被拒(悬空引用非零退出)", () => {
  const r = checkAgentsRefs("挂点见 `ops/pipeline-core/never-lands.mjs`。", mkFs({}));
  assert.notEqual(r.exitCode, 0);
  assert.ok(r.results.some((x) => !x.ok && x.msg.includes("引用路径不存在")));
});

test("18 agents-ref:抽取面宁少算+去重(URL/家目录/绝对路径/带空格命令/单段目录不认)", () => {
  const doc = [
    "`https://ipradar.example.org` 与 `http://exa.ai` 不认;",
    "`~/.pi/agent/scripts/plain_lexicon.txt` 不认;",
    "`/api/version` 不认;",
    "`git worktree add .worktrees/t -b b origin/master` 不认(带空格整串命令);",
    "`dev/`、`reports/` 不认(单段目录引用,仓内仓外语义两可);",
    "`ops/pipeline-core/DESIGN.md` 认;`ops/pipeline-core/DESIGN.md` 去重后只计一次。",
  ].join("");
  const refs = extractAgentPathRefs(doc);
  assert.deepEqual(refs, ["ops/pipeline-core/DESIGN.md"]);
});

test("19 agents-ref:零引用恒绿(无话不算账)", () => {
  const r = checkAgentsRefs("纯文本无任何反引号。", mkFs({}));
  assert.equal(r.exitCode, 0);
  assert.equal(r.counts.refs, 0);
  assert.equal(r.results.length, 0);
});
