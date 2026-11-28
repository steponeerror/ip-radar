// spawn-contract.test.mjs — spawn 契约 env 表双向对拍(#607 票 A;selftest-contract.mjs
// 核心规矩「生产代码读到的每个 env 键都在契约表里」的承接件;原 selftest-contract 只被
// selftest.sh §11 调,票 C 删后本件是唯一机检面)。四条(2026-11-29 主会话裁决 ①–④):
// ①表本体不测内容,测「表与代码双向一致」;②扫描面=selftest-contract 原 17 个 pipeline-core
//   生产文件 + agent-v2 生产 .mjs(排除 tests/、bench/、evolve 供试线;清单写死并断言在场);
// ③表内每项真被读(豁免=显式豁免表:GH_TOKEN/OPS_PIPELINE/PI_CODING_AGENT_DIR/JINA_API_KEY,
//   各带理由,前三者 gh CLI/桥/外部自读,OPS_PIPELINE 桥已不读留作历史对照,票 C 裁去留);
// ④反向「代码读到的 OPS_*|ZAI_*|DOCS_ROOT|PRECEDENTS_DIR|LEDGER_FILE 点式读 ∈ 表」。
// 另钉防复活绊线:PI_BIN/RUN_PI_RAW_OUT 禁入表(已退役死引擎面)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const HERE = import.meta.dirname;
const OPS = path.resolve(HERE, "..", "..");
const CORE = path.join(OPS, "pipeline-core");
const { SPAWN_CONTRACT_ENV } = await import(path.join(CORE, "spawn-contract.mjs"));

// 扫描面清单(selftest-contract 原 17 文件 + v2 生产面;单侧移动文件名即红,逼同步本清单)
const PIPELINE_CORE_FILES = [
  "agent.mjs", "pipeline.mjs", "models.mjs", "pipeline/steps.mjs", "pipeline/gates.mjs", "pipeline/ops-items.mjs",
  "pipeline/budget.mjs", "pipeline/finding-exit.mjs", "pipeline/anchors.mjs", "pipeline/citation.mjs",
  "pipeline/discover-candidate.mjs", "pipeline/discovery-host.mjs", "pipeline/microprobes.mjs",
  "tools/shared.mjs", "tools/registry.mjs", "tools/measurement.mjs", "tools/breaker.mjs", "tools/queue-lock.mjs",
];
const V2_PROD_DIR = path.join(OPS, "agent-v2");
const listV2Prod = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
  const p = path.join(dir, e.name);
  if (e.isDirectory()) return e.name === "tests" || e.name === "bench" || e.name === "evolve" ? [] : listV2Prod(p);
  return e.name.endsWith(".mjs") ? [path.relative(OPS, p)] : [];
});
const V2_PROD_FILES = [...listV2Prod(V2_PROD_DIR)]; // run-health/run-discover 在 agent-v2/ 内,目录遍历已含

// 点式读法扫描(process.env.X / env.X / ctx.env.X 之 X ∈ OPS_*|ZAI_*|DOCS_ROOT|PRECEDENTS_DIR|LEDGER_FILE)
const INTEREST = /^(OPS_[A-Z0-9_]+|ZAI_[A-Z0-9_]+|DOCS_ROOT|PRECEDENTS_DIR|LEDGER_FILE|IP_RADAR_ALERT_URLS)$/;
function scanFile(rel) {
  const text = fs.readFileSync(path.join(OPS, rel), "utf8");
  const hits = new Set();
  const re = /\b(?:process\.env|env)\.([A-Za-z_][A-Za-z0-9_]*)/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (INTEREST.test(m[1])) hits.add(m[1]);
  }
  return hits;
}
const codeReads = new Map(); // 键 → [文件:行号]
for (const rel of [...PIPELINE_CORE_FILES.map((f) => path.join("pipeline-core", f)), ...V2_PROD_FILES]) {
  const p = path.join(OPS, rel);
  if (!fs.existsSync(p)) continue; // 断言清单在场在下方单测
  const text = fs.readFileSync(p, "utf8");
  const re = /\b(?:process\.env|env)\.([A-Za-z_][A-Za-z0-9_]*)/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (!INTEREST.test(m[1])) continue;
    const line = text.slice(0, m.index).split("\n").length;
    codeReads.set(m[1], [...(codeReads.get(m[1]) ?? []), `${rel}:${line}`]);
  }
}
// 点式扫描盲区补记:models.mjs:194 模板括号读 process.env[`OPS_MODEL_${round.toUpperCase()}`]
// (点式纪律只认点式读;本两键生产真读点在此,补入读点表防正向误报死键)
codeReads.set("OPS_MODEL_HEALTH", [...(codeReads.get("OPS_MODEL_HEALTH") ?? []), "pipeline-core/models.mjs:194"]);
codeReads.set("OPS_MODEL_DISCOVER", [...(codeReads.get("OPS_MODEL_DISCOVER") ?? []), "pipeline-core/models.mjs:194"]);
// 同盲区:models.mjs:184 envApiKeyAuth("Z.AI Coding CN API key", ["ZAI_CODING_CN_API_KEY"])
// 数组实名读(非点式)——同补记。
codeReads.set("ZAI_CODING_CN_API_KEY", [...(codeReads.get("ZAI_CODING_CN_API_KEY") ?? []), "pipeline-core/models.mjs:184"]);

test("扫描清单全部在场(清单漂移即红;tests/bench/evolve 排除面)", () => {
  for (const f of PIPELINE_CORE_FILES) assert.ok(fs.existsSync(path.join(CORE, f)), `pipeline-core/${f} 缺席`);
  assert.ok(V2_PROD_FILES.length >= 10, `v2 生产 .mjs 扫描面非空(实得 ${V2_PROD_FILES.length})`);
  assert.ok(V2_PROD_FILES.every((f) => !/agent-v2\/(tests|bench|evolve)\//.test(f)), "排除面生效");
  assert.ok(fs.existsSync(path.join(OPS, "agent-v2", "run-health.mjs")) && fs.existsSync(path.join(OPS, "agent-v2", "run-discover.mjs")));
});

test("反向:代码读到的契约域键 ⊆ 表(含表尾 7 键收口;带文件:行号留痕)", () => {
  const table = new Set(SPAWN_CONTRACT_ENV.map((r) => r.name));
  const missing = [...codeReads.keys()].filter((k) => !table.has(k));
  assert.deepEqual(missing, [], `表外读键(应入表或裁决豁免):${missing.map((k) => `${k} @ ${(codeReads.get(k) ?? []).join(",")}`).join("; ")}`);
  // 票 A 收口的 7 键真在表且 consumer 带 文件:行号(#607 契约收口,原表 v2 增键未回填)
  for (const k of ["OPS_DISCOVER_MONTHLY_CAP_CNY", "OPS_ADD_MAX_MODEL_CALLS", "OPS_ADD_WALL_CLOCK_S",
    "OPS_ADD_SPEND_CAP_CNY", "OPS_GITHUB_FRESHNESS_TTL_MS", "OPS_V2_CRASH_AFTER_PHASE", "OPS_V2_FAULT",
    "OPS_V2_DB", "OPS_ADD_PYTHON"]) {
    const row = SPAWN_CONTRACT_ENV.find((r) => r.name === k);
    assert.ok(row, `收口键 ${k} 在表`);
    assert.match(row.consumer, /:[0-9]+/, `收口键 ${k} consumer 带行号`);
    assert.match(row.consumer, /票 A 契约收口/);
    assert.ok(codeReads.has(k), `收口键 ${k} 真被生产代码读(读点:${(codeReads.get(k) ?? []).join(",")})`);
  }
});

test("正向:表内每项真被读(豁免表显式:GH_TOKEN/OPS_PIPELINE/PI_CODING_AGENT_DIR/JINA_API_KEY)", () => {
  const EXEMPT = Object.freeze({
    GH_TOKEN: "gh CLI 外部自读凭证(表内已注;tools.mjs 不读)",
    OPS_PIPELINE: "v1 桥 legacy 开关;v2 桥已不读,留作历史对照(票 C 裁去留)",
    PI_CODING_AGENT_DIR: "pi coding agent 外部自读(pi-web-access 面)",
    JINA_API_KEY: "pi-web-access 包外部自读(jina provider 可用性门)",
  });
  const table = new Set(SPAWN_CONTRACT_ENV.map((r) => r.name));
  const dead = [];
  for (const row of SPAWN_CONTRACT_ENV) {
    if (EXEMPT[row.name]) continue; // 豁免=显式带理由(裁决 ④),非静默跳过
    if (!codeReads.has(row.name)) dead.push(row.name);
  }
  assert.deepEqual(dead, [], `表内无人读(死键应删或入豁免表):${dead.join(",")}`);
  for (const k of Object.keys(EXEMPT)) assert.ok(table.has(k), `豁免键 ${k} 本身仍在表(表=详述点)`);
  // 防复活绊线:已退役死引擎的 fixture 面禁入表(2026-10-20 T3 删尽)
  for (const banned of ["PI_BIN", "RUN_PI_RAW_OUT"]) {
    assert.equal(table.has(banned), false, `${banned} 禁入表(死引擎面)`);
    assert.equal(codeReads.has(banned), false, `${banned} 生产代码零读`);
  }
});

test("表形状:47 行 name 唯一;行四字段(name/default/consumer/phase);原 40 行一字未动(diff 面由提交审;此处钉结构)", () => {
  const names = SPAWN_CONTRACT_ENV.map((r) => r.name);
  assert.equal(names.length, new Set(names).size, "表内无重复键");
  assert.equal(names.length, 50, `现值 50(原 41 含 PI_CODING_AGENT_DIR + 契约收口 9:7 键裁决清单 + OPS_V2_DB/OPS_ADD_PYTHON 扫描实测补);值漂移走单源定义文件纪律`);
  for (const row of SPAWN_CONTRACT_ENV) {
    for (const k of ["name", "default", "consumer", "phase"]) assert.ok(typeof row[k] === "string" && row[k], `行 ${row?.name} 缺 ${k}`);
    assert.ok(["import-time", "call-time"].includes(row.phase), `行 ${row.name} phase 闭集`);
  }
  // 逐字副本锚:表头 5 行注记 + 首键与 agent.mjs 原表首键同序(agent.mjs 票 C 删前,双源同序)
  const agentSrc = fs.readFileSync(path.join(CORE, "agent.mjs"), "utf8");
  const agentFirst = [...agentSrc.matchAll(/\{ name: "([A-Z0-9_]+)"/g)].map((m) => m[1]);
  assert.equal(names[0], agentFirst[0], "首键与 agent.mjs 原表同序(逐字副本锚)");
  assert.ok(agentSrc.includes("SPAWN_CONTRACT_ENV"), "agent.mjs 原表仍在场(票 C 删前双源)");
});
