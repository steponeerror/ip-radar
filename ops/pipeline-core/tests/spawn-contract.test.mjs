// spawn-contract.test.mjs — spawn 契约 env 表双向对拍(#607 票 A;selftest-contract.mjs
// 核心规矩「生产代码读到的每个 env 键都在契约表里」的承接件;原 selftest-contract 只被
// selftest.sh §11 调,#559 票 C 删 selftest/agent.mjs 后本件是唯一机检面,单源=spawn-contract.mjs)。四条(2026-11-29 主会话裁决 ①–④):
// ①表本体不测内容,测「表与代码双向一致」;②扫描面=15 个 pipeline-core
//   生产文件(#559 票 C:selftest-contract 原 17,删 agent.mjs/pipeline.mjs 后补接班的 pipeline/definitions.mjs)+ agent-v2 生产 .mjs(排除 tests/、bench/、evolve 供试线;清单写死并断言在场);
// ③表内每项真被读(豁免=显式豁免表:OPS_PIPELINE/PI_CODING_AGENT_DIR/JINA_API_KEY,
//   各带理由,均外部自读/桥已不读;GH_TOKEN 不豁免——enqueue-issues.mjs 自动开票预检真读,
//   2026-11-29 评审建议改 4 改准);
// ④反向「代码读到的 OPS_*|ZAI_*|DOCS_ROOT|PRECEDENTS_DIR|LEDGER_FILE 点式读 ∈ 表」。
// 另钉防复活绊线:PI_BIN/RUN_PI_RAW_OUT 禁入表(已退役死引擎面);下标读法词法面
// (process.env[·]/env[·] 形只出现在已知三文件)——点式扫描抓不到变量下标,新下标
// 读点必须入表或带理由更新哨兵清单(2026-11-29 评审必须改 2)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const HERE = import.meta.dirname;
const OPS = path.resolve(HERE, "..", "..");
const CORE = path.join(OPS, "pipeline-core");
const { SPAWN_CONTRACT_ENV } = await import(path.join(CORE, "spawn-contract.mjs"));

// 扫描面清单(selftest-contract 原 17 文件 + v2 生产面;单侧移动文件名即红,逼同步本清单)
const PIPELINE_CORE_FILES = [ // #559 票 C:agent.mjs/pipeline.mjs 已删,清单同步收缩(清单漂移即红)
  "pipeline/definitions.mjs", "models.mjs", "pipeline/steps.mjs", "pipeline/gates.mjs", "pipeline/ops-items.mjs",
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
const INTEREST = /^(OPS_[A-Z0-9_]+|ZAI_[A-Z0-9_]+|DOCS_ROOT|PRECEDENTS_DIR|LEDGER_FILE|IP_RADAR_ALERT_URLS|IP_RADAR_SAME_START_AUDIT)$/; // #479 乙:+审计开关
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
// 点式扫描盲区补记:models.mjs 的 OPS_MODEL_* 模板括号读 process.env[`OPS_MODEL_${round.toUpperCase()}`]
// (点式纪律只认点式读;本两键生产真读点在此,补入读点表防正向误报死键)
codeReads.set("OPS_MODEL_HEALTH", [...(codeReads.get("OPS_MODEL_HEALTH") ?? []), "pipeline-core/models.mjs:194"]);
codeReads.set("OPS_MODEL_DISCOVER", [...(codeReads.get("OPS_MODEL_DISCOVER") ?? []), "pipeline-core/models.mjs:194"]);
// 同盲区:models.mjs envApiKeyAuth("Z.AI Coding CN API key", ["ZAI_CODING_CN_API_KEY"])
// 数组实名读(非点式)——同补记。
codeReads.set("ZAI_CODING_CN_API_KEY", [...(codeReads.get("ZAI_CODING_CN_API_KEY") ?? []), "pipeline-core/models.mjs:184"]);
// 同盲区:变量下标读法(env[常量],非点式)——db-lock.mjs 两键,2026-11-29 评审必须改 2 补记。
codeReads.set("OPS_V2_DB_LOCK_HELD", [...(codeReads.get("OPS_V2_DB_LOCK_HELD") ?? []), "agent-v2/db-lock.mjs:154"]);
codeReads.set("OPS_V2_DB_LOCK_WAIT_S", [...(codeReads.get("OPS_V2_DB_LOCK_WAIT_S") ?? []), "agent-v2/db-lock.mjs:143"]);
// 契约域外实名读(点式扫描域不含,但表内已列须真被读):enqueue-issues.mjs runEnqueueIssueExit(#960 修批 S1
// 原行号已漂改函数名)两处 `env.GH_TOKEN ?? env.GITHUB_TOKEN`(自动面 no_token 预检 +
// 出口 skip 面)(缺席=降级 skip;GITHUB_TOKEN 不在 OPS_*|ZAI_* 契约域,
// Python 桥不放行,不另立行——2026-11-29 评审建议改 4 改准)。
codeReads.set("GH_TOKEN", [...(codeReads.get("GH_TOKEN") ?? []), "agent-v2/tools/enqueue-issues.mjs:531", "agent-v2/tools/enqueue-issues.mjs:347",
  "pipeline-core/tools/discovery.mjs:77"]); // 2026-12-08 起 web_read GitHub 直读自读(P1-2 githubTokenOf;tools/discovery.mjs 不在点式扫描清单内,盲区补记)

test("扫描清单全部在场(清单漂移即红;tests/bench/evolve 排除面)", () => {
  for (const f of PIPELINE_CORE_FILES) assert.ok(fs.existsSync(path.join(CORE, f)), `pipeline-core/${f} 缺席`);
  assert.ok(V2_PROD_FILES.length >= 10, `v2 生产 .mjs 扫描面非空(实得 ${V2_PROD_FILES.length})`);
  assert.ok(V2_PROD_FILES.every((f) => !/agent-v2\/(tests|bench|evolve)\//.test(f)), "排除面生效");
  assert.ok(fs.existsSync(path.join(OPS, "agent-v2", "run-health.mjs")) && fs.existsSync(path.join(OPS, "agent-v2", "run-discover.mjs")));
});

test("反向:代码读到的契约域键 ⊆ 表(含表尾 11 键收口;带文件:行号留痕)", () => {
  const table = new Set(SPAWN_CONTRACT_ENV.map((r) => r.name));
  const missing = [...codeReads.keys()].filter((k) => !table.has(k));
  assert.deepEqual(missing, [], `表外读键(应入表或裁决豁免):${missing.map((k) => `${k} @ ${(codeReads.get(k) ?? []).join(",")}`).join("; ")}`);
  // 票 A 收口的 11 键真在表且 consumer 带 文件:行号(#607 契约收口,原表 v2 增键未回填)
  for (const k of ["OPS_DISCOVER_MONTHLY_CAP_CNY", "OPS_ADD_MAX_MODEL_CALLS", "OPS_ADD_WALL_CLOCK_S",
    "OPS_ADD_SPEND_CAP_CNY", "OPS_GITHUB_FRESHNESS_TTL_MS", "OPS_V2_FAULT",
    "OPS_V2_DB", "OPS_ADD_PYTHON", "OPS_V2_DB_LOCK_HELD", "OPS_V2_DB_LOCK_WAIT_S"]) {
    const row = SPAWN_CONTRACT_ENV.find((r) => r.name === k);
    assert.ok(row, `收口键 ${k} 在表`);
    assert.match(row.consumer, /:[0-9]+/, `收口键 ${k} consumer 带行号`);
    assert.match(row.consumer, /票 A 契约收口/);
    assert.ok(codeReads.has(k), `收口键 ${k} 真被生产代码读(读点:${(codeReads.get(k) ?? []).join(",")})`);
  }
  // #1370:OPS_V2_CRASH_AFTER_PHASE 的消费点已挪文件(run-discover.mjs → run-discover-cli.mjs),
  // 旧行号全漂;改指函数名(crashHook / cliMain argv 装载),行号门会红——本键反考「不带行号」
  {
    const row = SPAWN_CONTRACT_ENV.find((r) => r.name === "OPS_V2_CRASH_AFTER_PHASE");
    assert.ok(row, "收口键 OPS_V2_CRASH_AFTER_PHASE 在表");
    assert.doesNotMatch(row.consumer, /:[0-9]+/, "consumer 不带行号(位置用函数名;#1370 证红=旧串带 :74/:622/:164/:154)");
    assert.match(row.consumer, /crashHook/, "消费点指函数名");
    assert.match(row.consumer, /票 A 契约收口/);
    assert.ok(codeReads.has("OPS_V2_CRASH_AFTER_PHASE"), "真被生产代码读");
  }
});

test("正向:表内每项真被读(豁免表显式:OPS_PIPELINE/PI_CODING_AGENT_DIR/JINA_API_KEY)", () => {
  const EXEMPT = Object.freeze({
    // #559 票 C 裁:OPS_PIPELINE 全仓零读点(旧引擎 pipeline.mjs/agent.mjs 已删),行留表=
    // 详述部署残留 env 面(服务器 env 里可能还带着),无活读点故入豁免。
    OPS_PIPELINE: "v1 引擎灰度开关已随 #559 退役,全仓零读点;行留表=部署残留 env 详述",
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

// 下标读法词法面(2026-11-29 评审必须改 2):点式扫描抓不到变量下标 env[KEY],今天的
// OPS_V2_DB_LOCK_HELD/WAIT_S 就是这么漏的——哨兵把「process.env[·]/env[·] 形出现面」钉成
// 已知三文件,新下标读点即红,逼入表或带理由更新本清单。注释行剥除后扫描(词法哨兵,粗粒度:
// 同行含 // 后半段不计;语义裁决归补记/表)。lookbehind 排除 b.env[·] 这类非 process-env 对象。
test("下标读法词法面:process.env[·]/env[·] 形只出现在已知三文件(新下标读点=契约域变更,须入表或更新哨兵)", () => {
  const stripComments = (text) => text.split("\n").map((l) => l.replace(/\/\/.*$/, "")).join("\n");
  const BRACKET_RE = /(?<![.\w])(?:process\.env|env)\[/g;
  const seen = {};
  for (const rel of [...PIPELINE_CORE_FILES.map((f) => path.join("pipeline-core", f)), ...V2_PROD_FILES]) {
    const p = path.join(OPS, rel);
    if (!fs.existsSync(p)) continue;
    const n = [...stripComments(fs.readFileSync(p, "utf8")).matchAll(BRACKET_RE)].length;
    if (n > 0) seen[rel] = n;
  }
  // 已知下标读面(2026-11-29 扫描实测,补记入 codeReads):models.mjs 模板键(OPS_MODEL_*),
  // db-lock.mjs 变量键(OPS_V2_DB_LOCK_*,143/154/158 三处),lock-proxy.mjs 代理摘标 delete
  // (写侧)+ #601 held 再入判别读(process.env[DB_LOCK_HELD_ENV]==="1" 一处,共 2)。
  assert.deepEqual(seen, {
    "pipeline-core/models.mjs": 1,
    "agent-v2/db-lock.mjs": 3,
    "agent-v2/lock-proxy.mjs": 2,
  }, "process.env[·] 下标读法面漂移:新读点须入契约表(或带理由入本哨兵清单)");
});

test("表形状:60 行 name 唯一(#479 乙 +2,#787 假钟缝 +1,#958 自动开票开关 +1,#1632 评审 P2 探活过期 +1,#1892 API key 探针站点 +1);行四字段(name/default/consumer/phase);单源=spawn-contract.mjs(旧 agent.mjs 双源已随 #559 删)", () => {
  const names = SPAWN_CONTRACT_ENV.map((r) => r.name);
  assert.equal(names.length, new Set(names).size, "表内无重复键");
  assert.equal(names.length, 60, `现值 60(原 41 含 PI_CODING_AGENT_DIR + 契约收口 11:7 键裁决清单 + OPS_V2_DB/OPS_ADD_PYTHON 点式扫描实测补 + OPS_V2_DB_LOCK_HELD/OPS_V2_DB_LOCK_WAIT_S 下标读法实测补 + #479 乙 IP_RADAR_SAME_START_AUDIT/OPS_SAME_START_AUDIT_TIMEOUT_MS + #479 修批 OPS_SAME_START_MAX_RAW_BYTES/OPS_ADD_AUDIT_MAX_RAW_BYTES + #787 OPS_V2_ROUND_ID_CLOCK_FILE 假钟文件缝(测试进程专用) + #958 OPS_DISCOVER_AUTO_ISSUE 发现轮自动开票开关 + #1632 评审 P2 OPS_BREAKER_PROBE_TIMEOUT_S half_open 探活过期 + #1892 OPS_HEALTH_SITE_URL API key 探针站点;值漂移走单源定义文件纪律`);
  for (const row of SPAWN_CONTRACT_ENV) {
    for (const k of ["name", "default", "consumer", "phase"]) assert.ok(typeof row[k] === "string" && row[k], `行 ${row?.name} 缺 ${k}`);
    assert.ok(["import-time", "call-time"].includes(row.phase), `行 ${row.name} phase 闭集`);
  }
  // #559 票 C:表首 N 行与旧 agent.mjs 原表的逐字同序双源锚随 agent.mjs 删除而退役——
  // spawn-contract.mjs 自此是唯一真源,表变更走单源定义文件纪律(本测只钉形状/唯一/四字段)。
});
