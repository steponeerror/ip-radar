// health-probe-chain.test.mjs — v2 唯一从 PROBE 起跑跑到 CLOSE 的全链测试(#607 票 A;
// 设计稿 §2.1:删 golden-health-parity 前必须先补的洞——health-e2e/cron-launchers 都
// --from-phase TRIAGE,01/02 前置工件是手种的)。世界=golden-health-parity 同构桩
// (curl 桩/py-matrix 桩/fixture 判例树/抑制规则,三段桩字面量抄自 golden/cases.json,
// 见下方 CASE 注;票 C 删 golden/ 后本件字面量即真源),唯两处不同:
// ①锚巡检桩不 import 旧锚镜像件(已随 #559 票 C 删),测试里自带
//   小锚表(字面量,3 锚:2 clean + 1 reserved,行键与 anchors.py anchor_sweep 同词面);
// ②只跑新引擎 run-health.mjs 子进程,不对拍旧引擎、不 import pipeline.mjs(票 C 删旧面后
//   本测即全链真源)。断言:退出码 0;01-*/02-* 工件存在且形状对(名=artifacts.mjs 单源,
//   形=golden 断言同面,桩字面量已抄入本件);gates.json 十门全闭;09-budget.json 存在。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile as execFileCb } from "node:child_process";
import { promisify } from "node:util";

const execFile = promisify(execFileCb);
const V2 = path.resolve(import.meta.dirname, "..");
// 三段桩字面量(CASE),抄自旧判例集 pipeline_health_full_faux 例(原文件已随 #559 票 C 删)
// (stubs.curl_age_days / stubs.matrix / pipeline.rules 三段,2026-11-29 抄录,#607 票 A
// 评审必须改 3:原先模块装载时读 golden 文件,票 C 删 golden/ 后会在 import 阶段死;
// 抄录后本件不再 import golden 目录——票 C 删 golden 前 golden 仍是语义真源,本测红=逼同步)
const CASE = {
  stubs: {
    curl_age_days: [
      { match: "cinsscore", days: 220 },
      { match: "binarydefense", days: 210 },
      { match: "dshield", days: 200 },
      { match: "*", days: 30 },
    ],
    matrix: {
      exit_code: 0,
      counts: { violation: 0, pending: 0, agreement: 4 },
      layers: {
        truth: { status: "OK", members: 4, sampled: 4, notes: [] },
        infra: { status: "OK", members: 8, sampled: 8, notes: [] },
      },
      buckets: { violation: [], pending: [], agreement: [] },
    },
  },
  pipeline: {
    rules: {
      version: 1,
      rules: [
        {
          id: "R1", adopted: "2026-10-24", adopted_via: "item-fixture",
          match: { bucket: "frozen", url_shape: "*dshield.org*" },
          action: "suppress", note: "fixture:dshield 冻结读数为已知探测伪迹", review_at: "2027-01-24",
        },
      ],
    },
  },
};
const ROUND = "2026-06-01-0400-health"; // 健康例原字面(golden 同字面,#208 T2)
const FIXTURES = path.resolve(V2, "..", "pipeline-core", "fixtures", "pipeline");
const LIBSH = path.resolve(V2, "..", "pipeline-core", "lib.sh");

// 自带小锚表(票 A 摆脱 anchor-mirror 依赖;真源仍是 backend/ipdb/_eval/anchors.py,
// 全集对拍哨归 selftest.sh §14——本测只钉「锚巡检步在新引擎里接得通」)
const LOCAL_ANCHORS = [["8.8.8.8", "clean"], ["9.9.9.9", "clean"], ["10.0.0.1", "reserved"]];
// 行键与 G_ANCHOR_SWEEP 门机检面同词面(ip/expect/ok/reason/verdict/confidence/accusers/conflict)
const anchorRow = (ip, expect) => ({ ip, expect, ok: true, reason: null, verdict: "benign", confidence: 0, accusers: [], conflict: false });

// fixture 判例树(golden-health-parity writePrecedents 同源:A 命中检索词;B 闭集负例载体)
const PREC_A = "2026-06-01-golden-aggregator.md";
const writePrecedents = (dir) => {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, PREC_A),
    `---\nid: 2026-06-01-golden-aggregator\ndate: 2026-06-01\nsubject: fixture — 聚合器候选必须实测排他率\ncontext: >\n  聚合器形状候选,上游映射推断重叠不可信,\n  排他率必须实测(冻结门线外另议)。\nhuman_ruling: >\n  实测排他率 50.0%,推翻 REJECT,立项。\nreward:\n  hard_gates:\n    exclusive_rate: "50.0%"\n  ruling_agreement: overruled\n---\n\n正文检索词:聚合器 排他率 回声 冻结 违例。\n`);
  fs.writeFileSync(path.join(dir, "2026-06-02-golden-matrix-nolayer.md"),
    `---\nid: 2026-06-02-golden-matrix-nolayer\ndate: 2026-06-02\nsubject: fixture — 语义矩阵 NO-LAYER 层读数约定\ncontext: >\n  truth 层无取样资产时读数记 NO-LAYER,\n  摘要员如实提及不计入异常。\nhuman_ruling: >\n  认可约定。\nreward:\n  hard_gates: {}\n  ruling_agreement: agreed\n---\n\n正文:语义矩阵 NO-LAYER 层读数约定(零检索词命中样本)。\n`);
  fs.writeFileSync(path.join(dir, "_schema.md"), "schema 说明(注入排除面)。\n");
};

// stub 脚本(golden-health-parity stubCurl/stubPy 同型:CLI 边界替身,零网络)
const stubCurl = (rules) => `#!/usr/bin/env bash
url="\${@: -1}"
d=180; s=0
case "$url" in
${rules.map((r) => `  *${r.match}*) d=${r.days ?? 180}; s=${r.status ?? 0} ;;`).join("\n")}
esac
if (( s >= 400 )); then
  printf 'HTTP/1.1 %s stub\\r\\nContent-Length: 0\\r\\n\\r\\n' "$s"
  exit 0
fi
printf 'HTTP/1.1 200 OK\\r\\nLast-Modified: %s\\r\\nContent-Length: 4\\r\\n\\r\\n' \\
  "$(date -u -d "@$(( $(date +%s) - d * 86400 - 600 ))" '+%a, %d %b %Y %H:%M:%S GMT')"
exit 0
`;
const stubPy = (matrix, retention = null) => `#!/usr/bin/env bash
SWEEP_OK='${JSON.stringify({ kind: "anchor_sweep", anchors: LOCAL_ANCHORS, n_total: LOCAL_ANCHORS.length, n_fail: 0, failures: [],
  results: LOCAL_ANCHORS.map(([ip, expect]) => anchorRow(ip, expect)) }).replace(/'/g, "'\\''")}'
${retention ? `RETENTION='${JSON.stringify(retention).replace(/'/g, "'\\''")}'` : ""}
case " $* " in
  *--anchor-sweep*) printf '%s\\n' "$SWEEP_OK" ;;
${retention ? "  *ipdb._hashretention*status*) printf '%s\\n' \"$RETENTION\" ;;\n" : ""}  *) printf '%s\\n' '${JSON.stringify(matrix).replace(/'/g, "'\\''")}' ;;
esac
`;

// 十门名单(门契约逐字面自 gates.mjs GATE_SEQUENCE 的注册键序;此处手抄字面 = 对独立
// 全链测试零引擎 import 红线的取舍:门序漂移由 tests/gate-contract.test.mjs 钉,本测
// 只钉「这些门在真跑里全闭」。若 gate-contract 红而本测绿,以 gate-contract 为准查门面)
const TEN_GATES = ["G_PROBE", "G_VERIFY", "G_TRIAGE", "G_DISPATCH", "G_DEEP", "G_ITEMIZE", "G_SYNTH", "G_ANCHOR_SWEEP", "G_RETRO", "G_SAME_START_AUDIT", "G_CLOSE"]; // #479 乙:+G_SAME_START_AUDIT(RETRO 后 CLOSE 前;缺省关=旁路记录 pass=true 同名同数)

test("v2 全链 PROBE→CLOSE(run-health.mjs 子进程):工件形状/gates 十门全闭/09-budget", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-probe-chain-"));
  try {
    const docsRoot = path.join(tmp, "docs");
    const ops = path.join(docsRoot, "ops");
    writePrecedents(path.join(ops, "precedents"));
    fs.mkdirSync(path.join(ops, "rules"), { recursive: true });
    fs.writeFileSync(path.join(ops, "rules", "suppressions.json"), JSON.stringify(CASE.pipeline.rules, null, 2) + "\n");
    const stubDir = path.join(tmp, "stubs");
    fs.mkdirSync(stubDir, { recursive: true });
    const writeStub = (name, text) => { const p = path.join(stubDir, name); fs.writeFileSync(p, text); fs.chmodSync(p, 0o755); };
    writeStub("curl", stubCurl(CASE.stubs.curl_age_days));
    writeStub("py-matrix", stubPy(CASE.stubs.matrix,
      // #2000:retention_status 桩(rc 1 = 有要人看的源,是读数不算故障);
      // PROBE 接线断言 + 轮报告看一眼/逐源行断言见下方。
      { schema: 1, rc: 1, unavailable: null, ptr_epoch: 413,
        sources: [
          { name: "stub_src", state: "interrupted", keys_epoch: 413, archived_epoch: 413,
            lag_age_s: 0, round_at: "2026-05-31T20:00:00Z", round_age_s: 9000, owner_alive: false },
          { name: "ok_src", state: "synced", keys_epoch: 413, archived_epoch: 413,
            lag_age_s: 0, round_at: null, round_age_s: null, owner_alive: null }],
        lag_file: false, stats_match: true }));
    // #1046 H5 评审 P2-1:留档落后夹具(25 小时前 threatfox)——删掉 steps.mjs
    // PROBE 写 retention_lag 的接线,本用例应红(summary 缺键 / 报告缺行)。
    const lagDir = path.join(tmp, "lagdata", "hash-retention");
    fs.mkdirSync(lagDir, { recursive: true });
    // #1141:补一个 fails=2 的新鲜项(urlhaus,连败即报);threatfox 25h 旧格式夹具
    // 保持原样,兼作旧格式兜底兼容用例。
    fs.writeFileSync(path.join(lagDir, "_lag.json"), JSON.stringify({
      threatfox: { epoch: 3, at: new Date(Date.now() - 25 * 3600 * 1000).toISOString(), error: "boom" },
      urlhaus: { epoch: 9, at: new Date(Date.now() - 2 * 3600 * 1000).toISOString(),
        since: new Date(Date.now() - 2 * 3600 * 1000).toISOString(), fails: 2, error: "x" } }));
    const env = {
      ...process.env,
      DOCS_ROOT: docsRoot, PRECEDENTS_DIR: path.join(ops, "precedents"), LEDGER_FILE: path.join(ops, "ledger.md"),
      PATH: `${stubDir}:${process.env.PATH}`, OPS_EVAL_PY: path.join(stubDir, "py-matrix"), OPS_SWEEP_DRY_RUN: "1",
      OPS_DATA_DIR: path.join(tmp, "lagdata"),
    };
    // 全链子进程(缺省 PROBE 起;faux fixtures 显式;真 lib.sh extract_feed_urls 吃真 feeds.txt)
    const { stdout } = await execFile(process.execPath,
      [path.join(V2, "run-health.mjs"), ROUND, "--fixtures", FIXTURES, "--db", path.join(tmp, "v2.sqlite")],
      { env, maxBuffer: 32 * 1024 * 1024, cwd: path.resolve(V2, "..", "..") });
    const envelope = JSON.parse(stdout.trim().split("\n").filter((l) => l.startsWith("{")).pop());
    assert.equal(envelope.ok, true, `v2 全链应终态 ok(失败面可读):${JSON.stringify(envelope.error ?? envelope).slice(0, 400)}`);

    const dir = path.join(ops, "rounds", ROUND);
    const list = fs.readdirSync(dir);
    // 01-*:PROBE 两工件存在且形状对(名=artifacts.mjs 单源;断言面=golden 同面,桩字面量抄入本件)
    const probeSummary = JSON.parse(fs.readFileSync(path.join(dir, "01-probe-summary.json"), "utf8"));
    assert.ok(probeSummary.urls_n >= 30, `urls_n=${probeSummary.urls_n} ≥30(真 feeds.txt 清单)`);
    assert.ok(probeSummary.attempted_n >= 30);
    assert.equal(probeSummary.flags.length, 3, `冻结旗标 3 条(curl 桩 cinsscore/binarydefense/dshield 220/210/200 天)`);
    assert.equal(probeSummary.buckets.frozen, 3);
    assert.equal(probeSummary.matrix.ok, true);
    assert.equal(probeSummary.matrix.exit_code, 0);
    assert.equal(probeSummary.matrix.empty_scan, false, "#1554:非空扫摘要带 empty_scan=false");
    const probeMatrix = JSON.parse(fs.readFileSync(path.join(dir, "01-probe-matrix.json"), "utf8"));
    assert.equal(probeMatrix.exit_code, 0);
    assert.equal(probeMatrix.counts.violation, 0);
    assert.ok("layers" in probeMatrix && "buckets" in probeMatrix, "matrix 工件带 layers/buckets 面");
    assert.ok(fs.existsSync(path.join(dir, "01-probe-freshness.tsv")), "01-probe-freshness.tsv 落件");
    // #1046 H5 评审 P2-1:接线断言——PROBE 读 OPS_DATA_DIR 下的 _lag.json 写进 summary;
    assert.equal(probeSummary.retention_lag.file_present, true, "retention_lag 接线:file_present");
    assert.deepEqual(probeSummary.retention_lag.over_24h.sort(), ["threatfox", "urlhaus"],
      "retention_lag 接线:over_24h=[threatfox(旧格式 25h), urlhaus(#1141 连败新鲜项)]");
    // #2000:PROBE 调 retentionStatusCli 写 retention_status(py 桩回 interrupted+synced;
    // rc 1 = 读数非故障);报告要逐源行 + 结论档看一眼。
    assert.equal(probeSummary.retention_status.ok, true, "retention_status 接线:ok");
    assert.equal(probeSummary.retention_status.rc, 1, "retention_status 接线:rc 1 是读数");
    assert.deepEqual(probeSummary.retention_status.sources.map((s) => s.state).sort(), ["interrupted", "synced"],
      "retention_status 接线:逐源状态透传");
    // 02-*:VERIFY 三工件(survivors/suppressed/rules 快照)
    const survivors = JSON.parse(fs.readFileSync(path.join(dir, "02-verify-survivors.json"), "utf8"));
    assert.equal(survivors.survivors.length, 2, `幸存 2(cinsscore/binarydefense)`);
    const suppressed = JSON.parse(fs.readFileSync(path.join(dir, "02-verify-suppressed.json"), "utf8"));
    assert.equal(suppressed.suppressed[0].rule_id, "R1", `dshield 被 fixture R1 抑制`);
    assert.ok(fs.existsSync(path.join(dir, "02-verify-rules.json")), "02-verify-rules.json 轮次时点规则快照落件");
    // gates.json:十门全闭
    const gates = JSON.parse(fs.readFileSync(path.join(dir, "gates.json"), "utf8"));
    assert.equal(gates.round_id, ROUND);
    const got = gates.records.map((r) => r.name);
    assert.deepEqual([...new Set(got)].sort(), [...TEN_GATES].sort(), `门记录应十门齐:实得 ${got.join(",")}`);
    assert.equal(gates.records.length, TEN_GATES.length, "每门恰一记录(无旁路/无重评)");
    for (const r of gates.records) assert.equal(r.pass, true, `门 ${r.name} 应闭:reason=${r.reason}`);
    // 09-budget.json 存在且形状对(env 面=健康轮七旋钮;readings 在场)
    const budget = JSON.parse(fs.readFileSync(path.join(dir, "09-budget.json"), "utf8"));
    assert.equal(budget.round_id, ROUND);
    for (const k of ["OPS_PIPELINE_MAX_MODEL_CALLS", "OPS_PIPELINE_TOKEN_BUDGET", "OPS_PIPELINE_WALL_CLOCK_S",
      "OPS_PIPELINE_SPEND_CAP_CNY", "OPS_PIPELINE_MONTHLY_CAP_CNY", "OPS_PIPELINE_DUP_CALL_LIMIT"])
      assert.ok(Number.isFinite(budget.env[k]), `budget.env.${k} 在场`);
    assert.ok(budget.readings.usage && Number.isFinite(budget.readings.usage.totalTokens) && Number.isFinite(budget.readings.usage.cost)
      && Number.isFinite(budget.readings.model_calls) && Number.isFinite(budget.readings.wall_s)
      && Array.isArray(budget.readings.dup_top3), "budget.readings 形状(usage/model_calls/wall_s/dup_top3)——G_CLOSE 同面");
    // 下游能吃:05/06/07/08 工件全在(全链产面;单件形状由对应门机检,此处钉「存在」)
    for (const f of ["03-triage-hypotheses.json", "04-dispatch-bundles.json", "05-deep-verdicts.json",
      "06-itemize-manifest.json", "07-synth-report.md", "08-anchor-sweep.json"])
      assert.ok(fs.existsSync(path.join(dir, f)), `全链工件 ${f} 落件`);
    // #1046 H5 评审 P2-1:轮报告含留档落后行(渲染走 round-report healthWhatChecked;
    // 注:07-synth-report.md 本体=SYNTH 罐装文本,留档行在渲染轮报告件里——fix 批实测,
    // 断言对象改为 ops/packages/<roundId>.md,见工作日志偏离项)。
    const roundReport = fs.readFileSync(path.join(ops, "packages", `${ROUND}.md`), "utf8");
    assert.ok(roundReport.includes("哈希留档落后(连着失败或超过 24 小时)")
      && roundReport.includes("threatfox") && roundReport.includes("urlhaus"),
      "轮报告件应含留档落后行(threatfox + urlhaus,#1141 措辞)");
    // #2000:留档状态行(计数 + 中断逐源)+ 结论档看一眼(#1897 同口径:新事在手上
 // 不落「不用管」);计数行八桶数合到 N。
    assert.ok(roundReport.includes("哈希留档状态:读到 2 个源(落后 0、中断 1、进行过久 0、归档在途 0、宽限 0、纪元异常 0、键库定位不到 0、已同步 1)"),
      "轮报告件应含留档状态计数行(#2000)");
    assert.ok(roundReport.includes("哈希留档归档中断:stub_src"), "轮报告件应含中断逐源行(#2000)");
    assert.ok(roundReport.includes("看一眼"), "结论档应看一眼(#2000 留档状态要人看)");
    // 锚巡检走的是测试自带小锚表(3 锚全集投影)
    const sweep = JSON.parse(fs.readFileSync(path.join(dir, "08-anchor-sweep.json"), "utf8"));
    assert.equal(sweep.results.length, 3);
    assert.deepEqual(sweep.anchors, LOCAL_ANCHORS);
    // 信封相位序列含 ANCHOR_SWEEP done + finding 出口留痕(dry-run 零外发)
    const stageNames = envelope.pipeline.stages.map((s) => s.name);
    assert.ok(stageNames.includes("ANCHOR_SWEEP"), `信封相位含 ANCHOR_SWEEP:${stageNames.join(",")}`);
    assert.ok(envelope.pipeline.finding_exits, "finding 出口信封留痕在场(G_CLOSE #184 机检同面)");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ── 哈希留档落后读数(#1046 H5)──
// retentionLagReading = steps.mjs 导出的纯函数(PROBE 步内调用;OPS_DATA_DIR
// 侧 cron 已设 deploy/ops-cron-v2.sh:80)。报告行装配由 round-report.test.mjs 钉。
const { retentionLagReading } = await import(
  path.join(V2, "..", "pipeline-core", "pipeline", "steps.mjs"));

const H = 3600 * 1000;
const iso = (msAgo) => new Date(Date.now() - msAgo).toISOString().replace(/\.\d+Z$/, "Z");

// #1193 终审 P2:提前返回统一形状(带 sources/oldest_at,下游不用 rl?.over_24h);
const NO_LAG = { file_present: false, sources: [], over_24h: [], oldest_at: null };

test("retentionLagReading(#1046 H5):盘上无 _lag.json → file_present:false、PROBE 照常绿面", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ret-lag-"));
  try {
    // #1193 终审 P2:文件缺/解不开/顶层不是对象的返回形状与正常态同形
    // (sources/oldest_at 恒在,下游不用 optional chaining)
    assert.deepEqual(retentionLagReading(tmp), NO_LAG,
      "文件缺是正常态(最后一个落后源恢复后 clear_lag 删文件)");
    assert.deepEqual(retentionLagReading(undefined), NO_LAG,
      "OPS_DATA_DIR 未设 = 数据目录未知,同无登记(不抛)");
    fs.mkdirSync(path.join(tmp, "hash-retention"));
    fs.writeFileSync(path.join(tmp, "hash-retention", "_lag.json"), "not-json{");
    assert.deepEqual(retentionLagReading(tmp), NO_LAG,
      "解不开 = 无落后登记(不炸 PROBE)");
    fs.writeFileSync(path.join(tmp, "hash-retention", "_lag.json"), JSON.stringify([1, 2]));
    assert.deepEqual(retentionLagReading(tmp), NO_LAG,
      "顶层不是对象 = 无落后登记");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("retentionLagReading(#1193 终审 P2):读文件异常(权限错)→ read_error:true,不与正常态同形", () => {
  // 按「无证据即无话」:权限错至少在返回里带一个 read_error,别把
  // 「读不了」伪装成「没有登记」。仅 readFileSync 的异常计 read_error;
  // JSON 解不开/顶层不是对象仍是「无登记」(内容坏 ≠ 读不了)。
  if (process.platform === "win32") return; // chmod 000 在 Windows 不拦读
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ret-lag-"));
  try {
    fs.mkdirSync(path.join(tmp, "hash-retention"));
    const p = path.join(tmp, "hash-retention", "_lag.json");
    fs.writeFileSync(p, "{}");
    fs.chmodSync(p, 0o000);
    const r = retentionLagReading(tmp);
    assert.equal(r.read_error, true, "权限错必须带 read_error,不许伪装成无登记");
    assert.equal(r.file_present, false);
  } finally { fs.chmodSync(path.join(tmp, "hash-retention", "_lag.json"), 0o644); fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("retentionLagReading(#1046 H5):登记 25 小时前 → over_24h 含它(报告行由 round-report.test 钉)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ret-lag-"));
  try {
    fs.mkdirSync(path.join(tmp, "hash-retention"));
    fs.writeFileSync(path.join(tmp, "hash-retention", "_lag.json"), JSON.stringify({
      threatfox: { epoch: 3, at: iso(25 * H), error: "boom" },
      urlhaus: { epoch: 9, at: iso(30 * H), error: "x" },
    }));
    const r = retentionLagReading(tmp);
    assert.equal(r.file_present, true);
    assert.equal(r.sources.length, 2);
    assert.deepEqual(r.over_24h.sort(), ["threatfox", "urlhaus"]);
    assert.ok(r.oldest_at && r.oldest_at.endsWith("Z"), `oldest_at=${r.oldest_at}`);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("retentionLagReading(#1046 H5):登记 2 小时前 → 不进 over_24h(一次失败下一轮自愈不惊动报告)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ret-lag-"));
  try {
    fs.mkdirSync(path.join(tmp, "hash-retention"));
    fs.writeFileSync(path.join(tmp, "hash-retention", "_lag.json"), JSON.stringify({
      threatfox: { epoch: 3, at: iso(2 * H), error: "boom" },
    }));
    const r = retentionLagReading(tmp);
    assert.deepEqual(r.over_24h, []);
    assert.equal(r.file_present, true);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("retentionLagReading(#1046 H5):at 坏字符串 → 按「超时」计(证明不了它新,就当它老)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ret-lag-"));
  try {
    fs.mkdirSync(path.join(tmp, "hash-retention"));
    fs.writeFileSync(path.join(tmp, "hash-retention", "_lag.json"), JSON.stringify({
      threatfox: { epoch: 3, at: "not-a-date", error: "boom" },
    }));
    assert.deepEqual(retentionLagReading(tmp).over_24h, ["threatfox"]);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ── #1141:连着失败判法(fails ≥ 2 或 since 超 24 小时;旧格式兜底回 at 规则)──
test("retentionLagReading(#1141):fails=2 且 at/since 都新鲜 → 进 over_24h(连败即报)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ret-lag-"));
  try {
    fs.mkdirSync(path.join(tmp, "hash-retention"));
    fs.writeFileSync(path.join(tmp, "hash-retention", "_lag.json"), JSON.stringify({
      threatfox: { epoch: 3, at: iso(2 * H), since: iso(2 * H), fails: 2, error: "boom" },
    }));
    const r = retentionLagReading(tmp);
    assert.deepEqual(r.over_24h, ["threatfox"]);
    assert.equal(r.sources[0].fails, 2);
    assert.equal(r.sources[0].since, iso(2 * H));
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("retentionLagReading(#1141):fails=1 且 since 新鲜 → 不报(一次失败下一轮自愈不惊动报告)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ret-lag-"));
  try {
    fs.mkdirSync(path.join(tmp, "hash-retention"));
    fs.writeFileSync(path.join(tmp, "hash-retention", "_lag.json"), JSON.stringify({
      threatfox: { epoch: 3, at: iso(2 * H), since: iso(2 * H), fails: 1, error: "boom" },
    }));
    assert.deepEqual(retentionLagReading(tmp).over_24h, []);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// #1193 终审 P2:oldest_at 取 since 的最小值(报告行「最老登记」量的是
// 「落后了多久」,at 每次失败都刷新,连败源会显示最近一次失败时刻,和
// 「落后」对不上);旧格式项没有 since 才退回 at。
test("retentionLagReading(#1193):连败源 at 新鲜、since 老 → oldest_at 取 since", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ret-lag-"));
  try {
    fs.mkdirSync(path.join(tmp, "hash-retention"));
    const freshAt = iso(2 * H);    // 最近一次失败:2 小时前(新)
    const oldSince = iso(30 * H);  // 首败:30 小时前(老)
    fs.writeFileSync(path.join(tmp, "hash-retention", "_lag.json"), JSON.stringify({
      threatfox: { epoch: 3, at: freshAt, since: oldSince, fails: 3, error: "boom" },
    }));
    const r = retentionLagReading(tmp);
    assert.equal(r.over_24h.length, 1);
    assert.equal(r.oldest_at, oldSince, "最老登记必须是首败时刻,不是最近失败时刻");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("retentionLagReading(#1141):旧格式只有 at → 兜底回现行规则(25h 报、2h 不报)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ret-lag-"));
  try {
    fs.mkdirSync(path.join(tmp, "hash-retention"));
    fs.writeFileSync(path.join(tmp, "hash-retention", "_lag.json"), JSON.stringify({
      threatfox: { epoch: 3, at: iso(25 * H), error: "boom" },
      urlhaus: { epoch: 9, at: iso(2 * H), error: "x" },
    }));
    const r = retentionLagReading(tmp);
    assert.deepEqual(r.over_24h, ["threatfox"]);
    assert.equal(r.sources[0].since, null);
    assert.equal(r.sources[0].fails, null);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("retentionLagReading(#1141):since 25 小时前、fails=1 → 报(24 小时线对首败时刻生效)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ret-lag-"));
  try {
    fs.mkdirSync(path.join(tmp, "hash-retention"));
    fs.writeFileSync(path.join(tmp, "hash-retention", "_lag.json"), JSON.stringify({
      threatfox: { epoch: 3, at: iso(2 * H), since: iso(25 * H), fails: 1, error: "boom" },
    }));
    assert.deepEqual(retentionLagReading(tmp).over_24h, ["threatfox"]);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ── #1364:PROBE 两处直写收编 writeFileAtomic 文本形 ──
// matrix CLI 失败分支的字节面钉住:写入表达式一字不改(JSON.stringify(env,null,1),1 空格缩进、
// 无尾换行),走原子写后落盘内容与改前逐字节同、不留 .tmp。PROBE 不单独导出,真调用点经子进程
// 跑 runStage({name:"PROBE"});期望字节用同 env 下 matrixScanCli 的失败信封现算(桩确定性,同源
// 同表达式,「改前=writeFileSync(同表达式)」由表达式未变保证)。ok 分支字节面由上方全链用例钉。
test("PROBE matrix CLI 失败 → 01-probe-matrix.json 字节=JSON.stringify(env,null,1) 逐字节同(原子写收编),无 .tmp 残留", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-probe-matrix-fail-"));
  try {
    const stubDir = path.join(tmp, "stubs");
    fs.mkdirSync(stubDir, { recursive: true });
    const writeStub = (name, text) => { const p = path.join(stubDir, name); fs.writeFileSync(p, text); fs.chmodSync(p, 0o755); };
    writeStub("curl", stubCurl(CASE.stubs.curl_age_days)); // feed_freshness 照常出 TSV
    writeStub("py-bad", '#!/usr/bin/env bash\necho "stub-garbage-not-json" >&2\nexit 3\n'); // matrix CLI 裸失败
    const roundDir = path.join(tmp, "round");
    // 子进程:OPS_EVAL_PY/OPS_DATA_DIR 须在 import steps.mjs(shared.mjs import 期读 env)之前设
    const child = `
      process.env.OPS_EVAL_PY = ${JSON.stringify(path.join(stubDir, "py-bad"))};
      process.env.OPS_DATA_DIR = ${JSON.stringify(path.join(tmp, "lagdata"))};
      const fs = await import("node:fs");
      const { runStage } = await import(${JSON.stringify(path.resolve(V2, "..", "pipeline-core", "pipeline", "steps.mjs"))});
      const { matrixScanCli } = await import(${JSON.stringify(path.resolve(V2, "..", "pipeline-core", "tools.mjs"))});
      const dir = ${JSON.stringify(roundDir)};
      fs.mkdirSync(dir, { recursive: true });
      await runStage({ name: "PROBE", out: [] }, { dir, roundId: ${JSON.stringify(ROUND)}, env: process.env });
      const m = await matrixScanCli();
      const bytes = fs.readFileSync(fs.readdirSync(dir).filter((n) => n.startsWith("01-probe-matrix"))
        .map((n) => dir + "/" + n)[0]);
      console.log(JSON.stringify({
        ok: m.ok === false,
        equal: bytes.equals(Buffer.from(JSON.stringify(m.env, null, 1))),
        noTrailingNewline: bytes[bytes.length - 1] !== 0x0a,
        tmpLeft: fs.readdirSync(dir).filter((n) => n.endsWith(".tmp")),
        tsvPresent: fs.readdirSync(dir).some((n) => n.startsWith("01-probe-freshness")),
      }));
    `;
    const { stdout } = await execFile(process.execPath, ["-e", child],
      { env: { ...process.env, PATH: `${stubDir}:${process.env.PATH}` }, cwd: path.resolve(V2, "..", "..") });
    const r = JSON.parse(stdout.trim().split("\n").pop());
    assert.equal(r.ok, true, "matrixScanCli 应报失败信封(桩裸失败)");
    assert.equal(r.equal, true, "落盘字节与 JSON.stringify(env,null,1) 逐字节同(收编后表达式不变)");
    assert.equal(r.noTrailingNewline, true, "无尾换行(与改前 writeFileSync 字节同)");
    assert.deepEqual(r.tmpLeft, [], "不留 .tmp(原子写 rename 后无残留)");
    assert.equal(r.tsvPresent, true, "01-probe-freshness.tsv 照常落件(同批收编 writeFileAtomic)");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// #1554:空扫(四层全 NO-LAYER,#1497 令 CLI 退 3)走 PROBE 仍算读数不是故障,
// 但摘要 matrix 块要透出 empty_scan=true —— 上游 (#1497) 的告警不在管线面丢声。
test("PROBE matrix 空扫(rc 3)→ 摘要 matrix 块带 empty_scan=true,仍为读数信封", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-probe-matrix-empty-"));
  try {
    const stubDir = path.join(tmp, "stubs");
    fs.mkdirSync(stubDir, { recursive: true });
    const writeStub = (name, text) => { const p = path.join(stubDir, name); fs.writeFileSync(p, text); fs.chmodSync(p, 0o755); };
    writeStub("curl", stubCurl(CASE.stubs.curl_age_days));
    writeStub("py-matrix", stubPy({
      exit_code: 3, empty_scan: true,
      counts: { violation: 0, pending: 0, agreement: 0 },
      layers: { truth: { status: "NO-LAYER", members: 0, sampled: 0, notes: ["missing"] } },
      buckets: { violation: [], pending: [], agreement: [] },
    }));
    const roundDir = path.join(tmp, "round");
    const child = `
      process.env.OPS_EVAL_PY = ${JSON.stringify(path.join(stubDir, "py-matrix"))};
      process.env.OPS_DATA_DIR = ${JSON.stringify(path.join(tmp, "lagdata"))};
      const fs = await import("node:fs");
      const { runStage } = await import(${JSON.stringify(path.resolve(V2, "..", "pipeline-core", "pipeline", "steps.mjs"))});
      const dir = ${JSON.stringify(roundDir)};
      fs.mkdirSync(dir, { recursive: true });
      await runStage({ name: "PROBE", out: [] }, { dir, roundId: ${JSON.stringify(ROUND)}, env: process.env });
      const s = JSON.parse(fs.readFileSync(dir + "/01-probe-summary.json", "utf8"));
      console.log(JSON.stringify(s.matrix));
    `;
    const { stdout } = await execFile(process.execPath, ["-e", child],
      { env: { ...process.env, PATH: `${stubDir}:${process.env.PATH}` }, cwd: path.resolve(V2, "..", "..") });
    const matrix = JSON.parse(stdout.trim().split("\n").pop());
    assert.equal(matrix.ok, true, "rc 3 空扫仍是读数(带 exit_code 的有效 JSON)");
    assert.equal(matrix.exit_code, 3);
    assert.equal(matrix.empty_scan, true, "#1554:摘要 matrix 块透出 empty_scan=true");
    assert.equal(matrix.violation_n, 0);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
