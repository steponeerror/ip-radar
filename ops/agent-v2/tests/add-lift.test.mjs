// add-lift.test.mjs — 手动加源 lift 工具链纯函数面 + CLI 用法面(#375 封存件;lift 测试自
// fleet.test.mjs 逐字节迁移,驱动器单测——队列轮询/完成判据/状态机/CLI 空转/lark 稿——随
// run-fleet.mjs 退役删除)。
// 覆盖:lift 文本变换(手册附录源表行/rrsi 劈分钉/critic 针数钉/发现冒烟计数钉/计数同步单源化(#1075
// 步骤 6:bump* 退役,计数走 scripts/check_source_counts.py --fix)/
// roster 快照行幂等)——全部「恰一命中」fail-closed;变换同时拿真仓件做只读回归钉(钉面漂移=
// 先红在此,不是真跑轮时)。#437 两条:①钉注同步保留原出处注、只追加「<日期> 再冻结」;②lift 是
// 手动流程(#375 起 fleet 驱动器退役),模板措辞不写退役词与「自动 lift」——纯函数面钉输出,
// runLift 内联模板(无纯函数面)钉源码文本。CLI 面:无参 usage 退出码 2;--help 可跑(usage() 律:
// 同 run-fleet 惯例 --help 与用法错同码);--source/--round-id 形状执法。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { spawn, spawnSync } from "node:child_process";
import {
  insertSourceRow, syncRrsiSplitPins, syncRrsiDomainPin, bumpDiscoverySmokePin, insertSnapshotRow,
  changelogEntries, composePrBody, roundStemOf, setFrozenFlag,
  countManifestRows, bumpEfuBaseline, FEEDS_MANIFEST, LiftError,
  MANUAL_SOURCE_SECTION_OF, MANUAL_SOURCE_ZH_SECTION_OF,
} from "../add-lift.mjs";
import { mainCheckoutRoot } from "../bench/leak-check.mjs";

const HERE = import.meta.dirname;
const REPO = path.resolve(HERE, "..", "..", "..");
const read = (p) => fs.readFileSync(path.join(REPO, p), "utf8");

// ── #1075 步骤 6:计数同步单源化——bump* 五函数退役,计数改走 scripts/check_source_counts.py --fix
//    (读数口径单源;lift 第 3 步顺序=先插手册源表行再跑 --fix,否则「源表名单与登记表不符」红)──
const DOC_FILES_FIXTURE = [
  "README.md", "README.zh-CN.md", "doc/MANUAL.md", "doc/MANUAL.zh-CN.md", "doc/CONTEXT.md", "doc/GLOSSARY.md",
  "assets/social-preview.svg", "assets/diagrams/pipeline.svg", "assets/diagrams/pipeline.zh-CN.svg",
];
// 卡 2 U2b(#2029):冒烟计数钉与两张 metadata 快照由 --fix 同步,夹具树也要有这三份
// (与 scripts/check_source_counts.py 的 PIN_FILES 同一名单;第三个是 U3 申报名单,一并拷)
const PIN_FILES_FIXTURE = [
  "backend/tests/sources/test_b_family_url_filename_guard.py",
  "backend/tests/core/test_metadata_derivation.py",
  "backend/tests/sources/test_infra_noise_filter.py",
];

test("计数同步单源化(#1075 步骤 6):bump* 五函数退役;runLift 第 3 步改走 check_source_counts.py --fix(先插源表行后 --fix)", () => {
  const src = read("ops/agent-v2/add-lift.mjs");
  for (const fn of ["bumpReadmeCount", "bumpReadmeZhCount", "bumpManualCounts", "bumpManualImageAlt", "bumpManualZhCounts"])
    assert.ok(!src.includes(`function ${fn}`), `${fn} 应已退役`);
  assert.ok(src.includes("check_source_counts.py"), "runLift 第 3 步应调计数脚本");
  assert.ok(src.indexOf('edit("doc/MANUAL.md"') < src.indexOf('check_source_counts.py"), "--fix"'), "先插源表行后跑 --fix(顺序单源;锚第 3 步 exec 行,绕开头注提及)");
  assert.ok(src.indexOf("render_readme_diagrams.mjs") > 0 && src.indexOf("render_readme_diagrams.mjs") < src.indexOf('check_source_counts.py"), "--fix"'), "示意图先重出再跑 --fix(#1075 修批 P1-2:SVG 生成物,--fix 只核不改)");
});

test("check_source_counts.py --fix(#1075 步骤 6):临时仓树加假源类,先补手册源表行再 --fix,四文档计数被改对", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "counts-fix-"));
  try {
    fs.mkdirSync(path.join(root, "backend", "ipdb"), { recursive: true });
    fs.cpSync(path.join(REPO, "backend", "ipdb", "_sources"), path.join(root, "backend", "ipdb", "_sources"), { recursive: true });
    fs.cpSync(path.join(REPO, "backend", "ipdb", "_tokens.py"), path.join(root, "backend", "ipdb", "_tokens.py"));
    // #1798 T2 批 1:10 源已迁 sources.d 声明,登记表面 = _sources/*.py + sources.d/*.yaml;
    // 夹具不拷声明目录则派生公开数少 10,SVG 钉值与 --fix 计数全歪。
    fs.cpSync(path.join(REPO, "backend", "ipdb", "sources.d"), path.join(root, "backend", "ipdb", "sources.d"), { recursive: true });
    for (const rel of DOC_FILES_FIXTURE) {
      const dst = path.join(root, rel);
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.cpSync(path.join(REPO, rel), dst);
    }
    for (const rel of PIN_FILES_FIXTURE) {
      const dst = path.join(root, rel);
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.cpSync(path.join(REPO, rel), dst);
    }
    // 卡 2 U2b:钉面派生要 category/reliability/infra_noise_filter 三个字面量都在类体
    fs.writeFileSync(path.join(root, "backend", "ipdb", "_sources", "zz_fake_test_src.py"),
      'class ZzFakeTestSrc:\n    name = "zz_fake_test_src"\n    fields = ["ip"]\n    category = "threat"\n    reliability = 0.5\n    infra_noise_filter = False\n');
    // 卡 2 U3:假源开关为 False → 申报名单不该被 --fix 碰;修前先取字节快照
    const declRel = PIN_FILES_FIXTURE[2];
    const declBefore = fs.readFileSync(path.join(root, declRel), "utf8");
    const before = Object.fromEntries(["README.md", "README.zh-CN.md", "doc/MANUAL.md", "doc/MANUAL.zh-CN.md", "doc/GLOSSARY.md"]
      .map((r) => [r, fs.readFileSync(path.join(root, r), "utf8")]));
    // lift 第 3 步顺序:先插手册源表行(计数脚本核「源表名单与登记表一致」,缺行=红)
    const row = "| zz_fake_test_src | [f](u) | fixture | |";
    for (const [rel, sections] of [["doc/MANUAL.md", MANUAL_SOURCE_SECTION_OF], ["doc/MANUAL.zh-CN.md", MANUAL_SOURCE_ZH_SECTION_OF]])
      fs.writeFileSync(path.join(root, rel), insertSourceRow(before[rel], sections.threat, row));
    // README 管线图 alt 行文「ingest: N public sources」「公开情报源 N 个 →」已入自动面
    // (#1075 修批2:_CHECKS 加两腿,public_total)——夹具不再预改,第一次 --fix 就该跑绿;
    // 残留旧数时 --fix 退出 1 开「人手」清单,fail-closed。
    const countsJson = spawnSync("python3",
      [path.join(REPO, "scripts", "check_source_counts.py"), "--json", "--root", root],
      { encoding: "utf8", timeout: 120_000, maxBuffer: 32 * 1024 * 1024 });
    assert.equal(countsJson.status, 0, countsJson.stderr);
    fs.writeFileSync(path.join(root, "counts.json"), countsJson.stdout);
    const rr = spawnSync(process.execPath,
      [path.join(REPO, "scripts", "render_readme_diagrams.mjs"), "--counts", path.join(root, "counts.json")],
      { encoding: "utf8", env: { ...process.env, IPRADAR_DIAGRAMS_OUT: path.join(root, "assets", "diagrams") },
        timeout: 60_000, maxBuffer: 16 * 1024 * 1024 });
    assert.equal(rr.status, 0, rr.stderr);
    // #1177:钉随真仓 README 现值走;卡 2 U2b(Q26):写死的数字退役,吃 counts.json 现算值
    const counts = JSON.parse(countsJson.stdout);
    assert.ok(fs.readFileSync(path.join(root, "assets", "diagrams", "pipeline.svg"), "utf8")
      .includes(`${counts.public_total} public sources`),
      "重出后的示意图吃新派生数(public_total 取自 counts.json,不再写死)");
    const runFix = () => spawnSync("python3", [path.join(REPO, "scripts", "check_source_counts.py"), "--fix", "--root", root],
      { encoding: "utf8", timeout: 120_000, maxBuffer: 32 * 1024 * 1024 });
    const r = runFix();
    assert.equal(r.status, 0, `--fix 红(尾 40 行):\n${String((r.stdout ?? "") + (r.stderr ?? "")).split("\n").slice(-40).join("\n")}`);
    const after = (rel) => fs.readFileSync(path.join(root, rel), "utf8");
    const m0 = before["README.md"].match(/Pull (\d+) public sources/);
    assert.ok(after("README.md").includes(`Pull ${Number(m0[1]) + 1} public sources`), "README 源数 +1");
    const z0 = before["README.zh-CN.md"].match(/把 (\d+) 个公开情报源搬回家/);
    assert.ok(after("README.zh-CN.md").includes(`把 ${Number(z0[1]) + 1} 个公开情报源搬回家`), "README.zh 源数 +1");
    const k0 = before["doc/MANUAL.md"].match(/keyless feed \((\d+) of the (\d+) sources\)/);
    assert.ok(after("doc/MANUAL.md").includes(`(${Number(k0[1]) + 1} of the ${Number(k0[2]) + 1} sources)`), "MANUAL 首启计数 +1/+1(假源 keyless)");
    const k1 = before["doc/MANUAL.zh-CN.md"].match(/（(\d+) 个源中的 (\d+) 个）/);
    assert.ok(after("doc/MANUAL.zh-CN.md").includes(`（${Number(k1[1]) + 1} 个源中的 ${Number(k1[2]) + 1} 个）`), "MANUAL.zh 首启计数 +1/+1");
    assert.notEqual(after("doc/GLOSSARY.md"), before["doc/GLOSSARY.md"], "GLOSSARY 计数面被改");
    // 卡 2 U2b(#2029):钉面由 --fix 同步——冒烟计数钉 +1,两张快照补假源行
    const smokeRel = PIN_FILES_FIXTURE[0], snapRel = PIN_FILES_FIXTURE[1];
    // 修前值从 REPO 取(夹具是逐字拷贝;runFix 已经跑过,root 里的钉是修后值)
    const smokeBeforeMatch = fs.readFileSync(path.join(REPO, smokeRel), "utf8").match(/assert len\(sources\) == (\d+)/);
    assert.ok(smokeBeforeMatch, "发现冒烟计数钉在场");
    const smokeBefore = Number(smokeBeforeMatch[1]);
    assert.ok(after(smokeRel).includes(`assert len(sources) == ${smokeBefore + 1}`), "冒烟计数钉被 --fix 同步(现值+1)");
    const metaAfter = after(snapRel);
    assert.ok(metaAfter.includes('    "zz_fake_test_src": "threat",'), "metadata 快照 OLD_CATEGORIES 补假源行");
    assert.ok(metaAfter.includes('    "zz_fake_test_src": 0.5,'), "metadata 快照 OLD_RELIABILITY 补假源行(reliability 用夹具类里的字面量)");
    assert.equal(after(declRel), declBefore, "申报名单不被 --fix 碰(卡 2 U3:假源开关为 False,不进名单)");
    // 幂等:--fix 是「改到派生值」不是「+1」,重跑不改字(含两个钉文件)
    const snapList = ["README.md", "README.zh-CN.md", "doc/MANUAL.md", "doc/MANUAL.zh-CN.md", "doc/GLOSSARY.md", smokeRel, snapRel, declRel];
    const snapshot = snapList.map(after);
    assert.equal(runFix().status, 0, "重跑仍绿");
    assert.deepEqual(snapList.map(after), snapshot, "重跑零改字");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("insertSourceRow:节内表尾插行;节缺席/无表=红", () => {
  const md = ["intro", "", "### Threat Reputation", "", "| Source | Provider | Contributes | 🔑 |", "|---|---|---|---|", "| mirage_feed | [m](u) | desc | |", "", "### Geo & ASN", "", "| Source | Provider | |", "| a | b | |", ""].join("\n");
  const out = insertSourceRow(md, "Threat Reputation", "| sgb_blocklist | [g](u) | fleet | |");
  assert.ok(out.includes("| mirage_feed | [m](u) | desc | |\n| sgb_blocklist | [g](u) | fleet | |"));
  assert.ok(!out.includes("| a | b | |\n| sgb_blocklist"), "geo 节不动");
  assert.throws(() => insertSourceRow(md, "No Such Section", "x"), /源表节缺席/);
  // 重跑幂等(#1075 修批 P1-2):同名首格已在节内 → 原样返回,不再插(否则重跑 lift
  // 会出现「源表里重复出现的源」,--fix 卡死)
  const out2 = insertSourceRow(out, "Threat Reputation", "| sgb_blocklist | [g](u) | fleet | |");
  assert.equal(out2, out, "同名行已在就不再插");
});

test("真手册附录钉面:三类节的源表行都能插进去(行落在该节最后一条表行之后;2026-12-07 README 重构把源表搬进手册附录)", () => {
  const row = "| ghost_source_fixture | [g](u) | fixture | |";
  for (const [rel, sections] of [["doc/MANUAL.md", MANUAL_SOURCE_SECTION_OF], ["doc/MANUAL.zh-CN.md", MANUAL_SOURCE_ZH_SECTION_OF]]) {
    const before = read(rel).split("\n");
    for (const title of Object.values(sections)) {
      const out = insertSourceRow(before.join("\n"), title, row).split("\n");
      const at = out.indexOf(row);
      assert.ok(at > 0, `${rel} ${title}: 行没插进去`);
      assert.ok(out[at - 1].startsWith("|"), `${rel} ${title}: 上一行应是表行`);
      assert.ok(!(out[at + 1] ?? "").startsWith("|"), `${rel} ${title}: 行应落在节内表尾(真手册里每个源表节之后紧跟标题或文件尾)`);
      assert.equal(out.length, before.length + 1);
    }
    // 节名改写 = lift 立刻红(不静默把行插到别处)
    assert.throws(() => insertSourceRow(before.join("\n"), "No Such Section", row), /源表节缺席/);
  }
});

test("syncRrsiSplitPins/syncRrsiDomainPin:八钉一针全同步,注记保留+追加;漂移=红", () => {
  const split = [
    'test("split.jsonl 结构不变式:42 演化 + 13 留出,类别分层覆盖,名单行全带行级豁免标记", () => {',
    "  assert.equal(meta.evolve, 42);",
    "  assert.equal(meta.heldout, 13);",
    '  assert.equal(rows.length, 55, "考题总数 = 55(63 源 − 8 免考;2026-11-18 #359/#360 再冻结)");',
    "  assert.equal(evolve.length, 42);",
    "  assert.equal(heldout.length, 13);",
    '  assert.equal(new Set(names).size, 55, "无重复");',
    "  assert.equal(exam.length, 55, `真 roster 考题数漂移:${exam.length} ≠ 55——冻结名单须重裁(2026-11-18 #359/#360 再冻结 53→55)`);",
  ].join("\n");
  const out = syncRrsiSplitPins(split, { evolve: 42, heldout: 14, total: 56, rosterTotal: 64, exempt: 8, tag: "2026-11-21" });
  assert.ok(out.includes("结构不变式:42 演化 + 14 留出"));
  assert.ok(out.includes("assert.equal(meta.heldout, 14);"));
  assert.ok(out.includes('assert.equal(rows.length, 56, "考题总数 = 56(64 源 − 8 免考;2026-11-18 #359/#360 再冻结;2026-11-21 再冻结)");'), "rows.length 钉:原注记留,新「<日期> 再冻结」追加其后(#437)");
  assert.ok(out.includes("assert.equal(new Set(names).size, 56"));
  assert.ok(out.includes("assert.equal(exam.length, 56, `真 roster 考题数漂移:${exam.length} ≠ 56——冻结名单须重裁(2026-11-18 #359/#360 再冻结 53→55;2026-11-21 再冻结)`);"), "exam.length 钉:原注记留(含 53→55 的出处尾巴),新日期追加其后(#437)");
  assert.throws(() => syncRrsiSplitPins(split.replace("考题总数", "总数"), { evolve: 42, heldout: 14, total: 56, rosterTotal: 64, exempt: 8, tag: "x" }), /钉面漂移/, "钉面措辞改版=红(数字变化不红——同步语义)");
  const dom = '  assert.equal(criticProbe.total, 55, "每考题一行一针(55 行;2026-11-18 再冻结)");';
  assert.equal(syncRrsiDomainPin(dom, { total: 56, tag: "2026-11-21" }), '  assert.equal(criticProbe.total, 56, "每考题一行一针(56 行;2026-11-18 再冻结;2026-11-21 再冻结)");');
  // 原注记为空(钉面被人手删过):只写新注记,不留「;;」(评审 P3-2:这个分支原先没有测试看着)
  assert.equal(syncRrsiDomainPin('  assert.equal(criticProbe.total, 55, "每考题一行一针(55 行;)");', { total: 56, tag: "2026-11-21" }),
    '  assert.equal(criticProbe.total, 56, "每考题一行一针(56 行;2026-11-21 再冻结)");');
  const bare = split.replace("冻结名单须重裁(2026-11-18 #359/#360 再冻结 53→55)", "冻结名单须重裁()");
  assert.ok(syncRrsiSplitPins(bare, { evolve: 42, heldout: 14, total: 56, rosterTotal: 64, exempt: 8, tag: "2026-11-21" })
    .includes("冻结名单须重裁(2026-11-21 再冻结)`);"));
});

// #437:三条注记正则原为整段重写(「免考;」「行;」之后的 [^"]* / [^`]* 全换成「<日期> 再冻结」),
// 下次 lift 会把 #414 留在钉注里的出处(撤源/进源明细)吃掉——出处是「冻结为什么变成这个数」的
// 仅存记录。改后=原注记原样留、新「<tag> 再冻结」追加其后。拿真仓件只读回归:真钉注里的 #414
// 出处原文从文件里现取(测试里不抄源名),过一遍变换仍在;再过一遍=两条日期注记按先后序并存。
// 前提不写成断言:真 lift 之后钉注里本来就会出现「再冻结;」(评审 P1-1),这里只取现值、不断言它长什么样。
test("syncRrsiSplitPins/syncRrsiDomainPin 保留出处注(#437):真钉注里的 #414 出处过一遍变换仍在,新日期追加其后;连续冻结两次按先后并存", () => {
  const src = read("ops/agent-v2/tests/rrsi-split.test.mjs");
  const domSrc = read("ops/agent-v2/tests/rrsi-domain.test.mjs");
  const meta = JSON.parse(read("ops/agent-v2/bench/rrsi-domain/data/split.jsonl").split("\n")[0]);
  const grab = (text, re, what) => { const m = text.match(re); assert.ok(m, `钉注缺席:${what}`); return m[1]; };
  const oldRows = grab(src, /考题总数 = \d+\(\d+ 源 − \d+ 免考;([^")]*)\)"\);/, "rows.length 钉");
  const oldExam = grab(src, /冻结名单须重裁\(([^`]*)([)])`\);/, "exam.length 钉");
  const oldCritic = grab(domSrc, /每考题一行一针\(\d+ 行;([^")]*)\)"\);/, "critic 针数钉");
  const lift = (text, tag, d) => syncRrsiSplitPins(text, { evolve: meta.evolve + d, heldout: meta.heldout, total: meta.total + d, rosterTotal: meta.rosterTotal + d, exempt: meta.exemptTotal, tag });
  const out = lift(src, "2099-01-01", 1);
  assert.ok(out.includes(`免考;${oldRows};2099-01-01 再冻结)`), "rows.length 钉:原出处注须保留,新日期追加其后");
  assert.ok(out.includes(`冻结名单须重裁(${oldExam};2099-01-01 再冻结)`), "exam.length 钉:原注记须保留,新日期追加其后");
  const out2 = lift(out, "2099-01-02", 2);
  assert.ok(out2.includes(`免考;${oldRows};2099-01-01 再冻结;2099-01-02 再冻结)`), "连续冻结两次:两条日期注记按先后序并存");
  const dom = syncRrsiDomainPin(domSrc, { total: meta.total + 1, tag: "2099-01-01" });
  assert.ok(dom.includes(`每考题一行一针(${meta.total + 1} 行;${oldCritic};2099-01-01 再冻结)`), "critic 针数钉:原注记须保留,新日期追加其后");
});

test("bumpDiscoverySmokePin:计数+注记追加;insertSnapshotRow:插入+已在幂等", () => {
  const py = 'def test_discovery_smoke_all_real_sources(tmp_path: Path):\n    assert len(sources) == 63          # 本票时点 roster;增删源时同步(2026-11-18 mirage_feed #359 + honeypot_fyi #360 接入 61→63)\n';
  const out = bumpDiscoverySmokePin(py, { total: 64, source: "sgb_blocklist", tag: "2026-11-21" });
  assert.ok(out.includes("assert len(sources) == 64"));
  assert.ok(out.includes("接入 63→64)"));
  assert.ok(out.includes("接入 61→63 + 2026-11-21 手动 lift sgb_blocklist 接入 63→64)"), "注记:原注记留,追加段落在同一对括号内「<日期> 手动 lift <源> 接入 n→N」(#437)");
  assert.ok(!out.includes("fleet"), "手动 lift 的钉注不写退役词 fleet(#437)");
  const snap = 'OLD_CATEGORIES = {\n    "mirage_feed": "threat",  # x\n}\nOLD_RELIABILITY = {\n    "mirage_feed": 0.65,  # y\n}\n';
  const s1 = insertSnapshotRow(snap, "OLD_CATEGORIES", '    "sgb_blocklist": "threat",   # 2026-11-21 手动 lift'); // 行形照 runLift 快照行模板(#437)
  assert.ok(s1.includes('"mirage_feed": "threat",  # x\n    "sgb_blocklist": "threat"'));
  assert.equal(insertSnapshotRow(s1, "OLD_CATEGORIES", '    "sgb_blocklist": "threat",   # 2026-11-21 手动 lift'), s1, "已在=幂等");
  assert.throws(() => insertSnapshotRow(snap, "OLD_ABSENT", "x"), /快照块缺席/);
});

test("changelogEntries/composePrBody:双语对+轮四行数入文;手动 lift 措辞不写退役词与「自动」(#437)", () => {
  const dossier = { name: "gorkemgun/sgb-blocklist", url: "https://github.com/gorkemgun/sgb-blocklist", format: "plain text 行式 IP 清单", auth: "无鉴权直下", cadence: "每日更新", samples: ["1.2.3.4"], field_routing: ["每行 IP → CORE_FIELDS"] };
  const stats = { model_calls: 38, totalTokens: 675325, cost: 0.26821784, wall_s: 355.2 };
  const e = changelogEntries({ source: "sgb_blocklist", dossier, roundId: "2026-11-21-0900-add", stats, prNumber: "374" });
  assert.ok(e.zh.includes("威胁源接入:sgb_blocklist(gorkemgun/sgb-blocklist;手动 lift,加源轮 2026-11-21-0900-add,draft PR #374)"), "zh 条目标题:手动 lift + 加源轮 id");
  assert.ok(e.zh.includes("模型调用 38 / 总 tokens 675325 / 花费 ¥0.26821784 / 墙钟 355.2s"));
  assert.ok(e.zh.includes("加源轮全相位绿后手动 lift(#375 起 fleet 驱动器退役,由人跑 add-lift.mjs)"), "zh 正文:谁触发如实(#375 起驱动器退役,由人跑)");
  assert.ok(e.zh.includes("合并人裁(加源轮产出永不自并入 master)。本条目由脚本生成,合并前人面可润色。"), "合并人裁不变;「脚本生成,可润色」之意保留");
  assert.ok(!/自动/.test(e.zh), "zh 条目不得再写「自动 lift」(手动流程)");
  assert.ok(e.en.includes("Threat-feed add: sgb_blocklist (gorkemgun/sgb-blocklist; manual lift, add-round 2026-11-21-0900-add, draft PR #374)"), "en 条目标题:manual lift + add-round");
  assert.ok(e.en.includes("lifted manually after a fully green add-round (the fleet driver was retired in #375; a human runs add-lift.mjs)"), "en 正文:谁触发如实");
  assert.ok(e.en.includes("merge is a human ruling (add-round output never self-merges into master). This entry is script-generated; polish before merging is welcome."), "合并人裁不变;「脚本生成,可润色」之意保留");
  assert.ok(!/automatically|auto-lift/.test(e.en), "en 条目不得再写「自动 lift」(手动流程)");
  const body = composePrBody({ source: "sgb_blocklist", roundId: "2026-11-21-0900-add", dossier, stats, gates: [{ name: "backend 全量 pytest", pass: true }], rosterTotal: { before: 63, after: 64 }, universe: { before: 35, after: 36 }, split: { before: 55, after: 56 }, seats: 14 });
  assert.ok(body.includes("# add/sgb_blocklist — 手动 lift(加源轮 2026-11-21-0900-add;#375 起 fleet 驱动器退役,由人跑 add-lift.mjs)"), "PR 标题行:手动 lift");
  assert.ok(body.includes("合并人裁(加源轮产出永不自并入 master;#366 语义)。"), "合并人裁不变");
  assert.ok(body.includes("_本 PR 由人跑 add-lift.mjs 手动开出;CHANGELOG 条目由脚本生成,合并前可润色。_"), "PR 脚注:谁开出如实;「脚本生成,可润色」之意保留");
  assert.ok(!/自动|M5 fleet/.test(body), "PR 正文不得再写「自动 lift」");
  assert.ok(body.includes("universe 35→36"));
  assert.ok(body.includes("轮四行数"));
});

test("探测清单钉同步(#456):行数口径与钉数;差 0 不动;真仓件钉恰一命中且等于清单数据行数(#559 票 C 起唯一钉)", () => {
  const fx = "# 分组头\nhttps://a/x # name\n\n   \nhttps://a/y\n  https://a/z # other  \n";
  const fxDir = fs.mkdtempSync(path.join(os.tmpdir(), "lift-fx-"));
  const fxPath = path.join(fxDir, "feeds.txt");
  fs.writeFileSync(fxPath, fx);
  assert.equal(countManifestRows(fxPath), 3, "^# 注释行、空行、纯空白行不算;其余按行数");
  fs.rmSync(fxDir, { recursive: true, force: true });
  const pin = "const EFU_BASELINE = 123; // ≥EFU_BASELINE=123 同文件测试名字样不撞\n";
  assert.equal(bumpEfuBaseline(pin, { delta: 2 }), "const EFU_BASELINE = 125; // ≥EFU_BASELINE=123 同文件测试名字样不撞\n"); // #559 票 C:钉搬 lib-sh.test.mjs,const 赋值形恰一命中
  assert.equal(bumpEfuBaseline(pin, { delta: 0 }), pin, "清单没变=原样");
  assert.throws(() => bumpEfuBaseline("无钉面", { delta: 1 }), /钉面漂移.*EFU_BASELINE/);
  const n = countManifestRows(path.join(REPO, FEEDS_MANIFEST));
  const realSh = read("ops/agent-v2/tests/lib-sh.test.mjs"); // #559 票 C:唯一钉(bumpManifestPin 随旧伞退役删除)
  assert.equal((realSh.match(/const\s+EFU_BASELINE\s*=\s*\d+/g) ?? []).length, 1, "lib-sh.test.mjs 的钉恰一命中");
  assert.equal(realSh.match(/const\s+EFU_BASELINE\s*=\s*(\d+)/)[1], String(n), "lib-sh.test.mjs 的钉 = 清单数据行数");
});

test("countManifestRows 守卫(#2025 评审 P3-3):stdout 非整数形状抛 LiftError 且不套两层", () => {
  // 假解释器:不管参数,输出非整数形状的 stdout,模拟 feeds_manifest.py 输出被污染
  const fakeDir = fs.mkdtempSync(path.join(os.tmpdir(), "lift-fxpy-"));
  const fakePy = path.join(fakeDir, "fakepy");
  fs.writeFileSync(fakePy, "#!/bin/sh\necho '12abc'\n");
  fs.chmodSync(fakePy, 0o755);
  const fxDir = fs.mkdtempSync(path.join(os.tmpdir(), "lift-fx-"));
  const fxPath = path.join(fxDir, "feeds.txt");
  fs.writeFileSync(fxPath, "https://a/x # name\n");
  try {
    assert.throws(
      () => countManifestRows(fxPath, fakePy),
      (err) => err instanceof LiftError && err.message.includes("12abc") && !err.message.includes("数清单行数失败"),
      "消息含 stdout 片段;不被外层 catch 套第二层",
    );
  } finally {
    fs.rmSync(fakeDir, { recursive: true, force: true });
    fs.rmSync(fxDir, { recursive: true, force: true });
  }
});

// #437:runLift 内联模板没有纯函数面(README 源表行 Contributes 列/快照行注/提交身份与说明/日志前缀),
// 以源码文本钉:#375 起 lift 是手动流程,下列退役写法只要有一处被改回来=下次手动 lift 把退役词或「自动 lift」的
// 不实说法写回仓。标识符(fleetRoot/FLEET_DEV_ROOT/.fleet-roster-dump.txt/dev/fleet)与讲退役历史的注释不在表内。
test("lift 内联模板不写退役词(#437;卡 2 U2b #2029:两处测试钉不再内联改,归 --fix 同步):手册附录源表行只写格式/提交身份=执行者/日志前缀 [lift]", () => {
  const src = read("ops/agent-v2/add-lift.mjs");
  for (const stale of ["(fleet-lifted #366)", "fleet lift(#366)", "fleet #366 lift", "[fleet-lift]", "fleet@ipradar.local", "fleet-driver", ";fleet ${roundId}"]) {
    assert.ok(!src.includes(stale), `退役写法仍在 add-lift.mjs:${stale}`);
  }
  assert.ok(src.includes("const contributes = clip(dossier.format, 90);"), "手册附录源表行 Contributes 列只写格式,不带来源标签");
  assert.ok(!src.includes('edit("backend/tests/sources/test_b_family_url_filename_guard.py"'), "冒烟计数钉不再由 lift 内联改(卡 2 U2b #2029:scripts/check_source_counts.py --fix 同步)");
  assert.ok(!src.includes('edit("backend/tests/core/test_metadata_derivation.py"'), "metadata 快照行不再由 lift 内联改(卡 2 U2b #2029:scripts/check_source_counts.py --fix 同步)");
  assert.ok(src.includes("[lift]"), "日志前缀=[lift]");
  assert.ok(src.includes('"-c", "commit.gpgsign=false"'), "commit.gpgsign=false 保留");
  assert.ok(!src.includes("user.email=") && !src.includes("user.name="), "提交身份=执行者自己的 git 身份,不写死驱动器身份");
  assert.ok(src.includes(";加源轮 ${roundId})`"), "提交说明:轮 id 以「加源轮」引出");
});

test("roundStemOf:registry 名真源=a3-implement.json 的 stem(卡 id≠stem 判例 2026-11-20-2210:卡 sgb_blocklist/registry gorkemgun_sgb_blocklist)", () => {
  const mk = (dir, stem) => { fs.mkdirSync(dir, { recursive: true }); if (stem === null) fs.writeFileSync(path.join(dir, "a3-implement.json"), "{}"); else fs.writeFileSync(path.join(dir, "a3-implement.json"), JSON.stringify({ stem })); };
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fleet-a3-"));
  mk(path.join(tmp, "ok"), "gorkemgun_sgb_blocklist");
  mk(path.join(tmp, "missing"), null);
  mk(path.join(tmp, "bad"), "Bad-Name!");
  assert.equal(roundStemOf(path.join(tmp, "ok")), "gorkemgun_sgb_blocklist");
  assert.equal(roundStemOf(path.join(tmp, "missing")), null);
  assert.equal(roundStemOf(path.join(tmp, "bad")), null);
  assert.equal(roundStemOf(path.join(tmp, "absent")), null);
});

// 真轮工件只读回归(合成面之外的第二条腿):2026-11-20-2210-add 实测 stem。轮工件在主检出的嵌套
// docs 仓 docs/ops/rounds/;CI checkout 没有 → 显式 skip(rrsi-split 的 SKIP_ROSTER、
// test_precedent_schema.py 同口径:供给缺席不假红,也不算绿)。
// 锚=mainCheckoutRoot(#337 判例,同 add-liveness.test.mjs 算式):REPO/../../ 只在 .worktrees/<名>
// 布局成立,主检出自身=退化同根。
const REAL_ADD_ROUND = path.resolve(mainCheckoutRoot(REPO) ?? REPO, "docs", "ops", "rounds", "2026-11-20-2210-add");
test("roundStemOf 真轮工件只读回归:2026-11-20-2210-add 的 a3-implement.json stem = gorkemgun_sgb_blocklist", {
  skip: fs.existsSync(path.join(REAL_ADD_ROUND, "a3-implement.json")) ? false : `嵌套 docs 仓缺席:${REAL_ADD_ROUND} 无 a3-implement.json`,
}, () => {
  assert.equal(roundStemOf(REAL_ADD_ROUND), "gorkemgun_sgb_blocklist");
});

// ── lift 文本变换:真仓件只读回归钉(钉面漂移先红在此,非真跑轮时)──
test("真仓件钉面:劈分八钉+critic 针+冒烟计数,全部恰一命中可变换(只读)", () => {
  const splitMeta = JSON.parse(read("ops/agent-v2/bench/rrsi-domain/data/split.jsonl").split("\n")[0]);
  syncRrsiSplitPins(read("ops/agent-v2/tests/rrsi-split.test.mjs"), { evolve: splitMeta.evolve, heldout: splitMeta.heldout, total: splitMeta.total, rosterTotal: splitMeta.rosterTotal, exempt: splitMeta.exemptTotal, tag: "test" });
  syncRrsiDomainPin(read("ops/agent-v2/tests/rrsi-domain.test.mjs"), { total: splitMeta.total, tag: "test" });
  const rosterPin = read("backend/tests/sources/test_b_family_url_filename_guard.py").match(/assert len\(sources\) == (\d+)/);
  assert.ok(rosterPin, "发现冒烟计数钉在场");
  bumpDiscoverySmokePin(read("backend/tests/sources/test_b_family_url_filename_guard.py"), { total: Number(rosterPin[1]) + 1, source: "x_test", tag: "test" });
  insertSnapshotRow(read("backend/tests/core/test_metadata_derivation.py"), "OLD_CATEGORIES", '    "fleet_test_never": "threat",   # test');
});

test("setFrozenFlag:入仓带空格形与生成器紧凑形都认;幂等;缺键时冻结=插键(2026-11-20-2210 轮判例:gen-universe 重生成件是紧凑形 \"frozen\":false,带空格搜索扑空)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fleet-frozen-"));
  const mk = (first) => { const f = path.join(tmp, `u${Math.random().toString(36).slice(2)}.jsonl`); fs.writeFileSync(f, first + "\nrow1\nrow2\n"); return f; };
  // 入仓形(带空格):解冻→复冻
  const spaced = mk('{"kind": "ipradar-add-universe", "total": 35, "frozen": true}');
  setFrozenFlag(spaced, false);
  assert.ok(fs.readFileSync(spaced, "utf8").split("\n")[0].includes('"frozen": false'));
  setFrozenFlag(spaced, true);
  assert.ok(fs.readFileSync(spaced, "utf8").split("\n")[0].includes('"frozen": true'));
  // 生成器形(紧凑):冻结
  const compact = mk('{"kind":"ipradar-add-universe","total":36,"frozen":false}');
  setFrozenFlag(compact, true);
  const head = fs.readFileSync(compact, "utf8").split("\n")[0];
  assert.ok(head.includes('"frozen": true') && JSON.parse(head).frozen === true);
  assert.ok(!head.includes('"frozen":false'));
  // 幂等:同值再调不变
  const before = fs.readFileSync(compact, "utf8");
  setFrozenFlag(compact, true);
  assert.equal(fs.readFileSync(compact, "utf8"), before);
  // 缺键:value=false 无操作;value=true 插键
  const nokey = mk('{"kind":"ipradar-add-universe","total":36}');
  setFrozenFlag(nokey, false);
  assert.equal(fs.readFileSync(nokey, "utf8").split("\n")[0], '{"kind":"ipradar-add-universe","total":36}');
  setFrozenFlag(nokey, true);
  assert.equal(JSON.parse(fs.readFileSync(nokey, "utf8").split("\n")[0]).frozen, true);
});

// ── CLI 面(spawn 真入口;只打用法执法面,真 lift 链冒烟由 #375 收口人跑)──
function cli(args) {
  return new Promise((resolve) => {
    const p = spawn("node", [path.join(HERE, "..", "add-lift.mjs"), ...args], { cwd: path.resolve(HERE, "..") });
    let out = "", err = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (err += d));
    p.on("close", (code) => resolve({ code, out, err }));
  });
}

test("CLI 用法面:无参/--help=usage 退出码 2;--source/--round-id 形状执法;缺参必填执法", async () => {
  const r0 = await cli([]);
  assert.equal(r0.code, 2, `stderr:\n${r0.err}`);
  assert.match(r0.err, /用法:node add-lift\.mjs --sandbox <dir> --source <slug>/);
  assert.match(r0.err, /--sandbox\/--source 与 --round-id\(或 --round-dir\)必填/);
  const r1 = await cli(["--help"]);
  assert.equal(r1.code, 2, "usage() 律随迁:--help 与用法错同码(run-fleet 惯例)");
  assert.match(r1.err, /用法:node add-lift\.mjs/);
  const r2 = await cli(["--sandbox", "/tmp/x", "--source", "Bad-Name!", "--round-id", "2026-11-21-0900-add"]);
  assert.equal(r2.code, 2);
  assert.match(r2.err, /--source 形状坏/);
  const r3 = await cli(["--sandbox", "/tmp/x", "--source", "x_feed", "--round-id", "bad-id"]);
  assert.equal(r3.code, 2);
  assert.match(r3.err, /--round-id 形状坏/);
  const r4 = await cli(["--sandbox", "/tmp/x", "--source", "x_feed"]);
  assert.equal(r4.code, 2, "--round-id/--round-dir 二选一必填");
  assert.match(r4.err, /必填/);
});
