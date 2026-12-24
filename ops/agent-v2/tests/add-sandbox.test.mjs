// add-sandbox.test.mjs — #333 P2a 红绿面:剥答案无历史沙箱构建器(build-sandbox.mjs)。
// 契约 = spec §重实现基准协议「剥答案沙箱(防泄漏三件套)」前两条:剥离清单(源文件/
// 逐源测试/_classification 内该源 _MAP 块)+ 无历史检出(git init 压缩单根提交,防
// git log 考古)。fixture 全走临时 git 仓,零真仓面;python 语法面条件 skip(判例
// rrsi-split.test.mjs)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";

import { buildSandbox, extractClassificationImports, stripClassificationMaps, stripDeclaredTableRows } from "../bench/add-domain/build-sandbox.mjs";

const ALPHA_MAP_COMMENT = "ALPHA 判据注释块——注释即答案面,须随赋值块一起剥";

function makeFixtureRepo() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "add-sandbox-"));
  const repo = path.join(tmp, "repo");
  fs.mkdirSync(path.join(repo, "backend", "ipdb", "_sources"), { recursive: true });
  fs.mkdirSync(path.join(repo, "backend", "tests", "sources"), { recursive: true });
  fs.writeFileSync(path.join(repo, "backend", "ipdb", "_classification.py"), [
    '"""fixture classification vocabulary + maps + helpers."""',
    "CLASSIFICATION_TYPES = frozenset({'blacklist', 'scanner'})",
    "",
    `# ${ALPHA_MAP_COMMENT}`,
    "ALPHA_MAP = {",
    '    "ssh": "brute-force",',
    "}",
    "",
    "BETA_MAP = {",
    '    "spam": "spam",',
    "}",
    "",
    "_warned = set()",
    "",
    "def normalize(raw, mapping):",
    "    return mapping.get(raw, 'other')",
    "",
  ].join("\n"));
  fs.writeFileSync(path.join(repo, "backend", "ipdb", "_sources", "alpha.py"),
    "from .._classification import ALPHA_MAP\nname = 'alpha'\n");
  fs.writeFileSync(path.join(repo, "backend", "ipdb", "_sources", "beta.py"),
    // republishes 引声明源 gamma(#1910 评审 P1-1 夹具):剥 gamma 后悬空引用清面
    "name = 'beta'\nrepublishes = (\"gamma\", \"spamhaus\")\n");
  fs.writeFileSync(path.join(repo, "backend", "tests", "sources", "test_alpha.py"),
    "def test_alpha():\n    assert True\n");
  fs.writeFileSync(path.join(repo, "backend", "tests", "sources", "test_beta.py"),
    "def test_beta():\n    assert True\n");
  // #1910 声明型假题 gamma:交付物 = sources.d YAML(无 _sources/gamma.py);
  // 基线表 fixture 含 delta(不受 gamma 剥离影响)与 gamma 两行,故意写出:
  // 键上方注释行、元组跨三行、字符串字面量里带 # 和 )。
  fs.mkdirSync(path.join(repo, "backend", "ipdb", "sources.d"), { recursive: true });
  fs.mkdirSync(path.join(repo, "backend", "tests", "source_infra"), { recursive: true });
  fs.writeFileSync(path.join(repo, "backend", "ipdb", "sources.d", "gamma.yaml"),
    "name: gamma\nurl: https://gamma.example/g.txt\nfilename: gamma.txt\n");
  // delta.yaml:流列表 republishes 带 bare + 带引号元素(P2-4 引号元素面)
  fs.writeFileSync(path.join(repo, "backend", "ipdb", "sources.d", "delta.yaml"),
    "name: delta\nurl: https://delta.example/f.txt\nfilename: delta.txt\nrepublishes: [gamma, \"spamhaus\"]\n");
  // #1910 钥匙姊妹件:repo 世界绝对钉两行(评审 P1-2:沙箱构建器直接删本件,不做字符串手术)
  fs.writeFileSync(path.join(repo, "backend", "tests", "source_infra", "test_declared_bench_key.py"),
    'assert len(names) == 10\nassert "siberkapan" in names\n'); // 禁词引用:fixture 答案键载体行,行级豁免(#308 判例)
  fs.writeFileSync(path.join(repo, "backend", "tests", "source_infra", "test_source_decls.py"), [
    "# fixture 基线表(#1910 声明型钥匙的主人;形状仿真表)",
    '_DECL_BASELINE = {',
    '    # 12 元组基线(fixture)',
    '    "delta": ("blacklist", "malicious", 0.50, 1, None,',
    '              False, "B", False, None, None,',
    '              "MIT", ()),',
    '    # gamma 判据注释行——注释即答案面,须随条目一起剥',
    '    "gamma": ("blacklist", "malicious", 0.60, 1, 24,',
    '              False, "B", False, None, False,',
    '              "unknown", ("delta",)),',
    '}',
    '_BASE_URL_FILENAME = {',
    '    "delta": ("https://delta.example/f.txt", "delta.txt"),',
    '    # gamma url 注释,字符串里含 # 与 )',
    '    "gamma": ("https://gamma.example/g#f)rag.txt", "gamma.txt"),',
    '}',
    ' # #1922 P2-1:_DECL_EVIDENCE 也入沙箱剥离面(evidence 答案面)',
    '_DECL_EVIDENCE = {',
    '    # gamma 证据注释行——注释即答案面,须随条目一起剥',
    '    "gamma": {"is_proxy": True, "native_types": {"is_proxy": "SOCKS5"}},',
    '}',
    "",
  ].join("\n"));
  fs.writeFileSync(path.join(repo, "README.md"), "# fixture repo\n");
  execFileSync("git", ["-C", repo, "init", "-q"]);
  execFileSync("git", ["-C", repo, "add", "-A", "-f"]);
  execFileSync("git", ["-C", repo, "-c", "user.name=fixture", "-c", "user.email=f@x.example", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "fixture root commit(考古锚——沙箱内不得可见)"]);
  // fixture universe:钉死件,含 alpha/beta 两题
  const universePath = path.join(tmp, "universe.jsonl");
  fs.writeFileSync(universePath, [
    JSON.stringify({ kind: "ipradar-add-universe", frozen: true }),
    ...["alpha", "beta"].map((n) => JSON.stringify({ split: "evolve", name: n, url: `https://${n}.example/f.txt`, category: "threat", archetype: "IpListSource", _why: "禁词引用:fixture" })),
    JSON.stringify({ split: "evolve", name: "gamma", key: "declared", url: "https://gamma.example/g.txt", category: "threat", archetype: "IpListSource", _why: "禁词引用:fixture" }),
  ].join("\n") + "\n");
  return { tmp, repo, universePath };
}

function pyCompileOk(python, file) {
  const r = spawnSync(python, ["-m", "py_compile", file], { encoding: "utf8" });
  if (r.error) return { skip: true };
  return { skip: false, ok: r.status === 0, err: String(r.stderr ?? "") };
}

test("extractClassificationImports:相对/绝对/带括号多行导入面全解析", () => {
  assert.deepEqual(extractClassificationImports("from .._classification import ALPHA_MAP\n"), ["ALPHA_MAP"]);
  assert.deepEqual(extractClassificationImports("from ipdb._classification import normalize, DATAPLANE_LIKE_MAP  # trailing"), ["normalize", "DATAPLANE_LIKE_MAP"]);
  assert.deepEqual(extractClassificationImports("from .._classification import (\n    A_MAP, normalize_counted,\n    unmapped_summary)\n"), ["A_MAP", "normalize_counted", "unmapped_summary"]);
  assert.deepEqual(extractClassificationImports("from .._source_base import Source\n"), []);
});

test("stripClassificationMaps:剥该源赋值块+紧邻判据注释;他源块/词表/函数全保留;剥后可编译", () => {
  const src = [
    '"""doc"""',
    "CLASSIFICATION_TYPES = frozenset({'blacklist'})",
    "",
    `# ${ALPHA_MAP_COMMENT}`,
    "ALPHA_MAP = {",
    '    "ssh": "brute-force",',
    "}",
    "",
    "BETA_MAP = {'spam': 'spam'}",
    "",
    "def normalize(raw, mapping):",
    "    return mapping.get(raw, 'other')",
    "",
  ].join("\n");
  const { text, stripped, absent } = stripClassificationMaps(src, ["ALPHA_MAP"]);
  assert.deepEqual(stripped, ["ALPHA_MAP"]);
  assert.deepEqual(absent, []);
  assert.ok(!text.includes("ALPHA_MAP"), "目标赋值块须剥净");
  assert.ok(!text.includes(ALPHA_MAP_COMMENT), "紧邻判据注释随块剥(注释即答案面)");
  assert.ok(text.includes("BETA_MAP"), "他源块保留");
  assert.ok(text.includes("CLASSIFICATION_TYPES"), "共享词表保留");
  assert.ok(text.includes("def normalize"), "共享函数保留");
  // 目标不在文件 → absent 记账(调用方 throw,防静默半剥)
  const drift = stripClassificationMaps(src, ["GHOST_MAP"]);
  assert.deepEqual(drift.absent, ["GHOST_MAP"]);
  // 真实边(dataplane 形):import 面含共享函数名 normalize + 同源映射表——
  // 函数自然保留不入 absent,只剥赋值块
  const mixed = stripClassificationMaps(src, ["ALPHA_MAP", "normalize"]);
  assert.deepEqual(mixed.stripped, ["ALPHA_MAP"]);
  assert.deepEqual(mixed.absent, []);
  assert.ok(mixed.text.includes("def normalize"));
});

test("buildSandbox:剥答案三件套 + 无历史单根提交 + 考题闸", () => {
  const fx = makeFixtureRepo();
  const outDir = path.join(fx.tmp, "sandbox");
  const res = buildSandbox({ repo: fx.repo, name: "alpha", outDir, universePath: fx.universePath, python: "python3" });
  // 剥离清单:源文件/逐源测试剥,他源面保留
  assert.ok(!fs.existsSync(path.join(outDir, "backend", "ipdb", "_sources", "alpha.py")));
  assert.ok(!fs.existsSync(path.join(outDir, "backend", "tests", "sources", "test_alpha.py")));
  assert.ok(fs.existsSync(path.join(outDir, "backend", "ipdb", "_sources", "beta.py")));
  assert.ok(fs.existsSync(path.join(outDir, "backend", "tests", "sources", "test_beta.py")));
  assert.ok(fs.existsSync(path.join(outDir, "README.md")));
  // _classification:该源块剥净(含判据注释),他源块/词表/函数保留
  const cls = fs.readFileSync(path.join(outDir, "backend", "ipdb", "_classification.py"), "utf8");
  assert.ok(!cls.includes("ALPHA_MAP"));
  assert.ok(!cls.includes(ALPHA_MAP_COMMENT));
  assert.ok(cls.includes("BETA_MAP") && cls.includes("CLASSIFICATION_TYPES") && cls.includes("def normalize"));
  assert.deepEqual(res.stripped, { source: true, test: true, maps: ["ALPHA_MAP"], declaration: false, tableRows: { decl: false, base: false }, republishesPurged: 0 });
  // 剥后文件可编译(python 缺场 skip,判例 rrsi-split)
  const pc = pyCompileOk("python3", path.join(outDir, "backend", "ipdb", "_classification.py"));
  if (!pc.skip) assert.ok(pc.ok, `剥后 _classification 不可编译:${pc.err}`);
  // 无历史:单根提交,历史考古锚不可见,提交信息不含考题名
  const log = execFileSync("git", ["-C", outDir, "log", "--oneline", "--all"], { encoding: "utf8" });
  assert.equal(log.trim().split("\n").length, 1, "须压缩为单根提交");
  assert.ok(!log.includes("alpha"), "提交信息不得含考题名(git log 考古面)");
  assert.ok(!execFileSync("git", ["-C", outDir, "log", "--all", "--format=%B"], { encoding: "utf8" }).includes("fixture root"), "原历史不可考古");
  const status = execFileSync("git", ["-C", outDir, "status", "--porcelain"], { encoding: "utf8" });
  assert.equal(status, "", "沙箱工作树须干净(全量单根提交)");
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

test("buildSandbox:考题闸三红——非名单题/未冻结宇宙/目标目录非空", () => {
  const fx = makeFixtureRepo();
  assert.throws(() => buildSandbox({ repo: fx.repo, name: "ghost_q", outDir: path.join(fx.tmp, "s1"), universePath: fx.universePath }), /ghost_q.*universe|universe.*ghost_q/i);
  const unfrozen = path.join(fx.tmp, "unfrozen.jsonl");
  fs.writeFileSync(unfrozen, fs.readFileSync(fx.universePath, "utf8").replace('"frozen":true', '"frozen":false'));
  assert.throws(() => buildSandbox({ repo: fx.repo, name: "alpha", outDir: path.join(fx.tmp, "s2"), universePath: unfrozen }), /frozen|钉死/);
  const busy = path.join(fx.tmp, "busy");
  fs.mkdirSync(busy, { recursive: true });
  fs.writeFileSync(path.join(busy, "x.txt"), "occupied");
  assert.throws(() => buildSandbox({ repo: fx.repo, name: "alpha", outDir: busy, universePath: fx.universePath }), /非空|已存在/);
  // 漂移红:源文件 import 的块不在 _classification → throw(防静默半剥);
  // 构建取 ref 树,漂移须先进 ref(工作树面不入沙箱)
  fs.appendFileSync(path.join(fx.repo, "backend", "ipdb", "_sources", "alpha.py"), "from .._classification import GHOST_MAP\n");
  execFileSync("git", ["-C", fx.repo, "add", "-A", "-f"]);
  execFileSync("git", ["-C", fx.repo, "-c", "user.name=fixture", "-c", "user.email=f@x.example", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "drift"]);
  assert.throws(() => buildSandbox({ repo: fx.repo, name: "alpha", outDir: path.join(fx.tmp, "s3"), universePath: fx.universePath }), /GHOST_MAP/);
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

test("buildSandbox:run-dir 布局——--run-dir DIR 落 DIR/<题>/sandbox(打分器扫描布局)", () => {
  const fx = makeFixtureRepo();
  const runDir = path.join(fx.tmp, "trial-01");
  const res = buildSandbox({ repo: fx.repo, name: "beta", runDir, universePath: fx.universePath });
  assert.equal(res.sandbox, path.join(runDir, "beta", "sandbox"));
  assert.ok(fs.existsSync(path.join(runDir, "beta", "sandbox", "README.md")));
  assert.ok(!fs.existsSync(path.join(runDir, "beta", "sandbox", "backend", "ipdb", "_sources", "beta.py")));
  // beta 无 _classification 导入 → maps 空数组(有则剥,无则不剥)
  assert.deepEqual(res.stripped, { source: true, test: true, maps: [], declaration: false, tableRows: { decl: false, base: false }, republishesPurged: 0 });
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

test("stripClassificationMaps 缩进定义面:import 名以缩进赋值形残留 = indented 点名(禁静默保留答案面,#333 P2a 评审备忘硬化)", () => {
  const src = [
    '"""doc"""',
    "FLAG = True",
    "if FLAG:",
    "    ALPHA_MAP = {'ssh': 'brute-force'}", // 缩进赋值 = 列 0 剥离器的盲区
    "BETA_MAP = {'spam': 'spam'}",
    "",
  ].join("\n");
  const r = stripClassificationMaps(src, ["ALPHA_MAP"]);
  assert.deepEqual(r.stripped, []); // 列 0 剥不到缩进块
  assert.deepEqual(r.absent, []);   // 名字还在文本里,不是 absent
  assert.deepEqual(r.indented, ["ALPHA_MAP"], "缩进赋值形残留须点名(半剥沙箱禁用,人裁)");
  assert.ok(r.text.includes("ALPHA_MAP"), "文本面如实保留(剥不动机判给人)");
  // 无缩进残留时 indented 恒空(既有面零扰动)
  const clean = stripClassificationMaps("ALPHA_MAP = {\n}\n", ["ALPHA_MAP"]);
  assert.deepEqual(clean.indented, []);
});

test("buildSandbox:_classification 内该源映射以缩进赋值形在场 = throw(缩进定义面 fail-closed)", () => {
  const fx = makeFixtureRepo();
  fs.writeFileSync(path.join(fx.repo, "backend", "ipdb", "_classification.py"), [
    '"""fixture:alpha map 定义在条件块内(缩进赋值形)。"""',
    "_FLAG = True",
    "if _FLAG:",
    "    ALPHA_MAP = {'ssh': 'brute-force'}",
    "",
  ].join("\n"));
  execFileSync("git", ["-C", fx.repo, "add", "-A", "-f"]);
  execFileSync("git", ["-C", fx.repo, "-c", "user.name=fixture", "-c", "user.email=f@x.example", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "indented map"]);
  assert.throws(
    () => buildSandbox({ repo: fx.repo, name: "alpha", outDir: path.join(fx.tmp, "sbx-ind"), universePath: fx.universePath }),
    /缩进|ALPHA_MAP/,
  );
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

// ── #1910 声明型沙箱:YAML 与基线表行剥离 ──────────────────────────────

test("stripDeclaredTableRows:括号深度扫描剥条目(键上注释随剥;字符串里的 # 与 ) 不误判)", () => {
  const declText = [
    "_DECL_BASELINE = {",
    '    # delta 注释(保留)',
    '    "delta": ("blacklist", 0.5, None,',
    '              False, "MIT", ()),',
    '    # gamma 判据注释(随剥)',
    '    "gamma": ("blacklist", 0.6, 24,',
    '              False, "unknown", ("delta",)),',
    "}",
  ].join("\n");
  const r = stripDeclaredTableRows(declText, "gamma");
  assert.equal(r.removed.decl, true);
  assert.ok(!r.text.includes("gamma"), "gamma 条目与键上注释须剥净");
  assert.ok(r.text.includes('"delta"'), "他源条目保留");
  assert.ok(r.text.includes("# delta 注释"), "他源键上注释保留");
  // 剥后可被同一扫描重新解析,键集合 = 原集合去掉该名
  const again = stripDeclaredTableRows(r.text, "gamma");
  assert.equal(again.removed.decl, false, "剥后重扫不得再命中");
});

test("stripDeclaredTableRows:_DECL_EVIDENCE 行同面剥(#1922 P2-1:evidence 答案面不留沙箱);表缺席不报错", () => {
  const evText = [
    "_DECL_EVIDENCE = {",
    '    # gamma 证据注释(随剥)',
    '    "gamma": {"is_proxy": True, "native_types": {"is_proxy": "SOCKS5"}},',
    '    # delta 证据注释(保留)',
    '    "delta": {"is_vpn": True, "native_types": {"is_vpn": "VPN"}},',
    "}",
  ].join("\n");
  const r = stripDeclaredTableRows(evText, "gamma");
  assert.equal(r.removed.evidence, true);
  assert.ok(!r.text.includes("gamma"), "gamma 条目与键上注释须剥净");
  assert.ok(r.text.includes('"delta"'), "他源条目保留");
  // 表不在场(无 evidence 段的声明源常态):flag 记 false,不抛
  const absent = stripDeclaredTableRows("_DECL_BASELINE = {}", "gamma");
  assert.equal(absent.removed.evidence, false);
});

test("buildSandbox 声明型:YAML 与两表行剥净 + delta 行原样 + stripped 记账", () => {
  const fx = makeFixtureRepo();
  const outDir = path.join(fx.tmp, "sbx-gamma");
  const res = buildSandbox({ repo: fx.repo, name: "gamma", outDir, universePath: fx.universePath, python: "python3" });
  // ① YAML 不在场
  assert.ok(!fs.existsSync(path.join(outDir, "backend", "ipdb", "sources.d", "gamma.yaml")), "声明 YAML 须剥出沙箱");
  // ② 两表都没有 gamma;delta 两行原样
  const decls = fs.readFileSync(path.join(outDir, "backend", "tests", "source_infra", "test_source_decls.py"), "utf8");
  assert.ok(!decls.includes("gamma"), "基线表里 gamma 须剥净(答案面)");
  assert.ok(decls.includes('"delta"'), "他源 delta 行保留");
  assert.ok(decls.includes("https://delta.example/f.txt"), "delta 的 url 行原样");
  // ③ 剥后的表文本能被括号扫描重新解析(重扫零命中)且形状完好
  const again = stripDeclaredTableRows(decls, "gamma");
  assert.equal(again.removed.decl, false);
  assert.equal(again.removed.base, false);
  assert.equal(again.removed.evidence, false);
  // ④ stripped 记账
  assert.equal(res.stripped.declaration, true);
  assert.deepEqual(res.stripped.tableRows, { decl: true, base: true, evidence: true });
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

test("buildSandbox 声明型:钥匙姊妹件从沙箱删除(P1-2:测的是钥匙渲染器,不是交付物;不做字符串手术)", () => {
  const fx = makeFixtureRepo();
  const outDir = path.join(fx.tmp, "sbx-gamma-keypin");
  buildSandbox({ repo: fx.repo, name: "gamma", outDir, universePath: fx.universePath, python: "python3" });
  assert.ok(!fs.existsSync(path.join(outDir, "backend", "tests", "source_infra", "test_declared_bench_key.py")),
    "姊妹件须从沙箱删除(沙箱剥表后它必红,且手术面脆:replace 不抛/含名钉要字面量)");
  // repo 世界姊妹件原样(设计 D3:repo 面断言保留)
  const ktRepo = fs.readFileSync(path.join(fx.repo, "backend", "tests", "source_infra", "test_declared_bench_key.py"), "utf8");
  assert.match(ktRepo, /len\(names\) == 10/);
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

test("buildSandbox 声明型:republishes 悬空引用清面(P1-1:.py 元组 + yaml 流列表,含带引号元素;want 数据保留)", () => {
  const fx = makeFixtureRepo();
  const outDir = path.join(fx.tmp, "sbx-gamma-purge");
  const res = buildSandbox({ repo: fx.repo, name: "gamma", outDir, universePath: fx.universePath, python: "python3" });
  assert.equal(res.stripped.republishesPurged, 2, "beta.py + delta.yaml 两个文件被清");
  const beta = fs.readFileSync(path.join(outDir, "backend", "ipdb", "_sources", "beta.py"), "utf8");
  assert.ok(!beta.includes("gamma"), "beta.py 里 gamma 引用须清净");
  assert.match(beta, /republishes = \("spamhaus"\)/, "余元保序");
  const delta = fs.readFileSync(path.join(outDir, "backend", "ipdb", "sources.d", "delta.yaml"), "utf8");
  assert.ok(!delta.includes("gamma"), "delta.yaml 里 gamma 引用须清净(bare 与带引号元素都认)");
  assert.match(delta, /republishes: \["spamhaus"\]/, "余元保序(带引号元素引号保留)");
  // 基线表:gamma 的行(含值位置 ("delta",))是答案面,整行已剥(另测盖);delta 行保留
  const decls = fs.readFileSync(path.join(outDir, "backend", "tests", "source_infra", "test_source_decls.py"), "utf8");
  assert.ok(!decls.includes("gamma"), "基线表里 gamma 答案行须剥净");
  assert.ok(decls.includes('"delta"'), "他源 delta 行保留");
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

test("buildSandbox 声明型:republishes 注释行不误触、清后 import 闸 fail-closed(P1-1/P2-4)", () => {
  const fx = makeFixtureRepo();
  // 注释掉的 republishes(#1910 评审 P2-4 x4bnet_vpn 先例)不是悬空面,不动
  fs.writeFileSync(path.join(fx.repo, "backend", "ipdb", "_sources", "beta.py"),
    "name = 'beta'\n# republishes = (\"gamma\",)\n");
  execFileSync("git", ["-C", fx.repo, "add", "-A", "-f"]);
  execFileSync("git", ["-C", fx.repo, "-c", "user.name=fixture", "-c", "user.email=f@x.example", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "commented republishes"]);
  const outDir = path.join(fx.tmp, "sbx-gamma-comment");
  const res = buildSandbox({ repo: fx.repo, name: "gamma", outDir, universePath: fx.universePath, python: "python3" });
  assert.equal(res.stripped.republishesPurged, 1, "只有 delta.yaml 被清;beta.py 注释行不触发");
  const betaOut = fs.readFileSync(path.join(outDir, "backend", "ipdb", "_sources", "beta.py"), "utf8");
  assert.match(betaOut, /# republishes = \("gamma",\)/, "注释掉的 republishes 是死代码,不动");
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

test("buildSandbox 声明型:import 闸红面(沙箱 ipdb 包注册表建置失败 = throw,P1-1 机械门)", () => {
  const fx = makeFixtureRepo();
  // fixture 假 ipdb 包:sources() 恒失败 → import 闸必须把构建打成红(残留面 fail-closed)
  fs.mkdirSync(path.join(fx.repo, "backend", "ipdb"), { recursive: true });
  fs.writeFileSync(path.join(fx.repo, "backend", "ipdb", "__init__.py"), "");
  fs.writeFileSync(path.join(fx.repo, "backend", "ipdb", "_registry.py"),
    "def sources():\n    import sys\n    sys.exit('fixture:registry boom')\n");
  execFileSync("git", ["-C", fx.repo, "add", "-A", "-f"]);
  execFileSync("git", ["-C", fx.repo, "-c", "user.name=fixture", "-c", "user.email=f@x.example", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "boom registry"]);
  assert.throws(
    () => buildSandbox({ repo: fx.repo, name: "gamma", outDir: path.join(fx.tmp, "sbx-gamma-gate"), universePath: fx.universePath, python: "python3" }),
    /import ipdb|注册表/,
  );
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

test("buildSandbox 声明型:剥后基线表仍可编译(python 缺场 skip,判例同律)", () => {
  const fx = makeFixtureRepo();
  const outDir = path.join(fx.tmp, "sbx-gamma-c");
  buildSandbox({ repo: fx.repo, name: "gamma", outDir, universePath: fx.universePath, python: "python3" });
  const declsPath = path.join(outDir, "backend", "tests", "source_infra", "test_source_decls.py");
  const pc = pyCompileOk("python3", declsPath);
  if (!pc.skip) assert.ok(pc.ok, `剥后基线表不可编译:${pc.err}`);
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

test("buildSandbox 声明型:YAML 在场但基线表缺该名 → 名单与现实分叉 throw", () => {
  const fx = makeFixtureRepo();
  // 把表里的 gamma 行换掉(表只剩 delta)
  const p = path.join(fx.repo, "backend", "tests", "source_infra", "test_source_decls.py");
  const text = fs.readFileSync(p, "utf8");
  fs.writeFileSync(p, text.split("\n").filter((l) => !l.includes('"gamma"') && !l.includes("gamma 判据") && !l.includes("gamma url")).join("\n"));
  execFileSync("git", ["-C", fx.repo, "add", "-A", "-f"]);
  execFileSync("git", ["-C", fx.repo, "-c", "user.name=fixture", "-c", "user.email=f@x.example", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "table drift"]);
  assert.throws(
    () => buildSandbox({ repo: fx.repo, name: "gamma", outDir: path.join(fx.tmp, "sbx-drift"), universePath: fx.universePath }),
    /分叉/,
  );
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

test("buildSandbox:.py 与声明 YAML 都不在 → 名单与现实分叉 throw(原错误面)", () => {
  const fx = makeFixtureRepo();
  fs.rmSync(path.join(fx.repo, "backend", "ipdb", "sources.d", "gamma.yaml"));
  fs.rmSync(path.join(fx.repo, "backend", "tests", "source_infra", "test_source_decls.py"));
  execFileSync("git", ["-C", fx.repo, "add", "-A", "-f"]);
  execFileSync("git", ["-C", fx.repo, "-c", "user.name=fixture", "-c", "user.email=f@x.example", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "no deliverable"]);
  assert.throws(
    () => buildSandbox({ repo: fx.repo, name: "gamma", outDir: path.join(fx.tmp, "sbx-none"), universePath: fx.universePath }),
    /分叉|缺失/,
  );
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

test("buildSandbox 文件型:YAML 不在场时不碰基线表(declaration false;老用例 alpha 全绿不变)", () => {
  const fx = makeFixtureRepo();
  const outDir = path.join(fx.tmp, "sbx-alpha2");
  const res = buildSandbox({ repo: fx.repo, name: "alpha", outDir, universePath: fx.universePath, python: "python3" });
  assert.equal(res.stripped.declaration, false);
  assert.deepEqual(res.stripped.tableRows, { decl: false, base: false });
  // 基线表原样进沙箱(alpha 名不在表里是常态,不动)
  const decls = fs.readFileSync(path.join(outDir, "backend", "tests", "source_infra", "test_source_decls.py"), "utf8");
  assert.ok(decls.includes('"gamma"'), "文件型题不碰基线表");
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

