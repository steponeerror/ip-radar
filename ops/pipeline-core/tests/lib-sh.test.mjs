// lib-sh.test.mjs — ops/pipeline-core/lib.sh 的 node 内置单测(#607 票 A;改写自
// selftest.sh §1–§7、§9、§12;票 C 删 selftest.sh 后本件是 lib.sh 的唯一机检面)。
// 只用 node: 内置模块(node:test/assert/child_process/fs/os/path),零依赖零网络(§7 的 feed
// 服务器=独立 python3 -m http.server 进程,selftest 同型;§7b 的 curl 用 PATH 前置 stub,
// golden/run-golden.mjs stubCurl 判例同型)。每个用例经 spawnSync bash 面 source lib.sh
// 后调函数——fixture 全走环境覆盖(PRECEDENTS_DIR/LEDGER_FILE/DOCS_ROOT,selftest 同型),
// ROOT 沙箱红线不可覆盖是 lib.sh 自身不变式,不在本件测试范围。
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";

const LIB = path.resolve(import.meta.dirname, "../lib.sh");
const AGENT = path.dirname(LIB);
const ROOT = path.resolve(AGENT, "../.."); // lib.sh 落位推导的 worktree 根(只读引用,不改写)

// bash 面:`. lib.sh; <code>`;env 缺省继承测试进程(含 PATH/HOME),overrides 逐项覆盖。
function sh(code, { env = {}, cwd } = {}) {
  const r = spawnSync("bash", ["-c", `. '${LIB}'; ${code}`], {
    encoding: "utf8",
    cwd,
    env: { ...process.env, ...env },
  });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

// C-locale 面:剥掉 LANG/LC_*,模拟 env -i(selftest §1 的 2026-10-26 判例回归:
// C locale 下 %q 给 CJK 包 $'..' 字面量→rg rc=2;argv 直传与 locale 解耦)。
function shCLocale(code, env = {}) {
  const base = { ...process.env, ...env };
  for (const k of Object.keys(base)) if (k === "LANG" || k.startsWith("LC_")) delete base[k];
  return sh(code, { env: base });
}

const tmpd = (tag) => fs.mkdtempSync(path.join(os.tmpdir(), `ipr-libsh-${tag}-`));
const cleanup = (dir) => fs.rmSync(dir, { recursive: true, force: true });

// ── §1 inject_precedents ──────────────────────────────────────────────
test("§1 inject_precedents:命中列文件名+摘要行,排除 _schema.md,零命中显式无判例", (t) => {
  const dir = tmpd("prec");
  t.after(() => cleanup(dir));
  fs.writeFileSync(
    path.join(dir, "2026-06-01-golden-aggregator.md"),
    "---\ncontext: 抓手线一\n  续行并入\nhuman_ruling: 以人裁为准\nreward: +2 命中\n---\n正文关键词 zebra_accumulator\n",
  );
  fs.writeFileSync(path.join(dir, "_schema.md"), "context: zebra_accumulator\n"); // _ 前缀必须排除
  const r = sh("inject_precedents zebra_accumulator", { env: { PRECEDENTS_DIR: dir } });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /### 注入判例\(检索词: zebra_accumulator\)/);
  assert.match(r.stdout, /- 2026-06-01-golden-aggregator\.md/);
  assert.match(r.stdout, /context: 抓手线一 续行并入/); // fm_block 拍平续行
  assert.match(r.stdout, /human_ruling: 以人裁为准/);
  assert.match(r.stdout, /reward: \+2 命中/);
  assert.ok(!r.stdout.includes("_schema"), "_schema.md 不得进命中");

  const zero = sh("inject_precedents no_such_keyword", { env: { PRECEDENTS_DIR: dir } });
  assert.equal(zero.status, 0);
  assert.match(zero.stdout, /无判例\(检索词: no_such_keyword\)/); // 零命中显式一行,非静默

  const infra = sh("inject_precedents x", { env: { PRECEDENTS_DIR: path.join(dir, "missing") } });
  assert.equal(infra.status, 1); // rc≥2 = 基础设施故障,必须报错不许伪装「无判例」
  assert.match(infra.stderr, /基础设施故障/);

  const cjk = shCLocale("inject_precedents 斑马判例词", { PRECEDENTS_DIR: dir });
  assert.equal(cjk.status, 0, cjk.stderr); // C locale 下 CJK 检索词不炸(rc=2 判例回归钉)
  fs.writeFileSync(path.join(dir, "2026-07-01-cjk.md"), "正文含 斑马判例词\n");
  const cjk2 = shCLocale("inject_precedents 斑马判例词", { PRECEDENTS_DIR: dir });
  assert.equal(cjk2.status, 0, cjk2.stderr);
  assert.match(cjk2.stdout, /- 2026-07-01-cjk\.md/);
});

// ── §2 verify_cited_precedents ────────────────────────────────────────
test("§2 verify_cited_precedents:三形路径过/无判例过/编造 rc≠0/缺节 rc≠0", (t) => {
  const root = tmpd("vcite");
  t.after(() => cleanup(root));
  const prec = path.join(root, "docs/ops/precedents");
  fs.mkdirSync(prec, { recursive: true });
  fs.writeFileSync(path.join(prec, "real.md"), "---\ncontext: x\n---\n");
  const pkg = path.join(root, "pkg.md");
  fs.writeFileSync(
    pkg,
    "## 注入判例\n\n判例:real.md\ndocs/ops/precedents/real.md\nops/precedents/real.md\n",
  );
  // 三形:判例文件名(PRECEDENTS_DIR)/ cwd 相对(cwd=root)/ docs 仓相对(DOCS_ROOT=root/docs)
  const ok = sh("verify_cited_precedents pkg.md", { env: { PRECEDENTS_DIR: prec, DOCS_ROOT: path.join(root, "docs") }, cwd: root });
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /3 条判例路径全部存在/);

  const ghost = path.join(root, "pkg-ghost.md");
  fs.writeFileSync(ghost, "## 注入判例\n\n判例:ghost.md\n");
  const bad = sh(`verify_cited_precedents '${ghost}'`, { env: { PRECEDENTS_DIR: prec } });
  assert.notEqual(bad.status, 0); // 编造路径非零退出
  assert.match(bad.stderr, /编造\/缺失判例路径: ghost\.md/);

  const none = path.join(root, "pkg-none.md");
  fs.writeFileSync(none, "## 注入判例\n\n无判例(检索词: x)\n");
  const okNone = sh(`verify_cited_precedents '${none}'`, { env: { PRECEDENTS_DIR: prec } });
  assert.equal(okNone.status, 0); // 「无判例」显式声明即过

  const noSec = path.join(root, "pkg-nosec.md");
  fs.writeFileSync(noSec, "## 别的节\n\n正文\n");
  const miss = sh(`verify_cited_precedents '${noSec}'`, { env: { PRECEDENTS_DIR: prec } });
  assert.notEqual(miss.status, 0); // 节缺失非零(防 agent 编造判例)
  assert.match(miss.stderr, /包缺少「注入判例」节/);

  const absent = sh(`verify_cited_precedents '${root}/no-such-pkg.md'`, { env: { PRECEDENTS_DIR: prec } });
  assert.notEqual(absent.status, 0);
  assert.match(absent.stderr, /包不存在/);
});

// ── §3 ledger_append ──────────────────────────────────────────────────
test("§3 ledger_append:首建表头+幂等+逐行落账", (t) => {
  const dir = tmpd("ledger");
  t.after(() => cleanup(dir));
  const lf = path.join(dir, "ledger.md");
  sh(`ledger_append health glm-5.3-flash 'pi_rc=0 out_len=42' '备注一'`, { env: { LEDGER_FILE: lf } });
  const first = fs.readFileSync(lf, "utf8");
  assert.ok(first.startsWith("# 运营轮次台账\n\n| 日期 | 轮次 | model | 用量 | 备注 |\n|---|---|---|---|---|\n"), first); // 表头恰在建档时写
  assert.match(first, /^\| \d{4}-\d{2}-\d{2} \| health \| glm-5\.3-flash \| pi_rc=0 out_len=42 \| 备注一 \|$/m);
  sh(`ledger_append discover default 'pi_rc=0 out_len=100'`, { env: { LEDGER_FILE: lf } });
  const both = fs.readFileSync(lf, "utf8").split("\n");
  assert.equal(both.filter((l) => l === "| 日期 | 轮次 | model | 用量 | 备注 |").length, 1); // 重复追加不重建表头
  assert.equal(both.filter((l) => /^\| \d{4}-\d{2}-\d{2} \|/.test(l)).length, 2); // 两行数据落账
});

// §3b 写口转义(档案页第 2 步 T1,设计 ledger-design.md §2.7):备注含竖线
// 写成 \|,结构竖线仍是 6 个(不物理断表;读侧去转义还原,证据不丢)。
test("§3b ledger_append:备注含竖线转义 \\|,结构竖线恰 6 个", (t) => {
  const dir = tmpd("ledger-esc");
  t.after(() => cleanup(dir));
  const lf = path.join(dir, "ledger.md");
  sh(`ledger_append health pipeline-real 'in=1 out=2 total=3 cost=0.00000000' '信封契约违背: stderr | 尾巴 | 有竖线'`, { env: { LEDGER_FILE: lf } });
  const line = fs.readFileSync(lf, "utf8").split("\n").find((l) => /^\| \d{4}-/.test(l));
  assert.ok(line, "数据行在");
  const bare = line.match(/(?<!\\)\|/g) ?? []; // 未转义竖线 = 结构位
  assert.equal(bare.length, 6, line); // 恰 6 个:行仍 5 格,不断表
  assert.ok(line.includes("stderr \\| 尾巴 \\| 有竖线"), line);
  // 建头表头不被转义面影响
  assert.ok(fs.readFileSync(lf, "utf8").includes("| 日期 | 轮次 | model | 用量 | 备注 |"));
});

// §3c 四格转义全覆盖(修批 P2-4):轮次/model/用量/备注都传竖线,删任一行
// 转义替换就红(旧版只钉备注一行,§3b 不防其余三行回归)。
test("§3c ledger_append:四格都含竖线,未转义竖线恰 6 个", (t) => {
  const dir = tmpd("ledger-esc4");
  t.after(() => cleanup(dir));
  const lf = path.join(dir, "ledger.md");
  sh(`ledger_append 'health|轮' 'glm|5.3' 'in=1|out=2' '备|注'`, { env: { LEDGER_FILE: lf } });
  const line = fs.readFileSync(lf, "utf8").split("\n").find((l) => /^\| \d{4}-/.test(l));
  assert.ok(line, "数据行在");
  const bare = line.match(/(?<!\\)\|/g) ?? []; // 未转义竖线 = 结构位
  assert.equal(bare.length, 6, line); // 恰 6 个:四格内竖线全部转义,仍 5 格不断表
  assert.equal(line.match(/\\\|/g)?.length ?? 0, 4, line); // 转义序对恰 4 个
});

// §3d 换行折叠(修批 P2-2):备注含换行折成空格,仍落一行台账(台账一行一记录)。
test("§3d ledger_append:备注含换行折成空格,仍一行", (t) => {
  const dir = tmpd("ledger-nl");
  t.after(() => cleanup(dir));
  const lf = path.join(dir, "ledger.md");
  sh(`ledger_append health 'glm-5.3-flash' 'in=1 out=2' $'stderr 第一行\n第二行\r\n尾巴'`, { env: { LEDGER_FILE: lf } });
  const lines = fs.readFileSync(lf, "utf8").split("\n").filter((l) => /^\| \d{4}-/.test(l));
  assert.equal(lines.length, 1, lines.join("\n"));
  assert.ok(lines[0].includes("stderr 第一行 第二行 尾巴"), lines[0]);
});

// ── §4 sandbox_assert(一次性临时拷贝仓根,不碰真仓) ──────────────────
// 为什么不用真仓:#607 票 A 评审必须改 1——npm test 并行跑的十几个轮次测试
// (health-e2e/health-probe-chain/add-round/discover-round 等)每轮 RETRO(steps.mjs 的
// RETRO 步)和 CLOSE(add-round.mjs 的 runClose)都调 sandbox_assert,查到即整轮判败;旧版就地往真仓
// backend/ 放污染文件的窗口会让无关轮次红(2026-11-29 评审在 /tmp 复现机制)。
// 改法:lib.sh 的 ROOT 是落位推导(BASH_SOURCE → ../..),把 lib.sh 拷进临时仓根的
// ops/pipeline-core/ 下,ROOT 即指临时目录;git init + 基线提交造干净态,污染/恢复全在临时仓。
test("§4 sandbox_assert:干净态零退出/污染 backend/ 非零+打印清单/清理后恢复(临时拷贝仓根)", (t) => {
  const root = tmpd("sandbox");
  t.after(() => cleanup(root));
  const libDir = path.join(root, "ops", "pipeline-core");
  fs.mkdirSync(libDir, { recursive: true });
  const LIBTMP = path.join(libDir, "lib.sh");
  fs.copyFileSync(LIB, LIBTMP); // ROOT=lib.sh 落位推导 → 指向临时仓根
  for (const d of ["backend", "frontend"]) {
    fs.mkdirSync(path.join(root, d));
    fs.writeFileSync(path.join(root, d, ".gitkeep"), ""); // pathspec 必须有匹配面
  }
  const git = (args) => spawnSync("git",
    ["-c", "user.name=ipr-libsh-test", "-c", "user.email=libsh@test.invalid", "-c", "commit.gpgsign=false", ...args],
    { encoding: "utf8", cwd: root });
  git(["init", "-q", "-b", "main"]);
  git(["add", "-A"]);
  const ci = git(["commit", "-qm", "baseline"]);
  if (ci.status !== 0) return t.skip(`临时仓基线提交失败(${(ci.stderr ?? "").trim().slice(0, 120)})→ SKIP;git 依赖为函数固有,非缺失依赖`);
  const shTmp = (code, env = {}) => {
    const r = spawnSync("bash", ["-c", `. '${LIBTMP}'; ${code}`], { encoding: "utf8", cwd: root, env: { ...process.env, ...env } });
    return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
  };
  const clean = shTmp("sandbox_assert");
  assert.equal(clean.status, 0, clean.stderr); // 沙箱红线:backend/ frontend/ 零改动
  const probe = path.join(root, "backend/.libsh-test-pollution");
  fs.writeFileSync(probe, "x");
  const dirty = shTmp("sandbox_assert");
  assert.notEqual(dirty.status, 0); // 污染即非零
  assert.ok(dirty.stderr.includes(".libsh-test-pollution"), `须打印污染清单,实得:${dirty.stderr}`);
  fs.rmSync(probe, { force: true });
  const restored = shTmp("sandbox_assert");
  assert.equal(restored.status, 0, restored.stderr); // 清理后恢复零退出
});

// ── §4b sandbox_baseline + 基线对拍(#1783,draft 待人裁)────────────────
// 场景 = #1726 当天实红样本:轮前 backend/ipdb/_ops_config.py(生产码)已脏,现行
// HEAD 对拍判红=假红;基线对拍只判「轮内新增改动」——轮前已脏不算轮的账,轮中
// 新增/改 hash/新增未跟踪/删除已脏文件照抓(检测力逐项不变)。
test("§4b 基线对拍:轮前脏不红/轮中新增文件红/轮中改 hash 红/轮中删已脏文件红/轮中提交或 add 轮前脏文件(不红/红)/无参保持现状红", (t) => {
  const root = tmpd("sandbox-baseline");
  t.after(() => cleanup(root));
  const libDir = path.join(root, "ops", "pipeline-core");
  fs.mkdirSync(libDir, { recursive: true });
  const LIBTMP = path.join(libDir, "lib.sh");
  fs.copyFileSync(LIB, LIBTMP);
  fs.mkdirSync(path.join(root, "backend", "ipdb"), { recursive: true });
  fs.mkdirSync(path.join(root, "frontend", "src"), { recursive: true });
  fs.writeFileSync(path.join(root, "backend/.gitkeep"), "");
  fs.writeFileSync(path.join(root, "frontend/src/app.tsx"), "export default 0;\n");
  const git = (args) => spawnSync("git",
    ["-c", "user.name=ipr-libsh-test", "-c", "user.email=libsh@test.invalid", "-c", "commit.gpgsign=false", ...args],
    { encoding: "utf8", cwd: root });
  git(["init", "-q", "-b", "main"]);
  git(["add", "-A"]);
  const ci = git(["commit", "-qm", "baseline"]);
  if (ci.status !== 0) return t.skip(`临时仓基线提交失败(${(ci.stderr ?? "").trim().slice(0, 120)})→ SKIP`);
  const prodFile = path.join(root, "backend/ipdb/_ops_config.py");
  fs.writeFileSync(prodFile, "X = 1\n"); // #1726 场景:轮始前生产码已脏(净态提交之后)
  const shTmp = (code) => {
    const r = spawnSync("bash", ["-c", `. '${LIBTMP}'; ${code}`], { encoding: "utf8", cwd: root });
    return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
  };
  const BL = path.join(root, "baseline.txt");

  // ① 轮前已脏:无参 assert = 现状 HEAD 对拍,判红(行为不变);基线对拍不红(假红整类消失)
  assert.notEqual(shTmp("sandbox_assert").status, 0, "无参保持现状:轮前脏判红");
  const bl = shTmp(`sandbox_baseline '${BL}'`);
  assert.equal(bl.status, 0, bl.stderr);
  const clean = shTmp(`sandbox_assert '${BL}'`);
  assert.equal(clean.status, 0, `轮前脏+轮中不动 → 基线对拍须零退出(假红消失),实得:${clean.stderr}`);
  const BL2 = `${BL}.again`;
  assert.equal(shTmp(`sandbox_baseline '${BL2}'`).status, 0);
  assert.equal(fs.readFileSync(BL, "utf8"), fs.readFileSync(BL2, "utf8"), "同态重拍基线内容须一致");

  // ② 轮中新增未跟踪文件 → 红,清单含新文件名(检测力保留)
  fs.writeFileSync(path.join(root, "backend/ipdb/_escape.py"), "y = 2\n");
  const added = shTmp(`sandbox_assert '${BL}'`);
  assert.notEqual(added.status, 0, "轮中新增文件须红");
  assert.ok(added.stderr.includes("_escape.py"), `须打印新增清单,实得:${added.stderr}`);

  // ③ 轮中进一步改轮前已脏文件(hash 变)→ 红(杀掉纯文本 diff 的劣质实现)
  fs.writeFileSync(prodFile, "X = 2\n");
  const changed = shTmp(`sandbox_assert '${BL}'`);
  assert.notEqual(changed.status, 0, "轮中改已脏文件内容(hash 变)须红");
  assert.ok(changed.stderr.includes("_ops_config.py"), `清单须含被改文件,实得:${changed.stderr}`);

  // ④ 轮中删除基线里已脏的文件 → 红;轮前脏文件在轮中被提交(受控干净态)→ 不红(review-1793
  // P2-2:与设计件 §2B 风险③「改回干净不报」对齐);轮前未跟踪文件被 git add(XY 变迁)→ 红
  // (review-1793 P2-1:状态位入基线行,整行比对)
  fs.rmSync(path.join(root, "backend/ipdb/_escape.py"), { force: true });
  fs.rmSync(prodFile, { force: true }); // 已跟踪脏文件删掉 → 状态变 D、hash 记 "-" → 红且含名
  const gone = shTmp(`sandbox_assert '${BL}'`);
  assert.notEqual(gone.status, 0, "轮中删除基线已跟踪脏文件须红");
  assert.ok(gone.stderr.includes("_ops_config.py"), `删除清单须含文件名,实得:${gone.stderr}`);
  const predirty2 = path.join(root, "backend/ipdb/_pre_dirty2.py");
  fs.writeFileSync(predirty2, "w = 9\n"); // 轮前未跟踪脏(进基线 bl3)
  const bl3 = `${BL}.third`;
  assert.equal(shTmp(`sandbox_baseline '${bl3}'`).status, 0);
  // 轮中提交轮前未跟踪脏文件:基线行(?? 路径 hash)消失且文件在盘 → 不红(P2-2)
  const ci2 = git(["add", predirty2]);
  if (ci2.status !== 0) return t.skip(`临时仓 git add 失败(${(ci2.stderr ?? "").trim().slice(0, 120)})→ SKIP`);
  const ci3 = git(["-c", "user.name=ipr-libsh-test", "-c", "user.email=libsh@test.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "commit predirty during round"]);
  if (ci3.status !== 0) return t.skip(`临时仓提交失败(${(ci3.stderr ?? "").trim().slice(0, 120)})→ SKIP`);
  const committed = shTmp(`sandbox_assert '${bl3}'`);
  assert.equal(committed.status, 0, `轮中提交轮前脏文件(受控干净态)不红,实得:${committed.stderr}`);
  // 轮前未跟踪文件被 git add(XY 从未跟踪变 staged):hash 不变但整行不在基线 → 红(P2-1)
  const staged = path.join(root, "backend/ipdb/_staged_during_round.py");
  fs.writeFileSync(staged, "s = 1\n");
  const bl4 = `${BL}.fourth`;
  assert.equal(shTmp(`sandbox_baseline '${bl4}'`).status, 0);
  const addrc = git(["add", staged]);
  if (addrc.status !== 0) return t.skip(`临时仓 git add 失败(${(addrc.stderr ?? "").trim().slice(0, 120)})→ SKIP`);
  const stagedRed = shTmp(`sandbox_assert '${bl4}'`);
  assert.notEqual(stagedRed.status, 0, "轮中对轮前未跟踪文件 git add(XY 变迁)须红");
  assert.ok(stagedRed.stderr.includes("_staged_during_round.py"), `清单须含文件名,实得:${stagedRed.stderr}`);
});

// ── §5 提示词拆分与语法 ───────────────────────────────────────────────
test("§5 prompts:*-system.md 无占位符/旧 $p.md 已退役/bash -n lib.sh", () => {
  for (const p of ["health", "discover"]) {
    const f = path.join(AGENT, "prompts", `${p}-system.md`);
    assert.ok(fs.existsSync(f), `${p}-system.md 在位`);
    const text = fs.readFileSync(f, "utf8");
    assert.ok(!text.includes("{{"), `${p}-system.md 不得含 {{ 占位符(机制已退役)`);
    assert.ok(!fs.existsSync(path.join(AGENT, "prompts", `${p}.md`)), `旧 ${p}.md 必须退役不在位`);
  }
  const syntax = sh("true"); // bash -n 语法面
  const bn = spawnSync("bash", ["-n", LIB], { encoding: "utf8" });
  assert.equal(bn.status, 0, bn.stderr); // lib.sh 语法通过
  void syntax;
});

// ── §6 真实台账文件(docs 嵌套仓;缺席显式跳过,selftest 同型守卫) ──────
test("§6 真实台账 docs/ops/ledger.md 已建表头(只读)", (t) => {
  const real = path.join(ROOT, "docs/ops/ledger.md");
  if (!fs.existsSync(real)) return t.skip("docs/ops/ledger.md 缺席(嵌套仓未检出)→ SKIP");
  const text = fs.readFileSync(real, "utf8");
  assert.ok(text.includes("| 日期 | 轮次 | model | 用量 | 备注 |"));
});

// ── §7 feed_freshness / freshness_flags / extract_feed_urls ──────────
test("§7 feed_freshness:179/180/200 边界+live+坏端口;freshness_flags 标死键嫌疑", async (t) => {
  // fixture=selftest 同型:独立 python http.server 进程(文件 mtime=Last-Modified;mtime 拍 epoch
  // 留 600s 余量防跨天抖动)。不能用本进程 node:http:spawnSync 阻塞事件循环,curl 会等到超时。
  const dir = tmpd("ff");
  t.after(() => cleanup(dir));
  const setAge = (name, days) => {
    const t2 = new Date(Date.now() - days * 86400e3 - 600e3);
    fs.writeFileSync(path.join(dir, name), "x");
    fs.utimesSync(path.join(dir, name), t2, t2);
  };
  for (const d of [179, 180, 200]) setAge(`f${d}.txt`, d);
  setAge("live.txt", 0);
  const freePort = () => new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => resolve(p)); });
    s.on("error", reject);
  });
  // python http.server 的「Serving HTTP on … port N」行不带 flush,重定向后读不到——
  // 改为自己挑空闲端口 + curl 轮询就绪(selftest 的「随机端口+curl 探活重试」同型)。
  const startPy = async () => {
    const port = await freePort();
    const child = spawn("python3", ["-m", "http.server", String(port), "--bind", "127.0.0.1", "--directory", dir], { stdio: "ignore" });
    for (let i = 0; i < 50; i++) {
      const r = spawnSync("curl", ["-s", "-o", "/dev/null", "--max-time", "1", `http://127.0.0.1:${port}/live.txt`]);
      if (r.status === 0) return { child, port };
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100); // 同步 sleep
    }
    child.kill();
    throw new Error("http.server 起不来");
  };
  const { child: srvChild, port } = await startPy();
  const { child: closedChild, port: closedPort } = await startPy();
  closedChild.kill();
  await new Promise((res) => { closedChild.on("exit", res); });
  t.after(() => { if (srvChild.exitCode === null) srvChild.kill(); });
  const furl = (p, f) => `http://127.0.0.1:${p}/${f}`;
  const urls = [
    furl(port, "f179.txt"), furl(port, "f180.txt"), furl(port, "f200.txt"),
    furl(port, "live.txt"), furl(closedPort, "x"),
  ];
  const r = sh(`feed_freshness ${urls.map((u) => `'${u}'`).join(" ")}`);
  assert.equal(r.status, 0, r.stderr);
  const rows = r.stdout.trim().split("\n");
  assert.equal(rows.length, 5); // 行数守恒(xargs -P 8 并发不丢行)
  const byUrl = new Map(rows.map((l) => { const [u, lm, c] = l.split("\t"); return [u, { lm, c }]; }));
  assert.equal(byUrl.get(urls[0]).c, "179"); // 边界读数
  assert.equal(byUrl.get(urls[1]).c, "180"); // ≥ 门线含 180
  assert.equal(byUrl.get(urls[2]).c, "200");
  assert.equal(byUrl.get(urls[3]).c, "0"); // 活跃源 age=0
  assert.notEqual(byUrl.get(urls[3]).lm, "NO-LM");
  assert.equal(byUrl.get(urls[4]).c, "UNREACHABLE"); // 坏端口

  const flags = sh(`freshness_flags <<< '${r.stdout.trim().replace(/'/g, `'\\''`)}'`);
  assert.equal(flags.status, 0);
  assert.match(flags.stdout, /死键嫌疑.*f180\.txt/);
  assert.match(flags.stdout, /死键嫌疑.*f200\.txt/);
  assert.ok(!flags.stdout.includes("f179.txt"), "179 天不标(边界不越界)");
  assert.ok(!flags.stdout.includes("live.txt"), "活跃源不标");
  assert.match(flags.stdout, new RegExp(`不可达.*:${closedPort}/`));
});

test("§7 extract_feed_urls:真实清单 ≥EFU_BASELINE 全 https+排除面;-t 标源对 fixture", () => {
  const r = sh("extract_feed_urls");
  assert.equal(r.status, 0, r.stderr);
  const lines = r.stdout.trim().split("\n").filter((l) => l !== "");
  const EFU_BASELINE = 178; // 基线(#1802 myip_ms 撤源删清单行 −1(179→178,2026-12-28);#1804 validin_phish_feed 域名清单端点行 +1(178→179,2026-12-24 并 master 后);#1845 iptoasn 撤源删清单行 −1(179→178,2026-12-23 并 #1807 后 master);#1807 dnsbunker_cti domains.txt 端点行 +1(178→179,基于 #1805 后的 master 合并树);#1805 unit42_timely_iocs codeload tarball 端点行 +1(177→178);#1803 sapics_origin_asn origin-asn.csv 端点行 +1(176→177,2026-12-22,基于 #1806/#1768 后 master);#1806 codelake_hashes malicious-hashes.txt 端点行 +1(175→176;2026-12-22);#1768 protonvpn 撤源删清单行 −1(176→175;2026-12-22);#1455 codelake malicious-domains.txt 端点行 +1(175→176;2026-12-20 并 master 后重核 #1483 second_edge_intel 三端点行(sgitf_ai_agents domains.txt / artex_ioc_feed iocs.csv / threatdefence indicators.csv)+3(170→173)+ #1498 certsi_hashes 端点行 +1(173→174)+ #1502 phishdestroy 域名清单端点行 +1(174→175(#1457 sgitf_ai_agents 域名清单端点 +1(169→170;#1458 artex_ioc_feed 端点行 +1(168→169;2026-12-20 #1456 threatdefence 端点行 +1(167→168;2026-12-20 并 master #1480 后 smet_nrd 与 threatcluster 两行同在,166→167);2026-12-19 #1459 threatcluster hashes.csv 端点行 +1;2026-12-19 #1460 smet_nrd 端点行 +1;2026-12-19 #1452 phishing_database 端点行 +1;2026-12-19 #1450 aprensec_malware 端点行 +1;2026-12-19 #1449 phishunt 端点行 +1;2026-12-19 #1451 loldrivers 端点行 +1;2026-12-19 #1448 spamdomains 域名清单端点 +1;2026-12-18 #1355 sapics_user_country 两端点行 +2;2026-12-18 #1178 jp_mobile_carriers 四端点行 +4;2026-12-18 #1350 offensive_agency hosts.ndjson 端点行 +1;2026-12-16 #1177 netlas_free_iocs 端点行 +1;2026-12-12 #1069 netapi_domains 域名清单面端点 +1;2026-12-10 #1020 threatbook_aiagent 两份 feed 端点 +2;2026-11-30 上调 124→125,#685 补 maltrail_mass_scanner 端点行 1 条;2026-12-02 下调 125→123,撤源 data_shield/ziyadnz 删 2 行 URL;2026-12-04 上调 123→126,#823 cloud_ranges 补 Vultr/Linode/DigitalOcean 三条官方 geofeed 端点;2026-12-04 上调 126→139,#829 vps_geofeeds 补 13 条商家官方 geofeed 端点;2026-12-04 上调 139→147,#830 vps_geofeeds 第二批补 8 条商家官方 geofeed 端点;2026-12-07 上调 147→148,#949 rir_org 补 ARIN networks.csv 端点行 1 条;2026-12-11 上调 148→149,#1039 netapi 补 JSONL 端点行 1 条);合法缩量须同 PR 显式下调

  assert.ok(lines.length >= EFU_BASELINE, `清单条数 ${lines.length} ≥ 基线 ${EFU_BASELINE}(防漂移)`);
  assert.ok(lines.every((l) => l.startsWith("https://")), "清单全 https(防劣质增量)");
  assert.ok(lines.includes("https://binarydefense.com/banlist.txt"), "binarydefense feed 在场(#1565 主域改直连)");
  assert.ok(lines.every((l) => !l.includes("{")), "排除 {token} 模板(ipinfo/ip2location 占位符)");
  assert.ok(!lines.some((l) => l.includes("abuseipdb.com/account")), "排除账号页(事故形状不回流)");
  assert.ok(!lines.some((l) => l.includes("confirmation.aspx")), "排除微软下载确认页");
  assert.ok(!lines.some((l) => /^https:\/\/dataplane\.org\/?$/.test(l)), "排除 dataplane 首页(冻结 291 天伪报事故形状)");
  assert.ok(!lines.some((l) => l.includes("v2/files/exports")), "排除 abuse.ch key 占位形状(匿名 404 伪报)");
  assert.ok(!lines.some((l) => /^https:\/\/raw\.githubusercontent\.com\/.*\/$/.test(l)), "raw 无尾斜杠截断形(多行拼接事故形状)");

  // -t 模式 fixture:行内 # 首词标源,异形→"-";^# 全注释排除;行内 # 后内容剥除;空行不产出行
  const man = tmpd("efu");
  const manFile = path.join(man, "manifest.txt");
  fs.writeFileSync(manFile, [
    "# 分组头:https://fixture.example/comment-only.txt",
    "https://fixture.example/code-feed.txt # source_a",
    "",
    "https://fixture.example/accounts.json # source_b(行内注释含 https://fixture.example/trailing.txt,只取首列)",
    "https://fixture.example/no-tag.txt",
    "https://fixture.example/weird.txt # 大写异形",
  ].join("\n"));
  try {
    const tsv = sh(`extract_feed_urls -t '${manFile}'`);
    assert.equal(tsv.status, 0, tsv.stderr);
    const got = tsv.stdout.trim().split("\n");
    assert.ok(got.includes("https://fixture.example/code-feed.txt\tsource_a"));
    assert.ok(got.includes("https://fixture.example/accounts.json\tsource_b"));
    assert.ok(got.includes("https://fixture.example/no-tag.txt\t-"));
    assert.ok(got.includes("https://fixture.example/weird.txt\t-"), "非 ^[a-z0-9_]{1,32}$ 标源回落 -");
    assert.ok(!got.some((l) => l.includes("comment-only")), "^# 全注释行排除");
    assert.ok(!got.some((l) => l.includes("trailing")), "行内 # 后内容剥除");
  } finally {
    cleanup(man);
  }
});

// ── §7b P1 T2 降噪三刀:TOKEN_REQUIRED 分类 / raw.github 重试 / 确定性失败不重试 ──
// stub curl:PATH 前置传输层替身,计数文件按 URL 键分铺;头形对齐 _ff_code 解析。
// tokenwall→403;flaky→前两次 500 第三次起 200;hang→curl rc 28;其余→404。
// 变异③钩子:lib.sh _ff_probe 的 raw.github 重试改 0 → raw flaky 计数 3→2、读数变 UNREACHABLE,本组红。
test("§7b _ff_probe:403→TOKEN_REQUIRED 恰 2 次;raw 两连 500 重试恰 3 次;非 raw/404 不重试", (t) => {
  const dir = tmpd("t2");
  t.after(() => cleanup(dir));
  const stub = path.join(dir, "stubs");
  const cnt = path.join(dir, "cnt");
  fs.mkdirSync(stub);
  fs.mkdirSync(cnt);
  fs.writeFileSync(path.join(stub, "curl"), `#!/usr/bin/env bash
url="\${@: -1}"
key="$(printf '%s' "$url" | tr -cd 'a-zA-Z0-9' | tail -c 24)"
n=$(( $(cat "${cnt}/$key" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "${cnt}/$key"
case "$url" in
  *tokenwall*) printf 'HTTP/1.1 403 Forbidden\\r\\nContent-Length: 0\\r\\n\\r\\n'; exit 0 ;;
  *flaky*)
    if (( n <= 2 )); then
      printf 'HTTP/1.1 500 Internal Server Error\\r\\nContent-Length: 0\\r\\n\\r\\n'
    else
      printf 'HTTP/1.1 200 OK\\r\\nLast-Modified: %s\\r\\nContent-Length: 4\\r\\n\\r\\n' "$(date -u '+%a, %d %b %Y %H:%M:%S GMT')"
    fi
    exit 0 ;;
  *hang*) exit 28 ;;
  *nolm*) printf 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'; exit 0 ;;
esac
printf 'HTTP/1.1 404 Not Found\\r\\nContent-Length: 0\\r\\n\\r\\n'
`);
  fs.chmodSync(path.join(stub, "curl"), 0o755);
  const probe = (url) => sh(`_ff_probe '${url}'`, { env: { PATH: `${stub}:${process.env.PATH}` } });
  const col = (out, i) => out.trim().split("\t")[i];
  const calls = (url) => parseInt(fs.readFileSync(path.join(cnt, url.replace(/[^a-zA-Z0-9]/g, "").slice(-24)), "utf8").trim(), 10);

  const tok = probe("https://api.tokenwall.example/feed.txt");
  assert.equal(col(tok.stdout, 2), "TOKEN_REQUIRED", tok.stdout); // 401/403 → 需令牌·正常
  const tokFlags = sh(`freshness_flags <<< '${tok.stdout.trim()}'`);
  assert.ok(tokFlags.stdout.trim() === "", "TOKEN_REQUIRED 不进异常旗标(与 NO-LM 同待遇)");
  assert.equal(calls("https://api.tokenwall.example/feed.txt"), 2); // 鉴权墙不重试:HEAD+Range 恰 2 次

  const raw = probe("https://raw.githubusercontent.com/flaky-org/feed.txt");
  assert.match(col(raw.stdout, 2), /^\d+$/, `raw 前两连 500 重试后拿到读数,实得:${raw.stdout}`); // 变异③钩子之一
  assert.equal(calls("https://raw.githubusercontent.com/flaky-org/feed.txt"), 3); // 重试恰多一轮:HEAD+GET+重试 HEAD

  const noraw = probe("https://flaky-host.example/feed.txt");
  assert.equal(col(noraw.stdout, 2), "UNREACHABLE", noraw.stdout);
  assert.equal(col(noraw.stdout, 3), "http_500", "终末状态码精确成族");
  assert.equal(calls("https://flaky-host.example/feed.txt"), 2); // 重试仅限 raw.github

  const gone = probe("https://raw.githubusercontent.com/gone-org/feed.txt");
  assert.equal(col(gone.stdout, 2), "UNREACHABLE", gone.stdout);
  assert.equal(col(gone.stdout, 3), "http_404");
  assert.equal(calls("https://raw.githubusercontent.com/gone-org/feed.txt"), 2); // 瞬时门不含 4xx,不重试

  const hang = probe("https://hang-host.example/feed.txt");
  assert.equal(col(hang.stdout, 2), "UNREACHABLE", hang.stdout);
  assert.equal(col(hang.stdout, 3), "net_timeout", "rc28 超时单列(与 _ops_detectors timeout 族同签)");

  const nolm = probe("https://nolm-host.example/feed.txt"); // 200 但缺 Last-Modified 头
  assert.equal(col(nolm.stdout, 1), "NO-LM", nolm.stdout);
  assert.equal(col(nolm.stdout, 2), "NO-LM");
  assert.equal(calls("https://nolm-host.example/feed.txt"), 1); // HEAD 已 200,不降级 GET
});

// ── §9 提示词条款钉子(selftest §9 逐条) ──────────────────────────────
test("§9 提示词条款钉:discover 谓词/入队/结果单处置;health 快照+处置", () => {
  const disc = fs.readFileSync(path.join(AGENT, "prompts", "discover-system.md"), "utf8");
  for (const kw of ["sunset_frozen", "mirror_echo", "zero_asset"]) assert.ok(disc.includes(kw), `discover 谓词 ${kw} 在文`);
  assert.ok(disc.includes("0.25") && disc.includes("control_pass"), "discover 自动入队条件在文");
  assert.ok(disc.includes("失败结果单处置") && disc.includes("禁止替失败补数"), "discover 结果单处置条款在文");
  assert.ok(disc.includes("工具返回验证"), "discover 工具返回验证条款在文");
  for (const kw of ["channel_missing", "channel_auth", "quota"]) assert.ok(disc.includes(kw), `结果单处置三新码 ${kw} 在文`);
  assert.match(disc, /暂态.{0,80}(≤1|≤ 1)/, "可重试仍限暂态≤1 次");
  const health = fs.readFileSync(path.join(AGENT, "prompts", "health-system.md"), "utf8");
  assert.ok(health.includes("health_snapshot") && health.includes("失败结果单处置"), "health 快照工具+处置条款在文");
});

// ── §12 装配面钉子(PR #177 判例:容器无 gh → gh_search 双通道全灭) ────
test("§12 Dockerfile gh CLI 装配行+版本 pin;deploy/ops-cron.md GH_TOKEN 文档在案", () => {
  const dockerfile = fs.readFileSync(path.join(ROOT, "Dockerfile"), "utf8");
  assert.ok(dockerfile.includes("cli/cli"), "gh CLI 装配行在案(官方 tar.gz pin 版本)");
  assert.ok(dockerfile.includes("GH_VERSION"), "gh 版本 pin 变量在案");
  const cron = fs.readFileSync(path.join(ROOT, "deploy/ops-cron.md"), "utf8");
  assert.ok(cron.includes("GH_TOKEN"), "ops-cron.md GH_TOKEN 凭证文档在案");
});
