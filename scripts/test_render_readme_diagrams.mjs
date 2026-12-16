// test_render_readme_diagrams.mjs — #1075 步骤 4:生成器吃登记表派生数。
// SPEC 里的源数字面量(77/69/8)换成 {public_total}/{keyless_public}/{keyed}
// 占位符,数从 --counts JSON 文件吃;不给 --counts 就兜底 exec
// `python3 scripts/check_source_counts.py --json`。缺键或任何失败 → 退出 2、不写文件
// (fail-loud,不静默填 0)。输出目录可用环境变量 IPRADAR_DIAGRAMS_OUT 覆盖(测试用;
// 缺省 assets/diagrams)。--check 逐字节比对逻辑不动。
// 跑法:node --test scripts/test_render_readme_diagrams.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = path.join(ROOT, "scripts", "render_readme_diagrams.mjs");

function tmpOut() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "diagrams-out-"));
}

function run(args, envExtra = {}) {
  return execFileSync(process.execPath, [SCRIPT, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    env: { ...process.env, ...envExtra },
  });
}

function countsFile(tmp, counts) {
  const f = path.join(tmp, "counts.json");
  fs.writeFileSync(f, JSON.stringify(counts));
  return f;
}

const REAL_COUNTS = {
  public_total: 77, keyless_public: 69, keyed: 8,
  // registered/key_envs 照 --json 真实形态给名单数组(修批 P2-3 必查键要求;
  // 修批2:substCounts 对 {registered} 也取 .length)。此文件未接进门,
  // 手跑 node --test scripts/test_render_readme_diagrams.mjs 验证。
  registered: Array.from({ length: 78 }, (_v, i) => `src_${i}`),
  key_envs: ["A", "B", "C", "D", "E", "F"],
};

test("--counts 文件:占位符被派生数替换,写入覆盖的输出目录", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "diagrams-cnt-"));
  const out = tmpOut();
  run(["--counts", countsFile(tmp, { ...REAL_COUNTS, public_total: 99, keyless_public: 91 })],
      { IPRADAR_DIAGRAMS_OUT: out });
  const en = fs.readFileSync(path.join(out, "pipeline.svg"), "utf8");
  const zh = fs.readFileSync(path.join(out, "pipeline.zh-CN.svg"), "utf8");
  assert.match(en, /99 public sources to one verdict/);
  assert.match(en, /91 keyless, 8 keyed/);
  assert.match(zh, /从 99 个公开源到一句话结论/);
  assert.match(zh, /91 个免密钥，8 个要密钥/);
});

test("--counts 缺键:退出非零、不写任何文件(fail-loud,不填 0)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "diagrams-miss-"));
  const out = tmpOut();
  const f = countsFile(tmp, { public_total: 77, keyless_public: 69 });  // 缺 keyed
  assert.throws(() => run(["--counts", f], { IPRADAR_DIAGRAMS_OUT: out }));
  assert.equal(fs.existsSync(path.join(out, "pipeline.svg")), false);
});

test("registered 为名单数组(--json 真实形态):render 正常出图,不把名单渲染进 SVG", () => {
  // #1075 修批2:substCounts 对 {registered} 取 .length(与 {key_envs} 同路),
  // 夹具照 --json 真实形态给数组,SPEC 现未用 {registered} 占位符,SVG 不得出现名单串。
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "diagrams-arr-"));
  const out = tmpOut();
  const f = countsFile(tmp, { ...REAL_COUNTS,
    registered: Array.from({ length: 78 }, (_v, i) => `src_${i}`) });
  run(["--counts", f], { IPRADAR_DIAGRAMS_OUT: out });
  const en = fs.readFileSync(path.join(out, "pipeline.svg"), "utf8");
  assert.match(en, /77 public sources to one verdict/);
  assert.doesNotMatch(en, /src_0/);
});

test("--counts 路径不存在:退出非零、不写任何文件", () => {
  const out = tmpOut();
  assert.throws(() => run(["--counts", path.join(ROOT, "no", "such", "counts.json")],
                          { IPRADAR_DIAGRAMS_OUT: out }));
  assert.equal(fs.existsSync(path.join(out, "pipeline.svg")), false);
});

test("不带 --counts:兜底 check_source_counts --json,真仓 --check 绿(生成字节不漂)", () => {
  const out = run(["--check"]);
  assert.match(out, /ok pipeline\.svg/);
  assert.match(out, /ok pipeline\.zh-CN\.svg/);
});
