// scan-registry-face.test.mjs — scanRegistryFace 声明源面(评审 review-1907
// P1-1):sources.d/*.yaml 声明源并入已接源注册表面,否则候选宇宙少 10 条、
// 同名候选被当成新源。真实仓跑一次(读真 sources.d,不造夹具=防判法漂移)
// + tmp 树钉 evidence_ptr 形与排序。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = import.meta.dirname;
const CORE = path.join(HERE, "../../pipeline-core");
const { scanRegistryFace } = await import(path.join(CORE, "pipeline/steps.mjs"));

const OPS_ROOT = path.resolve(HERE, "../..");
const REPO_ROOT = path.resolve(OPS_ROOT, "..");

test("scanRegistryFace:真实仓含 sources.d 声明源(≥10 条,evidence_ptr=YAML 路径)", () => {
  const { rows, missing } = scanRegistryFace(REPO_ROOT);
  assert.equal(missing, null);
  const decl = rows.filter((r) => r.evidence_ptr.startsWith("backend/ipdb/sources.d/"));
  assert.ok(decl.length >= 10, `声明源行应 ≥10,实得 ${decl.length}`);
  for (const r of decl) {
    assert.match(r.evidence_ptr, /^backend\/ipdb\/sources\.d\/[A-Za-z0-9_-]+\.yaml$/, r.name);
    assert.ok(fs.existsSync(path.join(REPO_ROOT, r.evidence_ptr)), r.evidence_ptr);
    assert.equal(r.source_channel, "source_registry");
    assert.equal(r.status, "integrated");
  }
  // 与后端注册表同律:声明源名字面在仓内声明文件里都真实存在
  assert.ok(decl.some((r) => r.name === "binarydefense"));
  // 全表按源名排序(P2-3 同律:命令与发现面都按源名)
  const names = rows.map((r) => r.name);
  assert.deepEqual(names, [...names].sort());
});

test("scanRegistryFace:tmp 树声局面并入 + 缺 _sources 目录仍 missing", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "scanface-"));
  const src = path.join(root, "backend/ipdb/_sources");
  const decl = path.join(root, "backend/ipdb/sources.d");
  fs.mkdirSync(src, { recursive: true });
  fs.mkdirSync(decl, { recursive: true });
  fs.writeFileSync(path.join(src, "spamhaus.py"), "class X: pass\n");
  fs.writeFileSync(path.join(decl, "zz.yaml"), "name: decl_zz\nparser: ip_list\n");
  const { rows, missing } = scanRegistryFace(root);
  assert.equal(missing, null);
  assert.deepEqual(rows.map((r) => r.name), ["decl_zz", "spamhaus"]); // 按源名排序
  assert.equal(rows[0].evidence_ptr, "backend/ipdb/sources.d/zz.yaml");
  // 声明目录缺席:Python 面照常,不炸
  fs.rmSync(decl, { recursive: true });
  const r2 = scanRegistryFace(root);
  assert.equal(r2.missing, null);
  assert.equal(r2.rows.length, 1);
  // _sources 目录缺席:missing 留痕
  fs.rmSync(src, { recursive: true });
  const r3 = scanRegistryFace(root);
  assert.match(r3.missing, /missing \(.*_sources\)/);
  assert.deepEqual(r3.rows, []);
});
