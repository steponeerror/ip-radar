// api-keys-probe.test.mjs — #1892 API key 功能探针单元(2026-12-23 事故面:
// 部署子代理显式 -f 丢 override,容器丢 IP_RADAR_API_JWT_SECRET,API key 功能
// 停 2 小时 17 分无自动面报出)。#1897 回修(P0-1):/api/keys 根本不是路由,
// 探针换 GET /api/lookup/1.1.1.1 + web 客户口头 + junk Bearer key,401 = 鉴权门
// 正常、503 = 功能被关。三面钉:
// ①steps.mjs apiKeyProbeReading / jwtSecretCount 纯注入面(fetchImpl/readFile 换桩,
//   零网络零 /proc 依赖);②round-report.mjs 报告行装配(正常/被关/没探到/缺席)
//   与结论三档(被关至少「看一眼」,#1897 P2-5);③「要你看的事」首段清单只收 disabled。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = import.meta.dirname;
const { apiKeyProbeReading, jwtSecretCount } = await import(
  path.join(HERE, "../../pipeline-core/pipeline/steps.mjs"));
const { renderRoundReport, conclusion3Tier } = await import(
  path.join(HERE, "../../pipeline-core/pipeline/round-report.mjs"));

const AK_ENV = { OPS_HEALTH_SITE_URL: "https://ak-test.example.org" };
const USAGE_H = { input: 8765, output: 689, totalTokens: 9454, cost: 0.00165925 };

const resp = (status) => ({ status });
const okFetch = (status) => async () => resp(status);
const deadFetch = async () => { throw new Error("boom"); };

const render = (dir) => renderRoundReport({
  roundId: "2026-12-23-1900-health", type: "health", engine: "pipeline-v2",
  ctx: { dir, usage: USAGE_H, state: { stages: [], monthly_admission: null }, envelope: null },
  stages: [],
});

const baseDir = () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-ak-probe-"));
  fs.writeFileSync(path.join(dir, "gates.json"), JSON.stringify({ records: [] }));
  fs.writeFileSync(path.join(dir, "02-verify-survivors.json"), JSON.stringify({ survivors: [] }));
  fs.writeFileSync(path.join(dir, "02-verify-suppressed.json"), JSON.stringify({ suppressed: [] }));
  fs.writeFileSync(path.join(dir, "03-triage-hypotheses.json"), JSON.stringify({ hypotheses: [] }));
  fs.writeFileSync(path.join(dir, "08-anchor-sweep.json"), JSON.stringify({ n_total: 5, n_fail: 0 }));
  return dir;
};

// ── ①探针读数 ──────────────────────────────────────────────────────────────

test("apiKeyProbeReading:401 → reachable、不判关(#1897:密钥在,junk key 解不开 = 鉴权门正常)", async () => {
  const r = await apiKeyProbeReading({ fetchImpl: okFetch(401), env: AK_ENV });
  assert.equal(r.reachable, true);
  assert.equal(r.http_status, 401);
  assert.equal(r.disabled, false);
});

test("apiKeyProbeReading:探针打 /api/lookup/1.1.1.1 带 web 口头 + junk Bearer key(#1897 P0-1)", async () => {
  let seenUrl, seenInit;
  await apiKeyProbeReading({ fetchImpl: async (u, init) => { seenUrl = u; seenInit = init; return resp(401); },
    env: AK_ENV });
  assert.equal(seenUrl, "https://ak-test.example.org/api/lookup/1.1.1.1");
  assert.equal(seenInit.headers["x-ipradar-client"], "web");
  assert.match(seenInit.headers.authorization, /^Bearer /);
});

test("apiKeyProbeReading:503 → disabled(#1892 事故形态:api_key_dep admin_disabled)", async () => {
  const r = await apiKeyProbeReading({ fetchImpl: okFetch(503), env: AK_ENV });
  assert.equal(r.disabled, true);
  assert.equal(r.http_status, 503);
});

test("apiKeyProbeReading:网络失败/其它状态码都不判关(宁少算)", async () => {
  const err = await apiKeyProbeReading({ fetchImpl: deadFetch, env: AK_ENV });
  assert.equal(err.reachable, false);
  assert.equal(err.disabled, false, "不可达不许判成被关");
  const other = await apiKeyProbeReading({ fetchImpl: okFetch(502), env: AK_ENV });
  assert.equal(other.disabled, false, "502(如启动期)不是被关");
  const r404 = await apiKeyProbeReading({ fetchImpl: okFetch(404), env: AK_ENV });
  assert.equal(r404.disabled, false, "404(如路径被拦)也不是被关");
});

test("apiKeyProbeReading:未设 OPS_HEALTH_SITE_URL = 探针关(回 null,测试面零网络)", async () => {
  assert.equal(await apiKeyProbeReading({ fetchImpl: okFetch(404), env: {} }), null);
});

test("apiKeyProbeReading:OPS_HEALTH_SITE_URL 决定探针站点", async () => {
  let seen;
  await apiKeyProbeReading({ fetchImpl: async (u) => { seen = u; return resp(404); },
    env: { OPS_HEALTH_SITE_URL: "https://example.test//" } });
  assert.equal(seen, "https://example.test/api/lookup/1.1.1.1", "尾斜杠剥掉再拼鉴权探针路径");
});

test("jwtSecretCount:NUL 分隔 environ 只计数不暴露值;读不了带 read_error", () => {
  const buf = Buffer.from(`PATH=/bin\0IP_RADAR_API_JWT_SECRET=super-secret-value\0FOO=1\0`, "latin1");
  const r = jwtSecretCount(() => buf);
  assert.equal(r.count, 1);
  assert.equal(r.read_error, false);
  assert.ok(!JSON.stringify(r).includes("super-secret-value"), "计数面不许把值带出去");
  const zero = jwtSecretCount(() => Buffer.from("PATH=/bin\0", "latin1"));
  assert.deepEqual(zero, { count: 0, read_error: false }, "不在 = 0(读到了才许说 0)");
  const unreadable = jwtSecretCount(() => { throw Object.assign(new Error("denied"), { code: "EACCES" }); });
  assert.deepEqual(unreadable, { count: null, read_error: true }, "读不了不伪装成「不在」");
});

// ── ②报告行装配 ────────────────────────────────────────────────────────────

test("「这轮查了什么」:探针正常 401 写一行含 JWT 计数;缺席工件不加行", () => {
  const dir = baseDir();
  try {
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({
      urls_n: 5, buckets: {}, retention_lag: { file_present: false, over_24h: [] },
      api_keys: { url: "https://x.test", reachable: true, http_status: 401, disabled: false,
        jwt_p1: { count: 1, read_error: false } } }));
    const rep = render(dir);
    assert.match(rep, /- API key 探针:\/api\/lookup 鉴权探针回 401\(401 = 鉴权门正常\),JWT 密钥计数 1。 — 01-probe-summary\.json/);
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({
      urls_n: 5, buckets: {}, retention_lag: { file_present: false, over_24h: [] } }));
    assert.ok(!render(dir).includes("API key 探针"), "旧形状工件(无 api_keys)不加行");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("「这轮查了什么」:503 写被关行;read_error 计数写「读不了」不编数", () => {
  const dir = baseDir();
  try {
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({
      urls_n: 5, buckets: {}, retention_lag: { file_present: false, over_24h: [] },
      api_keys: { reachable: true, http_status: 503, disabled: true,
        jwt_p1: { count: null, read_error: true } } }));
    const rep = render(dir);
    assert.match(rep, /- API key 功能被关:\/api\/lookup 鉴权探针回 503\(JWT 密钥计数读不了\)。 — 01-probe-summary\.json/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("「这轮查了什么」:没探到(不可达)写「不判关」行,不与被关混淆", () => {
  const dir = baseDir();
  try {
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({
      urls_n: 5, buckets: {}, retention_lag: { file_present: false, over_24h: [] },
      api_keys: { reachable: false, http_status: null, disabled: false, jwt_p1: { count: 1, read_error: false } } }));
    const rep = render(dir);
    assert.match(rep, /API key 探针没探到/);
    assert.ok(!rep.includes("API key 功能被关"), "不可达不写被关行(宁少算)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("「要你看的事」:只收 disabled(503);正常态不进首段清单", () => {
  const dir = baseDir();
  try {
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({
      urls_n: 5, buckets: {}, retention_lag: { file_present: false, over_24h: [] },
      api_keys: { reachable: true, http_status: 503, disabled: true, jwt_p1: { count: 0, read_error: false } } }));
    const rep = render(dir);
    assert.ok(rep.includes("## 要你看的事"), "被关 = 要人看");
    // #1897 P2-4:JWT 句按手上计数实况写(计数 0 就写 0),不固定写「很可能没进容器」
    assert.match(rep, /- API key 功能被关:\/api\/lookup 鉴权探针回 503\(容器 JWT 密钥计数 0;部署 override 丢失事故面\)。 — 01-probe-summary\.json/);
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({
      urls_n: 5, buckets: {}, retention_lag: { file_present: false, over_24h: [] },
      api_keys: { reachable: true, http_status: 401, disabled: false, jwt_p1: { count: 1, read_error: false } } }));
    assert.ok(!render(dir).includes("API key 功能被关"), "401 正常态不进「要你看的事」");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("结论三档(#1897 P2-5):API key 被关至少「看一眼」,不落「不用管」;正常态不抬档", () => {
  const dir = baseDir();
  try {
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({
      urls_n: 5, buckets: {}, retention_lag: { file_present: false, over_24h: [] },
      api_keys: { reachable: true, http_status: 503, disabled: true, jwt_p1: { count: 0, read_error: false } } }));
    const c = conclusion3Tier({ type: "health", dir, stages: [] });
    assert.equal(c.tier, "看一眼");
    assert.match(c.why, /API key 功能被关/);
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({
      urls_n: 5, buckets: {}, retention_lag: { file_present: false, over_24h: [] },
      api_keys: { reachable: true, http_status: 401, disabled: false, jwt_p1: { count: 1, read_error: false } } }));
    assert.equal(conclusion3Tier({ type: "health", dir, stages: [] }).tier, "不用管",
      "正常态不抬档(空信号面仍「不用管」)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
