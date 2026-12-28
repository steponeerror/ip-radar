// exits.test.mjs — #2137:pushAnomalyLark 转发 webhookExit 后的三态钉面(skip/dry_run/failed)。
// 只钉 env 读数与转发契约;通道逻辑在 finding-exit.mjs 单源,经 round-fail-alert.test.mjs 间接覆盖。
import test from "node:test";
import assert from "node:assert/strict";
import { pushAnomalyLark } from "../bench/evolution/exits.mjs";

const noopExec = async () => { throw new Error("dry/skip 态不应起 exec"); };

test("IP_RADAR_ALERT_URLS 未配置 → status skip", async () => {
  const r = await pushAnomalyLark({ title: "t", body: "b", env: {}, dryRun: false, exec: noopExec });
  assert.equal(r.status, "skip");
  assert.equal(r.urls_n, 0);
  assert.match(r.reason, /IP_RADAR_ALERT_URLS/);
});

test("EVOLVE_EXITS_DRY_RUN=1 → status dry_run 且 urls_redacted 脱敏", async () => {
  const r = await pushAnomalyLark({ title: "t", body: "b", env: { IP_RADAR_ALERT_URLS: "https://example.com/webhook/secret1234", EVOLVE_EXITS_DRY_RUN: "1" }, exec: noopExec });
  assert.equal(r.status, "dry_run");
  assert.equal(r.urls_n, 1);
  assert.ok(!JSON.stringify(r.urls_redacted).includes("secret1234"), "全量 URL 不许出现在脱敏结果里");
});

test("假 exec 抛 rc=127 → status failed、code=channel_missing", async () => {
  const exec = async () => { const e = new Error("no apprise"); e.code = "ENOENT"; throw e; };
  const r = await pushAnomalyLark({ title: "t", body: "b", env: { IP_RADAR_ALERT_URLS: "https://example.com/hook" }, dryRun: false, exec });
  assert.equal(r.status, "failed");
  assert.equal(r.code, "channel_missing");
  assert.match(r.reason, /channel_missing|rc=127/);
});

test("opts.dryRun=false 优先于 EVOLVE_EXITS_DRY_RUN=1 → 真调 exec,status failed", async () => {
  let called = 0;
  const exec = async () => { called++; throw new Error("boom"); };
  const r = await pushAnomalyLark({ title: "t", body: "b", env: { IP_RADAR_ALERT_URLS: "https://example.com/hook", EVOLVE_EXITS_DRY_RUN: "1" }, dryRun: false, exec });
  assert.equal(called, 1, "显式 dryRun=false 时 env 的 DRY_RUN 不生效,必须真调 exec");
  assert.equal(r.status, "failed");
  assert.equal(r.code, "webhook_failed");
});
