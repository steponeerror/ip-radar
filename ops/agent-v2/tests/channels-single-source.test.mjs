// channels-single-source.test.mjs — 渠道闭集单源钉(#562 收尾三件之三)。
// 三面:①同一对象钉——discover-candidate.mjs 转出口的 SOURCE_CHANNELS 与 channels.mjs
// 导出是同一个对象(strictEqual;手抄一份即换对象=红);②派生律钉——SCAN_WEB_CHANNELS ⊆
// SCAN_CHANNELS,且 SOURCE_CHANNELS 恰为 SCAN_CHANNELS 折叠粗类(source_registry→registry、
// web 三员→web);③值域钉——粗类三员与细粒度五员不变(漂移=人裁)。
import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";

const HERE = import.meta.dirname;
const channels = await import(path.join(HERE, "../../pipeline-core/pipeline/channels.mjs"));
const candidate = await import(path.join(HERE, "../../pipeline-core/pipeline/discover-candidate.mjs"));

test("两处引用同一对象:discover-candidate 转出口 SOURCE_CHANNELS === channels.mjs 单源对象", () => {
  assert.strictEqual(candidate.SOURCE_CHANNELS, channels.SOURCE_CHANNELS);
});

test("派生律:web 三员 ⊆ SCAN_CHANNELS;SOURCE_CHANNELS 恰为 SCAN_CHANNELS 粗类折叠", () => {
  const { SCAN_WEB_CHANNELS, SCAN_CHANNELS, SOURCE_CHANNELS } = channels;
  for (const c of SCAN_WEB_CHANNELS) assert.ok(SCAN_CHANNELS.includes(c), `${c} 应在 SCAN_CHANNELS 内`);
  const folded = [...new Set(SCAN_CHANNELS.map((c) => (c === "source_registry" ? "registry" : SCAN_WEB_CHANNELS.includes(c) ? "web" : c)))];
  assert.deepEqual(folded, [...SOURCE_CHANNELS]);
});

test("值域钉:粗类三员/细粒度五员不变(漂移=人裁)", () => {
  assert.deepEqual([...channels.SCAN_WEB_CHANNELS], ["web_search", "web_read", "rss_parse"]);
  assert.deepEqual([...channels.SCAN_CHANNELS], ["source_registry", "needs", "web_search", "web_read", "rss_parse"]);
  assert.deepEqual([...channels.SOURCE_CHANNELS], ["registry", "needs", "web"]);
});
