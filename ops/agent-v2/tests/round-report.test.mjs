// round-report.test.mjs — round-report.mjs 分型读数单元(#772:S-8 票 A 残留补钉;
// 原 rounds.test.mjs 缺 NEEDS.md 用例随 selftest-pipeline 退役,全仓此前零处 import
// 本模块)。直测 discoverReadings 导出面(#528 返工评审建议 3:不为测试走
// renderRoundReport 装配):#528/#584 渠道缺席留痕显形面——needs 渠道 status=missing
// 时读数行带「缺 NEEDS.md」括注(人看不再与真零不可分);缺件工件跳节=宁少算。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = import.meta.dirname;
const { discoverReadings } = await import(path.join(HERE, "../../pipeline-core/pipeline/round-report.mjs"));

test("discoverReadings:缺 NEEDS.md 渠道带「缺 NEEDS.md」括注;正常渠道无标注;缺件工件跳节", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-round-report-"));
  try {
    fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify({
      candidates: ["a", "b", "c"],
      channels: {
        registry: { n: 42 },
        needs: { status: "missing", n: 0 }, // 缺 NEEDS.md:#528/#584 留痕显形
        web: { n: 5 },
      },
    }));
    const lines = discoverReadings(dir);
    const d1 = lines.find((l) => l.includes("d1-scan.json"));
    assert.ok(d1, "d1-scan.json 在场必出读数行");
    assert.match(d1, /候选宇宙:3\(registry=42 needs=0\(缺 NEEDS\.md\) web=5\) — d1-scan\.json/,
      "missing 渠道必须带缺席括注(与真零可分)");
    assert.ok(!d1.includes("registry=42("), "status 非 missing 的渠道不带标注(括注只给缺席面)");
    assert.equal(lines.filter((l) => l.includes("d2-shortlist.json")).length, 0,
      "d2 工件缺席跳节=宁少算(不造行)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
