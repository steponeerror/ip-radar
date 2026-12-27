# ops-reports — 档案页测试夹具(报告件)

来源与重出办法(2026-12-07,#961 评审 S-14 补记;此前 README 缺失 = work-log 误记):

- **新格式两份**(`2026-12-05-1900-health.md` / `2026-12-05-0500-discover.md`):
  由生成器 `ops/pipeline-core/pipeline/round-report.mjs` 对 ops 侧真实工件夹具
  `ops/pipeline-core/tests/fixtures/round-report/`(工件取自 2026-12-05 生产两轮)渲染重出,
  标题日期与工件/开始时间对齐(评审 S-14:旧名 `2026-12-06-*` 标题日期与工件错一天,已弃)。
- 发现轮夹具的相位用时(SCAN 12s/SHORTLIST 30s/MEASURE 15s/ENQUEUE 5s/RETRO 1s/CLOSE 0s,
  合计 1 分 03 秒)是夹具合成的软相位对象(生产 discover 软相位由 round-state 运行时供给,
  state.json 只落名字数组);量级取自该轮 `09-budget.json` 的 wall_s=64,非生产逐相位实测。
- **旧格式**(`2026-11-22-health-1125.md`)/ **早期包**(`2026-10-23-health-0304.md`):
  生产 packages/ 树的历史报告摘录,一字不改(证据不灭失)。

重出新格式(仓根跑):

```sh
node - <<'EOF'
import fs from "node:fs";
import path from "node:path";
const { renderRoundReport } = await import("./ops/pipeline-core/pipeline/round-report.mjs");
const FIX = "ops/pipeline-core/tests/fixtures/round-report";
const USAGE_H = { input: 8765, output: 689, totalTokens: 9454, cost: 0.00165925 };
const USAGE_D = { input: 8943, output: 1680, totalTokens: 32703, cost: 0.00284385 };
const hst = JSON.parse(fs.readFileSync(path.join(FIX, "2026-12-05-1900-health/state.json"), "utf8"));
fs.writeFileSync("frontend/src/__fixtures__/ops-reports/2026-12-05-1900-health.md",
  renderRoundReport({ roundId: "2026-12-05-1900-health", type: "health", engine: "pipeline-v2",
    ctx: { dir: path.join(FIX, "2026-12-05-1900-health"), usage: USAGE_H, state: hst, envelope: null },
    stages: hst.stages }));
const dst = JSON.parse(fs.readFileSync(path.join(FIX, "2026-12-05-0500-discover/state.json"), "utf8"));
const discStages = [
  { name: "SCAN", status: "done", dur_ms: 12000 }, { name: "SHORTLIST", status: "done", dur_ms: 30000 },
  { name: "MEASURE", status: "done", dur_ms: 15000 }, { name: "ENQUEUE", status: "done", dur_ms: 5000 },
  { name: "RETRO", status: "done", dur_ms: 1000 }, { name: "CLOSE", status: "done", dur_ms: 0 },
];
fs.writeFileSync("frontend/src/__fixtures__/ops-reports/2026-12-05-0500-discover.md",
  renderRoundReport({ roundId: "2026-12-05-0500-discover", type: "discover", engine: "pipeline-v2",
    ctx: { dir: path.join(FIX, "2026-12-05-0500-discover"), usage: USAGE_D, state: dst, envelope: null },
    stages: discStages }));
EOF
```

消费方:`frontend/src/pages/__tests__/opsReport.test.ts`、
`frontend/src/pages/__tests__/OpsPackagesSection.test.tsx`、`scripts/contrast_scan.py`(金丝雀同源校验)。
