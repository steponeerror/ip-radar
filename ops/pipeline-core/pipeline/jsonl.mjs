// jsonl.mjs — JSONL 行读面单源(#562 收尾三件之二:原四份手抄拷贝收一份;#719 / 步 2 评审记一笔:562-step2/review-report.md)。
// 旧拷贝(行为判据逐字节一致,以 gates.mjs 表达式为母本):pipeline/gates.mjs jsonl /
// pipeline/steps.mjs jsonl / pipeline/discovery-host.mjs replayDiscoverSeeds 内联循环 /
// agent-v2 tasks/add-round.mjs jsonlOf。契约:
//  读:空行跳过、坏行跳过(宁少算:门面吞坏行与回放面同判)、parse 出假值的行随
//    filter(Boolean) 丢(旧三份 gates/steps/add-round 同丢,母本表达式逐字保留);
//  文件缺席/不可读 = [](宁拒勿假:缺席转录→转录指针恒拒)。
import fs from "node:fs";

export function readJsonl(p) {
  const text = (() => { try { return fs.readFileSync(p, "utf8"); } catch { return ""; } })();
  return text.split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
}
