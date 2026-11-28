// helpers/seed-world.mjs — 测试世界种子单源(#607 票 A「seedWorld 搬家」)。
// seedWorld/normalizeText = shadow-diff.mjs:44/:102 的逐字副本(本票不删 shadow-diff.mjs,
// 它仍被 shadow-health-parity 用;票 C 删 shadow-diff 时本件已成唯一真源,对拍半边随删)。
// 消费方=cron-launchers.test.mjs / db-lock.test.mjs(票 A 改 import;原 shadow-diff 导出面停用)。
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const PREC = "2026-06-01-golden-aggregator.md";
const CINS = "https://cinsscore.com/list/ci-badguys.txt";
const BDEF = "https://www.binarydefense.com/banlist.txt";
const CINS_SLUG = "https-cinsscore.com-list-ci-badguys.txt";
export function seedWorld(roundId) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `v2-shadow-${roundId}-`));
  const docs = path.join(tmp, "docs");
  const ops = path.join(docs, "ops");
  const roundDir = path.join(ops, "rounds", roundId);
  for (const d of [path.join(ops, "precedents"), path.join(ops, "rules"), path.join(ops, "items"), roundDir, path.join(ops, "retro")]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(ops, "precedents", PREC), `---\nid: 2026-06-01-golden-aggregator\ndate: 2026-06-01\nsubject: fixture — 聚合器候选必须实测排他率\ncontext: >\n  聚合器形状候选,上游映射推断重叠不可信。\nhuman_ruling: >\n  实测排他率 50.0%,推翻 REJECT,立项。\nreward:\n  hard_gates:\n    exclusive_rate: "50.0%"\n  ruling_agreement: overruled\n---\n\n正文检索词:聚合器 排他率 回声 冻结 违例。\n`);
  fs.writeFileSync(path.join(ops, "precedents", "_schema.md"), "schema 说明(注入排除面)。\n");
  fs.writeFileSync(path.join(ops, "rules", "suppressions.json"), JSON.stringify({ version: 1, rules: [
    { id: "R1", adopted: "2026-10-24", adopted_via: "item-fixture", match: { bucket: "frozen", url_shape: "*dshield.org*" },
      action: "suppress", note: "fixture:dshield 冻结读数为已知探测伪迹", review_at: "2027-01-24" } ] }, null, 2) + "\n");
  // 01/02 前置工件(fromPhase=TRIAGE;E2E ⑫ 同面):2 冻结幸存+1 抑制
  fs.writeFileSync(path.join(roundDir, "01-probe-summary.json"), JSON.stringify({ ok: true, round_id: roundId, urls_n: 3, attempted_n: 3,
    buckets: { fresh: 0, frozen: 3, unreachable: 0, token_required: 0, no_lm: 0 },
    flags: [
      { signal_id: CINS, url: CINS, bucket: "frozen", source: "cinsscore", age_days: 220, last_modified: "canned-220d" },
      { signal_id: BDEF, url: BDEF, bucket: "frozen", source: "binarydefense", age_days: 210, last_modified: "canned-210d" },
      { signal_id: "https://lists.dshield.org/block.txt", url: "https://lists.dshield.org/block.txt", bucket: "frozen", source: "dshield", age_days: 200, last_modified: "canned-200d" },
    ], matrix: { ok: true, exit_code: 0, violation_n: 0 } }, null, 2) + "\n");
  fs.writeFileSync(path.join(roundDir, "02-verify-survivors.json"), JSON.stringify({ survivors: [
    { signal_id: CINS, source: "cinsscore", bucket: "frozen", age_days: 220, url: CINS },
    { signal_id: BDEF, source: "binarydefense", bucket: "frozen", age_days: 210, url: BDEF },
  ], known_noise_digest: [{ id: "R1", action: "suppress", match: { bucket: "frozen", url_shape: "*dshield.org*" }, note: "fixture", review_at: "2027-01-24" }], rules_version: 1, in_flight_n: 0 }, null, 2) + "\n");
  fs.writeFileSync(path.join(roundDir, "02-verify-suppressed.json"), JSON.stringify({ suppressed: [
    { signal_id: "https://lists.dshield.org/block.txt", source: "dshield", bucket: "frozen", age_days: 200, url: "https://lists.dshield.org/block.txt", rule_id: "R1" },
  ], rules_version: 1 }, null, 2) + "\n");
  // 永败 eval stub(锚巡检双面同降级)+ dry-run 双保险
  const stub = path.join(tmp, "stub-eval.py");
  fs.writeFileSync(stub, "#!/usr/bin/env python3\nimport sys\nsys.exit(1)\n");
  fs.chmodSync(stub, 0o755);
  const env = {
    ...process.env,
    DOCS_ROOT: docs, PRECEDENTS_DIR: path.join(ops, "precedents"), LEDGER_FILE: path.join(ops, "ledger.md"),
    OPS_EVAL_PY: `python3 ${stub}`, OPS_SWEEP_DRY_RUN: "1",
  };
  return { tmp, docs, ops, roundDir, env };
}

export function normalizeText(t, base) {
  return t
    .replace(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z/g, "<TS>")
    .replace(/"generated_at":\s*"<TS>"/g, '"generated_at":"<TS>"')
    .replace(/"updated_at":\s*"<TS>"/g, '"updated_at":"<TS>"')
    .replace(/"started_at":\s*"<TS>"/g, '"started_at":"<TS>"')
    .replace(/"dur_ms":\s*\d+/g, '"dur_ms":0')
    .replaceAll(base.oldTmp, "<TMP>").replaceAll(base.newTmp, "<TMP>")
    .replace(new RegExp(base.roundId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "-r\\d+", "g"), base.roundId) // replay -rN 后缀(轮 id/台账备注/gates inputs/artifacts 内 round_id)
    ;
}
