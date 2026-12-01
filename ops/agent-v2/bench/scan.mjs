// bench/scan.mjs — 重发现基准票 A(票 #318;spec docs/research/2026-11-07-rediscover-bench-spec.md
// §3.1/§2-Q2①):bench SCAN 变体。候选宇宙=仅 NEEDS.md 行(source_channel=needs),零注册
// 表面(不发 backend/ipdb/_sources 行)——答案躺在注册表里,盲测轮模型不得见(spec Q2:
// 「答案现在躺在模型输入里」即指 registry 面)。相位机/门复用真实面:工件形状=G_SCAN
// 同律(channels 三渠留痕,registry.n=0 与实数自洽;needs 行锚+text 原文面,#208 span
// 门对账律照用)。web 渠道占位维持(Q9:搜索职责在 SHORTLIST 模型驱动三工具,SCAN 保持
// 确定性零网络)。
//
// 实现边界(#584 起):needs/registry 两面判法改 import 真实 SCAN 导出的单源纯函数
// (ops/pipeline-core/pipeline/steps.mjs scanNeedsFace/scanRegistryFace;#318 时代「旧 SCAN
// 内嵌不可 import 的私有段」已不成立——#584 明令「能共用就共用,别抄第三份」,副本判法
// 与真实 SCAN 同源同演进)。真实 SCAN 其余段仍属 v1 属主零改动;对拍以旧源为准。
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ARTIFACTS as A } from "../../pipeline-core/artifacts.mjs"; // 工件名单源(C1 判例:回放读面禁手抄磁盘名)
import { scanNeedsFace, scanRegistryFace } from "../../pipeline-core/pipeline/steps.mjs"; // #584:两面判法单源(真实 SCAN 导出;读不到→missing+路径,不静默 ok/0)

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", ".."); // ops/agent-v2/bench → 仓根(3 层,与旧 SCAN 的 AGENT_DIR 推导同落点)

// 伪面写盘助手(旧 steps.mjs writeJson 同形:2 空格缩进+尾换行)
const writeJson = (p, o) => fs.writeFileSync(p, JSON.stringify(o, null, 2) + "\n");

// bench SCAN:真面=repo NEEDS.md 现解析;faux 面=罐装 d1-scan.json 滤注册行(span 门使
// 罐装 quote 与原文耦合,罐装宇宙钉死=旧 SCAN faux 缝同律;滤注册行=bench 零注册表面
// 不变量在罐装面同样成立)。返回 undefined(脚本步律:无降级无 skipGate)。
export function benchScan(ctx) {
  if (ctx.modelFace === "faux" && typeof ctx.fixturesDir === "string") {
    const fxPath = path.join(ctx.fixturesDir, A.DISCOVER_SCAN);
    if (fs.existsSync(fxPath)) {
      const fx = JSON.parse(fs.readFileSync(fxPath, "utf8"));
      const needs = (fx.candidates ?? []).filter((c) => c?.source_channel === "needs");
      writeJson(path.join(ctx.dir, A.DISCOVER_SCAN), { round_id: ctx.roundId, generated_at: new Date().toISOString(),
        candidates: needs, channels: benchChannels(null, null, needs.length) }); // 罐装面=面恒在场(留痕 missing 只属真面读不到)
      return;
    }
  }
  // #584:repoRoot 测试缝(同 steps.mjs #528 缝形;生产 ctx 恒无此键=读真仓)。
  // 面读不到→顶层 needs_file/sources_dir 留痕+渠道 status=missing(原静默 [] / ok/0 同病同治)。
  const repoRoot = typeof ctx.repoRoot === "string" ? path.resolve(ctx.repoRoot) : REPO_ROOT;
  const regFace = scanRegistryFace(repoRoot);
  const needsFace = scanNeedsFace(repoRoot);
  writeJson(path.join(ctx.dir, A.DISCOVER_SCAN), { round_id: ctx.roundId, generated_at: new Date().toISOString(),
    ...(needsFace.missing ? { needs_file: needsFace.missing } : {}),
    ...(regFace.missing ? { sources_dir: regFace.missing } : {}),
    candidates: needsFace.rows, channels: benchChannels(regFace.missing, needsFace.missing, needsFace.rows.length) });
}

// channels 留痕(G_SCAN 同律:registry/needs/web 三渠在场;#584 判法同真实 SCAN:面读不到→
// status=missing+路径留痕,不静默 ok/0。registry.n 恒 0=零注册表面不变——missing 只动留痕
// 形态,候选宇宙仍零注册行(spec Q2①:答案表=已接源池,不得入候选宇宙)。web 留痕=历史冻结
// 面:#562 步 2 起真实 SCAN status=session(bench/scan.mjs 不跟改=G_SCAN 闭集仍收 placeholder;
// Q9 裁决搜索职责在 SHORTLIST,两处 SCAN 均确定性零网络)。
const benchChannels = (regMissing, needsMissing, needsN) => ({
  registry: regMissing
    ? { status: "missing", n: 0, note: regMissing }
    : { status: "ok", n: 0, note: "bench 盲测轮零注册面(spec Q2①:答案表=已接源池,不得入候选宇宙)" },
  needs: needsMissing
    ? { status: "missing", n: 0, note: needsMissing }
    : { status: "ok", n: needsN },
  web: { status: "placeholder", n: 0, note: "bench web 渠道留痕用 placeholder(历史冻结面,非「同真实 SCAN」:真实 SCAN #562 步 2 起=session;G_SCAN web.status 闭集 session/placeholder/missing 三值均收,bench 轮不跟改)" },
});
