// db-path.mjs — 库落位单源(票 #583:从 entry.mjs 拆出的最小模块)。
// 为什么独立成文件:#579 的锁代理链上,链首进程只需「推导库路径 → 起 flock → 透传退出码」,
// 却因静态 import entry.mjs 把整个引擎(模型面/registry/tasks)拉进内存,实测常驻 ≈141 MB
// (量法见 docs/reports/2026-11-26-arch-r4-landing/559a-ops开库独占锁/impl-report-2.md)。
// ESM 静态 import 先于模块体求值,入口内按 env 早退躲不开——链首进程改走薄壳
// lock-proxy.mjs,它只 import 本模块与 db-lock.mjs(#583),不背引擎。
import path from "node:path";

export const ROOT = path.resolve(import.meta.dirname, "..", ".."); // 仓根(与 ops/pipeline-core/tools/shared.mjs 同推导;entry.mjs 从这里再导出,三处落点同源)

// SQLite 落位(t1-notes 建议3):DOCS_ROOT/ops/ 派生面(与 rounds/items 同树规则);
// OPS_V2_DB 覆盖(测试隔离)。journal=WAL+synchronous=NORMAL 由 chord 适配器缺省
// 设置(node_modules/@earendil-works/chord/dist/sqlite/node.js:159-161)——进程崩溃
// commit 安全,断电可能丢最新一笔(轮次粒度可接受,api-map §0)。
export function resolveDbPath(env = process.env) {
  if (env.OPS_V2_DB) return env.OPS_V2_DB;
  const docsRoot = env.DOCS_ROOT ?? path.join(ROOT, "docs");
  return path.join(docsRoot, "ops", "agent-v2.sqlite");
}
