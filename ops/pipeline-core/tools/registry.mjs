// tools/registry.mjs — 工具面闭集/白名单单源(票 #195 C6 分层):MEASUREMENT_TOOLS
// (evidence 只认测量工具)/PREDICATES(REJECT 谓词闭集)/GH_WRITE_SUBCOMMANDS(gh 面
// 唯一写面闭集,票 #184)+ 读面白名单执法(checkReadablePath/DENY_*)+ 证据解析
// (resolveField)/判例引用闭合(closureCheck)/structuredContent 登记表(ResultRegistry)
// 与两个执法工具方法(read_file 白名单读 / queue_action 唯一写;经门面挂 ToolHost)。
import fs from "node:fs";
import path from "node:path";
import { ROOT, DOCS_ROOT } from "./shared.mjs";

export const PREDICATES = ["sunset_frozen", "mirror_echo", "zero_asset"]; // discover 谓词表闭集
export const MEASUREMENT_TOOLS = new Set(["fetch_url", "gh_search", "exclusive_probe", "matrix_scan_summary"]);
// 发现通道三件(web_read/web_search/rss_parse,PR3a)不进 MEASUREMENT_TOOLS:与测量工具的边界
// =数据形状天然隔离(发现线索非硬门数字),evidence 语义门不因发现通道放宽(DESIGN §6 2026-10-24 裁定)。
// ── gh 面子命令白名单(票 #184;spec #180 首批租户 Q6 授权写通道)──────────────────
// search=只读模型工具(ghSearch,每轮≤15);issue create=gh 面唯一写面,仅 finding 出口脚本步
// (pipeline/finding-exit.mjs)消费——模型工具面零新增写口(MEASUREMENT_TOOLS 不动,evidence
// 语义门不受污染);写面闭集扩张=spec 变更。标签缺省 needs-triage(triage-labels 五默认角色,人裁终局)。
export const GH_WRITE_SUBCOMMANDS = ["issue create"];
// ── 读面白名单(融合必保 4:显式拒 .env/密钥模式/.venv/data;门=实现双层之实现层)──
const DENY_NAME = [/\.env(\.|$)/i, /\.pem$/i, /\.p12$/i, /\.key$/i, /(^|[-_.])(priv|secret|credential)s?([-_.]|$)/i];
const DENY_SEG = [".git", ".venv", "node_modules", "backend/data"];
export function checkReadablePath(absPath) {
  // 不存在的路径不 realpath(ENOENT 会抢在拒读判定前炸):词法归一化即可支撑白名单/拒读判定
  const real = fs.existsSync(absPath) ? fs.realpathSync(absPath) : path.resolve(absPath);
  const rootOf = (r) => (fs.existsSync(r) ? fs.realpathSync(r) : path.resolve(r));
  const roots = [rootOf(ROOT), rootOf(DOCS_ROOT)];
  if (!roots.some((r) => real === r || real.startsWith(r + path.sep))) {
    throw new Error(`路径越界(白名单=仓根+docs 根):${absPath}`);
  }
  const rel = path.relative(ROOT, real);
  if (DENY_SEG.some((s) => rel.split(path.sep).includes(s) || rel.includes(s + path.sep))) {
    throw new Error(`路径禁读(${DENY_SEG.join("/")}):${absPath}`);
  }
  const base = path.basename(real).toLowerCase();
  if (DENY_NAME.some((re) => re.test(base))) throw new Error(`疑似密钥/凭证文件拒读(.env/密钥模式):${absPath}`);
  return real;
}

// evidence 字段点路径解析:"results.0.size_kb" / "results[0].size_kb" → 嵌套取值;无命中 undefined。
// 导出供金轨迹 runner 复用同一解析语义(T6,避免断言侧另起炉灶)。
export function resolveField(obj, field) {
  const parts = String(field).replace(/\[(\d+)\]/g, ".$1").split(".");
  let cur = obj;
  for (const p of parts) {
    if (cur == null || typeof cur !== "object" || !(p in cur)) return undefined;
    cur = cur[p];
  }
  return cur;
}

// ── 判例引用闭合校验(铁律④:路径 ∈ 预注入 ∪ 本会话检索命中;存在性不够)────────
export function closureCheck(pkgText, allowed /* Set<string> 文件名 */) {
  const lines = pkgText.split("\n");
  const sec = []; let inSec = false;
  for (const l of lines) {
    if (/^#+\s.*注入判例/.test(l)) { inSec = true; continue; }
    if (inSec && /^#+\s/.test(l)) break;
    if (inSec) sec.push(l);
  }
  if (!sec.length) throw new Error("闭合校验:包缺少「注入判例」节");
  const toks = [...new Set(sec.flatMap((l) => (l.match(/[A-Za-z0-9_\-./]+\.md/g) ?? []).map((t) => path.basename(t))))];
  if (!toks.length) {
    if (sec.some((l) => l.includes("无判例"))) return { cited: 0 };
    throw new Error("闭合校验:注入判例节既无路径也无「无判例」");
  }
  const bad = toks.filter((t) => !allowed.has(t));
  if (bad.length) throw new Error(`闭合校验:判例路径不在(预注入∪本会话检索命中)闭集:${bad.join(", ")}(防真实文件假引用)`);
  return { cited: toks.length };
}
// ── 本会话 structuredContent 登记 + 写前语义门(铁律①)────────────────────────
export class ResultRegistry {
  constructor() { this.byCall = new Map(); }
  register(callId, toolName, sc) { this.byCall.set(callId, { tool: toolName, sc }); }
  get(callId) { return this.byCall.get(callId); }
}
