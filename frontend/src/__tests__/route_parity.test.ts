import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

// 前后端路由对拍(#2124,任务书 docs/reports/2026-12-27-code-structure-survey/
// task-impl-2124-route-parity.md):前端字面量端点集合 ⊆ 后端路由集合,后端
// 有、前端不调的必须在允许名单内。名单不落盘——用正则读两边源码文本(照抄
// ops_vocab.test.ts 的跨包正则读源码做法,不 import 运行代码),后端路由集合
// 另有契约测试 test_openapi_contract.py 用 app.openapi() 冻结着,这里只需要
// 足够准的名单。方法级(GET/POST)不做:前端方法藏在 requestJson/fetch 参数
// 里,静态提取不稳,留作以后增强。
// 现成实现查过(任务书 §4):已装的 typescript 编译器 API(ts.createSourceFile
// 加一次遍历)也能抓名单,不用是因为测试要多拉约 8 MB 的编译器、又偏离
// ops_vocab 的先例做法;正则读源码对今天 55 / 65 条名单逐条对得上。
const REPO_ROOT = join(import.meta.dirname, "..", "..", "..");

// ---------- 前端侧提取 ----------

// 递归收集 frontend/src 下全部 .ts/.tsx(排除 __tests__ 目录与 .d.ts)。
function collectFrontendFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    if (name === "__tests__") continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...collectFrontendFiles(p));
    else if (/\.(ts|tsx)$/.test(name) && !name.endsWith(".d.ts")) out.push(p);
  }
  return out;
}

// 归一化规则(任务书 §5,按起草时实量踩到的坑逐条落):
// 1) 捕获分反引号模板 / 单双引号两条正则——只写「引号配对」一条会漏模板内嵌
//    引号的字面量(reverseUrl("name", …) 会把配对切断);
// 2) 从第一个 /api/ 起截取(处理 `${window.location.origin}/api/…`);
// 3) 模板段 ${…} 归一化成 {p};
// 4) 剥 query string 在模板归一化之后——/api/version${refresh ? …} 的三元 ?
//    若先剥会把表达式切碎;
// 5) 尾部不跟在 / 后的 {p} 剥掉(可选 query/后缀,如 /api/version{p};
//    真路径参数永远跟在 / 后,如 /api/sources/{p},不受影响)。
function normalizeFrontendLiteral(text: string): string | null {
  const idx = text.indexOf("/api/");
  if (idx === -1) return null;
  let s = text.slice(idx);
  s = s.replace(/\$\{[^}]*\}/g, "{p}");
  const q = s.indexOf("?");
  if (q !== -1) s = s.slice(0, q);
  // 尾部的 {p}:前面不是 / 的是可选 query/后缀(如 /api/version${refresh…}),
  // 剥掉;真路径参数永远跟在 / 后(/api/sources/{p}),保留。
  if (s.endsWith("{p}") && !s.endsWith("/{p}")) s = s.slice(0, -3);
  return s;
}

function extractFrontendEndpoints(src: string): Set<string> {
  const out = new Set<string>();
  const reTemplate = /`([^`]*)`/g;
  const reQuoted = /"([^"\n]*)"|'([^'\n]*)'/g;
  for (const m of src.matchAll(reTemplate)) {
    const e = normalizeFrontendLiteral(m[1]);
    if (e) out.add(e);
  }
  for (const m of src.matchAll(reQuoted)) {
    const e = normalizeFrontendLiteral(m[1] ?? m[2]);
    if (e) out.add(e);
  }
  return out;
}

// ---------- 后端侧提取 ----------

// 抓任意变量名的路由装饰器 + HTTP 方法 + 首个字符串参数:#2120 把 lark 回调
// 挪进 lark_callback_router,以后还可能拆,变量名不能写死 router。APIRouter()
// 七个文件全部裸构造无前缀,装饰器路径即最终路径。AUTH_LIB 4 条(fastapi-users
// 库挂载,装饰器扫不到)硬编码——真源在契约测试 test_openapi_contract.py 的
// AUTH_LIB,两边改名要一起动。
function extractBackendRoutes(src: string): Set<string> {
  const out = new Set<string>();
  // 只匹配行首(允许缩进)的装饰器:写在注释里的不算路由。
  const re = /(^|\n)[ \t]*@\w+\.(get|post|put|patch|delete)\(\s*(["'])(\/[^"']*)\3/;
  let m: RegExpExecArray | null;
  const globalRe = new RegExp(re.source, "g");
  while ((m = globalRe.exec(src)) !== null) {
    out.add(m[4].replace(/\{[^}]*\}/g, "{p}"));
  }
  return out;
}

const AUTH_LIB = ["/api/auth/jwt/login", "/api/auth/jwt/logout", "/api/users/me", "/api/users/{p}"];

const backendFiles = [join(REPO_ROOT, "backend", "main.py")];
const routersDir = join(REPO_ROOT, "backend", "routers");
for (const name of readdirSync(routersDir)) {
  if (name === "deps.py" || name === "__init__.py" || !name.endsWith(".py")) continue;
  backendFiles.push(join(routersDir, name));
}

const backendRoutes = new Set<string>(AUTH_LIB);
for (const f of backendFiles) {
  for (const r of extractBackendRoutes(readFileSync(f, "utf8"))) backendRoutes.add(r);
}

const frontendEndpoints = new Set<string>();
for (const f of collectFrontendFiles(join(REPO_ROOT, "frontend", "src"))) {
  for (const e of extractFrontendEndpoints(readFileSync(f, "utf8"))) frontendEndpoints.add(e);
}

// 允许名单:后端有、前端不调,每条带为什么不调(任务书附录 B,#2124 现量)。
// 名单变化本身就是信息:有人接了某条、或后端删了某条,改名单的那笔提交就是记录。
const ALLOWED_BACKEND_ONLY = new Set([
  "/api/eval", // eval 读面,前端只用 /api/eval/model(评测面保留给外部工具)
  "/api/eval/{p}", // 同上
  "/api/eval/{p}/run", // 同上
  "/api/eval/jobs/{p}/cancel", // 同上
  "/api/lookup/{p}", // 老的单键查询端点,保留给外部插件/旧集成,界面走 /api/query/stream
  "/api/lookup/{p}/stix", // 同上(STIX 老端点)
  "/api/stix", // 同上
  "/api/ops/items/by-source", // 按源聚合,前端没接
  "/api/ops/ledger", // 旧全文接口保留给外部脚本,前端走 /api/ops/ledger/records
  "/api/users/{p}", // fastapi-users 删用户端点,前端没有删账号的界面
]);

const feOnly = [...frontendEndpoints].filter((e) => !backendRoutes.has(e)).sort();
const beOnly = [...backendRoutes].filter((e) => !frontendEndpoints.has(e)).sort();

describe("前后端路由对拍(#2124)", () => {
  it("前端调用的端点后端都有", () => {
    expect(feOnly, `前端有、后端没有的端点: ${feOnly.join(", ")}`).toEqual([]);
  });

  it("后端有、前端不调的路由都在允许名单内", () => {
    const unexpected = beOnly.filter((e) => !ALLOWED_BACKEND_ONLY.has(e));
    expect(
      unexpected,
      `后端有、前端不调且不在允许名单的路由: ${unexpected.join(", ")}`,
    ).toEqual([]);
    // 名单反向钉住:允许名单里的每条后端都要真的有——后端删了名单里的路由,
    // 名单也该同步删,那笔提交就是记录。
    const stale = [...ALLOWED_BACKEND_ONLY].filter((e) => !backendRoutes.has(e)).sort();
    expect(stale, `允许名单里有、后端已不存在的路由: ${stale.join(", ")}`).toEqual([]);
  });
});
