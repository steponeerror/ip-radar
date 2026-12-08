// tools/discovery.mjs — 发现通道三件(web_read/web_search/rss_parse,PR3a 薄工具批)
// 的归一/解析纯函数核 + pi-web-access MCP 单发会话。不进 MEASUREMENT_TOOLS:发现线索
// 非硬门数字,evidence 语义门不因此放宽(DESIGN §6 2026-10-24 裁定)。
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { Type } from "@earendil-works/pi-ai";
import { B, guardHop, safeFetch, RSS_FRESH_DAYS } from "./shared.mjs";
import { envelope, classifyWebStatus, classifyMcpSearchError } from "./envelope.mjs";

const nodeRequire = createRequire(import.meta.url); // ESM 下解析包内文件真路径(pi-web-access MCP CLI)

// ── 发现通道三件纯函数核(PR3a 薄工具批;DESIGN §6 2026-10-24 修订裁定)──────────
// web_read/web_search/rss_parse 的归一/解析核(离线单测面:agent-v2 全套单测钉归一/截断/;selftest-t4 随 #559 票 C 退役
// 畸形行;网络层部署段真网验)。实测事实(2026-10-24,两行为勿写反):r.jina.ai 裸调用
// (无 Authorization)正常,带欠费 key 反 402 → web_read 恒不带 key。
// web_search 引擎 = pi-web-access(2026-10-24 用户令「用 pi-web-access 实现网络搜索」,
// https://pi.dev/packages/pi-web-access;pin 0.44.0):多 provider 网络搜索 + 智能回退
// 链。载体 = 包的 MCP CLI(dist/mcp-cli.js,stdio JSON-RPC)——程序化 dist/index.js
// 只导出 pi extension 面,TS 源在 node_modules 下被 Node 拒绝类型剥离,MCP 是唯一稳定
// 程序化口;每次调用 spawn 一发会话(无守护进程生命周期;预算 ≤6/轮,启动 ~0.3s 可
// 接受)。provider 路由不在代码里选:配置单源 web-search.json(PI_CODING_AGENT_DIR
// 指路,auth.json 同型判例——_ops_rounds._round_env 物化进 ops 树)的 searchRouting
// 回退链 exa(免 key 链首:0.44.0 里无 key 走 https://mcp.exa.ai/mcp?tools=web_search_exa
// 普通 HTTPS POST,dist/index.js callExaMcp,无外部进程;服务器 8 连发全通,`site:`/
// 长查询都能出结果)→ duckduckgo(keyless,住宅/办公出口可用;数据中心出口会被
// bot check,失败码 quota 走 fallbackOn 自然回退)→ jina(可用性 = jinaApiKey/
// JINA_API_KEY,充值/配置后自然入链)。degoog 公共实例不入链:`site:` 类查询被限流时
// 回空结果当成功 → 假零(宁少算)。2026-10-24 旧裁「零配置 Exa 需运行时拉起外部
// 进程,不入链」的前提在 0.44.0 已不成立(2026-12-08 服务器出口实测裁定)。

// ── web_read GitHub 直读通道(2026-12-08 实测裁定):r.jina.ai 匿名读 github.com
// 回 403 AbuseAlleviationError(匿名域封禁),而 api.github.com(匿名 60 次/小时,
// 带 GH_TOKEN 更宽)与 raw.githubusercontent.com 本就能直读——仓库根/blob/tree 三类
// 页直读,不再绕 Jina。纯函数核:githubDirectTarget 判可直读性 + 派生 fetch 参数;
// renderGitHubDir 渲染 contents API 应答(离线单测面)。其余 github.com 页(组织页/
// issues/pulls/releases…)照旧走 r.jina.ai。域名面收紧:hostname 必须恰好等于
// github.com——子域(gist.github.com/raw.githubusercontent.com 等)、端口、用户名
// 密码一律不直读;`https://github.com@evil.com/o/r` 的 hostname 是 evil.com
// (new URL 解析语义)自然落 null,不是特判。
export function githubDirectTarget(url) {
  let u;
  try { u = new URL(String(url ?? "")); } catch { return null; }
  if (u.protocol !== "https:" || u.username || u.password || u.port || u.hostname !== "github.com") return null;
  const parts = u.pathname.split("/").filter(Boolean); // 尾斜杠吃掉:/o/r/ 与 /o/r 同形
  if (parts.length === 2) {
    const o = parts[0], r = parts[1];
    return { kind: "readme", fetchUrl: `https://api.github.com/repos/${o}/${r}/readme`, accept: "application/vnd.github.raw+json", title: `${o}/${r} README` };
  } // 裸 github.com 首页(parts 空)无 <o>/<r> 可派生 readme 拉取面,落 null 照旧走 Jina
  if (parts[2] === "blob" && parts.length >= 5) {
    const o = parts[0], r = parts[1], ref = parts[3], fp = parts.slice(4).join("/");
    return { kind: "file", fetchUrl: `https://raw.githubusercontent.com/${o}/${r}/${ref}/${fp}`, accept: "text/plain", title: `${o}/${r}/${fp}` };
  }
  if (parts[2] === "tree" && parts.length >= 4) {
    const o = parts[0], r = parts[1], ref = parts[3], dp = parts.slice(4).join("/");
    return {
      kind: "dir",
      fetchUrl: `https://api.github.com/repos/${o}/${r}/contents${dp ? "/" + dp : ""}?ref=${ref}`,
      accept: "application/vnd.github+json",
      title: dp ? `${o}/${r}/${dp} @${ref}` : `${o}/${r} @${ref}`,
    };
  }
  return null;
}

// contents API 应答渲染(纯函数):数组 = 目录列表,逐行 `- <name>(<type>,<size> B,
// <html_url>)`;单文件对象 = 取 content 解 base64 当正文(>1MB 时 GitHub content 为
// null,无正文可解 = io_error 不伪装空读数);其余形状同 io_error(宁报异常不猜)。
export function renderGitHubDir(jsonText) {
  let obj;
  try { obj = JSON.parse(String(jsonText ?? "")); } catch {
    throw Object.assign(new Error("GitHub contents API 应答非 JSON"), { code: "io_error" });
  }
  if (Array.isArray(obj)) {
    return obj.map((e) => `- ${e?.name}(${e?.type},${e?.size ?? 0} B,${e?.html_url})`).join("\n");
  }
  if (obj && typeof obj === "object" && typeof obj.content === "string") {
    return Buffer.from(obj.content, "base64").toString("utf8");
  }
  throw Object.assign(new Error("GitHub contents API 应答形状不识(非数组且无 content)"), { code: "io_error" });
}

// Jina 假成功哨(2026-12-08 实测裁定):r.jina.ai 对目标站的报错回 HTTP 200,把目标站
// 状态码折进正文(`Warning: Target URL returned error <三位数>: …`),旧分支把这种记
// 成 ok:true chars=N——目标站报错被当成读到了。纯函数:正文含该警告返回那个状态码,
// 否则 null(宁少算:只有显式警告行才算目标站报错)。
export function jinaTargetError(text) {
  // 只在元数据头里找警告行(2026-12-08 票,评审前自查):警告行是 Jina 自己加的,
  // 折在 `Markdown Content:` 之前;正文里若原样引用这一行(比如一篇讲 Jina 阅读器
  // 的文章),整段匹配会把正常读到的页误判成读失败。有该标记行时截到它之前;
  // 没有时(上游形变,normalizeJinaRead 对这种情形是「整文为正文」)仍对整段找
  // ——这种情况下警告行仍出自 Jina,宁可抓到。
  const s = String(text ?? "");
  const md = s.match(/^Markdown Content:/m);
  const head = md ? s.slice(0, md.index) : s;
  const m = head.match(/^Warning: Target URL returned error (\d{3})\b/m);
  return m ? Number(m[1]) : null;
}

export function normalizeJinaRead(rawText, { maxChars = 4000 } = {}) {
  // Jina r 缺省文本面:元数据前缀行(Title:/URL Source:/Markdown Content:,空行分隔);
  // 无前缀(上游形变)则 title=null、整文为正文(宁少算不猜)。
  const lines = String(rawText ?? "").split("\n");
  const skipBlank = (i) => { while (lines[i] !== undefined && lines[i].trim() === "") i++; return i; };
  let title = null, i = 0;
  if (lines[0]?.startsWith("Title:")) {
    title = lines[0].slice("Title:".length).trim() || null;
    i = skipBlank(1);
  }
  // 前缀族逐行可选剥离(审后修 P2:Published Time 行——真 fixture 首发遗漏,带日期页
  // 面该元数据行会漏入正文;同 URL Source 型,出现才吃)
  if (lines[i]?.startsWith("URL Source:")) i = skipBlank(i + 1);
  if (lines[i]?.startsWith("Published Time:")) i = skipBlank(i + 1);
  if (lines[i]?.startsWith("Markdown Content:")) i += 1;
  const body = lines.slice(i).join("\n").trim();
  const content = body.slice(0, maxChars);
  return { title, content, chars_n: content.length, truncated: body.length > content.length };
}

export function parseSerp(rawJson, { num = 5 } = {}) {
  // SERP JSON 归一(通用形状,离线钉解析语义):顶层数组或 {data:[…]} 两形;畸形行
  // (非对象/缺 url)跳过不冒充结果(宁少算);num 本地截断(truncated=服务端多回)。
  // 注:web_search 引擎已换 pi-web-access MCP(PR3a 中程裁定),本画数不再被工具面
  // 调用——保留为 SERP 归一语义钉(零死面:仅 selftest 引)。
  let rows;
  try {
    rows = JSON.parse(String(rawJson ?? ""));
  } catch {
    throw Object.assign(new Error("SERP 响应非 JSON(本地解析失败)"), { code: "io_error" });
  }
  if (rows && typeof rows === "object" && !Array.isArray(rows) && Array.isArray(rows.data)) rows = rows.data;
  if (!Array.isArray(rows)) throw Object.assign(new Error("SERP 形状坏(非数组/data 数组)"), { code: "io_error" });
  const results = [];
  for (const r of rows) {
    if (r == null || typeof r !== "object" || typeof r.url !== "string" || !r.url) continue;
    results.push({
      url: r.url,
      title: String(r.title ?? "").replace(/\s+/g, " ").trim(),
      snippet: String(r.snippet ?? r.description ?? "").replace(/\s+/g, " ").trim().slice(0, 300),
    });
  }
  return { results: results.slice(0, num), n: Math.min(results.length, num), truncated: results.length > num };
}
export function parseRss(rawText, { freshDays = RSS_FRESH_DAYS, now = Date.now() } = {}) {
  // 零依赖最小解析(正则/字符串扫描,勿新增 npm 依赖——薄工具裁定):RSS2.0
  // <item><title>/<link>/<pubDate> + Atom <entry><title>/<link href>/<updated>。
  // 零 item/entry = io_error(feed 结构验证失败,不伪装空读数);无可解析时间 →
  // latest_pubdate/fresh 双 null(fetch_url age_days NO-LM 同型:缺读数≠过期)。
  const text = String(rawText ?? "");
  const strip = (s) => String(s ?? "").replace(/<!\[CDATA\[|\]\]>/g, "").replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim();
  const pick = (blk, re) => blk.match(re)?.[1] ?? "";
  const items = [];
  let m;
  const itemRe = /<item\b[^>]*>([\s\S]*?)<\/item\s*>/gi;
  while ((m = itemRe.exec(text)) !== null) {
    items.push({
      title: strip(pick(m[1], /<title\b[^>]*>([\s\S]*?)<\/title\s*>/i)),
      link: pick(m[1], /<link\b[^>]*>([\s\S]*?)<\/link\s*>/i).trim(),
      pubdate: pick(m[1], /<pubDate\b[^>]*>([\s\S]*?)<\/pubDate\s*>/i).trim(),
    });
  }
  const entryRe = /<entry\b[^>]*>([\s\S]*?)<\/entry\s*>/gi;
  while ((m = entryRe.exec(text)) !== null) {
    items.push({
      title: strip(pick(m[1], /<title\b[^>]*>([\s\S]*?)<\/title\s*>/i)),
      link: (pick(m[1], /<link\b[^>]*\/?>/i).match(/href\s*=\s*"([^"]*)"/i)?.[1]
        ?? pick(m[1], /<link\b[^>]*>([\s\S]*?)<\/link\s*>/i)).trim(),
      pubdate: pick(m[1], /<updated\b[^>]*>([\s\S]*?)<\/updated\s*>/i).trim(),
    });
  }
  if (!items.length) throw Object.assign(new Error("非 RSS2.0/Atom 形状:零 <item>/<entry>(feed 结构验证失败)"), { code: "io_error" });
  let latest = null, latestStr = null;
  for (const it of items) {
    if (!it.pubdate) continue;
    const t = Date.parse(it.pubdate);
    if (Number.isNaN(t)) continue;
    if (latest === null || t > latest) { latest = t; latestStr = it.pubdate; }
  }
  const ageDays = latest === null ? null : Math.max(0, Math.floor((now - latest) / 86_400_000)); // 时钟偏移铳 0(fetch_url 同口径)
  return {
    items_n: items.length,
    latest_pubdate: latestStr,
    fresh: ageDays === null ? null : ageDays <= freshDays,
    sample: items.slice(0, 3).map((it) => it.title || "(无题)"),
  };
}

// HTTP 状态面通道分类(web_read/web_search 共用;四码语义与 classifyChannelError
// 同族:quota(429/402/余额文案)先于 channel_auth(401/403)——402 归 quota 不归
// channel_auth;文案复用 CHANNEL_HINTS(下一步合法动作,MCP isError 语义);状态面
// ── web_search 引擎:pi-web-access MCP 单发会话(2026-10-24 用户令;见上节选型注)──
const MCP_SEARCH_CMD = "pi-web-access-mcp web_search"; // trace 展示名(真 CLI = resolveMcpCliPath)

function resolveMcpCliPath() {
  // 包无 exports 字段,子路径走 legacy 解析到真实文件;包 pin 0.44.0(package.json)
  return nodeRequire.resolve("pi-web-access/dist/mcp-cli.js");
}

// 单发 MCP 会话:initialize → initialized → tools/call → 收应答即退。stderr 首个
// Error: 行即时捕获(坏配置时 CLI 启动即崩,栈很长,首行是唯一真因面;尾窗只作兑底)。
async function mcpCallToolOnce(toolName, args, timeoutMs) {
  const cli = resolveMcpCliPath();
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli], { stdio: ["pipe", "pipe", "pipe"] });
    let buf = "";
    let stderrTail = "";
    let stderrErrLine = null;
    let settled = false;
    const finish = (fn, v) => { if (!settled) { settled = true; clearTimeout(timer); child.kill(); fn(v); } };
    const timer = setTimeout(() => finish(reject, Object.assign(new Error(`MCP 会话超时(>${timeoutMs}ms)`), { killed: true })), timeoutMs);
    const send = (o) => child.stdin.write(JSON.stringify(o) + "\n");
    // stdin EPIPE 守卫(审后修 P2):child 在应答后、下条 send 前死亡时 write 触发
    // EPIPE——未挂监听会让流错误裸崩 agent 进程(违铁律②);此处静默,结局由既有
    // exit/error 事件携带(MCP CLI 提前退出信封),无信息丢失。
    child.stdin.on("error", () => {});
    child.on("error", (e) => finish(reject, e)); // ENOENT(spawn 面)走 classifyMcpSearchError → channel_missing
    child.stderr?.on("data", (d) => {
      const s = String(d);
      stderrTail = `${stderrTail}${s}`.slice(-400);
      if (!stderrErrLine) stderrErrLine = /(?:^|\n)(Error:[^\n]+)/.exec(s)?.[1] ?? /(Failed to parse[^\n]+)/.exec(s)?.[1] ?? null;
    });
    child.on("exit", (code) => finish(reject, Object.assign(
      new Error(`MCP CLI 提前退出(rc=${code ?? "null"})${(stderrErrLine ?? stderrTail) ? `:${String(stderrErrLine ?? stderrTail).replace(/\s+/g, " ").trim().slice(0, 200)}` : ""}`),
      { code: typeof code === "number" ? code : undefined })));
    child.stdout.on("data", (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (!line.trim()) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { continue; }
        if (msg.id === 1) {
          send({ jsonrpc: "2.0", method: "notifications/initialized" });
          send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: toolName, arguments: args } });
        } else if (msg.id === 2) {
          if (msg.error) finish(resolve, { isError: true, text: `MCP 协议错误:${msg.error.message ?? ""}` });
          else {
            const r = msg.result ?? {};
            finish(resolve, {
              isError: r.isError === true,
              text: (Array.isArray(r.content) ? r.content : []).map((c) => (c && typeof c.text === "string" ? c.text : "")).join("\n"),
            });
          }
        }
      }
    });
    send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "ip-radar-ops-agent", version: "1.0" } } });
  });
}

// pi-web-access 的 MCP wire 面只吐文本(structuredContent 被剥,formatSearchSummary
// 语法):`**Provider:** <p>` 头 + Sources 块(`N. title\n   url`) + 段内机会式
// `Source: t (u)` 尾行(前文=该源摘要,duckduckgo 形;无此形则 snippet 留空——宁少算)。
// 错误面:provider 失败以 `Error: …` 行内嵌(isError:false!);真 fixture 钉死语法。
export function parseMcpSearchText(text) {
  const t = String(text ?? "");
  const provider = t.match(/^\*\*Provider:\*\*\s*(.+)$/m)?.[1]?.trim() ?? null;
  const srcIdx = t.indexOf("**Sources:**");
  const results = [];
  if (srcIdx >= 0) {
    const end = t.indexOf("\n---", srcIdx);
    const block = t.slice(srcIdx, end >= 0 ? end : undefined);
    const re = /^(\d+)\.\s+(.*?)\r?\n\s+(\S+)\s*$/gm;
    let m;
    while ((m = re.exec(block)) !== null) results.push({ url: m[3].trim(), title: m[2].trim(), snippet: "" });
  }
  if (results.length) {
    const byUrl = new Map(results.map((r) => [r.url, r]));
    for (const para of t.slice(0, srcIdx >= 0 ? srcIdx : t.length).split(/\n{2,}/)) {
      const sm = para.match(/^(?:.|\n)*?Source:\s+.*?\((https?:\/\/[^\s)]+)\)\s*$/);
      if (!sm) continue;
      const r = byUrl.get(sm[1]);
      if (r && !r.snippet) r.snippet = para.replace(/Source:\s+.*$/, "").replace(/\s+/g, " ").trim().slice(0, 300);
    }
  }
  // 错误面:provider 失败以 `Error:` 块内嵌(isError:false!;真 fixture 钉死语法)。
  // 2026-12-08 修:错误取整个 Error: 块(首行 + 其后以空白开头的续行,到空行或
  // `---` 为止)——链耗尽时包在 Error: 下逐 provider 列失败原因(如 duckduckgo
  // [quota] + jina: unavailable),旧版只取一行把「是谁为什么失败」全丢了,台账
  // 只剩 quota 一个分类没法定位。
  let error = null;
  {
    const lines = t.split("\n");
    for (let i = 0; i < lines.length; i++) {
      if (!/^Error:/.test(lines[i])) continue;
      const block = [lines[i]];
      for (let j = i + 1; j < lines.length; j++) {
        const l = lines[j];
        if (!l.trim() || !/^\s/.test(l)) break; // 空行/非续行(含 --- 分隔线)止
        block.push(l);
      }
      error = block.join("\n").trim();
      break;
    }
  }
  // wire 漂移哨(审后修 P2:升级后语法漂移会伪装成「零命中」):0.44.0 成功面必有
  // **Provider:** 头(真网实拍 fixture 钉);三无(provider/Sources/Error)且文本非空
  // = wire 变形 → io_error 信封,宁报通道异常不报假零。**包升级必须复跑真网 fixture**
  // (selftest 钉的是 0.44.0 语法)。
  if (!provider && !results.length && !error && t.trim()) {
    throw Object.assign(new Error("MCP wire 文本无 Provider/Sources/Error 标记(语法漂移?pi-web-access 版本升级须复验)"), { code: "io_error" });
  }
  return { provider, results, error };
}

// ── 工具方法(实现零改动;消费方 pipeline/discovery-host.mjs:23,原门面 Object.assign 挂 ToolHost.prototype 随 #559 退役)────────
export const discoveryMethods = {
  // ── 发现通道三件(PR3a;DESIGN §6 2026-10-24 裁定;不进 MEASUREMENT_TOOLS——发现
  // 线索非硬门数字,evidence 语义门不因此放宽)──────────────────────────────
  webRead() {
    return {
      name: "web_read",
      label: "网页正文读",
      description: "只读。GitHub 仓库/文件/目录页直读 GitHub API 与 raw.githubusercontent.com(有 GH_TOKEN 则带上),其余 URL 走 r.jina.ai/<url> 取 markdown 正文(恒无鉴权头);目标站报错算读失败;目标 url 先过 SSRF 私网面,逐跳防护同 fetch_url;正文截断头 max_chars(≤8000 缺省 4000);20s;每轮≤8 次。",
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },
      parameters: Type.Object({
        url: Type.String({ pattern: "^https?://", maxLength: 500 }),
        max_chars: Type.Optional(Type.Number({ minimum: 200, maximum: 8000, description: "正文保留头 N 字,缺省 4000" })),
      }),
      outputSchema: Type.Object({
        ok: Type.Boolean(), url: Type.String(),
        title: Type.Union([Type.String(), Type.Null()]),
        content: Type.String(), chars_n: Type.Number(), truncated: Type.Boolean(),
        trace: Type.Object({ channel: Type.String(), status: Type.Number() }),
      }),
      execute: async (callId, p) => {
        try {
          await guardHop(p.url); // 目标 url 先过 checkPrivateIp 面(SSRF 同 fetch_url 规;中继不当内网探针)
          // GitHub 直读通道(2026-12-08;选型注见 githubDirectTarget):token 调用时读
          // env 两键(同 enqueue-issues 的 GH_TOKEN ?? GITHUB_TOKEN 读法;容器 env 继承
          // + _ops_rounds._round_env tool_keys.github 注入两条链都到得了)。红线:token
          // 只发往 api.github.com 这个固定域名(raw.githubusercontent.com 也不带——公开
          // 内容不需要),永不进 structuredContent、trace、结果单。
          const gh = githubDirectTarget(p.url);
          if (gh) {
            const token = String(process.env.GH_TOKEN ?? process.env.GITHUB_TOKEN ?? "").trim();
            const channel = gh.kind === "file" ? "raw.githubusercontent.com" : "api.github.com";
            const res = await safeFetch(gh.fetchUrl, {
              method: "GET",
              headers: { accept: gh.accept, ...(token ? { authorization: `Bearer ${token}` } : {}) },
              maxBytes: B.fetchBytes, timeoutMs: B.webReadTimeoutMs,
              allowStatus: true, // ≥400 走 classifyWebStatus 四码(401/403=channel_auth,404=http_error,同 Jina 面口径)
            });
            const raw = res.body.toString("utf8");
            if (res.status >= 400) {
              const cls = classifyWebStatus(res.status, raw, "web_read");
              return this.finish(callId, "web_read",
                { ok: false, code: cls.code, reason: cls.reason, url: p.url, trace: { channel, status: res.status } },
                `web_read 失败信封:${cls.code}: ${cls.reason}`);
            }
            const body = gh.kind === "dir" ? renderGitHubDir(raw) : raw; // renderGitHubDir 形坏掷 io_error → catch 兑信封
            const maxChars = p.max_chars ?? 4000;
            const content = body.slice(0, maxChars);
            const st = { ok: true, url: p.url, title: gh.title, content, chars_n: content.length, truncated: body.length > content.length, trace: { channel, status: res.status } };
            return this.finish(callId, "web_read", st,
              `读 ${p.url} → ${res.status};title=${gh.title};chars=${st.chars_n}${st.truncated ? "(截断)" : ""}\n${content}`);
          }
          const res = await safeFetch(`https://r.jina.ai/${p.url}`, {
            method: "GET", maxBytes: B.fetchBytes, timeoutMs: B.webReadTimeoutMs,
            allowStatus: true, // ≥400 状态码走 classifyWebStatus 四码(Jina r 429/403→quota/channel_auth 文案自然衔接)
          });
          const text = res.body.toString("utf8");
          if (res.status >= 400) {
            const cls = classifyWebStatus(res.status, text, "web_read");
            return this.finish(callId, "web_read",
              { ok: false, code: cls.code, reason: cls.reason, url: p.url, trace: { channel: "r.jina.ai", status: res.status } },
              `web_read 失败信封:${cls.code}: ${cls.reason}`);
          }
          // Jina 假成功哨(2026-12-08):200 但目标站报错(状态码折在正文警告行里)
          // = 读失败。分类口径:403/401 → channel_auth(目标站拒匿名中继),其余 →
          // http_error;trace.status 记目标站码(Jina 自己的 200 不再遮它)。
          const targetErr = jinaTargetError(text);
          if (targetErr !== null) {
            const cls = classifyWebStatus(targetErr, "", "web_read");
            return this.finish(callId, "web_read",
              { ok: false, code: cls.code, reason: cls.reason, url: p.url, trace: { channel: "r.jina.ai", status: targetErr } },
              `web_read 失败信封:${cls.code}: ${cls.reason}`);
          }
          const norm = normalizeJinaRead(text, { maxChars: p.max_chars ?? 4000 });
          const st = { ok: true, url: p.url, ...norm, trace: { channel: "r.jina.ai", status: res.status } };
          return this.finish(callId, "web_read", st,
            `读 ${p.url} → ${res.status};title=${norm.title ?? "(无)"};chars=${norm.chars_n}${norm.truncated ? "(截断)" : ""}\n${norm.content}`);
        } catch (e) {
          // 网络错/超时/SSRF 同 fetch_url 语义(暂态族,提示词可重试 ≤1 次)
          const env = envelope(e.code ?? "network", e.message);
          return this.finish(callId, "web_read", { ...env, url: p.url, trace: { channel: "r.jina.ai", status: 0 } },
            `web_read 失败信封:${env.code}: ${env.reason}`);
        }
      },
    };
  },
  webSearch() {
    // 引擎 = pi-web-access MCP(2026-10-24 用户令;选型注见纯函数节);provider 路由
    // 走物化 web-search.json 的 searchRouting 链(exa 免 key 链首,duckduckgo keyless
    // 随后,jina 配 key 后入链)——零配置一发即活。契约面与本工具原规格一致。
    return {
      name: "web_search",
      label: "通用搜索",
      description: "只读。pi-web-access 多 provider 网络搜索(缺省路由 exa→duckduckgo→jina,exa/duckduckgo 零配置可用;jina 配 key 后入回退链):SERP 归一 {url,title,snippet}。失败四码信封(channel_missing/quota/channel_auth/transient,部署/账户面人裁区注明);num≤8 缺省 5(本地截断+truncated);每轮≤6 次。",
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },
      parameters: Type.Object({
        query: Type.String({ minLength: 1, maxLength: 256 }),
        num: Type.Optional(Type.Number({ minimum: 1, maximum: 8 })),
      }),
      outputSchema: Type.Object({
        ok: Type.Boolean(), query: Type.String(), n: Type.Number(), truncated: Type.Boolean(),
        provider: Type.Union([Type.String(), Type.Null()]),
        results: Type.Array(Type.Object({ url: Type.String(), title: Type.String(), snippet: Type.String() })),
        trace: Type.Object({ cmd: Type.String(), rc: Type.Number() }),
      }),
      execute: async (callId, p) => {
        const num = p.num ?? 5;
        try {
          const r = await mcpCallToolOnce("web_search", { query: p.query, numResults: num }, B.webSearchTimeoutMs);
          const parsed = parseMcpSearchText(r.text);
          if (r.isError || (!parsed.results.length && parsed.error)) {
            const cls = classifyMcpSearchError(parsed.error ?? r.text);
            return this.finish(callId, "web_search",
              { ok: false, code: cls.code, reason: cls.reason, query: p.query, provider: parsed.provider, trace: { cmd: MCP_SEARCH_CMD, rc: cls.rc } },
              `web_search 失败信封:${cls.code}: ${cls.reason}`);
          }
          const truncated = parsed.results.length > num;
          const results = parsed.results.slice(0, num).map((x) => ({ url: x.url, title: x.title, snippet: x.snippet.slice(0, 300) }));
          const st = { ok: true, query: p.query, n: results.length, truncated, provider: parsed.provider, results, trace: { cmd: MCP_SEARCH_CMD, rc: 0 } };
          const c = `搜索 "${p.query}" → ${results.length} 条(provider=${parsed.provider ?? "?"}${truncated ? ";服务端多回本地截断" : ""})\n`
            + results.map((x) => `- ${x.title || x.url}\n  ${x.url}${x.snippet ? `\n  ${x.snippet}` : ""}`).join("\n");
          return this.finish(callId, "web_search", st, c);
        } catch (e) {
          // spawn 面(ENOENT/超时/CLI 启动崩——坏配置 stderr 在消息里)
          const cls = classifyMcpSearchError(e);
          return this.finish(callId, "web_search",
            { ok: false, code: cls.code, reason: cls.reason, query: p.query, provider: null, trace: { cmd: MCP_SEARCH_CMD, rc: cls.rc } },
            `web_search 失败信封:${cls.code}: ${cls.reason}`);
        }
      },
    };
  },
  rssParse() {
    return {
      name: "rss_parse",
      label: "feed 结构解析",
      description: "只读。GET 原始 feed URL(SSRF 逐跳同 fetch_url)→ 本地零依赖最小解析(RSS2.0 <item>/<pubDate> + Atom <entry>/<updated>):条数/最新发布时间/新鲜门≤30 天(可调 stale_days)/前 3 条样本。非 RSS/Atom 形状=io_error 信封;每轮≤6 次。",
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },
      parameters: Type.Object({
        url: Type.String({ pattern: "^https?://", maxLength: 500 }),
        stale_days: Type.Optional(Type.Number({ minimum: 1, maximum: 365, description: "新鲜门天数,缺省 30(RSS_FRESH_DAYS)" })),
      }),
      outputSchema: Type.Object({
        ok: Type.Boolean(), url: Type.String(), items_n: Type.Number(),
        latest_pubdate: Type.Union([Type.String(), Type.Null()]),
        fresh: Type.Union([Type.Boolean(), Type.Null()]),
        sample: Type.Array(Type.String()), trace: Type.Object({ method: Type.String(), status: Type.Number() }),
      }),
      execute: async (callId, p) => {
        try {
          const res = await safeFetch(p.url, { method: "GET", maxBytes: B.fetchBytes, timeoutMs: B.fetchTimeoutMs });
          const parsed = parseRss(res.body.toString("utf8"), { freshDays: p.stale_days ?? RSS_FRESH_DAYS });
          const st = { ok: true, url: p.url, ...parsed, trace: { method: "GET", status: res.status } };
          const c = `feed ${p.url} → ${res.status};items=${parsed.items_n};最新发布 ${parsed.latest_pubdate ?? "(无可解析时间)"};fresh=${String(parsed.fresh)};样本:${parsed.sample.join(" | ")}`;
          return this.finish(callId, "rss_parse", st, c);
        } catch (e) {
          // parseRss 零 item/entry → io_error(feed 结构验证失败);网络/SSRF 同 fetch_url 语义
          const env = envelope(e.code ?? "io_error", e.message);
          return this.finish(callId, "rss_parse", { ...env, url: p.url, trace: { method: "GET", status: 0 } },
            `rss_parse 失败信封:${env.code}: ${env.reason}`);
        }
      },
    };
  },
};
