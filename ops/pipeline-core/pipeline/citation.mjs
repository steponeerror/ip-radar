// citation.mjs — #208 T2:span 级逐字回引(发现轮;#719 / 步 2 评审记一笔:562-step2/review-report.md)。
// 定位:纯函数面,零 IO/零模型/零网络。三律:
//  ① 逐字律:quote 必须是证据面的原样子串(不 trim/不规范化/不改写);
//  ② URL 边界律(判例自铸,spec T2 三负例):quote 里的 URL 形 token 须在证据面以
//    「定界整 token」在场——前缀子串(https://ip.thc vs 面内 https://ip.thc.org)与
//    超集串皆非在场(半真 URL ≠ 在场);定界=URL 合法字符集两侧不续(逗/分号按散文截断,
//    与 token 提取停集同源);
//  ③ 面入工件律:证据面取自轮工件(d1-scan 快照),不读活仓文件——回放可回算
//    (G_VERIFY 快照判例同源)。
// 与 T3 discover-candidate.mjs containsExactString 的分工:彼为「指针所指值逐字在
// 工件集合在场」(深度值等价);此为「quote 文本在单证据面逐字 span」——两律同源
// (皆零规范化),作用面不同。

import { evidencePtrForm, resolveEvidencePtr } from "./discover-candidate.mjs"; // 形律/指针解析=T3 导出面复用(单源);containsExactString 未导出→此处同律复刻
import { ARTIFACTS, DISCOVER_SHORTLIST_TRANSCRIPT } from "../artifacts.mjs"; // 转录名单源(不入 ARTIFACTS 固定表=位等价冻结面,单独导出)

// bench 第四证据面(票 #319,spec docs/research/2026-11-07-rediscover-bench-spec.md §3.2):
// evidence_ptr 指向 SHORTLIST transcript 的工具转录行。指针形 = d2-shortlist-transcript.jsonl:call/<call_id>
// (call_id 两面等效:宿主注入面 `call_<hex>`——工具返回 [call_id=…] 前缀与转录行 call_id 即此形;
// 模型消息流 tool_use 块面 `c-<hex>`——提供方流原样,提示词输出示例自身即 c- 形。同 hex 体
// = 同一运行时调用,非幽灵——#322 首跑判例 2026-11-08:模型照示例写 c- 形被拒,round 被杀);
// 面文本 = 该行 text(模型可见文本面=工具返回原文;#322 首跑判例:canonicalJson 把内层引号
// 转成 \" 使逐字 span 恒红=假红),缺 text 的行兑底 canonicalJson(结构性面,确定性同源;
// 证据永不灭失:quote 逐字子串可回算);仅 type=registry_seed 行合法(input/message 行非工具
// 证据——自引不是印证)。
// 零 IO 律保持:行数组由门读盘传入(gates.mjs jsonl() 同源);#562 步 2 起真轮与 bench 同面
//(G_SHORTLIST 的 bench 旗标门废除),#319 的「仅 bench 可至」律随之退役。
const TRANSCRIPT_PTR_RE = new RegExp(`^${DISCOVER_SHORTLIST_TRANSCRIPT.replace(/[.]/g, "\\.")}:call/([^\\s#\/]+)$`);

// call id 双面等效(同上判例):剥 `call_`/`c-` 前缀比 hex 体;两形皆非的 id 原串比(照旧拒幽灵)。
const CALL_ID_FACES = /^(?:call_|c-)([0-9a-f]{8,})$/;
export function callIdBody(id) { // 导出=#722:DEEP 转录面(deepSeeds)重复检测同口径复用(两面体等效去重单一实现)
  if (typeof id !== "string") return id;
  const m = CALL_ID_FACES.exec(id);
  return m ? m[1] : id;
}

export function transcriptPtrCall(ptr) {
  if (typeof ptr !== "string") return null;
  const m = TRANSCRIPT_PTR_RE.exec(ptr);
  return m ? m[1] : null;
}

// transcriptFace(rows, ptr) → {ok:true,text,row} | {ok:false,reason};rows=已解析转录行数组。
// (原名 benchTranscriptFace;#562 步 2 起面不再 bench 专属,更名一词一拼。)
export function transcriptFace(rows, ptr) {
  const callId = transcriptPtrCall(ptr);
  if (callId === null) return { ok: false, reason: `转录指针形外:${ptr}(须 ${DISCOVER_SHORTLIST_TRANSCRIPT}:call/<call_id>)` };
  // 重复 call_id 拒(#562 收尾三件之一):同 call_id 出现两行工具调用时,旧 rows.find 首行
  // 胜出=逐字核对拿哪一行取决于行序而非证据;fail-loud,reason 带重复 call_id 与两行下标
  // (rows 数组下标,jsonl() 空行/坏行已滤,非磁盘行号)。体等效双面(call_/c-)同算重复。
  if (Array.isArray(rows)) {
    const firstIdx = new Map(); // callIdBody → 首见行下标
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i];
      if (!r || r.type !== "registry_seed" || typeof r.call_id !== "string") continue;
      const body = callIdBody(r.call_id);
      const prev = firstIdx.get(body);
      if (prev !== undefined)
        return { ok: false, reason: `转录面 call_id 重复:${r.call_id}(行 ${prev} 与行 ${i};同 call_id 两行=逐字核对取决于行序,面损坏)` };
      firstIdx.set(body, i);
    }
  }
  const row = Array.isArray(rows)
    ? rows.find((r) => r && r.type === "registry_seed" && (r.call_id === callId || callIdBody(r.call_id) === callIdBody(callId)))
    : null;
  if (!row) return { ok: false, reason: `转录指针 ${ptr} 无对应工具转录行(未知 call_id;input/message 行非工具证据)` };
  const text = typeof row.text === "string" && row.text.length > 0 ? row.text : canonicalJson(row);
  return { ok: true, text, row };
}

// 指针形分类(#208 T2 统一律):T3 两形(url/artifact)优先;其 null 再验透传形(scan)——
// 输入候选原样回传的 repo 相对路径/行锚(NEEDS.md:L14、backend/ipdb/_sources/x.py)。
// T3 discover-candidate.mjs 的两形闭集不动(2026-10-26 #208 处置裁定:彼=独立候选面必填律,
// 此=发现轮回引面透传律);透传形在 T3 侧归 null 形,在此归 scan——两闭集分立非冲突。
const SCAN_PTR_RE = /^[A-Za-z0-9_][A-Za-z0-9_.\/-]*(?::L\d+)?$/; // 无空白/无 #(否则前两形已收);可带 :L<行号> 行锚尾
function ptrForm(ptr) {
  const f = evidencePtrForm(ptr);
  if (f) return f;
  if (typeof ptr === "string" && SCAN_PTR_RE.test(ptr)) return "scan";
  return null;
}

const URL_TOKEN_RE = /https?:\/\/[^\s"'<>()[\]{},;]+/g; // token 停集=空白/引号/括类/中西逗分号
const URL_CHAR = /[A-Za-z0-9._~:/?#\[\]@!$&'()*+=%-]/; // RFC3986 保留+未保留;逗/分号除外(散文定界)

// containsExactString:与 T3 discover-candidate.mjs 私有同名函数同律复刻(深度逐字值搜,
// 零规范化/零前缀匹配——幽灵 URL 判例:半真 URL 不算在场)。T3 侧私有未导出(2026-10-26
// #208 处置裁定:T3 文件不动,同律单源锚定此处)。
function containsExactString(v, s) {
  if (v === s) return true;
  if (Array.isArray(v)) return v.some((x) => containsExactString(x, s));
  if (v && typeof v === "object") return Object.values(v).some((x) => containsExactString(x, s));
  return false;
}

// URL token 在证据面是否「定界在场」(任一次出现两侧皆非 URL 续字符)
function urlDelimited(hay, tok) {
  let i = hay.indexOf(tok);
  while (i !== -1) {
    const before = i === 0 ? "" : hay[i - 1];
    const after = hay[i + tok.length] ?? "";
    if (!URL_CHAR.test(before) && !URL_CHAR.test(after)) return true;
    i = hay.indexOf(tok, i + 1);
  }
  return false;
}

// rawSpanOk:#208 原两律(逐字律 includes + URL 边界律)原样收拢;spanMatcher/G_SHORTLIST
// 的 raw 面、#1129 的剥记号面共用同一对律(剥记号只换面文本,不换判定)。
function rawSpanOk(quote, evidenceText) {
  if (!evidenceText.includes(quote)) return false; // 逐字律(第一律:includes 是必要条件)
  const toks = quote.match(URL_TOKEN_RE) ?? [];
  for (const tok of toks) if (!urlDelimited(evidenceText, tok)) return false; // URL 边界律(第二律)
  return true;
}

// spanMatcher(quote, evidenceText) → bool:quote 是否为证据面的合法回引(原始面,零规范化;
// #1129 起生产面由 spanMatchDetail 的 raw 阶段经 rawSpanOk 消费;导出留给测试)。
// 拒:幽灵 URL / 半真 URL(前缀子串、超集)/ 大小写或标点改写 / 非串或空 quote。
export function spanMatcher(quote, evidenceText) {
  if (typeof quote !== "string" || quote.length === 0 || typeof evidenceText !== "string") return false;
  return rawSpanOk(quote, evidenceText);
}

// stripFaceMarks(#1129 建议①,2026-12-20 所有者选 B):剥掉证据面/quote 的 markdown 记号
// 与折叠空白——固定记号闭集,纯机械、零模糊匹配(不加宽即不改判定语义,宁少算)。记号集:
//   ① markdown 链接壳 [text](url) → text url(非嵌套;解不开的壳原样保留=不剥,宁少算)
//   ② 行首/空白后 "> " 引块符(exa/web_read 压平后常残留在句中)
//   ③ 行首列表符(-/*/N.)后随空白
//   ④ **、__ 粗斜体记号与反引号
//   ⑤ 表格行首尾竖线与空列(||、| |)
//   ⑥ 连续空白(含换行)折叠成单个空格
// 依据:#1129 事实包 13 条历史坏 quote 逐条实测(facts-1129.md 末「订正 2026-12-20」节):
// 固定集可救 5 条(terrarium/VARIoT/tn3w/open-anonymous-ip/CyberGreen);其余 8 条 = 5 条
// 中段遗漏/拼接/撇号变体/真改写 + 2 条压平后保留列表连字符(" - ",行首规则不覆盖,加宽会碰
// 散文连字符,未做)+ 1 条幽灵 URL——继续加宽就是模糊匹配,不做。
export function stripFaceMarks(s) {
  if (typeof s !== "string") return s;
  let t = s
    .replace(/\[([^\]\n]*)\]\(([^)\n]*)\)/g, "$1 $2") // ① 链接壳
    .replace(/(^|\s)>\s+/g, "$1") // ② 引块符
    .replace(/(^|\n)[ \t]*(?:[-*]|\d{1,4}\.)[ \t]+/g, "$1") // ③ 行首列表符
    .replace(/\*\*|__|`/g, ""); // ④ 粗斜体/行内码
  let prev;
  do { // ⑤ 表格竖线/空列到不动点(空列塌缩会再露出行尾竖线,单遍不够)
    prev = t;
    t = t.replace(/(^|\n)[ \t]*\|/g, "$1").replace(/\|[ \t]*$/gm, "").replace(/\|\s*\|/g, "|");
  } while (t !== prev);
  return t.replace(/\s+/g, " ").trim(); // ⑥ 空白折叠
}

// 失败族归类(#1129;与 agent-v2 gate-fail-ledger.classifyQuoteFail 同语义闭集
// rewrite/ghost-url/partial-url——彼处改为指向此处,记账回路的归类不再自抄正则面):
// URL token 逐条判:不在面且面内无前缀 URL=幽灵;不在面但面内某 URL 是其前缀=半真;
// URL 全在场(或无 URL)而整段不中=改写(含中段遗漏/拼接/#1129 回放 8 条)。
export function spanFailKind(quote, evidenceText) {
  if (typeof quote !== "string" || typeof evidenceText !== "string") return "rewrite"; // 非串守卫(回修 P2,与旧实现同形)
  const toks = quote.match(URL_TOKEN_RE) ?? [];
  const faceUrls = evidenceText.match(URL_TOKEN_RE) ?? [];
  for (const tok of toks) {
    if (!evidenceText.includes(tok)) {
      if (faceUrls.some((fu) => tok.startsWith(fu))) return "partial-url";
      return "ghost-url";
    }
  }
  return "rewrite";
}

// spanMatchDetail(#1129 两阶段比对):先原始面逐字(命中记 raw=1);败则 quote 与证据面同过
// stripFaceMarks 再逐字(URL 边界律在剥记号面上同守;命中记 normalized=1);两者皆不中才判
// 败,kind 给失败族(改写/幽灵 URL/半真 URL)供门 reason 与记账回路。
export function spanMatchDetail(quote, evidenceText) {
  if (typeof quote !== "string" || quote.length === 0 || typeof evidenceText !== "string")
    return { ok: false, raw: 0, normalized: 0, kind: "rewrite" };
  if (rawSpanOk(quote, evidenceText)) return { ok: true, raw: 1, normalized: 0, kind: "raw" };
  const q = stripFaceMarks(quote);
  const f = stripFaceMarks(evidenceText);
  if (q.length > 0 && rawSpanOk(q, f)) return { ok: true, raw: 0, normalized: 1, kind: "normalized" };
  return { ok: false, raw: 0, normalized: 0, kind: spanFailKind(quote, evidenceText) };
}

// canonicalJson:键序稳定序列化(容器面=text 键缺省时的确定性证据面;SCAN 确定性判例同源)
export function canonicalJson(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(v).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
}

// entryFace(scan 条目)→ 证据面文本:needs/web 条目带 text(原文行快照)优先;
// 缺省=条目 canonicalJson(结构性面,registry 面=此形)。
function entryFace(entry) {
  if (typeof entry?.text === "string" && entry.text.length > 0) return entry.text;
  return canonicalJson(entry);
}

// evidenceFace(scan, transcriptRows, ptr):证据面解析唯一入口(G_SHORTLIST/G_MEASURE/MEASURE 步
// 同源消费,#562 步 2)——转录指针形(transcriptPtrCall 命中)走转录行面(真轮与 bench 同一条路),
// 其余走 scanEvidenceFace 三形(透传/工件/URL)。调用方自读转录行(零 IO 律同上)。
export function evidenceFace(scan, transcriptRows, ptr) {
  return transcriptPtrCall(ptr) !== null ? transcriptFace(transcriptRows, ptr) : scanEvidenceFace(scan, ptr);
}

// scanEvidenceFace(scan, ptr) → {ok:true,text,entry} | {ok:false,reason}
// 三形指针(T2 #208 统一律,prompt 透传契约同源):
//  ① 透传形(scan 形,如 NEEDS.md:L14 / backend/ipdb/_sources/x.py):条目 evidence_ptr
//     逐字等于 ptr → 该条目面;
//  ② 工件形(d1-scan.json#/candidates/N):工件名必须=d1-scan,walkPointer 后取所指值
//     (值=串则原样,容器则条目面/canonicalJson);
//  ③ URL 形:URL 须在宇宙某条目逐字在场(T3 containsExactString 同律)→ 该条目面。
export function scanEvidenceFace(scan, ptr) {
  if (!scan || !Array.isArray(scan.candidates)) return { ok: false, reason: "d1-scan 候选宇宙不可读" };
  if (typeof ptr !== "string" || ptr.length === 0) return { ok: false, reason: "指针为空" };
  const form = ptrForm(ptr);
  if (form === "scan") {
    const entry = scan.candidates.find((c) => c && c.evidence_ptr === ptr);
    if (!entry) return { ok: false, reason: `透传指针 ${ptr} 不在 d1-scan 候选宇宙(幽灵指针)` };
    return { ok: true, text: entryFace(entry), entry };
  }
  if (form === "artifact") {
    const file = ptr.split("#")[0];
    if (file !== ARTIFACTS.DISCOVER_SCAN) return { ok: false, reason: `工件形指针须指 ${ARTIFACTS.DISCOVER_SCAN}(得 ${file})` };
    const r = resolveEvidencePtr(ptr, { [ARTIFACTS.DISCOVER_SCAN]: scan });
    if (!r.ok) return { ok: false, reason: `指针解析失败:${r.reason}` };
    if (typeof r.value === "string" && r.value.length > 0) return { ok: true, text: r.value, entry: null };
    const entry = scan.candidates.find((c) => canonicalJson(c) === canonicalJson(r.value));
    return { ok: true, text: entry ? entryFace(entry) : canonicalJson(r.value), entry: entry ?? null };
  }
  if (form === "url") {
    const entry = scan.candidates.find((c) => containsExactString(c, ptr));
    if (!entry) return { ok: false, reason: `URL ${ptr} 未在 d1-scan 候选宇宙逐字在场(幽灵 URL)` };
    return { ok: true, text: entryFace(entry), entry };
  }
  return { ok: false, reason: `指针三形外:${ptr}` };
}
