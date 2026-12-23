// pipeline/gates.mjs — 阶段门:每门 =(工件文件集)→{pass,reason} 纯函数 + 求值留痕 gates.json。
// P0 骨架(spec #161;详设 C 稿 §4.3/§2.2)。纪律:
//   门是唯一转移裁判,不信模型自报;reason 必须带数字(「门说覆盖率 0.83 拦了」可在 gates.json 回算);
//   重算秒级,CLOSE 与 replay 全量重跑(自愈:状态文件与工件不一致时以工件+门为准);
//   闭集值集中在 CLOSED_SETS(新增闭集值=spec 变更);字段点解析复用 tools.mjs resolveField(单一解析语义)。
//   P2(#164):在飞面改真读 _ops_items(steps.readInFlightItems 单一解析语义,门与步同源不另起炉灶)。
import fs from "node:fs";
import path from "node:path";
import { resolveField, closureCheck } from "../tools.mjs";
import { normalizeRules, readInFlightItems, inFlightKeys, deepSeeds, RULE_PREDICATES, RULE_ACTIONS, LEDGER_TAGS, ENQUEUE_EXCLUSIVITY_GATE } from "./steps.mjs"; // LEDGER_TAGS/ENQUEUE_EXCLUSIVITY_GATE=步/门同源(#207 T1:台账标签与入队门槛单源)
import { fullDedupKey } from "./ops-items.mjs"; // 全签同因面(P4 #166;步/门同源)
import { parseItem } from "./ops-items.mjs"; // 条目树读回(单一解析语义)
import { ARTIFACTS as A, DEEP_TRANSCRIPT_RE, DEEP_TRANSCRIPT_GLOB, DISCOVER_SHORTLIST_TRANSCRIPT } from "../artifacts.mjs"; // 工件名表单源(#202 C1):门读面/inputs 声明禁手抄工件名(磁盘名字节冻结,位等价判例)
import { scanEvidenceFace, spanMatchDetail, transcriptFace, evidenceFace, transcriptPtrCall } from "./citation.mjs"; // #208 T2:证据面三形解析+span 逐字回引(G_SHORTLIST 经 spanMatchDetail 两阶段消费);#319 建面,#562 步 2 起真轮同面(evidenceFace 唯一入口);#1129:G_SHORTLIST 改 spanMatchDetail 两阶段(raw→剥记号面)
import { okAccuser } from "./finding-exit.mjs"; // #1258:accusers 项形状(门/出口同源单点) // #208 T2:证据面三形解析+span 逐字回引(G_SHORTLIST/G_MEASURE 消费);#319 建面,#562 步 2 起真轮同面(evidenceFace 唯一入口)
import { readJsonl as jsonl } from "./jsonl.mjs"; // JSONL 读面单源(#562 收尾二:原本文件内联 jsonl 拷贝收一份,行为逐字节一致)
import { SCAN_CHANNELS, SCAN_WEB_CHANNELS } from "./channels.mjs"; // 渠道闭集单源(#562 收尾三:原本文件两表手抄收一份;SOURCE_CHANNELS 粗类视图同源派生,见 channels.mjs)
import { writeJsonAtomic } from "../artifact-write.mjs"; // #1352:轮工件原子写单源(tmp+rename 手写收编)

export const CLOSED_SETS = {
  cause_class: ["frozen_feed", "dead_endpoint", "auth_wall", "rate_limit", "probe_artifact", "matrix_violation", "unknown"], // C稿 §3.2 草案 1
  severity: ["high", "medium", "low"],
  probe_hint: ["reprobe_get", "reprobe_ua", "upstream_check", "none"], // 微探针闭集(P0 预留名;真工具=P4)
  verdict: ["confirmed", "refuted", "unresolved"],
  deep_tool: ["reprobe_get", "reprobe_ua", "upstream_check"], // 微探针闭集(P4 #166;与 probe_hint 同词表减 none;faux 面=registry_seed 脚本化,真面工具=#173 pipeline/microprobes.mjs)
  action: ["digest_ignore", "human_ruling", "watch"], // 条目建议动作闭集(P4 #166 裁:confirmed/unresolved→human_ruling 人裁终局;refuted→digest_ignore 低危消化;watch→观察;review_freeze 退役——永不自动执行,建议面恒交人)
};

const j = (p) => { try { return JSON.parse(fs.readFileSync(p, "utf8")); } catch { return null; } };
const txt = (p) => { try { return fs.readFileSync(p, "utf8"); } catch { return null; } };
const eqSet = (a, b) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());
const fail = (reason, inputs, code) => ({ pass: false, reason, inputs, code }); // code 可选:门指定终态码(闭集内,如 closure_check;缺省=定义表 fail.terminal)
// #1563:G_SYNTH 摘要超行原因词面(门与 model-round 重试/降级旁路的单源接头;词面变两边同变)
export const SYNTH_OVERLINE_MARK = "摘要超 10 行";
const pass = (reason, inputs) => ({ pass: true, reason, inputs });

export const GATES = {
  // G_PROBE:summary 可解析 ∧ urls_n≥30(现 120,清单事实层 feeds.txt;2026-11-03 源 peeringdb 下线 101→98;2026-11-22 撤源 sblam 98→97,#402;2026-11-26 补 12 源 97→120,#456)∧ attempted/urls≥0.9 ∧ TSV 行数=attempted_n(C稿 §2.2)
  G_PROBE: (ctx) => {
    const inputs = [A.PROBE_SUMMARY, A.PROBE_FRESHNESS_TSV];
    const s = j(path.join(ctx.dir, A.PROBE_SUMMARY));
    if (!s) return fail(`${A.PROBE_SUMMARY} 不可解析`, inputs);
    const tsv = txt(path.join(ctx.dir, A.PROBE_FRESHNESS_TSV));
    if (tsv === null) return fail(`${A.PROBE_FRESHNESS_TSV} 缺失`, inputs);
    const rows = tsv.split("\n").filter(Boolean).length;
    const ratio = s.urls_n ? s.attempted_n / s.urls_n : 0;
    if (!(s.urls_n >= 30)) return fail(`urls_n=${s.urls_n}<30`, inputs);
    if (!(ratio >= 0.9)) return fail(`attempted/urls=${ratio.toFixed(2)}<0.9(attempted_n=${s.attempted_n}/urls_n=${s.urls_n})`, inputs);
    if (rows !== s.attempted_n) return fail(`tsv_rows=${rows}≠attempted_n=${s.attempted_n}`, inputs);
    return pass(`urls_n=${s.urls_n} attempted=${s.attempted_n}(${ratio.toFixed(2)}≥0.9) tsv_rows=${rows} flags=${(s.flags ?? []).length}`, inputs);
  },
  // G_VERIFY:survivors∪suppressed 的 signal_id = probe 旗标全集(穷尽一条不丢)∧ 每条抑制引用规则 id ∈ 规则文件闭集
  G_VERIFY: (ctx) => {
    const inputs = [A.PROBE_SUMMARY, A.VERIFY_SURVIVORS, A.VERIFY_SUPPRESSED, `${A.VERIFY_RULES}|rules/suppressions.json`, "items/*.md"];
    const s = j(path.join(ctx.dir, A.PROBE_SUMMARY));
    const sv = j(path.join(ctx.dir, A.VERIFY_SURVIVORS));
    const sp = j(path.join(ctx.dir, A.VERIFY_SUPPRESSED));
    if (!s || !sv || !sp) return fail("verify 工件不可解析", inputs);
    // #164 审 P2-6(#167 收口):门读轮次时点版规则——VERIFY 步落 02-verify-rules.json
    // 快照;replay --dry(复制原件工件)即审轮次时点版,规则库事后演进不改历史判定。
    // 快照缺席(P5 前旧轮/过渡面)回落现行文件,reason 注记版本漂移风险(宁显式勿哑)。
    const snap = path.join(ctx.dir, A.VERIFY_RULES);
    const src = fs.existsSync(snap) ? snap : (fs.existsSync(ctx.rulesFile) ? ctx.rulesFile : null);
    let rules;
    if (!src) rules = { version: 0, rules: [] }; // 缺席=合法零规则态(步侧/后端同口径;审后修 P1 bootstrap 死锁;坏文件仍终态)
    else { const raw = j(src); try { rules = raw ? normalizeRules(raw) : null; } catch { rules = null; } } // 闭集校验同源步侧单一实现
    if (!rules) return fail("抑制规则库不可解析(规则零命中=空集照常过;文件坏=终态 infra 面)", inputs);
    const flagIds = (s.flags ?? []).map((f) => f.signal_id);
    const partIds = [...(sv.survivors ?? []), ...(sp.suppressed ?? [])].map((x) => x.signal_id);
    if (!eqSet(flagIds, partIds))
      return fail(`分区不穷尽:flags=${flagIds.length}≠survivors∪suppressed=${partIds.length};丢=${flagIds.filter((i) => !partIds.includes(i)).slice(0, 3).join(",")}`, inputs);
    const ruleIds = new Set(rules.rules.map((r) => r.id));
    const flight = inFlightKeys(readInFlightItems(ctx.itemsDir, ctx.state?.replay_of)); // 在飞面重算(与步同源;全签同因,replay 排除原轮自己的产物=回声防线)
    for (const x of sp.suppressed ?? []) {
      if (x.rule_id === "in_flight") {
        if (!flight.has(x.dedup_key)) return fail(`in_flight 抑制全签不在在飞集:${x.dedup_key}(步侧 ${fullDedupKey(x)})`, inputs);
        const ids = flight.get(x.dedup_key) ?? [];
        if (!(x.in_flight_items ?? []).length || (x.in_flight_items ?? []).some((id) => !ids.includes(id)))
          return fail(`in_flight 溯源条目缺席:${x.dedup_key}(工件 ${(x.in_flight_items ?? []).join(",")} vs 在飞 ${ids.join(",")})`, inputs);
        continue;
      }
      if (!ruleIds.has(x.rule_id)) return fail(`抑制引用规则 id 不在闭集:${x.rule_id}`, inputs);
    }
    return pass(`flags=${flagIds.length} 全分区(survivors=${(sv.survivors ?? []).length} suppressed=${(sp.suppressed ?? []).length},规则 v${rules.version} 共${rules.rules.length} 条,在飞源 ${flight.size})`, inputs);
  },
  // G_TRIAGE:schema 过 ∧ 闭集 ∧ 假设覆盖全部幸存 signal_id(一条一假设,吞并即门败);幸存集空=门直过
  G_TRIAGE: (ctx) => {
    const inputs = [A.VERIFY_SURVIVORS, A.TRIAGE_HYPOTHESES];
    const sv = j(path.join(ctx.dir, A.VERIFY_SURVIVORS));
    const h = j(path.join(ctx.dir, A.TRIAGE_HYPOTHESES));
    if (!h || !Array.isArray(h.hypotheses)) return fail(`${A.TRIAGE_HYPOTHESES} 不可解析/缺 hypotheses 数组`, inputs);
    const svIds = (sv?.survivors ?? []).map((x) => x.signal_id);
    const hIds = h.hypotheses.map((x) => x.signal_id);
    if (!eqSet(svIds, hIds)) return fail(`假设不穷尽幸存集:survivors=${svIds.length}≠假设=${hIds.length}(一条一假设,吞并/漏签即门败)`, inputs);
    for (const x of h.hypotheses) {
      if (!CLOSED_SETS.cause_class.includes(x.cause_class)) return fail(`cause_class 闭集外:${x.cause_class}(${x.signal_id})`, inputs);
      if (!CLOSED_SETS.severity.includes(x.severity)) return fail(`severity 闭集外:${x.severity}(${x.signal_id})`, inputs);
      if (!CLOSED_SETS.probe_hint.includes(x.probe_hint)) return fail(`probe_hint 闭集外:${x.probe_hint}(${x.signal_id})`, inputs);
      if (x.need_deep === (x.probe_hint === "none")) return fail(`need_deep=${x.need_deep} 与 probe_hint=${x.probe_hint} 矛盾(${x.signal_id})`, inputs);
      if (typeof x.hypothesis !== "string" || !x.hypothesis) return fail(`hypothesis 缺(${x.signal_id};可证伪预测形是必填)`, inputs);
      if (typeof x.need_deep !== "boolean") return fail(`need_deep 非布尔(${x.signal_id})`, inputs); // P3 #165:schema 面
      if (typeof x.one_line !== "string" || !x.one_line) return fail(`one_line 缺(${x.signal_id};≤30 字人读行是必填)`, inputs);
    }
    if (typeof h.digest !== "string" || !h.digest) return fail("digest 缺(输出契约必填:≤3 行信号面貌+深验子集规模)", inputs);
    return pass(`幸存 ${svIds.length} 条一条一假设穷尽;深验子集 ${h.hypotheses.filter((x) => x.need_deep).length};闭集值全这`, inputs);
  },
  // G_DISPATCH:每个 need_deep 假设有 bundle(或入截尾)∧ 预算合计 ≤ 轮预算门
  G_DISPATCH: (ctx) => {
    const inputs = [A.TRIAGE_HYPOTHESES, A.DISPATCH_BUNDLES];
    const h = j(path.join(ctx.dir, A.TRIAGE_HYPOTHESES));
    const d = j(path.join(ctx.dir, A.DISPATCH_BUNDLES));
    if (!d || !Array.isArray(d.bundles)) return fail(`${A.DISPATCH_BUNDLES} 不可解析`, inputs);
    const need = (h?.hypotheses ?? []).filter((x) => x.need_deep).map((x) => x.signal_id);
    const got = [...d.bundles.map((b) => b.hid), ...(d.truncated ?? []).map((t) => t.hid)];
    if (!eqSet(need, got)) return fail(`need_deep ${need.length} 条≠bundles∪truncated ${got.length}(截尾也须留痕)`, inputs);
    const sum = d.bundles.reduce((a, b) => a + (b.budget_cny ?? 0), 0);
    if (sum > ctx.budgetCny + 1e-9) return fail(`预算合计 ${sum.toFixed(4)}¥>轮预算 ${ctx.budgetCny}¥`, inputs);
    return pass(`bundles=${d.bundles.length} truncated=${(d.truncated ?? []).length} 预算合计 ${sum.toFixed(4)}¥≤${ctx.budgetCny}¥${d.degraded ? "(降级:severity 截尾)" : ""}`, inputs);
  },
  // G_DEEP:每假设 verdict ∈ 闭集 ∧ evidence 三元组逐字回引本步登记表(A 一律:call_id+field 选择对,宿主回填值)
  G_DEEP: (ctx) => {
    const inputs = [A.DISPATCH_BUNDLES, A.DEEP_VERDICTS, DEEP_TRANSCRIPT_GLOB];
    const d = j(path.join(ctx.dir, A.DISPATCH_BUNDLES));
    const v = j(path.join(ctx.dir, A.DEEP_VERDICTS));
    if (!v || !Array.isArray(v.verdicts)) return fail(`${A.DEEP_VERDICTS} 不可解析`, inputs);
    const need = (d?.bundles ?? []).map((b) => b.hid);
    const got = [...v.verdicts.map((x) => x.hid), ...(v.degraded ?? []).map((x) => x.hid)];
    if (!eqSet(need, got)) return fail(`深验不穷尽 bundle:${need.length}≠${got.length}`, inputs);
    let reg;
    try { reg = deepSeeds(ctx.dir); } // 登记表重建:各假设 transcript 的 registry_seed 行(P4 faux 工具面;deepConsume 宿主回填同源单一解析)
    catch (e) { return fail(e.message, inputs); } // #722:重复 call_id fail-loud(deepSeeds 掷错)→ 门败同口径(整面:任一 transcript 重复即红)
    const seedN = new Map(); // 微探针计数:transcript → seed 行数(≤3/假设,deep.md 预算段机检面)
    for (const f of fs.readdirSync(ctx.dir).filter((f) => DEEP_TRANSCRIPT_RE.test(f)))
      seedN.set(f, jsonl(path.join(ctx.dir, f)).filter((r) => r.type === "registry_seed").length);
    for (const [f, n] of seedN) if (n > 3) return fail(`微探针超 3 次/假设:${f} seed=${n}(预算段硬约束)`, inputs);
    for (const r of reg.values()) if (!CLOSED_SETS.deep_tool.includes(r.tool))
      return fail(`登记表工具闭集外:${r.tool}(微探针闭集 reprobe_get/reprobe_ua/upstream_check)`, inputs);
    for (const x of v.verdicts) {
      if (!CLOSED_SETS.verdict.includes(x.verdict)) return fail(`verdict 闭集外:${x.verdict}(${x.hid})`, inputs);
      if (x.verdict !== "unresolved" && !(x.evidence ?? []).length) return fail(`${x.verdict} 无证据腿(${x.hid};confirmed/refuted 必带 evidence)`, inputs);
      let regH;
      try { regH = deepSeeds(ctx.dir, x.hid); } // 审后修 P2-2:逐假设登记表——邻假设 call_id 不得借道过门(回填按 hid,门同口径)
      catch (e) { return fail(e.message, inputs); } // #722 同上(逐假设面重复同样红)
      for (const e of x.evidence ?? []) {
        const r = regH.get(e.call_id);
        if (!r) return fail(`evidence 引用未知 call_id:${e.call_id}(${x.hid})`, inputs);
        if (r.sc && r.sc.ok === false) return fail(`失败信封禁入 evidence:${e.call_id}(ok:false 是测量故障非读数;留痕在 transcript 不占 evidence)`, inputs);
        const regv = resolveField(r.sc, e.field);
        if (e.value === undefined || regv === undefined)
          return fail(`evidence 三元组缺值:${e.call_id}:${e.field}(宿主回填缺席或 field 不在结构化返回)`, inputs);
        if (regv !== e.value)
          return fail(`evidence 回引不符:${e.call_id}:${e.field}=${JSON.stringify(e.value)}≠登记表 ${JSON.stringify(regv)}(A 一律:复述不符即门败)`, inputs);
      }
    }
    // 空转金轨迹(#162 审 P2-2,裁定①):零 bundle 轮 DEEP 仍须跑一条 canned 回路并留痕 golden_track;
    // 真 bundle 轮不得混入金轨迹(不污染条目面)。金轨迹 verdict 同受闭集/证据腿约束。
    const golden = v.golden_track ?? [];
    for (const g of golden) {
      if (!CLOSED_SETS.verdict.includes(g.verdict)) return fail(`金轨迹 verdict 闭集外:${g.verdict}(${g.hid})`, inputs);
      if (g.verdict !== "unresolved" && !(g.evidence ?? []).length) return fail(`金轨迹 ${g.verdict} 无证据腿(${g.hid})`, inputs);
    }
    if (!need.length && !golden.length) return fail("零 bundle 轮缺空转金轨迹回路(#162 审 P2-2 裁定①)", inputs);
    if (need.length && golden.length) return fail(`金轨迹与真假设同轮(${golden.map((g) => g.hid).join(",")})——金轨迹仅零 need_deep 轮保活`, inputs);
    return pass(`verdicts=${v.verdicts.length} degraded=${(v.degraded ?? []).length} golden=${golden.length};evidence 逐字回引登记表(${reg.size} 腿,全 ∈ 只读闭集)`, inputs);
  },
  // G_ITEMIZE:manifest 计数=rows 对账 ∧ 行穷尽(verdicts∪degraded∪truncated∪未深验)∧ 真条目树
  // 读回一致(文件在场/dedup_key 同签/复开链指)∧ 动作/severity 闭集 ∧ refuted 恒 low(三小裁②)
  G_ITEMIZE: (ctx) => {
    const inputs = [A.ITEMIZE_MANIFEST, A.VERIFY_SUPPRESSED, "ops-items/*.md"];
    const m = j(path.join(ctx.dir, A.ITEMIZE_MANIFEST));
    if (!m || !Array.isArray(m.rows)) return fail(`${A.ITEMIZE_MANIFEST} 不可解析/缺 rows(P4 #166:rows=轮内条目面)`, inputs);
    for (const k of ["created", "reopened", "deduped", "suppressed"]) if (typeof m[k] !== "number") return fail(`manifest.${k} 非数字`, inputs);
    const tally = { created: 0, reopened: 0, deduped: 0 };
    for (const r of m.rows) {
      if (r.outcome === "created") tally.created += 1;
      else if (r.outcome === "reopened") tally.reopened += 1;
      else if (r.outcome === "deduped") tally.deduped += 1;
      else return fail(`行 outcome 闭集外:${r.outcome}(${r.hid})`, inputs);
    }
    if (tally.created !== m.created || tally.reopened !== m.reopened || tally.deduped !== m.deduped)
      return fail(`计数≠rows 对账:created ${m.created}/${tally.created} reopened ${m.reopened}/${tally.reopened} deduped ${m.deduped}/${tally.deduped}`, inputs);
    const hyps = j(path.join(ctx.dir, A.TRIAGE_HYPOTHESES))?.hypotheses ?? [];
    const dv = j(path.join(ctx.dir, A.DEEP_VERDICTS)) ?? { verdicts: [], degraded: [] };
    const want = [...(dv.verdicts ?? []).map((x) => x.hid), ...(dv.degraded ?? []).map((x) => x.hid),
      ...(j(path.join(ctx.dir, A.DISPATCH_BUNDLES))?.truncated ?? []).map((x) => x.hid),
      ...hyps.filter((x) => !x.need_deep).map((x) => x.signal_id)];
    if (!eqSet(want, m.rows.map((r) => r.hid))) return fail(`条目行不穷尽:want ${want.length}≠rows ${m.rows.length}(verdicts∪degraded∪truncated∪未深验)`, inputs);
    const seen = new Set();
    for (const r of m.rows) {
      if (!CLOSED_SETS.action.includes(r.suggested_action)) return fail(`suggested_action 闭集外:${r.suggested_action}(${r.hid})`, inputs);
      if (!CLOSED_SETS.severity.includes(r.severity)) return fail(`severity 闭集外:${r.severity}(${r.hid})`, inputs);
      if (r.verdict === "refuted" && r.severity !== "low") return fail(`refuted 须恒 low 消化条目(三小裁②):${r.hid} severity=${r.severity}`, inputs);
      const dk = r.dedup_key ?? {};
      const key = `${dk.source}|${dk.probe_class}|${dk.error_signature}`;
      if (r.outcome !== "deduped" && seen.has(key)) return fail(`同轮同因双开:${key}(${r.hid})`, inputs);
      seen.add(key);
      const p = path.join(ctx.itemsDir, `${r.item_id}.md`);
      if (!fs.existsSync(p)) return fail(`条目文件缺席:${r.item_id}(${r.hid})`, inputs);
      const it = parseItem(fs.readFileSync(p, "utf8"), `${r.item_id}.md`); // 坏文件宁响亮不猜测(parseItem 同口径)
      if (it.dedup_key.source !== dk.source || it.dedup_key.probe_class !== dk.probe_class || it.dedup_key.error_signature !== dk.error_signature)
        return fail(`条目树 dedup_key 与 manifest 行不同签:${r.item_id}(${key})`, inputs);
      if (r.outcome === "reopened" && (it.supersedes ?? null) !== (r.supersedes ?? null)) return fail(`复开链指不符:${r.item_id} 树=${it.supersedes} 行=${r.supersedes}`, inputs);
      if (r.outcome === "created" && it.supersedes && !r.echo) return fail(`created 行携带链指(形状漂移):${r.item_id} supersedes=${it.supersedes}`, inputs);
    }
    const sp = j(path.join(ctx.dir, A.VERIFY_SUPPRESSED));
    if ((sp?.suppressed ?? []).length !== m.suppressed) return fail(`suppressed=${m.suppressed}≠抑制工件 ${(sp?.suppressed ?? []).length}`, inputs);
    return pass(`rows=${m.rows.length} created=${m.created} reopened=${m.reopened} deduped=${m.deduped} suppressed=${m.suppressed};真条目树读回同签,复开链指齐,零同轮双开`, inputs);
  },
  // G_SYNTH:三节齐 ∧ 计数与工件逐字一致(四计数+深验三计数,#162 审 P2-5 抽检面)∧ 判例引用闭合(复用 closureCheck)
  G_SYNTH: (ctx) => {
    const inputs = [A.SYNTH_REPORT, A.SYNTH_TRANSCRIPT, A.ITEMIZE_MANIFEST, A.DEEP_VERDICTS, A.DISPATCH_BUNDLES];
    const report = txt(path.join(ctx.dir, A.SYNTH_REPORT));
    const m = j(path.join(ctx.dir, A.ITEMIZE_MANIFEST));
    if (report === null) return fail(`${A.SYNTH_REPORT} 缺失`, inputs);
    if (!m) return fail(`${A.ITEMIZE_MANIFEST} 不可解析`, inputs);
    for (const sec of ["## 注入判例", "## 异常清单", "## 摘要"]) if (!report.includes(sec)) return fail(`三节缺:${sec}`, inputs);
    { // 摘要行数门(审后补 P2:提示词声明「≤10 行(门机检)」,门必须真检)
      // #1563:超行原因带 SYNTH_OVERLINE_MARK 词面——model-round 靠它把这类门败导去
      // 「带约束重试一次→仍超行降级裁剪」旁路,不与其它门败同面终态(词面单源本常量)。
      const idx = report.indexOf("## 摘要");
      const n = report.slice(idx).trim().split("\n").length - 1;
      if (n > 10) return fail(`${SYNTH_OVERLINE_MARK}(实 ${n};契约 ≤10)`, inputs);
    }
    for (const k of ["created", "reopened", "deduped", "suppressed"]) {
      const occ = [...report.matchAll(new RegExp(`\\b${k}=(\\d+)`, "g"))].map((x) => +x[1]);
      if (!occ.length) return fail(`报告缺计数 ${k}=N(契约:摘要行携带四计数)`, inputs);
      if (occ.some((n) => n !== m[k])) return fail(`报告计数不符 manifest:${k} 报告=${[...new Set(occ)].join("/")}(工件=${m[k]})`, inputs);
    }
    // 深验三计数抽检(#162 审 P2-5):报告数字 = verdicts ∪ degraded(重试尽降级)∪ truncated(预算截尾)回算
    const dv = j(path.join(ctx.dir, A.DEEP_VERDICTS)) ?? { verdicts: [], degraded: [] };
    const truth = { confirmed: 0, refuted: 0, unresolved: (dv.degraded ?? []).length + (j(path.join(ctx.dir, A.DISPATCH_BUNDLES))?.truncated ?? []).length };
    for (const x of dv.verdicts ?? []) if (truth[x.verdict] !== undefined) truth[x.verdict] += 1;
    for (const k of ["confirmed", "refuted", "unresolved"]) {
      const occ = [...report.matchAll(new RegExp(`\\b${k}=(\\d+)`, "g"))].map((x) => +x[1]);
      if (!occ.length) return fail(`报告缺深验计数 ${k}=N(契约:摘要必含深验计数行)`, inputs);
      if (occ.some((n) => n !== truth[k])) return fail(`深验计数不符工件:${k} 报告=${[...new Set(occ)].join("/")}(回算=${truth[k]};verdicts∪degraded∪truncated)`, inputs);
    }
    const head = jsonl(path.join(ctx.dir, A.SYNTH_TRANSCRIPT)).find((l) => l.type === "input");
    const allowed = new Set((head?.meta?.injected ?? []).map((n) => path.basename(n))); // 闭集=预注入(锚选∪检索命中;P0 无轮中检索工具)
    try { closureCheck(report, allowed); } catch (e) { return fail(`判例闭合违例:${e.message}`, inputs, "closure_check"); }
    return pass(`三节齐;四计数+深验三计数与工件逐字一致(confirmed=${truth.confirmed} refuted=${truth.refuted} unresolved=${truth.unresolved});判例引用闭合(注入 ${allowed.size})`, inputs);
  },
  // G_ANCHOR_SWEEP(#182):工件可解析 ∧ 全集穷尽(anchors 投影=results 逐锚恰一)∧ 逐锚带
  // verdict/confidence 数字+accusers 归因组(#1258:项={source,first_seen,ref} 归因对象或
  // 旧轮纯源名字符串,两面都合法)+conflict 布尔(#188 benign②:良性断言×指控同场
  // 留痕,不持门不压制)∧ n_fail/failures 回算一致。锚 finding 不持门
  // (票义:失败=finding 落件,轮照常成功)——门只验形状面;锚集真源=python anchors.py,
  // 工件 anchors 字段即其投影,门验工件内自洽不复制真源(谱系单一真源律)。求值面死走
  // 降级旁路(appendGateBypass,RETRO 同款),不进本门。
  G_ANCHOR_SWEEP: (ctx) => {
    const inputs = [A.ANCHOR_SWEEP];
    const s = j(path.join(ctx.dir, A.ANCHOR_SWEEP));
    if (!s || !Array.isArray(s.anchors) || !Array.isArray(s.results)) return fail(`${A.ANCHOR_SWEEP} 不可解析(缺 anchors/results 数组)`, inputs);
    if (s.anchors.length !== s.results.length) return fail(`anchors=${s.anchors.length}≠results=${s.results.length}(全集投影破)`, inputs);
    const want = s.anchors.map((a) => `${a[0]}|${a[1]}`).sort().join(",");
    const got = s.results.map((r) => `${r.ip}|${r.expect}`).sort().join(",");
    if (want !== got) return fail(`投影不穷尽(丢锚/重锚):${got.slice(0, 80)}`, inputs);
    for (const r of s.results) {
      if (typeof r.ip !== "string" || typeof r.expect !== "string") return fail(`锚行 ip/expect 非字符串:${JSON.stringify(r).slice(0, 60)}`, inputs);
      if (typeof r.ok !== "boolean") return fail(`ok 非布尔(${r.ip})`, inputs);
      if (typeof r.verdict !== "string" || !r.verdict) return fail(`verdict 缺(${r.ip})`, inputs);
      if (typeof r.confidence !== "number") return fail(`confidence 非数字(${r.ip})`, inputs);
      // #1258:accusers 项升级为 {source, first_seen, ref} 归因对象;旧轮工件仍是纯源名字符串
      // ——两面都合法(例外登记:新形状=纯增量,旧轮字符串不判坏,缺字段=null 不猜)。
      if (!Array.isArray(r.accusers) || !r.accusers.every((a) => okAccuser(a))) return fail(`accusers 项形状非法(${r.ip};须 source 字符串或 {source, first_seen, ref} 归因对象)`, inputs);
      if (typeof r.conflict !== "boolean") return fail(`conflict 非布尔(${r.ip};#188 benign② 留痕字段)`, inputs);
    }
    const nFail = s.results.filter((r) => !r.ok).length;
    if (s.n_fail !== nFail) return fail(`n_fail=${s.n_fail}≠回算 ${nFail}`, inputs);
    if ((s.failures ?? []).length !== nFail) return fail(`failures=${(s.failures ?? []).length}≠回算 ${nFail}`, inputs);
    const nConflict = s.results.filter((r) => r.conflict).length;
    return pass(`n_total=${s.results.length} n_fail=${nFail} findings=${nFail}(不持门);conflicts=${nConflict}(留痕不持门);逐锚 verdict/confidence/accusers/conflict 齐`, inputs);
  },
  // G_RETRO:retro schema 过 ∧ 台账行读回存在 ∧ sandbox rc=0(rc 由 RETRO 步实测记入 retro 工件);
  // P5 #167:候选确定性检查 schema(match 谓词闭集/动作闭集/证据非空——无证据即无话)与
  // 到点复审清单/通道矛盾清单的形状面。
  G_RETRO: (ctx) => {
    const key = ctx.retroAuditKey; // replay --dry 审原件;重执行审重放自产
    const retroFile = path.join(ctx.opsRoot, "retro", `${key}.json`);
    const isDiscover = ctx.type === "discover"; // #207 T1:发现轮 retro 体=计数面(无规则/条目 diff 面)
    const inputs = [`retro/${key}.json`, ...(isDiscover ? [] : [`${A.ANCHOR_SWEEP}(#184 出口③摘要源)`]), "(ledger)"];
    const r = j(retroFile);
    if (!r) return fail(`retro/${key}.json 不可解析`, inputs);
    if (r.round_id !== key) return fail(`retro.round_id=${r.round_id}≠${key}`, inputs);
    if (!Array.isArray(r.candidates)) return fail("retro.candidates 非数组(候选只产条目,永不自动生效)", inputs);
    if (isDiscover) { // 发现轮面(#207 T1):计数回算+沙箱+台账标签;规则/候选/出口面不适用
      const cnt = r.counts ?? {};
      for (const k of ["scan_n", "shortlist_n", "measure_hold_n", "enqueue_n"])
        if (!Number.isFinite(cnt[k])) return fail(`retro.counts.${k} 缺席/非数字(计数面=d1-d4 工件回算)`, inputs);
      if (r.sandbox_assert_pass !== true) return fail(`sandbox_assert rc≠0(${r.sandbox_assert_rc})`, inputs);
      const ledger = txt(ctx.ledgerFile);
      if (ledger === null || !ledger.includes(`${LEDGER_TAGS.discover}:${key}`)) return fail("台账读回缺本轮行(pipeline-discover)", inputs);
      return pass(`发现轮 retro 计数面过(scan=${cnt.scan_n}/shortlist=${cnt.shortlist_n}/hold=${cnt.measure_hold_n}/enqueue=${cnt.enqueue_n});台账行读回(pipeline-discover);sandbox rc=0`, inputs);
    }
    for (const c of r.candidates ?? []) {
      if (!c || typeof c !== "object" || !c.match || typeof c.match !== "object") return fail("候选缺 match 对象", inputs);
      const keys = Object.keys(c.match);
      if (!keys.length) return fail(`候选 match 空(谓词闭集 ${RULE_PREDICATES.join("/")})`, inputs);
      for (const k of keys) if (!RULE_PREDICATES.includes(k)) return fail(`候选谓词闭集外:${k}`, inputs);
      if (!RULE_ACTIONS.includes(c.action)) return fail(`候选动作闭集外:${c.action}`, inputs);
      if (typeof c.note !== "string" || !c.note) return fail("候选缺 note(人读理由面)", inputs);
      if (!c.evidence || typeof c.evidence !== "object" || !Object.keys(c.evidence).length) return fail("候选缺证据(无证据即无话)", inputs);
      if (c.item !== undefined && (!c.item || typeof c.item !== "object")) return fail("候选 item 形状非对象(skipped/outcome 二选一)", inputs);
    }
    for (const d of r.rules_due_review ?? []) {
      if (typeof d.id !== "string" || typeof d.hits_n !== "number") return fail(`到点复审行形状非法:${JSON.stringify(d).slice(0, 80)}`, inputs);
    }
    for (const x of r.channel_conflicts ?? []) {
      if (typeof x.rule_id !== "string" || typeof x.dedup_key !== "string" || !Array.isArray(x.in_flight_items)) return fail(`通道矛盾行形状非法:${JSON.stringify(x).slice(0, 80)}`, inputs);
    }
    if (r.sandbox_assert_pass !== true) return fail(`sandbox_assert rc≠0(${r.sandbox_assert_rc})`, inputs);
    // #184 出口③机检:08 巡检工件在场(读数或降级信封)→ retro.anchor_sweep 摘要必须在场且与工件回算一致
    // (无验证手段不得称出口;降级轮摘要须记 degraded;缺席/不符=门败)
    const sweepArt = j(path.join(ctx.dir, A.ANCHOR_SWEEP));
    if (sweepArt && Array.isArray(sweepArt.results)) {
      if (!r.anchor_sweep || r.anchor_sweep.status !== "ok" || r.anchor_sweep.n_fail !== sweepArt.n_fail)
        return fail(`retro.anchor_sweep 摘要缺席/n_fail 不符(工件=${sweepArt.n_fail},retro=${r.anchor_sweep?.n_fail ?? "(缺)"}——出口③机检)`, inputs);
    } else if (sweepArt && (!r.anchor_sweep || r.anchor_sweep.status !== "degraded"))
      return fail("retro.anchor_sweep 摘要未记巡检降级态(08 工件=失败信封;出口③机检)", inputs);
    const ledger = txt(ctx.ledgerFile);
    if (ledger === null || !ledger.includes(`${LEDGER_TAGS[ctx.type ?? "health"]}:${key}`)) return fail("台账读回缺本轮行", inputs);
    return pass(`retro schema 过(${(r.candidates ?? []).length} 候选,到点复审 ${(r.rules_due_review ?? []).length},通道矛盾 ${(r.channel_conflicts ?? []).length});台账行读回;sandbox rc=0`, inputs);
  },
  // G_SAME_START_AUDIT(#479 乙):定时同起点审计工件可解析+计数自洽(审计判断面=开票出口
  // fail-soft,不持门,同 ANCHOR_SWEEP 谱系:门验形状不验碰撞数);skip 态(环境未开/数据目录
  // 缺席)只验 reason 在场。键序=执行序(RETRO 后 CLOSE 前)。
  G_SAME_START_AUDIT: (ctx) => {
    const inputs = [A.SAME_START_AUDIT];
    const d = j(path.join(ctx.dir, A.SAME_START_AUDIT));
    if (!d) return fail(`${A.SAME_START_AUDIT} 不可解析`, inputs);
    if (d.status === "skip")
      return typeof d.reason === "string" && d.reason
        ? pass(`skip 留痕:${d.reason}(不持门)`, inputs)
        : fail("status=skip 缺 reason(无证据即无话)", inputs);
    if (d.round_id !== ctx.roundId) return fail(`round_id=${d.round_id}≠${ctx.roundId}`, inputs);
    if (typeof d.rc !== "number" || typeof d.dur_ms !== "number") return fail("rc/dur_ms 缺席或非数字", inputs);
    if (typeof d.parse_reason === "string" && d.parse_reason)
      return fail(`审计 stdout 解析失败:${d.parse_reason}(零碰撞不可当盘点全绿,修批评审必改 2)`, inputs);
    if (!Array.isArray(d.sources)) return fail("sources 非数组", inputs);
    const collide = d.sources.filter((r) => (r?.same_start_groups ?? 0) > 0).length;
    if (d.n_collision_sources !== collide)
      return fail(`n_collision_sources=${d.n_collision_sources}≠回算 ${collide}(工件自洽哨)`, inputs);
    const oversize = d.sources.filter((r) => r?.status === "oversize").length;
    if (d.n_oversize !== oversize)
      return fail(`n_oversize=${d.n_oversize}≠回算 ${oversize}(超阈值只落日志不开票面,须可对账)`, inputs);
    return pass(`审计 ${d.sources.length} 源 rc=${d.rc} 碰撞源 ${d.n_collision_sources} 超阈跳过 ${d.n_oversize}(开票出口 fail-soft,见 exits 工件)`, inputs);
  },
  // G_CLOSE:信封单行 JSON 落 stdout(书挡门;重放不入 CLOSE)
  G_CLOSE: (ctx) => {
    const inputs = ["(stdout 轮次信封)", A.BUDGET];
    if (!ctx.envelope) return fail("信封未组装", inputs);
    const s = JSON.stringify(ctx.envelope);
    if (s.includes("\n")) return fail("信封非单行", inputs);
    if (JSON.parse(s).ok !== ctx.envelope.ok) return fail("信封不可往返解析", inputs);
    // #199 A5:预算四界回声哨——环内已执法(runModelStage/runStages 检查点,违界即停),
    // 门只对拍 09-budget.json 读数 ≤ 生效帽(防工件漂移/篡改;非二次执法)。
    // #207 T1:发现轮 env 面=三旋钮+est+共享月帽(无 token 界;键集 per-type 与 steps 写面互锁)。
    const isDiscover = ctx.type === "discover";
    const BUDGET_ENV_KEYS = isDiscover
      ? ["OPS_PIPELINE_BUDGET_CNY", "OPS_DISCOVER_MAX_MODEL_CALLS", "OPS_DISCOVER_WALL_CLOCK_S", "OPS_DISCOVER_SPEND_CAP_CNY", "OPS_PIPELINE_MONTHLY_CAP_CNY"]
      : ["OPS_PIPELINE_BUDGET_CNY", "OPS_PIPELINE_MAX_MODEL_CALLS", "OPS_PIPELINE_TOKEN_BUDGET",
        "OPS_PIPELINE_WALL_CLOCK_S", "OPS_PIPELINE_SPEND_CAP_CNY", "OPS_PIPELINE_MONTHLY_CAP_CNY", "OPS_PIPELINE_DUP_CALL_LIMIT"];
    const CAP = isDiscover // 读数≤帽对拍键 per-type(发现轮帽=OPS_DISCOVER_* 同源)
      ? { calls: "OPS_DISCOVER_MAX_MODEL_CALLS", spend: "OPS_DISCOVER_SPEND_CAP_CNY", wall: "OPS_DISCOVER_WALL_CLOCK_S", month: "OPS_PIPELINE_MONTHLY_CAP_CNY" }
      : { calls: "OPS_PIPELINE_MAX_MODEL_CALLS", spend: "OPS_PIPELINE_SPEND_CAP_CNY", wall: "OPS_PIPELINE_WALL_CLOCK_S", month: "OPS_PIPELINE_MONTHLY_CAP_CNY" };
    const b = j(path.join(ctx.dir, A.BUDGET));
    if (!b || !b.env || !b.readings) return fail(`${A.BUDGET} 缺席/形状坏(env+readings 必在场)`, inputs);
    const missEnv = BUDGET_ENV_KEYS.filter((k) => !(k in b.env) || !Number.isFinite(b.env[k]));
    if (missEnv.length) return fail(`预算旋钮生效值缺席:${missEnv.join(",")}`, inputs);
    const r = b.readings;
    if (!r.usage || !Number.isFinite(r.usage.totalTokens) || !Number.isFinite(r.usage.cost)
      || !Number.isFinite(r.model_calls) || !Number.isFinite(r.wall_s) || !Array.isArray(r.dup_top3))
      return fail("预算读数形状坏(usage/model_calls/wall_s/dup_top3)", inputs);
    if (r.model_calls > b.env[CAP.calls])
      return fail(`读数超帽:model_calls=${r.model_calls} > ${b.env[CAP.calls]}(${CAP.calls})`, inputs);
    if (!isDiscover && r.usage.totalTokens > b.env.OPS_PIPELINE_TOKEN_BUDGET) // 发现轮无 token 界(不预设轨迹预算)
      return fail(`读数超帽:totalTokens=${r.usage.totalTokens} > ${b.env.OPS_PIPELINE_TOKEN_BUDGET}(OPS_PIPELINE_TOKEN_BUDGET)`, inputs);
    if (r.usage.cost > b.env[CAP.spend])
      return fail(`读数超帽:cost=${r.usage.cost} > ${b.env[CAP.spend]}(${CAP.spend})`, inputs);
    if (r.wall_s > b.env[CAP.wall])
      return fail(`读数超帽:wall_s=${r.wall_s} > ${b.env[CAP.wall]}(${CAP.wall})`, inputs);
    if (r.monthly && Number.isFinite(r.monthly.projected) && r.monthly.projected > b.env[CAP.month])
      return fail(`读数超帽:月度投影 ${r.monthly.projected} > ${b.env[CAP.month]}(${CAP.month};replay 面 monthly=null 不查)`, inputs);
    // #184:finding 出口三件套信封留痕机检——ANCHOR_SWEEP 已跑(done/degraded)则
    // pipeline.finding_exits 必在场(gh_issue/webhook 状态面;未配置=skip 痕是票面语义非可选)
    const sweepStage = (ctx.envelope.pipeline?.stages ?? []).find((x) => x.name === "ANCHOR_SWEEP");
    if (sweepStage && ["done", "degraded"].includes(sweepStage.status)) {
      const fe = ctx.envelope.pipeline.finding_exits;
      if (!fe || typeof fe.triggered !== "boolean" || !fe.gh_issue || !fe.webhook)
        return fail("finding 出口信封留痕缺席(#184:gh_issue/webhook 状态面须在场;未配置=skip 痕)", inputs);
    }
    return pass(`信封单行 JSON 落 stdout 末行(${s.length} 字节,${ctx.envelope.pipeline?.stages?.length ?? 0} stages)`, inputs);
  },

  // ── 发现轮四门(#207 T1 骨架;#208 T2 强化:span 逐字回引/数字复算/对账收严/条目自洽哨)──
  // G_SCAN:候选宇宙快照可解析+行形状+channels 计数+#208 条目自洽哨(指针形与渠道自洽——
  // needs 面=NEEDS.md 行锚+text 原文面在场;registry 面=repo 相对模块路径+name=文件词干)。
  G_SCAN: (ctx) => {
    const inputs = [A.DISCOVER_SCAN];
    const d = j(path.join(ctx.dir, A.DISCOVER_SCAN));
    if (!d) return fail(`${A.DISCOVER_SCAN} 不可解析`, inputs);
    if (!Array.isArray(d.candidates)) return fail("candidates 非数组", inputs);
    for (const c of d.candidates) {
      if (!c || typeof c.name !== "string" || !c.name) return fail("候选缺 name", inputs);
      if (typeof c.evidence_ptr !== "string" || !c.evidence_ptr) return fail(`候选 ${c.name} 缺 evidence_ptr(证据永不灭失:候选须可原样回算)`, inputs);
      if (!SCAN_CHANNELS.includes(c.source_channel)) return fail(`候选 ${c.name} 渠道闭集外:${c.source_channel}`, inputs);
      if (typeof c.status !== "string" || !c.status) return fail(`候选 ${c.name} 缺 status`, inputs);
      // #208 指针形自洽哨(同律子集于 citation.mjs 三形,但此处钉「形与渠道」互证:
      // needs 条目行锚指向原文面、registry 条目路径指向真模块——防篡改面漂移)
      if (c.source_channel === "needs") {
        if (!/^NEEDS\.md:L\d+$/.test(c.evidence_ptr))
          return fail(`needs 条目 ${c.name} 指针形不自洽:${c.evidence_ptr}(须 NEEDS.md:L<行号>)`, inputs);
        if (typeof c.text !== "string" || !c.text.trim())
          return fail(`needs 条目 ${c.name} 缺 text 原文面(#208:span 回引对账面须入轮工件)`, inputs);
      } else if (c.source_channel === "source_registry") {
      // #1798 T2 批 1 评审 P1-1:Python 源面(_sources/<name>.py,name=词干)
      // 与声明源面(sources.d/<file>.yaml,名在 YAML 体里,只对路径形)两形放行
      const py = /^backend\/ipdb\/_sources\/([A-Za-z0-9_-]+)\.py$/.exec(c.evidence_ptr);
      const yml = /^backend\/ipdb\/sources\.d\/[A-Za-z0-9_-]+\.yaml$/.exec(c.evidence_ptr);
      if (!py && !yml)
        return fail(`registry 条目指针形不自洽:${c.evidence_ptr}(须 backend/ipdb/_sources/<name>.py 或 backend/ipdb/sources.d/<file>.yaml)`, inputs);
      if (py && py[1] !== c.name)
        return fail(`registry 条目指针形不自洽:${c.evidence_ptr}(name ≠ 文件词干)`, inputs);
      }
    }
    const webStatus = d.channels?.web?.status;
    if (!d.channels || !d.channels.registry || !d.channels.needs || !d.channels.web
      || !(webStatus === "session" || webStatus === "placeholder" || webStatus === "missing"))
      return fail(`channels 面缺席/坏形(web.status 闭集 session/placeholder/missing,实值 ${JSON.stringify(webStatus ?? null)};#562 步 2 修批,评审必改 3:闭集抓拼写漂移,bench 罐装 placeholder 仍收)`, inputs);
    const regN = d.candidates.filter((c) => c.source_channel === "source_registry").length;
    const needsN = d.candidates.filter((c) => c.source_channel === "needs").length;
    const webN = d.candidates.filter((c) => SCAN_WEB_CHANNELS.includes(c.source_channel)).length; // web.n 计数复算(与 registry/needs 同形;#562 步 2 修批,评审必改 3)
    if (d.channels.registry.n !== regN || d.channels.needs.n !== needsN || d.channels.web.n !== webN)
      return fail(`渠道计数不符(registry 工件=${d.channels.registry.n}/实数=${regN};needs 工件=${d.channels.needs.n}/实数=${needsN};web 工件=${d.channels.web.n}/实数=${webN})`, inputs);
    return pass(`候选宇宙 ${d.candidates.length} 条(registry ${regN}+needs ${needsN},web=${d.channels.web.status});行形状+指针自洽哨全过`, inputs);
  },
  // G_SHORTLIST(#208 T2 span 语义门;#319 建第四证据面,#562 步 2 起真轮同面):结构化候选可解析+数组
  // (空合法:零候选/降级留痕不炸轮);每条候选 shape 面(七键闭集)+quote 对证据面逐字 span
  // (spanMatcher:改写/幽灵 URL/半真 URL=门败,reason 带候选名+指针)。证据面=evidenceFace 唯一入口:
  // 转录指针(d2-shortlist-transcript.jsonl:call/<call_id>,工具转录行=web 搜来候选的证据面,
  // 票 #319/spec §3.2)走转录行面——真轮与 bench 同一条路(#562 步 2:ctx.bench 旗标门废除),
  // 转录行缺席=[]→转录指针恒拒(宁拒勿假);其余走三形(透传/工件/URL,scanEvidenceFace;
  // needs 行锚照走三形,考题两半:靠 NEEDS 提示找到/纯 web 搜到)。
  // needs 面 url:null/排他率:null 合法(透传契约;T3 校验器分立不碰)。
  G_SHORTLIST: (ctx) => {
    const inputs = [A.DISCOVER_SHORTLIST, A.DISCOVER_SCAN, "(d2-shortlist-transcript.jsonl)"];
    const d = j(path.join(ctx.dir, A.DISCOVER_SHORTLIST));
    const scan = j(path.join(ctx.dir, A.DISCOVER_SCAN));
    const transcriptRows = jsonl(path.join(ctx.dir, DISCOVER_SHORTLIST_TRANSCRIPT)); // 转录行(#562 步 2:恒读;缺席=[]→转录指针恒拒,宁拒勿假)
    if (!d) return fail(`${A.DISCOVER_SHORTLIST} 不可解析`, inputs);
    if (!Array.isArray(d.candidates)) return fail("candidates 非数组", inputs);
    if (d.degraded !== undefined && typeof d.degraded !== "string") return fail("degraded 留痕非字符串", inputs);
    const spanLedger = []; // #1129:每条 quote 的比对面账({name,raw,normalized,face_src},记进门 pass 行可审计)
    const FIELDS = ["name", "url", "source_channel", "quote", "evidence_ptr", "exclusivity_estimate", "notes"]; // 七键闭集(T3 同名面;门面独立校验不 import T3 私有律)
    for (const c of d.candidates) {
      if (!c || typeof c !== "object") return fail("候选非对象", inputs);
      const unknown = Object.keys(c).filter((k) => !FIELDS.includes(k));
      if (unknown.length) return fail(`候选 ${c?.name} 未知键 ${unknown.join(",")}(闭集:${FIELDS.join("/")})`, inputs);
      for (const k of ["name", "quote", "evidence_ptr", "source_channel"])
        if (typeof c[k] !== "string" || !c[k].trim()) return fail(`候选 ${c?.name} ${k} 缺失或非非空串`, inputs);
      if (!(c.url === null || (typeof c.url === "string" && /^https?:\/\/\S+$/.test(c.url))))
        return fail(`候选 ${c.name} url 须 http(s) 或 null(needs 无 URL 候选合法;强造=幽灵温床)`, inputs);
      if (!(c.exclusivity_estimate === null || (typeof c.exclusivity_estimate === "number" && Number.isFinite(c.exclusivity_estimate) && c.exclusivity_estimate >= 0 && c.exclusivity_estimate <= 1)))
        return fail(`候选 ${c.name} exclusivity_estimate 须 [0,1] 数或 null(宁少算勿多算)`, inputs);
      // span 语义门(核心):证据面解析+逐字回引(转录指针第四面真轮/bench 同路,其余三形);
      // #1129 两阶段:原始面逐字(raw)→ 败再两面同剥固定记号集(citation.mjs stripFaceMarks)后逐字
      // (normalized)——真改写/中段遗漏/拼接/撇号变体剥后仍不中,失败族进 reason 供记账回路。
      if (!scan) return fail(`${A.DISCOVER_SCAN} 不可解析(span 对账面缺席)`, inputs);
      const tp = transcriptPtrCall(c.evidence_ptr); // 转录指针形判(#562 步 2:真轮也开第四面)
      const face = evidenceFace(scan, transcriptRows, c.evidence_ptr);
      if (!face.ok)
        return fail(`候选 ${c.name}:证据指针 ${c.evidence_ptr} ${tp !== null ? "转录行不可用" : "在 d1-scan 候选宇宙不可解析"}(${face.reason})`, inputs);
      const span = spanMatchDetail(c.quote, face.text);
      if (!span.ok) {
        // 失败族闭集与 agent-v2 gate-fail-ledger 三族一致;失败行头段「quote 非证据面逐字 span」
        // 字节保留——classifyShortlistGateFail 的归类正则锚在此短语上,改文案先改彼处。
        const KIND_CN = { rewrite: "改写(含中段遗漏/拼接;剥记号面未救)", "ghost-url": "幽灵 URL", "partial-url": "半真 URL" };
        return fail(`候选 ${c.name}:quote 非证据面逐字 span(失败族=${KIND_CN[span.kind] ?? span.kind};指针 ${c.evidence_ptr};改写/幽灵 URL/半真 URL=门败——spec T2 三负例;#1129 两阶段比对)`, inputs);
      }
      spanLedger.push({ name: c.name, raw: span.raw, normalized: span.normalized, face_src: c.evidence_ptr }); // 回修 P3:带候选名,审计不用按位置对
      // 渠道互证(#562 步 2 修批,评审必改 2):声明渠道须过闭集,且与证据面渠道同源——
      // web 三员候选=证据面在转录行(第四面),声明渠道须=转录行 tool(行里就有,零成本);
      // needs/registry=扫描三形。模型自报的 source_channel 从此不是自由标签
      // (#563 出口件若按 source_channel 分组,先有此处把自报钉在证据上)。
      if (!SCAN_CHANNELS.includes(c.source_channel))
        return fail(`候选 ${c.name} 渠道闭集外:${c.source_channel}(G_SHORTLIST 与 G_SCAN 同一闭集单源)`, inputs);
      if (SCAN_WEB_CHANNELS.includes(c.source_channel) && tp === null)
        return fail(`候选 ${c.name}:渠道 ${c.source_channel} 证据指针须转录指针形(${c.evidence_ptr} 非 ${DISCOVER_SHORTLIST_TRANSCRIPT}:call/<call_id>;渠道与指针形互证)`, inputs);
      if (tp !== null && face.row?.tool !== c.source_channel)
        return fail(`候选 ${c.name}:声明渠道 ${c.source_channel} ≠ 转录行工具 ${face.row?.tool}(指针 ${c.evidence_ptr};渠道与证据行互证,宁拒勿假)`, inputs);
    }
    return pass(`结构化候选 ${d.candidates.length} 条${d.degraded ? `(降级留痕:${d.degraded.slice(0, 60)})` : ""};span 逐字回引全过(#208 T2;#1129 两阶段比对账:${JSON.stringify(spanLedger)})`, inputs);
  },
  // G_MEASURE(#208 T2 数字复算):测量面可解析+行形状;行⊆shortlist 对账+存在性宿主重算
  // (evidenceFace:#562 步 2 起转录面候选走转录行复算,不走候选宇宙)+排他率透传复算(shortlist 值??null)
  // +hold 计数——工件漂移即门败。
  G_MEASURE: (ctx) => {
    const inputs = [A.DISCOVER_MEASURE, A.DISCOVER_SHORTLIST, A.DISCOVER_SCAN, "(d2-shortlist-transcript.jsonl)"];
    const d = j(path.join(ctx.dir, A.DISCOVER_MEASURE));
    const sh = j(path.join(ctx.dir, A.DISCOVER_SHORTLIST));
    const scan = j(path.join(ctx.dir, A.DISCOVER_SCAN));
    const transcriptRows = jsonl(path.join(ctx.dir, DISCOVER_SHORTLIST_TRANSCRIPT)); // 转录行(转录面候选复算同源;缺席=[]→转录指针恒拒)
    if (!Array.isArray(d.results)) return fail("results 非数组", inputs);
    const byName = new Map((sh?.candidates ?? []).map((c) => [String(c?.name ?? "").toLowerCase(), c]));
    for (const m of d.results) {
      if (!m || typeof m.candidate !== "string" || !m.candidate) return fail("测量行缺 candidate", inputs);
      if (typeof m.evidence_local_ok !== "boolean") return fail(`测量行 ${m.candidate} 缺 evidence_local_ok 布尔`, inputs);
      if (m.status !== "uncertainty" && m.status !== "measured") return fail(`测量行 ${m.candidate} 状态闭集外:${m.status}`, inputs);
      if (!(m.exclusivity_estimate === null || Number.isFinite(m.exclusivity_estimate))) return fail(`测量行 ${m.candidate} exclusivity_estimate 非 number|null`, inputs);
      if (!(m.control_executable === null || typeof m.control_executable === "boolean")) return fail(`测量行 ${m.candidate} control_executable 非 boolean|null`, inputs);
      // #208 对账:测量行 ⊄ shortlist = 门败(无源读数)
      const sc = byName.get(String(m.name ?? "").toLowerCase());
      if (!sc) return fail(`测量行 ${m.candidate} ⊄ shortlist(name=${m.name} 对不上——无源读数)`, inputs);
      // #208 存在性宿主重算:工件布 vs evidenceFace 真值(#562 步 2:转录指针候选走转录行,不走候选宇宙)
      if (scan) {
        const want = evidenceFace(scan, transcriptRows, sc.evidence_ptr).ok;
        if (m.evidence_local_ok !== want)
          return fail(`存在性复算不符:行 ${m.candidate} 工件=${m.evidence_local_ok}/宿主重算=${want}(指针 ${sc.evidence_ptr})`, inputs);
      }
      // #208 排他率透传复算:测量行=shortlist 候选值??null(模型无权在测量面改估)
      const wantEx = sc.exclusivity_estimate ?? null;
      if (m.exclusivity_estimate !== wantEx)
        return fail(`独占率透传不符:行 ${m.candidate} 工件=${m.exclusivity_estimate}/shortlist=${wantEx}(测量面无改估权)`, inputs);
    }
    const holdN = d.results.filter((m) => m.status === "uncertainty").length;
    if (d.hold_n !== holdN) return fail(`hold 计数不符(工件=${d.hold_n}/实数=${holdN})`, inputs);
    return pass(`测量 ${d.results.length} 行(uncertainty hold ${holdN});存在性+独占率宿主复算全符(#208 T2)`, inputs);
  },
  // G_ENQUEUE(#208 T2 对账收严):入队行⊆shortlist∩measure 合格面(三判据宿主重算)+
  // 穷尽哨(shortlist 候选必须在 enqueued∪skipped∪flagged 有行——证据永不灭失:不静默丢候选)+
  // 计数回算+门槛常量在场(判据在代码不在 prompt)。#358:flagged 行(同维度质量案
  // FLAG 面)同受宿主重算——候选⊆shortlist+拒因恰=排他率单项+证据/对照复算过+
  // 排他率复算恰<门(≥门即该入未入)+notes 质量案声明在场(机械判据,步/门同源)。
  G_ENQUEUE: (ctx) => {
    const inputs = [A.DISCOVER_ENQUEUE, A.DISCOVER_SHORTLIST, A.DISCOVER_MEASURE, "(queue.md #139)"];
    const d = j(path.join(ctx.dir, A.DISCOVER_ENQUEUE));
    const sh = j(path.join(ctx.dir, A.DISCOVER_SHORTLIST));
    const me = j(path.join(ctx.dir, A.DISCOVER_MEASURE));
    if (!d) return fail(`${A.DISCOVER_ENQUEUE} 不可解析`, inputs);
    if (!Array.isArray(d.enqueued) || !Array.isArray(d.skipped)) return fail("enqueued/skipped 非数组", inputs);
    const flagged = Array.isArray(d.flagged) ? d.flagged : []; // #358:旧工件无键容缺(重放面);新工件恒数组
    if (d.n_enqueued !== d.enqueued.length || d.n_skipped !== d.skipped.length)
      return fail(`计数不符(enqueued ${d.n_enqueued}≠${d.enqueued.length};skipped ${d.n_skipped}≠${d.skipped.length})`, inputs);
    if (d.n_flagged !== undefined && d.n_flagged !== flagged.length)
      return fail(`计数不符(flagged ${d.n_flagged}≠${flagged.length})`, inputs);
    if (d.gate_exclusivity !== ENQUEUE_EXCLUSIVITY_GATE) return fail(`门槛常量不符:工件=${d.gate_exclusivity}/代码=${ENQUEUE_EXCLUSIVITY_GATE}(判据单源在代码)`, inputs);
    const shSet = new Set((sh?.candidates ?? []).map((c) => String(c.name).toLowerCase()));
    const shBy = new Map((sh?.candidates ?? []).map((c) => [String(c.name).toLowerCase(), c]));
    const mByCand = new Map((me?.results ?? []).map((r) => [String(r.candidate), r]));
    for (const row of d.enqueued) {
      if (!shSet.has(String(row.name ?? "").toLowerCase())) return fail(`入队行 ${row.candidate} ⊄ shortlist 候选(对账;T2 #208 强化)`, inputs);
      if (!Array.isArray(row.reasons) || row.reasons.length) return fail(`入队行 ${row.candidate} 带拒因(矛盾面)`, inputs);
      // #208 三判据宿主重算(入队⊆shortlist∩measure 合格面)
      const m = mByCand.get(String(row.candidate ?? ""));
      if (!m) return fail(`入队行 ${row.candidate} 无测量行(入队⊆shortlist∩measure 合格面)`, inputs);
      if (m.evidence_local_ok !== true || !((m.exclusivity_estimate ?? -1) >= ENQUEUE_EXCLUSIVITY_GATE) || m.control_executable !== true)
        return fail(`入队行 ${row.candidate} 判据复算不过(证据=${m.evidence_local_ok}/独占率=${m.exclusivity_estimate}(门≥${ENQUEUE_EXCLUSIVITY_GATE})/对照=${m.control_executable}——三判据宿主重算)`, inputs);
    }
    for (const row of d.skipped) if (!Array.isArray(row.reasons) || !row.reasons.length) return fail(`skipped 行 ${row.candidate} 缺拒因(无证据即无话:不入队须留理由)`, inputs);
    // #358 FLAG 行宿主重算:拒因恰=排他率单项 + 三判据复算(证据/对照过,排他率恰<门) + notes 质量案声明在场
    for (const row of flagged) {
      if (!shSet.has(String(row.name ?? "").toLowerCase())) return fail(`FLAG 行 ${row.candidate} ⊄ shortlist 候选(对账;#358)`, inputs);
      if (JSON.stringify(row.reasons) !== JSON.stringify(["exclusivity"]))
        return fail(`FLAG 行 ${row.candidate} 拒因非恰「独占率单项不过」(得 ${JSON.stringify(row.reasons)};#358 FLAG 面单义)`, inputs);
      const m = mByCand.get(String(row.candidate ?? ""));
      if (!m) return fail(`FLAG 行 ${row.candidate} 无测量行(入队对账同律)`, inputs);
      if (m.evidence_local_ok !== true || m.control_executable !== true || (m.exclusivity_estimate ?? -1) >= ENQUEUE_EXCLUSIVITY_GATE)
        return fail(`FLAG 行 ${row.candidate} 判据复算不过(证据=${m.evidence_local_ok}/独占率=${m.exclusivity_estimate}(须<${ENQUEUE_EXCLUSIVITY_GATE};≥门即该入未入)/对照=${m.control_executable}——宿主重算)`, inputs);
      const c = shBy.get(String(row.name ?? "").toLowerCase());
      if (!(typeof c?.notes === "string" && c.notes.trim() !== ""))
        return fail(`FLAG 行 ${row.candidate} 质量案声明缺席(shortlist notes 非空=机械判据,步/门同源;#358)`, inputs);
    }
    // #208 穷尽哨:shortlist 候选必须在 enqueued∪skipped∪flagged 有行(不静默丢候选)
    const covered = new Set([...d.enqueued, ...d.skipped, ...flagged].map((r) => String(r.name ?? "").toLowerCase()));
    for (const c of sh?.candidates ?? [])
      if (!covered.has(String(c?.name ?? "").toLowerCase()))
        return fail(`shortlist 候选 ${c?.name} 在 ${A.DISCOVER_ENQUEUE} 无行(enqueued∪skipped∪flagged 须穷尽——证据永不灭失:不静默丢候选)`, inputs);
    return pass(`入队 ${d.n_enqueued}/FLAG ${flagged.length}/skipped ${d.n_skipped};门槛=独占率≥${ENQUEUE_EXCLUSIVITY_GATE}(常量);⊆shortlist∩measure 合格面+穷尽哨过(#208 T2;FLAG 面 #358)`, inputs);
  },
};

// 门契约单源(#194 C3,评审D P2):门清单/门数/门序一律从上方 GATES 注册键序派生——加门/删门/
// 调序只改 GATES 一处,消费方(gate-contract.test.mjs 派生面断言;run-golden.mjs 门数断言随 #559 票 C 退役)
// import 派生值,手抄数字/名单残留=漂移面(门记录数字面量硬编码三处判例:漏改一处=旧门
// 面全绿假象)。键序即管线执行序(pipeline/definitions.mjs HEALTH_PIPELINE 的 def.gate 序);gate-contract.test.mjs
// 另有双射不变式测试(② 门↔管线双射)钉住「注册键序 ↔ 执行序」一致——任一侧单改即红。不另建
// gates-contract.mjs:契约即注册表本体,单源分居两文件=伪单源(dispatch 两个选一,并入)。
export const GATE_SEQUENCE = Object.keys(GATES); // 十门有序名单(禁手抄)
export const GATE_COUNT = GATE_SEQUENCE.length; // 门数派生(禁手写数字)
export const GATE_NAMES = Object.freeze(Object.fromEntries(
  GATE_SEQUENCE.map((g) => [g.replace(/^G_/, ""), g]), // 每门名常量 {PROBE:"G_PROBE",…}(派生)
));

// 求值 + 留痕(gates.json 追加;门自身可审计——哲学:门的判断也能被人审)
export function evalStageGate(def, ctx) {
  const t0 = performance.now();
  const g = GATES[def.gate];
  const r = g ? g(ctx) : { pass: false, reason: `未知门 ${def.gate}(定义表漂移)`, inputs: [] };
  return { stage: def.name, name: def.gate, pass: !!r.pass, reason: r.reason, dur_ms: Math.round(performance.now() - t0), inputs: r.inputs ?? [], ...(r.code ? { code: r.code } : {}) }; // code=门指定终态码(闭集内)
}
export function appendGate(dir, roundId, rec) {
  const p = path.join(dir, A.GATES);
  const cur = j(p) ?? { round_id: roundId, records: [] };
  cur.round_id = roundId;
  cur.records.push(rec);
  // #1352:手写 tmp+rename 收编进 writeJsonAtomic(读旧数组→push→整文件重写,追加语义不变;
  // #1341 起换后统一 fsync;旧件在场但坏时改走 .corrupt 改名保留,不再静默覆盖——证据永不灭失)
  writeJsonAtomic(p, cur);
}
export function appendGateBypass(dir, roundId, def, note) { // 降级旁路留痕(C稿 §2.3:RETRO 降级也过)
  appendGate(dir, roundId, { stage: def.name, name: def.gate, pass: true, reason: `stage degraded(${note}):门旁路`, dur_ms: 0, inputs: [] });
}
