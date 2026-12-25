#!/usr/bin/env node
import "./silence-experimental-sqlite.mjs"; // #1346:只为之后 spawn 的子进程铺 NODE_OPTIONS 旗标;本进程静态图里的提醒压不住,见 silence-experimental-sqlite 头注(评审 P1-2 如实措辞)
// add-lift.mjs — 手动加源 lift 工具链(半自动时代首件;#375 封存:原 run-fleet.mjs 的
// lift 侧提取,函数体逐字节搬入未重构;fleet 定时驱动器 run-fleet.mjs 随本提交退役移除)。
//
// 语义(用户裁决 2026-11-21 #375:自动化件移出仓;Q4 手动流程保留 runLift+三门):
//   lift(全在沙箱分支上,一次 commit):
//      文档计数与源表(#1075 步骤 6 起单源化:MANUAL 附录源表行双语 + scripts/check_source_counts.py
//      --fix 全仓计数同步(原四个 bump* +1 退役),残留行文/图字计数红时开人手清单;CHANGELOG
//      feed-add 条目,数据取轮 a2-dossier.json)→ 基准重冻(11-18 判例 b9f9dc19 正路:gen-universe.mjs
//      与 rrsi gen-split.mjs 解冻→重生成→复冻,种子不变;测试钉同步)→ 基准说明纯数字同步
//      (#440 4b:gen-split 缺省席位/用法文案 + rrsi.json _doc 首句题数;人工项=首句之后
//      粒度/理由句与核对日期,见提醒日志)→ roster 钉同步
//      (test_metadata_derivation.py 快照行 + 发现冒烟计数,mirage #359 同步面)→
//      门三连(backend 全量 pytest / ops lib-sh(#559 票 C 起,原 selftest)/ agent-v2 node --test)→
//      push + gh pr create --draft(标题 add/<source>,正文含轮四行数)。
//   与原 run-fleet ③ 的唯一差异=入口:队列轮询/沙箱构建/状态机/lark 告警随驱动器退役,
//   沙箱与轮目录由人给定(--sandbox + --round-id|--round-dir);合并人裁不变。
//
// 路径锚:docs 根缺省=env DOCS_ROOT ?? <主检出>/docs(嵌套 docs 仓只在主检出物化;
// git-common-dir 推导同 leak-check.mjs mainCheckoutRoot;工具检出=主检出时算式退化为
// 自身,原 run-fleet 路径锚律同)。dev/fleet 同锚(PR 正文落件)。
//
// 用法:node add-lift.mjs --sandbox <dir> --source <slug> (--round-id <id> | --round-dir <dir>)
//        [--docs-root DIR] [--dev-root DIR]
// 退出码:0=lift 成功;1=lift 失败/门红;2=用法错;3=运行期异常。
// stdout 末行=单行 JSON lift 信封(ENVELOPE.md 律:进度走 stderr)。
import fs from "node:fs";
import path from "node:path";
import { execFile as execFileCb, execFileSync } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { resolveAddPython } from "./run-add.mjs"; // 沙箱测试解释器推导(worktree 律单源);加载序锚:先拉 run-add 侧再拉 tasks/add-round(环从 run-add 面解,gen-exam-cards 同律——倒序在 tasks/index.mjs 撞 addRoundTask TDZ)
import { mainCheckoutRoot } from "./bench/leak-check.mjs"; // 主检出锚单源(git-common-dir)
import { parseRoster } from "./bench/roster.mjs"; // roster dump 行解析单源
import { heldoutSeatsFor } from "./bench/add-domain/gen-universe.mjs"; // heldout=round(N×13/53) 形状律单源

const execFileP = promisify(execFileCb);
export const ROOT = path.resolve(import.meta.dirname, "..", ".."); // ops/agent-v2 → 工具所在检出仓根
export const SOURCE_SHAPE = /^[a-z0-9_]{1,32}$/; // run-add --source 同形(输入域单源注释)
const ROUND_ID_RE = /^\d{4}-\d{2}-\d{2}-\d{4}-add(-r\d+)?$/; // run-add 轮 id 形状律
// ── lift 文本变换(全部「恰一命中」fail-closed:钉面漂移=红,不静默)──
const sub1 = (text, re, build, what) => {
  const g = new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`); // matchAll 须 g(计数与替换同集)
  const hits = [...String(text).matchAll(g)];
  if (hits.length !== 1) throw new Error(`钉面漂移:${what} 期望恰 1 处命中,实 ${hits.length}(frost 面改版须同步本变换)`);
  return String(text).replace(g, (...a) => build(...a));
};

// 手册附录源表行(2026-12-07 README 重构前在两份 README「数据源与致谢」节):插进 category 对应
// 的三级节表尾(节内最后一行 | 行之后;节缺席=红)
export const MANUAL_SOURCE_SECTION_OF = Object.freeze({ threat: "Threat Reputation", geo_asn: "Geo & ASN", asset: "Network Assets" });
export const MANUAL_SOURCE_ZH_SECTION_OF = Object.freeze({ threat: "威胁信誉", geo_asn: "地理与 ASN", asset: "网络资产" });
export function insertSourceRow(text, sectionTitle, row) {
  const lines = String(text).split("\n");
  const h = lines.findIndex((l) => l.trim() === `### ${sectionTitle}`);
  if (h < 0) throw new Error(`源表节缺席:### ${sectionTitle}`);
  const stem = row.split("|")[1]?.trim();   // 首格=源名;已在节内 = 重跑不重复插(#1075 修批 P1-2)
  let last = -1;
  for (let i = h + 1; i < lines.length; i++) {
    if (lines[i].startsWith("###")) break;
    if (lines[i].startsWith("|")) {
      if (stem && lines[i].split("|")[1]?.trim() === stem) return String(text);
      last = i;
    }
  }
  if (last < 0) throw new Error(`源表节 ### ${sectionTitle} 无表格行`);
  lines.splice(last + 1, 0, row);
  return lines.join("\n");
}

// rrsi 劈分测试钉同步(b9f9dc19 判例的机械面:数字钉+注记追加)
// 注记措辞=中性「<tag> 再冻结」(#425):「fleet」词已随 #375 驱动器退役,模板再带它=下次手动
// lift 把退役词写回钉注。三条注记正则保留原注记、只在其后追加「<tag> 再冻结」(#437:原先整段
// 重写,下次 lift 会把 #414 留在钉注里的出处——撤源/进源明细——换成一句「<日期> 再冻结」)。
// 追加形=原注记 + ";" + 「<tag> 再冻结」;原注记空(钉面被手改)则只写新注记,不留「;;」。
// 正则两组:组 1=原注记(不含消息自己的右括号),组 2=该右括号。比原先整段重写的写法严一点:要求注记末尾紧挨
// 右括号——有人手删了右括号时,这里报「钉面漂移」,而不是悄悄改回规范形。
// #1922 P2-7:同类注记合并——钉注既有段与本次 tag 段按原序去重,同一段(如连日
// 多次重冻追加的重复「<日期> 再冻结」)只留一条,钉注不再无限增长。非同类的
// 「2026-12-24 #1910 再冻结」段带票号,与裸日期段不同,各自保留。
const appendNote = (note, tag) => {
  const segs = [];
  for (const s of (note ? note.split(";") : []))
    if (s !== "" && !segs.includes(s)) segs.push(s); // 既有段也去重:重冻重放时已入文的重复段合并成一条
  const add = `${tag} 再冻结`;
  if (!segs.includes(add)) segs.push(add);
  return segs.join(";");
};
export function syncRrsiSplitPins(text, { evolve, heldout, total, rosterTotal, exempt, tag }) {
  let t = String(text);
  t = sub1(t, /结构不变式:\d+ 演化 \+ \d+ 留出/, () => `结构不变式:${evolve} 演化 + ${heldout} 留出`, "rrsi-split 测试标题钉");
  t = sub1(t, /assert\.equal\(meta\.evolve, \d+\);/, () => `assert.equal(meta.evolve, ${evolve});`, "meta.evolve 钉");
  t = sub1(t, /assert\.equal\(meta\.heldout, \d+\);/, () => `assert.equal(meta.heldout, ${heldout});`, "meta.heldout 钉");
  t = sub1(t, /assert\.equal\(rows\.length, \d+, "考题总数 = \d+\(\d+ 源 − \d+ 免考;([^"]*)(\))"\);/,
    (m, note, close) => `assert.equal(rows.length, ${total}, "考题总数 = ${total}(${rosterTotal} 源 − ${exempt} 免考;${appendNote(note, tag)}${close}");`, "rows.length 钉");
  t = sub1(t, /assert\.equal\(evolve\.length, \d+\);/, () => `assert.equal(evolve.length, ${evolve});`, "evolve.length 钉");
  t = sub1(t, /assert\.equal\(heldout\.length, \d+\);/, () => `assert.equal(heldout.length, ${heldout});`, "heldout.length 钉");
  t = sub1(t, /assert\.equal\(new Set\(names\)\.size, \d+, "无重复"\);/, () => `assert.equal(new Set(names).size, ${total}, "无重复");`, "names 去重钉");
  t = sub1(t, /assert\.equal\(exam\.length, \d+, `真 roster 考题数漂移:\$\{exam\.length\} ≠ \d+——冻结名单须重裁\(([^`]*)(\))`\);/,
    (m, note, close) => "assert.equal(exam.length, " + total + ", `真 roster 考题数漂移:${exam.length} ≠ " + total + "——冻结名单须重裁(" + appendNote(note, tag) + close + "`);", "exam.length 钉");
  return t;
}
export function syncRrsiDomainPin(text, { total, tag }) {
  return sub1(String(text), /assert\.equal\(criticProbe\.total, \d+, "每考题一行一针\(\d+ 行;([^"]*)(\))"\);/,
    (m, note, close) => `assert.equal(criticProbe.total, ${total}, "每考题一行一针(${total} 行;${appendNote(note, tag)}${close}");`, "critic 针数钉");
}

// #440(裁定 2026-11-24:lift 自动同步纯数字):重冻之后 gen-split.mjs 的缺省席位与用法文案、rrsi.json
// _doc 首句题数由 lift 第 4b 步机械同步——原靠人手改,#437 加的对账测试在第三道门必红,lift 停自己门口。
// 同步面=纯数字三处同源(sub1 恰一命中 fail-closed,形状不对=红停下,不静默跳过);注意「免考」后的
// 逗号是 ASCII 半角「,」不是全角(rrsi.json 实测字节 2c,2026-11-28 #440),正则钉住现形。
export function syncGenSplitDefaults(text, { evolve, heldout }) {
  let t = String(text);
  t = sub1(t, /(out: null, evolve: )(\d+)(, heldout: )(\d+)(, seed: DEFAULT_SEED)/,
    (m, a, e, b, h, c) => `${a}${evolve}${b}${heldout}${c}`, "gen-split.mjs 缺省席位");
  t = sub1(t, /(--out PATH\] \[--evolve )(\d+)(\] \[--heldout )(\d+)(\])/,
    (m, a, e, b, h, c) => `${a}${evolve}${b}${heldout}${c}`, "gen-split.mjs --help 席位文案");
  t = sub1(t, /(\n\/\/\s+\[--evolve )(\d+)(\] \[--heldout )(\d+)(\])/,
    (m, a, e, b, h, c) => `${a}${evolve}${b}${heldout}${c}`, "gen-split.mjs 头注用法行席位数");
  return t;
}
export function syncRrsiDocFirstSentence(text, { total, rosterTotal, exempt, evolve, heldout }) {
  // 只换首句里「N 题 = M 源 − K 免考,E 演化 / H 留出」这一串;首句(首个「。」)之后粒度数字与
  // 「约 2 题增益才算真增益」理由句是人写的说明,一个字不动——自动改=让工具替人写说明(#440 留人工)。
  // 首句边界做实(#440 返工,评审建议改 2):先按首个「。」切出首句,只对这一段跑恰一命中替换再拼回,
  // 「只换首句」不再靠全文恰一命中间接成立;找不到「。」或首句内 0 命中/多命中都抛(文案同 sub1
  // 写法,后缀换成对题的说法,不用「frost 面改版」旧词)。与 tests/rrsi-domain.test.mjs「超参钉死」
  // 的 split("。")[0] 同口径。
  const src = String(text);
  const boundary = src.indexOf("。");
  if (boundary < 0)
    throw new Error("钉面漂移:rrsi.json _doc 首句题数 找不到句号「。」(_doc 首句形状变了,要同步本变换)");
  const head = src.slice(0, boundary);
  const tail = src.slice(boundary);
  const re = /(\d+)( 题 = )(\d+)( 源 − )(\d+)( 免考,)(\d+)( 演化 \/ )(\d+)( 留出)/g; // g 供 matchAll 计数与替换同集(sub1 同法;已验恰 1,replace 全局=单处)
  const hits = [...head.matchAll(re)];
  if (hits.length !== 1)
    throw new Error(`钉面漂移:rrsi.json _doc 首句题数 期望恰 1 处命中,实 ${hits.length}(_doc 首句形状变了,要同步本变换)`);
  return head.replace(re,
    (m, a, s1, b, s2, c, s3, d, s4, e, s5) => `${total}${s1}${rosterTotal}${s2}${exempt}${s3}${evolve}${s4}${heldout}${s5}`) + tail;
}

// 发现冒烟计数钉(test_b_family_url_filename_guard.py;mirage #359「roster 钉同步」同面)
export function bumpDiscoverySmokePin(text, { total, source, tag }) {
  return sub1(String(text), /^(.*assert len\(sources\) == )(\d+)(\s*#\s*本票时点 roster;增删源时同步\()([^)]*)(\))$/m,
    (m, a, n, c, note) => `${a}${total}${c}${note} + ${tag} 手动 lift ${source} 接入 ${n}→${total})`, "发现冒烟计数钉");
}

// 探测清单钉同步(#456):ops/pipeline-core/feeds.txt 的数据行数变了 → 两处钉数按差值同步;没变=原样返回。
// 清单行本身不由 lift 造(交接单 dossier.url 不一定是真实数据端点;多端点源要人选代表),由人进沙箱补;
// runLift 在动任何文件之前先跑登记↔清单同步检查(backend/tests/source_infra/test_feeds_manifest_sync.py)。
export const FEEDS_MANIFEST = "ops/pipeline-core/feeds.txt";
// 清单行数由 scripts/feeds_manifest.py 数(清单行格式的唯一主人);这里只起一次 python 进程。
export function countManifestRows(manifestPath, python = "python3") {
  const script = path.join(ROOT, "scripts", "feeds_manifest.py");
  try {
    const out = execFileSync(python, [script, "count", "--manifest", String(manifestPath)], { encoding: "utf8" });
    // 整数守卫:rc 0 必出 `N\n`,用全串形状判,不用 Number()——
    // `Number("")`=0、`Number("12abc")`=NaN,都会漏(#2025 评审 P3-3)
    if (!/^\d+\n?$/.test(out)) {
      throw new LiftError("feeds-manifest", `清单行数不是整数(scripts/feeds_manifest.py count,清单 ${manifestPath},解释器 ${python}):${out.trim().slice(0, 100)}`);
    }
    return Number(out.trim());
  } catch (err) {
    if (err instanceof LiftError) throw err; // 守卫抛的不再包第二层(#2025 评审 P3-3)
    throw new LiftError("feeds-manifest", `数清单行数失败(scripts/feeds_manifest.py count,清单 ${manifestPath},解释器 ${python}):${err.stderr || err.message}`);
  }
}
export function bumpEfuBaseline(text, { delta }) {
  if (delta === 0) return String(text);
  // #559 票 C:钉搬家 selftest.sh → lib-sh.test.mjs;正则钉 `const EFU_BASELINE = 123`
  // 赋值形(lib-sh 同文件测试名串里还有 `≥EFU_BASELINE=123` 字样,const 前缀区分,恰一命中)。
  return sub1(String(text), /(const\s+EFU_BASELINE\s*=\s*)(\d+)/, (m, a, n) => `${a}${Number(n) + delta}`, "lib-sh.test.mjs EFU_BASELINE 钉");
}
// #559 票 C:bumpManifestPin 随 selftest-pipeline.mjs manifestN 钉退役删除——
// 清单行数钉自此只剩 EFU_BASELINE 一处(bumpEfuBaseline 同步)。

// roster 快照行插入(test_metadata_derivation.py OLD_CATEGORIES/OLD_RELIABILITY;已在=幂等跳过)
export function insertSnapshotRow(text, dictName, line) {
  const t = String(text);
  const start = t.indexOf(`${dictName} = {`);
  if (start < 0) throw new Error(`快照块缺席:${dictName}`);
  const end = t.indexOf("\n}", start);
  if (end < 0) throw new Error(`快照块不闭合:${dictName}`);
  if (t.slice(start, end).includes(`"${line.match(/"([a-z0-9_]+)":/)[1]}"`)) return t; // 已在(轮 IMPLEMENT 可能已同步)=幂等
  return `${t.slice(0, end)}\n${line}${t.slice(end)}`;
}

// 裁剪:长字段进 CHANGELOG/PR 的可读上界
export const clip = (s, n = 160) => { const t = String(s ?? "").replace(/\s+/g, " ").trim(); return t.length > n ? `${t.slice(0, n)}…` : t; };

// CHANGELOG feed-add 条目(双语对;数据全取轮 a2-dossier.json;措辞如实=手动 lift:#375 起 fleet 驱动器
// 退役,由人跑 add-lift.mjs;条目由脚本生成,合并前可润色。措辞=用户裁定 2026-11-24 #437)
export function changelogEntries({ source, dossier, roundId, stats, prNumber }) {
  const zh = `  - **威胁源接入:${source}(${dossier.name};手动 lift,加源轮 ${roundId}${prNumber ? `,draft PR #${prNumber}` : ""})**:加源轮全相位绿后手动 lift(#375 起 fleet 驱动器退役,由人跑 add-lift.mjs)——格式:${clip(dossier.format)};鉴权:${clip(dossier.auth, 100)};节奏:${clip(dossier.cadence, 100)};字段路由草案:${clip((dossier.field_routing ?? []).join(";"), 160)};样本 ${Array.isArray(dossier.samples) ? dossier.samples.length : 0} 行(实抓,见轮工件)。轮四行数:模型调用 ${stats.model_calls} / 总 tokens ${stats.totalTokens} / 花费 ¥${stats.cost.toFixed(8)} / 墙钟 ${stats.wall_s.toFixed(1)}s。门:backend 全量 pytest + ops lib-sh + agent-v2 node --test 三绿(沙箱分支);合并人裁(加源轮产出永不自并入 master)。本条目由脚本生成,合并前人面可润色。`;
  const en = `  - **Threat-feed add: ${source} (${dossier.name}; manual lift, add-round ${roundId}${prNumber ? `, draft PR #${prNumber}` : ""})**: lifted manually after a fully green add-round (the fleet driver was retired in #375; a human runs add-lift.mjs) — format: ${clip(dossier.format)}; auth: ${clip(dossier.auth, 100)}; cadence: ${clip(dossier.cadence, 100)}; field-routing draft: ${clip((dossier.field_routing ?? []).join("; "), 160)}; ${Array.isArray(dossier.samples) ? dossier.samples.length : 0} sample rows (live-captured, see round artifacts). Round four numbers: model calls ${stats.model_calls} / total tokens ${stats.totalTokens} / cost ¥${stats.cost.toFixed(8)} / wall ${stats.wall_s.toFixed(1)}s. Gates: full backend pytest + ops lib-sh + agent-v2 node --test all green (sandbox branch); merge is a human ruling (add-round output never self-merges into master). This entry is script-generated; polish before merging is welcome.`;
  return { zh, en };
}

export function composePrBody({ source, card = null, roundId, dossier, stats, gates, rosterTotal, universe, split, seats, feeds = null }) {
  return [
    `# add/${source} — 手动 lift(加源轮 ${roundId};#375 起 fleet 驱动器退役,由人跑 add-lift.mjs)`,
    "",
    `- **轮**:\`${roundId}\`(加源轮 VERIFY→DOSSIER→IMPLEMENT→GATE→REPORT→CLOSE 全绿;沙箱 TDD 先红后绿)`,
    `- **队列卡**:\`${card ?? source}\`(docs/ops/queue.md APPROVE 行;卡 id 与 registry 名可不同,${card && card !== source ? `本例卡 ${card} → registry ${source}` : "本例同名"})`,
    `- **源**:${dossier.name} — ${dossier.url}`,
    `- **格式**:${clip(dossier.format, 200)}`,
    `- **样本**:${(dossier.samples ?? []).slice(0, 3).join(" / ")}`,
    "",
    `**轮四行数**:模型调用 ${stats.model_calls} / 总 tokens ${stats.totalTokens} / 花费 ¥${stats.cost.toFixed(8)} / 墙钟 ${stats.wall_s.toFixed(1)}s`,
    "",
    "**lift 内容**(沙箱分支一次 commit):README 源数+1(双语)、MANUAL 计数+附录源表行(双语)、",
    `CHANGELOG feed-add 条目;add-domain 基准解冻→重生成→复冻(universe ${universe.before}→${universe.after},种子不变);`,
    `rrsi 劈分同法(${split.before}→${split.after},heldout 席位 round(N×13/53)=${seats});roster 钉同步`,
    "(test_metadata_derivation 快照行 + 发现冒烟计数);roster 总数 " + `${rosterTotal.before}→${rosterTotal.after}。`,
    "基准说明纯数字同步(#440):gen-split.mjs 缺省席位/用法文案与 rrsi.json _doc 首句题数按新冻结件机械改写;_doc 首句之后的粒度/理由句与核对日期是人工项(lift 输出有提醒,合并前人核)。",
    ...(feeds ? [`探测清单 ${FEEDS_MANIFEST} 数据行 ${feeds.before}→${feeds.after}(#456;新源的代表端点行由人补进清单,lift 只同步两处钉数)。`] : []),
    "",
    `**门三连**:${gates.map((g) => `${g.name} ${g.pass ? "✅" : "❌"}`).join(" / ")}`,
    "",
    "合并人裁(加源轮产出永不自并入 master;#366 语义)。轮工件:`docs/ops/rounds/${roundId}/`(嵌套 docs 仓)。",
    "",
    `_本 PR 由人跑 add-lift.mjs 手动开出;CHANGELOG 条目由脚本生成,合并前可润色。_`,
  ].join("\n");
}

// ── 小工具 ──
function readJsonIf(p) { try { return JSON.parse(fs.readFileSync(p, "utf8")); } catch { return null; } }

// 变换先算完才写盘:fn 抛错时 writeFileSync 不达,文件字节不变——「报错并停下,不写文件」的落点
// (runLift 的 edit 闭包与第 4b 步共用;行为测试 tests/lift-refreeze-sync.test.mjs,#440 返工评审建议改 5)
export function applyEdit(file, fn) {
  fs.writeFileSync(file, fn(fs.readFileSync(file, "utf8")));
}

async function git(cwd, args, opts = {}) {
  try {
    const { stdout } = await execFileP("git", ["-C", cwd, ...args], { timeout: opts.timeoutMs ?? 120_000, maxBuffer: 32 * 1024 * 1024 });
    return String(stdout ?? "").trim();
  } catch (e) {
    throw Object.assign(new Error(`git ${args.join(" ")} 红:${String(e.stderr ?? e.message).slice(0, 300)}`), { code: "infra" });
  }
}
const tailOf = (s, n = 60) => String(s ?? "").trimEnd().split("\n").slice(-n).join("\n");

// 冻结位翻转(jsonl 首行 meta 的 frozen 布尔)。两形态都认:入仓手改形 `"frozen": true`(带空格)
// 与生成器产出形 `"frozen":false`(紧凑;gen-universe.mjs:189 生成器只产未冻结件)。写回统一带空格形
// (仓内风格)。幂等:目标值已在=无操作;首行缺键时 value=false 无操作、value=true 在尾}前插键。
export function setFrozenFlag(jsonlPath, value) {
  const text = fs.readFileSync(jsonlPath, "utf8");
  const nl = text.indexOf("\n");
  const first = nl < 0 ? text : text.slice(0, nl);
  const rest = nl < 0 ? "" : text.slice(nl);
  const hits = [...first.matchAll(/"frozen":\s*(true|false)/g)];
  if (hits.length > 1) throw new Error(`冻结位翻转失败:${jsonlPath} 首 meta frozen 键命中 ${hits.length} 处(期望恰 1)`);
  const to = value ? '"frozen": true' : '"frozen": false';
  let outFirst;
  if (hits.length === 0) {
    if (!value) return; // 无键=本就未冻结
    if (!first.trimEnd().endsWith("}")) throw new Error(`冻结位翻转失败:${jsonlPath} 首 meta 无 frozen 键且非 JSON 对象尾,无法插键`);
    outFirst = `${first.trimEnd().slice(0, -1)},"frozen": true}`; // 冻结但缺键(罕见面):插键
  } else {
    if ((hits[0][1] === "true") === value) return; // 幂等
    outFirst = first.replace(/"frozen":\s*(true|false)/, to);
  }
  fs.writeFileSync(jsonlPath, outFirst + rest);
}
const readJsonlMeta = (p) => JSON.parse(fs.readFileSync(p, "utf8").split("\n")[0]);

// 轮产 stem 真源:a3-implement.json 的 stem(add-round 门钉 summary.name===stem,
// slugify(dossier.name) 派生)。队列卡 id(如 sgb_blocklist)与 registry 名(如
// gorkemgun_sgb_blocklist,slugify("gorkemgun/sgb-blocklist"))可不同——lift 一切
// registry 面(手册附录源表行/快照行/钉注记/PR 标题)以 stem 为准,卡 id 只作追溯面。
export function roundStemOf(roundDir, io = { readJsonIf }) {
  const a3 = io.readJsonIf(path.join(roundDir, "a3-implement.json"));
  const stem = typeof a3?.stem === "string" ? a3.stem : "";
  return SOURCE_SHAPE.test(stem) ? stem : null;
}

export class LiftError extends Error {
  constructor(step, message) { super(message); this.step = step; }
}

// ── 重冻链(runLift 第 4、4b 步与第 5 步的 rrsi 两钉;#1075 步骤 5 抽出)──
// refreezeBench = 解冻→gen-universe→复冻→gen-split→复冻 + 基准说明纯数字同步(4b)+
// rrsi 两处测试钉同步。与 runLift 的分工:它自己跑 rosterDump 取 roster、自己从
// exam-rules.json 取免考面,席位数走 heldoutSeatsFor(examN)(形状律单源),heldout 参数可
// 覆盖(免考重裁场次席位是人裁;runLift 不传=形状律缺省)。加源才有的语义不在此:发现冒烟钉
// (bumpDiscoverySmokePin 要 source 名)、metadata 快照行(insertSnapshotRow 要新源
// category/reliability)、EFU 清单行数钉(清单行由人补)——仍在 runLift 第 5/5b 步。
// 函数体逐字节搬入未重构(本文件头注先例);refreeze.mjs(CLI 入口)与本函数共用。
export async function refreezeBench({ sandbox, python, log, exec = execFileP, tag = new Date().toISOString().slice(0, 10), heldout = null }) {
  const rosterDump = async (backendDir) => (await exec(python, ["-m", "ipdb._registry", "--roster"], { cwd: backendDir, timeout: 120_000, maxBuffer: 16 * 1024 * 1024 })).stdout;
  const newRows = parseRoster(await rosterDump(path.join(sandbox, "backend")));
  const rosterTotalAfter = newRows.length;
  // 4. 基准重冻(同 runLift 原第 4 步逐字节搬入;11-18 判例正路:解冻→重生成→复冻,种子不变)
  const uniPath = path.join(sandbox, "ops", "agent-v2", "bench", "add-domain", "data", "universe.jsonl");
  const uniBefore = readJsonlMeta(uniPath);
  setFrozenFlag(uniPath, false);
  await exec("node", ["bench/add-domain/gen-universe.mjs", "--python", python], { cwd: path.join(sandbox, "ops", "agent-v2"), timeout: 180_000, maxBuffer: 8 * 1024 * 1024 });
  setFrozenFlag(uniPath, true);
  const uniAfter = readJsonlMeta(uniPath);
  if (uniAfter.rosterTotal !== rosterTotalAfter) throw new LiftError("refreeze", `universe meta rosterTotal ${uniAfter.rosterTotal} ≠ 沙箱 roster ${rosterTotalAfter}`);
  const splitPath = path.join(sandbox, "ops", "agent-v2", "bench", "rrsi-domain", "data", "split.jsonl");
  const dumpFile = path.join(sandbox, "ops", "agent-v2", "bench", "rrsi-domain", "data", ".fleet-roster-dump.txt");
  fs.writeFileSync(dumpFile, await rosterDump(path.join(sandbox, "backend")));
  const exempt = JSON.parse(fs.readFileSync(path.join(sandbox, "ops", "agent-v2", "bench", "exam-rules.json"), "utf8"))
    .exempt.map((e) => e.name);
  const examN = newRows.length - exempt.length;
  const seats = heldout ?? heldoutSeatsFor(examN);
  const splitBefore = readJsonlMeta(splitPath);
  setFrozenFlag(splitPath, false);
  await exec("node", ["bench/rrsi-domain/gen-split.mjs", "--roster-file", dumpFile, "--evolve", String(examN - seats), "--heldout", String(seats)],
    { cwd: path.join(sandbox, "ops", "agent-v2"), timeout: 120_000, maxBuffer: 8 * 1024 * 1024 });
  setFrozenFlag(splitPath, true);
  fs.rmSync(dumpFile, { force: true });
  const splitAfter = readJsonlMeta(splitPath);
  // 4b. 基准说明纯数字同步(#440,裁定 2026-11-24「lift 自动同步纯数字」):重冻改了题数/席位数之后,
  //     gen-split.mjs 的缺省席位与用法文案、rrsi.json 的 _doc 首句题数不再靠人手改。同步面形状不对=
  //     恰一命中报「钉面漂移」,不静默跳过;_doc 首句之后的粒度数字与理由句是人写的说明,仍留人工
  //     (下方 log 有提醒)。两处先都变换、再落盘(评审建议改 6):形状错时两个文件都不动,收窄半同步面;
  //     形状错包 LiftError("refreeze-sync")(评审记一笔 1),一眼看出是哪一步。
  const genRel = "ops/agent-v2/bench/rrsi-domain/gen-split.mjs";
  const docRel = "ops/agent-v2/bench/rrsi-domain/rrsi.json";
  let genSynced;
  let docSynced;
  try {
    genSynced = syncGenSplitDefaults(fs.readFileSync(path.join(sandbox, genRel), "utf8"), { evolve: splitAfter.evolve, heldout: splitAfter.heldout });
    docSynced = syncRrsiDocFirstSentence(fs.readFileSync(path.join(sandbox, docRel), "utf8"), { total: splitAfter.total, rosterTotal: splitAfter.rosterTotal, exempt: splitAfter.exemptTotal, evolve: splitAfter.evolve, heldout: splitAfter.heldout });
  } catch (e) {
    throw new LiftError("refreeze-sync", `基准说明纯数字同步形状错(两个文件都未写;进沙箱核对钉面后手工改好再提交):${e.message}`);
  }
  applyEdit(path.join(sandbox, genRel), () => genSynced);
  applyEdit(path.join(sandbox, docRel), () => docSynced);
  log(`[lift] gen-split 缺省席位同步: ${genRel}`);
  log(`[lift] rrsi.json 说明首句题数同步: ${docRel}`);
  log("[lift] 人工项:rrsi.json _doc 首句之后粒度和理由句请人工核对,首句里的核对日期也要核过再改(#440)");
  // 5(节选). rrsi 两处测试钉同步(发现冒烟钉与 metadata 快照行是加源才有的语义,在 runLift)
  const edit = (rel, fn, what) => {
    applyEdit(path.join(sandbox, rel), fn); // 落盘次序单源:fn 先算完才写,抛错=不写(applyEdit)
    log(`[lift] ${what}: ${rel}`);
  };
  edit("ops/agent-v2/tests/rrsi-split.test.mjs", (t) => syncRrsiSplitPins(t, { evolve: splitAfter.evolve, heldout: splitAfter.heldout, total: splitAfter.total, rosterTotal: splitAfter.rosterTotal, exempt: splitAfter.exemptTotal, tag }), "rrsi-split 钉同步");
  edit("ops/agent-v2/tests/rrsi-domain.test.mjs", (t) => syncRrsiDomainPin(t, { total: splitAfter.total, tag }), "rrsi-domain 针数钉");
  return { rosterTotalAfter, uniBefore, uniAfter, splitBefore, splitAfter, seats, examN };
}

// 「人要确认的钉数」(#1075 步骤 5):不写死行号(漂),现算。每条 文件:行号 钉的什么 现值。
// 发现冒烟钉与 metadata 快照行属加源语义、重冻入口本次未改,CLI 打印时列「本次未改,如有增删源请核对」。
export function collectPinLocations(sandbox) {
  const readLines = (rel) => fs.readFileSync(path.join(sandbox, rel), "utf8").split("\n");
  const findFirst = (rel, re, what, map) => {
    const lines = readLines(rel);
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(re);
      if (m) return { file: rel, line: i + 1, what, value: map ? map(m, lines) : Number(m[1]) };
    }
    throw new Error(`钉面漂移:${what} 在 ${rel} 找不到(钉面改版须同步 refreeze.mjs 打印面)`);
  };
  return [
    findFirst("ops/agent-v2/tests/rrsi-split.test.mjs", /assert\.equal\(rows\.length, (\d+),/, "rows.length 钉"),
    findFirst("ops/agent-v2/tests/rrsi-split.test.mjs", /assert\.equal\(meta\.heldout, (\d+)\)/, "meta.heldout 钉"),
    findFirst("ops/agent-v2/tests/rrsi-domain.test.mjs", /assert\.equal\(criticProbe\.total, (\d+)/, "critic 针数钉"),
    findFirst("ops/agent-v2/tests/lib-sh.test.mjs", /const\s+EFU_BASELINE\s*=\s*(\d+)/, "EFU_BASELINE 钉"),
    findFirst("backend/tests/sources/test_b_family_url_filename_guard.py", /assert len\(sources\) == (\d+)/, "发现冒烟计数钉"),
    findFirst("backend/tests/core/test_metadata_derivation.py", /^OLD_CATEGORIES = \{$/, "OLD_CATEGORIES 快照行数",
      (m, lines) => {
        let n = 0, inside = false;
        for (const l of lines) {
          if (l.startsWith("OLD_CATEGORIES = {")) { inside = true; continue; }
          if (inside && l.startsWith("}")) break;
          if (inside && l.trim()) n += 1;
        }
        return n;
      }),
    { file: "ops/agent-v2/bench/add-domain/data/universe.jsonl", line: 1, what: "universe.jsonl meta", value: readJsonlMeta(path.join(sandbox, "ops/agent-v2/bench/add-domain/data/universe.jsonl")) },
    { file: "ops/agent-v2/bench/rrsi-domain/data/split.jsonl", line: 1, what: "split.jsonl meta", value: readJsonlMeta(path.join(sandbox, "ops/agent-v2/bench/rrsi-domain/data/split.jsonl")) },
  ];
}

// ── lift 主链(沙箱分支上;每步 throw LiftError → 失败路径)──
export async function runLift({ sandbox, roundDir, fleetRoot, devRoot, python, source, roundId, log, exec = execFileP, now = new Date() }) {
  const tag = `${now.toISOString().slice(0, 10)}`;
  // 1. 交接单(数据真源)
  const dossier = readJsonIf(path.join(roundDir, "a2-dossier.json"))?.dossier;
  if (!dossier?.name || !dossier?.url) throw new LiftError("dossier", "a2-dossier.json 缺席或形状坏(dossier.name/url 缺)");
  const stats9 = readJsonIf(path.join(roundDir, "09-budget.json"))?.readings;
  const stem = roundStemOf(roundDir);
  if (!stem) throw new LiftError("dossier", "a3-implement.json 缺 stem 或形状坏(registry 名真源;卡 id≠registry 名时不可用卡 id 代替)");
  // 2. roster diff:沙箱相对基线(fleet 检出=origin/master 内容)恰增一源(=轮 stem)
  const rosterDump = async (backendDir) => (await exec(python, ["-m", "ipdb._registry", "--roster"], { cwd: backendDir, timeout: 120_000, maxBuffer: 16 * 1024 * 1024 })).stdout;
  const baseRows = parseRoster(await rosterDump(path.join(fleetRoot, "backend")));
  const newRows = parseRoster(await rosterDump(path.join(sandbox, "backend")));
  const baseNames = new Set(baseRows.map((r) => r.name));
  const added = newRows.filter((r) => !baseNames.has(r.name));
  if (added.length !== 1 || added[0].name !== stem)
    throw new LiftError("roster-diff", `沙箱 roster 增员异常:期望恰轮 stem [${stem}](卡 ${source}),实 [${added.map((r) => r.name).join(",")}]`);
  const rosterTotal = { before: baseRows.length, after: newRows.length };
  // 新源 category/reliability(快照行与手册附录源表节的数据源)
  const meta = JSON.parse((await exec(python, ["-c",
    "import json,ipdb._registry as r,ipdb._merge as m;print(json.dumps({'category':r.SOURCE_CATEGORIES.get('%s'),'reliability':m.SOURCE_RELIABILITY.get('%s')}))".replace(/%s/g, stem)],
    { cwd: path.join(sandbox, "backend"), timeout: 60_000, maxBuffer: 1024 * 1024 })).stdout);
  if (meta.category == null || meta.reliability == null)
    throw new LiftError("roster-diff", `新源 ${stem} 缺 category/reliability 声明(SOURCE_CATEGORIES/SOURCE_RELIABILITY)`);
  // 2b. 探测清单预检(#456):新源必须已在 ops/pipeline-core/feeds.txt 或测试文件的豁免表里。放在动任何文件
  //     之前——红时沙箱原样未动,补好清单行重跑本脚本即可(第 3 步起不可重跑:CHANGELOG 条目会再插一次)。
  //     不造清单行:交接单 dossier.url 不一定是真实数据端点(确认页/列表页),多端点源要人选代表。
  try {
    await exec(python, ["-m", "pytest", "tests/source_infra/test_feeds_manifest_sync.py", "-q", "-p", "no:cacheprovider"],
      { cwd: path.join(sandbox, "backend"), timeout: 5 * 60_000, maxBuffer: 16 * 1024 * 1024 });
  } catch (e) {
    throw new LiftError("feeds-manifest", `新源 ${stem} 不在探测清单 ${FEEDS_MANIFEST},也不在豁免表。补法:读该源 download() 取匿名可取的`
      + `真实数据端点,在清单加一行「<URL> # ${stem}」(匿名探不到就在 backend/tests/source_infra/test_feeds_manifest_sync.py 的豁免表登记并写原因),`
      + `然后重跑 add-lift。检查尾 30 行:\n${tailOf(`${e.stdout ?? ""}\n${e.stderr ?? ""}`, 30)}`);
  }
  // 3. 文档计数与源表(#1075 步骤 6:计数同步单源化——原四个 bump* +1 函数退役,改调
  //    scripts/check_source_counts.py --fix(读数口径单源,顺带把替代文字/GLOSSARY/social-preview/
  //    wazuh/fail2ban 这些以前靠人手的十来处一起改)。顺序=先插手册附录源表行再跑 --fix:
  //    计数脚本核「源表名单与登记表一致」,缺行时 --fix 直接红;--fix 幂等(改到派生值,非 +1;
  //    #1075 修批 P1-2:源表行查重、示意图先重出——红了以后按提示重跑不再卡死)。
  const edit = (rel, fn, what) => {
    applyEdit(path.join(sandbox, rel), fn); // 落盘次序单源:fn 先算完才写,抛错=不写(applyEdit)
    log(`[lift] ${what}: ${rel}`);
  };
  const contributes = clip(dossier.format, 90); // 只写格式,与其他行一致(#437:原来源尾注带退役词「fleet-lifted」,手动 lift 没有可写的来源标签)
  const provider = dossier.name;
  const row = `| ${stem} | [${provider}](${dossier.url}) | ${contributes} | |`;
  edit("doc/MANUAL.md", (t) => insertSourceRow(t, MANUAL_SOURCE_SECTION_OF[added[0].category] ?? "Threat Reputation", row), "MANUAL 附录源表行");
  edit("doc/MANUAL.zh-CN.md", (t) => insertSourceRow(t, MANUAL_SOURCE_ZH_SECTION_OF[added[0].category] ?? "威胁信誉", row), "MANUAL.zh 附录源表行");
  // 示意图先重出(#1075 修批 P1-2/SVG 是生成物,--fix 只核不改):render 自己调
  // check_source_counts.py --json 取派生数,SPEC 占位符写回——先出图,--fix 的图腿才对得上。
  await exec(process.execPath, [path.join(sandbox, "scripts", "render_readme_diagrams.mjs")],
    { cwd: sandbox, timeout: 2 * 60_000, maxBuffer: 16 * 1024 * 1024 });
  log(`[lift] 示意图重出(scripts/render_readme_diagrams.mjs,吃 --json 派生数)`);
  try {
    await exec(python, [path.join(sandbox, "scripts", "check_source_counts.py"), "--fix"],
      { cwd: sandbox, timeout: 5 * 60_000, maxBuffer: 32 * 1024 * 1024 });
    log(`[lift] 文档计数同步(scripts/check_source_counts.py --fix): 登记槽位单源`);
  } catch (e) {
    throw new LiftError("source-counts", `文档计数同步红(尾 40 行;残留=登记槽位外的行文/图字计数,人改后重跑本脚本——`
      + `源表行与示意图已幂等/自动重出,只有 CHANGELOG 条目会再插一次,见 2b 注):\n${tailOf(`${e.stdout ?? ""}\n${e.stderr ?? ""}`, 40)}`);
  }
  const entries = changelogEntries({ source: stem, dossier, roundId, stats: { model_calls: stats9?.model_calls ?? 0, totalTokens: envelopeUsage(roundDir).totalTokens, cost: envelopeUsage(roundDir).cost, wall_s: stats9?.wall_s ?? 0 } });
  // 重跑不查重(#1075 修批2 评审第 4 条,本票不修):CHANGELOG 条目每次都会再插一份,
  // 重跑前先删上次插的那条(源表行/示意图已幂等,只有这里要人手)。
  edit("doc/CHANGELOG.md", (t) => {
    const i = t.indexOf("### 新增 Added");
    if (i < 0) throw new LiftError("docs", "CHANGELOG 缺 ### 新增 Added 节");
    const j = t.indexOf("\n", i) + 1;
    return `${t.slice(0, j)}\n${entries.zh}\n${entries.en}\n${t.slice(j)}`;
  }, "CHANGELOG feed-add 条目");
  // 4/4b/5(rrsi 两钉). 基准重冻 + 基准说明纯数字同步 + rrsi 测试钉同步——#1075 步骤 5:
  //    抽成 refreezeBench(与重冻入口 refreeze.mjs 共用,函数体逐字节搬入未重构);
  //    加源才有的发现冒烟钉/metadata 快照行仍在下面,EFU 清单钉在 5b。
  const refreeze = await refreezeBench({ sandbox, python, log, exec, tag });
  const { uniBefore, uniAfter, splitBefore, splitAfter, seats } = refreeze;
  edit("backend/tests/sources/test_b_family_url_filename_guard.py", (t) => bumpDiscoverySmokePin(t, { total: rosterTotal.after, source: stem, tag }), "发现冒烟计数钉");
  edit("backend/tests/core/test_metadata_derivation.py", (t) => insertSnapshotRow(insertSnapshotRow(t, "OLD_CATEGORIES",
    `    "${stem}": "${meta.category}",   # ${tag} 手动 lift`) , "OLD_RELIABILITY",
    `    "${stem}": ${meta.reliability},   # ${tag} 手动 lift`), "metadata 快照行");
  // 5b. 探测清单行数钉(#456):清单数据行数相对基线变了(第 2b 步已保证人在沙箱补过行)→ 钉数按差值同步(#559 票 C 起:唯一钉=lib-sh.test.mjs EFU_BASELINE)
  const feeds = {
    before: countManifestRows(path.join(fleetRoot, FEEDS_MANIFEST), python),
    after: countManifestRows(path.join(sandbox, FEEDS_MANIFEST), python),
  };
  edit("ops/agent-v2/tests/lib-sh.test.mjs", (t) => bumpEfuBaseline(t, { delta: feeds.after - feeds.before }), `lib-sh 清单行数钉 ${feeds.before}→${feeds.after}`); // #559 票 C:两处钉收一处
  // 6. lift commit。提交人=执行者自己的 git 身份(#437:原先用 -c 项写死驱动器身份的 user.email / user.name,
  // 手动 lift 由人跑,没有驱动器身份可冒——执行者 git 未配身份时 git 在此报错=如实,不代填)
  await git(sandbox, ["add", "-A"]);
  await git(sandbox, ["-c", "commit.gpgsign=false",
    "commit", "-m", `lift(#366): 文档三件+基准重冻+roster 钉同步(${stem};卡 ${source};加源轮 ${roundId})`]);
  // 7. 门三连
  // 重冻之后的红点面(#437 加的两条对账测试)#440 起分两半:第 4 步重新生成 split.jsonl 后题数变了,
  //  a) gen-split.mjs 缺省席位/用法文案与 rrsi.json _doc 首句题数已由第 4b 步机械同步,不再人改;
  //  b) 剩的人工项以第 4b 步的提醒日志为准、合并前人核:rrsi.json _doc 首句之后的粒度数字、
  //     「约 2 题增益才算真增益」理由句,和首句里的核对日期。门的粒度断言(tests/rrsi-domain.test.mjs
  //     「超参钉死」)只是辅助信号,不可靠:粒度数字四舍五入后恰好不变时门不会红——例:63→64 题,
  //     全幅 1/63 与 1/64 取三位都是 0.016、演化席位 48 不变,_doc 里带旧数的句子会随 PR 出门。
  const gates = [
    { name: "backend 全量 pytest", cmd: [python, "-m", "pytest", "-q", "--durations=15"], cwd: path.join(sandbox, "backend"), timeoutMs: 30 * 60_000 },
    // #559 票 C:selftest.sh 伞退役,lib.sh 唯一机检面=lib-sh.test.mjs(只用 node 内置,沙箱无 node_modules 也跑得动)
    { name: "ops lib-sh", cmd: ["node", "--test", path.join(sandbox, "ops", "agent-v2", "tests", "lib-sh.test.mjs")], cwd: sandbox, timeoutMs: 15 * 60_000 },
    { name: "agent-v2 node --test", cmd: ["npm", "test"], cwd: path.join(sandbox, "ops"), timeoutMs: 15 * 60_000 }, // #412 单包:npm test 自 ops/ 包根跑(agent-v2/tests/ 相对包根)
  ];
  const gateResults = [];
  // 判例 2026-11-21(过夜五败根因):timer 单元为 lark 告警配了 IP_RADAR_ALERT_URLS,
  // 门进程继承后 finding/出口类用例会红(它们钉「未配置=降级跳过」行为面)——门环境必须确定性,剥离该变量。
  const gateEnv = { ...process.env };
  delete gateEnv.IP_RADAR_ALERT_URLS;
  for (const g of gates) {
    log(`[lift] 门:${g.name} …`);
    try {
      const r = await exec(g.cmd[0], g.cmd.slice(1), { cwd: g.cwd, timeout: g.timeoutMs, maxBuffer: 64 * 1024 * 1024, env: gateEnv });
      gateResults.push({ name: g.name, pass: true, tail: tailOf(r.stdout) });
    } catch (e) {
      gateResults.push({ name: g.name, pass: false, tail: tailOf(`${e.stdout ?? ""}\n${e.stderr ?? ""}\n${e.message}`) });
      throw new LiftError(`gate:${g.name}`, `${g.name} 红(尾 60 行已留档):\n${gateResults.at(-1).tail}`);
    }
    log(`[lift] 门:${g.name} 绿`);
  }
  // 8. push + draft PR(合并人裁)
  const branch = await git(sandbox, ["rev-parse", "--abbrev-ref", "HEAD"]);
  await git(sandbox, ["push", "-u", "origin", branch], { timeoutMs: 300_000 });
  const stats = { model_calls: stats9?.model_calls ?? 0, ...envelopeUsage(roundDir), wall_s: stats9?.wall_s ?? 0 };
  const body = composePrBody({ source: stem, card: source, roundId, dossier, stats, gates: gateResults.map((g) => ({ name: g.name, pass: g.pass })), rosterTotal, universe: { before: uniBefore.total, after: uniAfter.total }, split: { before: splitBefore.total, after: splitAfter.total }, seats, feeds });
  const bodyFile = path.join(devRoot, `${roundId}-pr-body.md`);
  fs.mkdirSync(path.dirname(bodyFile), { recursive: true });
  fs.writeFileSync(bodyFile, body);
  const prUrl = await exec("gh", ["pr", "create", "--draft", "--repo", "steponeerror/ip-radar", "--base", "master", "--head", branch,
    "--title", `add/${stem}`, "--body-file", bodyFile], { timeout: 120_000, maxBuffer: 1024 * 1024 });
  const prNumber = (prUrl.stdout.trim().match(/\/pull\/(\d+)/) ?? [])[1] ?? null;
  return { pr: prUrl.stdout.trim(), prNumber, branch, rosterTotal, feeds, universe: { before: uniBefore.total, after: uniAfter.total }, split: { before: splitBefore.total, after: splitAfter.total }, gates: gateResults, stats, dossier };
}

function envelopeUsage(roundDir) {
  const b = readJsonIf(path.join(roundDir, "09-budget.json"))?.readings?.usage;
  return { totalTokens: b?.totalTokens ?? 0, cost: b?.cost ?? 0 };
}

// ── CLI(手动入口;#375 半自动时代:沙箱与轮目录由人给定,无队列轮询/状态机)──
function usage() {
  process.stderr.write(`用法:node add-lift.mjs --sandbox <dir> --source <slug> (--round-id <id> | --round-dir <dir>) [--docs-root DIR] [--dev-root DIR]\n`);
}
function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === "--sandbox") out.sandbox = next();
    else if (a === "--source") out.source = next();
    else if (a === "--round-id") out.roundId = next();
    else if (a === "--round-dir") out.roundDir = next();
    else if (a === "--docs-root") out.docsRoot = next();
    else if (a === "--dev-root") out.devRoot = next();
    else if (a === "--help" || a === "-h") out.help = true;
    else { process.stderr.write(`未知参数:${a}\n`); out.bad = true; }
  }
  return out;
}

export async function main(argv = process.argv.slice(2), io = {}) {
  const args = parseArgs(argv);
  if (args.help || args.bad) { usage(); return 2; }
  if (!args.sandbox || !args.source || !(args.roundDir ?? args.roundId)) { usage(); process.stderr.write("--sandbox/--source 与 --round-id(或 --round-dir)必填\n"); return 2; }
  if (!SOURCE_SHAPE.test(args.source)) { usage(); process.stderr.write(`--source 形状坏(run-add 同形 [a-z0-9_]{1,32}):${args.source}\n`); return 2; }
  if (args.roundId && !ROUND_ID_RE.test(args.roundId)) { usage(); process.stderr.write(`--round-id 形状坏(run-add 轮 id 形状律 YYYY-MM-DD-HHMM-add):${args.roundId}\n`); return 2; }
  const log = io.log ?? ((l) => process.stderr.write(`${l}\n`));
  const env = io.env ?? process.env;
  const exec = io.exec ?? execFileP;
  const anchor = mainCheckoutRoot(ROOT) ?? ROOT; // 主检出锚(docs 嵌套仓/dev 物化地;主检出自身退化形,原 run-fleet 同律)
  const docsRoot = path.resolve(args.docsRoot ?? env.DOCS_ROOT ?? path.join(anchor, "docs"));
  const roundDir = args.roundDir ? path.resolve(args.roundDir) : path.resolve(docsRoot, "ops", "rounds", args.roundId);
  const devRoot = path.resolve(args.devRoot ?? env.FLEET_DEV_ROOT ?? path.join(anchor, "dev", "fleet"));
  const roundId = args.roundId ?? path.basename(roundDir);
  const sandboxRoot = path.resolve(args.sandbox);
  try {
    const lift = await runLift({ sandbox: sandboxRoot, roundDir, fleetRoot: ROOT, devRoot, python: resolveAddPython(env), source: args.source, roundId, log, exec });
    process.stdout.write(`${JSON.stringify({ ok: true, cmd: "add-lift", source: args.source, round_id: roundId, sandbox: sandboxRoot, branch: lift.branch, pr: lift.pr, pr_number: lift.prNumber, roster_total: lift.rosterTotal, universe: lift.universe, split: lift.split, gates: lift.gates.map((g) => ({ name: g.name, pass: g.pass })), usage: { model_calls: lift.stats.model_calls, totalTokens: lift.stats.totalTokens, cost: lift.stats.cost, wall_s: lift.stats.wall_s } })}\n`);
    return 0;
  } catch (e) {
    const code = e instanceof LiftError ? `lift:${e.step}` : "lift:infra"; // 原 run-fleet 失败面同映射(LiftError→lift:步名,其余→lift:infra)
    process.stdout.write(`${JSON.stringify({ ok: false, cmd: "add-lift", source: args.source, round_id: roundId, error: { code, message: String(e.message).slice(0, 300) } })}\n`);
    return 1;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = await main(); }
  catch (e) {
    process.stderr.write(`${e.stack ?? e}\n`);
    process.stdout.write(`${JSON.stringify({ ok: false, cmd: "add-lift", error: { code: "infra", message: String(e.message).slice(0, 300) } })}\n`);
    process.exitCode = 3;
  }
}
