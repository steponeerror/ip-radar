// #563 第 4 件:四道硬门机械化——单测 + SKILL 判据对拍。
// 对拍纪律(#563 任务书):夹具里铸 SKILL.md Hard gates 表四行判据的**原文片段**,
// 先断言片段真在 SKILL.md 里出现(锚没漂),再断言门文案引用了同锚——判据改了,
// 这里先红,门实现跟着改;两边谁也不许静默漂移。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { discoverGates, publisherOf, upstreamRootOf, ghFamilyOf, loadRosterRows } from "../tools/enqueue-issues.mjs";
import { ENQUEUE_EXCLUSIVITY_GATE } from "../../pipeline-core/pipeline/steps.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SKILL = fs.readFileSync(path.resolve(HERE, "../../../.pi/skills/discover-intel-sources/SKILL.md"), "utf8");

// 名册夹具(parseRoster 行形:name|category|download_host|fields;含 github 族与裸主机两种)
const ROSTER = [
  { name: "dataplane", category: "threat", host: "dataplane.org", fields: ["asp"] }, // 专属主机判例(SKILL:注册于 v1.0.0 仍被当发现研究过)
  { name: "dnscrypt_public", category: "benign", host: "raw.githubusercontent.com", fields: ["ip"] }, // 共享主机:裸 host 判必假杀(SKILL 判据原文点名)
  { name: "blocklist_de", category: "threat", host: "www.blocklist.de", fields: ["ip"] },
];

test("#563 门①排他率:估值≥门槛 PASS / <门槛 FLAG / 缺估值未量;文案锚=SKILL 实测判据", () => {
  const g = discoverGates({ url: "https://example.org/feed" }, { exclusivity_estimate: 0.42 }, null);
  assert.equal(g.exclusivity.verdict, "pass");
  assert.match(g.exclusivity.detail, new RegExp(String(ENQUEUE_EXCLUSIVITY_GATE)));
  assert.match(g.exclusivity.detail, /ipdb\._eval --exclusive/, "实测出口锚(SKILL:无实测数字不得 REJECT)");
  const g2 = discoverGates({}, { exclusivity_estimate: 0.1 }, null);
  assert.equal(g2.exclusivity.verdict, "flag");
  assert.match(g2.exclusivity.detail, /最多 FLAG/);
  const g3 = discoverGates({}, {}, null);
  assert.equal(g3.exclusivity.verdict, "unmeasured", "缺估值如实未量(测量面无改估权,勿虚构)");
});

test("#563 门②停更:发现轮不下载恒未量,判据锚=SKILL 30 天判据(数据内时间戳/跨日两次取数)", () => {
  const g = discoverGates({ url: "https://example.org/feed" }, { exclusivity_estimate: 0.5 }, ROSTER);
  assert.equal(g.stale.verdict, "unmeasured");
  assert.match(g.stale.detail, /30 天/, "SKILL「older than 30 days」判据锚");
  assert.match(g.stale.detail, /加源轮实测/, "实测归加源轮");
});

test("#563 门③同发布者:专属主机同发布者 FLAG(SKILL 判据原文);github 族 owner 级不可达如实未量;裸共享主机不假杀;名册缺=未量", () => {
  // 专属主机相等 → 同发布者(dataplane 判例:发布者已注册≠可再当新源发现;www. 归一)
  const g3 = discoverGates({ url: "https://www.dataplane.org/feed.txt" }, { exclusivity_estimate: 0.5 }, ROSTER);
  assert.equal(g3.publisher.verdict, "flag");
  assert.match(g3.publisher.detail, /Publisher already integrated/, "SKILL 判据锚");
  assert.match(g3.publisher.detail, /SIGNALS/, "同发布者未消费信号=扩既有源,不是新源(SKILL 原文)");
  // github 族候选 vs 名册 github 族行:owner 级比对不可达 → 未量(宁少算,不装 PASS)
  const g = discoverGates({ url: "https://github.com/steponeerror/ip-radar-lists/main/feed.txt" }, { exclusivity_estimate: 0.5 },
    [{ name: "x", host: "raw.githubusercontent.com", fields: ["ip"] }]);
  assert.equal(g.publisher.verdict, "unmeasured", "名册 dump 无 owner 列,owner 级判定发现轮不可达");
  // 裸共享主机不假杀:候选 owner 与名册 github 族行(无路径不可比)不判同发布者;
  // #563 修批评审 P1-2:这种「结构性不可比」如实 unmeasured,不装 PASS(门④同律)
  const g2 = discoverGates({ url: "https://raw.githubusercontent.com/other-pub/other/repo/list.txt" }, { exclusivity_estimate: 0.5 }, ROSTER);
  assert.equal(g2.publisher.verdict, "unmeasured", "SKILL:raw.githubusercontent.com 12 行共享,裸 host 匹配会假杀 dns_public;不可比≠无重合");
  // #563 修批评审 #10:download_host='-' 行连 host 都没有,不进家族 ghUnc 计数(只影响 detail 数字)
  const gDash = discoverGates({ url: "https://example.org/feed" }, { exclusivity_estimate: 0.5 }, [{ name: "nourl", category: "threat", host: "-", fields: ["ip"] }]);
  assert.equal(gDash.publisher.verdict, "pass");
  assert.ok(!/github 族/.test(gDash.publisher.detail), "'-' 行不计入「github 族 N 行无路径」计数");
  // 无名册/无 URL → 未量(无证据即无话,不装 PASS)
  assert.equal(discoverGates({ url: "https://a.example/x" }, {}, null).publisher.verdict, "unmeasured");
  assert.equal(discoverGates({}, {}, ROSTER).publisher.verdict, "unmeasured");
});

test("#563 门④回声:同上游根 FLAG(最多 FLAG,实测兜底);无重合 PASS;根不可派生未量", () => {
  // dataplane 判例:www. 归一后上游根同 → FLAG,文案锚=SKILL「无实测最多 FLAG」
  const g = discoverGates({ url: "https://www.dataplane.org/vortex/ips.txt" }, { exclusivity_estimate: 0.5 }, ROSTER);
  assert.equal(g.echo.verdict, "flag");
  assert.match(g.echo.detail, /最多 FLAG/);
  assert.match(g.echo.detail, /ipdb\._eval --exclusive/, "实测兜底出口(SKILL:REJECT 需实测排他率)");
  // github 族候选 vs 名册 github 裸 host:根不可比 → #563 修批评审 P1-2:unmeasured
  // (旧实现 hits 恒空 → 假 PASS;无证据即无话)
  const g2 = discoverGates({ url: "https://github.com/a/b" }, { exclusivity_estimate: 0.5 }, ROSTER);
  assert.equal(g2.echo.verdict, "unmeasured", "名册行无路径,owner/repo 级比对不可达——不装 PASS");
  // 无 URL / 无名册 → 未量
  assert.equal(discoverGates({}, {}, ROSTER).echo.verdict, "unmeasured");
  assert.equal(discoverGates({ url: "https://a.example/x" }, {}, null).echo.verdict, "unmeasured");
});

// #563 修批评审 P1-3:jsdelivr /gh 镜像=github 族同一发布内容(名册现成反例 proxyscrape:
// _sources/proxyscrape.py url 在 cdn.jsdelivr.net/gh/…,无 download_host 覆写)——旧实现
// 名册裸 host 当发布者,异主 jsdelivr 候选被门③④双双假 FLAG
test("#563 修批 P1-3 jsdelivr:名册裸 cdn.jsdelivr.net + 异主 jsdelivr/gh 候选 → 门③④均非 flag(如实未量)", () => {
  const roster = [
    { name: "proxyscrape", category: "threat", host: "cdn.jsdelivr.net", fields: ["ip"] }, // 名册裸 jsdelivr 行(无 owner 路径)
    { name: "dataplane", category: "threat", host: "dataplane.org", fields: ["asp"] },
  ];
  const cand = "https://cdn.jsdelivr.net/gh/other-pub/other-list@main/list.txt"; // 异主(other-pub ≠ proxyscrape)
  const g = discoverGates({ url: cand }, { exclusivity_estimate: 0.5 }, roster);
  assert.notEqual(g.publisher.verdict, "flag", "门③不按裸 host 假 FLAG(旧实现发布者=cdn.jsdelivr.net 会撞名册 proxyscrape 行)");
  assert.equal(g.publisher.verdict, "unmeasured", "名册家族行无 owner 路径 → 如实未量");
  assert.notEqual(g.echo.verdict, "flag", "门④同不假 FLAG");
  assert.equal(g.echo.verdict, "unmeasured");
  // 同主 jsdelivr 候选(owner 相同)才 FLAG(名册行 URL 形带路径的比对面;@版本段不参与 owner)
  const gSame = discoverGates({ url: "https://cdn.jsdelivr.net/gh/proxyscrape/free-proxy-list@main/l.txt" }, { exclusivity_estimate: 0.5 },
    [{ name: "proxyscrape", category: "threat", host: "https://cdn.jsdelivr.net/gh/proxyscrape/free-proxy-list@main/l.txt", fields: ["ip"] }]);
  assert.equal(gSame.publisher.verdict, "flag", "owner 相同 = 同发布者");
  assert.equal(gSame.echo.verdict, "flag", "owner/repo 同根 = 同上游根");
});

test("#563 修批评审 #11/#12 github.io Pages:owner 在子域(取 segs[0] 会取到文件名);jsdelivr owner/root 派生", () => {
  assert.equal(publisherOf("https://foo.github.io/list.txt"), "foo", "github.io owner=子域首段");
  assert.equal(upstreamRootOf("https://foo.github.io/list.txt"), "foo.github.io");
  assert.equal(publisherOf("https://cdn.jsdelivr.net/gh/Org/repo@main/x.txt"), "org");
  assert.equal(upstreamRootOf("https://cdn.jsdelivr.net/gh/Org/repo@main/x.txt"), "cdn.jsdelivr.net/gh/org/repo");
  assert.equal(publisherOf("cdn.jsdelivr.net"), null, "名册裸 jsdelivr 行:无 owner 路径 → 不可比(同家族裸行,进 ghUnc)");
  assert.equal(upstreamRootOf("cdn.jsdelivr.net"), null);
  assert.equal(ghFamilyOf("https://github.com/Org/repo").root, "github.com/org/repo", "家族主域派生不变(既有钉)");
});

test("#563 对拍:四行判据原文在 SKILL.md(锚未漂)+ 门文案引同锚;估值面只是代理,非 SKILL REJECT 通路", () => {
  // 夹具铸 SKILL Hard gates 表原文片段(抄自 .pi/skills/discover-intel-sources/SKILL.md「Hard gates」表)
  const anchors = {
    publisher: "Publisher already integrated",
    echo: "requires a measured exclusive rate",
    echoFlag: "No measured number → at most FLAG",
    stale: "older than 30 days",
    eval: "python -m ipdb._eval --exclusive",
    sharedHost: "raw.githubusercontent.com",
    // #563 修批评审 #12:语义长句入锚(短锚「raw.githubusercontent.com」只钉词不钉判据方向)
    notBareHost: "NOT a bare `download_host` match",
  };
  for (const [k, s] of Object.entries(anchors)) assert.ok(SKILL.includes(s), `SKILL.md 锚漂移:(${k})「${s}」不在文中——先核 SKILL 再改门实现`);
  const g = discoverGates({ url: "https://github.com/pub/repo" }, { exclusivity_estimate: 0.3 }, ROSTER);
  assert.match(g.publisher.detail, /github 族|无重合|同发布者/);
  assert.match(g.echo.detail || "", /FLAG|上游根|不可达/, "#563 修批:github 族不可比面(未量)也算回声门有产出面,不放空");
  assert.equal(typeof ENQUEUE_EXCLUSIVITY_GATE, "number");
  assert.ok(ENQUEUE_EXCLUSIVITY_GATE > 0 && ENQUEUE_EXCLUSIVITY_GATE < 1, "门槛常量在场(估值面代理;SKILL REJECT 通路仍归实测+人裁)");
});

test("#563 派生函数:github 族 owner 段 / 专属主机 / 裸主机名不可比", () => {
  assert.equal(publisherOf("https://github.com/Org/repo/feed.txt"), "org");
  assert.equal(publisherOf("raw.githubusercontent.com"), null, "名册裸 github host 无路径 → 不可比");
  assert.equal(publisherOf("https://www.dataplane.org/x"), "dataplane.org");
  assert.equal(publisherOf("-"), null);
  assert.equal(upstreamRootOf("https://github.com/Org/repo"), "github.com/org/repo");
  assert.equal(upstreamRootOf("https://raw.githubusercontent.com/Org/repo/main/list.txt"), "raw.githubusercontent.com/org/repo");
  assert.equal(upstreamRootOf("dataplane.org"), "dataplane.org", "名册裸 host 行:归一 www. 后主机名本体即根(路径列不存在)");
  assert.equal(upstreamRootOf("https://www.dataplane.org/vortex/ips.txt"), "dataplane.org");
});

test("#563 loadRosterRows:faux 面零 spawn;exec 败/解析败 fail-soft 返 null;OPS_EVAL_PY+cwd=repoRoot/backend", async () => {
  const calls = [];
  const exec = async (cmd, argv, opts) => { calls.push([cmd, ...argv, opts?.cwd]); return { stdout: "a | threat | dataplane.org | ip\n" }; };
  const rows = await loadRosterRows({ repoRoot: "/repo", env: { OPS_EVAL_PY: "/venv/bin/python" }, exec });
  assert.deepEqual(rows, [{ name: "a", category: "threat", host: "dataplane.org", fields: ["ip"] }]);
  assert.deepEqual(calls, [["/venv/bin/python", "-m", "ipdb._registry", "--roster", path.join("/repo", "backend")]]);
  assert.equal(await loadRosterRows({ repoRoot: "/r", modelFace: "faux", exec }), null, "faux 零 spawn 纪律");
  assert.equal(calls.length, 1);
  const bad = async () => { throw new Error("boom"); };
  assert.equal(await loadRosterRows({ repoRoot: "/r", exec: bad }), null, "fail-soft:名册不可得 ≠ 轮炸");
  const empty = async () => ({ stdout: "" });
  assert.equal(await loadRosterRows({ repoRoot: "/r", exec: empty }), null, "parseRoster 零条 throw → null(如实未量)");
});
