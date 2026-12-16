import { useState } from "react";
import type { ClassificationDetail, HashRetentionRow } from "../api";
import { verdictLabelKey, VERDICT_STYLE, localizeScannerLabel } from "./threatDisplay";
import { useI18n } from "../i18n";

function fmtRel(r: number): string {
  return String(Math.round(r * 100) / 100);
}

function fmtDate(iso: string): string {
  return iso.slice(0, 10);
}

function extraHref(key: string, v: unknown): string | null {
  if (typeof v === "string" && /^https?:\/\//.test(v)) return v;
  if (key === "sbl_id" && typeof v === "string" && /^SBL\d+$/.test(v))
    return `https://check.spamhaus.org/sbl/query/${v}`;
  if (key === "threatfox_ioc" && typeof v === "string" && /^\d+$/.test(v))
    return `https://threatfox.abuse.ch/ioc/${v}/`;
  return null;
}

// honyport 自建蜜罐观测可读行(#273;spec 2026-11-02 §1 证据语义:只报
// 事实「30 天内观测到攻击,共 X 次」+ 服务列表 + 最后观测,不评 severity)。
// 字段契约 = backend HonyportSource.parse_row(#272,tests/sources/
// test_honyport.py::test_query_evidence_shape):服务 → native_categories
// 列表、last_seen ISO 串、计数 → extra.total_events。按源名点名(该文案
// 的 30 天窗口语义仅此源成立)。
const HONYPORT = "honyport";

// ransomware_live 团伙归属(#1017;字段契约 = design.md §3.3,backend
// RansomwareLiveSource 证据行 extra):团伙名 / 团伙页 / 别名 / 首见年份由
// 下方专门一行可读渲染接管(四个显示),STIX id 两键(group_stix_id /
// indicator_stix_id)只收走不显示(两个只收走)——不进通用 extra 原始
// JSON 折叠,同一事实不双列(宁少算,先例 = HONYPORT techniques #283);
// 点名只对本源成立(别的源同名键照旧进折叠)。port / source_url 不接管
// (source_url 是 http(s) 串,extraHref 会自动变链接),留在折叠里。
const RANSOMWARELIVE = "ransomware_live";
const RANSOMWARELIVE_GROUP_KEYS: ReadonlyArray<string> = [
  "group_name",
  "group_url",
  "group_stix_id",
  "group_first_seen",
  "group_aliases",
  "indicator_stix_id",
];

// honyport 二期手法明细(#283;spec 2026-11-03 §4):消费 extra.techniques
// 八字段(契约 = backend HonyportSource._TECHNIQUES_FIELDS,票 A 冻结)。
// 主渲染 commands(前 3 + 共 N 条截断计数)、cves 徽标(纯文本,不链接
// 外站 —— 纯本地红线精神,无出站)、user_agents;其余五字段进折叠。值
// 只认非空 string 数组(畸形值按缺席,不渲染不炸行);空字段一律不
// 渲染;文案只报事实,沿用一期「30 天内观测到」口径。
const TECHNIQUES_CMD_MAX = 3;   // 主渲染截断:前 3 条 + 共 N 条(spec §4)
const TECHNIQUES_FOLD_KEYS: ReadonlyArray<readonly [string, string]> = [
  ["protocols", "sourceDetail.honeypotProtocols"],
  ["statuses", "sourceDetail.honeypotStatuses"],
  ["actions", "sourceDetail.honeypotActions"],
  ["stages", "sourceDetail.honeypotStages"],
  ["paths", "sourceDetail.honeypotPaths"],
];

// 哈希留档(#1045 H4):判据只能是数据里有没有 extra.retention 这一块
// (后端 _hashretention/_query.py apply_retention 只给哈希键的留档行塞;
// IP 行的 extra 永远没有这个键,按数据键判,IP 行自然不受影响)。收窄规则:
// 是对象且 retained === true 才算留档行;畸形值按缺席。
function retentionOf(d: ClassificationDetail): HashRetentionRow | null {
  const v = d.extra?.retention;
  if (typeof v !== "object" || v === null) return null;
  const rec = v as Record<string, unknown>;
  if (rec.retained !== true) return null;
  return rec as unknown as HashRetentionRow;
}

function nonEmptyStrings(v: unknown): string[] | null {
  if (!Array.isArray(v)) return null;
  const items = v.filter((x): x is string => typeof x === "string");
  return items.length > 0 ? items : null;
}

interface TechniquesView {
  commands: string[] | null;
  cves: string[] | null;
  userAgents: string[] | null;
  fold: ReadonlyArray<{ labelKey: string; items: string[] }>;
}

function techniquesView(raw: unknown): TechniquesView | null {
  if (typeof raw !== "object" || raw === null) return null;
  const rec = raw as Record<string, unknown>;
  const fold = TECHNIQUES_FOLD_KEYS
    .map(([key, labelKey]) => ({ labelKey, items: nonEmptyStrings(rec[key]) }))
    .filter((f): f is { labelKey: string; items: string[] } => f.items !== null);
  const view: TechniquesView = {
    commands: nonEmptyStrings(rec["commands"]),
    cves: nonEmptyStrings(rec["cves"]),
    userAgents: nonEmptyStrings(rec["user_agents"]),
    fold,
  };
  return view.commands || view.cves || view.userAgents || fold.length
    ? view
    : null;   // 八字段全空 → 整块不渲染
}

export function SourceDetailRow({ detail: d }: { detail: ClassificationDetail }) {
  const { t } = useI18n();
  const [showExtra, setShowExtra] = useState(false);
  const [showTechniques, setShowTechniques] = useState(false);
  const nativeChips: string[] = d.native_categories ?? [];
  const retention = retentionOf(d);
  // honyport 行的 techniques 键由下方可读渲染接管,不进通用 extra 原始
  // JSON 折叠 —— 同一事实不双列(宁少算);键数照实少一。
  // ransomware_live 行的 group_* 键同理接管(#1017,见上方 RANSOMWARELIVE
  // 注释),点名只对本源成立。
  const extraKeys = d.extra
    ? Object.keys(d.extra).filter(
        (k) => !(d.source === HONYPORT && k === "techniques")
          && !(d.source === RANSOMWARELIVE && RANSOMWARELIVE_GROUP_KEYS.includes(k))
          // 哈希留档块(#1045 H4)由上方可读渲染接管,不进通用 extra 原始
          // JSON 折叠 —— 同一事实不双列(宁少算);只有真判成留档行的
          // retention 键才接管,别的源同名异形键照旧进折叠。
          && !(k === "retention" && retention !== null))
    : [];
  const hasExtra = extraKeys.length > 0;
  const hasTags = !!(d.tags && d.tags.length > 0);
  const honeypotEvents =
    d.source === HONYPORT && typeof d.extra?.total_events === "number"
      ? d.extra.total_events
      : null;
  const techniques =
    d.source === HONYPORT ? techniquesView(d.extra?.["techniques"]) : null;

  // ransomware_live 团伙归属行(#1017):源是本源的行整行一定出——B1 允许
  // 指标指向的团伙被过滤掉时证据行照常入库但不带团伙字段,这种行也要有
  // 链回官网的署名(许可 §6 要求界面署名并链回官网,#1017 修批 ⑧)。
  // 团伙页有链接就链过去(新标签页),没有就纯文字;做链接前查协议,复用
  // extraHref 的 ^https?:// 判(#1017 修批 P2-3,与同文件既有规则一致);
  // 别名、首见年份(取年,既有词条 result.relatedObjects.firstSeen)跟在
  // 名字后;行尾固定署名 Source: Ransomware.live(中英文同一串原文)。
  // IP 行同样生效:IP 面板与批查行用的是同一个本组件。
  const groupName =
    d.source === RANSOMWARELIVE && typeof d.extra?.group_name === "string"
      ? d.extra.group_name
      : null;
  const groupUrl = extraHref("group_url", d.extra?.group_url);
  const groupAliases = nonEmptyStrings(d.extra?.group_aliases);
  const rawGroupFirstSeen = d.extra?.group_first_seen;
  const groupFirstSeenYear =
    d.source === RANSOMWARELIVE && typeof rawGroupFirstSeen === "string" && rawGroupFirstSeen
      ? rawGroupFirstSeen.slice(0, 4)
      : null;

  return (
    <div className="text-xs leading-relaxed">
      <div>
        <span className="text-muted-foreground">{d.source}</span>
        <span className="text-muted-foreground"> · rel {fmtRel(d.reliability)}</span>
        {d.verdict && (
          <span
            className={`ml-1 rounded px-1 py-px ${VERDICT_STYLE[d.verdict] ?? VERDICT_STYLE.informational}`}
            title={t("sourceDetail.verdictTitle")}
          >
            {t(verdictLabelKey(d.verdict))}
          </span>
        )}
        {nativeChips.map((c, i) => (
          <span key={`nc-${i}`} className="rounded bg-sky-800/40 px-1 py-px mr-0.5 ml-1 text-sky-300" title={t("sourceDetail.nativeTypeTitle")}>[{localizeScannerLabel(c, t)}]</span>
        ))}
        {d.native_confidence != null && (
          <span className="text-muted-foreground ml-1">native {d.native_confidence}</span>
        )}
        {d.first_seen && (
          <span className="text-muted-foreground ml-1">first {fmtDate(d.first_seen)}</span>
        )}
        {d.last_seen && (
          <span className="text-muted-foreground ml-1">last {fmtDate(d.last_seen)}</span>
        )}
        {/* 哈希留档(#1045 H4,设计稿 §4.5):内联在首行 last_seen 之后,徽标
            色沿用同文件 :150 原生分类芯片已过对比度门的 sky 套("text-sky-300"
            + ring-sky-500/30);超过 5 年的 amber-400 出处 = ClassificationBlock
            存档徽标(amber-500/90 浅色 2.73:1 不过线,amber-400 双轨过 4.5:1)。*/}
        {retention && (
          <span className="ml-1 rounded px-1 py-px text-sky-300 ring-1 ring-sky-500/30">
            {t("hashConclusion.retained")}
          </span>
        )}
        {retention && typeof retention.last_listed === "string" && retention.last_listed && (
          <span className="text-muted-foreground ml-1">{t("hashConclusion.lastListed", { date: fmtDate(retention.last_listed) })}</span>
        )}
        {retention?.over_5y === true && (
          <span className="ml-1 rounded px-1 py-px text-amber-400 ring-1 ring-amber-500/30">
            {t("hashConclusion.overFiveYears")}
          </span>
        )}
      </div>

      {d.source === RANSOMWARELIVE && (
        <div className="ml-3 text-zinc-300">
          {groupName && (
            <span>
              <span className="text-muted-foreground">{t("sourceDetail.ransomwareGroup")}: </span>
              {groupUrl ? (
                <a href={groupUrl} target="_blank" rel="noopener" className="text-sky-400 hover:underline">{groupName}</a>
              ) : (
                <span>{groupName}</span>
              )}
            </span>
          )}
          {groupAliases && (
            <span className="text-muted-foreground">
              {" · "}{t("result.relatedObjects.aliases")}: {groupAliases.join(", ")}
            </span>
          )}
          {groupFirstSeenYear && (
            <span className="text-muted-foreground">
              {" · "}{t("result.relatedObjects.firstSeen")} {groupFirstSeenYear}
            </span>
          )}
          {(groupName || groupAliases || groupFirstSeenYear) && " · "}
          <a href="https://www.ransomware.live" target="_blank" rel="noopener" className="text-sky-400 hover:underline">
            {t("sourceDetail.sourceRansomwarelive")}
          </a>
        </div>
      )}

      {honeypotEvents != null && (
        <div className="ml-3 text-zinc-300">
          <span>{t("sourceDetail.honeypotObserved", { n: honeypotEvents })}</span>
          {nativeChips.length > 0 && (
            <span>
              {" · "}{t("sourceDetail.honeypotServices")}: {nativeChips.join(", ")}
            </span>
          )}
          {d.last_seen && (
            <span>{" · "}{t("sourceDetail.honeypotLastSeen")} {fmtDate(d.last_seen)}</span>
          )}
        </div>
      )}

      {techniques &&
        (techniques.commands || techniques.cves || techniques.userAgents) && (
          <div className="ml-3 text-zinc-300">
            {techniques.commands && (
              <div className="break-all">
                <span>
                  {t("sourceDetail.honeypotCommands")}:{" "}
                  {techniques.commands.slice(0, TECHNIQUES_CMD_MAX).join(", ")}
                </span>
                {techniques.commands.length > TECHNIQUES_CMD_MAX && (
                  <span className="text-muted-foreground">
                    {" · "}{t("sourceDetail.honeypotTotal", {
                      n: techniques.commands.length,
                    })}
                  </span>
                )}
              </div>
            )}
            {techniques.cves && (
              <div>
                <span>{t("sourceDetail.honeypotCves")}:{" "}</span>
                {techniques.cves.map((cve) => (
                  <span
                    key={cve}
                    className="rounded bg-rose-900/40 px-1 py-px mr-0.5 text-rose-300"
                  >
                    {cve}
                  </span>
                ))}
              </div>
            )}
            {techniques.userAgents && (
              <div className="break-all">
                <span>
                  {t("sourceDetail.honeypotUserAgents")}:{" "}
                  {techniques.userAgents.join(", ")}
                </span>
              </div>
            )}
          </div>
        )}

      {techniques && techniques.fold.length > 0 && (
        <div className="ml-3">
          <button
            type="button"
            onClick={() => setShowTechniques((v) => !v)}
            className="min-h-6 text-muted-foreground hover:text-zinc-400"
          >
            {showTechniques ? "▾" : "▸"}{" "}
            {t("sourceDetail.honeypotTechniques")}
          </button>
          {showTechniques && (
            <div className="mt-0.5 text-muted-foreground">
              {techniques.fold.map(({ labelKey, items }) => (
                <div key={labelKey} className="break-all">
                  <span className="text-muted-foreground">{t(labelKey)}:{" "}</span>
                  <span>{items.join(", ")}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {(d.malware_name || d.comment) && (
        <div className="ml-3">
          {d.malware_name && (
            <span className="text-purple-400 font-mono">malware: {d.malware_name} </span>
          )}
          {d.comment && (
            <span className="text-muted-foreground" title={d.comment}>
              comment: "{d.comment.length > 40 ? d.comment.slice(0, 40) + "…" : d.comment}"
            </span>
          )}
        </div>
      )}

      {(hasTags || d.reporter_count != null) && (
        <div className="ml-3">
          {hasTags && (
            <span className="mr-2">
              {d.tags!.map((t) => (
                <span key={t} className="rounded bg-zinc-700/40 px-1 py-px mr-0.5 text-zinc-400">[{t}]</span>
              ))}
            </span>
          )}
          {d.reporter_count != null && (
            <span className="text-muted-foreground">reporters: {d.reporter_count}</span>
          )}
        </div>
      )}

      {hasExtra && (
        <div className="ml-3">
          <button
            type="button"
            onClick={() => setShowExtra((v) => !v)}
            className="min-h-6 text-muted-foreground hover:text-zinc-400"
          >
            {showExtra ? "▾" : "▸"} {t("sourceDetail.extraKeys", { n: extraKeys.length })}
          </button>
          {showExtra && (
            <div className="mt-0.5 text-muted-foreground">
              {extraKeys.map((k) => {
                const href = extraHref(k, d.extra![k]);
                return (
                  <div key={k} className="break-all">
                    <span className="text-muted-foreground">{k}: </span>
                    {href ? (
                      <a href={href} target="_blank" rel="noopener" className="text-sky-400 hover:underline">
                        {String(d.extra![k])}
                      </a>
                    ) : (
                      <span>{JSON.stringify(d.extra![k])}</span>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
