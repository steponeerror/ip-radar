import { useEffect, useId, useState } from "react";
import {
  lookupKey,
  type LookupKeyResponse,
  type ObservableResult,
  type ResolutionRecord,
  type ResolutionsInfo,
  type ResolverStatus,
} from "../api";
import { useI18n, type TFn } from "../i18n";
import { copyText } from "../lib/utils";
import { conclusionLabelKey, VERDICT_STYLE } from "./threatDisplay";
import { cacheLookupFailed, getCachedLookup, lookupKeyCache } from "./lookupKeyCache";
import { KEY_TYPE_LABEL_KEYS } from "./keyTypes";
import { ClassificationBlock } from "./ClassificationBlock";
import { assetChips } from "./assetChips";
import { AssetStrip } from "./AssetStrip";
import { ReverseLookupSection } from "./ReverseLookupSection";

// #1018(#678 刀 B):区块样式串改为按视图取色(原 DETAIL_BLOCK_SECTION 常量退役);
// 哈希行走 hash 色,域名 / URL 行走 domainUrl 色。修批:面板顶部类型徽章
// 同用该种类强调色(kindBadge),关联对象段随面板种类取色。
import { detailBlockSection, kindBadge } from "./detailBlockStyles";
import { obsKindOf } from "./resultKinds";
import { RelatedObjectsSection } from "./RelatedObjectsSection";
import { RelationsSection } from "./RelationsSection";

// #678 切法一 F1b:非 IP 行(域名 / URL / 哈希)的展开详情面板。
// 段落顺序照 OpenCTI 可观察对象详情页(StixCyberObservableDetails.tsx):
// 对象自己的信息(类型 + 规范键 + 操作按钮)在上,关系视图在下;
// #1103 R4:关系视图 = 共用 RelationsSection(统一端点 /api/lookup/related,
// 行可点的交互照搬 EntityStixCoreRelationshipsStixCyberObservable.tsx;
// 旧「关联项」段已整段并进这里,不再单独出现)。视觉走本项目现有样式
// (RelationsSection 自己按 kind 取色,与面板其他段同一画法)。

// ── 解析记录(#1048 切法二 D4,文案表见任务书 §3.5)───────────────

// 状态行文案键:resolutions.state 七种状态 × resolver.state 组合出固定一句。
// 老后端不给 resolutions / resolver(或 resolver 还是切法一旧两键形状,
// 读不到 state)→ 按「解析器未配置」。设计稿 4.2:解析器没配置时,
// current 和 history 照常算,pending 和 not_in_scope 换成「解析器未配置」
// (修批 P1-1:这两个分支开头先看解析器状态)。pending 遇上 unreachable
// 优先出「连不上」(修批 P2-3①:真后端 next_round_at 恒非空,先判它
// 会把「连不上」变死分支);有下轮时刻用带重试时刻的新文案键。
function resolverStatusLine(
  resolutions: ResolutionsInfo | undefined,
  resolver: ResolverStatus | undefined,
): { key: string; when?: string } {
  const state = resolutions?.state;
  const rstate = resolver?.state;
  // off / invalid / 老后端没带 state 键(旧两键形状)= 没配解析器
  const resolverOff = rstate !== "ok" && rstate !== "unreachable";
  switch (state) {
    case "error":
      return { key: "result.observable.resolverError" };
    case "not_applicable":
      return { key: "result.observable.resolverNotApplicable" };
    case "loading":
      return { key: "result.observable.resolverLoading" };
    case "not_in_scope":
      if (resolverOff) return { key: "result.observable.resolverEmpty" };
      return { key: "result.observable.resolverNotInScope" };
    case "current":
      if (rstate === "ok") return { key: "result.observable.resolverCurrentOk" };
      if (rstate === "unreachable") return { key: "result.observable.resolverCurrentUnreachable" };
      return { key: "result.observable.resolverCurrentOff" };   // off / invalid / 旧两键形状
    case "history":
      return { key: "result.observable.resolverHistory" };
    case "pending":
      if (resolverOff) return { key: "result.observable.resolverEmpty" };
      if (rstate === "unreachable") {
        if (resolutions?.next_round_at) {
          return { key: "result.observable.resolverPendingUnreachable", when: resolutions.next_round_at };
        }
        return { key: "result.observable.resolverCurrentUnreachable" };   // 探不通又无下轮时刻:借「连不上」那句
      }
      if (resolutions?.next_round_at) {
        return { key: "result.observable.resolverPendingNext", when: resolutions.next_round_at };
      }
      return { key: "result.observable.resolverEmpty" };   // ok 但无下轮时刻:文案表未定义,借「未配置」(沿用旧态)
    default:
      return { key: "result.observable.resolverEmpty" };
  }
}

// 「最近一轮:…」只在正常读数态(current / history / pending /
// not_in_scope)且 last_round_at 非空时显示(修批 P2-3②:loading /
// not_applicable / error 不拼)。
const LAST_ROUND_STATES = new Set(["current", "history", "pending", "not_in_scope"]);

// §5.3:接口给 UTC 时刻,页面按观众本地时区格式化;「今天 / 明天」按
// 观众本地日期算(相对日标签走文案键 resolverToday / resolverTomorrow)。
function formatWhen(t: TFn, iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const hm = d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hour12: false });
  const dayKey = (x: Date) => `${x.getFullYear()}/${x.getMonth()}/${x.getDate()}`;
  const now = new Date();
  if (dayKey(d) === dayKey(now)) return `${t("result.observable.resolverToday")} ${hm}`;
  const tomorrow = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1);
  if (dayKey(d) === dayKey(tomorrow)) return `${t("result.observable.resolverTomorrow")} ${hm}`;
  return `${d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" })} ${hm}`;
}

// 表格时间列:浏览器本地时区的日期 + 时刻(解析不开时原样回显)。
function formatTs(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: "numeric", month: "short", day: "numeric",
    hour: "2-digit", minute: "2-digit", hour12: false,
  });
}

// 区块底样式与 IpDetailPanel 同画法(现收拢在 detailBlockStyles.ts;
// #1017 修批 P2-2b:三处逐字拷贝收拢成一份,防漂移)。

// 值格:可点值(A / CNAME 等有答案的行,照关系段同款交互——没有
// handler 时不渲染动作按钮,ResultTable 「缺省不可点」同一兑现);
// NXDOMAIN / NODATA 出固定文案(无值可点)。
function RecordValueCell({ rec, onRelatedKeyQuery, t }: {
  rec: ResolutionRecord;
  onRelatedKeyQuery?: (key: string) => void;
  t: TFn;
}) {
  if (rec.rcode === 3) {
    return <span className="text-muted-foreground">{t("result.observable.resolverNxdomain")}</span>;
  }
  if (rec.rcode === 0 && rec.value === null) {
    return <span className="text-muted-foreground">{t("result.observable.resolverNodata")}</span>;
  }
  if (!rec.value) return <span className="text-muted-foreground">—</span>;
  if (onRelatedKeyQuery) {
    return (
      <button
        type="button"
        onClick={() => onRelatedKeyQuery(rec.value as string)}
        className="-ml-1 min-h-6 rounded px-1 font-mono text-zinc-300 transition-colors hover:text-emerald-400 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
      >
        {rec.value}
      </button>
    );
  }
  return <span className="font-mono text-zinc-300">{rec.value}</span>;
}

// 记录表:当前在前、历史在后,各组标题只在有行时出现;历史被截断
// (history_total > 已列数)时组尾出「还有更早的 N 条」。
function ResolverRecordsTable({ res, onRelatedKeyQuery, t }: {
  res: ResolutionsInfo;
  onRelatedKeyQuery?: (key: string) => void;
  t: TFn;
}) {
  const currentRecords = res.records.filter((rec) => rec.current);
  const historyRecords = res.records.filter((rec) => !rec.current);
  if (res.records.length === 0) return null;
  const groupHead = (label: string) => (
    <tr>
      <td colSpan={6} className="pt-2 text-xs font-medium text-muted-foreground">{label}</td>
    </tr>
  );
  const row = (rec: ResolutionRecord, i: number) => {
    const special = rec.rcode === 3 || (rec.rcode === 0 && rec.value === null);
    return (
      <tr key={`${rec.rtype}:${rec.value ?? "none"}:${i}`} className="text-xs">
        <td className="py-0.5 pr-3 font-mono text-muted-foreground">{rec.rtype}</td>
        <td className="break-all py-0.5 pr-3"><RecordValueCell rec={rec} onRelatedKeyQuery={onRelatedKeyQuery} t={t} /></td>
        <td className="py-0.5 pr-3 text-muted-foreground">{special ? "—" : (rec.ttl ?? "—")}</td>
        <td className="py-0.5 pr-3 whitespace-nowrap text-muted-foreground">{formatTs(rec.last_seen)}</td>
        <td className="py-0.5 pr-3 whitespace-nowrap text-muted-foreground">{formatTs(rec.first_seen)}</td>
        <td className="py-0.5 text-muted-foreground">{rec.observations}</td>
      </tr>
    );
  };
  return (
    <div className="ml-3 mt-1 overflow-x-auto">
      {/* 修批 P2-2:窄屏下六列表自横滚(overflow-x-auto)+ 值格 break-all
          + 两个时间列不折行,不把外层结果表撑宽 */}
      <table className="w-full border-collapse text-left">
        <thead>
          <tr className="text-xs text-muted-foreground">
            <th className="pr-3 font-normal">{t("result.observable.resolverColType")}</th>
            <th className="pr-3 font-normal">{t("result.observable.resolverColValue")}</th>
            <th className="pr-3 font-normal">{t("result.observable.resolverColTtl")}</th>
            <th className="pr-3 font-normal">{t("result.observable.resolverColLastSeen")}</th>
            <th className="pr-3 font-normal">{t("result.observable.resolverColFirstSeen")}</th>
            <th className="font-normal">{t("result.observable.resolverColObs")}</th>
          </tr>
        </thead>
        <tbody>
          {currentRecords.length > 0 && (
            <>
              {groupHead(t("result.observable.resolverGroupCurrent"))}
              {currentRecords.map(row)}
            </>
          )}
          {historyRecords.length > 0 && (
            <>
              {groupHead(t("result.observable.resolverGroupHistory", { days: res.window_days }))}
              {historyRecords.map(row)}
              {res.history_total > historyRecords.length && (
                <tr className="text-xs">
                  <td colSpan={6} className="pt-1 text-muted-foreground">
                    {t("result.observable.resolverHistoryMore", { count: res.history_total - historyRecords.length })}
                  </td>
                </tr>
              )}
            </>
          )}
        </tbody>
      </table>
      {/* 常驻小字:记录不是实时结果(无证据即无话的同源:说明来源与时效) */}
      <div className="mt-1 text-xs text-muted-foreground">{t("result.observable.resolverNote")}</div>
    </div>
  );
}

export function ObservableDetailPanel({ r, onExportStix, onRelatedKeyQuery }: {
  r: ObservableResult;
  // 导出当前行的 STIX(统一走 GET /api/stix/bundle?q=,失败提示条在 ResultTable;两个老 STIX 端点后端保留但界面不再调)
  onExportStix: () => void;
  // 点关联项 = 把该键填进输入框并发起查询(现有查询流程,LookupView 接线)
  onRelatedKeyQuery?: (key: string) => void;
}) {
  const { t } = useI18n();
  // #1018 评审修批:面板种类(域名 / URL = domainUrl,哈希 = hash)——顶部
  // 类型徽章、区块色条、关联对象段三处随它取色(区块取色唯一入口
  // detailBlockSection / kindBadge)
  const kind = obsKindOf(r);
  const SECTION = detailBlockSection(kind);
  const [copied, setCopied] = useState(false);
  // resolver 状态 / 关联对象来自展开时的单键查询(设计稿 I 节:批量行不带关系,
  // 展开才调 GET /api/lookup?q=)。修批 P2-1:失败不再静默——失败态在解析
  // 记录段出「暂时取不到」一行;#1103 R4 起关系侧不依赖单查(RelationsSection
  // 自己发 /api/lookup/related、自己报失败),单查失败不再代报关系。
  // 证据段(行自带数据)不受影响。初值从 lookupKeyCache 惰性取(含 "failed"):
  // 面板只在展开时挂载(条件渲染),挂载即定行、r.key 不变,缓存命中就不发
  // 请求(绕限流帽,见 lookupKeyCache 注释);未命中才在 effect 里发。
  const [lookup, setLookup] = useState<LookupKeyResponse | "failed" | null>(
    () => getCachedLookup(r.key) ?? null,
  );
  // #1033 K3:家族反查段当前开着的家族名(chip 原串);null = 全收起。
  // 同一个面板同时只开一个家族段:点开着的那颗 chip 收起,点别的换内容。
  const [openFamily, setOpenFamily] = useState<string | null>(null);
  // 家族段的 DOM id:useId 生成,不写死 —— 结果表可以同时展开多行,两行都
  // 开着家族段时页面里就有两个段,写死的 id 会撞(K3 修批 P2-5)
  const familySectionId = useId();
  const handleFamilyName = (name: string) => {
    setOpenFamily((prev) => (prev === name ? null : name));
  };
  useEffect(() => {
    // 挂载即初值(null 或缓存值);r.key 在挂载期内不变(行身份即规范键),
    // 无旧数据残留面,无需在 effect 体内回置。失败条目 10 秒过期(终审
    // P2-6),过期后 getCachedLookup 返回 undefined,这里会重发请求。
    if (getCachedLookup(r.key) !== undefined) return;
    let alive = true;
    lookupKey(r.key)
      .then((d) => {
        lookupKeyCache.set(r.key, d);
        if (alive) setLookup(d);
      })
      .catch(() => {
        cacheLookupFailed(r.key);
        if (alive) setLookup("failed");
      });
    return () => { alive = false; };
  }, [r.key]);

  // 复制钮交互照搬本项目 OpsLarkAppCard.CopyButton(复制后短暂亮「已复制」);
  // copyText:http://LAN 自托管降级 execCommand(lib/utils)。
  const copyKey = async () => {
    if (await copyText(r.key)) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    }
  };

  // 情报证据:每个「有内容」的分类一段(判定 + 置信度 + 逐源行,渲染复用
  // ClassificationBlock——类别标签/判定/逐源首见末见标签全沿用现有组件)。
  // 有内容 = 检出过或有逐源记录或有恶意软件家族名;全空的分类不算证据
  // (无证据即无话)。
  const evidenceKeys = Object.keys(r.classifications).filter((k) => {
    const ca = r.classifications[k];
    return ca.detected || ca.details.length > 0 || ca.malware_names.length > 0;
  });
  // "failed" 是字符串哨兵,不是响应对象:派生量统一走 keyInfo(lookup 为
  // "failed" 时为 null),避免 lookup?.resolver 这类真值字符串上的属性访问炸掉。
  const keyInfo = lookup === "failed" ? null : lookup;
  // #1017:「关联对象」(团伙归属 / 技术 / 承继)来自同一次单键查询的可选字段;
  // 老后端不回这个键,缺失或为空时整段不渲染(无数据不渲染同一做法)。单查
  // 失败时这里也不代报——解析记录段有「暂时取不到」,关系段的失败由
  // RelationsSection 自己负责(#1103 R4)。
  const relatedObjects = keyInfo?.related_objects ?? [];

  // #1447:域名属性芯片(照 assetChips 唯一构造器;ObservableResult 与
  // ResultEvidence 同构,本函数只读 attributes/classifications)。无属性 →
  // 空数组 → 整块不渲染。
  const domainAttrChips = assetChips(r, t);

  return (
    <div className="grid gap-2.5">
      {/* 顶部:对象自己的信息(类型、规范键、操作)——OpenCTI Details 卡在上 */}
      <div className={SECTION}>
        <div className="flex flex-wrap items-center gap-2">
          <span className={`inline-flex min-h-6 items-center whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-medium ${kindBadge(kind)}`}>
            {t(KEY_TYPE_LABEL_KEYS[r.key_type])}
          </span>
          {/* 规范键:悬停显示用户原串(证据不灭失;原串与规范键不同才另起一行) */}
          <span className="break-all font-mono text-xs text-zinc-100" title={r.raw}>{r.key}</span>
          {/* #1041:文件哈希行的结论牌子(后端算好,前端不自己推) */}
          {r.conclusion !== undefined && (
            <span className={`inline-flex min-h-6 whitespace-nowrap items-center rounded px-1.5 py-0.5 text-xs font-semibold ${VERDICT_STYLE[r.conclusion] ?? VERDICT_STYLE.informational}`}>
              {t(conclusionLabelKey(r.conclusion))}
              {(r.reporting_source_count ?? 0) > 0 && (
                <span className="ml-1 font-normal text-zinc-400">{t("hashConclusion.reportingSources", { n: r.reporting_source_count ?? 0 })}</span>
              )}
            </span>
          )}
          <button
            type="button"
            onClick={() => void copyKey()}
            className="shrink-0 rounded-md border border-zinc-700 px-2 py-0.5 min-h-6 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
          >
            {copied ? t("result.observable.copied") : t("result.observable.copy")}
          </button>
          <button
            type="button"
            onClick={onExportStix}
            className="shrink-0 rounded-md border border-zinc-700 px-2 py-0.5 min-h-6 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
          >
            {t("resultTable.exportStix")}
          </button>
        </div>
        {r.raw !== r.key && (
          <div className="ml-1 mt-1 text-xs text-muted-foreground">
            {/* #1018 修批:前缀标签去 /70——对比度门加混合批展开态后实测
                light 3.08 / dark 4.18 <4.5(#842 同律:正文元数据走足额
                muted-foreground,不透明度变体会把已调校的值打折) */}
            <span className="text-muted-foreground">{t("result.observable.raw")}</span>: {" "}
            <span className="font-mono">{r.raw}</span>
          </div>
        )}
        {/* #1041:「未查出」= 没有源列过,不等于干净(无证据≠清白红线);固定说明 */}
        {r.conclusion === "not_found" && (
          <div className="ml-1 mt-1 text-xs text-muted-foreground">{t("hashConclusion.notFoundNote")}</div>
        )}
      </div>

      {/* #1447 非 IP 属性通道:域名属性区块(设计稿 §3.4,位置 = 对象信息块
          之后、情报证据之前)。芯片照现有属性芯片同一构造器(assetChips →
          AssetStrip);旁边一句说明,把「属性不是指控」说在明面(裁决 R2);
          无属性时整块不出(照 IpDetailPanel 服务标识块的无数据不渲染)。 */}
      {domainAttrChips.length > 0 && (
        <div className={SECTION}>
          <span className="text-xs font-medium text-zinc-300">{t("result.observable.domainAttrsTitle")}</span>
          <div className="ml-3 mt-1 flex flex-wrap items-center gap-x-2 gap-y-1">
            <AssetStrip chips={domainAttrChips} />
            <span className="text-xs text-muted-foreground">{t("result.observable.domainAttrsNote")}</span>
          </div>
        </div>
      )}

      {/* #1511 T4 查询期打标:热门域陈述在场时补一行说明——「被联系/被列
          不等于主机本身恶意」(#1511 设计稿 §2.4;与 CDN 面的手册说明同段)。 */}
      {(r.attributes?.popular_host ?? []).length > 0 && (
        <div className={SECTION}>
          <span className="text-xs text-muted-foreground">{t("popularHost.notice")}</span>
        </div>
      )}

      {/* 情报证据:这个键自己的证据(形状同 IP 行威胁明细;IP 专属段不出现)。
          空态只说「没有证据」,不写任何等于「干净」的话(无证据≠清白) */}
      <div className={SECTION}>
        <span className="text-xs font-medium text-zinc-300">{t("result.observable.evidence")}</span>
        {evidenceKeys.length === 0 ? (
          <div className="ml-3 mt-1 text-xs text-muted-foreground">
            {t("result.observable.noEvidence")}
          </div>
        ) : (
          <div className="ml-3 mt-1 space-y-2.5">
            {evidenceKeys.map((type) => (
              <ClassificationBlock key={type} type={type} ca={r.classifications[type]}
                onFamilyNameClick={handleFamilyName} openFamilyName={openFamily}
                familySectionId={familySectionId} />
            ))}
          </div>
        )}
      </div>

      {/* 关联对象:#1017 Ransomware.live——这个键属于哪个团伙、团伙用了哪些
          攻击技术与工具、团伙改名承继关系。数据来自展开时的单键查询;失败态
          不出这段(解析记录段已出「暂时取不到」)。位置 = 情报证据之后、
          解析记录之前(B3 §4.3) */}
      {relatedObjects.length > 0 && <RelatedObjectsSection objects={relatedObjects} kind={kind} />}

      {/* 解析记录(#1048 切法二 D4,主会话裁定②):域名 / URL 行始终显示
          本段;哈希行没有解析这回事,整段不渲染(连「未配置」空态也不出)。
          守卫(#1019 沿用):lookup 没回来不出正文,查询失败出「暂时取不到」,
          老后端不给键(或 resolver 还是旧两键形状)按「未配置」,缺键不白屏。 */}
      {r.key_type !== "hash" && (
        <div className={SECTION}>
          <span className="text-xs font-medium text-zinc-300">{t("result.observable.resolver")}</span>
          {lookup === "failed" ? (
            <div className="ml-3 mt-1 text-xs text-muted-foreground">
              {t("result.observable.resolverUnavailable")}
            </div>
          ) : keyInfo && (() => {
            const res = keyInfo.resolutions;
            const line = resolverStatusLine(res, keyInfo.resolver);
            return (
              <div className="ml-3 mt-1">
                <div className="text-xs text-muted-foreground">
                  <span>
                    {t(line.key, line.when !== undefined ? { time: formatWhen(t, line.when) } : undefined)}
                  </span>
                  {res && LAST_ROUND_STATES.has(res.state) && res.last_round_at && (
                    <span>
                      {" "}{t("result.observable.resolverLastRound", { time: formatWhen(t, res.last_round_at) })}
                    </span>
                  )}
                </div>
                {res && res.records.length > 0 && (
                  <ResolverRecordsTable res={res} onRelatedKeyQuery={onRelatedKeyQuery} t={t} />
                )}
              </div>
            );
          })()}
        </div>
      )}

      {/* #1103 R4:统一关系段(design.md §6;旧「关联项」段整段并进这里——它
          唯一的内容 subdomain-of 一条由关系段同名组覆盖,单查回应的 related
          字段仍在、只是页面不再单独消费它)。段失败 / 空态 / 翻页由
          RelationsSection 自己负责,面板不代报。queryKey = r.key(规范键:
          URL 行传完整 URL、哈希行传 sha256:…,后端 recognize_target 都认);
          kind = obsKindOf(r),组件自己用 detailBlockSection 取色,不再包 SECTION。
          位置 = 解析记录之后、K3 反查之前(= 旧段位置,任务书裁决 1)。 */}
      <RelationsSection queryKey={r.key} kind={kind} onRelatedKeyQuery={onRelatedKeyQuery} />

      {/* #1033 K3 反查段(任务书 4.5,只加这两块,其余一行不动):
          主域名段 —— 域名 / URL 行才有(哈希算不出主域名);家族段 —— 点开
          家族名 chip 才出。两段不依赖 keyInfo(单查失败时照常可用,只用手
          里这一行的 r.key)。家族段的 id 供 chip 的 aria-controls 指向。 */}
      {(r.key_type === "domain" || r.key_type === "url") && (
        <ReverseLookupSection mode="domain" entry={r.key} exclude={r.key}
          sectionClass={SECTION} onRelatedKeyQuery={onRelatedKeyQuery} />
      )}
      {openFamily !== null && (
        /* key = openFamily(修批 P1-1):换家族名时整段重挂载 —— 没有 key 时
           React 只换参数不重建,旧回应和状态全留着,且取数 effect 依赖空数组
           不会再为新名字发请求,屏上出现「标题 B、条目 A」。key 换段后旧段
           卸载、在途请求回来是空操作,不会串进新段。 */
        <ReverseLookupSection key={openFamily} id={familySectionId} mode="family" entry={openFamily} exclude={r.key}
          sectionClass={SECTION} onRelatedKeyQuery={onRelatedKeyQuery} />
      )}
    </div>
  );
}
