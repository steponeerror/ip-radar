import { useEffect, useId, useState } from "react";
import { lookupKey, type LookupKeyResponse, type ObservableResult, type RelationRef } from "../api";
import { useI18n } from "../i18n";
import { copyText } from "../lib/utils";
import { conclusionLabelKey, VERDICT_STYLE } from "./threatDisplay";
import { cacheLookupFailed, getCachedLookup, lookupKeyCache } from "./lookupKeyCache";
import { KEY_TYPE_LABEL_KEYS } from "./keyTypes";
import { ClassificationBlock } from "./ClassificationBlock";
import { ReverseLookupSection } from "./ReverseLookupSection";

// #1018(#678 刀 B):区块样式串改为按视图取色(原 DETAIL_BLOCK_SECTION 常量退役);
// 哈希行走 hash 色,域名 / URL 行走 domainUrl 色。修批:面板顶部类型徽章
// 同用该种类强调色(kindBadge),关联对象段随面板种类取色。
import { detailBlockSection, kindBadge } from "./detailBlockStyles";
import { obsKindOf } from "./resultKinds";
import { RelatedObjectsSection } from "./RelatedObjectsSection";

// #678 切法一 F1b:非 IP 行(域名 / URL / 哈希)的展开详情面板。
// 段落顺序照 OpenCTI 可观察对象详情页(StixCyberObservableDetails.tsx):
// 对象自己的信息(类型 + 规范键 + 操作按钮)在上,关系视图(相关键)在下;
// 「相关键」每行可点的交互照搬 EntityStixCoreRelationshipsStixCyberObservable.tsx
// (关系视图在详情卡下方、行可点)。视觉走本项目现有样式(SECTION 渐变底与
// IpDetailPanel 同一画法)。

// relation 词 → i18n 键(契约 §3:切法一闭集只有 subdomain-of;
// 切法二加解析关系词时在此扩)。
const RELATION_LABEL_KEYS: Record<RelationRef["relation"], string> = {
  "subdomain-of": "result.related.subdomainOf",
};

// 区块底样式与 IpDetailPanel 同画法(现收拢在 detailBlockStyles.ts;
// #1017 修批 P2-2b:三处逐字拷贝收拢成一份,防漂移)。

export function ObservableDetailPanel({ r, onExportStix, onRelatedKeyQuery }: {
  r: ObservableResult;
  // 导出当前行的 STIX(非 IP 行走 GET /api/stix?q=,失败提示条在 ResultTable)
  onExportStix: () => void;
  // 点相关键 = 把该键填进输入框并发起查询(现有查询流程,LookupView 接线)
  onRelatedKeyQuery?: (key: string) => void;
}) {
  const { t } = useI18n();
  // #1018 评审修批:面板种类(域名 / URL = domainUrl,哈希 = hash)——顶部
  // 类型徽章、区块色条、关联对象段三处随它取色(区块取色唯一入口
  // detailBlockSection / kindBadge)
  const kind = obsKindOf(r);
  const SECTION = detailBlockSection(kind);
  const [copied, setCopied] = useState(false);
  // 相关键 / resolver 状态来自展开时的单键查询(设计稿 I 节:批量行不带关系,
  // 展开才调 GET /api/lookup?q=)。修批 P2-1:失败不再静默——失败态出一行
  // 「相关键暂时取不到」,与「无关系」(related 为空、整段不渲染)分得开;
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
  const related = keyInfo?.related ?? [];
  // #1017:「关联对象」(团伙归属 / 技术 / 承继)来自同一次单键查询的可选字段;
  // 老后端不回这个键,缺失或为空时整段不渲染(与相关键段为空不渲染同一做法;
  // 查询失败的那行「暂时取不到」已由相关键段负责)。
  const relatedObjects = keyInfo?.related_objects ?? [];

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
          不出这段(相关键段已出「暂时取不到」)。位置 = 情报证据之后、
          解析记录之前(B3 §4.3) */}
      {relatedObjects.length > 0 && <RelatedObjectsSection objects={relatedObjects} kind={kind} />}

      {/* 解析记录:切法一没有解析器(契约 §3 resolver 恒 configured:false),
          只出空态;切法二接入后在这里补记录表。修批守卫(#1019):resolver
          是可选键——老后端不给时按「未配置」显示,缺键不白屏。 */}
      <div className={SECTION}>
        <span className="text-xs font-medium text-zinc-300">{t("result.observable.resolver")}</span>
        {!keyInfo?.resolver?.configured && (
          <div className="ml-3 mt-1 text-xs text-muted-foreground">
            {t("result.observable.resolverEmpty")}
          </div>
        )}
      </div>

      {/* 相关键:切法一只有「它属于的注册域」(subdomain-of);为空不显示这一段,
          查询失败(修批 P2-1)出「暂时取不到」一行。修批 P2-4:没有 handler 时
          键是纯文本 span——没有动作的按钮不该可聚焦(ResultTable 注释里
          「缺省不可点」的 DOM 兑现)。 */}
      {(related.length > 0 || lookup === "failed") && (
        <div className={SECTION}>
          <span className="text-xs font-medium text-zinc-300">{t("result.related.title")}</span>
          {lookup === "failed" ? (
            <div className="ml-3 mt-1 text-xs text-muted-foreground">
              {t("result.related.unavailable")}
            </div>
          ) : (
            <div className="ml-3 mt-1 space-y-1">
              {related.map((rel) => (
                <div key={`${rel.relation}:${rel.value}`} className="flex items-center gap-2 text-xs">
                  <span className="text-muted-foreground">{t(RELATION_LABEL_KEYS[rel.relation])}</span>
                  {onRelatedKeyQuery ? (
                    <button
                      type="button"
                      onClick={() => onRelatedKeyQuery(rel.value)}
                      className="min-h-6 rounded px-1 font-mono text-zinc-300 transition-colors hover:text-emerald-400 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
                    >
                      {rel.value}
                    </button>
                  ) : (
                    <span className="font-mono text-zinc-300">{rel.value}</span>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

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
