import { useEffect, useId, useRef, useState } from "react";
import {
  lookupRelated,
  type ApiError, type RelatedGroup, type RelatedItem, type RelatedLookupResponse,
} from "../api";
import { useI18n } from "../i18n";
import { detailBlockSection } from "./detailBlockStyles";
import type { ResultKind } from "./resultKinds";
import { KEY_TYPE_LABEL_KEYS } from "./keyTypes";
import {
  cacheRelatedFailed, clearRelatedFailed, getRelatedCache, setRelatedCache,
} from "./relatedCache";
import { getReverseCooldown, setReverseCooldown } from "./reverseLookup";

// #1055 R3:详情面板共用的「关系」段(IP / 域名 · URL / 哈希面板同一组件;
// 本票只接入 IpDetailPanel,面板合并旧「关联项」段归 R4)。数据源
// GET /api/lookup/related(概览一次给全部组;单组翻页带 kind)。
// 交互先例照本仓 ReverseLookupSection.tsx(共享 429 冷却、翻页去重、
// 翻页失败不清已有条目)与 OpenCTI 的小表画法(类型标记 + 浅色次要信息)。
// 设计口径:关系只陈述「见过」,没有数据不说「干净」(#1246:行内空态统一「未查询到关联数据」)
// (设计稿 §7 三种空态;display-references 第一节:带方向的小表、不画图)。

// 429 冷却与两个反查端点共用同一个模块级记账(reverseLookup.ts):三者共享
// 后端匿名 6 次/分钟限流桶,同页多段各记各的会连着撞。

type Phase = "loading" | "ok" | "failed" | "ratelimited";

const ITEM_MAX = 40; // 目标值超 40 字符截断,title 放全文

const ITEM_BUTTON =
  "min-h-6 rounded px-1 text-left font-mono text-zinc-300 transition-colors hover:text-emerald-400 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring";

// kind → i18n 键。四个详情面板共用,9 种 kind 全备齐(不能只写 IP 的 3 种;
// 未知 kind 兜底显示原串不崩)。
const KIND_LABEL_KEYS: Record<string, string> = {
  "resolved-by": "result.relations.kinds.resolvedBy",
  "urls-at": "result.relations.kinds.urlsAt",
  "family": "result.relations.kinds.family",
  "subdomain-of": "result.relations.kinds.subdomainOf",
  "hosted-on": "result.relations.kinds.hostedOn",
  "resolves-to": "result.relations.kinds.resolvesTo",
  "alias": "result.relations.kinds.alias",
  "subdomains": "result.relations.kinds.subdomains",
  "aliased-by": "result.relations.kinds.aliasedBy",
};

// relation 动词 → i18n 键;未知动词回退原串。
const VERB_LABEL_KEYS: Record<string, string> = {
  "resolves-to": "result.relations.verbs.resolvesTo",
  "hosted-on": "result.relations.verbs.hostedOn",
  "subdomain-of": "result.relations.verbs.subdomainOf",
  "same-family": "result.relations.verbs.sameFamily",
};

// 来源显示:解析器 / 写法算出两类给固定文案,其余源名原样展示。
const SOURCE_RESOLVER = "ip-radar:resolver";
const SOURCE_DERIVED = new Set(["ip-radar:psl", "ip-radar:url"]);

// 回应形状校验(防崩守卫):缺键、非对象、groups 非数组、组缺 kind/status/
// items 都判不合法 → 当失败处理,绝不把坏形状带进渲染抛错进 ErrorBoundary。
function isValidRelatedResponse(v: unknown): v is RelatedLookupResponse {
  if (typeof v !== "object" || v === null) return false;
  const groups = (v as { groups?: unknown }).groups;
  if (!Array.isArray(groups)) return false;
  return groups.every((g) =>
    typeof g === "object" && g !== null
    && typeof (g as RelatedGroup).kind === "string"
    && typeof (g as RelatedGroup).status === "string"
    && Array.isArray((g as RelatedGroup).items),
  );
}

// 单组状态文案(#1055 设计稿 §7 三种空态,优先级从上到下,命中即止)。
// 返回 null = 有条目 / 正常列表态。
function groupStatusMsg(
  first: RelatedGroup, items: RelatedItem[],
): { key: string; vars?: Record<string, string | number> } | null {
  if (first.status === "blocked") {
    return { key: "result.relations.status.blocked", vars: { total: first.total ?? 0 } };
  }
  if (first.status === "off") return { key: "result.relations.status.off" };
  if (first.status === "invalid" || first.status === "loading"
    || first.status === "pending" || first.status === "not_built") {
    return { key: "result.relations.status.notReady" };
  }
  if (first.status === "not_applicable") return { key: "result.relations.status.noSource" };
  if ((first.status === "ok" || first.status === "partial")
    && items.length === 0 && (first.total ?? 0) === 0) {
    // 有这类数据但没有一条指向它——行内统一「未查询到关联数据」,不说「干净」「安全」
    return { key: "result.relations.status.nonePointHere" };
  }
  if (first.status === "ok" && (first.total ?? 0) > 0
    && first.returned === 0 && items.length === 0) {
    return { key: "result.relations.status.selfOnly" };
  }
  return null;
}

// 单组翻页的在途/出错状态:loading 只体现在按钮(disabled + aria-busy),
// 出错行(role="status")带重试,重发同一页 offset。两者都按组下标独立保存,
// 多组并发翻页互不覆盖(评审 R3 P2-2)。
type PageErr = { kind: "failed" | "ratelimited"; seconds: number };

export function RelationsSection(props: {
  queryKey: string;
  kind: ResultKind;
  onRelatedKeyQuery?: (key: string) => void;
}) {
  // queryKey 原位切换(父面板不卸载本段直接换查询对象)时用 React key 干净
  // 重挂:零旧状态、零在途请求串台,缓存态随新 key 的初值重新读取
  // (评审 R3 P2-3;导出签名不变,卸载时 Inner 的 cancelled 旗标仍拦旧请求回写)。
  return <RelationsSectionInner key={props.queryKey} {...props} />;
}

function RelationsSectionInner({ queryKey, kind, onRelatedKeyQuery }: {
  queryKey: string;
  kind: ResultKind;
  onRelatedKeyQuery?: (key: string) => void;
}) {
  const { t } = useI18n();
  const titleId = useId();
  // 状态按 queryKey 驱动(组件随行展开挂载):初值先查缓存,命中不发网。
  const [phase, setPhase] = useState<Phase>(() => {
    const hit = getRelatedCache(queryKey);
    return hit === undefined ? "loading" : hit === "failed" ? "failed" : "ok";
  });
  const [groupPages, setGroupPages] = useState<RelatedGroup[][]>(() => {
    const hit = getRelatedCache(queryKey);
    return hit !== undefined && hit !== "failed" ? hit.groups.map((g) => [g]) : [];
  });
  const [seconds, setSeconds] = useState(0); // 首屏 429 展示的等待秒数
  const [paging, setPaging] = useState<ReadonlySet<number>>(() => new Set()); // 正在翻页的组下标集合
  const [pageErr, setPageErr] = useState<Record<number, PageErr>>({});
  // 同一段同一时刻只许一个首屏请求;每组各自独立在途锁(连点不发第二次)
  const inFlight = useRef(false);
  const pageInFlight = useRef(new Set<number>());

  const load = async () => {
    if (inFlight.current) return;
    // 发请求前先看共享冷却:没到期不发,直接显示限流句
    const cd = getReverseCooldown();
    if (cd > 0) {
      setSeconds(cd);
      setPhase("ratelimited");
      return;
    }
    inFlight.current = true;
    setPhase("loading");
    try {
      const resp = await lookupRelated(queryKey);
      if (!isValidRelatedResponse(resp)) {
        // 坏形状当失败:不写成功缓存、不抛错进 ErrorBoundary
        cacheRelatedFailed(queryKey);
        setPhase("failed");
        return;
      }
      setRelatedCache(queryKey, resp);
      setGroupPages(resp.groups.map((g) => [g]));
      setPhase("ok");
    } catch (e) {
      const err = e as ApiError;
      if (err?.status === 429) {
        // 信封没带 retry_after 时冷却仍写 60 秒,文案用「请一分钟后再试」那句
        setReverseCooldown(err.retry_after ?? 60);
        setSeconds(err.retry_after ?? 0);
        setPhase("ratelimited");
      } else {
        cacheRelatedFailed(queryKey);
        setPhase("failed");
      }
    } finally {
      inFlight.current = false;
    }
  };

  const retry = () => {
    clearRelatedFailed(queryKey); // 失败记账不清,10 秒内重试会被缓存拦住
    void load();                  // load 里仍先检查共享冷却,未到期继续显示剩余秒数
  };

  // 挂载即取(缓存未命中时)。发请求挪到微任务(effect 体内同步 setState 会
  // 级联渲染,react-hooks/set-state-in-effect 拦;ReverseLookupSection 同法)。
  useEffect(() => {
    if (getRelatedCache(queryKey) !== undefined) return; // 缓存命中:初值已就绪
    let alive = true;
    void Promise.resolve().then(() => {
      if (alive) void load();
    });
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [queryKey]);

  // 只清 / 只写指定组的错误,别的组的错误原样保留
  const clearPageErr = (gi: number) =>
    setPageErr((prev) => {
      if (!(gi in prev)) return prev;
      const next = { ...prev };
      delete next[gi];
      return next;
    });

  // 单组翻页:offset = 本页 offset + 本页 limit(后端「排除自己」在切页之后
  // 才做的口径与反查不同,这里没有排除,但同用 offset+limit 推进,limit 显式
  // 传 20——不传时后端匿名默认回 50)。
  const loadPage = async (gi: number) => {
    if (pageInFlight.current.has(gi)) return;
    const pages = groupPages[gi];
    const first = pages[0];
    const last = pages[pages.length - 1];
    const offset = (last.offset ?? 0) + (last.limit ?? 20);
    const cd = getReverseCooldown();
    if (cd > 0) {
      setPageErr((prev) => ({ ...prev, [gi]: { kind: "ratelimited", seconds: cd } }));
      return;
    }
    pageInFlight.current.add(gi);
    setPaging((prev) => new Set(prev).add(gi));
    clearPageErr(gi);
    try {
      const resp = await lookupRelated(queryKey, { kind: first.kind, offset, limit: 20 });
      if (!isValidRelatedResponse(resp) || resp.groups.length === 0) {
        setPageErr((prev) => ({ ...prev, [gi]: { kind: "failed", seconds: 0 } }));
        return;
      }
      setGroupPages((prev) => prev.map((p, i) => (i === gi ? [...p, resp.groups[0]] : p)));
      clearPageErr(gi);
    } catch (e) {
      const err = e as ApiError;
      if (err?.status === 429) {
        setReverseCooldown(err.retry_after ?? 60);
        setPageErr((prev) => ({ ...prev, [gi]: { kind: "ratelimited", seconds: err.retry_after ?? 0 } }));
      } else {
        setPageErr((prev) => ({ ...prev, [gi]: { kind: "failed", seconds: 0 } }));
      }
    } finally {
      pageInFlight.current.delete(gi);
      setPaging((prev) => {
        if (!prev.has(gi)) return prev;
        const next = new Set(prev);
        next.delete(gi);
        return next;
      });
    }
  };

  const renderItem = (it: RelatedItem) => {
    const arrow = it.direction === "out" ? "→" : "←";
    const dirTitle = it.direction === "out"
      ? t("result.relations.dirOut")
      : t("result.relations.dirIn");
    const verbKey = VERB_LABEL_KEYS[it.relation];
    const typeKey = KEY_TYPE_LABEL_KEYS[it.target.type];
    const short = it.target.value.length > ITEM_MAX
      ? it.target.value.slice(0, ITEM_MAX) + "…"
      : it.target.value;
    const sourceKey = it.source === SOURCE_RESOLVER
      ? "result.relations.source.resolver"
      : SOURCE_DERIVED.has(it.source) ? "result.relations.source.derived" : null;
    const meta = (
      <>
        {(it.first_seen !== undefined && it.last_seen !== undefined) ? (
          <span className="text-zinc-400">
            {" · "}{t("result.observable.resolverColFirstSeen")} {it.first_seen}
            {" → "}{t("result.observable.resolverColLastSeen")} {it.last_seen}
          </span>
        ) : it.last_seen !== undefined ? (
          <span className="text-zinc-400">{" · "}{t("result.reverse.lastSeen", { date: it.last_seen })}</span>
        ) : it.first_seen !== undefined ? (
          <span className="text-zinc-400">{" · "}{t("result.observable.resolverColFirstSeen")} {it.first_seen}</span>
        ) : null}
        {it.current === true && (
          <span className="text-zinc-400">{" · "}{t("result.observable.resolverGroupCurrent")}</span>
        )}
        {it.observations !== undefined && it.observations > 0 && (
          <span className="text-zinc-400">{" · "}{t("result.relations.observations", { n: it.observations })}</span>
        )}
      </>
    );
    const label = (
      <>
        <span title={dirTitle}>
          <span aria-hidden="true">{arrow}</span>{" "}
          {verbKey ? t(verbKey) : it.relation}
        </span>{" "}
        <span className="text-zinc-400">{typeKey ? t(typeKey) : it.target.type}</span>{" "}
        <span title={it.target.value}>{short}</span>
        <span className="text-zinc-400">{" · "}{sourceKey ? t(sourceKey) : it.source}</span>
        {meta}
      </>
    );
    return (
      // key 与 renderGroup 的去重口径一致(含 it.source)再叠加方向,多源同
      // 目标时键不碰撞(评审 R3 P1-1)
      <li key={`${it.source}\u0000${it.direction}\u0000${it.target.type}\u0000${it.target.value}`}>
        {onRelatedKeyQuery ? (
          <button type="button" className={ITEM_BUTTON} onClick={() => onRelatedKeyQuery(it.target.value)}>
            {label}
          </button>
        ) : (
          <span className="font-mono text-zinc-300">{label}</span>
        )}
      </li>
    );
  };

  const renderGroup = (pages: RelatedGroup[], gi: number) => {
    const first = pages[0];
    const last = pages[pages.length - 1];
    const kindLabel = KIND_LABEL_KEYS[first.kind] ? t(KIND_LABEL_KEYS[first.kind]) : first.kind;
    const title = first.total !== undefined ? `${kindLabel} · ${first.total}` : kindLabel;
    // 各页拼接按「来源 + 目标类型 + 目标值」去重:同一份证据不列两遍
    const seen = new Set<string>();
    const items = pages.flatMap((p) => p.items).filter((it) => {
      const k = `${it.source}\u0000${it.target.type}\u0000${it.target.value}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
    const statusMsg = groupStatusMsg(first, items);
    // 「再看更多」:还有 N 条才出现(rem 不为负;末页 limit 越过 total 时夹 0)
    const rem = Math.max(0, (last.total ?? 0) - (last.offset ?? 0) - (last.limit ?? 20));
    const canMore = (first.status === "ok" || first.status === "partial")
      && last.returned > 0 && rem > 0;
    const anyPartial = pages.some((p) => p.status === "partial");
    const totalChanged = pages.some((p, i) => i > 0 && p.total !== first.total);
    return (
      <div key={`${first.kind}@${gi}`} data-testid={`relations-group-${gi}`}>
        <div className="font-medium text-zinc-400">{title}</div>
        {statusMsg ? (
          <div className="ml-3 mt-1 text-muted-foreground">
            {t(statusMsg.key, statusMsg.vars)}
          </div>
        ) : (
          <ul aria-label={title} className="ml-3 mt-1 space-y-0.5">
            {items.map(renderItem)}
          </ul>
        )}
        {first.kind === "resolved-by" && items.length > 0 && (
          <div className="text-muted-foreground">{t("result.relations.sharedHost")}</div>
        )}
        {anyPartial && (
          <div className="text-muted-foreground">{t("result.relations.status.partial")}</div>
        )}
        {totalChanged && (
          <div className="text-muted-foreground">{t("result.reverse.totalChanged")}</div>
        )}
        {canMore && (
          <button
            type="button"
            onClick={() => void loadPage(gi)}
            disabled={paging.has(gi)}
            aria-busy={paging.has(gi) || undefined}
            className="mt-1 min-h-6 rounded-md border border-zinc-700 px-2 text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring disabled:opacity-60"
          >
            {t("result.relations.more", { n: rem })}
          </button>
        )}
        {/* 翻页失败 / 429:已有条目不清,单组状态行出在按钮下面(重发同一页) */}
        {pageErr[gi] && (
          <div role="status" className="text-muted-foreground">
            {pageErr[gi].kind === "ratelimited"
              ? pageErr[gi].seconds > 0
                ? t("result.reverse.rateLimited", { seconds: pageErr[gi].seconds })
                : t("result.reverse.rateLimitedNoWait")
              : t("result.relations.failed")}
            {" "}
            <button
              type="button"
              onClick={() => void loadPage(gi)}
              className="min-h-6 rounded px-1 text-zinc-300 transition-colors hover:text-emerald-400 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
            >
              {t("result.reverse.retry")}
            </button>
          </div>
        )}
      </div>
    );
  };

  return (
    <section aria-labelledby={titleId} className={detailBlockSection(kind)}>
      <h4 id={titleId} className="text-xs font-medium text-zinc-300">{t("result.relations.title")}</h4>
      <div className="ml-3 mt-1 space-y-1 text-xs">
        {phase === "loading" && (
          <div>
            <span role="status" className="text-muted-foreground">{t("result.reverse.loading")}</span>
          </div>
        )}
        {phase === "ratelimited" && (
          <div role="status" className="text-muted-foreground">
            {seconds > 0
              ? t("result.reverse.rateLimited", { seconds })
              : t("result.reverse.rateLimitedNoWait")}
            {" "}
            <button
              type="button"
              onClick={retry}
              className="min-h-6 rounded px-1 text-zinc-300 transition-colors hover:text-emerald-400 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
            >
              {t("result.reverse.retry")}
            </button>
          </div>
        )}
        {phase === "failed" && (
          <div role="status" className="text-muted-foreground">
            {t("result.relations.failed")}{" "}
            <button
              type="button"
              onClick={retry}
              className="min-h-6 rounded px-1 text-zinc-300 transition-colors hover:text-emerald-400 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
            >
              {t("result.reverse.retry")}
            </button>
          </div>
        )}
        {phase === "ok" && groupPages.map((pages, gi) => renderGroup(pages, gi))}
      </div>
      {/* 段底固定声明(#1246 定稿):关系为观测到的关联线索,不构成恶意结论 */}
      <div className="mt-1 text-xs text-muted-foreground">{t("result.relations.note")}</div>
    </section>
  );
}
