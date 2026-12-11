import { useEffect, useId, useRef, useState } from "react";
import {
  lookupByDomain, lookupByFamily,
  type ApiError, type ReverseLookupResponse, type ReverseItem,
} from "../api";
import { useI18n } from "../i18n";
import { KEY_TYPE_LABEL_KEYS } from "./keyTypes";
import { getReverseCooldown, nextOffset, remaining, setReverseCooldown } from "./reverseLookup";

// #1033 K3:详情面板里的反查段(主域名一段 + 家族名一段)。
// 交互照 OpenCTI StixCyberObservableIndicators.jsx:133-204(标题是一句说明、
// 列表整行可点、带类型标记与浅色次要信息)与 pentagi data-table.tsx:845-855
// (「已显示 X 条,共 N 条」计数句、无更多时按钮不出现)。段落外框颜色由面板
// 经 sectionClass 传入(组件不写死颜色;--kind-* 变量在 B1 分支才有,基线没有)。
// 匿名限流 6 次/分钟(backend/_ratelimit.py REVERSE_ANON),所以不自动取:
// 主域名模式等「查看」,家族模式由面板的家族名 chip 点开(chip 点击即用户意图)。

type Phase = "idle" | "loading" | "ok" | "failed" | "ratelimited";

const ITEM_MAX = 40; // 查询对象超 40 字符截断,title 放全文

const ITEM_BUTTON =
  "min-h-6 rounded px-1 text-left font-mono text-zinc-300 transition-colors hover:text-emerald-400 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring";

export function ReverseLookupSection({ mode, entry, exclude, sectionClass, onRelatedKeyQuery, id }: {
  mode: "domain" | "family";
  // 主域名模式 = 当 q 传当前行的 r.key;家族模式 = 当 name 传 chip 的原串
  entry: string;
  exclude: string;
  sectionClass: string;
  onRelatedKeyQuery?: (key: string) => void;
  // 家族段的 DOM id(面板的家族名 chip 用 aria-controls 指向它;#1033 K3)
  id?: string;
}) {
  const { t } = useI18n();
  const titleId = useId();
  const [phase, setPhase] = useState<Phase>(mode === "family" ? "loading" : "idle");
  const [pages, setPages] = useState<ReverseLookupResponse[]>([]);
  const [seconds, setSeconds] = useState(0); // 429 展示的等待秒数
  // 重试要重发的 offset:失败发生在哪一页,重试就重发哪一页(首屏失败 = 0)
  const attemptOffset = useRef(0);
  // 同一段同一时刻只许一个在途请求(连点不发第二次)
  const inFlight = useRef(false);

  const load = async (offset: number) => {
    if (inFlight.current) return;
    // 发请求前先看冷却:没到期不发,直接显示 429 那句(桶按访问者 IP 算)
    const cd = getReverseCooldown();
    if (cd > 0) {
      setSeconds(cd);
      attemptOffset.current = offset;
      setPhase("ratelimited");
      return;
    }
    inFlight.current = true;
    attemptOffset.current = offset;
    setPhase("loading");
    try {
      const resp = mode === "domain"
        ? await lookupByDomain(entry, { offset, exclude })
        : await lookupByFamily(entry, { offset, exclude });
      setPages((prev) => [...prev, resp]);
      setPhase("ok");
    } catch (e) {
      const err = e as ApiError;
      if (err?.status === 429) {
        setReverseCooldown(err.retry_after ?? 60);
        // 信封没带 retry_after 时冷却仍写 60 秒,文案用「请一分钟后再试」那句
        setSeconds(err.retry_after ?? 0);
        setPhase("ratelimited");
      } else {
        setPhase("failed");
      }
    } finally {
      inFlight.current = false;
    }
  };

  // 家族模式:面板点 chip 挂上来的,挂载即取第一页;主域名模式等「查看」。
  // 条件挂载(面板只在 openFamily 非空时渲染本组件)→ 只跑一次。发请求挪
  // 到微任务里(effect 体内同步 setState 会级联渲染,react-hooks/
  // set-state-in-effect 拦;初值 phase 已是 loading,不依赖这次同步置态)。
  useEffect(() => {
    if (mode !== "family") return;
    let alive = true;
    void Promise.resolve().then(() => {
      if (alive) void load(0);
    });
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const first = pages[0];
  const last = pages[pages.length - 1];
  const title = mode === "family"
    ? t("result.reverse.family.title", { name: entry })
    : t(first ? "result.reverse.domain.titleNamed" : "result.reverse.domain.title",
        first ? { name: first.group.name ?? entry } : {});

  // ok / partial:条目按来源分组(组序 = 首次出现序;计数取 sources[] 同名项的 count)
  const items = pages.flatMap((p) => p.items);
  const sourceOrder: string[] = [];
  for (const it of items) if (!sourceOrder.includes(it.source)) sourceOrder.push(it.source);
  const countOf = (src: string): number | undefined => {
    for (const p of pages) {
      const s = p.sources.find((x) => x.source === src);
      if (s && s.count !== undefined) return s.count;
    }
    return undefined;
  };
  const shown = pages.reduce((n, p) => n + p.returned, 0);
  const total = first?.total ?? 0;
  const notBuiltNames = first?.sources.filter((s) => !s.indexed).map((s) => s.source) ?? [];
  const pslMismatch = first?.psl_version?.index_matches_current === false;

  const renderItem = (it: ReverseItem) => {
    const short = it.key.length > ITEM_MAX ? it.key.slice(0, ITEM_MAX) + "…" : it.key;
    const label = (
      <>
        <span className="text-zinc-400">{t(KEY_TYPE_LABEL_KEYS[it.key_type])}</span>{" "}
        <span title={it.key}>{short}</span>
        {it.last_seen !== "" && (
          <span className="text-zinc-400">{" · "}{t("result.reverse.lastSeen", { date: it.last_seen })}</span>
        )}
        <span className="text-zinc-400">{" · "}{it.source}</span>
      </>
    );
    return (
      <li key={it.key}>
        {onRelatedKeyQuery ? (
          <button type="button" className={ITEM_BUTTON} onClick={() => onRelatedKeyQuery(it.key)}>
            {label}
          </button>
        ) : (
          <span className="font-mono text-zinc-300">{label}</span>
        )}
      </li>
    );
  };

  return (
    <section id={id} aria-labelledby={titleId} className={sectionClass}>
      <h4 id={titleId} className="text-xs font-medium text-zinc-300">{title}</h4>

      {phase === "idle" && (
        <div className="ml-3 mt-1">
          <button
            type="button"
            onClick={() => void load(0)}
            className="min-h-6 rounded-md border border-zinc-700 px-2 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
          >
            {t("result.reverse.show")}
          </button>
        </div>
      )}

      {phase === "loading" && (
        <div className="ml-3 mt-1 flex items-center gap-2">
          {mode === "domain" && (
            <button
              type="button"
              disabled
              aria-busy="true"
              onClick={() => void load(0)}
              className="min-h-6 rounded-md border border-zinc-700 px-2 text-xs text-zinc-300"
            >
              {t("result.reverse.show")}
            </button>
          )}
          <span role="status" className="text-xs text-muted-foreground">{t("result.reverse.loading")}</span>
        </div>
      )}

      {phase === "ratelimited" && (
        <div className="ml-3 mt-1 text-xs text-muted-foreground">
          {seconds > 0
            ? t("result.reverse.rateLimited", { seconds })
            : t("result.reverse.rateLimitedNoWait")}
          {" "}
          <button
            type="button"
            onClick={() => void load(attemptOffset.current)}
            className="min-h-6 rounded px-1 text-xs text-zinc-300 transition-colors hover:text-emerald-400 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
          >
            {t("result.reverse.retry")}
          </button>
        </div>
      )}

      {phase === "failed" && (
        <div className="ml-3 mt-1 text-xs text-muted-foreground">
          {t("result.reverse.failed")}{" "}
          <button
            type="button"
            onClick={() => void load(attemptOffset.current)}
            className="min-h-6 rounded px-1 text-xs text-zinc-300 transition-colors hover:text-emerald-400 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
          >
            {t("result.reverse.retry")}
          </button>
        </div>
      )}

      {phase === "ok" && first && (
        <div className="ml-3 mt-1 space-y-1 text-xs">
          {first.status === "excluded" && (
            <div className="text-muted-foreground">{t("result.reverse.excluded", { name: entry })}</div>
          )}
          {first.status === "no_domain" && (
            <div className="text-muted-foreground">{t("result.reverse.noDomain")}</div>
          )}
          {first.status === "blocked" && (
            <div className="text-muted-foreground">{t("result.reverse.blocked", { total: first.total })}</div>
          )}
          {first.status === "not_built" && (
            <div className="text-muted-foreground">{t("result.reverse.notBuilt")}</div>
          )}

          {(first.status === "ok" || first.status === "partial") && total === 0 && (
            <div className="text-muted-foreground">{t("result.reverse.empty")}</div>
          )}
          {(first.status === "ok" || first.status === "partial") && total > 0 && first.returned === 0 && (
            <div className="text-muted-foreground">{t("result.reverse.selfOnly")}</div>
          )}

          {(first.status === "ok" || first.status === "partial") && items.length > 0 && (
            <>
              <ul aria-label={title} className="space-y-1">
                {sourceOrder.map((src) => {
                  const n = countOf(src);
                  return (
                    <li key={src}>
                      <div className="font-medium text-zinc-400">
                        {src}
                        {n !== undefined && (
                          <span className="text-zinc-400">{" · "}{t("result.reverse.sourceCount", { n })}</span>
                        )}
                      </div>
                      <ul className="ml-3 space-y-0.5">{items.filter((it) => it.source === src).map(renderItem)}</ul>
                    </li>
                  );
                })}
              </ul>
              <div className="text-muted-foreground">{t("result.reverse.shown", { shown, total })}</div>
            </>
          )}

          {first.status === "partial" && notBuiltNames.length > 0 && (
            <div className="text-muted-foreground">
              {t("result.reverse.partialSources", { names: notBuiltNames.join(", ") })}
            </div>
          )}
          {pslMismatch && (
            <div className="text-muted-foreground">{t("result.reverse.pslMismatch")}</div>
          )}
          {first.status === "partial" && notBuiltNames.length === 0 && !pslMismatch && (
            <div className="text-muted-foreground">{t("result.reverse.partialDropped")}</div>
          )}

          {/* 再取一页:还有 N 条才出现;上一页回了 0 条就收起(排除自己后可能空页) */}
          {last && last.returned > 0 && remaining(last) > 0 && (
            <button
              type="button"
              onClick={() => void load(nextOffset(last))}
              className="min-h-6 rounded-md border border-zinc-700 px-2 text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
            >
              {t("result.reverse.more", { n: remaining(last) })}
            </button>
          )}
        </div>
      )}
    </section>
  );
}
