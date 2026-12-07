import { useCallback, useEffect, useMemo, useState } from "react";
import { useI18n } from "../i18n";
import { Modal } from "../components/Modal";
import OpsReportView, { StatusChip } from "../components/OpsReportView";
import {
  listOpsPackages, readOpsPackage, readOpsPrecedent,
  isUnauthorized,
  type OpsPackageInfo,
} from "../api";
import { opsErrorText } from "./opsErrorText";
import { relTime } from "./opsTable";
import { nameInfo, reportStatus, headlineConclusion, headlineTier, legacyStatus } from "./opsReport";
import { SectionHead } from "./OpsSectionHead";
import { useArrivalNow } from "./useArrivalNow";

// 报告列表 + 报告详情(档案页改造第 1 步,brief §A/§B):
// 列表 = 结构化筛选(Filter Params 形:类型/状态闭集 chips,自由文本只留判例检索)
// + 按月分组(组头计数如实 G-05,组内新在前)+ 状态点行(Woodpecker 行式:状态点 +
// 主列 + 结论一句 + 行元数据;整行真路由链接,D-16 ≥24px)。详情 = OpsReportView
// (内容真源 report-content-spec.md);真路由 ?report=<name>(useAdminRoute 解析,
// 刷新可回;返回清参数)。只读面零写路径;空态给下一步(B3:去轮次页)。

type TypeFilter = "all" | "health" | "discover";
// #961 修批第 2 条:状态词统一三档——全部 / 不用管 / 看一眼 / 要你裁 / 失败;
// 推不出(unknown)与旧格式(old)不进筛选闭集,只在「全部」里显。
type StatusFilter = "all" | "ignore" | "look" | "ruling" | "failed";

const TYPE_KEYS: Record<TypeFilter, string> = {
  all: "ops.pkgs.filterAll", health: "ops.pkgs.typeHealth", discover: "ops.pkgs.typeDiscover",
};
const STATUS_KEYS: Record<StatusFilter, string> = {
  all: "ops.pkgs.filterAll", ignore: "ops.pkgs.statusIgnore",
  look: "ops.pkgs.statusLook", ruling: "ops.pkgs.statusRuling", failed: "ops.pkgs.statusFailed",
};

// chips 闭集组(结构化筛选;映射表 Filter Params 形)
function FilterChips<T extends string>({ label, value, keys, onChange }: {
  label: string; value: T; keys: Record<T, string>; onChange: (v: T) => void;
}) {
  const { t } = useI18n();
  return (
    <div role="group" aria-label={label} className="flex items-center gap-1">
      <span className="text-xs text-muted-foreground">{label}</span>
      {(Object.keys(keys) as T[]).map((v) => (
        <button
          key={v}
          type="button"
          aria-pressed={value === v}
          onClick={() => onChange(v)}
          className={`inline-flex h-6 items-center rounded-full border px-2.5 text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
            value === v
              ? "border-emerald-500/60 bg-emerald-500/10 text-emerald-400"
              : "border-zinc-700 text-zinc-400 hover:text-zinc-200"
          }`}
        >
          {t(keys[v])}
        </button>
      ))}
    </div>
  );
}

function MonthGroup({ label, count, open, onToggle, children }: {
  label: string; count: number; open: boolean; onToggle: () => void; children: React.ReactNode;
}) {
  return (
    <li>
      {/* 组头计数如实(G-05);可折叠,缺省最近两月展开(折叠是呈现层,证据在文件里) */}
      <button
        type="button"
        aria-expanded={open}
        onClick={onToggle}
        className="flex min-h-7 w-full items-baseline gap-x-2 px-4 py-1.5 text-left text-xs font-medium text-zinc-300 transition-colors hover:text-zinc-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        <span aria-hidden className="text-muted-foreground">{open ? "▾" : "▸"}</span>
        {label}
        <span className="text-muted-foreground">({count})</span>
      </button>
      {open && <ul className="divide-y divide-zinc-800/60">{children}</ul>}
    </li>
  );
}

export default function OpsPackagesSection({ onUnauthorized, roundTick, detailName, onDetailChange, onGoRounds, onCount }: {
  onUnauthorized: () => void;
  roundTick: number; // 轮次收口(done/failed/cancelled)时 +1 → 重拉列表
  /** 真路由:?report=<name>(null = 列表态);解析归 useAdminRoute */
  detailName: string | null;
  onDetailChange: (name: string | null) => void;
  /** 空态下一步(B3):去轮次页 */
  onGoRounds: () => void;
  /** 档案视图切换计数(#961 第 1 条):列表面 = 包数;详情态无行集 = null */
  onCount?: (n: number | null) => void;
}) {
  const { t } = useI18n();
  const [packages, setPackages] = useState<OpsPackageInfo[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  // 相对时间基准 = 列表抵达时刻(#149;useArrivalNow,Date.now 不入 render)
  const [now, markArrived] = useArrivalNow();
  const [detailText, setDetailText] = useState<string | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState<TypeFilter>("all");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  // 月分组折叠态(键 = YYYY-MM;缺省:null = 「最近两月展开」,点过才有显式态)
  const [closedMonths, setClosedMonths] = useState<Set<string>>(new Set());
  // #961 评审 P1-1:显式打开过的月份(openMonths 只含过滤后前两组,第三个月起
  // 不在缺省集里,点组头必须写显式态,否则永远打不开——变起来不塌)
  const [openedMonths, setOpenedMonths] = useState<Set<string>>(new Set());
  // 判例全文弹窗(报告内引用可点)
  const [precName, setPrecName] = useState<string | null>(null);
  const [precText, setPrecText] = useState<string | null>(null);
  const [precError, setPrecError] = useState<string | null>(null);

  const failWith = (set: (s: string) => void, fallback: string) => (e: unknown) => {
    if (isUnauthorized(e)) { onUnauthorized(); return; }
    set(opsErrorText(t, e, fallback));
  };

  const load = useCallback(async () => {
    setListError(null);
    try {
      setPackages(await listOpsPackages());
      markArrived();
    } catch (e) {
      failWith(setListError, t("ops.pkgs.loadFailed"))(e);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [t, onUnauthorized, markArrived]);

  // 挂载 + 轮次收口(roundTick)重拉
  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { load(); }, [load, roundTick]);

  // 档案视图切换计数(#961 第 1 条;G-05 如实,加载中 = null 不显数;详情态无行集)
  useEffect(() => { onCount?.(detailName ? null : packages?.length ?? null); }, [detailName, packages, onCount]);

  // #961 评审 P2-2:只改路由态,拉取全交 effect(双拉且无守卫:点一次拉一次,
  // 慢网下迟到响应可盖到后打开的报告上)
  const openDetail = (name: string) => { onDetailChange(name); };
  // 真路由驱动:props.detailName 变化(前进/后退/刷新)→ 清详情态并拉全文
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setDetailText(null); setDetailError(null);
    if (detailName == null) return;
    let dead = false;
    readOpsPackage(detailName)
      .then((x) => { if (!dead) setDetailText(x); })
      .catch((e) => { if (!dead) failWith(setDetailError, t("ops.pkgs.loadFailed"))(e); });
    return () => { dead = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [detailName]);

  const openPrecedent = (name: string) => {
    setPrecName(name); setPrecText(null); setPrecError(null);
    readOpsPrecedent(name)
      .then(setPrecText)
      .catch(failWith(setPrecError, t("ops.prec.loadFailed")));
  };

  // 筛选(结构化闭集):类型从文件名推;状态从 headline 推(opsReport.reportStatus;
  // 推不出/旧格式只在「全部」里)
  const filtered = useMemo(() => (packages ?? []).filter((p) => {
    const info = nameInfo(p.name);
    if (typeFilter !== "all" && info.type !== typeFilter) return false;
    if (statusFilter !== "all") {
      const st = reportStatus(p);
      if (st !== statusFilter) return false;
    }
    return true;
  }), [packages, typeFilter, statusFilter]);

  // 按月分组(组内新在前 = 列表原序;组键序 = 新月在前)
  const groups = useMemo(() => {
    const m = new Map<string, OpsPackageInfo[]>();
    for (const p of filtered) {
      const k = p.name.slice(0, 7); // YYYY-MM(日期前缀文件名;不合形归 —)
      if (!/^\d{4}-\d{2}$/.test(k)) continue;
      const arr = m.get(k) ?? [];
      arr.push(p);
      m.set(k, arr);
    }
    return [...m.entries()];
  }, [filtered]);
  const openMonths = useMemo(() => new Set(groups.slice(0, 2).map(([k]) => k)), [groups]);

  // 筛选生效(P2-E,G-05):节头计数 = 渲染行数;无筛选 = 包总数(计数属列表面,
  // 详情态无行集可数 = null;加载中 = null 不显数)
  const anyFilter = typeFilter !== "all" || statusFilter !== "all";
  const listCount = packages == null ? null : anyFilter ? filtered.length : packages.length;

  const title = (
    // 票 #149:节头计数(报告 N 个)属列表面;详情态无行集可数,不带计数
    <SectionHead title={t("ops.pkgs.title")} count={detailName ? null : listCount}>
      {/* 裸文字链接 → 描边按钮(票 #147;硬规④) */}
      {detailName && (
        <button
          type="button"
          onClick={() => onDetailChange(null)}
          className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {t("ops.pkgs.back")}
        </button>
      )}
    </SectionHead>
  );

  if (detailName) {
    return (
      <section aria-label={t("ops.pkgs.title")} className="mt-8">
        {title}
        {detailError && (
          <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
            {detailError}
          </p>
        )}
        {detailText != null && (
          // #961 评审 S-8:换报告重挂(廉价加固,内部态不跨报告残留)
          <OpsReportView key={detailName} name={detailName} text={detailText} onOpenPrecedent={openPrecedent} />
        )}
        {detailText == null && !detailError && (
          <p className="mt-3 text-xs text-muted-foreground">{t("sources.pageLoading")}</p>
        )}
        <Modal
          open={precName != null}
          title={precName ?? ""}
          onClose={() => { setPrecName(null); setPrecText(null); setPrecError(null); }}
          closeLabel={t("ops.prec.close")}
        >
          {precError ? (
            <p role="alert" className="text-xs text-red-400">{precError}</p>
          ) : precText != null ? (
            <pre className="max-h-[60vh] overflow-auto rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap text-zinc-300">
              {precText}
            </pre>
          ) : (
            <p className="text-xs text-muted-foreground">{t("sources.pageLoading")}</p>
          )}
        </Modal>
      </section>
    );
  }

  // 列表态
  return (
    <section aria-label={t("ops.pkgs.title")} className="mt-8">
      {title}
      {listError && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {listError}
        </p>
      )}
      {/* 加载占位(S-7:packages 未抵达时列表态只有节头 = 无反馈,G-12) */}
      {packages == null && !listError && (
        <p className="mt-3 text-xs text-muted-foreground">{t("sources.pageLoading")}</p>
      )}
      {/* 结构化筛选(Filter Params 形;不做自由文本——自由文本只留判例检索) */}
      {packages != null && packages.length > 0 && (
        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2">
          <FilterChips label={t("ops.pkgs.filterType")} value={typeFilter} keys={TYPE_KEYS} onChange={setTypeFilter} />
          <FilterChips label={t("ops.pkgs.filterStatus")} value={statusFilter} keys={STATUS_KEYS} onChange={setStatusFilter} />
        </div>
      )}
      {/* 空态(G-06 必写 + B3 下一步) */}
      {packages != null && packages.length === 0 && !listError && (
        <div className="mt-3 rounded-md border border-zinc-800">
          <p className="px-3 py-6 text-center text-xs text-muted-foreground">{t("ops.pkgs.empty")}</p>
          <div className="flex justify-center pb-4">
            <button
              type="button"
              onClick={onGoRounds}
              className="inline-flex h-7 items-center rounded-md border border-zinc-700 px-3 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t("ops.pkgs.goRounds")}
            </button>
          </div>
        </div>
      )}
      {/* 筛选后无匹配:同「暂无」句式(G-06),给「清筛选」下一步(B3) */}
      {packages != null && packages.length > 0 && filtered.length === 0 && (
        <div className="mt-3 rounded-md border border-zinc-800">
          <p className="px-3 py-6 text-center text-xs text-muted-foreground">{t("ops.pkgs.noMatch")}</p>
          <div className="flex justify-center gap-2 pb-4">
            <button
              type="button"
              onClick={() => { setTypeFilter("all"); setStatusFilter("all"); }}
              className="inline-flex h-7 items-center rounded-md border border-zinc-700 px-3 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t("ops.pkgs.clearFilters")}
            </button>
          </div>
        </div>
      )}
      {filtered.length > 0 && (
        <ul className="mt-3 divide-y divide-zinc-800 rounded-md border border-zinc-800">
          {groups.map(([month, pkgs]) => {
            const y = Number(month.slice(0, 4));
            const mo = Number(month.slice(5, 7));
            // #961 评审 P1-1:显式态优先;缺省 = 过滤后前两组展开
            const open = openedMonths.has(month) || (openMonths.has(month) && !closedMonths.has(month));
            return (
              <MonthGroup
                key={month}
                label={t("ops.pkgs.month", { y, m: mo })}
                count={pkgs.length}
                open={open}
                onToggle={() => {
                  if (open) {
                    // 关:删显式开态 + 记显式关态(缺省开的两月也要能关)
                    setOpenedMonths((prev) => { const n = new Set(prev); n.delete(month); return n; });
                    setClosedMonths((prev) => { const n = new Set(prev); n.add(month); return n; });
                  } else {
                    // 开:删显式关态 + 记显式开态(第三个月起不在缺省集)
                    setClosedMonths((prev) => { const n = new Set(prev); n.delete(month); return n; });
                    setOpenedMonths((prev) => { const n = new Set(prev); n.add(month); return n; });
                  }
                }}
              >
                {pkgs.map((p) => {
                  const rt = relTime(p.modified, now);
                  const info = nameInfo(p.name);
                  // 行里一句(#961 跟进):存量旧标题 = 翻译句(legacyStatus);
                  // 新格式(headline 自带档位词)读 headlineConclusion 的 why;
                  // 都读不出 = 原标题原文(不编);title 恒原标题(G-04)
                  const legacy = headlineTier(p.headline ?? null) == null
                    ? legacyStatus(p.headline ?? null, p.tier_hint ?? p.conclusion ?? null)
                    : null;
                  const concl = legacy?.note ?? headlineConclusion(p) ?? p.headline ?? null;
                  const kb = (p.size / 1024).toFixed(1);
                  const typeCn = info.type === "health" ? t("ops.pkgs.typeHealth") : info.type === "discover" ? t("ops.pkgs.typeDiscover") : null;
                  return (
                    <li key={p.name}>
                      {/* 整行真路由链接(可中键/复制;SPA 导航 preventDefault) */}
                      <a
                        href={`/admin?tab=ops&sub=archive&report=${encodeURIComponent(p.name)}`}
                        onClick={(e) => {
                          // S-7:修饰键/非左键放行浏览器默认(新开标签/复制);
                          // ArchiveViewTabs/SubNav 同款条件
                          if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
                          e.preventDefault();
                          openDetail(p.name);
                        }}
                        className="flex min-h-7 w-full items-baseline gap-x-3 px-4 py-2.5 text-left transition-colors hover:bg-zinc-900 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
                      >
                        {/* 状态点 + 状态词(D-14;推不出 = — 带 title) */}
                        <StatusChip status={reportStatus(p)} className="w-20 shrink-0" />
                        <span className="min-w-0 flex-1">
                          <span className="text-sm text-zinc-200">
                            {info.clock ?? p.name}
                            {typeCn && <span className="text-muted-foreground"> · {typeCn}</span>}
                          </span>
                          {concl && (
                            <span className="block truncate text-xs text-muted-foreground" title={p.headline ?? undefined}>
                              {concl}
                            </span>
                          )}
                        </span>
                        {/* 行元数据:相对时间(title=ISO 原文 + 大小 KB,G-04/G-10) */}
                        <span
                          className="whitespace-nowrap font-mono text-xs text-muted-foreground"
                          title={`${rt.title} · ${kb} KB`}
                        >
                          {t(rt.key, rt.vars)}
                        </span>
                      </a>
                    </li>
                  );
                })}
              </MonthGroup>
            );
          })}
        </ul>
      )}
    </section>
  );
}
