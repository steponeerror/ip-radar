import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Check } from "lucide-react";
import { useI18n } from "../i18n";
import { useTasks } from "../tasks/useTasks";
import { Modal } from "../components/Modal";
import {
  listOpsPrecedents, readOpsPrecedent, exportOpsPrecedents,
  getOpsItems,
  listOpsPackages, readOpsLedgerRecords,
  isUnauthorized,
  type OpsLedgerOverview, type OpsPackageInfo, type OpsRoundSummary, type TaskState,
} from "../api";
import OpsPackagesSection from "./OpsPackagesSection";
import OpsPendingSection from "./OpsPendingSection";
import { OpsCockpit, OpsPastRounds } from "./OpsCockpit";
import { OpsSearchInput } from "./OpsSearchInput";
import { SectionHead } from "./OpsSectionHead";
import { relTime, precDate } from "./opsTable";
import { buildLedgerRows, applyLedgerFilter, fetchSummaries, pkgsForRecord, ROUND_KINDS, type LedgerDisplayRow, type LedgerFilterId } from "./opsLedgerView";
import { LedgerTableHead, LedgerRecordRow, LedgerFoldRow } from "./OpsLedgerTable";
import { useArrivalNow } from "./useArrivalNow";
import { opsErrorText } from "./opsErrorText";
import SubNav from "../admin/SubNav";
import { OPS_SUBS, type ArchiveView } from "../admin/useAdminRoute";

// P4 admin 第四 tab「运营」(票 #136):①轮次触发 ②裁决包区(OpsPackagesSection)
// ③台账只读 ④判例浏览+检索只读 ⑤导出。裁⑦:顶部恒挂「仅立项」注记;无在线
// 编辑、无重复面板。进度面 = 任务链徽章/mini bar 形态复用(BatchMiniBar 同款
// 视觉),数据源 = TaskProvider 的 ops 任务(source="ops",running 相位 +
// task_log 行)。
// 票 #142 子 tab 重组:轮次(默认)/审阅(四键动作面)/档案(历史+规则
// +报告,只读审计面)/设置(#140 配置)。票 #156(P1 T4,ADR 0006):旧
// 「裁决」子 tab →「审阅」(OpsReviewSection);旧包(OpsPackagesSection)
// 降级只读报告驻档案。票 #742:审阅退役,加「待处理」与「通知」子 tab。
// 票 #815 PR①:「通知」搬去新设置顶 tab(SettingsPage,设计稿 docs/reports/
// 2026-12-03-day-batch/815-settings/design.md §F);子页导航换共用 SubNav
// (真链接 + aria-current,§B);subTab 由地址栏 hook(useAdminRoute)经
// props 供给,不再本地 state;aria-label 从误用的 ops.cockpit.title 换
// ops.subnav.label。PR②:「设置」过渡子页拆走(ConfigSection 退役,§4
// PR②)。票 #148:轮次 tab = 驾驶舱单卡(触发入卡,
// OpsCockpit)+ 过往轮次表;原独立「轮次」触发节撤除。

// 票 #140「agent 配置」子区已退役(#815 PR②,设计稿 docs/reports/
// 2026-12-03-day-batch/815-settings/design.md §4 PR②):模型配置 + 密钥
// 管理 = ConfigSection 整段删除,改由设置顶 tab 三张子页承接(SettingsPage
// › providers/models,每行立即保存 + useAgentConfig 序号守卫);「保存全部」
// 与整套草稿/孤儿/更换态机制随之退役。供应商切换级联模型落该家首项、缺 key
// 只标注不阻断(ADR 0005 裁③)、成本提示有价才显、#399 new-password、
// 模块级缓存(agentConfigCache)先显缓存再后台刷新——这些行为在设置页
// SettingsModels/SettingsProviders 保留,不再在本文件。

// 历史执行大表(档案页第 2 步·T4,替代旧逐条流水):数据 = 结构化接口
// readOpsLedgerRecords(解析/折叠/聚合全在后端);一轮一行六列(时间/类型/
// 结果/耗时/成本/报告),新在前;筛选 chips 闭集(裁决 3)进地址栏(?filter=);
// 其他记录表尾开关缺省关(裁决 3);摘要行 = 本月轮次/失败/断路器(aggregates,
// 裁决 6 只数真轮次);耗时 = 汇总接口各步之和(裁决 1,回来前骨架 G-12);
// 报告 = 按轮次 ID 精确挂(设计 §1 第 4 条)深链 ?report=。
// 本月口径(修批 S-6):月份键 = 最新一条记录所在月(台账日期列 YYYY-MM,
// 与 ops 月度准入同源),不取浏览器时钟——月初/时区漂移不再拿错月;
// 「N 轮」= 真轮次(ok+failed+spawn+cancelled,裁决 6)。
const LEDGER_FILTER_IDS: LedgerFilterId[] = ["all", "health", "discover", "failed", "breaker"];

function LedgerSection({ onUnauthorized, onCount, filter, onFilterChange, onOpenReport, onGoRounds }: {
  onUnauthorized: () => void;
  onCount?: (n: number | null) => void;
  /** 地址栏 ?filter=(useAdminRoute;null = 全部)。 */
  filter: LedgerFilterId | null;
  onFilterChange: (f: LedgerFilterId | null) => void;
  /** 报告深链(?report=;AdminPage goOpsReport 保 view 回写)。 */
  onOpenReport: (name: string) => void;
  onGoRounds: () => void;
}) {
  const { t } = useI18n();
  const [ov, setOv] = useState<OpsLedgerOverview | null>(null);
  const [packages, setPackages] = useState<OpsPackageInfo[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [summaries, setSummaries] = useState<Record<string, OpsRoundSummary>>({});
  const [summLoaded, setSummLoaded] = useState(false);
  const [summError, setSummError] = useState(false); // P2-3:汇总读失败不吞(不把失败说成「没有」)
  const [showOther, setShowOther] = useState(false); // 其他记录开关(裁决 3,缺省关)
  const [openKeys, setOpenKeys] = useState<Set<string>>(new Set());

  const load = useCallback(async () => {
    setError(null);
    setSummaries({});
    setSummLoaded(false);
    setSummError(false);
    try {
      const data = await readOpsLedgerRecords();
      setOv(data);
      // 报告包列表缺不阻台账面(同过去轮次做法;缺包 = 报告列如实 —)
      listOpsPackages().then(setPackages).catch(() => { /* 包列缺不阻台账面 */ });
      // 耗时列第二批:主表先画(G-12 占位),汇总按轮次 ID 批量补数。
      // P1-5:只拉真轮次(ROUND_KINDS)——断路器行带的 round_id 是关联轮的,
      // 送去拉数会让断路器行串出关联轮的耗时。
      const ids = [...new Set(
        data.records
          .filter((r) => (ROUND_KINDS as readonly string[]).includes(r.kind))
          .map((r) => r.round_id).filter(Boolean),
      )];
      if (ids.length > 0) {
        fetchSummaries(ids)
          .then(setSummaries)
          .catch(() => { setSummError(true); /* P2-3:耗时格 title 与表下 alert 就地报 */ })
          .finally(() => setSummLoaded(true));
      } else {
        setSummLoaded(true);
      }
    } catch (e) {
      if (isUnauthorized(e)) { onUnauthorized(); return; }
      setError(opsErrorText(t, e, t("ops.ledger.loadFailed")));
    }
  }, [t, onUnauthorized]);

  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { load(); }, [load]);

  // 展示行:一轮一行新在前 + 折叠组收行;筛选闭集(裁决 3);其他记录开关
  // 打开后追加在表尾(不进任何 chips 的行,裁决 3)。
  const allRows = ov ? buildLedgerRows(ov.records, ov.fold_groups) : [];
  const rows = applyLedgerFilter(allRows, filter ?? "all");
  // useMemo:otherCounts 的依赖须引用稳定(react-hooks 编译器要求)
  const otherRows = useMemo(() => (ov ? [...ov.other_records].reverse() : []), [ov]);
  const visible: LedgerDisplayRow[] = showOther
    ? [...rows, ...otherRows.map((rec) => ({ key: `rec:${rec.line_no}`, kind: "record" as const, rec }))]
    : rows;
  const count = rows.length + (showOther ? otherRows.length : 0);
  // 档案视图切换计数(裁决 4):顶部切换件 = 「全部」筛选下的 N(不含其他记录)
  useEffect(() => { onCount?.(ov ? allRows.length : null); }, [ov, allRows.length, onCount]);

  const toggle = (key: string) => setOpenKeys((prev) => {
    const next = new Set(prev);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  const pkgNames = (packages ?? []).map((p) => p.name);
  const otherCounts = useMemo(() => {
    const mem = otherRows.filter((r) => r.kind === "memory_peak").length;
    const legacy = otherRows.filter((r) => r.kind === "legacy_direct").length;
    return { mem, legacy };
  }, [otherRows]);

  // 摘要行(裁决 6 + 修批 S-6):本月 = 最新记录所在月(不取浏览器时钟);
  // 轮次 = 真轮次(ok+failed+spawn+cancelled);失败 = 失败码 + 启动失败码
  // (取消不算失败,修批 S-5);零值写 0(不谎报)。
  const monthKey = ov?.records.length
    ? ov.records[ov.records.length - 1].date.slice(0, 7)
    : Object.keys(ov?.aggregates.by_month ?? {}).at(-1) ?? "";
  const monthAgg = ov?.aggregates.by_month[monthKey];
  const sumVals = (obj: Record<string, number> | undefined) =>
    obj ? Object.values(obj).reduce((a, b) => a + b, 0) : 0;
  const monthRounds = monthAgg
    ? sumVals(monthAgg.ok_by_type) + sumVals(monthAgg.failed_by_code)
      + sumVals(monthAgg.spawn_failed_by_code) + monthAgg.cancelled
    : 0;
  const monthFailed = monthAgg
    ? sumVals(monthAgg.failed_by_code) + sumVals(monthAgg.spawn_failed_by_code)
    : 0;
  const monthBreaker = monthAgg ? monthAgg.breaker_events : 0;

  const emptyAll = ov != null && allRows.length === 0 && !error;
  const emptyFiltered = ov != null && allRows.length > 0 && rows.length === 0 && !error;

  return (
    <section aria-label={t("ops.ledger.title")}>
      <SectionHead title={t("ops.ledger.title")} count={ov ? count : null}>
        <button
          type="button"
          onClick={load}
          className="rounded-md border border-border px-4 py-1.5 text-xs text-foreground transition-colors hover:border-emerald-500/50 hover:text-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {t("ops.ledger.refresh")}
        </button>
      </SectionHead>
      {/* 摘要行(表头下一行,来自 aggregates;零值写 0) */}
      {ov != null && (
        <p className="mt-1 text-xs text-muted-foreground">
          {t("ops.ledger.summary", { rounds: monthRounds, failed: monthFailed, breaker: monthBreaker })}
        </p>
      )}
      {/* 筛选 chips(闭集五个,裁决 3;button + aria-pressed,选中带文字不只靠色;
          高度 ≥28px h-7,D-16 新控件档;真路由地址栏 ?filter=) */}
      <div role="group" aria-label={t("ops.ledger.filterLabel")} className="mt-2 flex flex-wrap gap-1.5">
        {LEDGER_FILTER_IDS.map((f) => {
          const selected = (filter ?? "all") === f;
          return (
            <button
              key={f}
              type="button"
              aria-pressed={selected}
              onClick={() => onFilterChange(f === "all" ? null : f)}
              className={`h-7 rounded-md border px-3 text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                selected
                  ? "border-emerald-500 bg-emerald-500/10 font-medium text-emerald-400"
                  : "border-border text-muted-foreground hover:text-foreground"
              }`}
            >
              {/* P2-5/D-14:选中态不只靠颜色——emerald 底色之外加 Check 图标 */}
              {selected && <Check aria-hidden className="mr-1 inline-block h-3.5 w-3.5" />}
              {t(`ops.ledger.filter${f.charAt(0).toUpperCase()}${f.slice(1)}`)}
            </button>
          );
        })}
      </div>
      {error && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {error}
        </p>
      )}
      {emptyAll && (
        <div className="mt-3 rounded-md border border-border">
          <p className="px-3 py-6 text-center text-xs text-muted-foreground">
            {t("ops.ledger.empty")}
            {/* B3 空态给下一步:链到轮次子页去跑一轮 */}
            <button
              type="button"
              onClick={onGoRounds}
              className="ml-2 min-h-6 text-emerald-400 transition-colors hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t("ops.ledger.goRounds")}
            </button>
          </p>
        </div>
      )}
      {emptyFiltered && (
        <div className="mt-3 rounded-md border border-border">
          <p className="px-3 py-6 text-center text-xs text-muted-foreground">
            {t("ops.ledger.emptyFiltered")}
            <button
              type="button"
              onClick={() => onFilterChange(null)}
              className="ml-2 min-h-6 text-emerald-400 transition-colors hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t("ops.ledger.seeAll")}
            </button>
          </p>
        </div>
      )}
      {/* G-12/S-8:记录接口未回时不留白——表先上,5 行占位行(只有耗时列的
          骨架不够:整张表都还没到) */}
      {(ov == null && !error) || visible.length > 0 ? (
        <div className="mt-3 max-h-96 overflow-auto rounded-md border border-border">
          <table className="w-full text-left text-xs">
            <LedgerTableHead />
            <tbody className="divide-y divide-border/60 font-mono text-zinc-400">
              {ov == null && !error
                ? Array.from({ length: 5 }, (_, i) => (
                    <tr key={`placeholder:${i}`}>
                      <td colSpan={6} className="px-3 py-1.5">
                        <span aria-hidden className="inline-block h-3 w-full animate-pulse rounded bg-muted" />
                      </td>
                    </tr>
                  ))
                : visible.map((row) =>
                    row.kind === "fold" ? (
                      <LedgerFoldRow key={row.key} row={row} open={openKeys.has(row.key)} onToggle={() => toggle(row.key)} />
                    ) : (
                      (() => {
                        const hits = pkgsForRecord(pkgNames, row.rec);
                        return (
                          <LedgerRecordRow
                            key={row.key}
                            rec={row.rec}
                            open={openKeys.has(row.key)}
                            onToggle={() => toggle(row.key)}
                            summary={summaries[row.rec.round_id]}
                            loaded={summLoaded}
                            summError={summError}
                            exact={hits.exact}
                            possible={hits.possible}
                            onOpenReport={onOpenReport}
                          />
                        );
                      })()
                    ),
                  )}
            </tbody>
          </table>
        </div>
      ) : null}
      {/* P2-3:汇总读失败就地一行(B2 错误三件套:出了什么 + 下一步) */}
      {summError && (
        <p role="alert" className="mt-2 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {t("ops.ledger.summError")}
        </p>
      )}
      {/* 其他记录开关(表尾,裁决 3;缺省关;计数如实,展开后计入节头计数;
          S-4:只在「全部」筛选下可见——其他记录不进任何 chips,带筛选叠加
          会让计数口径分叉) */}
      {otherRows.length > 0 && (filter ?? "all") === "all" && (
        <div className="mt-2">
          <button
            type="button"
            aria-expanded={showOther}
            title={t("ops.ledger.otherTitle", { mem: otherCounts.mem, legacy: otherCounts.legacy })}
            onClick={() => setShowOther((v) => !v)}
            className="h-7 rounded-md border border-border px-3 text-xs text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {showOther ? t("ops.ledger.otherHide") : t("ops.ledger.otherShow", { n: otherRows.length })}
          </button>
        </div>
      )}
    </section>
  );
}

function PrecedentsSection({ onUnauthorized, onCount }: { onUnauthorized: () => void; onCount?: (n: number | null) => void }) {
  const { t } = useI18n();
  const [kws, setKws] = useState("");
  const [names, setNames] = useState<string[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [precName, setPrecName] = useState<string | null>(null);
  const [precText, setPrecText] = useState<string | null>(null);
  const [precError, setPrecError] = useState<string | null>(null);
  // 相对时间基准 = 列表抵达时刻(#149;useArrivalNow,Date.now 不入 render)
  const [now, markArrived] = useArrivalNow();
  // 档案视图切换计数(#961 第 1 条;G-05 如实,加载中 = null 不显数)
  useEffect(() => { onCount?.(names?.length ?? null); }, [names, onCount]);

  const failWith = (set: (s: string) => void, fallback: string) => (e: unknown) => {
    if (isUnauthorized(e)) { onUnauthorized(); return; }
    set(opsErrorText(t, e, fallback));
  };

  const load = useCallback(async (q: string) => {
    setListError(null);
    try {
      setNames(await listOpsPrecedents(q));
      markArrived();
    } catch (e) {
      failWith(setListError, t("ops.prec.loadFailed"))(e);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [t, onUnauthorized, markArrived]);

  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { load(""); }, [load]);

  const openPrecedent = (name: string) => {
    setPrecName(name); setPrecText(null); setPrecError(null);
    readOpsPrecedent(name)
      .then(setPrecText)
      .catch(failWith(setPrecError, t("ops.prec.loadFailed")));
  };

  const onExport = () => {
    setExportError(null);
    exportOpsPrecedents()
      .then((blob) => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "ops-precedents-export.zip";
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      })
      .catch(failWith(setExportError, t("ops.export.failed")));
  };

  return (
    <section aria-label={t("ops.prec.title")} className="mt-8">
      {/* 票 #149:节头计数(判例 N 篇;空库不谎报) */}
      <SectionHead title={t("ops.prec.title")} count={names?.length ?? null}>
        <button
          type="button"
          onClick={onExport}
          className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
        >
          {t("ops.export")}
        </button>
      </SectionHead>
      {/* 票 #742:判例库页顶一句(消费方与配额:DEEP ≤3/假设、SYNTH ≤8;
          数字出处 fact-pack-2 §(c)) */}
      <p className="mt-1 text-xs text-muted-foreground">{t("ops.prec.note")}</p>
      <div className="mt-3 flex gap-2">
        {/* 视觉门 2026-10-21 同根因补收口:原生蓝清除钮 → 搜索输入统一件
            (OpsSearchInput);Enter 即查行为经 onKeyDown 透传保留 */}
        <OpsSearchInput
          label={t("ops.prec.searchPlaceholder")}
          placeholder={t("ops.prec.searchPlaceholder")}
          value={kws}
          onChange={setKws}
          onKeyDown={(e) => { if (e.key === "Enter") load(kws.trim()); }}
          wrapperClass="min-w-48 flex-1"
        />
        <button
          type="button"
          onClick={() => load(kws.trim())}
          className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
        >
          {t("ops.prec.search")}
        </button>
      </div>
      {listError && (
        <p role="alert" className="mt-2 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {listError}
        </p>
      )}
      {/* 票 #149:空库显基准「暂无」式居中空态(硬规⑥) */}
      {names != null && names.length === 0 && !listError && (
        <div className="mt-3 rounded-md border border-zinc-800">
          <p className="px-3 py-6 text-center text-xs text-muted-foreground">{t("ops.prec.empty")}</p>
        </div>
      )}
      {names != null && names.length > 0 && (
        <ul className="mt-3 max-h-72 divide-y divide-zinc-800 overflow-auto rounded-md border border-zinc-800">
          {/* 票 #149:行元数据 = 文件名日期派生相对时间(title=日期原文,
              证据不灭失);大小无源(API 仅文件名)零后端红线下降级不显;
              无日期前缀名不显时间(宁少算不猜)。密度向源管理列表看齐
              (px-4 py-2.5,文件名 text-sm) */}
          {names.map((n) => {
            const d = precDate(n);
            const rt = d ? relTime(d, now) : null;
            return (
              <li key={n}>
                <button
                  type="button"
                  onClick={() => openPrecedent(n)}
                  // 规范 §四 D-13(#836):按钮 w-full 贴 overflow-auto 滚动容器
                  // (本文件 :246)左右缘,外画焦点环会被裁——同 #817 评审
                  // S-8 的 SubNav 解法,改内画轮廓不被裁
                  className="flex w-full items-baseline gap-x-3 px-4 py-2.5 text-left transition-colors hover:bg-zinc-900 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
                >
                  <span className="font-mono text-sm text-emerald-400">{n}</span>
                  {rt && (
                    <span
                      className="ml-auto whitespace-nowrap font-mono text-xs text-muted-foreground"
                      title={rt.title}
                    >
                      {t(rt.key, rt.vars)}
                    </span>
                  )}
                </button>
              </li>
            );
          })}
        </ul>
      )}
      {exportError && (
        <p role="alert" className="mt-2 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {exportError}
        </p>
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

// 二级子 tab(票 #142 → 票 #742 重组):轮次(默认)/待处理/档案/设置。
// 票 #742:「审阅」撤除(OpsReviewSection 删,四键面退役——Lark 卡片直裁 +
// 待处理两键取代,旧 review 接口保留不显示,#739 §7);「待处理」新设
// (OpsPendingSection);「通知」新设(渠道设置页)。机制层名 goRulings
// 保留:目标 = 档案子 tab(轮次产物 = 报告,只读渲染驻彼处)。
// 票 #815 PR①:「通知」搬去设置顶 tab;PR②:「设置」子页拆走,合法集
// = OPS_SUBS(真源 useAdminRoute.ts,S-4 派生,#817 评审)。
type OpsSubTab = (typeof OPS_SUBS)[number];

// 票 #742 待处理横幅:GET /api/ops/items 的 active 数 N;N=0 不显;N>0 琥珀
// 一行「N 条等你裁 →」点进待处理子 tab(琥珀只给事件,票 #147 硬规⑤——
// 待裁正是事件)。刷新时机 = 轮次收口(roundTick 下降沿,设计稿 §5)+
// 待处理页裁完(onDecided,与 Lark 卡片同一份状态)。
function OpsPendingBanner({ goPending, onUnauthorized, refreshTick }: {
  goPending: () => void;
  onUnauthorized: () => void;
  refreshTick: number;
}) {
  const { t } = useI18n();
  const [count, setCount] = useState<number | null>(null);

  const load = useCallback(async () => {
    try {
      const items = await getOpsItems();
      // 横幅只数需裁决(active 且非 digest_ignore,#1218 评审 P2-2:与待处理
      // 面主树同口径;低危已消化数在 tab 标签上可见,横幅不再吃进)
      setCount(items.filter((it) => it.status === "active" && it.action !== "digest_ignore").length);
    } catch (e) {
      if (isUnauthorized(e)) onUnauthorized();
      // 横幅计数拉取失败静默降级(非阻塞事件面;列表面有显式错误条)
    }
  }, [onUnauthorized]);

  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { load(); }, [load, refreshTick]);

  if (count == null || count === 0) return null;
  return (
    <button
      type="button"
      onClick={goPending}
      className="flex w-full items-center gap-2 rounded-md border border-amber-400/40 bg-amber-400/10 px-3 py-2 text-left text-xs text-amber-400 transition-colors hover:bg-amber-400/15"
    >
      <span>{t("ops.pending.banner", { n: count })}</span>
      <span aria-hidden>→</span>
    </button>
  );
}

// 档案视图切换件(#961 修批第 1 条,2026-12-07 所有者定稿):闭集三选
// 报告 (N) / 历史执行 (N) / 判例 (N),缺省「报告」;选中进地址栏(&view=,
// useAdminRoute,刷新可回)。#961 评审 P2-3:真路由却用 tab 角色 = 有 tab 之名
// 无 tab 之实——改真 <a href> + aria-current(同页 SubNav 既有约定,头注明写
// 「不用 tablist 的 aria-selected」);中键/复制链接可用,焦点写法唯一(D-13),
// 目标 ≥28px(D-16 新控件档)。计数如实 G-05,加载中/缺席不显数。
function ArchiveViewTabs({ value, counts, onSelect }: {
  value: "reports" | ArchiveView;
  counts: { reports: number | null; ledger: number | null; precedents: number | null };
  onSelect: (v: "reports" | ArchiveView) => void;
}) {
  const { t } = useI18n();
  const items = [
    { id: "reports" as const, href: "/admin?tab=ops&sub=archive", label: t("ops.archive.viewReports"), n: counts.reports },
    { id: "ledger" as const, href: "/admin?tab=ops&sub=archive&view=ledger", label: t("ops.archive.viewLedger"), n: counts.ledger },
    { id: "precedents" as const, href: "/admin?tab=ops&sub=archive&view=precedents", label: t("ops.archive.viewPrecedents"), n: counts.precedents },
  ];
  return (
    <nav aria-label={t("ops.archive.viewLabel")} className="flex items-center gap-1 border-b border-zinc-800">
      {items.map(({ id, href, label, n }) => {
        const selected = value === id;
        return (
          <a
            key={id}
            href={href}
            aria-current={selected ? "page" : undefined}
            onClick={(e) => {
              // 修饰键/非左键放行浏览器默认(新开标签/复制);SubNav 同款条件
              if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
              e.preventDefault();
              onSelect(id);
            }}
            className={`inline-flex min-h-7 items-center gap-1.5 whitespace-nowrap border-b-2 px-3 text-sm transition-colors focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring ${
              selected
                ? "border-emerald-500 text-zinc-100"
                : "border-transparent text-muted-foreground hover:text-zinc-200"
            }`}
          >
            {/* 计数并入同一文本节点:dom-accessibility-api 逐节点 trim 拼接,
                跨节点空白会丢(「Reports(1)」),可访问名带不上空格 */}
            {label}{n != null ? ` (${n})` : ""}
          </a>
        );
      })}
    </nav>
  );
}

export default function OpsPage({ sub, report, view, filter, onSubChange, onReportChange, onViewChange, onFilterChange, onUnauthorized }: {
  /** 地址栏 hook 解析出的子页(合法集见 useAdminRoute.ts SUB_TABLE;null = 缺省轮次)。 */
  sub: string | null;
  /** 档案报告深链(?report=;null = 列表态)。 */
  report: string | null;
  /** 档案视图(?view=;null = 报告)。 */
  view: string | null;
  /** 历史执行筛选(?filter=;null = 全部;只对 view=ledger 有意义)。 */
  filter: LedgerFilterId | null;
  onSubChange: (id: OpsSubTab) => void;
  /** 打开/关闭报告详情(真路由:?report=<name>;null = 返回列表清参数)。 */
  onReportChange: (name: string | null) => void;
  /** 切档案视图(真路由:?view=;null = 报告,清参数)。 */
  onViewChange: (v: ArchiveView | null) => void;
  /** 切历史执行筛选(真路由:?filter=;null = 全部,清参数)。 */
  onFilterChange: (f: LedgerFilterId | null) => void;
  onUnauthorized: () => void;
}) {
  const { t } = useI18n();
  const { tasks } = useTasks();
  const opsTask = tasks.find((tk) => tk.source === "ops");
  // subTab 由地址栏(props)供给(#815 PR①):无参数 = 缺省轮次。
  const subTab: OpsSubTab =
    sub === "pending" || sub === "archive" ? sub : "rounds";
  // 机制层名保留 goRulings;目标 = 档案子 tab(轮次产物 = 报告,只读渲染
  // 驻彼处;审阅面由条目探测器驱动,与轮次收口无联动)
  const goRulings = useCallback(() => onSubChange("archive"), [onSubChange]);

  // 轮次收口(running → done/failed/cancelled)→ 报告列表重拉(新报告先见)
  const prevRef = useRef<string | undefined>(undefined);
  const [roundTick, setRoundTick] = useState(0);
  useEffect(() => {
    const cur = opsTask?.state as TaskState["state"] | undefined;
    const prev = prevRef.current;
    prevRef.current = cur;
    if (prev === "running" && cur && cur !== "running") setRoundTick((n) => n + 1);
  }, [opsTask?.state]);

  const subTabs: Array<{ id: OpsSubTab; key: "ops.tab.rounds" | "ops.tab.pending" | "ops.tab.archive" }> = [
    { id: "rounds", key: "ops.tab.rounds" },
    { id: "pending", key: "ops.tab.pending" },
    { id: "archive", key: "ops.tab.archive" },
  ];

  // 票 #742:待处理横幅刷新拍——轮次收口(roundTick 上升)+ 页内裁完(onDecided)
  const [pendingTick, setPendingTick] = useState(0);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- 轮次下降沿转拍(文件内既有同律)
    if (roundTick > 0) setPendingTick((n) => n + 1);
  }, [roundTick]);
  const onPendingDecided = useCallback(() => setPendingTick((n) => n + 1), []);

  // 档案视图(#961 修批第 1 条):三段只渲染选中的一段;计数从各节上提(加载前 null 不显数)
  // #961 评审 S-12:带 report= 深链时内容是报告,切换件选中「报告」(不跟 view=)
  const viewTab: "reports" | ArchiveView =
    report != null ? "reports" : view === "ledger" || view === "precedents" ? view : "reports";
  const [pkgCount, setPkgCount] = useState<number | null>(null);
  const [ledgerCount, setLedgerCount] = useState<number | null>(null);
  const [precCount, setPrecCount] = useState<number | null>(null);

  return (
    <div>
      {/* 恒挂注记(票 #742 措辞修约:四键审阅退役,两键待处理 + Lark 卡片;
          裁过的进判例库)。票 #147:一行无底色小字注记;琥珀只留给事件性
          警示(硬规⑤)。位置在横幅与子 tab 之上。 */}
      <p className="text-xs text-muted-foreground">{t("ops.disclaimer")}</p>
      {/* 票 #742:待处理横幅(N=0 不显;琥珀只给事件,硬规⑤) */}
      <div className="mt-2">
        <OpsPendingBanner goPending={() => onSubChange("pending")} onUnauthorized={onUnauthorized} refreshTick={pendingTick} />
      </div>
      {/* 票 #147 underline 子 tab → 票 #815 PR① 换共用 SubNav(真链接 +
          aria-current,设计稿 §B;href 为真地址,中键/复制可用)。外层 flex:
          窄屏导航横排在顶,md: 起左侧竖排(与设置页同款骨架)。 */}
      <div className="mt-4 flex flex-col gap-6 md:flex-row">
        <SubNav
          ariaLabel={t("ops.subnav.label")}
          items={subTabs.map(({ id, key }) => ({ id, label: t(key), href: `/admin?tab=ops&sub=${id}` }))}
          current={subTab}
          onSelect={onSubChange}
        />
        <div className="min-w-0 flex-1">
          {subTab === "rounds" && (
            <>
              {/* 票 #148:驾驶舱单卡(状态 chip 内联节头/上一轮结果人话化+原始
                  信封/触发动作同卡)+ 过往轮次表;原独立触发节已并入卡 */}
              <OpsCockpit onGoRulings={goRulings} onUnauthorized={onUnauthorized} />
              {/* P2-4:轮次页传真 onReportChange——「查看报告」打开那一份,不是只跳报告列表 */}
              <OpsPastRounds onGoRulings={goRulings} onReportChange={onReportChange} onUnauthorized={onUnauthorized} />
            </>
          )}
          {subTab === "pending" && (
            <OpsPendingSection onUnauthorized={onUnauthorized} onDecided={onPendingDecided} />
          )}
          {subTab === "archive" && (
            <>
              {/* 票 #149:「(只读)」限定词移出节标题(标题收尾),档案面只读
                  声明入一行副注——三节共享一次,不逐节重复(反噪音纪律,
                  同 #150 占位说明只现一次);票 #156:旧包降级只读报告入驻 */}
              <p className="text-xs text-muted-foreground">{t("ops.archive.note")}</p>
              {/* 视图切换(#961 修批第 1 条):闭集三选,选中进地址栏 */}
              <div className="mt-3">
                <ArchiveViewTabs
                  value={viewTab}
                  counts={{ reports: pkgCount, ledger: ledgerCount, precedents: precCount }}
                  onSelect={(v) => onViewChange(v === "reports" ? null : v)}
                />
              </div>
              {/* 三段只渲染选中的一段;报告详情(?report=)整块替换内容区,
                  列表不显;「← 返回报告列表」清 report 参数保留 view(AdminPage
                  goOpsReport 保 view 回写) */}
              {report ? (
                <OpsPackagesSection onUnauthorized={onUnauthorized} roundTick={roundTick} detailName={report} onDetailChange={onReportChange} onGoRounds={() => onSubChange("rounds")} />
              ) : viewTab === "ledger" ? (
                <LedgerSection
                  onUnauthorized={onUnauthorized}
                  onCount={setLedgerCount}
                  filter={filter}
                  onFilterChange={onFilterChange}
                  onOpenReport={onReportChange}
                  onGoRounds={() => onSubChange("rounds")}
                />
              ) : viewTab === "precedents" ? (
                <PrecedentsSection onUnauthorized={onUnauthorized} onCount={setPrecCount} />
              ) : (
                <OpsPackagesSection onUnauthorized={onUnauthorized} roundTick={roundTick} detailName={null} onDetailChange={onReportChange} onGoRounds={() => onSubChange("rounds")} onCount={setPkgCount} />
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
