import { useCallback, useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";
import { useTasks } from "../tasks/useTasks";
import { Modal } from "../components/Modal";
import {
  readOpsLedger, listOpsPrecedents, readOpsPrecedent, exportOpsPrecedents,
  getOpsItems,
  isUnauthorized,
  type TaskState,
} from "../api";
import OpsPackagesSection from "./OpsPackagesSection";
import OpsPendingSection from "./OpsPendingSection";
import { OpsCockpit, OpsPastRounds } from "./OpsCockpit";
import { OpsSearchInput } from "./OpsSearchInput";
import { SectionHead } from "./OpsSectionHead";
import { ledgerRows, splitUsage } from "./opsLedger";
import { LEDGER_CELL, LEDGER_COL_KEYS, relTime, noteText, precDate, thClass, tdNumClass, tdTimeClass, usageText } from "./opsTable";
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

function LedgerSection({ onUnauthorized, onCount }: { onUnauthorized: () => void; onCount?: (n: number | null) => void }) {
  const { t } = useI18n();
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // 相对时间基准 = 台账抵达时刻(useArrivalNow,Date.now 不入 render)
  const [now, markArrived] = useArrivalNow();

  const load = useCallback(async () => {
    setError(null);
    try {
      setText(await readOpsLedger());
      markArrived();
    } catch (e) {
      if (isUnauthorized(e)) { onUnauthorized(); return; }
      setError(opsErrorText(t, e, t("ops.ledger.loadFailed")));
    }
  }, [t, onUnauthorized, markArrived]);

  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { load(); }, [load]);

  const rows = text != null ? ledgerRows(text) : []; // 纯数据行(表头已在解析跳过)
  // #403:台账文件序=旧在前(lib.sh ledger_append 唯一写口=追加);渲染翻序新在前
  // (OpsCockpit 过去轮次 slice(-N).reverse() 同向),max-h-72 滚动容器首行=最新轮。
  // 计数仍取 rows.length(翻序不改账面)。
  const viewRows = [...rows].reverse();
  // 档案视图切换计数(#961 第 1 条):计数如实 G-05,加载中/缺席 = null 不显数
  useEffect(() => { onCount?.(text != null ? rows.length : null); }, [text, rows.length, onCount]);

  return (
    <section aria-label={t("ops.ledger.title")}>
      {/* 票 #149:节头计数(台账 N 行;空表显 (0),视觉门 2026-10-21 微5);
          加载中 text=null → 计数 null 不显(无证据不显 0) */}
      <SectionHead title={t("ops.ledger.title")} count={text != null ? rows.length : null}>
        {/* 裸文字链接 → 描边按钮(票 #147;硬规④次级动作一律描边) */}
        <button
          type="button"
          onClick={load}
          className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
        >
          {t("ops.ledger.refresh")}
        </button>
      </SectionHead>
      {error && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {error}
        </p>
      )}
      {rows.length > 0 && (
        <div className="mt-3 max-h-72 overflow-auto rounded-md border border-zinc-800">
          {/* 票 #148:台账表走表格统一件——ops.col.* 中文列名(与轮次表同集，
              T4 冻结表头不再入 DOM)+ 用量/成本右对齐 + 相对时间 title +
              备注人话化(title 留原文,证据不灭失)。#149:类件收编 opsTable
              (thClass/tdNumClass),与轮次表同源不漂移。视觉门 2026-10-21 低2:
              用量列人话化(title 挂台账原始串,证据不灭失);低3:表头/时间
              零折行(thClass whitespace-nowrap + tdTimeClass) */}
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-zinc-900 font-mono text-xs text-muted-foreground">
              <tr>
                {LEDGER_COL_KEYS.map((k) => (
                  <th key={k} scope="col" className={thClass(k)}>
                    {t(`ops.col.${k}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60 font-mono text-zinc-400">
              {viewRows.map((cells, r) => {
                const { usage, cost } = splitUsage(cells[LEDGER_CELL.usage] ?? "");
                const rt = relTime(cells[LEDGER_CELL.time] ?? "", now);
                const note = cells[LEDGER_CELL.note] ?? "";
                const humanNote = noteText(t, note);
                return (
                  <tr key={r}>
                    <td className={tdTimeClass} title={rt.title}>{t(rt.key, rt.vars)}</td>
                    <td className="px-3 py-1.5">{cells[LEDGER_CELL.round]}</td>
                    <td className="px-3 py-1.5">{cells[LEDGER_CELL.model]}</td>
                    <td className={tdNumClass} title={usage}>{usageText(t, usage)}</td>
                    <td className={tdNumClass}>{cost ?? "—"}</td>
                    <td className="px-3 py-1.5" title={note || undefined}>
                      {humanNote ?? note ?? "—"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {/* 票 #149:空台账显基准「暂无」式居中空态(硬规⑥),不留纯空白 */}
      {text != null && rows.length === 0 && !error && (
        <div className="mt-3 rounded-md border border-zinc-800">
          <p className="px-3 py-6 text-center text-xs text-muted-foreground">{t("ops.ledger.empty")}</p>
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
      setCount(items.filter((it) => it.status === "active").length);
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

export default function OpsPage({ sub, report, view, onSubChange, onReportChange, onViewChange, onUnauthorized }: {
  /** 地址栏 hook 解析出的子页(合法集见 useAdminRoute.ts SUB_TABLE;null = 缺省轮次)。 */
  sub: string | null;
  /** 档案报告深链(?report=;null = 列表态)。 */
  report: string | null;
  /** 档案视图(?view=;null = 报告)。 */
  view: string | null;
  onSubChange: (id: OpsSubTab) => void;
  /** 打开/关闭报告详情(真路由:?report=<name>;null = 返回列表清参数)。 */
  onReportChange: (name: string | null) => void;
  /** 切档案视图(真路由:?view=;null = 报告,清参数)。 */
  onViewChange: (v: ArchiveView | null) => void;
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
              <OpsPastRounds onGoRulings={goRulings} onUnauthorized={onUnauthorized} />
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
                <LedgerSection onUnauthorized={onUnauthorized} onCount={setLedgerCount} />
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
