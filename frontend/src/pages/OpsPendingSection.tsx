import { useCallback, useEffect, useState } from "react";
import { useI18n } from "../i18n";
import {
  getOpsItems, decideOpsItem,
  isUnauthorized,
  type OpsItem, type OpsItemDecision,
} from "../api";
import { opsErrorText } from "./opsErrorText";
import { itemCreatedTime } from "./opsTable";
import { SectionHead } from "./OpsSectionHead";
import { useArrivalNow } from "./useArrivalNow";

// 待处理面(票 #742,替 OpsReviewSection;#739 设计稿 §5/§3.3):列表只用
// status=="active" 的条目(终态条目不再进列表——「堆积」感来源之一,fact-pack
// 附注);每条一句问句 + impact + 「停用 / 继续观察 7 天」两键并排 + 后果文案
// (后果随键,ui-guidelines 文案规则)。动作走 POST decide(#739 §3.3:卡片
// 直裁与页面同一入口 _ops_review.decide,保证「Lark 点了停用,横幅同时消」
// 是同一份状态);点完行即时移除(裁完即消)+ 弹提示(role=status)+
// onDecided 通知横幅重拉。旧四键(同意/修改/忽略/稍后)不做——所有者裁的
// 卡片两键就是全部;review 接口保留不显示(#739 §7 不做清单)。
//
// #1218 痛点4:条目时间从 id 日期前缀派生创建日(mtime 会被迁机/批量重写
// 整体刷掉,_ops_items.py:443 已知问题,前端消费侧改口径);>30 天显绝对
// 日期,≤30 天相对时间。

// #1218 痛点4:观察天数不再硬编码 7 天——下拉三档 7/30/90(后端 decide
// 本就允许 1–90,_ops_review.py:314),30/90 档即「长期忽略(保留源)」
// 的轻量版;后果文案随档位走。

// 本地日期(mono 数据面 YYYY-MM-DD;wake_at 归一 UTC 由响应携带,title 侧
// 不另挂——观察截止日本身就是人话结论,原始 ISO 在响应与条目文件里)
const WATCH_DAY_OPTIONS = [7, 30, 90] as const;

function fmtDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso; // 不可解析 → 原样(不猜)
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

export default function OpsPendingSection({ onUnauthorized, onDecided }: {
  onUnauthorized: () => void;
  onDecided: () => void; // 裁完 → 父级横幅重拉(同一份状态,不两处对账)
}) {
  const { t } = useI18n();
  const [items, setItems] = useState<OpsItem[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // 观察档位(天),缺省 7(与旧硬编码同值,只加口不改默认行为)
  const [watchDays, setWatchDays] = useState<number>(7);
  // 裁完回执(role=status;行已移除,提示挂节级——回执不随行消失,#156 教训:
  // 旧审阅面回执渲染在展开行内,行收起就看不见)
  const [notice, setNotice] = useState<{ key: string; vars: Record<string, string> } | null>(null);
  // 相对时间基准 = 列表抵达时刻(useArrivalNow,Date.now 不入 render)
  const [now, markArrived] = useArrivalNow();

  const load = useCallback(async () => {
    setListError(null);
    try {
      const all = await getOpsItems();
      // 只用 active 条目(设计稿 §5:snoozed 到期由读面呈 active,后端口径)
      setItems(all.filter((it) => it.status === "active"));
      markArrived();
    } catch (e) {
      if (isUnauthorized(e)) { onUnauthorized(); return; }
      setListError(opsErrorText(t, e, t("ops.pending.loadFailed")));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [t, onUnauthorized, markArrived]);

  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { load(); }, [load]);

  const decide = (it: OpsItem, decision: OpsItemDecision) => {
    if (busyId) return;
    setBusyId(it.id); setError(null); setNotice(null);
    decideOpsItem(it.id, decision, decision === "watch" ? { days: watchDays } : undefined)
      .then((r) => {
        const source = typeof it.args?.source === "string" ? it.args.source : it.id;
        setNotice(decision === "disable"
          ? { key: "ops.pending.done.disable", vars: { source } }
          : { key: "ops.pending.done.watch", vars: { date: fmtDate(r.wake_at ?? "") } });
        // 裁完即消:行即时移除 + 父级横幅重拉;列表真源下次 load 再对账
        setItems((m) => (m ?? []).filter((x) => x.id !== it.id));
        onDecided();
      })
      .catch((e) => {
        if (isUnauthorized(e)) { onUnauthorized(); return; }
        setError(t("ops.pending.failed", {
          msg: opsErrorText(t, e, t("ops.pending.loadFailed")),
        }));
      })
      .finally(() => setBusyId(null));
  };

  return (
    <section aria-label={t("ops.pending.title")} className="mt-8">
      <SectionHead title={t("ops.pending.title")} count={items?.length ?? null}>
        <button
          type="button"
          onClick={load}
          className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
        >
          {t("ops.pending.refresh")}
        </button>
      </SectionHead>
      {listError && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {listError}
        </p>
      )}
      {/* 裁完回执(role=status):停用/观察的结论一句,先于列表(行已消,
          回执不能跟着消失) */}
      {notice && (
        <p role="status" className="mt-3 rounded-md border border-emerald-500/30 bg-emerald-500/5 px-3 py-2 text-xs text-emerald-400">
          {t(notice.key, notice.vars)}
        </p>
      )}
      {/* 空态:基准「暂无」式居中提示(硬规⑥);加载中 items=null 不显 0 */}
      {items != null && items.length === 0 && !listError && (
        <div className="mt-3 rounded-md border border-zinc-800">
          <p className="px-3 py-6 text-center text-xs text-muted-foreground">{t("ops.pending.empty")}</p>
        </div>
      )}
      {items != null && items.length > 0 && (
        <ul className="mt-3 divide-y divide-zinc-800 rounded-md border border-zinc-800">
          {items.map((it) => {
            // 时间口径(#1218 痛点4):创建日从 id 日期前缀派生(mtime 会被
            // 迁机/批量重写整体刷掉,_ops_items.py:443 已知问题);>30 天显
            // 绝对日期,≤30 天相对时间,title 留完整戳(证据不灭失)
            const rt = itemCreatedTime(it.id, it.modified, now);
            const source = typeof it.args?.source === "string" ? it.args.source : "—";
            return (
              <li key={it.id} className="px-4 py-2.5 text-xs">
                {/* 标题直述 + impact 原文(title 留底)。评审⑤:#740 规范「问句式待办」
                    条 = 动词短语直述,不写确认话术(停用可逆,非危险动作);设计稿 §5
                    的「问句」指条目自己的 summary 首行,前端不另造问句 */}
                <p className="text-zinc-200">{t("ops.pending.ask", { source })}</p>
                <p className="mt-1 text-xs text-muted-foreground" title={it.impact}>
                  {it.impact}
                </p>
                <p className="mt-1 font-mono text-xs text-muted-foreground">
                  <span className="whitespace-nowrap" title={rt.title}>{t(rt.key, rt.vars)}</span>
                  <span className="mx-2">·</span>
                  {it.action}
                </p>
                {/* 两键并排(设计稿 §10 视觉门);后果随键,贴键写清这一步提交什么 */}
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={busyId != null}
                    onClick={() => decide(it, "disable")}
                    className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-red-400/50 hover:text-red-400 disabled:opacity-40"
                  >
                    {t("ops.pending.disable")}
                  </button>
                  <select
                    value={watchDays}
                    aria-label={t("ops.pending.watchDays")}
                    onChange={(e) => setWatchDays(Number(e.target.value))}
                    className="rounded-md border border-zinc-700 bg-transparent px-2 py-1.5 text-xs text-zinc-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {WATCH_DAY_OPTIONS.map((d) => (
                      <option key={d} value={d}>{d}</option>
                    ))}
                  </select>
                  <button
                    type="button"
                    disabled={busyId != null}
                    onClick={() => decide(it, "watch")}
                    className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400 disabled:opacity-40"
                  >
                    {t("ops.pending.watch", { days: watchDays })}
                  </button>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">{t("ops.pending.consequence.disable")}</p>
                <p className="mt-0.5 text-xs text-muted-foreground">{t("ops.pending.consequence.watch", { days: watchDays })}</p>
                {/* 条目 id(mono 分轨):人裁留痕的句柄,小字不占视觉主线 */}
                <p className="mt-1 font-mono text-xs text-muted-foreground">{it.id}</p>
              </li>
            );
          })}
        </ul>
      )}
      {error && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {error}
        </p>
      )}
    </section>
  );
}
