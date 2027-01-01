import { useCallback, useEffect, useState } from "react";
import { Check } from "lucide-react";
import { useI18n } from "../i18n";
import {
  getOpsItems, decideOpsItem, closeRecoveredOpsItems, postOpsReview,
  isUnauthorized,
  type OpsItem, type OpsItemDecision,
} from "../api";
import { opsErrorText } from "./opsErrorText";
import { itemCreatedTime } from "./opsTable";
import { Modal } from "../components/Modal";
import { SectionHead } from "./OpsSectionHead";
import { useArrivalNow } from "./useArrivalNow";

// 待处理面(票 #742,替 OpsReviewSection;#739 设计稿 §5/§3.3):列表只用
// status=="active" 的条目(终态条目不再进列表——「堆积」感来源之一,fact-pack
// 附注);每条一句问句 + impact + 「停用 / 继续观察 N 天」两键并排 + 后果文案
// (后果随键,ui-guidelines 文案规则)。动作走 POST decide(#739 §3.3:卡片
// 直裁与页面同一入口 _ops_review.decide,保证「Lark 点了停用,横幅同时消」
// 是同一份状态);点完行即时移除(裁完即消)+ 弹提示(role=status)+
// onDecided 通知横幅重拉。旧四键(同意/修改/忽略/稍后)不做——所有者裁的
// 卡片两键就是全部;review 接口唯一的页面出口是容量条目的「关」键(#2324,
// verdict=ignore 落判例,后端 review_item 既有校验兜底)。
//
// #1218 痛点3:digest_ignore(active 但健康轮已 refuted 消化)分进「低危
// 已消化」tab,主树只留真要人裁的。tab 交互照本页既有风格(OpsPage 台账
// 过滤 chip 的 aria-pressed + Check 图标式);借鉴源 Uptime Kuma
// MonitorList.vue 的「列表 + 顶部模式切换」(读仓 louislam/uptime-kuma,
// 交互借鉴、视觉走本项目样式)。低危 tab 只展示留证,不给两键——对已
// refuted 消化的条目「停用」语义过重(#1218 设计稿 §痛点3);一键归档
// 留给后端切片,本件只动展示面。
//
// #1218 痛点4:观察天数不再硬编码 7 天——下拉三档 7/30/90(后端 decide
// 本就允许 1–90,_ops_review.py:314),30/90 档即「长期忽略(保留源)」
// 的轻量版;后果文案随档位走。
//
// #1245:#1218 ①后端动作 POST /api/ops/items/close-recovered 的前端消费
// 方——「一键关已恢复项」按钮 + 确认弹层。哪些条目可关由后端判定(源不
// stale + 无在飞坏键,cause_group 限 download_failure/staleness 两族,
// digest_ignore 一律不碰),前端不重推导;closed=0 时如实反馈「无可关
// 条目」。确认弹层写清后果:只关单,不执行停用/刷新,不执行条目建议
// 动作(判例原文记「未执行条目建议动作」)。交互借鉴:确认弹层骨架 =
// 本仓 OpsPage 判例查看 Modal(同一确认模式);批量解决交互模式参考
// Uptime Kuma MonitorList 的批量操作(未逐行核对源码,本机无克隆——
// 只作模式参考,视觉走本项目样式)。成功后列表重拉 + onDecided 通知横幅
// 重拉(同一份状态);by-source 聚合读面暂无前端消费方,随列表重拉自然
// 对账,本件不另建消费面(不扩范围)。

// 本地日期(mono 数据面 YYYY-MM-DD;wake_at 归一 UTC 由响应携带,title 侧
// 不另挂——观察截止日本身就是人话结论,原始 ISO 在响应与条目文件里)
function fmtDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso; // 不可解析 → 原样(不猜)
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

const WATCH_DAY_OPTIONS = [7, 30, 90] as const;
// #2324 容量条目「关」键的固定人读理由:review ignore 必填 reason,这里
// 不问人,判例里落一句能对账的话(为什么不用 watch:容量条目没有源可
// 停用,唯一出口就是关单,理由写明是运营页人工关闭)。
const CAPACITY_IGNORE_REASON = "运营页人工关闭:容量条目";
type PendingTab = "needs" | "digest";

export default function OpsPendingSection({ onUnauthorized, onDecided }: {
  onUnauthorized: () => void;
  onDecided: () => void; // 裁完 → 父级横幅重拉(同一份状态,不两处对账)
}) {
  const { t } = useI18n();
  const [items, setItems] = useState<OpsItem[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // tab 缺省「需裁决」:主树 = action != digest_ignore(#1218 痛点3)
  const [tab, setTab] = useState<PendingTab>("needs");
  // 观察档位(天),缺省 7(与旧硬编码同值,只加口不改默认行为)。共用值:
  // 各行下拉改的是同一个 state,旧行为(全部 7 天)同款,评审 P2-4 认可现状
  const [watchDays, setWatchDays] = useState<number>(7);
  // 裁完回执(role=status;行已移除,提示挂节级——回执不随行消失,#156 教训:
  // 旧审阅面回执渲染在展开行内,行收起就看不见)
  // tone: good = emerald(动作成功的正向回执);neutral = zinc(如「无可关
  // 条目」这类非错误非成功的如实反馈,评审 P1-2:不配成功绿)
  const [notice, setNotice] = useState<{ key: string; vars: Record<string, string>; tone: "good" | "neutral" } | null>(null);
  // #2324 容量条目「关」:走 review ignore(关单落判例,不是 disable——
  // 伪源没有可停用的源);成功回执同 decide 的节级 role=status。
  const ignoreCapacity = (it: OpsItem) => {
    if (busyId) return;
    setBusyId(it.id); setError(null); setNotice(null);
    postOpsReview(it.id, "ignore", { reason: CAPACITY_IGNORE_REASON })
      .then(() => {
        setNotice({ key: "ops.pending.done.ignore", vars: {}, tone: "good" });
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

  // #1245 一键关:确认弹层开关 + 请求在飞(防双击)
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [closing, setClosing] = useState(false);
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
          ? { key: "ops.pending.done.disable", vars: { source }, tone: "good" }
          : { key: "ops.pending.done.watch", vars: { date: fmtDate(r.wake_at ?? "") }, tone: "good" });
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

  // #1245 一键关已恢复项:哪些可关后端判,前端只提交与如实回显;
  // closed=0 ≠ 成功假装——给「无可关条目」回执。成功(closed>0)才
  // 重拉列表 + 通知横幅(onDecided);closed=0 列表无变化,不动两者。
  const closeRecovered = () => {
    if (closing || busyId) return;
    setClosing(true); setError(null); setNotice(null);
    closeRecoveredOpsItems()
      .then((r) => {
        if (r.closed.length === 0) {
          setNotice({ key: "ops.pending.closeRecovered.none", vars: {}, tone: "neutral" });
          return;
        }
        // 回执带关了哪些源(closed.map(source) 去重,评审 P2-1:源名可对账)
        const sources = [...new Set(r.closed.map((c) => c.source))].join(", ");
        setNotice({
          key: "ops.pending.closeRecovered.done",
          vars: { n: String(r.closed.length), sources },
          tone: "good",
        });
        load();
        onDecided();
      })
      .catch((e) => {
        if (isUnauthorized(e)) { onUnauthorized(); return; }
        setError(t("ops.pending.failed", {
          msg: opsErrorText(t, e, t("ops.pending.loadFailed")),
        }));
      })
      .finally(() => { setClosing(false); setConfirmOpen(false); });
  };

  // digest_ignore(active 且已消化)进低危 tab;其余进主树(#1218 痛点3)
  const needsItems = (items ?? []).filter((it) => it.action !== "digest_ignore");
  const digestItems = (items ?? []).filter((it) => it.action === "digest_ignore");
  const shown = tab === "needs" ? needsItems : digestItems;

  const tabChip = (id: PendingTab, label: string, count: number) => {
    const selected = tab === id;
    return (
      <button
        key={id}
        type="button"
        aria-pressed={selected}
        onClick={() => setTab(id)}
        className={`h-7 rounded-md border px-3 text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
          selected
            ? "border-emerald-500 bg-emerald-500/10 font-medium text-emerald-400"
            : "border-border text-muted-foreground hover:text-foreground"
        }`}
      >
        {/* 选中态不只靠颜色(OpsPage 台账过滤 chip 同款):emerald 底色 + Check 图标 */}
        {selected && <Check aria-hidden className="mr-1 inline-block h-3.5 w-3.5" />}
        {label} ({count})
      </button>
    );
  };

  return (
    <section aria-label={t("ops.pending.title")} className="mt-8">
      <SectionHead title={t("ops.pending.title")} count={shown.length}>
        {/* #1245 一键关已恢复项:有 active 条目才显(无条目无可关);哪些
            可关后端判,点开确认弹层写清后果后再提交 */}
        {items != null && items.length > 0 && (
          <button
            type="button"
            disabled={closing || busyId != null}
            onClick={() => { setNotice(null); setError(null); setConfirmOpen(true); }}
            className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400 disabled:opacity-40"
          >
            {t("ops.pending.closeRecovered.button")}
          </button>
        )}
        <button
          type="button"
          onClick={load}
          className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
        >
          {t("ops.pending.refresh")}
        </button>
      </SectionHead>
      {items != null && (
        <div role="group" aria-label={t("ops.pending.title")} className="mt-3 flex flex-wrap gap-1.5">
          {tabChip("needs", t("ops.pending.tab.needsRuling"), needsItems.length)}
          {tabChip("digest", t("ops.pending.tab.digest"), digestItems.length)}
        </div>
      )}
      {listError && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {listError}
        </p>
      )}
      {/* 裁完回执(role=status):停用/观察的结论一句,先于列表(行已消,
          回执不能跟着消失) */}
      {notice && (
        <p
          role="status"
          className={
            notice.tone === "good"
              ? "mt-3 rounded-md border border-emerald-500/30 bg-emerald-500/5 px-3 py-2 text-xs text-emerald-400"
              : "mt-3 rounded-md border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs text-muted-foreground"
          }
        >
          {t(notice.key, notice.vars)}
        </p>
      )}
      {/* 低危 tab 语义注解:只留证不催办(#1218 设计稿 §痛点3「证据不灭失」) */}
      {tab === "digest" && digestItems.length > 0 && (
        <p className="mt-3 text-xs text-muted-foreground">{t("ops.pending.digestNote")}</p>
      )}
      {/* 空态:基准「暂无」式居中提示(硬规⑥);加载中 items=null 不显 0;
          低危 tab 单独空态(主树空 ≠ 低危空) */}
      {items != null && shown.length === 0 && !listError && (
        <div className="mt-3 rounded-md border border-zinc-800">
          <p className="px-3 py-6 text-center text-xs text-muted-foreground">
            {t(tab === "needs" ? "ops.pending.empty" : "ops.pending.digestEmpty")}
          </p>
        </div>
      )}
      {shown.length > 0 && tab === "digest" && (
        <p className="mt-2 text-xs text-muted-foreground">
          {/* 评审 P2-3:低危条目暂无出口(仍是 active,无裁决两键)——
              一键归档归后端切片,此处先给一行提示防漏;有 entries 时才显 */}
          {t("ops.pending.digestEmptyHint")}
        </p>
      )}
      {shown.length > 0 && (
        <ul className="mt-3 divide-y divide-zinc-800 rounded-md border border-zinc-800">
          {shown.map((it) => {
            // 时间口径(#1218 痛点4):创建日从 id 日期前缀派生(mtime 会被
            // 迁机/批量重写整体刷掉,_ops_items.py:443 已知问题);>30 天显
            // 绝对日期,≤30 天相对时间,title 留完整戳(证据不灭失)
            const rt = itemCreatedTime(it.id, it.modified, now);
            const source = typeof it.args?.source === "string" ? it.args.source : "—";
            const digested = it.action === "digest_ignore";
            // 盘账本条目(PR #2321 二审 P2):伪源 disk_ledger 没有可停用
            // 的源,decide disable 后端 422 —— 只隐藏停用键与它的后果行。
            // watch 键保留(OCR-2321-3 已复现):capacity 不进自动关集、
            // Lark 卡片无键,关单出口是「关」键(#2324),watch(snooze)是暂缓出口。
            const noDisable =
                (it.dedup_key as { probe_class?: string }).probe_class === "disk_usage";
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
                {!digested && (
                  <>
                    {/* 两键并排(设计稿 §10 视觉门);后果随键,贴键写清这一步提交什么;
                        观察档位下拉随 watch 键(1–90 后端本就支持,#1218 痛点4) */}
                    <div className="mt-2 flex flex-wrap items-center gap-2">
                      {!noDisable && (
                        <button
                        type="button"
                        disabled={busyId != null}
                        onClick={() => decide(it, "disable")}
                        className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-red-400/50 hover:text-red-400 disabled:opacity-40"
                      >
                        {t("ops.pending.disable")}
                      </button>
                      )}
                      {/* #2324 容量条目(disk_usage 伪源)唯一的关单出口:
                          review ignore 落判例,行即时移除 */}
                      {noDisable && (
                        <button
                          type="button"
                          disabled={busyId != null}
                          onClick={() => ignoreCapacity(it)}
                          className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-red-400/50 hover:text-red-400 disabled:opacity-40"
                        >
                          {t("ops.pending.ignore")}
                        </button>
                      )}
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
                    {!noDisable && (
                      <p className="mt-1 text-xs text-muted-foreground">{t("ops.pending.consequence.disable")}</p>
                    )}
                    {noDisable && (
                      <p className="mt-1 text-xs text-muted-foreground">{t("ops.pending.consequence.ignore")}</p>
                    )}
                    <p className="mt-0.5 text-xs text-muted-foreground">{t("ops.pending.consequence.watch", { days: watchDays })}</p>
                  </>
                )}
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
      {/* #1245 确认弹层:后果写清——只关单,不执行停用/刷新,不执行条目
          建议动作;initialFocus="title" 同危险确认框律(回车不误触发,
          Modal.tsx #839 B2) */}
      <Modal
        open={confirmOpen}
        title={t("ops.pending.closeRecovered.title")}
        onClose={() => { if (!closing) setConfirmOpen(false); }}
        closeLabel={t("modal.cancel")}
        initialFocus="title"
      >
        <p className="text-xs text-zinc-300">{t("ops.pending.closeRecovered.confirm")}</p>
        <p className="mt-2 text-xs text-muted-foreground">{t("ops.pending.closeRecovered.consequence")}</p>
        <div className="mt-4 flex justify-end">
          {/* 取消 = Modal 自带的 DialogClose 次按钮(closeLabel);确认键唯一,
              不另造第二颗取消(避免双次按钮,#839 B1 退次逻辑) */}
          <button
            type="button"
            disabled={closing}
            onClick={closeRecovered}
            className="rounded-md border border-emerald-500/50 bg-emerald-500/10 px-4 py-1.5 text-xs font-medium text-emerald-400 transition-colors hover:bg-emerald-500/20 disabled:opacity-40"
          >
            {t("ops.pending.closeRecovered.button")}
          </button>
        </div>
      </Modal>
    </section>
  );
}
