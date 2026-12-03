import { useCallback, useEffect, useState } from "react";
import { useI18n } from "../i18n";
import {
  listAlertChannels, deleteAlertChannel, testAlertChannel, isUnauthorized,
  type AlertChannel,
} from "../api";
import { opsErrorText } from "./opsErrorText";
import { SectionHead } from "./OpsSectionHead";
import { Modal } from "../components/Modal";
import OpsChannelForm from "./OpsChannelForm";
import OpsLarkAppCard from "./OpsLarkAppCard";
import { typeOfKind, type ChannelType } from "./notifyFormSchema";

// 通知渠道面(#768 设计稿 §2/§3;#808 重做为「每渠道一张可点开的卡」,
// 所有者原话:每一个渠道的配置可以点开,里面再填详细的):
// - 三张渠道卡(飞书 / Webhook / 邮件),默认全部收起;卡头一行 = 渠道名 +
//   状态摘要(已配置 N 条 / 仅环境变量 / 未配置)+ 展开箭头(aria-expanded);
// - 展开状态记 localStorage(ipradar.notify.open),刷新不丢;
// - 卡内:该类型地址列表(ui 行可更换/删除/发条测试,env 行只读灰字——
//   后端 test 不认合成 id 必 422,分叉 C 不放测试钮)+「添加」内联表单
//   (OpsChannelForm fixedType,「添加渠道」三张单选卡不再作为入口);
// - 飞书卡展开后分两段(#812):段①「群机器人」= 地址列表 + 添加
//   (OpsChannelForm fixedType,直接填 key 或 Webhook 地址);border-t 分隔
//   线下段②「应用机器人(可选)」= OpsLarkAppCard 全部内容(五凭据向导,
//   原页面底部独立卡整段搬进卡里);
// - 保存(非「保存并测试」)→ 收起该卡并显示 saved 提示;「保存并测试」
//   保持展开显示测试结果(keepOpen 语义);删除确认仍用 Modal(值只写不回显,
//   误删找不回,分叉 H);
// - lark_app 合成行不出现在 URL 列表(kind=lark_app 已 filter),它的呈现
//   就是飞书卡内的 OpsLarkAppCard。

// 渠道卡闭集:id ↔ 渠道 kind 对齐(notifyFormSchema typeOfKind:generic=webhook)
const CARDS: ReadonlyArray<{
  id: ChannelType; kind: string; nameKey: string; addKey: string;
}> = [
  { id: "lark", kind: "lark", nameKey: "ops.notify.type.lark", addKey: "ops.notify.addGroupBot" },
  { id: "webhook", kind: "generic", nameKey: "ops.notify.type.webhook", addKey: "ops.notify.addAddress" },
  { id: "email", kind: "email", nameKey: "ops.notify.type.email", addKey: "ops.notify.addPlain" },
];

// 展开状态持久化(#808):值 = 打开的卡 id 数组 JSON;解析失败回落空集
// (坏值不炸页面,回「默认全收起」)。写入口只此两处(toggle/collapse)。
const OPEN_KEY = "ipradar.notify.open";

function readOpenSet(): ReadonlySet<string> {
  try {
    const raw = localStorage.getItem(OPEN_KEY);
    if (!raw) return new Set();
    const arr: unknown = JSON.parse(raw);
    if (!Array.isArray(arr)) return new Set();
    return new Set(arr.filter((x): x is string => typeof x === "string"));
  } catch {
    return new Set();
  }
}

type FormOpen =
  | null
  | { mode: "add"; card: ChannelType }
  | { mode: "replace"; row: AlertChannel };

type TestState = "idle" | "testing" | "ok" | "fail";

export default function OpsNotifySection({ onUnauthorized }: { onUnauthorized: () => void }) {
  const { t } = useI18n();
  const [channels, setChannels] = useState<AlertChannel[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [formOpen, setFormOpen] = useState<FormOpen>(null);
  const [deleteTarget, setDeleteTarget] = useState<AlertChannel | null>(null);
  const [testState, setTestState] = useState<Record<string, TestState>>({});
  const [openCards, setOpenCards] = useState<ReadonlySet<string>>(readOpenSet);

  const failWith = (fallback: string) => (e: unknown) => {
    if (isUnauthorized(e)) { onUnauthorized(); return; }
    setError(opsErrorText(t, e, fallback));
  };

  const load = useCallback(async () => {
    setError(null);
    try {
      const r = await listAlertChannels();
      setChannels(r.channels);
    } catch (e) {
      failWith(t("ops.notify.loadFailed"))(e);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [t, onUnauthorized]);

  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { load(); }, [load]);

  const larkApp = channels?.find((c) => c.kind === "lark_app") ?? null;
  // URL 类渠道列表(env 行只读兜底;lark_app 合成行在飞书卡内)。载荷契约
  // (api.ts #768 §2.5):PUT 是整表替换,必须带全【所有类型】的 ui 行 {id}
  // 保现值——只带本卡的行会把别的类型的渠道清空(#808 卡化时踩过,自查纠)
  const urlRows = (channels ?? []).filter((c) => c.kind !== "lark_app");
  const allUiRows = urlRows.filter((c) => c.from === "ui");
  const rowsOf = (kind: string) => urlRows.filter((c) => c.kind === kind);

  // 展开状态写盘在 setState 外做(PR #809 评审 S-4:updater 要纯,
  // StrictMode 双调 updater 会写两次——幂等,但纪律上不该)
  const toggleCard = (id: string) => {
    const next = new Set(openCards);
    if (next.has(id)) next.delete(id); else next.add(id);
    setOpenCards(next);
    localStorage.setItem(OPEN_KEY, JSON.stringify([...next]));
  };

  const collapseCard = (id: string) => {
    if (!openCards.has(id)) return;
    const next = new Set(openCards);
    next.delete(id);
    setOpenCards(next);
    localStorage.setItem(OPEN_KEY, JSON.stringify([...next]));
  };

  const removeConfirmed = () => {
    if (!deleteTarget || busy) return;
    setBusy(true);
    setError(null);
    deleteAlertChannel(deleteTarget.id)
      .then(() => listAlertChannels())
      .then((r) => {
        setChannels(r.channels);
        setDeleteTarget(null);
        setSaved(false);
      })
      .catch(failWith(t("ops.notify.saveFailed")))
      .finally(() => setBusy(false));
  };

  const runTest = (id: string) => {
    setTestState((m) => ({ ...m, [id]: "testing" }));
    testAlertChannel(id)
      .then((r) => setTestState((m) => ({ ...m, [id]: r.ok ? "ok" : "fail" })))
      .catch(() => setTestState((m) => ({ ...m, [id]: "fail" })));
  };

  const testLabel = (id: string) => {
    const st = testState[id] ?? "idle";
    return st === "testing" ? t("ops.notify.testing")
      : st === "ok" ? t("ops.notify.testOk")
      : st === "fail" ? t("ops.notify.testFail")
      : t("ops.notify.test");
  };

  // 行类型名(与更换标题共用;未知 kind 兜底显示原始 scheme)
  const kindName = (c: AlertChannel) => {
    const type = typeOfKind(c.kind);
    return type ? t(`ops.notify.kind.${c.kind}`) : c.scheme;
  };

  // 卡头状态摘要(#808):有 ui 行 = 已配置 N 条;只有 env 行 = 仅环境变量
  // (env 行也占一条渠道,计入 N);都没有 = 未配置。
  // channels 还没载入(或载入失败)时返回空串、卡头不渲染摘要(PR #809
  // 评审 P2-1,哲学 2:无证据≠清白——不知道就别说「未配置」)
  const cardSummary = (kind: string) => {
    if (channels == null) return "";
    const rows = rowsOf(kind);
    if (rows.length === 0) return t("ops.notify.cardUnset");
    const uiCount = rows.filter((c) => c.from === "ui").length;
    return uiCount > 0
      ? t("ops.notify.cardConfigured", { n: rows.length })
      : t("ops.notify.cardEnvOnly");
  };

  const onFormSaved = (rows: AlertChannel[], opts: { keepOpen: boolean }) => {
    setChannels(rows);
    setSaved(true);
    setError(null);
    if (!opts.keepOpen) {
      // 非「保存并测试」→ 表单收起 + 该卡一并收起(#808),saved 提示留节头
      const card = formOpen?.mode === "add"
        ? formOpen.card
        : formOpen?.mode === "replace" ? typeOfKind(formOpen.row.kind) : null;
      setFormOpen(null);
      if (card) collapseCard(card);
    }
  };

  return (
    <section aria-label={t("ops.notify.title")}>
      <SectionHead title={t("ops.notify.title")} />
      <p className="mt-1 text-[11px] text-zinc-500">{t("ops.notify.note")}</p>
      {saved && <p className="mt-1 text-xs text-emerald-400">{t("ops.notify.saved")}</p>}
      {error && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {error}
        </p>
      )}

      {/* 三张渠道卡(#808):默认全收起;卡头可点,展开状态记 localStorage */}
      {CARDS.map((card) => {
        const rows = rowsOf(card.kind);
        const open = openCards.has(card.id);
        const panelId = `notify-card-${card.id}`;
        // 更换表单归属:被更换行的 kind 落在这张卡才在卡内渲染
        const replacing = formOpen?.mode === "replace"
          && typeOfKind(formOpen.row.kind) === card.id ? formOpen.row : null;
        return (
          <section key={card.id} aria-label={t(card.nameKey)} className="mt-3 rounded-md border border-zinc-800">
            {/* APG 手风琴:标题 heading 内包 button(PR #809 评审 S-3) */}
            <h3 className="m-0">
              <button
                type="button"
                aria-expanded={open}
                aria-controls={panelId}
                onClick={() => toggleCard(card.id)}
                className="flex w-full items-center gap-x-3 px-4 py-3 text-left"
              >
                <span
                  aria-hidden
                  className={`shrink-0 text-[10px] text-zinc-500 transition-transform ${open ? "rotate-90" : ""}`}
                >
                  ▶
                </span>
                <span className="text-xs font-semibold text-zinc-200">{t(card.nameKey)}</span>
                {cardSummary(card.kind) !== "" && (
                  <span className="ml-auto shrink-0 text-[11px] text-zinc-500">{cardSummary(card.kind)}</span>
                )}
              </button>
            </h3>
            {/* 面板常挂用 hidden 收合(PR #809 评审 P2-2/S-3):收起只藏
                不卸载——卡内 OpsChannelForm / OpsLarkAppCard 的未保存草稿
                (五凭据向导等)不随收起丢失;aria-controls 的 id 也恒存在 */}
            <div id={panelId} hidden={!open} className="border-t border-zinc-800 px-4 py-3">
                {/* 飞书卡段①(#812):群机器人(自定义机器人)——地址列表 + 添加
                    都归这段;webhook / 邮件卡不分段,无此标题 */}
                {card.id === "lark" && (
                  <>
                    <h4 className="text-xs font-medium text-zinc-300">{t("ops.notify.larkSeg.groupBot")}</h4>
                    <p className="mt-1 text-[11px] text-zinc-500">{t("ops.notify.larkSeg.groupBotDesc")}</p>
                  </>
                )}
                {/* 地址列表(ui 行可换/删/测,env 行只读灰字) */}
                {rows.length > 0 && (
                  <ul className="divide-y divide-zinc-800/60">
                    {rows.map((c) => (
                      <li key={c.id} className="py-2.5 text-xs">
                        <div className="flex items-baseline gap-x-3">
                          <span
                            className="font-semibold text-emerald-400"
                            title={`${c.scheme} •••• ${c.tail4 ?? ""}`}
                          >
                            {kindName(c)}
                          </span>
                          {c.tail4 != null && (
                            <span className="min-w-0 truncate font-mono text-zinc-400">•••• {c.tail4}</span>
                          )}
                          {c.from === "env" ? (
                            <span className="ml-auto text-right text-[11px] text-zinc-500">
                              {t("ops.notify.envRowHint")}
                            </span>
                          ) : (
                            <span className="ml-auto flex shrink-0 gap-2">
                              <button
                                type="button"
                                onClick={() => { setFormOpen({ mode: "replace", row: c }); setSaved(false); }}
                                className="rounded-md border border-zinc-700 px-2.5 py-0.5 text-[11px] text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
                              >
                                {t("ops.notify.replace")}
                              </button>
                              <button
                                type="button"
                                onClick={() => setDeleteTarget(c)}
                                className="rounded-md border border-zinc-700 px-2.5 py-0.5 text-[11px] text-zinc-400 transition-colors hover:border-red-400/40 hover:text-red-400"
                              >
                                {t("ops.notify.remove")}
                              </button>
                              <button
                                type="button"
                                disabled={testState[c.id] === "testing"}
                                onClick={() => runTest(c.id)}
                                className={`shrink-0 rounded-md border px-2.5 py-0.5 text-[11px] transition-colors ${
                                  testState[c.id] === "ok"
                                    ? "border-emerald-500/40 text-emerald-400"
                                    : testState[c.id] === "fail"
                                      ? "border-red-400/40 text-red-400"
                                      : "border-zinc-700 text-zinc-300 hover:border-emerald-500/50 hover:text-emerald-400"
                                } disabled:opacity-40`}
                              >
                                {testLabel(c.id)}
                              </button>
                            </span>
                          )}
                        </div>
                      </li>
                    ))}
                  </ul>
                )}

                {/* 添加(卡自带入口,fixedType 直进字段,无单选卡;§2.1) */}
                <div className="mt-3">
                  {formOpen?.mode === "add" && formOpen.card === card.id ? (
                    <OpsChannelForm
                      mode="add"
                      fixedType={card.id}
                      uiRows={allUiRows}
                      onSaved={onFormSaved}
                      onCancel={() => setFormOpen(null)}
                      onUnauthorized={onUnauthorized}
                    />
                  ) : (
                    <button
                      type="button"
                      onClick={() => { setFormOpen({ mode: "add", card: card.id }); setSaved(false); }}
                      className="rounded-md border border-emerald-400/40 px-3 py-1.5 text-xs text-emerald-400 transition-colors hover:bg-emerald-400/10"
                    >
                      {t(card.addKey)}
                    </button>
                  )}
                  {replacing && (
                    <OpsChannelForm
                      mode="replace"
                      replaceRow={replacing}
                      uiRows={allUiRows}
                      onSaved={onFormSaved}
                      onCancel={() => setFormOpen(null)}
                      onUnauthorized={onUnauthorized}
                    />
                  )}
                </div>

                {/* 飞书卡专属(#812 段②):border-t 分隔线下是应用机器人——
                    小标题 + 一句说明(原 larkWantButtons 句,从 OpsChannelForm
                    搬来,避免同屏两份)+ 五凭据向导(原页面底部独立卡整段搬
                    进卡,#808;lark_app 合成行不在上面列表里) */}
                {card.id === "lark" && (
                  <div className="mt-4 border-t border-zinc-800 pt-3">
                    <h4 className="text-xs font-medium text-zinc-300">{t("ops.notify.larkSeg.appBot")}</h4>
                    <p className="mt-1 text-[11px] text-zinc-500">{t("ops.notify.larkWantButtons")}</p>
                    <OpsLarkAppCard
                      larkApp={larkApp}
                      onChanged={(next) => setChannels(next)}
                      onUnauthorized={onUnauthorized}
                    />
                  </div>
                )}
            </div>
          </section>
        );
      })}

      {/* 删除确认(危险动作才用确认对话框,分叉 H) */}
      <Modal
        open={deleteTarget != null}
        title={deleteTarget ? kindName(deleteTarget) : ""}
        onClose={() => setDeleteTarget(null)}
        closeLabel={t("ops.notify.formCancel")}
      >
        <p>{t("ops.notify.deleteConfirm")}</p>
        <button
          type="button"
          disabled={busy}
          onClick={removeConfirmed}
          className="mt-3 rounded-md border border-red-400/40 px-4 py-1.5 text-xs text-red-400 transition-colors hover:bg-red-400/10 disabled:opacity-40"
        >
          {t("ops.notify.deleteConfirmYes")}
        </button>
      </Modal>
    </section>
  );
}
