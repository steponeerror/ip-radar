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
import { typeOfKind } from "./notifyFormSchema";

// 通知渠道面(#768 设计稿 §2/§3,重做;取代 #742 的「保存全部」整表草稿):
// - 每行 = 类型中文名 + 尾 4 + 来源;ui 行可更换(打开同类型表单)/ 删除
//   (确认后立即 DELETE)/ 发条测试;env 行只读灰字(后端 test 不认合成 id,
//   必 422,分叉 C 不放测试钮);
// - 「添加渠道」→ 内联表单:三张单选卡选类型 → 该类型字段 → 保存 / 发条测试
//   (先保存再测,裁决 D)/ 取消;逐表单保存,没有「保存全部」与草稿行;
// - lark_app 合成行不出现在 URL 列表(kind=lark_app 已 filter),它的呈现
//   就是下方 OpsLarkAppCard(§3);
// - 删除有确认框(值只写不回显,误删找不回,分叉 H)。

type FormOpen =
  | null
  | { mode: "add" }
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
  // URL 类渠道列表(env 行只读兜底;lark_app 合成行走下方卡片)
  const urlRows = (channels ?? []).filter((c) => c.kind !== "lark_app");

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

  // 单选卡/表单选中后的类型名(列表行 + 更换标题共用)
  const kindName = (c: AlertChannel) => {
    const type = typeOfKind(c.kind);
    return type ? t(`ops.notify.kind.${c.kind}`) : c.scheme;
  };

  const onFormSaved = (rows: AlertChannel[], opts: { keepOpen: boolean }) => {
    setChannels(rows);
    setSaved(true);
    setError(null);
    if (!opts.keepOpen) setFormOpen(null);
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

      {/* 渠道列表(ui 行可换/删/测,env 行只读灰字,设计稿 §2.6) */}
      {channels != null && urlRows.length === 0 && (
        <p className="mt-3 rounded-md border border-zinc-800 px-3 py-6 text-center text-xs text-zinc-500">
          {t("ops.notify.empty")}
        </p>
      )}
      {urlRows.length > 0 && (
        <ul className="mt-3 divide-y divide-zinc-800 rounded-md border border-zinc-800">
          {urlRows.map((c) => (
            <li key={c.id} className="px-4 py-2.5 text-xs">
              <div className="flex items-baseline gap-x-3">
                <span
                  className="font-semibold text-emerald-400"
                  title={`${c.scheme} •••• ${c.tail4 ?? ""}`}
                >
                  {kindName(c)}
                </span>
                {c.tail4 != null && (
                  <span className="font-mono text-zinc-400">•••• {c.tail4}</span>
                )}
                {c.from === "env" ? (
                  <span className="ml-auto text-[11px] text-zinc-500">
                    {t("ops.notify.envRowHint")}
                  </span>
                ) : (
                  <span className="ml-auto flex shrink-0 gap-2">
                    <button
                      type="button"
                      onClick={() => setFormOpen({ mode: "replace", row: c })}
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

      {/* 添加渠道 → 内联表单(三张单选卡 → 按类型字段;§2.1) */}
      <div className="mt-3">
        {!formOpen || formOpen.mode === "replace" ? (
          <button
            type="button"
            onClick={() => { setFormOpen({ mode: "add" }); setSaved(false); }}
            className="rounded-md border border-emerald-400/40 px-3 py-1.5 text-xs text-emerald-400 transition-colors hover:bg-emerald-400/10"
          >
            {t("ops.notify.add")}
          </button>
        ) : (
          <OpsChannelForm
            mode="add"
            uiRows={urlRows.filter((c) => c.from === "ui")}
            onSaved={onFormSaved}
            onCancel={() => setFormOpen(null)}
            onUnauthorized={onUnauthorized}
          />
        )}
        {formOpen?.mode === "replace" && (
          <OpsChannelForm
            mode="replace"
            replaceRow={formOpen.row}
            uiRows={urlRows.filter((c) => c.from === "ui")}
            onSaved={onFormSaved}
            onCancel={() => setFormOpen(null)}
            onUnauthorized={onUnauthorized}
          />
        )}
      </div>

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

      {/* 飞书 / Lark 应用卡(§3;lark_app 合成行不出现在上面列表里) */}
      <OpsLarkAppCard
        larkApp={larkApp}
        onChanged={(rows) => setChannels(rows)}
        onUnauthorized={onUnauthorized}
      />
    </section>
  );
}
