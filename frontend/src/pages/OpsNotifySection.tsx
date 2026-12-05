import { useCallback, useEffect, useState } from "react";
import { useI18n } from "../i18n";
import {
  listAlertChannels, deleteAlertChannel, testAlertChannel, testLarkApp,
  isUnauthorized, type AlertChannel,
} from "../api";
import { opsErrorText } from "./opsErrorText";
import { SectionHead } from "./OpsSectionHead";
import { Modal } from "../components/Modal";
import OpsChannelForm from "./OpsChannelForm";
import OpsLarkAppCard from "./OpsLarkAppCard";
import { typeOfKind, type ChannelType } from "./notifyFormSchema";

// 通知渠道面(#814 重做,「已配置列表 + 类型下拉添加」,交互借鉴来源只记在
// 文档仓设计稿里;取代 #808 的三张折叠卡):
// - 节头 = 标题「通知」+ 右侧实心主操作「添加通知」(票 #147 节头规范);
// - 已配置列表一行一条:类型 chip + 标题(有名显名,无名回落「类型 ·•••• 尾 4」)
//   + 来源(env 行标「来自环境变量」)+ 操作(测试 / 更换 / 删除;env 行只读,
//   只给测试——后端 test_channel 认 env 合成 id,#814 起 env 值可测);
// - 飞书应用机器人(五凭据)已配置才算一行:测试卡片 / 更换 / 清除(清除 =
//   deleteAlertChannel("lark_app") 走通用删除路由,后端转清五凭据,修批 P0-3c);
// - 添加 = 节头按钮下方内联表单:类型下拉(四种;应用机器人已配置时选项标
//   「已配置,更换」)→ 显示名(可选,≤40 字,lark_app 除外)→ 该类型字段
//   (URL 类 = OpsChannelForm fixedType;lark_app = OpsLarkAppCard 字段体);
// - 载荷契约不变(api.ts #768 §2.5):PUT 是整表替换,必须带全【所有类型】
//   的 ui 行 {id} 保现值——只带本类型的行会把别的类型的渠道清空(#808 踩过);
//   #814 起目标行带 name(空串 = 清名),未动行不带 name 键(后端保持现名);
// - 删除确认仍用 Modal(值只写不回显,误删找不回,分叉 H)。

// 表单类型闭集:三种 URL 类 + lark_app(应用机器人)
type NotifyType = ChannelType | "lark_app";

type FormOpen =
  | null
  | { mode: "add" }
  | { mode: "replace"; row: AlertChannel };

type TestState = "idle" | "testing" | "ok" | "fail";

// 类型下拉选项(lark_app 的选项文案在渲染时按已配置态加「已配置,更换」)
const TYPE_OPTIONS: ReadonlyArray<{ id: NotifyType; nameKey: string }> = [
  { id: "lark", nameKey: "ops.notify.type.lark" },
  { id: "webhook", nameKey: "ops.notify.type.webhook" },
  { id: "email", nameKey: "ops.notify.type.email" },
  { id: "lark_app", nameKey: "ops.notify.larkApp.title" },
];

export default function OpsNotifySection({ onUnauthorized }: { onUnauthorized: () => void }) {
  const { t } = useI18n();
  const [channels, setChannels] = useState<AlertChannel[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [formOpen, setFormOpen] = useState<FormOpen>(null);
  const [addType, setAddType] = useState<NotifyType>("lark");
  const [name, setName] = useState("");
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
  const larkAppConfigured =
    larkApp != null && Object.values(larkApp.fields ?? {}).some((f) => f.configured);
  // 列表 = URL 类行 + 已配置的应用机器人行(env 兜底行是后端合成行,照列);
  // lark_app 未配置不出行(fields 五项全 configured=false),列表干净(#814)
  const listRows = (channels ?? []).filter(
    (c) => c.kind !== "lark_app"
      || Object.values(c.fields ?? {}).some((f) => f.configured));
  // 载荷保现值行:全类型 ui 行(env 合成行 / lark_app 合成行不入——后端忽略)
  const allUiRows = (channels ?? []).filter((c) => c.from === "ui" && c.kind !== "lark_app");

  const openAdd = () => {
    setFormOpen({ mode: "add" });
    setAddType("lark");
    setName("");
    setSaved(false);
  };
  const openReplace = (row: AlertChannel) => {
    setFormOpen({ mode: "replace", row });
    setName(row.name ?? "");
    setSaved(false);
  };
  const closeForm = () => setFormOpen(null);

  // 表单类型:add = 下拉所选;replace = 被换行 kind(URL 行 typeOfKind,
  // lark_app 行恒 "lark_app";未知 kind 不该出现,保守落 "lark_app" 之外不成立
  // ——所以先判 lark_app 再 fallback)
  const formType: NotifyType | null =
    formOpen?.mode === "add" ? addType
      : formOpen?.mode === "replace"
        ? (typeOfKind(formOpen.row.kind) ?? (formOpen.row.kind === "lark_app" ? "lark_app" : null))
      : null;

  const onChannelFormSaved = (rows: AlertChannel[], opts: { keepOpen: boolean }) => {
    setChannels(rows);
    setSaved(true);
    setError(null);
    if (!opts.keepOpen) closeForm();
  };
  // 应用机器人字段体回调(#814):保存 / 清除后表单收起;节头 saved 提示
  // (卡片内部的「已保存」细字随卸载消失,节头这句兜底)。清除不是保存
  // (#816 评审 S-2):返回行已无 configured 字段(= 刚清除)不挂「已保存——
  // 通知即刻走新渠道」,那句话对清除不成立
  const onLarkAppChanged = (rows: AlertChannel[]) => {
    setChannels(rows);
    const app = rows.find((c) => c.kind === "lark_app");
    if (app != null && Object.values(app.fields ?? {}).some((f) => f.configured)) {
      setSaved(true);
    }
    setError(null);
    closeForm();
  };

  const removeConfirmed = () => {
    if (!deleteTarget || busy) return;
    setBusy(true);
    setError(null);
    deleteAlertChannel(deleteTarget.id)   // lark_app 行同路由:后端转清五凭据(P0-3c)
      .then(() => listAlertChannels())
      .then((r) => {
        setChannels(r.channels);
        setDeleteTarget(null);
        setSaved(false);
      })
      .catch(failWith(t("ops.notify.saveFailed")))
      .finally(() => setBusy(false));
  };

  const runTest = (c: AlertChannel) => {
    setTestState((m) => ({ ...m, [c.id]: "testing" }));
    const call = c.kind === "lark_app"
      ? testLarkApp().then((r) => r.sent)
      : testAlertChannel(c.id).then((r) => r.ok);
    call
      .then((ok) => setTestState((m) => ({ ...m, [c.id]: ok ? "ok" : "fail" })))
      .catch(() => setTestState((m) => ({ ...m, [c.id]: "fail" })));
  };

  const testLabel = (c: AlertChannel) => {
    const st = testState[c.id] ?? "idle";
    if (st === "testing") return t("ops.notify.testing");
    if (st === "ok") return t("ops.notify.testOk");
    if (st === "fail") return t("ops.notify.testFail");
    // 应用机器人行 idle 态按钮 = 「测试卡片」(与 URL 类「发条测试」区分)
    return c.kind === "lark_app" ? t("ops.notify.larkApp.testCard") : t("ops.notify.test");
  };

  // 行类型名(与更换标题共用;未知 kind 兜底显示原始 scheme)
  const kindName = (c: AlertChannel) => {
    if (c.kind === "lark_app") return t("ops.notify.larkApp.title");
    const type = typeOfKind(c.kind);
    return type ? t(`ops.notify.kind.${c.kind}`) : c.scheme;
  };

  // 行标题(#814):有名显名,无名回落「类型 ·•••• 尾4」;应用机器人行
  // 无名字无整体尾 4,但配了 app_id 就显「类型 ·•••• 尾4」(#816 评审 S-9:
  // 旧卡「已配置(•••• cli_a1)」的信息别丢,列表能看出配的是哪个 app_id)
  const rowTitle = (c: AlertChannel) => {
    if (c.kind === "lark_app") {
      return c.fields?.app_id?.configured
        ? `${kindName(c)} · •••• ${c.fields.app_id.tail4}` : null;
    }
    return c.name || `${kindName(c)} · •••• ${c.tail4 ?? ""}`;
  };

  // 父层表单 region 标题:添加 = 「添加通知」,更换 = 「更换」(内层
  // OpsChannelForm 自带「更换渠道 · {type}」region 标题,两层不重名)
  const formTitle = formOpen?.mode === "add"
    ? t("ops.notify.add")
    : formOpen?.mode === "replace" ? t("ops.notify.replace") : "";

  const inputCls =
    "w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";
  const rowBtnCls =
    "rounded-md border border-zinc-700 px-2.5 py-0.5 min-h-6 text-xs transition-colors";

  return (
    <section aria-label={t("ops.notify.title")}>
      <SectionHead title={t("ops.notify.title")}>
        <button
          type="button"
          onClick={openAdd}
          className="rounded-md bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-emerald-600"
        >
          {t("ops.notify.add")}
        </button>
      </SectionHead>
      <p className="mt-1 text-xs text-muted-foreground">{t("ops.notify.note")}</p>
      {saved && <p className="mt-1 text-xs text-emerald-400">{t("ops.notify.saved")}</p>}
      {error && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {error}
        </p>
      )}

      {/* 空状态(#814):一行都没有 = 一句话 + 添加钮放近处 */}
      {channels != null && listRows.length === 0 && (
        <div className="mt-4 rounded-md border border-dashed border-zinc-800 px-4 py-6 text-center">
          <p className="text-xs text-muted-foreground">{t("ops.notify.empty")}</p>
          <button
            type="button"
            onClick={openAdd}
            className="mt-3 rounded-md bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-emerald-600"
          >
            {t("ops.notify.add")}
          </button>
        </div>
      )}

      {/* 已配置列表(#814):一行一条,env 行只读只给测试 */}
      {listRows.length > 0 && (
        <ul className="mt-2 divide-y divide-zinc-800/60">
          {listRows.map((c) => (
            <li key={c.id} className="flex items-baseline gap-x-3 py-2.5 text-xs">
              <span
                className="shrink-0 rounded border border-emerald-500/30 px-1.5 py-0.5 text-xs text-emerald-400"
                title={c.kind === "lark_app" ? undefined : `${c.scheme} •••• ${c.tail4 ?? ""}`}
              >
                {kindName(c)}
              </span>
              {rowTitle(c) != null && (
                <span className="min-w-0 truncate font-semibold text-zinc-200">{rowTitle(c)}</span>
              )}
              {c.from === "env" && (
                <span className="shrink-0 text-xs text-muted-foreground">{t("ops.notify.envRowHint")}</span>
              )}
              <span className="ml-auto flex shrink-0 gap-2">
                {/* URL 类 ui 行:更换 / 删除;env 行只读不给(#814) */}
                {c.from === "ui" && c.kind !== "lark_app" && (
                  <>
                    <button
                      type="button"
                      onClick={() => openReplace(c)}
                      className={`${rowBtnCls} text-zinc-300 hover:border-emerald-500/50 hover:text-emerald-400`}
                    >
                      {t("ops.notify.replace")}
                    </button>
                    <button
                      type="button"
                      onClick={() => setDeleteTarget(c)}
                      className={`${rowBtnCls} text-zinc-400 hover:border-red-400/40 hover:text-red-400`}
                    >
                      {t("ops.notify.remove")}
                    </button>
                  </>
                )}
                {/* 应用机器人行:更换(进五凭据表单)/ 清除(确认后清五凭据) */}
                {c.kind === "lark_app" && (
                  <>
                    <button
                      type="button"
                      onClick={() => openReplace(c)}
                      className={`${rowBtnCls} text-zinc-300 hover:border-emerald-500/50 hover:text-emerald-400`}
                    >
                      {t("ops.notify.replace")}
                    </button>
                    <button
                      type="button"
                      onClick={() => setDeleteTarget(c)}
                      className={`${rowBtnCls} text-zinc-400 hover:border-red-400/40 hover:text-red-400`}
                    >
                      {t("ops.notify.larkApp.clear")}
                    </button>
                  </>
                )}
                {/* 测试:所有行都有(env 行后端认 env 合成 id;应用机器人 = 测试卡片) */}
                <button
                  type="button"
                  disabled={testState[c.id] === "testing"}
                  onClick={() => runTest(c)}
                  className={`${rowBtnCls} ${
                    testState[c.id] === "ok"
                      ? "border-emerald-500/40 text-emerald-400"
                      : testState[c.id] === "fail"
                        ? "border-red-400/40 text-red-400"
                        : "text-zinc-300 hover:border-emerald-500/50 hover:text-emerald-400"
                  } disabled:opacity-40`}
                >
                  {testLabel(c)}
                </button>
              </span>
            </li>
          ))}
        </ul>
      )}

      {/* 内联表单(#814):添加 / 更换共用;类型下拉 + 显示名 + 类型字段 */}
      {formOpen && formType != null && (
        <section aria-label={formTitle} className="mt-3 flex flex-col gap-3 rounded-md border border-zinc-800 p-4">
          <label className="flex flex-col gap-1 text-xs text-zinc-400">
            <span>{t("ops.notify.selectType")}</span>
            <select
              value={formType}
              disabled={formOpen.mode === "replace"}
              aria-label={t("ops.notify.selectType")}
              onChange={(e) => { setAddType(e.target.value as NotifyType); setSaved(false); }}
              className={inputCls}
            >
              {TYPE_OPTIONS.map(({ id, nameKey }) => (
                <option key={id} value={id}>
                  {id === "lark_app" && larkAppConfigured
                    ? t("ops.notify.larkApp.replaceOption")
                    : t(nameKey)}
                </option>
              ))}
            </select>
          </label>
          {/* 显示名:可选,≤40 字(maxLength 前端挡,后端 422 兜底);lark_app 无名字 */}
          {formType !== "lark_app" && (
            <label className="flex flex-col gap-1 text-xs text-zinc-400">
              <span>{t("ops.notify.nameLabel")}</span>
              <input
                type="text"
                autoComplete="off"
                maxLength={40}
                aria-label={t("ops.notify.nameLabel")}
                value={name}
                onChange={(e) => setName(e.target.value)}
                className={inputCls}
              />
            </label>
          )}
          {formType === "lark_app" ? (
            <>
              {/* larkWantButtons(#813 评审 P2-1 改口):一句不打架的说明,
                  群机器人「只能发文字」口径统一 */}
              <p className="text-xs text-muted-foreground">{t("ops.notify.larkWantButtons")}</p>
              <OpsLarkAppCard
                larkApp={larkApp}
                onChanged={onLarkAppChanged}
                onUnauthorized={onUnauthorized}
              />
            </>
          ) : formOpen.mode === "add" ? (
            <OpsChannelForm
              key={`${formOpen.mode}:${formType}`}
              mode="add"
              fixedType={formType}
              uiRows={allUiRows}
              name={name}
              onSaved={onChannelFormSaved}
              onCancel={closeForm}
              onUnauthorized={onUnauthorized}
            />
          ) : (
            <OpsChannelForm
              key={`${formOpen.mode}:${formType}`}
              mode="replace"
              replaceRow={formOpen.row}
              uiRows={allUiRows}
              name={name}
              onSaved={onChannelFormSaved}
              onCancel={closeForm}
              onUnauthorized={onUnauthorized}
            />
          )}
        </section>
      )}

      {/* 删除 / 清除确认(危险动作才用确认对话框,分叉 H)。#839 B2:
          initialFocus="title" = 焦点落标题而非删除钮(回车不再即删);
          删除钮红实心(危险主操作),取消 = Modal 关闭钮描边。按钮顺序
          照本仓弹窗约定:动作钮(children)在上,Modal 关闭钮收尾。 */}
      <Modal
        open={deleteTarget != null}
        title={deleteTarget ? kindName(deleteTarget) : ""}
        onClose={() => setDeleteTarget(null)}
        closeLabel={t("ops.notify.formCancel")}
        initialFocus="title"
      >
        <p>
          {deleteTarget?.kind === "lark_app"
            ? t("ops.notify.larkApp.clearConfirm")
            : t("ops.notify.deleteConfirm")}
        </p>
        <button
          type="button"
          disabled={busy}
          onClick={removeConfirmed}
          className="mt-3 rounded-md bg-red-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-red-600 active:scale-[0.98] disabled:opacity-40"
        >
          {deleteTarget?.kind === "lark_app"
            ? t("ops.notify.larkApp.clear")
            : t("ops.notify.deleteConfirmYes")}
        </button>
      </Modal>
    </section>
  );
}
