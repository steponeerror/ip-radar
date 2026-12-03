import { useState } from "react";
import { useI18n } from "../i18n";
import {
  putAlertChannels, testAlertChannel, isUnauthorized,
  type AlertChannel,
} from "../api";
import { opsErrorText } from "./opsErrorText";
import {
  buildChannelValue, typeOfKind,
  type ChannelType, type FieldErrors,
  type LarkValues, type WebhookValues, type EmailValues,
} from "./notifyFormSchema";

// 添加 / 更换渠道的内联表单(#768 设计稿 §2.2–§2.5;#808 扩 fixedType):
// - 未传 fixedType 时先三张单选卡选类型(原生 radio,只有三类不上拉),
//   再按类型渲染字段;#808 起每个渠道卡自带添加入口,传 fixedType 后不渲染
//   单选卡,直接进该类型字段(三张单选卡不再是入口);
// - 地址在前端拼(notifyFormSchema 纯函数,拼法表 §2.4),提交值只有一条
//   白名单 scheme 开头的串;
// - 保存 = 一次 PUT(载荷带全现有 ui 行 {id} 保现值,新增行只带 value);
// - 「发条测试」= 先保存再测(裁决 D;后端 test 只认已保存的 id),
//   结果写在表单下方,表单保持打开(保存按钮才收起)。
// 凭据框(webhook 地址 / 各密码)= type=password + new-password;
// 非凭据(主机、端口、账号、收件人)= autoComplete="off"(#399 同律,G-09/D-06)。

const TYPES: ReadonlyArray<{ id: ChannelType; nameKey: string; descKey: string }> = [
  { id: "lark", nameKey: "ops.notify.type.lark", descKey: "ops.notify.type.larkDesc" },
  { id: "webhook", nameKey: "ops.notify.type.webhook", descKey: "ops.notify.type.webhookDesc" },
  { id: "email", nameKey: "ops.notify.type.email", descKey: "ops.notify.type.emailDesc" },
];

type TestPhase = "idle" | "busy" | "ok" | "fail";

interface Props {
  mode: "add" | "replace";
  replaceRow?: AlertChannel;   // mode === "replace" 时必带(kind 定表单类型)
  fixedType?: ChannelType;     // #808:固定类型(渠道卡自带入口),不渲染单选卡
  uiRows: AlertChannel[];      // 现有 ui 行(from === "ui";载荷保现值用)
  onSaved: (channels: AlertChannel[], opts: { keepOpen: boolean }) => void;
  onCancel: () => void;
  onUnauthorized: () => void;
}

export default function OpsChannelForm(
  { mode, replaceRow, fixedType, uiRows, onSaved, onCancel, onUnauthorized }: Props,
) {
  const { t } = useI18n();
  const [type, setType] = useState<ChannelType | null>(
    mode === "replace" ? typeOfKind(replaceRow?.kind ?? "") : fixedType ?? null);
  const [larkUrl, setLarkUrl] = useState("");
  const [webhook, setWebhook] = useState<WebhookValues>(
    { url: "", encoding: "json", authUser: "", authPassword: "" });
  const [email, setEmail] = useState<EmailValues>(
    { host: "", port: "", mode: "starttls", user: "", password: "", to: "", from: "" });
  const [errors, setErrors] = useState<FieldErrors>({});
  const [busy, setBusy] = useState(false);
  const [testPhase, setTestPhase] = useState<TestPhase>("idle");
  const [testDetail, setTestDetail] = useState("");
  // 「发条测试」可重复点(失败重试):新增行保存一次后 id 已在列表里,
  // 二次测试不能再靠「不在旧集合」探测,记住首次拿到的 id
  const [savedId, setSavedId] = useState<string | null>(null);

  const failWith = (fallback: string) => (e: unknown) => {
    if (isUnauthorized(e)) { onUnauthorized(); return; }
    setTestPhase("fail");
    setTestDetail(opsErrorText(t, e, fallback));
  };

  const submit = async (thenTest: boolean) => {
    if (busy || type == null) return;
    const values: LarkValues | WebhookValues | EmailValues =
      type === "lark" ? { url: larkUrl } : type === "webhook" ? webhook : email;
    const built = buildChannelValue(type, values);
    if (!built.value) { setErrors(built.errors); return; }
    const value: string = built.value;
    setErrors({});
    // 载荷契约(§2.5):现有 ui 行只回 {id}(value 缺省 = 保持现值,前端
    // 不可能重填原值);目标行回 {id, value}。目标 = 更换行,或新增模式
    // 已保存过的 savedId(P1-1,PR #773 评审:后端 set_all 对无 id 行一律
    // 新增且无去重,新增后重复点「发条测试」若再 push 裸 {value},每次都
    // 会多加一条同值渠道;targetId 命中已有行即改为替换)。
    // targetId 为空(新增模式首次提交)才追加 {value} 新行。
    const targetId = mode === "replace" ? replaceRow?.id : savedId;
    const payload: Array<{ id?: string; value?: string }> = uiRows.map((r) =>
      r.id === targetId ? { id: r.id, value } : { id: r.id });
    if (targetId == null) payload.push({ value });
    setBusy(true);
    setTestPhase(thenTest ? "busy" : "idle");
    try {
      const r = await putAlertChannels({ channels: payload });
      onSaved(r.channels, { keepOpen: thenTest });
      if (!thenTest) return;
      // 目标行 id:更换行 / savedId 已知;新增首次提交 = 返回列表里不在
      // 旧集合中的 ui 行,存进 savedId 供下一轮直接命中
      const prevIds = new Set(uiRows.map((row) => row.id));
      const newId = targetId
        ?? r.channels.find((c) => c.from === "ui" && !prevIds.has(c.id))?.id;
      if (mode === "add" && newId) setSavedId(newId);
      if (!newId) { setTestPhase("fail"); setTestDetail(t("ops.notify.saveFailed")); return; }
      const tr = await testAlertChannel(newId);
      if (tr.ok) { setTestPhase("ok"); setTestDetail(""); }
      else { setTestPhase("fail"); setTestDetail(tr.detail || t("ops.notify.testFail")); }
    } catch (e) {
      failWith(t("ops.notify.saveFailed"))(e);
    } finally {
      setBusy(false);
    }
  };

  const inputCls =
    "w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus:border-emerald-600 focus:outline-none";
  const field = (
    labelKey: string, errKey: string | undefined,
    props: React.InputHTMLAttributes<HTMLInputElement>,
  ) => (
    <label className="flex flex-col gap-1 text-xs text-zinc-400">
      <span>{t(labelKey)}</span>
      <input {...props} aria-label={t(labelKey)} className={inputCls} />
      {errKey && <span className="text-[11px] text-red-400">{t(errKey)}</span>}
    </label>
  );

  return (
    <section aria-label={mode === "replace"
      ? t("ops.notify.replaceTitle", { type: type != null ? t(typeNameKey(type)) : "" })
      : fixedType != null
        ? t("ops.notify.addTitle", { type: t(typeNameKey(fixedType)) })
        : t("ops.notify.pickType")}
      className="mt-3 rounded-md border border-zinc-800 p-4"
    >
      {mode === "replace" ? (
        <p className="text-xs font-semibold text-zinc-200">
          {t("ops.notify.replaceTitle", { type: type != null ? t(typeNameKey(type)) : "" })}
        </p>
      ) : fixedType != null ? null : (
        <>
          <p className="text-xs font-semibold text-zinc-200">{t("ops.notify.pickType")}</p>
          <div className="mt-2 grid grid-cols-1 gap-2 md:grid-cols-3">
            {TYPES.map((card) => (
              <label key={card.id}
                className={`flex cursor-pointer flex-col gap-1 rounded-md border px-3 py-2 text-xs transition-colors ${
                  type === card.id
                    ? "border-emerald-500/60 text-zinc-200"
                    : "border-zinc-700 text-zinc-400 hover:border-emerald-500/40"
                }`}
              >
                <span className="flex items-center gap-2 font-semibold">
                  <input
                    type="radio"
                    name="channel-type"
                    aria-label={t(card.nameKey)}
                    checked={type === card.id}
                    onChange={() => { setType(card.id); setErrors({}); }}
                  />
                  {t(card.nameKey)}
                </span>
                <span className="text-[11px] font-normal text-zinc-500">{t(card.descKey)}</span>
              </label>
            ))}
          </div>
        </>
      )}

      {type === "lark" && (
        <div className="mt-3 flex flex-col gap-2">
          {field("ops.notify.larkWebhook", errors.url, {
            type: "password",
            autoComplete: "new-password",
            value: larkUrl,
            onChange: (e) => { setLarkUrl(e.target.value); setErrors((v) => ({ ...v, url: "" })); },
          })}
          <p className="text-[11px] text-zinc-500">
            {t("ops.notify.larkWebhookHelp")}{" "}
            <a
              href="https://www.feishu.cn/hc/zh-CN/articles/360024984973"
              target="_blank"
              rel="noreferrer"
              className="text-emerald-400 underline hover:text-emerald-300"
            >
              feishu.cn/hc/zh-CN/articles/360024984973
            </a>
          </p>
          {/* 设计 §2.2:「表单下方一行」(S-11,PR #773 评审;原在地址字段上方) */}
          <p className="text-[11px] text-zinc-500">{t("ops.notify.larkWantButtons")}</p>
        </div>
      )}

      {type === "webhook" && (
        <div className="mt-3 flex flex-col gap-2">
          {field("ops.notify.webhookUrl", errors.url, {
            type: "password",
            autoComplete: "new-password",
            value: webhook.url,
            onChange: (e) => {
              setWebhook((v) => ({ ...v, url: e.target.value }));
              setErrors((s) => ({ ...s, url: "" }));
            },
          })}
          <p className="text-[11px] text-zinc-500">{t("ops.notify.webhookUrlHelp")}</p>
          <fieldset className="flex flex-wrap items-center gap-4 text-xs text-zinc-400">
            <legend className="mb-1">{t("ops.notify.encoding")}</legend>
            {(["json", "form"] as const).map((enc) => (
              <label key={enc} className="flex items-center gap-1.5">
                <input
                  type="radio"
                  name="channel-encoding"
                  aria-label={t(`ops.notify.encoding.${enc}`)}
                  checked={webhook.encoding === enc}
                  onChange={() => setWebhook((v) => ({ ...v, encoding: enc }))}
                />
                {t(`ops.notify.encoding.${enc}`)}
              </label>
            ))}
          </fieldset>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {field("ops.notify.authUser", errors.authUser, {
              type: "text",
              autoComplete: "off",
              value: webhook.authUser,
              onChange: (e) => {
                setWebhook((v) => ({ ...v, authUser: e.target.value }));
                setErrors((s) => ({ ...s, authUser: "" }));
              },
            })}
            {field("ops.notify.authPassword", undefined, {
              type: "password",
              autoComplete: "new-password",
              value: webhook.authPassword,
              onChange: (e) => setWebhook((v) => ({ ...v, authPassword: e.target.value })),
            })}
          </div>
        </div>
      )}

      {type === "email" && (
        <div className="mt-3 flex flex-col gap-2">
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {field("ops.notify.smtpHost", errors.host, {
              type: "text",
              autoComplete: "off",
              value: email.host,
              onChange: (e) => {
                setEmail((v) => ({ ...v, host: e.target.value }));
                setErrors((s) => ({ ...s, host: "" }));
              },
            })}
            <label className="flex flex-col gap-1 text-xs text-zinc-400">
              <span>{t("ops.notify.smtpPort")}</span>
              <input
                type="text"
                autoComplete="off"
                aria-label={t("ops.notify.smtpPort")}
                value={email.port}
                onChange={(e) => {
                  setEmail((v) => ({ ...v, port: e.target.value }));
                  setErrors((s) => ({ ...s, port: "" }));
                }}
                className={inputCls}
              />
              {errors.port && <span className="text-[11px] text-red-400">{t(errors.port)}</span>}
              <span className="text-[11px] text-zinc-500">{t("ops.notify.smtpPortHint")}</span>
            </label>
          </div>
          <fieldset className="flex flex-wrap items-center gap-4 text-xs text-zinc-400">
            <legend className="mb-1">{t("ops.notify.smtpMode")}</legend>
            {(["starttls", "ssl", "insecure"] as const).map((m) => (
              <label key={m} className="flex items-center gap-1.5">
                <input
                  type="radio"
                  name="channel-smtp-mode"
                  aria-label={t(`ops.notify.smtpMode.mode.${m}`)}
                  checked={email.mode === m}
                  onChange={() => setEmail((v) => ({ ...v, mode: m }))}
                />
                {t(`ops.notify.smtpMode.mode.${m}`)}
              </label>
            ))}
          </fieldset>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {field("ops.notify.smtpUser", errors.user, {
              type: "text",
              autoComplete: "off",
              value: email.user,
              onChange: (e) => {
                setEmail((v) => ({ ...v, user: e.target.value }));
                setErrors((s) => ({ ...s, user: "" }));
              },
            })}
            {field("ops.notify.smtpPassword", errors.password, {
              type: "password",
              autoComplete: "new-password",
              value: email.password,
              onChange: (e) => {
                setEmail((v) => ({ ...v, password: e.target.value }));
                setErrors((s) => ({ ...s, password: "" }));
              },
            })}
            {field("ops.notify.smtpTo", errors.to, {
              type: "text",
              autoComplete: "off",
              value: email.to,
              onChange: (e) => {
                setEmail((v) => ({ ...v, to: e.target.value }));
                setErrors((s) => ({ ...s, to: "" }));
              },
            })}
            {field("ops.notify.smtpFrom", errors.from, {
              type: "text",
              autoComplete: "off",
              value: email.from,
              onChange: (e) => {
                setEmail((v) => ({ ...v, from: e.target.value }));
                setErrors((s) => ({ ...s, from: "" }));
              },
            })}
          </div>
          <p className="text-[11px] text-zinc-500">{t("ops.notify.emailHelp")}</p>
        </div>
      )}

      {errors.form && (
        <p role="alert" className="mt-2 text-[11px] text-amber-400/90">{t(errors.form)}</p>
      )}

      <div className="mt-3 flex flex-wrap items-center gap-2">
        {type != null && (
          <>
            <button
              type="button"
              disabled={busy}
              onClick={() => submit(true)}
              className="rounded-md border border-emerald-400/40 px-3 py-1.5 text-xs text-emerald-400 transition-colors hover:bg-emerald-400/10 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {t("ops.notify.formTest")}
            </button>
            <span className="text-[11px] text-zinc-500">{t("ops.notify.formTestHint")}</span>
          </>
        )}
        <span className="ml-auto flex gap-2">
          <button
            type="button"
            onClick={onCancel}
            className="rounded-md border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 transition-colors hover:border-zinc-500"
          >
            {t("ops.notify.formCancel")}
          </button>
          <button
            type="button"
            disabled={busy || type == null}
            onClick={() => submit(false)}
            className="rounded-md bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 transition-transform hover:scale-[1.02] disabled:cursor-not-allowed disabled:opacity-40"
          >
            {t("ops.notify.formSave")}
          </button>
        </span>
      </div>
      {testPhase === "busy" && (
        <p className="mt-2 text-[11px] text-zinc-400">{t("ops.notify.testSending")}</p>
      )}
      {testPhase === "ok" && (
        <p className="mt-2 text-[11px] text-emerald-400">{t("ops.notify.testSent")}</p>
      )}
      {testPhase === "fail" && (
        <p role="alert" className="mt-2 text-[11px] text-red-400">
          {t("ops.notify.testFailDetail", { detail: testDetail })}
        </p>
      )}
    </section>
  );
}

function typeNameKey(type: ChannelType): string {
  return TYPES.find((c) => c.id === type)?.nameKey ?? "";
}
