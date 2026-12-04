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
// - Props 是判别联合(PR #809 评审 P2-3 选 A):add 恒带 fixedType、
//   replace 恒带 replaceRow——原「三张单选卡选类型」路径自 #808 起零调
//   用方,已删除。#814 重做后渠道卡不存在了:类型由父级(OpsNotifySection)
//   的下拉定,fixedType 即父级所选;父层还负责用 key={`${mode}:${type}`}
//   换类型时重挂本表单(否则 savedId 跨类型泄漏,#816 评审 P1-1);
// - 地址在前端拼(notifyFormSchema 纯函数,拼法表 §2.4),提交值只有一条
//   白名单 scheme 开头的串;
// - 保存 = 一次 PUT(载荷带全现有 ui 行 {id} 保现值,新增行只带 value);
// - 「发条测试」= 先保存再测(裁决 D;后端 test 只认已保存的 id),
//   结果写在表单下方,表单保持打开(保存按钮才收起)。
// 凭据框(webhook 地址 / 各密码)= type=password + new-password;
// 非凭据(主机、端口、账号、收件人)= autoComplete="off"(#399 同律,G-09/D-06)。

const TYPES: ReadonlyArray<{ id: ChannelType; nameKey: string }> = [
  { id: "lark", nameKey: "ops.notify.type.lark" },
  { id: "webhook", nameKey: "ops.notify.type.webhook" },
  { id: "email", nameKey: "ops.notify.type.email" },
];

type TestPhase = "idle" | "busy" | "ok" | "fail";

type Props =
  | {
      mode: "add";
      fixedType: ChannelType;   // 渠道卡自带入口,直进该类型字段
      uiRows: AlertChannel[];   // 现有 ui 行(from === "ui";载荷保现值用)
      name: string;             // 显示名(#814;受控,状态在父级——类型下拉/名字框都在父级)
      onSaved: (channels: AlertChannel[], opts: { keepOpen: boolean }) => void;
      onCancel: () => void;
      onUnauthorized: () => void;
    }
  | {
      mode: "replace";
      replaceRow: AlertChannel; // 被更换的行(kind 定表单类型)
      uiRows: AlertChannel[];
      name: string;             // 显示名(#814;父级预填 replaceRow.name,可清空)
      onSaved: (channels: AlertChannel[], opts: { keepOpen: boolean }) => void;
      onCancel: () => void;
      onUnauthorized: () => void;
    };

export default function OpsChannelForm(props: Props) {
  const { mode, uiRows, onSaved, onCancel, onUnauthorized } = props;
  const { t } = useI18n();
  // 类型判别联合后恒定:P2-3 起无单选卡,add = fixedType、replace = 被换行
  // 的 kind(未知 kind 回 null → 保存钮禁用,与旧行为一致)
  const type: ChannelType | null =
    props.mode === "add"
      ? props.fixedType
      : typeOfKind(props.replaceRow.kind);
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
    // 载荷契约(§2.5;#814 加 name):现有 ui 行只回 {id}(value 缺省 =
    // 保持现值;name 键缺省 = 保持现名——未动行绝不能被顺手清名)。目标 =
    // 更换行或已保存过的 savedId(P1-1,PR #773 评审:后端 set_all 对无 id
    // 行一律新增且无去重,targetId 命中已有行即改为替换)。目标行 name:
    // replace 恒带(name 空串 = 后端清名;预填名被清空时必须送得到);
    // 新增行只在名字非空时带(空串不带键 = 后端无名,老文件形状不变)。
    const trimmedName = props.name.trim();
    const targetId = props.mode === "replace" ? props.replaceRow.id : savedId;
    const payload: Array<{ id?: string; value?: string; name?: string | null }> =
      uiRows.map((r) =>
        r.id === targetId
          ? { id: r.id, value, name: trimmedName }
          : { id: r.id });
    if (targetId == null) {
      payload.push(trimmedName ? { value, name: trimmedName } : { value });
    }
    setBusy(true);
    setTestPhase(thenTest ? "busy" : "idle");
    try {
      const r = await putAlertChannels({ channels: payload });
      onSaved(r.channels, { keepOpen: thenTest });
      if (!thenTest) return;
      // 目标行 id:更换行 / savedId 已知;新增首次提交 = 返回列表里不在
      // 旧集合中的 ui 行,存进 savedId 供下一轮直接命中。合成行 lark_app
      // from 恒 "ui" 且不在 prevIds(#814 起 fixture/真实列表都可能带),
      // 不排除会被误当新行去测 —— 后端 /{cid}/test 对 lark_app 必 422
      const prevIds = new Set(uiRows.map((row) => row.id));
      const newId = targetId
        ?? r.channels.find((c) => c.from === "ui" && !prevIds.has(c.id)
          && !["lark_app", "env"].includes(c.id))?.id;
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
    "w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";
  const field = (
    labelKey: string, errKey: string | undefined,
    props: React.InputHTMLAttributes<HTMLInputElement>,
  ) => (
    <label className="flex flex-col gap-1 text-xs text-zinc-400">
      <span>{t(labelKey)}</span>
      <input {...props} aria-label={t(labelKey)} className={inputCls} />
      {errKey && <span className="text-xs text-red-400">{t(errKey)}</span>}
    </label>
  );

  return (
    <section
      aria-label={props.mode === "replace"
        ? t("ops.notify.replaceTitle", { type: type != null ? t(typeNameKey(type)) : "" })
        : t("ops.notify.addTitle", { type: t(typeNameKey(props.fixedType)) })}
      className="mt-3 rounded-md border border-zinc-800 p-4"
    >
      {props.mode === "replace" && (
        <p className="text-xs font-semibold text-zinc-200">
          {t("ops.notify.replaceTitle", { type: type != null ? t(typeNameKey(type)) : "" })}
        </p>
      )}

      {type === "lark" && (
        <div className="mt-3 flex flex-col gap-2">
          {field("ops.notify.larkWebhook", errors.url, {
            type: "password",
            autoComplete: "new-password",
            value: larkUrl,
            onChange: (e) => { setLarkUrl(e.target.value); setErrors((v) => ({ ...v, url: "" })); },
          })}
          <p className="text-xs text-muted-foreground">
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
          {/* larkWantButtons(#813 P2-1 改口)只在 lark_app 表单体上方渲染
              (父级 OpsNotifySection),URL 类表单不带——否则同屏两份 */}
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
          <p className="text-xs text-muted-foreground">{t("ops.notify.webhookUrlHelp")}</p>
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
              {errors.port && <span className="text-xs text-red-400">{t(errors.port)}</span>}
              <span className="text-xs text-muted-foreground">{t("ops.notify.smtpPortHint")}</span>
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
          <p className="text-xs text-muted-foreground">{t("ops.notify.emailHelp")}</p>
        </div>
      )}

      {errors.form && (
        <p role="alert" className="mt-2 text-xs text-amber-400/90">{t(errors.form)}</p>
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
            <span className="text-xs text-muted-foreground">{t("ops.notify.formTestHint")}</span>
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
        <p className="mt-2 text-xs text-zinc-400">{t("ops.notify.testSending")}</p>
      )}
      {testPhase === "ok" && (
        <p className="mt-2 text-xs text-emerald-400">{t("ops.notify.testSent")}</p>
      )}
      {testPhase === "fail" && (
        <p role="alert" className="mt-2 text-xs text-red-400">
          {t("ops.notify.testFailDetail", { detail: testDetail })}
        </p>
      )}
    </section>
  );
}

function typeNameKey(type: ChannelType): string {
  return TYPES.find((c) => c.id === type)?.nameKey ?? "";
}
