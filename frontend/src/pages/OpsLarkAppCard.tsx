import { useState } from "react";
import { useI18n } from "../i18n";
import {
  listAlertChannels, putLarkApp, clearLarkApp, testLarkApp, isUnauthorized,
  type AlertChannel, type LarkAppCredentials,
} from "../api";
import { opsErrorText } from "./opsErrorText";
import { Modal } from "../components/Modal";

// 飞书 / Lark 应用表单体(#768 设计稿 §3;#814 重构:可见标题与两段说明
// 已拆掉——#813 评审 P2-2 同屏两套标题,整卡作为「飞书应用机器人」类型的
// 表单嵌在通知页添加/更换表单里,类型名/说明由父级渲染;aria-label 保留
// 给测试定位):
// - 字段分三组(裁决 6):回调(Token/Encrypt Key)→ 凭证(App ID/Secret)→ 群(chat_id),
//   组序 = 向导步骤顺序;
// - 旁边 <details> 折叠九步说明(文案搬 lark-app-wizard.md,§3.3;仓库先例
//   OpsPackagesSection/OpsCockpit,不引新组件);
// - 回调地址按当前站点算(location.origin),不再写死演示站域名;
// - 保存走独立 PUT /lark-app(#768 分叉 I:合并 PUT 的 channels 缺省 [] 会
//   顺手清空 URL 列表);清除有确认(值只写不回显,误清找不回);
// - 「发张测试卡片」走 #768 新路由(分叉 B)。

// 三组字段(组内顺序即表单序;真源 = 后端 LARK_APP_FIELDS 同五个键)
const GROUPS: ReadonlyArray<{
  titleKey: string;
  fields: ReadonlyArray<{ id: keyof LarkAppCredentials; labelKey: string }>;
}> = [
  {
    titleKey: "ops.notify.larkApp.group.callback",
    fields: [
      { id: "verification_token", labelKey: "ops.notify.larkApp.verificationToken" },
      { id: "encrypt_key", labelKey: "ops.notify.larkApp.encryptKey" },
    ],
  },
  {
    titleKey: "ops.notify.larkApp.group.credentials",
    fields: [
      { id: "app_id", labelKey: "ops.notify.larkApp.appId" },
      { id: "app_secret", labelKey: "ops.notify.larkApp.appSecret" },
    ],
  },
  {
    titleKey: "ops.notify.larkApp.group.chat",
    fields: [
      { id: "chat_id", labelKey: "ops.notify.larkApp.chatId" },
    ],
  },
];

const STEPS = [1, 2, 3, 4, 5, 6, 7, 8, 9] as const;

type CardTestPhase = "idle" | "sending" | "ok" | "fail";

interface Props {
  larkApp: AlertChannel | null;   // 合成行(fields 逐字段 configured/tail4)
  onChanged: (channels: AlertChannel[]) => void;
  onUnauthorized: () => void;
}

// 只读 ID / 命令的小复制钮(ui-guidelines「Text With Copy Button」范式;
// shadcn 无对应件,#768 §6 自写)
function CopyButton({ text }: { text: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard?.writeText(text).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    }).catch(() => { /* 剪贴板不可用:静默,不打断 */ });
  };
  return (
    <button
      type="button"
      onClick={copy}
      className="shrink-0 rounded-md border border-zinc-700 px-2 py-0.5 min-h-6 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
    >
      {copied ? t("ops.notify.larkApp.copied") : t("ops.notify.larkApp.copy")}
    </button>
  );
}

export default function OpsLarkAppCard({ larkApp, onChanged, onUnauthorized }: Props) {
  const { t } = useI18n();
  const [drafts, setDrafts] = useState<Partial<LarkAppCredentials>>({});
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [clearOpen, setClearOpen] = useState(false);
  const [testPhase, setTestPhase] = useState<CardTestPhase>("idle");
  const [testMsg, setTestMsg] = useState("");

  const failWith = (fallback: string) => (e: unknown) => {
    if (isUnauthorized(e)) { onUnauthorized(); return; }
    setError(opsErrorText(t, e, fallback));
  };

  const complete = GROUPS.flatMap((g) => g.fields)
    .every(({ id }) => (drafts[id] ?? "").trim() !== "");

  const save = () => {
    if (busy || !complete) return;
    setBusy(true);
    setSaved(false);
    setError(null);
    putLarkApp({
      app_id: (drafts.app_id ?? "").trim(),
      app_secret: (drafts.app_secret ?? "").trim(),
      verification_token: (drafts.verification_token ?? "").trim(),
      encrypt_key: (drafts.encrypt_key ?? "").trim(),
      chat_id: (drafts.chat_id ?? "").trim(),
    })
      .then((r) => {
        setDrafts({});   // write-only:保存后即清,后端永不回填
        setSaved(true);
        onChanged(r.channels);
      })
      .catch(failWith(t("ops.notify.saveFailed")))
      .finally(() => setBusy(false));
  };

  const doClear = () => {
    setBusy(true);
    setError(null);
    clearLarkApp()
      .then(() => listAlertChannels())
      .then((r) => { setClearOpen(false); onChanged(r.channels); })
      .catch(failWith(t("ops.notify.saveFailed")))
      .finally(() => setBusy(false));
  };

  const sendTestCard = () => {
    setTestPhase("sending");
    setError(null);
    testLarkApp()
      .then((r) => {
        if (r.sent) { setTestPhase("ok"); setTestMsg(""); }
        else { setTestPhase("fail"); setTestMsg(""); }
      })
      .catch((e) => {
        if (isUnauthorized(e)) { onUnauthorized(); return; }
        setTestPhase("fail");
        setTestMsg(opsErrorText(t, e, t("ops.notify.larkApp.testCardFail", { msg: "" })));
      });
  };

  const callbackUrl = `${window.location.origin}/api/ops/lark/callback`;
  const inputCls =
    "w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

  return (
    <section aria-label={t("ops.notify.larkApp.title")} className="mt-2">
      {error && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {error}
        </p>
      )}

      {/* 回调地址(只读 + 复制;按当前站点算,#768 §3.2) */}
      <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-zinc-400">
        <span>{t("ops.notify.larkApp.callbackUrl")}</span>
        <code className="break-all rounded-md border border-zinc-800 bg-zinc-950 px-2 py-1 font-mono text-xs text-emerald-300">
          {callbackUrl}
        </code>
        <CopyButton text={callbackUrl} />
      </div>

      {/* 三组凭据(密码框 write-only + 逐格状态行) */}
      <div className="mt-3 flex flex-col gap-4">
        {GROUPS.map((group) => (
          <fieldset key={group.titleKey} className="flex flex-col gap-2">
            <legend className="text-xs font-semibold text-zinc-300">{t(group.titleKey)}</legend>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {group.fields.map(({ id, labelKey }) => {
                const st = larkApp?.fields?.[id];
                return (
                  <label key={id} className="flex flex-col gap-1 text-xs text-zinc-400">
                    <span>{t(labelKey)}</span>
                    <input
                      type="password"
                      autoComplete="new-password"
                      aria-label={t(labelKey)}
                      value={drafts[id] ?? ""}
                      onChange={(e) => {
                        setDrafts((v) => ({ ...v, [id]: e.target.value }));
                        setSaved(false);
                      }}
                      className={inputCls}
                    />
                    <span className="text-xs text-muted-foreground">
                      {st?.configured
                        // #815 PR②:模型配置面的 cfg 键全退役,已配置文案换
                        // 设置页同一把键(OpsLarkAppCard 是唯一的外溢使用点;
                        // 文案微调「（）→ ··」入工作日志)
                        ? t("settings.providers.rowConfigured", { tail4: st.tail4 ?? "" })
                        : t("ops.notify.keyMissing")}
                    </span>
                  </label>
                );
              })}
            </div>
          </fieldset>
        ))}
      </div>

      {/* 九步说明(默认收起;文案搬 lark-app-wizard.md,§3.3) */}
      <details className="mt-3 rounded-md border border-zinc-800 px-3 py-2">
        <summary className="cursor-pointer text-xs text-zinc-300">
          {t("ops.notify.larkApp.stepsTitle")}
        </summary>
        <ol className="mt-2 list-decimal space-y-2 pl-5 text-xs leading-relaxed text-zinc-400">
          {STEPS.map((n) => (
            <li key={n}>
              {t(`ops.notify.larkApp.step.${n}`)}
              {n === 1 && (
                <>
                  {" "}
                  <a
                    href="https://open.feishu.cn/app"
                    target="_blank"
                    rel="noreferrer"
                    className="text-emerald-400 underline hover:text-emerald-300"
                  >
                    open.feishu.cn/app
                  </a>
                </>
              )}
              {n === 8 && (
                <div className="mt-1 flex flex-col gap-1">
                  {(["chatIdCmd1", "chatIdCmd2"] as const).map((key) => (
                    <div key={key} className="flex items-start gap-2">
                      <code className="flex-1 break-all rounded-md border border-zinc-800 bg-zinc-950 px-2 py-1 font-mono text-xs text-zinc-300">
                        {t(`ops.notify.larkApp.${key}`)}
                      </code>
                      <CopyButton text={t(`ops.notify.larkApp.${key}`)} />
                    </div>
                  ))}
                </div>
              )}
            </li>
          ))}
        </ol>
      </details>

      {/* 动作行:测试卡片 / 清除(有确认)/ 保存(五项全填才可点) */}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        {/* S-1(PR #773 评审):五项没填全时测试必然 422,按钮与保存同条件禁用 */}
        <button
          type="button"
          disabled={testPhase === "sending" || !complete}
          onClick={sendTestCard}
          className={`whitespace-pre-line rounded-md border px-3 py-1.5 text-xs transition-colors disabled:opacity-40 ${
            testPhase === "ok"
              ? "border-emerald-500/40 text-emerald-400"
              : testPhase === "fail"
                ? "border-red-400/40 text-red-400"
                : "border-zinc-700 text-zinc-300 hover:border-emerald-500/50 hover:text-emerald-400"
          }`}
        >
          {testPhase === "sending" ? t("ops.notify.larkApp.testCardSending")
            : testPhase === "ok" ? t("ops.notify.larkApp.testCardOk")
            : testPhase === "fail" ? t("ops.notify.larkApp.testCardFail", { msg: testMsg })
            : t("ops.notify.larkApp.testCard")}
        </button>
        {/* 「清除」只在已配置态可见(#816 评审 S-3):larkApp 是后端恒附的
            合成行,载入后永真,不能拿它判——按存量字段判,首次添加也看得
            到,才显眼 */}
        {Object.values(larkApp?.fields ?? {}).some((f) => f.configured) && (
          <button
            type="button"
            disabled={busy}
            onClick={() => setClearOpen(true)}
            className="rounded-md border border-zinc-700 px-3 py-1.5 text-xs text-zinc-400 transition-colors hover:border-red-400/40 hover:text-red-400 disabled:opacity-40"
          >
            {t("ops.notify.larkApp.clear")}
          </button>
        )}
        <span className="ml-auto flex items-center gap-2">
          {saved && (
            <span className="text-xs text-emerald-400">{t("ops.notify.larkApp.saved")}</span>
          )}
          <button
            type="button"
            disabled={busy || !complete}
            onClick={save}
            className="rounded-md bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-emerald-600 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {t("ops.notify.larkApp.save")}
          </button>
        </span>
      </div>

      {/* 清除确认(#839 B2 同款:焦点落标题、红实心危险钮、描边取消) */}
      <Modal
        open={clearOpen}
        title={t("ops.notify.larkApp.clear")}
        onClose={() => setClearOpen(false)}
        closeLabel={t("ops.notify.formCancel")}
        initialFocus="title"
      >
        <p>{t("ops.notify.larkApp.clearConfirm")}</p>
        <button
          type="button"
          disabled={busy}
          onClick={doClear}
          className="mt-3 rounded-md bg-red-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-red-600 active:scale-[0.98] disabled:opacity-40"
        >
          {/* 修批 S-1(#893 评审):确认钮与同页标题/行按钮统一「清除」,
              不再借通道删除的 deleteConfirmYes(「删除」)。 */}
          {t("ops.notify.larkApp.clear")}
        </button>
      </Modal>
    </section>
  );
}
