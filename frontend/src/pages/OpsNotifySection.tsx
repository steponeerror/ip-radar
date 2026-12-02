import { useCallback, useEffect, useState } from "react";
import { useI18n } from "../i18n";
import {
  listAlertChannels, putAlertChannels, deleteAlertChannel, testAlertChannel,
  isUnauthorized,
  type AlertChannel, type LarkAppCredentials,
} from "../api";
import { opsErrorText } from "./opsErrorText";
import { SectionHead } from "./OpsSectionHead";

// 通知渠道面(票 #742;契约真源 = #739 设计稿 §4/§10/§12,后端 #741 并行开发,
// 本面测试全部打桩)。交互照源管理页 token 区(#150 表单律):
// - URL 类渠道(apprise 通用形)一行一条:scheme + 尾 4 + 来源(ui/env);
//   完整值 write-only 永不回显——「更换」= 行内密码框重填,「删除」只给 ui 行
//   (env 兜底行不可删,设计稿 §4:清空 ui 列表 = 回落 env)。
// - 增删改一次保存(「保存全部」整表替换 PUT,设计稿 §4:与设置页习惯一致)。
// - 每行「发条测试」:按钮态 发条测试/发送中…/已发,去看看/发送失败。
// - lark_app 条目(#739 §12)单独一卡:五凭据 write-only 密码框
//   (app_id/app_secret/verification_token/encrypt_key/chat_id),逐字段
//   configured+tail4 回显,「清除」删整条(五值同删,尾 4 同律不回显)。
// 凭据框一律 type=password + autoComplete="new-password"(#399 同律,视觉门 G-09)。

// scheme 白名单(真源 = 设计稿 §4:apprise 通用形闭集;大小写不敏感,
// 仅作前端预检——后端 422 仍是唯一真相,这里拦的是明显手误)
const SCHEME_OK = /^(lark|https|mailto|json|form):\/\//i;

// lark_app 五凭据槽(顺序即表单序;真源 = #739 §12 / 后端 _alert_channels)
const LARK_APP_FIELDS: ReadonlyArray<{ id: keyof LarkAppCredentials; labelKey: string }> = [
  { id: "app_id", labelKey: "ops.notify.lark.appId" },
  { id: "app_secret", labelKey: "ops.notify.lark.appSecret" },
  { id: "verification_token", labelKey: "ops.notify.lark.verificationToken" },
  { id: "encrypt_key", labelKey: "ops.notify.lark.encryptKey" },
  { id: "chat_id", labelKey: "ops.notify.lark.chatId" },
];

// 「发条测试」按钮态闭集(idle → testing → ok | fail;失败可重点)
type TestState = "idle" | "testing" | "ok" | "fail";

export default function OpsNotifySection({ onUnauthorized }: { onUnauthorized: () => void }) {
  const { t } = useI18n();
  const [channels, setChannels] = useState<AlertChannel[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  // 编辑面(一次保存):ui 行草稿 = {id?有=改/无=增, value 新值草稿};
  // 更换态 = 行内密码框开的行 id;添加框草稿
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [replaceId, setReplaceId] = useState<string | null>(null);
  const [removed, setRemoved] = useState<ReadonlySet<string>>(new Set());
  const [added, setAdded] = useState<string[]>([]); // 新增渠道值(未保存)
  const [addDraft, setAddDraft] = useState("");
  const [addInvalid, setAddInvalid] = useState(false);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  // lark_app 卡:逐字段草稿 + 已支持清除的条目 id
  const [larkDraft, setLarkDraft] = useState<Partial<LarkAppCredentials>>({});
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
      setRemoved(new Set());
      setAdded([]);
      setDrafts({});
      setReplaceId(null);
    } catch (e) {
      failWith(t("ops.notify.loadFailed"))(e);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [t, onUnauthorized]);

  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { load(); }, [load]);

  const larkApp = channels?.find((c) => c.kind === "lark_app") ?? null;
  // URL 类渠道列表 = 已知行(去已删)+ 新增行;env 行只读不进 PUT
  const urlRows = (channels ?? []).filter((c) => c.kind !== "lark_app" && !removed.has(c.id));

  const addChannel = () => {
    const value = addDraft.trim();
    if (!value) return;
    if (!SCHEME_OK.test(value)) { setAddInvalid(true); return; }
    setAddInvalid(false);
    setAdded((a) => [...a, value]);
    setAddDraft("");
  };

  const saveAll = () => {
    if (busy) return;
    // #739 §4 契约句(#743 评审必改①):value 缺省 = 保持现值。未重填行只回
    // {id},绝不回填 scheme 串——写口只回尾 4,原值不可重填,回填即覆盖真值。
    const uiRows = [
      ...urlRows.filter((c) => c.from === "ui").map((c) => {
        const v = (drafts[c.id] ?? "").trim();
        return v ? { id: c.id, value: v } : { id: c.id };
      }),
      ...added.map((value) => ({ value })),
    ];
    const larkFields = LARK_APP_FIELDS.map((f) => (larkDraft[f.id] ?? "").trim());
    const larkComplete = larkFields.every(Boolean);
    setBusy(true);
    setSaved(false);
    setError(null);
    putAlertChannels({
      channels: uiRows,
      ...(larkComplete ? {
        lark_app: {
          app_id: larkFields[0],
          app_secret: larkFields[1],
          verification_token: larkFields[2],
          encrypt_key: larkFields[3],
          chat_id: larkFields[4],
        } satisfies LarkAppCredentials,
      } : {}),
    })
      .then((r) => {
        setChannels(r.channels);
        setRemoved(new Set());
        setAdded([]);
        setDrafts({});
        setReplaceId(null);
        setLarkDraft({}); // write-only:保存后即清,后端永不回填
        setSaved(true);
      })
      .catch(failWith(t("ops.notify.saveFailed")))
      .finally(() => setBusy(false));
  };

  const removeRow = (id: string) => {
    setRemoved((s) => new Set(s).add(id));
  };

  const clearLarkApp = (id: string) => {
    setBusy(true);
    deleteAlertChannel(id)
      .then(load)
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

  const primaryInput =
    "w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus:border-emerald-600 focus:outline-none";

  return (
    <section aria-label={t("ops.notify.title")}>
      <SectionHead title={t("ops.notify.title")}>
        <button
          type="button"
          disabled={busy}
          onClick={saveAll}
          className="rounded-md bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 transition-transform hover:scale-[1.02] disabled:opacity-40"
        >
          {t("ops.notify.saveAll")}
        </button>
      </SectionHead>
      <p className="mt-1 text-[11px] text-zinc-500">{t("ops.notify.note")}</p>
      {saved && <p className="mt-1 text-xs text-emerald-400">{t("ops.notify.saved")}</p>}
      {error && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {error}
        </p>
      )}

      {/* URL 类渠道(ui 行可改删,env 行只读兜底,设计稿 §4) */}
      {channels != null && urlRows.length === 0 && added.length === 0 && (
        <p className="mt-3 rounded-md border border-zinc-800 px-3 py-6 text-center text-xs text-zinc-500">
          {t("ops.notify.empty")}
        </p>
      )}
      {(urlRows.length > 0 || added.length > 0) && (
        <ul className="mt-3 divide-y divide-zinc-800 rounded-md border border-zinc-800">
          {urlRows.map((c) => (
            <li key={c.id} className="px-4 py-2.5 text-xs">
              <div className="flex items-baseline gap-x-3">
                <span className="font-mono text-emerald-400">{c.scheme}</span>
                {c.tail4 != null && (
                  <span className="font-mono text-zinc-400">•••• {c.tail4}</span>
                )}
                <span className="ml-auto text-[11px] text-zinc-500">
                  {c.from === "env" ? t("ops.notify.fromEnv") : ""}
                </span>
                {c.from === "ui" && (
                  <span className="flex shrink-0 gap-2">
                    <button
                      type="button"
                      onClick={() => setReplaceId(replaceId === c.id ? null : c.id)}
                      className="rounded-md border border-zinc-700 px-2.5 py-0.5 text-[11px] text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
                    >
                      {t("ops.notify.replace")}
                    </button>
                    <button
                      type="button"
                      onClick={() => removeRow(c.id)}
                      className="rounded-md border border-zinc-700 px-2.5 py-0.5 text-[11px] text-zinc-400 transition-colors hover:border-red-400/40 hover:text-red-400"
                    >
                      {t("ops.notify.remove")}
                    </button>
                  </span>
                )}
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
              </div>
              {/* 更换 = 行内密码框(write-only,重填整值);保存全部时提交 */}
              {replaceId === c.id && (
                <input
                  type="password"
                  autoComplete="new-password"
                  aria-label={t("ops.notify.replaceAria", { id: c.id })}
                  value={drafts[c.id] ?? ""}
                  onChange={(e) => setDrafts((v) => ({ ...v, [c.id]: e.target.value }))}
                  className={`mt-2 ${primaryInput}`}
                />
              )}
            </li>
          ))}
          {added.map((value, i) => (
            <li key={`new-${i}`} className="px-4 py-2.5 text-xs">
              <div className="flex items-baseline gap-x-3">
                <span className="truncate font-mono text-zinc-300">{value}</span>
                <span className="ml-auto text-[11px] text-zinc-500">{t("ops.notify.unsaved")}</span>
                <button
                  type="button"
                  onClick={() => setAdded((a) => a.filter((_, j) => j !== i))}
                  className="shrink-0 rounded-md border border-zinc-700 px-2.5 py-0.5 text-[11px] text-zinc-400 transition-colors hover:border-red-400/40 hover:text-red-400"
                >
                  {t("ops.notify.remove")}
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}

      {/* 添加渠道(write-only 行内表单,照源页 token 区;scheme 白名单前端预检) */}
      <form
        onSubmit={(e) => { e.preventDefault(); addChannel(); }}
        className="mt-3 flex flex-wrap items-center gap-2 text-xs"
      >
        <input
          type="password"
          autoComplete="new-password"
          aria-label={t("ops.notify.add")}
          placeholder={t("ops.notify.add")}
          value={addDraft}
          onChange={(e) => { setAddDraft(e.target.value); setAddInvalid(false); }}
          className={`${primaryInput} min-w-64 flex-1`}
        />
        <button
          type="submit"
          disabled={!addDraft.trim()}
          className="rounded-md border border-emerald-400/40 px-3 py-1.5 text-emerald-400 transition-colors hover:bg-emerald-400/10 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {t("ops.notify.add")}
        </button>
      </form>
      {addInvalid && (
        <p role="alert" className="mt-1 text-[11px] text-amber-400/90">{t("ops.notify.invalid")}</p>
      )}

      {/* lark_app 卡(#739 §12):五凭据 write-only;「清除」删整条 */}
      <section aria-label={t("ops.notify.lark.title")} className="mt-8">
        <SectionHead title={t("ops.notify.lark.title")} />
        <p className="mt-1 text-[11px] text-zinc-500">{t("ops.notify.lark.note")}</p>
        <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
          {LARK_APP_FIELDS.map(({ id, labelKey }) => {
            const st = larkApp?.fields?.[id];
            return (
              <label key={id} className="flex flex-col gap-1 text-xs text-zinc-400">
                <span className="font-mono">{t(labelKey)}</span>
                <input
                  type="password"
                  autoComplete="new-password"
                  aria-label={t(labelKey)}
                  value={larkDraft[id] ?? ""}
                  onChange={(e) => setLarkDraft((v) => ({ ...v, [id]: e.target.value }))}
                  className={primaryInput}
                />
                <span className="text-[11px] text-zinc-500">
                  {/* 专用键 ops.notify.keyMissing(票 #767 主会话裁 A):不再复用
                      ops.cfg.keyMissing,后者文案归设置页 design §7.1 管 */}
                  {st?.configured
                    ? t("ops.cfg.keyConfigured", { tail4: st.tail4 ?? "" })
                    : t("ops.notify.keyMissing")}
                </span>
              </label>
            );
          })}
        </div>
        {larkApp && (
          <button
            type="button"
            disabled={busy}
            onClick={() => clearLarkApp(larkApp.id)}
            className="mt-3 rounded-md border border-zinc-700 px-3 py-1.5 text-xs text-zinc-400 transition-colors hover:border-red-400/40 hover:text-red-400 disabled:opacity-40"
          >
            {t("ops.notify.lark.clear")}
          </button>
        )}
      </section>
    </section>
  );
}
