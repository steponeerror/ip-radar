import { useState } from "react";
import { useI18n } from "../i18n";
import {
  clearOpsApiKey, getOpsAgentConfig, isUnauthorized, putOpsAgentConfig,
  type OpsAgentKeyStatus,
} from "../api";
import SettingsRow from "../components/settings/SettingsRow";
import SaveReceipt from "../components/settings/SaveReceipt";
import { useImmediateSave } from "../admin/useImmediateSave";
import { Modal } from "../components/Modal";
import type { AgentConfigHandle } from "./useAgentConfig";
import { type ProviderKeyKind } from "./toolKeyIds";

// 供应商 / 工具密钥行(#815 PR②,设计稿 §E 状态表逐格):每行一个组件实例,
// 一家的保存中不禁用别家(§C「每行一个 hook 实例」)。状态来源 = 服务端
// st(from/configured/tail4)+ 本地态(idle / replacing / confirming);保存
// 与清除各走一个 useImmediateSave(回执长相统一 SaveReceipt)。
// - env 行(st.from === "env"):只读文案、无按钮(Q18,#815 PR② §E 选项 1;
//   from 缺省 = 老后端 → 按 config 行,点清除 422 走 clearNothing 固定文案)。
// - 保存载荷只带这一家(toEqual 钉死,用例 11/12):PUT {api_keys|tool_keys:{id:key}}。
// - 清除:确认框(危险动作才用确认对话框,同 OpsNotifySection 形态);204 无
//   body → 重拉 GET 取写后状态(现状 clearCell 同律);422 → clearNothing
//   固定文案(后端 422 消息是中文,英文界面不甩原文);404「未支持」变灰态
//   退役(DELETE 路由已在 master,#741 过渡期结束)。
// - 输入框恒空起步(write-only,永不回填),#399 new-password 同律;tool_keys
//   空串后端 422,前端「输入为空禁用保存」挡在前面。

const KIND_BUCKET: Record<ProviderKeyKind, "api_keys" | "tool_keys"> = {
  api_keys: "api_keys",
  tool_keys: "tool_keys",
};

export default function SettingsProviderRow({ kind, id, st, agent, onUnauthorized, anchorHighlighted }: {
  kind: ProviderKeyKind;
  id: string;
  st: OpsAgentKeyStatus | undefined;
  /** 共享 agent-config 状态(useAgentConfig,SettingsPage 单实例)。 */
  agent: AgentConfigHandle;
  /** 401 → 壳层既有 onUnauthorized 约定(设计稿 §C)。 */
  onUnauthorized: () => void;
  /** 锚点高亮(SettingsProviders 的 #pid effect 置位,2 秒后撤)。 */
  anchorHighlighted?: boolean;
}) {
  const { t } = useI18n();
  const [input, setInput] = useState("");
  const [replacing, setReplacing] = useState(false);
  const [confirming, setConfirming] = useState(false);

  // 保存:只发这一家(kind 分桶);PUT 返回写后完整 cfg(与 GET 同形)→
  // 经序号守卫直接落共享 cfg(模型页 ModelRoundRow 同律),行状态立即变
  // 「已配置 ·•••• 尾4」(#839 D1:原路径只清输入不更新 cfg,回执「已保存」
  // 而行停在「未配置」,须整页刷新才变);失败 → 行内 alert,输入保留可重点
  const saveState = useImmediateSave(() => {
    const key = input.trim();
    const seq = agent.beginRequest();
    return putOpsAgentConfig({ [KIND_BUCKET[kind]]: { [id]: key } } as Parameters<typeof putOpsAgentConfig>[0])
      .then((c) => { agent.applyIfCurrent(seq, c); return c; });
  }, {
    onApplied: () => { setInput(""); setReplacing(false); },
    onUnauthorized,
  });

  // 清除:204 无 body → 重拉 GET;422 → 固定文案(把可读文案塞进 message、
  // 不带 code,opsErrorText 即回原文,见 api.ts clearOpsApiKey 注)
  const clearState = useImmediateSave(() =>
    clearOpsApiKey(kind, id).then(() => {
      const seq = agent.beginRequest();
      return getOpsAgentConfig().then((c) => { agent.applyIfCurrent(seq, c); return c; });
    }).catch((e) => {
      // 失败也收确认框:错误态回 §E 的「已配置 + 行内错误」格(按钮可重试)
      setConfirming(false);
      if (isUnauthorized(e)) throw e;
      if ((e as { status?: number }).status === 422) {
        throw new Error(t("settings.providers.clearNothing"));
      }
      throw e;
    }), {
    onApplied: () => setConfirming(false),
    onUnauthorized,
  });

  const configured = st?.configured ?? false;
  const fromEnv = st != null && st.from === "env";
  const saving = saveState.state === "saving" || clearState.state === "saving";

  const title = <span className="font-mono">{id}</span>;
  const statusSlot = (
    <>
      <SaveReceipt state={saveState.state} error={saveState.error} />
      {clearState.state === "saving" && <SaveReceipt state="saving" error={null} />}
      {clearState.state === "error" && (
        <span role="alert" className="text-xs text-red-400">{clearState.error}</span>
      )}
    </>
  );

  // env 行:只读,无任何按钮(Q18);锚点目标是外层 wrapper(id=#pid)
  if (fromEnv) {
    return (
      <div
        id={id}
        data-highlighted={anchorHighlighted ? "true" : undefined}
        className={`scroll-mt-24 rounded-lg ${
          anchorHighlighted ? "outline-2 outline-amber-400/60 -outline-offset-2 outline" : ""
        }`}
      >
        <SettingsRow
          title={title}
          description={
            <span className="text-xs text-muted-foreground">
              {t("settings.providers.rowEnv", { tail4: st?.tail4 ?? "" })}
            </span>
          }
        >
          <span />
        </SettingsRow>
      </div>
    );
  }

  const emptyInput = input.trim() === "";
  return (
    <div
      id={id}
      data-highlighted={anchorHighlighted ? "true" : undefined}
      className={`scroll-mt-24 rounded-lg ${
        anchorHighlighted
          ? "outline-2 outline-amber-400/60 -outline-offset-2 outline"
          : ""
      }`}
    >
      <SettingsRow
        title={title}
        status={statusSlot}
        description={
          // 状态行固定在左列(P2-3):configured/未配置两种状态都走 description,
          // 不随状态在左右两列漂位;更换中(replacing)不显状态字
          configured && !replacing ? (
            <span className="text-xs text-muted-foreground">
              {t("settings.providers.rowConfigured", { tail4: st?.tail4 ?? "" })}
            </span>
          ) : !configured ? (
            <span className="text-xs text-muted-foreground">{t("settings.providers.rowMissing")}</span>
          ) : undefined
        }
      >
        {(!configured || replacing) && (
          <input
            type="password"
            // #399:密码框上的 off 被 Chromium 历来忽略,new-password 是
            // 「非登录表单勿灌已存凭据」的标准契约
            autoComplete="new-password"
            aria-label={id}
            placeholder={t("settings.providers.keyPlaceholder", { provider: id })}
            value={input}
            disabled={saving}
            onChange={(e) => { setInput(e.target.value); saveState.reset(); }}
            className="w-64 rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-40"
          />
        )}
        {(!configured || replacing) ? (
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={saving || emptyInput}
              onClick={() => saveState.save()}
              className="rounded-md border border-emerald-500/40 px-2.5 py-0.5 min-h-6 text-xs text-emerald-400 transition-colors hover:border-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {t("settings.providers.save")}
            </button>
            {replacing && (
              <button
                type="button"
                disabled={saving}
                onClick={() => { setReplacing(false); setInput(""); saveState.reset(); }}
                className="rounded-md border border-zinc-700 px-2.5 py-0.5 min-h-6 text-xs text-zinc-400 transition-colors hover:border-zinc-500 disabled:cursor-not-allowed disabled:opacity-40"
              >
                {t("settings.providers.cancelReplace")}
              </button>
            )}
          </div>
        ) : (
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={saving}
              onClick={() => { setReplacing(true); setInput(""); }}
              className="rounded-md border border-zinc-700 px-2.5 py-0.5 min-h-6 text-xs text-zinc-400 transition-colors hover:border-emerald-500/40 hover:text-emerald-400 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {t("settings.providers.replace")}
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => setConfirming(true)}
              className="rounded-md border border-zinc-700 px-2.5 py-0.5 min-h-6 text-xs text-zinc-400 transition-colors hover:border-red-400/40 hover:text-red-400 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {t("settings.providers.clear")}
            </button>
          </div>
        )}
      </SettingsRow>
      {/* 清除确认框(危险动作才用确认对话框;值只写不回显,误删找不回)。
          #839 B2 同款:焦点落标题、红实心危险钮、描边取消。 */}
      <Modal
        open={confirming}
        title={id}
        onClose={() => setConfirming(false)}
        closeLabel={t("settings.providers.clearConfirmNo")}
        initialFocus="title"
      >
        <p className="text-xs">{t("settings.providers.clearConfirm")}</p>
        <button
          type="button"
          disabled={clearState.state === "saving"}
          onClick={() => clearState.save()}
          className="mt-3 rounded-md bg-red-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-red-600 active:scale-[0.98] disabled:opacity-40"
        >
          {t("settings.providers.clearConfirmYes")}
        </button>
      </Modal>
    </div>
  );
}
