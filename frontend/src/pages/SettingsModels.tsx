import { useRef, useState } from "react";
import { useI18n } from "../i18n";
import { putOpsAgentConfig, type OpsAgentConfig } from "../api";
import SettingsList from "../components/settings/SettingsList";
import SettingsRow from "../components/settings/SettingsRow";
import SaveReceipt from "../components/settings/SaveReceipt";
import { useImmediateSave } from "../admin/useImmediateSave";
import { OpsProviderCombobox } from "./OpsProviderCombobox";
import { modelItems, providerItems, splitQualified } from "./modelOptions";
import type { AgentConfigHandle } from "./useAgentConfig";

// 设置 › 模型(#815 PR②,设计稿 §D):两轮(健康/发现)各一行 SettingsRow,
// 控件 = 供应商 + 模型两个 OpsProviderCombobox。
// - 级联即存(§D 选项 b):供应商一改就以「该家第一个模型」立即保存,用户再
//   改模型再存一次;不再有「待保存」中间态(草稿机制退役)。
// - 只发改掉的字段(§D):健康行只带 model_health、发现行只带 model_discover;
//   两行各存各的,一行在飞时另一行的值不会被旧整包覆盖。
// - 乐观更新:下拉先显刚选的值,失败回服务端值 + 行内错误;保存期间该行两个
//   下拉禁用(不同行互不禁用)。
// - 序号守卫:每次 PUT 前领序号(useAgentConfig.beginRequest),慢的旧响应被
//   applyIfCurrent 丢弃(用例 23 的变异点)。
// - 缺 key 的家:行内链接「去供应商页填」→ goTo("settings","providers",pid)
//   (不阻断,ADR 0005;下拉选项里的「(需先填 key)」后缀在 providerItems)。
// - 成本提示:当前已保存模型的目录价 input/output 都非 null 才显(现状判据)。
// - 页顶兜底目录琥珀提示照旧(catalog_source=fallback,现状 OpsPage 同款)。

type RoundKind = "health" | "discover";

const FIELD_OF: Record<RoundKind, "model_health" | "model_discover"> = {
  health: "model_health",
  discover: "model_discover",
};

function ModelRoundRow({ kind, cfg, agent, onUnauthorized, goTo }: {
  kind: RoundKind;
  cfg: OpsAgentConfig;
  agent: AgentConfigHandle;
  onUnauthorized: () => void;
  goTo: (tab: "settings", sub: "providers", anchor?: string) => void;
}) {
  const { t } = useI18n();
  const serverValue = cfg[FIELD_OF[kind]];
  const [optimistic, setOptimistic] = useState<string | null>(null);
  const pendingRef = useRef<string | null>(null);

  // 乐观值经 ref 递进待存值(useImmediateSave.run 无参契约):改值先写 ref
  // 再 save,run 闭包读到的就是它
  const saveState = useImmediateSave(() => {
    const qualified = pendingRef.current ?? serverValue;
    const seq = agent.beginRequest();
    return putOpsAgentConfig({ [FIELD_OF[kind]]: qualified } as Parameters<typeof putOpsAgentConfig>[0])
      .then((c) => { agent.applyIfCurrent(seq, c); return c; });
  }, {
    onApplied: () => { pendingRef.current = null; setOptimistic(null); }, // 服务端已确认,回落共享 cfg(同值)
    onUnauthorized,
  });
  // 乐观值:选中即显;成功后 onApplied 置 null(回落共享 cfg = 同值)。失败不
  // 清 optimistic 但显示面回服务端值(value 三元,§D「失败回服务端值」)
  const value = saveState.state === "error" ? serverValue : (optimistic ?? serverValue);
  const { pid, mid } = splitQualified(value);

  const changeAndSave = (qualified: string) => {
    pendingRef.current = qualified;
    setOptimistic(qualified); // 乐观更新
    saveState.reset();
    saveState.save();
  };

  const title = kind === "health" ? t("settings.models.health.title") : t("settings.models.discover.title");
  const desc = kind === "health" ? t("settings.models.health.desc") : t("settings.models.discover.desc");
  const providerLabel = t("settings.models.provider");
  const modelLabel = t("settings.models.model");

  // 成本:当前已保存模型的目录价(input/output 都非 null 才显,现状判据)
  const raw = cfg.catalog[pid] ?? [];
  const cost = raw.find((e) => e.id === mid)?.cost;
  const showCost = cost && cost.input != null && cost.output != null;
  const missingKey = pid !== "" && cfg.api_keys[pid]?.configured === false;

  return (
    <SettingsRow
      title={title}
      align="center"
      status={<SaveReceipt state={saveState.state} error={saveState.error} />}
      description={
        <div className="flex flex-col gap-1 text-xs text-zinc-500">
          <span>{desc}</span>
          {showCost && (
            <span className="text-[11px]">
              {t("settings.models.costHint", {
                input: String(cost!.input),
                output: String(cost!.output),
              })}
            </span>
          )}
          <span className="text-[11px]">{t("settings.models.saveNote")}</span>
          {missingKey && (
            <button
              type="button"
              onClick={() => goTo("settings", "providers", pid)}
              className="self-start text-[11px] text-emerald-400 underline decoration-dotted transition-colors hover:text-emerald-300"
            >
              {t("settings.models.goProviders")}
            </button>
          )}
        </div>
      }
    >
      <div className="flex flex-col gap-2 md:min-w-64">
        <OpsProviderCombobox
          items={providerItems(cfg, pid, t)}
          value={pid}
          disabled={saveState.state === "saving"}
          onChange={(next) => {
            // 级联落该家首项(现状 OpsPage :292-294 同律),随即保存
            const nextEntries = cfg.catalog[next] ?? [];
            changeAndSave(`${next}/${nextEntries[0]?.id ?? mid}`);
          }}
          label={providerLabel}
          placeholder={t("settings.comboPlaceholder")}
        />
        <OpsProviderCombobox
          items={modelItems(cfg, pid, mid, t)}
          value={mid}
          disabled={saveState.state === "saving"}
          onChange={(m) => changeAndSave(`${pid}/${m}`)}
          label={modelLabel}
          placeholder={t("settings.comboPlaceholder")}
        />
      </div>
    </SettingsRow>
  );
}

export default function SettingsModels({ agent, onUnauthorized, goTo }: {
  agent: AgentConfigHandle;
  onUnauthorized: () => void;
  goTo: (tab: "settings", sub: "providers", anchor?: string) => void;
}) {
  const { t } = useI18n();
  const { cfg } = agent;
  return (
    <section aria-label={t("settings.models.title")}>
      <h2 className="text-lg font-semibold text-zinc-100">{t("settings.models.title")}</h2>
      <p className="mt-1 text-xs text-zinc-500">{t("settings.models.desc")}</p>
      {cfg?.catalog_source === "fallback" && (
        <p className="mt-2 text-[11px] text-amber-400/90">{t("settings.models.fallbackNote")}</p>
      )}
      {cfg && (
        <div className="mt-4">
          <SettingsList>
            <ModelRoundRow kind="health" cfg={cfg} agent={agent} onUnauthorized={onUnauthorized} goTo={goTo} />
            <ModelRoundRow kind="discover" cfg={cfg} agent={agent} onUnauthorized={onUnauthorized} goTo={goTo} />
          </SettingsList>
        </div>
      )}
    </section>
  );
}
