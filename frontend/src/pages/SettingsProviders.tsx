import { useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";
import SettingsList from "../components/settings/SettingsList";
import type { AgentConfigHandle } from "./useAgentConfig";
import SettingsProviderRow from "./SettingsProviderRow";
import { TOOL_KEY_IDS, type ProviderKeyKind } from "./toolKeyIds";

// 设置 › 供应商(#815 PR②,设计稿 §E):目录里的每家一行;密钥只写不回显,
// 已配置只显尾 4 位。列表 = 目录键 ∪ api_keys 键(Q17「目录 ∪ 已配」),排序 =
// 目录序在前、仅因配了 key 才出现的家在后(保持目录 dump 序稳定,不按字母重排,
// 免得每次刷新跳)。下方「其他凭据」小节 = TOOL_KEY_IDS 前端镜像,同型行。
// 锚点(设计稿 §A 6):#pid 到达时 scrollIntoView + data-highlighted 2 秒后撤、
// replaceState 抹 hash(再点「去供应商页填」还能重新触发);行不存在 → 不高亮
// 不报错,hash 照抹。目录兜底期(catalog_source=fallback)页顶琥珀提示照旧。

const HIGHLIGHT_MS = 2000;

export default function SettingsProviders({ agent, onUnauthorized, anchor }: {
  agent: AgentConfigHandle;
  onUnauthorized: () => void;
  /** 地址栏解析出的 #pid(useAdminRoute,S-5 起只在 tab=settings&sub=providers 有意义)。 */
  anchor: string | null;
}) {
  const { t } = useI18n();
  const { cfg } = agent;
  const [highlightId, setHighlightId] = useState<string | null>(null);
  // 已消费锚点(同 anchor 不重触发——重拉 cfg 后 effect 重跑不能把高亮再撩
  // 一次;anchor 变 null(切走/后退)时复位,再点「去供应商页填」仍能重新触发)
  const consumedRef = useRef<string | null>(null);
  // 撤高亮计时器存 ref(P2-1):effect 依赖 [anchor, cfg],2 秒内任一 PUT 回包
  // 换 cfg 引用会跑上一轮 cleanup——timer 若是局部变量 + 返回 cleanup,一清
  // 之后新 effect 轮因 consumedRef === anchor 早返回不再补挂,高亮永不撤、
  // hash 残留;故只在卸载时清(下方独立 effect),同 anchor 的 cfg 重跑不清
  const highlightTimer = useRef<number | null>(null);

  // 锚点 effect:cfg 就绪且行已渲染后滚 + 高亮
  useEffect(() => {
    if (!anchor || !cfg) {
      if (!anchor) consumedRef.current = null;
      return;
    }
    if (consumedRef.current === anchor) return;
    consumedRef.current = anchor;
    const el = document.getElementById(anchor);
    if (el) {
      el.scrollIntoView();
      // 锚点高亮是地址驱动的视觉瞬态(state 跟 anchor/cfg 派生不出来,
      // 仓库既有 load effect 同律)
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setHighlightId(anchor);
      highlightTimer.current = window.setTimeout(() => {
        setHighlightId(null);
        // hash 抹掉(replaceState 不产生历史),地址栏回到规范形
        window.history.replaceState(null, "", window.location.pathname + window.location.search);
      }, HIGHLIGHT_MS);
      return;
    }
    // 行不在(目录兜底期、或那家已不在目录也没配 key):不高亮不报错,hash 照抹
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
  }, [anchor, cfg]);

  // 计时器只在卸载时清(P2-1,理由见 highlightTimer 注)
  useEffect(() => () => {
    if (highlightTimer.current != null) window.clearTimeout(highlightTimer.current);
  }, []);

  if (!cfg) return null;

  const catalogIds = Object.keys(cfg.catalog);
  const apiIds = Object.keys(cfg.api_keys);
  // 目录序在前,仅因配了 key 才出现的家在后(保序不重排)
  const providerIds = [...catalogIds, ...apiIds.filter((pid) => !catalogIds.includes(pid))];

  return (
    <section aria-label={t("settings.providers.title")}>
      <h2 className="text-lg font-semibold text-zinc-100">{t("settings.providers.title")}</h2>
      <p className="mt-1 text-xs text-muted-foreground">{t("settings.providers.desc")}</p>
      {cfg.catalog_source === "fallback" && (
        <p className="mt-2 text-xs text-amber-400/90">{t("settings.models.fallbackNote")}</p>
      )}
      {/* #846 M4:「只写不回显」说明已含在顶部 desc 里(settings.providers.desc),
          原 writeOnlyNote 重复句删除(D-08 一次到位) */}
      <div className="mt-4">
        <SettingsList variant="catalog">
          {providerIds.map((pid) => (
            <SettingsProviderRow
              key={`api_keys:${pid}`}
              kind="api_keys"
              id={pid}
              st={cfg.api_keys[pid]}
              agent={agent}
              onUnauthorized={onUnauthorized}
              anchorHighlighted={highlightId === pid}
            />
          ))}
        </SettingsList>
      </div>
      {/* 其他凭据(分节 h3,#767 §1.4 工具密钥行搬来;状态机同型行) */}
      <section aria-label={t("settings.providers.section.tools")} className="mt-6">
        <h3 className="text-sm font-medium text-zinc-400">{t("settings.providers.section.tools")}</h3>
        {/* 用途说明节头一次(D-08):jina=发现通道搜索;github(#958)=发现轮入队后自动开票 */}
        <p className="mt-1 text-xs text-muted-foreground">{t("settings.providers.section.tools.desc")}</p>
        <div className="mt-2">
          <SettingsList variant="catalog">
            {TOOL_KEY_IDS.map((tid) => (
              <SettingsProviderRow
                key={`tool_keys:${tid}`}
                kind={"tool_keys" as ProviderKeyKind}
                id={tid}
                st={cfg.tool_keys[tid]}
                agent={agent}
                onUnauthorized={onUnauthorized}
              />
            ))}
          </SettingsList>
        </div>
      </section>
    </section>
  );
}
