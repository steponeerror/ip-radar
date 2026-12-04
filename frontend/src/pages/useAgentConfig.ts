import { useCallback, useEffect, useRef, useState } from "react";
import {
  getOpsAgentConfig, isUnauthorized, type OpsAgentConfig,
} from "../api";
import { getAgentConfigCache, setAgentConfigCache } from "./agentConfigCache";
import { opsErrorText } from "./opsErrorText";
import { useI18n } from "../i18n";

// agent 配置共享状态(#815 PR②,设计稿 §D):原 ConfigSection 的 load/apply
// (OpsPage.tsx 旧 :62-107)上提到 SettingsPage 一层,供应商页与模型页都从
// 它读。三件职责:
// 1. 先显缓存再后台刷新(#742 同律,模块级缓存 agentConfigCache 保留);
// 2. 请求序号守卫(§D):每次发请求(GET 重拉 / 行内 PUT)记单调递增序号,
//    响应到达时序号小于已应用的最新序号就丢——两行快速连改时,先发的旧整包
//    不会把后改的值盖回去(用例 23 的变异点);
// 3. 页级加载错误(有缓存时静默降级,同 ConfigSection 口径)。
// hook 不与组件同文件导出(react-refresh/only-export-components,同
// useImmediateSave.ts 的理由);SettingsPage 单实例持有,经 props 供给两张
// 子页(两消费者,不另建 context,同 useAdminRoute 的 §A 决策)。

export interface AgentConfigHandle {
  cfg: OpsAgentConfig | null;
  /** 页级加载错误(缓存命中时不置,避免首开失败闪烁;人话化已做)。 */
  error: string | null;
  /** 重拉 GET(清除等无写后响应面时用)。 */
  reload: () => Promise<void>;
  /** 发请求前领序号(§D 守卫);PUT/DELETE 调用方在 .then 里 applyIfCurrent。 */
  beginRequest: () => number;
  /** 序号守卫应用:seq < 已应用最新序号 → 丢弃;否则落 state + 缓存。 */
  applyIfCurrent: (seq: number, c: OpsAgentConfig) => void;
}

export function useAgentConfig(onUnauthorized: () => void): AgentConfigHandle {
  const { t } = useI18n();
  const [cfg, setCfg] = useState<OpsAgentConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const seqRef = useRef(0);
  const appliedRef = useRef(0);

  const beginRequest = useCallback(() => ++seqRef.current, []);

  const applyIfCurrent = useCallback((seq: number, c: OpsAgentConfig) => {
    if (seq < appliedRef.current) return; // 慢的旧整包:丢弃(§D 守卫)
    appliedRef.current = seq;
    setAgentConfigCache(c);
    setCfg(c);
  }, []);

  const load = useCallback(async () => {
    setError(null);
    const seq = beginRequest();
    try {
      // 先显缓存再后台刷新(#742 同律):缓存命中即刻呈现,fetch 继续在飞。
      // 缓存恒等于已应用最新态(每次 apply 同步写),这里只 setCfg 不回写
      // (S-5:cached 本就来自缓存,回写是冗余);不序号登记(不抬不降
      // appliedRef,免得压低守卫基线)
      const cached = getAgentConfigCache();
      if (cached) {
        setCfg(cached);
      }
      applyIfCurrent(seq, await getOpsAgentConfig());
    } catch (e) {
      if (isUnauthorized(e)) { onUnauthorized(); return; }
      if (!getAgentConfigCache()) setError(opsErrorText(t, e, t("settings.loadFailed")));
    }
  }, [beginRequest, applyIfCurrent, t, onUnauthorized]);

  // eslint-disable-next-line react-hooks/set-state-in-effect -- 挂载即拉(仓库既有同律)
  useEffect(() => { load(); }, [load]);

  const reload = useCallback(() => load(), [load]);

  return { cfg, error, reload, beginRequest, applyIfCurrent };
}
