import { useCallback, useEffect, useRef, useState } from "react";
import { isUnauthorized } from "../api";
import { useI18n } from "../i18n";
import { opsErrorText } from "../pages/opsErrorText";

// 行内立即保存状态机(#815 PR①,设计稿 §C):三张设置子页共用一台
// 「保存中 / 已保存 / 出错」。hook + 行上状态槽(SettingsRow.status 塞
// SaveReceipt)的组合——控件形态各异(combobox / 密码框 / 表单),保存调用
// 归页面,状态机与回执长相归这里。PR① 先落地带单测,PR② 的供应商 / 模型页
// 直接用(设计稿 §4 PR① 清单第 3 条)。
// 独立成 hook 文件(不放组件文件):react-refresh/only-export-components
// 禁组件文件混出非组件,同 agentConfigCache.ts 的理由。
export type ImmediateSaveState = "idle" | "saving" | "saved" | "error";

// saved 回执停留时长(设计稿 §C:拍的,与 Material snackbar 同量级,非实测)
const SAVED_VISIBLE_MS = 2500;

export function useImmediateSave<T>(run: () => Promise<T>, options?: {
  /** 保存成功、响应已到后的回调(页面用它刷新共享的 agent-config 状态)。 */
  onApplied?: (value: T) => void;
  /** 401 时不进 error,交给页面既有 onUnauthorized 约定(设计稿 §C)。 */
  onUnauthorized?: () => void;
}) {
  const { t } = useI18n();
  const [state, setState] = useState<ImmediateSaveState>("idle");
  const [error, setError] = useState<string | null>(null);
  const mounted = useRef(true);
  const savedTimer = useRef<number | null>(null);
  // saving 期间重复 save 忽略的闸(行内按钮禁用是双保险,闸挡编程式连点)
  const savingRef = useRef(false);
  // run / 回调每渲染换新闭包:提交后 effect 同步进 ref(react-hooks/refs 禁
  // 渲染期写 ref),save 本体不因依赖变化重建
  const runRef = useRef(run);
  const appliedRef = useRef(options?.onApplied);
  const unauthRef = useRef(options?.onUnauthorized);
  useEffect(() => {
    runRef.current = run;
    appliedRef.current = options?.onApplied;
    unauthRef.current = options?.onUnauthorized;
  });

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      if (savedTimer.current != null) window.clearTimeout(savedTimer.current);
    };
  }, []);

  const clearSavedTimer = useCallback(() => {
    if (savedTimer.current != null) {
      window.clearTimeout(savedTimer.current);
      savedTimer.current = null;
    }
  }, []);

  const save = useCallback(async () => {
    if (savingRef.current) return;
    savingRef.current = true;
    clearSavedTimer();
    setState("saving");
    setError(null);
    try {
      const value = await runRef.current();
      if (!mounted.current) return; // 卸载后不到达:不 setState 不回调(设计稿 §C)
      setState("saved");
      appliedRef.current?.(value);
      savedTimer.current = window.setTimeout(() => {
        if (mounted.current) setState("idle");
      }, SAVED_VISIBLE_MS);
    } catch (e) {
      if (!mounted.current) return;
      if (isUnauthorized(e)) {
        // 401 先回 idle(评审 S-1):回执不能停在「保存中…」而实际无请求在飞;
        // 再交 onUnauthorized 踢回登录页(不进 error,设计稿 §C)
        setState("idle");
        unauthRef.current?.();
        return;
      }
      // 错误人话化:opsErrorText 错误码走 ops.err.* 映射,兜底一句固定文案;
      // 不自动清除,直到下一次 save 或页面调 reset()(设计稿 §C)
      setState("error");
      setError(opsErrorText(t, e, t("settings.row.saveFailed")));
    } finally {
      savingRef.current = false;
    }
  }, [clearSavedTimer, t]);

  const reset = useCallback(() => {
    clearSavedTimer();
    setState("idle");
    setError(null);
  }, [clearSavedTimer]);

  return { save, state, error, reset };
}
