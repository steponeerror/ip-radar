import { useCallback, useEffect, useState } from "react";
import { getKeyTypes, setKeyTypeEnabled } from "../api";
import type { SourceKeyType, KeyTypesState } from "../api";

// #1372:查询类型(域名/URL/文件哈希)站点级总开关状态(D4/D7;接口约定 §3:
// 状态存 source_state.json,前端只经 GET/PATCH /api/sources/key-types 读写)。
// SourcesPage 挂一次,四个页签共享状态(页签标签的「已关闭」标记在任何页签
// 都要可见)。GET 完成前 state = null——视图据此不渲染开关,避免闪一下错误
// 状态;拨动乐观更新 → PATCH → 失败回滚本项 + 开关下一行错误(B2 三件套:
// 出了什么/下一步;信封原文进 title,照 #885 D2「人话化 + title 保原文」)。
export interface KeyTypesError {
  /** 主行 i18n 键(出了什么 + 下一步);信封 message 原文进 title */
  key: string;
  title?: string;
}

export interface KeyTypesUi {
  /** null = GET 未完成或失败(开关不渲染) */
  state: KeyTypesState | null;
  error: KeyTypesError | null;
  /** PATCH 在飞(视图侧据此禁用开关,防连拨并发) */
  busy: boolean;
  setEnabled: (type: SourceKeyType, enabled: boolean) => void;
}

export function useKeyTypes(): KeyTypesUi {
  const [state, setState] = useState<KeyTypesState | null>(null);
  const [error, setError] = useState<KeyTypesError | null>(null);
  const [busy, setBusy] = useState(false);

  // 挂载一次性拉取;失败保持 state null(开关不渲染),错误行给下一步(刷新
  // 页面)。容错语义照 fetchEvalModel/getAdminTokens:开关是页面级附加状态,
  // 不得拖垮主列表。
  useEffect(() => {
    let cancelled = false;
    getKeyTypes()
      .then((next) => {
        if (cancelled) return;
        // 形状守卫(P3-1,#1377 评审:检查与注释不一致——残缺的
        // {"enabled":{"url":false}} 原先能通过,域名/哈希会被标「已关闭」):
        // enabled 三键(domain/url/hash)不全是布尔 = 当加载失败处理——state
        // 保持 null(开关不渲染),不把残缺对象当已加载态写进去(读
        // state.enabled[type] 会崩整页)。200 加 {} 的真实来源不是旧后端
        // (旧后端回 404 走 .catch),而是 contrast_scan.py 的 handle_api
        // 缺省分支 API_ROUTES.get(path, {})(夹具缺路由时回 {})。
        const enabled = next?.enabled as Record<string, unknown> | undefined | null;
        const shapeOk = enabled != null && typeof enabled === "object" &&
          (["domain", "url", "hash"] as const).every((k) => typeof enabled[k] === "boolean");
        if (!shapeOk) {
          setError({ key: "sources.keyType.loadFailed" });
          return;
        }
        setState(next);
      })
      .catch((e: unknown) => {
        if (cancelled) return;
        setError({
          key: "sources.keyType.loadFailed",
          title: e instanceof Error ? e.message : undefined,
        });
      });
    return () => { cancelled = true; };
  }, []);

  const setEnabled = useCallback((type: SourceKeyType, enabled: boolean) => {
    // 乐观更新先行(开关可撤销 → 不加确认框,B4);PATCH 失败回滚本项。
    setState((prev) => (prev == null ? prev : { enabled: { ...prev.enabled, [type]: enabled } }));
    setBusy(true);
    setKeyTypeEnabled(type, enabled)
      .then((next) => {
        // 服务器权威态整体替换(同上:enabled 三键不全是布尔当失败回滚,不写入)
        const enabled = next?.enabled as Record<string, unknown> | undefined | null;
        const shapeOk = enabled != null && typeof enabled === "object" &&
          (["domain", "url", "hash"] as const).every((k) => typeof enabled[k] === "boolean");
        if (!shapeOk) {
          throw new Error("malformed key-types response");
        }
        setState(next);
        setError(null);
      })
      .catch((e: unknown) => {
        setState((prev) => (prev == null ? prev : { enabled: { ...prev.enabled, [type]: !enabled } }));
        setError({
          key: "sources.keyType.saveFailed",
          title: e instanceof Error ? e.message : undefined,
        });
      })
      .finally(() => setBusy(false));
  }, []);

  return { state, error, busy, setEnabled };
}
