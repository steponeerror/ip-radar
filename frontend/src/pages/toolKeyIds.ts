// tool key 槽闭集前端镜像(真源 backend/ipdb/_ops_config.py _TOOL_KEY_IDS;
// 后端扩槽时这里跟——行恒显,未配置也可见,「列出全部」同律)。
// 独立成常量模块(#815 PR②,自 OpsPage 搬来):react-refresh/
// only-export-components 禁组件文件混出非组件导出,同 agentConfigCache.ts
// 的理由;SettingsProviders(供应商页「其他凭据」小节)是唯一消费方。
export const TOOL_KEY_IDS = ["jina"] as const;

export type ProviderKeyKind = "api_keys" | "tool_keys";
