// agentConfigCache.ts — agent 配置模块级缓存(票 #742)。设置 tab 条件渲染每次
// 重挂重拉,fact-pack ④:目录 TTL 300s 过期后首开最长 15s node 子进程窗;
// ConfigSection 先显缓存再后台刷新,切 tab 零等待、后台数据静默跟上。
// 独立成模块:react-refresh/only-export-components 禁组件文件混出非组件
// (OpsPage 内导出 reset 钩子触发 lint error),缓存状态归这里。
import type { OpsAgentConfig } from "../api";

let cache: OpsAgentConfig | null = null;

export function getAgentConfigCache(): OpsAgentConfig | null {
  return cache;
}

export function setAgentConfigCache(c: OpsAgentConfig): void {
  cache = c;
}

// 测试隔离钩子(模块级缓存跨用例持久;vitest mock reset 不触及本模块状态)
export function resetAgentConfigCacheForTests(): void {
  cache = null;
}
