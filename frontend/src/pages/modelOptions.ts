import type { TFn } from "../i18n";
import type { OpsAgentConfig } from "../api";
import type { OpsComboItem } from "./OpsProviderCombobox";

// 模型页下拉选项纯函数(#815 PR②,设计稿 §D):从 OpsPage ConfigSection 搬出
// (原 OpsPage.tsx :150-178 的 providerItems / modelItems / splitQualified),
// 去掉轮块/密钥归属逻辑,只留「目录 → 选项」映射,单独可测。
// - splitQualified:"provider/model" qualified 值拆分(无斜杠 = 整串是 mid)。
// - providerItems:目录键序;现值 pid 不在目录(兜底闭集期存了别家)→ 补成
//   第一项,label 恒用「当前值,不在目录里」(§D);目录内缺 key 家标注
//   「(需先填 key)」只标注不阻断(ADR 0005 裁③)。
// - modelItems:该家目录序;现值 mid 不在目录 → 补成第一项(同上标注)。

export function splitQualified(value: string): { pid: string; mid: string } {
  const slash = value.indexOf("/");
  return {
    pid: slash >= 0 ? value.slice(0, slash) : "",
    mid: slash >= 0 ? value.slice(slash + 1) : value,
  };
}

export function providerItems(cfg: OpsAgentConfig, pid: string, t: TFn): OpsComboItem[] {
  const inCatalog = (p: string) => Object.prototype.hasOwnProperty.call(cfg.catalog, p);
  // 现值不在目录 → 补成第一项(设计稿 §D「补项逻辑保留」)后再接目录序
  const ids = pid && !inCatalog(pid)
    ? [pid, ...Object.keys(cfg.catalog)]
    : Object.keys(cfg.catalog);
  return ids.map((p) => ({
    id: p,
    // 现值补项文字恒用「当前值,不在目录里」,不再叠 needsKey 标注;
    // 目录内缺 key 家才标注(ADR 0005 裁③)
    label: !inCatalog(p)
      ? t("settings.models.currentNotInCatalog", { id: p })
      : !cfg.api_keys[p]?.configured ? `${p} ${t("settings.models.needsKey")}` : p,
  }));
}

export function modelItems(cfg: OpsAgentConfig, pid: string, mid: string, t: TFn): OpsComboItem[] {
  const raw = cfg.catalog[pid] ?? [];
  const inRaw = raw.some((e) => e.id === mid);
  const entries = inRaw ? raw : [{ id: mid, name: mid, cost: null }, ...raw];
  return entries.map((m) => ({
    id: m.id,
    label: !inRaw && m.id === mid ? t("settings.models.currentNotInCatalog", { id: mid }) : m.id,
  }));
}
