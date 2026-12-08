import type { ObservableResult } from "../api";

// key_type → i18n 键(契约 §1:key.type ∈ domain|url|hash)。
// F1a 时内联在 ResultTable,F1b 详情面板与表格列共用,收编到这个非组件模块
// (react-refresh/only-export-components:组件文件只出组件)。
export const KEY_TYPE_LABEL_KEYS: Record<ObservableResult["key_type"], string> = {
  domain: "keyType.domain",
  url: "keyType.url",
  hash: "keyType.hash",
};
