import type { KeyType } from "../api";

// key_type → i18n 键。KeyType(#678 统一键空间)= domain|url|hash|ipv4|ipv6;
// ObservableResult["key_type"] 是其子集(domain|url|hash)。#1055 R3:关系段
// 目标类型标记要显示全部 5 种(overview groups 里 url 之外还会回 ipv4/ipv6
// 目标),Record 键面从子集扩成全 KeyType;全仓 4 处调用点只按索引取值、
// 没有 Object.keys 遍历,扩面安全。组件文件只出组件(react-refresh/
// only-export-components),映射表收在非组件模块(F1b 同一先例)。
export const KEY_TYPE_LABEL_KEYS: Record<KeyType, string> = {
  domain: "keyType.domain",
  url: "keyType.url",
  hash: "keyType.hash",
  ipv4: "keyType.ipv4",
  ipv6: "keyType.ipv6",
};
