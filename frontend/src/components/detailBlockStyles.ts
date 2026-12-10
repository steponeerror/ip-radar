import type { ResultKind } from "./resultKinds";

// 详情面板信息区块统一的淡色渐变底 + 左侧色条(客户反馈区块间无边界不
// 清晰;统一色,不做分色分组)。三处共用同一画法:IpDetailPanel /
// ObservableDetailPanel / RelatedObjectsSection——关联对象段与所在面板同底,
// 同面板内的子段没有「不导出复用」的理由(#1017 修批 P2-2b:三处逐字拷贝
// 收拢成一份,防漂移)。
// 有意变更(#1018,#678 刀 B;原串曾按 #678 F1a 评审冻结):共享区块样式串
// 改为按视图取色——左侧色条与渐变起点换成该种类强调色变量(--kind-*,
// index.css 深浅两轨各一版);底形、圆角、内距不变。文字面不变量,过
// focus_vocabulary / no_zinc_text 巡检门。
const SECTION_BASE =
  "rounded-md border-l-2 bg-gradient-to-r to-transparent px-3 py-2";

const KIND_SECTION_COLOR: Record<ResultKind, string> = {
  ip: "border-(--kind-ip)/30 from-(--kind-ip)/5",
  domainUrl: "border-(--kind-domain)/30 from-(--kind-domain)/5",
  hash: "border-(--kind-hash)/30 from-(--kind-hash)/5",
};

export function detailBlockSection(kind: ResultKind): string {
  return `${SECTION_BASE} ${KIND_SECTION_COLOR[kind]}`;
}
