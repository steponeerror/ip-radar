import type { ResultKind } from "./resultKinds";

// 详情面板信息区块统一的淡色渐变底 + 左侧色条(客户反馈区块间无边界不
// 清晰;统一色,不做分色分组)。三处共用同一画法:IpDetailPanel /
// ObservableDetailPanel / RelatedObjectsSection——修批 P2-2(#1018)更正:
// 关联对象段不再与「IP 面板」同底,随所在面板的种类取色(调用方传 kind,
// 缺省 "ip" 兼容 IpDetailPanel 侧),同面板内的子段没有「不导出复用」的
// 理由(#1017 修批 P2-2b:三处逐字拷贝收拢成一份,防漂移)。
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

// #1018 评审修批:非 IP 面板顶部的类型徽章与行内徽章同一个种类强调色
// (底 --kind-*-soft、文字 --kind-*、描边同色 40%,同 ResultTable ObservableRow
// 的行内徽章画法)。ip 不在表里:详情面板徽章只出现在非 IP 行(域名 · URL /
// 文件哈希),IP 行的面板是 IpDetailPanel,没有这个徽章——别给 ip 一条没人
// 能渲染的类目(修批同步删了 index.css 两轨的 --kind-ip-soft,同一条纪律)。
const KIND_BADGE_COLOR: Record<Exclude<ResultKind, "ip">, string> = {
  domainUrl: "bg-(--kind-domain-soft) text-(--kind-domain) ring-1 ring-(--kind-domain)/40",
  hash: "bg-(--kind-hash-soft) text-(--kind-hash) ring-1 ring-(--kind-hash)/40",
};

export function kindBadge(kind: Exclude<ResultKind, "ip">): string {
  return KIND_BADGE_COLOR[kind];
}
