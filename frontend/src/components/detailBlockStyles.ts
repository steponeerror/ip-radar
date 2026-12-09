// 详情面板信息区块统一的淡色渐变底 + 左侧色条(客户反馈区块间无边界不
// 清晰;统一色,不做分色分组;样式串冻结 #678 评审口径)。三处共用同一
// 画法:IpDetailPanel / ObservableDetailPanel / RelatedObjectsSection
// ——关联对象段与所在面板同底,同面板内的子段没有「不导出复用」的理由
// (#1017 修批 P2-2b:三处逐字拷贝收拢成一份,防漂移)。
export const DETAIL_BLOCK_SECTION =
  "rounded-md border-l-2 border-emerald-500/30 bg-gradient-to-r from-emerald-500/5 to-transparent px-3 py-2";
