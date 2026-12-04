import {
  ChartColumn, Crosshair, Handshake, History, Landmark, Sigma,
  type LucideIcon,
} from "lucide-react";

// #854:算法标识统一表(lucide 线性图标 + 两语算法名词条键),唯一消费方
// AlgorithmIcon.tsx(出口组件)与 ResultTable.tsx 的 ScoreLegend(图例条目)。
// #854 评审修批 S-3:旧的两张平行表(ALGORITHM_ICONS/ALGORITHM_NAME_KEYS)在
// threatDisplay.ts,键集相同、回退分支不可达,合成一张搬出;threatDisplay 不再
// 依赖 lucide-react。独立成文件是 lint react-refresh/only-export-components 的
// 约束(组件文件只许导出组件)。
// 命名跟 SCORE_SEMANTICS 词条键(semantics.*)后缀:posterior/consensus/
// calibration/anchor——不是算法 id(修批 P2-3d,旧注「跟句子主语」失实:zh
// 「校准」对应的句子主语是「可靠度」,en 四句里没有这四个词)。
// 修批 P2-3b:cascade/pcr6 是 retired 旧算法(backend/ipdb/_types.py:43 文档化
// 取值),统一成同一枚「旧算法」图标 + 名词条 algorithm.legacy——此前 pcr6 缺键
// 回退原串、cascade 却有自己的图标/名,两个旧值不一致。corroboration 后端生产
// 不发(仅测试夹具),保留独立键。表外的未知算法由 AlgorithmIcon 回退原串文本
// ——证据不灭失,不静默吞掉算法名。
export const ALGORITHMS: Record<string, { icon: LucideIcon; nameKey: string }> = {
  voting:        { icon: ChartColumn, nameKey: "algorithm.voting" },
  logodds:       { icon: Sigma,       nameKey: "algorithm.logodds" },
  authority:     { icon: Landmark,    nameKey: "algorithm.authority" },
  specificity:   { icon: Crosshair,   nameKey: "algorithm.specificity" },
  cascade:       { icon: History,     nameKey: "algorithm.legacy" },
  pcr6:          { icon: History,     nameKey: "algorithm.legacy" },
  corroboration: { icon: Handshake,   nameKey: "algorithm.corroboration" },
};
