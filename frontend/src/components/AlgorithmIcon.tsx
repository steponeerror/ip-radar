import { ALGORITHMS } from "./algorithmMarkers";
import { useI18n } from "../i18n";

// #854:算法标识统一出口——emoji 与面板色点退役后,表格展开面板(IpDetailPanel
// FieldDetail)与分类块(ClassificationBlock)的算法标记都走本组件:lucide 线性
// 图标 + 两语算法名 title/aria-label(规范 §四 原则 2:emerald 只做强调、不做
// 装饰,算法名语义不靠颜色)。size 12 对齐 text-xs 正文行高。
// 算法→图标/名词条见 algorithmMarkers.ts(#854 修批 S-3 单表)。
export function AlgorithmIcon({ algo }: { algo: string }) {
  const { t } = useI18n();
  // 修批 S-4:Object.hasOwn 替代原型链直查——algo 为 "constructor"/"toString"
  // 时会取到继承函数并被当组件渲染(直接抛错), Own 检查只认自有键。
  const marker = Object.hasOwn(ALGORITHMS, algo) ? ALGORITHMS[algo] : undefined;
  if (!marker) {
    return <span className="text-xs text-muted-foreground">{algo}</span>;
  }
  const name = t(marker.nameKey);
  return (
    <span
      className="inline-flex items-center text-muted-foreground"
      title={name}
      aria-label={name}
      role="img"
    >
      <marker.icon size={12} aria-hidden />
    </span>
  );
}
