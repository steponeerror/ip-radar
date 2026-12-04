import { ALGORITHM_ICONS, ALGORITHM_NAME_KEYS } from "./threatDisplay";
import { useI18n } from "../i18n";

// #854:算法标识统一出口——emoji(ALGORITHM_ICONS 旧值)与面板色点退役后,
// 表格展开面板(IpDetailPanel FieldDetail)与分类块(ClassificationBlock)的算法
// 标记都走本组件:lucide 线性图标 + 两语算法名 title/aria-label(规范 §四 原则 2:
// emerald 只做强调、不做装饰,算法名语义不靠颜色)。size 12 对齐 text-xs 正文行高。
// 旧导出里的未知算法(如 pcr6)回退原串文本——证据不灭失,不静默吞掉算法名。
export function AlgorithmIcon({ algo }: { algo: string }) {
  const { t } = useI18n();
  const Icon = ALGORITHM_ICONS[algo];
  if (!Icon) {
    return <span className="text-xs text-muted-foreground">{algo}</span>;
  }
  const name = ALGORITHM_NAME_KEYS[algo] ? t(ALGORITHM_NAME_KEYS[algo]) : algo;
  return (
    <span
      className="inline-flex items-center text-muted-foreground"
      title={name}
      aria-label={name}
      role="img"
    >
      <Icon size={12} aria-hidden />
    </span>
  );
}
