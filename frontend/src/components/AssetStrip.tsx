import type { AssetChip } from "./assetChips";

// 资产芯片「身份牌」画法(#868;设计稿 docs/design/2026-12-04-signature-chips.md
// §2 方向 A,截图 A-badge-tags-{dark,light}.png):厂商名当主角——角色词
// sky-300 medium、厂商名 foreground semibold(全列最粗),同字号只靠字重与
// 颜色区分;两者之间 1px `border-l border-border` 竖线。相邻芯片连排
// (`-ml-px` 边框叠成一条细线,设计稿「读起来像一张胸牌」;换行后各自独立)。
// 芯片框:`rounded-sm border border-border bg-background font-sans text-xs`
// ——从整行等宽里跳出来,4px 圆角与威胁芯片药丸拉开,无彩色填充/半透明环
// (一条边只画一次,规范 D-01);cloud 角色(谷歌云)显示名已含角色词,
// 只出厂商名一段、不出竖线。芯片底钉页面底色,行 hover 不跟随——1440/768 ×
// 深/浅 目验读数见 docs 报告 work-log-868.md(#868 落地清单 5)。
// ResultTable 标签列与 IpDetailPanel 服务身份区两处一个构造器(#486 本意);
// 威胁芯片、扫描器厂商标签、源数/存档/冲突不进本组件(#868 清单 5「不动」)。
export function AssetStrip({
  chips,
  titleOf,
  className = "",
}: {
  chips: AssetChip[];
  /** 悬停明细(缺省 = chip.detail;结果表的 cdn chip 换 cdn.notice 由调用方给)。 */
  titleOf?: (c: AssetChip) => string;
  /** 组分隔:标签列里前面确有威胁芯片才缩进(「ml-1.5」,单枚不再缩进,
   *  设计稿 §3 清单 2;详情面板服务身份区不缩进)。 */
  className?: string;
}) {
  if (chips.length === 0) return null;
  const title = titleOf ?? ((c: AssetChip) => c.detail);
  return (
    <span className={`inline-flex flex-wrap items-stretch ${className}`}>
      {chips.map((c, i) => (
        <span key={c.key} title={title(c)}
          className={`inline-flex items-center rounded-sm border border-border bg-background px-1.5 py-0.5 font-sans text-xs ${i > 0 ? "-ml-px" : ""}`}>
          {c.role && <span className="font-medium text-sky-300">{c.role}</span>}
          {c.vendor && (
            <span className={`font-semibold text-foreground ${c.role ? "ml-1.5 border-l border-border pl-1.5" : ""}`}>
              {c.vendor}
            </span>
          )}
        </span>
      ))}
    </span>
  );
}
