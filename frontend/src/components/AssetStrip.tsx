import type { AssetChip } from "./assetChips";

// 资产芯片「身份牌」画法(#868;设计稿 docs/design/2026-12-04-signature-chips.md
// §2 方向 A,截图 A-badge-tags-{dark,light}.png):厂商名当主角——角色词
// sky-300 medium、厂商名 foreground semibold(全列最粗),同字号只靠字重与
// 颜色区分;两者之间 1px `border-l border-border` 竖线。相邻芯片连排
// (`-ml-px` 边框叠成一条细线,设计稿「读起来像一张胸牌」;#871 S-2 更正:
// 负边距任何一行都生效,折到行首的牌子会左出 1px——肉眼难辨,接受)。
// 芯片框:`rounded-sm border border-border bg-background font-sans text-xs`
// ——从整行等宽里跳出来,4px 圆角与威胁芯片药丸拉开,无彩色填充/半透明环
// (一条边只画一次,规范 D-01);cloud 角色(谷歌云)显示名已含角色词,
// 只出厂商名一段、不出竖线。芯片底钉页面底色,行 hover 不跟随——1440/768 ×
// 深/浅 目验读数见 docs 报告 work-log-868.md(#868 落地清单 5)。
// 组前缩进退役(#871 S-1,所有者裁):组件不再收 ml-1.5 一类的组分隔——
// 分组只靠结构(组内 `-ml-px` 连排 vs 组间容器正常 gap),折行也不带缩进。
// 读屏分隔(#871 P1-1):拆段后两个文本节点中间没有空白,读屏会把
// 「CDN」「Cloudflare」连读;角色/厂商 span 之间补 `sr-only` 分隔
// (内容从 `label` 切出,与 #821 拼法同源,不手写第二份),DOM 文本流
// 恢复与拆段前逐字节同;先例 ClassificationBlock.tsx / AdminPage.tsx。
// ResultTable 标签列与 IpDetailPanel 服务身份区两处一个构造器(#486 本意);
// 威胁芯片、扫描器厂商标签、源数/存档/冲突不进本组件(#868 清单 5「不动」)。
export function AssetStrip({
  chips,
  titleOf,
}: {
  chips: AssetChip[];
  /** 悬停明细(缺省 = chip.detail;结果表的 cdn chip 换 cdn.notice 由调用方给)。 */
  titleOf?: (c: AssetChip) => string;
}) {
  if (chips.length === 0) return null;
  const title = titleOf ?? ((c: AssetChip) => c.detail);
  return (
    <span className="inline-flex flex-wrap items-stretch">
      {chips.map((c, i) => (
        <span key={c.key} title={title(c)}
          className={`inline-flex items-center rounded-sm border border-border bg-background px-1.5 py-0.5 font-sans text-xs ${i > 0 ? "-ml-px" : ""}`}>
          {c.role && <span className="font-medium text-sky-300">{c.role}</span>}
          {/* #871 P1-1:label = `role<分隔符>vendor` 逐字拼接(#821 拼法),
             中段即分隔符本身;无厂商的单段芯片(label = role)不加。 */}
          {c.role && c.vendor && (
            <span className="sr-only">{c.label.slice(c.role.length, c.label.length - c.vendor.length)}</span>
          )}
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
