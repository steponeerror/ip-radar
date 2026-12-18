import type { MouseEvent } from "react";

// 子页导航(#815 PR①,设计稿 §B):运营页与设置页共用一件。
// - 真 <a href> 链接:中键新开 / 右键复制 / 读屏报「导航」免费拿;onClick
//   preventDefault → onSelect(壳层接 goTo),不走整页刷新。
// - 选中态用 aria-current="page"(链接语义),不用 tablist 的 aria-selected。
// - 单套 DOM,Tailwind 断点换方向:窄屏顶部横排可滚(border-b 下划线式,
//   延续 #147 子 tab 视觉),md:(≥768px)起左侧竖排定宽 w-44,选中项左侧
//   竖线(border-l-2)。断点依据:壳内容宽 max-w-6xl,768 去掉导航 176px
//   后设置行仍够用;横排面验收档位 767(md: 含 768,768 落竖排,#817 评审
//   S-9 改字)。overflow-x-auto 会裁掉链接贴边的 :focus-visible 外框
//   (评审 S-8),链接加内画轮廓(outline-offset 负值)不被裁。
export interface SubNavItem<T extends string = string> {
  id: T;
  label: string;
  href: string;
  /** #1372 G-05:页签名后的数字(该页签的源数)。不传不渲染 —— ops/settings
   *  调用方不传,渲染分支不进,两页零变化。 */
  count?: string;
  /** #1372 状态槽:数字后的小字标记。anomaly/error = 异常两档琥珀/红
   *  (D-14,照组头异常计数);closed = 「已关闭」中性色(D7)。同页签可
   *  同时带异常与已关闭两条。 */
  state?: ReadonlyArray<{ text: string; tone: "anomaly" | "error" | "closed" }>;
}

// 状态槽小字的色调(D-14 两档照组头;closed 中性)
const SUBNAV_STATE_TONE: Record<"anomaly" | "error" | "closed", string> = {
  anomaly: "text-amber-400",
  error: "text-red-400",
  closed: "text-muted-foreground",
};

export default function SubNav<T extends string>({ ariaLabel, items, current, onSelect }: {
  ariaLabel: string;
  items: Array<SubNavItem<T>>;
  current: T;
  onSelect: (id: T) => void;
}) {
  const handleClick = (id: T) => (e: MouseEvent<HTMLAnchorElement>) => {
    // 修饰键/非左键点击放行浏览器默认(新开标签/窗口);React Router Link 同款条件
    if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    onSelect(id);
  };
  return (
    <nav
      aria-label={ariaLabel}
      className="flex gap-4 overflow-x-auto border-b border-zinc-800 md:w-44 md:shrink-0 md:flex-col md:gap-1 md:border-b-0"
    >
      {items.map((it) => {
        const selected = it.id === current;
        return (
          <a
            key={it.id}
            href={it.href}
            aria-current={selected ? "page" : undefined}
            onClick={handleClick(it.id)}
            className={`whitespace-nowrap border-b-2 px-1 pb-2 pt-1 text-xs font-medium transition-colors md:border-b-0 md:border-l-2 md:py-1 md:pl-3 md:pr-1 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring ${
              selected
                ? "border-emerald-500 text-emerald-400"
                : "border-transparent text-muted-foreground hover:text-zinc-300"
            }`}
          >
            {it.label}
            {it.count != null && (
              <span className="ml-1 font-mono text-xs tabular-nums">{it.count}</span>
            )}
            {it.state?.map((mark) => (
              <span key={mark.text} className={`ml-1 font-normal ${SUBNAV_STATE_TONE[mark.tone]}`}>
                {mark.text}
              </span>
            ))}
          </a>
        );
      })}
    </nav>
  );
}
