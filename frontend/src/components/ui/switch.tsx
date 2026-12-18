import { Switch as SwitchPrimitive } from "@base-ui/react/switch"
import { cn } from "cn"

// shadcn base-nova switch 模板(2026-12-18 `npx shadcn add switch` 从 registry
// 实拉到;D-09 先拷 shadcn 成立),按本仓规范裁剪四处:
// - 高度 h-7(28px,D-16 新控件 ≥28px;模板缺省 18.4px 不达),宽 w-12、滑块
//   h-6 w-6、行程 translate-x-5(48−24−2×2=20px;off 态 translate-x-0.5 留
//   2px 边距,与行内 Toggle 的 left-0.5 观感一致);
// - 焦点改本仓统一的 focus-visible 环 + outline 重置配对(D-13;
//   focus_vocabulary 门拦模板的裸重置令牌与半透明色板环;模板的
//   field-label group 类本仓无对应物,删);
// - 颜色走语义令牌(D-03):data-checked:bg-primary(dark 主题 #10b981 =
//   emerald,唯一强调色)/ data-unchecked:bg-input / 滑块 bg-background;
// - 过渡收敛 transition-colors + 滑块 transition-transform(模板 transition-all;
//   动效克制,无悬停缩放)。模板的 after: 扩大点击区删除(h-7 w-12 已达标,
//   扩区会与页头相邻控件重叠)。
function Switch({ className, ...props }: SwitchPrimitive.Root.Props) {
  return (
    <SwitchPrimitive.Root
      data-slot="switch"
      className={cn(
        "relative inline-flex h-7 w-12 shrink-0 items-center rounded-full border border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring data-checked:bg-primary data-unchecked:bg-input data-disabled:cursor-not-allowed data-disabled:opacity-50",
        className
      )}
      {...props}
    >
      <SwitchPrimitive.Thumb
        data-slot="switch-thumb"
        className="pointer-events-none block h-6 w-6 rounded-full bg-background transition-transform data-checked:translate-x-5 data-unchecked:translate-x-0.5"
      />
    </SwitchPrimitive.Root>
  )
}

export { Switch }
