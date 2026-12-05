import { Dialog as DialogPrimitive } from "@base-ui/react/dialog";
import { useRef } from "react";
import { useI18n } from "../i18n";
import { Dialog, DialogClose, DialogOverlay, DialogPortal, DialogTitle } from "./ui/dialog";

interface ModalProps {
  open: boolean;
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  closeLabel?: string;
  /**
   * "title" = 打开时初始焦点落标题(#839 B2,危险确认框用)。缺省 = Base UI
   * 默认(首个可聚焦元素——危险确认框里那正是破坏性按钮,回车即触发)。
   * 依据:HIG alerts.md「想让人读清警示,就别让任何按钮当默认按钮」——焦点
   * 在标题上时 Enter 不触发任何动作,用户必须 Tab 后再做明确选择。
   */
  initialFocus?: "title";
}

// Escape/焦点陷阱/滚动锁/焦点恢复/外点关闭全部交给 Base UI(modal 默认 true)。
// 不走 ui DialogContent:其内置 overlay 硬编码 bg-black/10+blur 且不透传 className,
// 视觉契约要求 bg-black/60 无模糊,而 ui/dialog.tsx 是 registry-verbatim 不可改——
// 故直接组装 Overlay + Popup,并保留旧面板的 zinc 硬编码类(视觉零漂移)。
export function Modal({ open, title, onClose, children, closeLabel, initialFocus }: ModalProps) {
  const { t } = useI18n();
  const titleRef = useRef<HTMLHeadingElement>(null);

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
    >
      <DialogPortal>
        <DialogOverlay className="bg-black/60 supports-backdrop-filter:backdrop-blur-none" />
        <DialogPrimitive.Popup
          initialFocus={initialFocus === "title" ? titleRef : undefined}
          className="fade-in fixed top-1/2 left-1/2 z-50 w-full max-w-md -translate-x-1/2 -translate-y-1/2 rounded-lg border border-zinc-800 bg-zinc-900 p-6 outline-none"
        >
          <DialogTitle
            ref={titleRef}
            // tabIndex=-1 = 让标题可编程授焦(Base UI initialFocus 落点);
            // 只在声明 initialFocus="title" 的弹窗上加,其余弹窗 DOM 不变
            tabIndex={initialFocus === "title" ? -1 : undefined}
            {/* 声明 initialFocus="title" 的弹窗里标题就是焦点落点,键盘打开时
                焦点必须一眼看见(ui-guidelines A3/D-13 统一焦点词汇);鼠标打开
                不命中 :focus-visible,外观不变。修批 P1-2(#893 评审):原先裸
                outline-none 搭整文件豁免过焦点词汇门,键盘焦点不可见。 */}
            className="mb-2 w-fit rounded text-base font-semibold leading-normal text-zinc-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {title}
          </DialogTitle>
          <div className="mb-4 text-sm text-zinc-400">{children}</div>
          {/* #839 B1:关闭钮描边(次按钮),不再无条件实心绿——有主操作的弹窗
              (创建密钥/保存源集合/立即更新)里它天然退为次按钮,不再出现
              上下两颗实心绿;文案「关闭」而非「确定」(HIG alerts.md:纯信息
              弹窗以外勿用 OK,用具体动作词)。描边配色沿用仓内次按钮约定
              (KeysSection 复制钮同族 border-zinc-700/text-zinc-200)。 */}
          <DialogClose
            type="button"
            className="rounded-lg border border-zinc-700 px-5 py-2 text-sm font-semibold text-zinc-200 transition-colors hover:bg-zinc-800 active:scale-[0.98]"
          >
            {closeLabel ?? t("modal.close")}
          </DialogClose>
        </DialogPrimitive.Popup>
      </DialogPortal>
    </Dialog>
  );
}
