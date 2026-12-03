import type { ReactNode } from "react";

// 设置行(#815 PR①,设计稿 §C;结构照 OpenCode packages/app/src/settings/
// row.tsx 的左 copy | 右 control 两列):三张设置子页共用一件,PR② 的
// 供应商 / 模型页直接用(设计稿 §4 PR① 清单第 3 条,先落地带单测)。
// - 行标题是普通 div 不占文档大纲(设计稿 §B:行数多,大纲要短;子页标题
//   h2、分节 h3 归页面)。
// - status 槽渲染在控件正下方,通常塞 <SaveReceipt/>。
// - id 传 provider id 时供 #pid 锚点定位(scrollIntoView 归供应商页,
//   PR②);scroll-mt-* 防 sticky 顶 tab 栏遮住滚到的行。
// - align="center":单行控件的行(如模型页两行)右列与标题居中对齐;
//   多行控件顶对齐(缺省 start)。
export default function SettingsRow({ title, description, children, status, id, align = "start" }: {
  title: ReactNode;
  description?: ReactNode;
  children: ReactNode;
  status?: ReactNode;
  id?: string;
  align?: "start" | "center";
}) {
  return (
    <div
      id={id}
      className={`grid scroll-mt-24 grid-cols-1 gap-2 py-4 md:grid-cols-[minmax(0,1fr)_auto] md:gap-6 ${
        align === "center" ? "md:items-center" : "md:items-start"
      }`}
    >
      <div className="min-w-0">
        <div className="text-sm font-medium text-zinc-200">{title}</div>
        {description != null && <div className="mt-1 text-xs text-zinc-500">{description}</div>}
      </div>
      <div className="min-w-0">
        <div className={`flex flex-col gap-2 ${align === "center" ? "md:items-center" : "md:items-end"}`}>
          {children}
        </div>
        {status != null && <div className="mt-1 text-right">{status}</div>}
      </div>
    </div>
  );
}
