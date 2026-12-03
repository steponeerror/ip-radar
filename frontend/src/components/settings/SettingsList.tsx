import type { ReactNode } from "react";

// 设置列表容器(#815 PR①,设计稿 §C;照 OpenCode packages/app/src/settings/
// list.tsx):一个 div,不做 list 语义——行不是并列的「项」,是「设置项」。
// variant="catalog" = 目录式,行间分隔线(供应商页用;PR② 接入)。
export default function SettingsList({ children, variant }: {
  children: ReactNode;
  variant?: "catalog";
}) {
  return (
    <div
      className={`rounded-lg border border-zinc-800 px-3 py-1 ${
        variant === "catalog" ? "divide-y divide-zinc-800" : ""
      }`}
    >
      {children}
    </div>
  );
}
