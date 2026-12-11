import type { KeyboardEvent as ReactKeyboardEvent } from "react";
import { useI18n } from "../i18n";
import type { ResultKind } from "./resultKinds";

// #1018(#678 刀 B)结果表视图标签。
// 交互照本页输入方式标签的做法(frontend/src/LookupView.tsx:285-330):
// 原生 button、role="tablist"/"tab"、左右方向键切换(roving tabindex,
// 焦点跟随选中段)、选中项 tabIndex=0;多段时方向键按段序循环而非两段对翻。
// 视觉走本项目现有样式(LookupView 同串);选中底色 = 该种类强调色变量
// (--kind-*,index.css 深浅两轨各一版;颜色只走 CSS 变量,不写十六进制色)。

const KIND_LABEL_KEYS: Record<ResultKind, string> = {
  ip: "resultTable.kind.ip",
  domainUrl: "resultTable.kind.domainUrl",
  hash: "resultTable.kind.hash",
};

const KIND_COLOR: Record<ResultKind, { bg: string; fg: string }> = {
  ip: { bg: "bg-(--kind-ip)", fg: "text-(--kind-ip-fg)" },
  domainUrl: { bg: "bg-(--kind-domain)", fg: "text-(--kind-domain-fg)" },
  hash: { bg: "bg-(--kind-hash)", fg: "text-(--kind-hash-fg)" },
};

export function ResultKindTabs({ kinds, value, onChange, panelId }: {
  // 只收有行的种类(调用方过滤);个数进标签文案
  kinds: Array<{ kind: ResultKind; count: number }>;
  value: ResultKind;
  onChange: (k: ResultKind) => void;
  // 所属 tabpanel 的 id(aria-controls)
  panelId: string;
}) {
  const { t } = useI18n();
  // 工单 #1018:一批结果只有一种内容时不出现标签,和现在一样
  if (kinds.length < 2) return null;
  const order = kinds.map((k) => k.kind);
  const onTabKeyDown = (e: ReactKeyboardEvent, key: ResultKind) => {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    e.preventDefault();
    const i = order.indexOf(key);
    const step = e.key === "ArrowRight" ? 1 : order.length - 1;
    const next = order[(i + step) % order.length]!;
    onChange(next);
    document.getElementById(`result-kind-tab-${next}`)?.focus();
  };
  return (
    <div className="flex flex-wrap gap-1" role="tablist" aria-label={t("resultTable.kindList")}>
      {kinds.map(({ kind, count }) => (
        <button
          key={kind}
          id={`result-kind-tab-${kind}`}
          type="button"
          role="tab"
          aria-selected={value === kind}
          aria-controls={panelId}
          tabIndex={value === kind ? 0 : -1}
          onClick={() => onChange(kind)}
          onKeyDown={(e) => onTabKeyDown(e, kind)}
          className={`rounded-md px-4 py-2 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
            value === kind
              ? `border border-transparent ${KIND_COLOR[kind].bg} ${KIND_COLOR[kind].fg}`
              : "border border-zinc-700 text-muted-foreground hover:text-zinc-200"
          }`}
        >
          {t(KIND_LABEL_KEYS[kind], { n: count })}
        </button>
      ))}
    </div>
  );
}
