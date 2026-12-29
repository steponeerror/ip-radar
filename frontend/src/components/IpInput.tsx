import { useI18n } from "../i18n";

interface IpInputProps {
  onQuery: (ips: string[]) => void;
  loading: boolean;
  progress?: { done: number; total: number } | null;
  disabled?: boolean;
}

export function IpInput({ onQuery, loading, progress, disabled }: IpInputProps) {
  const { t } = useI18n();
  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const textarea = form.elements.namedItem("ips") as HTMLTextAreaElement;
    const ips = textarea.value
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
    if (ips.length === 0) return;
    onQuery(ips);
  };

  return (
    <form onSubmit={handleSubmit} className="flex flex-col gap-3">
      <label htmlFor="ips" className="text-sm font-medium text-zinc-400">
        {t("ipInput.label")}
      </label>
      <span className="text-xs text-muted-foreground">{t("cidrHint.label")}</span>
      <textarea
        id="ips"
        name="ips"
        rows={4}
        placeholder={"1.1.1.1\n2001:db8::1\n1.2.3.0/24"}
        className="w-full rounded-lg border border-zinc-800 bg-zinc-900 p-3 font-mono text-sm text-zinc-100 placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring resize-y"
        // #2195 P0:只跟 disabled(升温)走,不跟 loading。Chromium 给文本框内部每一行造
        // 节点,10000 行时把 disabled 解除会对约一万个节点整场重算样式(演示站实测一条
        // 757 ms 的样式重算,占查询结束后的全部卡顿);置禁用只要 13 ms。查询中文本框可编辑
        // 不影响在跑的查询:提交时 IP 数组已存进 state。查询中发不出第二次查询:提交按钮
        // 照旧禁用,文本框里按 Enter 只换行;万一有第二次提交,旧流的回包会被 LookupView 的代次守卫丢弃、不会串进新结果,但请求会真的发出去,所以按钮禁用才是正门。
        disabled={disabled}
      />
      <button
        type="submit"
        disabled={loading || disabled}
        className="relative self-end overflow-hidden rounded-lg bg-emerald-500 px-5 py-2 text-sm font-semibold text-zinc-950 transition-colors hover:bg-emerald-600 active:scale-[0.98] disabled:opacity-50 disabled:pointer-events-none"
      >
        {loading && (
          <span className="absolute inset-x-0 bottom-0 h-0.5">
            <span className="block h-full w-1/3 animate-[shimmer_1.5s_ease-in-out_infinite] rounded-full bg-emerald-300/60" />
          </span>
        )}
        {loading
          ? progress
            ? `${progress.done.toLocaleString()} / ${progress.total.toLocaleString()}`
            : t("ipInput.querying")
          : t("ipInput.query")}
      </button>
    </form>
  );
}
