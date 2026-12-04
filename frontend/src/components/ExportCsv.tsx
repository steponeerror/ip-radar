import type { LookupResult } from "../api";
import { buildCsvContent } from "./csvExport";
import { useI18n } from "../i18n";

interface ExportCsvProps {
  results: LookupResult[];
  // #827:流进行中强制禁用(避免导出半截);流结束后由调用方传 false。
  disabled?: boolean;
}

export function ExportCsv({ results, disabled: disabledProp }: ExportCsvProps) {
  const { t } = useI18n();
  const disabled = results.length === 0 || disabledProp === true;

  // 点击时才构建全量 CSV(几十 MB 级),不再随 results 变化预构建
  const handleExport = () => {
    if (disabled) return;
    const blob = new Blob([buildCsvContent(results)], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `ip-lookup-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <button
      onClick={handleExport}
      disabled={disabled}
      className="rounded-lg bg-emerald-500 px-5 py-2 text-sm font-semibold text-zinc-950 transition-transform hover:scale-[1.02] active:scale-[0.98] disabled:opacity-40 disabled:saturate-50 disabled:cursor-not-allowed"
    >
      {t("exportCsv.button", { n: results.length.toLocaleString() })}
    </button>
  );
}
