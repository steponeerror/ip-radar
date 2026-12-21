import { useCallback, useState } from "react";
import { useI18n } from "../i18n";

interface FileUploadProps {
  onUpload: (file: File) => void;
  loading: boolean;
  progress?: { done: number; total: number } | null;
  disabled?: boolean;
}

// #846 M1:错误键 → 「下一步」提示键(缺省无提示行,如 busy「请稍候」)。
const ERROR_HINTS: Record<string, string> = {
  "fileUpload.invalidType": "fileUpload.invalidTypeHint",
  "fileUpload.tooLarge": "fileUpload.tooLargeHint",
};

export function FileUpload({ onUpload, loading, progress, disabled }: FileUploadProps) {
  const { t } = useI18n();
  const [dragOver, setDragOver] = useState(false);
  // #846 M1:拒绝原因就地显示在面板内(role=alert 红条),不再 window.alert。
  // 值是文案键 + 可选插值参数(name = 被拒文件名);带「下一步」提示的键在 ERROR_HINTS 里配对。
  const [error, setError] = useState<{ key: string; name?: string } | null>(null);

  // U2:loading(查询进行中)与 disabled(warming)统一收口为一个谓词,
  // handleDrop / handleChange / input disabled 三处守卫同源,禁两处布尔各写。
  const blocked = loading || disabled;

// #854:类型/大小校验抽成单一入口——点选(handleChange)此前完全没有校验,
// 与拖放路径不同规(#852 评审范围外观察)。两条路径都走 validateFile(纯函数,
// 模块级,无闭包状态):拒绝 → 同一套 role=alert 红条 + 「下一步」提示;
// 通过 → 清残留错误行后上抛。
function validateFile(file: File): { ok: true } | { ok: false; key: string; name?: string } {
  const validExtensions = [".txt", ".csv"];
  const ext = file.name.substring(file.name.lastIndexOf(".")).toLowerCase();
  if (!validExtensions.includes(ext)) {
    // #852 评审 P2-2:第一行说事实(带文件名),第二步归提示行
    return { ok: false, key: "fileUpload.invalidType", name: file.name };
  }
  // #1740(facts-1740):全局上传体帽收到 16MiB,前端预检同值
  if (file.size > 16 * 1024 * 1024) {
    return { ok: false, key: "fileUpload.tooLarge" };
  }
  return { ok: true };
}

  // #852 评审 P1-2:busy 行只在查询进行中成立;查询结束组件常驻,
  // 不清会留下失实文案——渲染前清,不动 state(查询中再拖仍可重新置上)
  const shown = error && error.key === "fileUpload.busy" && !loading ? null : error;

  const handleDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      setDragOver(false);
      if (blocked) {
        // 仅 loading 提示「进行中」;disabled(warming)静默,提示归 WarmupBanner
        if (loading) setError({ key: "fileUpload.busy" });
        return;
      }
      const file = e.dataTransfer.files[0];
      if (!file) return;
      const v = validateFile(file);
      if (!v.ok) {
        setError({ key: v.key, name: v.name });
        return;
      }
      setError(null);
      onUpload(file);
    },
    [onUpload, blocked, loading]
  );

  const handleChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      if (blocked) return;
      const file = e.target.files?.[0];
      if (file) {
        const v = validateFile(file);
        if (!v.ok) {
          setError({ key: v.key, name: v.name });
          // #854 评审修批 S-7:被拒后清 input value,否则重选同一文件不触发 change
          e.target.value = "";
          return;
        }
        setError(null);
        onUpload(file);
      }
    },
    [onUpload, blocked]
  );

  return (
    <div
      onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
      onDragLeave={() => setDragOver(false)}
      onDrop={handleDrop}
      className={`relative flex flex-col items-center justify-center gap-3 rounded-lg border-2 border-dashed p-10 transition-colors ${
        dragOver
          ? "border-emerald-500 bg-emerald-500/5"
          : loading
          ? "border-zinc-700 bg-zinc-900"
          : "border-zinc-800 bg-zinc-900"
      }`}
    >
      {loading && (
        <div className="absolute inset-x-0 top-0 h-0.5 overflow-hidden rounded-t-lg">
          <div className="h-full w-1/3 animate-[shimmer_1.5s_ease-in-out_infinite] rounded-full bg-emerald-500" />
        </div>
      )}

      {/* #846 M1:拒绝原因就地红条(与 OpsPage/SettingsPage 的 role=alert 样式同款),
          带下一步提示;成功提交时清掉;busy 行随查询结束由 shown 清掉(P1-2) */}
      {shown && (
        <p
          role="alert"
          className="rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400"
        >
          {t(shown.key, shown.name ? { name: shown.name } : undefined)}
          {ERROR_HINTS[shown.key] && (
            <span className="block text-red-300">{t(ERROR_HINTS[shown.key])}</span>
          )}
        </p>
      )}

      {loading ? (
        <>
          <div className="flex items-center gap-2 text-sm text-zinc-300">
            <svg className="h-4 w-4 animate-spin" viewBox="0 0 24 24" fill="none">
              <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" />
              <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
            </svg>
            {progress
              ? t("fileUpload.lookingUp", { done: progress.done.toLocaleString(), total: progress.total.toLocaleString() })
              : t("fileUpload.uploading")}
          </div>
          {progress ? (
            <div className="w-56 h-1 overflow-hidden rounded-full bg-zinc-800">
              <div
                className="h-full rounded-full bg-emerald-500 transition-all duration-300 ease-out"
                style={{ width: `${progress.total > 0 ? (progress.done / progress.total) * 100 : 0}%` }}
              />
            </div>
          ) : (
            <p className="text-xs text-muted-foreground">{t("fileUpload.waiting")}</p>
          )}
        </>
      ) : (
        <p className="text-sm text-zinc-400">{t("fileUpload.dropHint")}</p>
      )}
      {/* U2:label+input 常驻 DOM(loading 时整体 hidden),点选守卫落在
          handler 层的同一 blocked 谓词,而非仅靠 input 消失/置灰 */}
      <label
        className={
          loading
            ? "hidden"
            : "cursor-pointer rounded-lg bg-emerald-500 px-5 py-2 text-sm font-semibold text-zinc-950 transition-colors hover:bg-emerald-600 active:scale-[0.98]"
        }
      >
        {t("fileUpload.choose")}
        <input
          type="file"
          accept=".txt,.csv"
          onChange={handleChange}
          disabled={blocked}
          className="hidden"
        />
      </label>
    </div>
  );
}
