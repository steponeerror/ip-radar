import { useI18n } from "../../i18n";
import type { ImmediateSaveState } from "../../admin/useImmediateSave";

// 行内保存回执(纯展示,#815 PR①,设计稿 §C):一个组件保证三张设置子页
// 回执长相一致;测试统一 role=status / role=alert 定位。
// - idle → 空;saving / saved → role=status;error → role=alert(error 文案
//   由 useImmediateSave 用 opsErrorText 人话化后传入,本件不自己算)。
export default function SaveReceipt({ state, error }: {
  state: ImmediateSaveState;
  error: string | null;
}) {
  const { t } = useI18n();
  if (state === "saving") {
    return <span role="status" className="text-xs text-muted-foreground">{t("settings.row.saving")}</span>;
  }
  if (state === "saved") {
    return <span role="status" className="text-xs text-emerald-400">{t("settings.row.saved")}</span>;
  }
  if (state === "error") {
    return <span role="alert" className="text-xs text-red-400">{error}</span>;
  }
  return null;
}
