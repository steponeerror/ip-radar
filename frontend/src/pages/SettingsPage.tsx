import { useI18n } from "../i18n";
import SubNav from "../admin/SubNav";
import OpsNotifySection from "./OpsNotifySection";

// 设置页外壳(#815 PR①,设计稿 §B/§F):顶 tab 第五页「设置」= 左侧(宽屏)
// / 顶部(窄屏)子页导航 + 按 sub 渲染当前子页。
// PR① 只挂「通知」一张子页——通知组件从运营页整体搬来(OpsNotifySection,
// 默认导出,props 不变),一行内部逻辑不动(其内部归并行票 #814);
// 供应商 / 模型两张子页 PR② 落地(设计稿 §4)。
// 合法子页表的真源在 useAdminRoute.ts 的 SUB_TABLE;这里按同一份清单渲染,
// sub 非法 / 缺省 → 第一项 notify(与 hook 的解析口径一致,PR② 改 providers)。
const SETTINGS_SUBS = ["notify"] as const;
type SettingsSub = (typeof SETTINGS_SUBS)[number];

export default function SettingsPage({ sub, onSubChange, onUnauthorized }: {
  /** 地址栏 hook 解析出的子页(合法集见 useAdminRoute.ts SUB_TABLE;null = 缺省)。 */
  sub: string | null;
  onSubChange: (id: SettingsSub) => void;
  onUnauthorized: () => void;
}) {
  const { t } = useI18n();
  const active: SettingsSub = (SETTINGS_SUBS as readonly string[]).includes(sub ?? "")
    ? (sub as SettingsSub)
    : SETTINGS_SUBS[0];
  return (
    <div data-component="settings-page" className="flex flex-col gap-6 md:flex-row">
      <SubNav
        ariaLabel={t("settings.subnav.label")}
        items={SETTINGS_SUBS.map((id) => ({
          id,
          label: t(`settings.sub.${id}`),
          href: `/admin?tab=settings&sub=${id}`,
        }))}
        current={active}
        onSelect={onSubChange}
      />
      <div className="min-w-0 flex-1">
        {active === "notify" && <OpsNotifySection onUnauthorized={onUnauthorized} />}
      </div>
    </div>
  );
}
