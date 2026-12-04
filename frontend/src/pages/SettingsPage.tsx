import { useI18n } from "../i18n";
import { SETTINGS_SUBS, type SettingsSubId } from "../admin/useAdminRoute";
import SubNav from "../admin/SubNav";
import OpsNotifySection from "./OpsNotifySection";
import SettingsProviders from "./SettingsProviders";
import SettingsModels from "./SettingsModels";
import { useAgentConfig } from "./useAgentConfig";

// 设置页外壳(#815 PR①,设计稿 §B/§F;PR② 扩三张子页,设计稿 §4):
// 顶 tab 第五页「设置」= 左侧(宽屏)/ 顶部(窄屏)子页导航 + 按 sub 渲染。
// 子页:providers(供应商)/ models(模型)/ notify(通知);缺省 providers
// (合法子页表真源 = useAdminRoute.ts 的 SETTINGS_SUBS,S-4 派生)。
// agent 配置状态(useAgentConfig)在页级单实例持有,经 props 供给供应商 /
// 模型两张子页(两消费者,不另建 context,同 useAdminRoute 的 §A 决策);
// 通知子页内部归 #814,不碰。anchor = 地址栏 #pid(useAdminRoute,S-5 起
// 只在 sub=providers 合法),透传供应商页做滚动高亮。
export default function SettingsPage({ sub, anchor, onSubChange, onUnauthorized, goTo }: {
  /** 地址栏 hook 解析出的子页(合法集见 useAdminRoute.ts SETTINGS_SUBS;null = 缺省 providers)。 */
  sub: string | null;
  /** 地址栏 hook 解析出的锚点(去 #;只在 sub=providers 有意义)。 */
  anchor: string | null;
  onSubChange: (id: SettingsSubId) => void;
  onUnauthorized: () => void;
  /** 跨子页跳转(模型页「去供应商页填」带 #pid 锚点;真源 useAdminRoute.goTo)。 */
  goTo: (tab: "settings", sub?: SettingsSubId, anchor?: string) => void;
}) {
  const { t } = useI18n();
  const agent = useAgentConfig(onUnauthorized);
  const active: SettingsSubId = (SETTINGS_SUBS as readonly string[]).includes(sub ?? "")
    ? (sub as SettingsSubId)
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
        {agent.cfg == null && agent.error != null && (
          <p role="alert" className="rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
            {agent.error}
          </p>
        )}
        {active === "providers" && (
          <SettingsProviders agent={agent} anchor={anchor} onUnauthorized={onUnauthorized} />
        )}
        {active === "models" && (
          <SettingsModels agent={agent} onUnauthorized={onUnauthorized} goTo={goTo} />
        )}
        {active === "notify" && <OpsNotifySection onUnauthorized={onUnauthorized} />}
      </div>
    </div>
  );
}
