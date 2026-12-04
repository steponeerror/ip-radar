import { useMemo } from "react";
import { useI18n } from "../i18n";
import { Combobox } from "@base-ui/react/combobox";
import {
  ComboboxCollection,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList,
} from "../components/ui/combobox";

// OpsProviderCombobox.tsx — 设置页可搜下拉统一件(票 #767,设计稿 §1.2)。
// 四个实例共用(健康/发现 × 供应商/模型):shadcn base-nova combobox 包
// Base UI Combobox(裁决 3 / D-09,不加新依赖,@base-ui/react 已在
// package.json)。过滤/键盘(↑↓/Enter/Esc/Tab)是 Base UI 内建,不自造
// 处理(设计稿 §1.2);过滤规则 = 大小写不敏感子串(Intl.Collator contains)。
// items 形状 {id, label}:值 = id(提交面不变,qualified "provider/model"
// 仍由 ConfigSection 拼装),label = 选项文字(缺 key 标注/现值补项由调用
// 方拼好,本件不掺业务语义)。空态一行「没有匹配项」(G-06)由 ComboboxEmpty
// 承担;jsdom 弹层限制见 OpsPage.test.tsx 对应注记。
export interface OpsComboItem {
  id: string;
  label: string;
}

export function OpsProviderCombobox({
  items,
  value,
  onChange,
  label,
  placeholder,
  disabled,
}: {
  items: OpsComboItem[];
  value: string;
  onChange: (id: string) => void;
  label: string;
  placeholder: string;
  /** 保存期间禁用(#815 PR② 模型页行内两下拉;缺省不禁用)。 */
  disabled?: boolean;
}) {
  // 目录随 GET 刷新,collection 按 items 记忆化(createItems 契约:动态数据
  // 包 useMemo,静态才可模块级——Base UI createItems d.ts 注)
  const { t } = useI18n();
  const collection = useMemo(
    () => Combobox.createItems(items, { getValue: (i: OpsComboItem) => i.id, getLabel: (i: OpsComboItem) => i.label }),
    [items],
  );
  return (
    <Combobox.Root
      items={collection}
      value={value}
      onValueChange={(v) => {
        if (typeof v === "string" && v) onChange(v);
      }}
    >
      {/* a11y:aria-label = 现有词条(providerHealth 等),测试/读屏同锚 */}
      <ComboboxInput
        aria-label={label}
        placeholder={placeholder}
        className="w-full"
        showTrigger
        triggerLabel={t("a11y.combobox.openList")}
        disabled={disabled}
      />
      <ComboboxContent>
        <ComboboxList>
          <ComboboxCollection>
            {(item: OpsComboItem) => (
              <ComboboxItem key={item.id} value={item.id}>
                {item.label}
              </ComboboxItem>
            )}
          </ComboboxCollection>
        </ComboboxList>
        <ComboboxEmpty className="py-1 text-xs">{t("settings.comboNoMatch")}</ComboboxEmpty>
      </ComboboxContent>
    </Combobox.Root>
  );
}
