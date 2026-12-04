import { describe, it, expect } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { AlgorithmIcon } from "../AlgorithmIcon";

// #854 评审修批 P2-3(c):AlgorithmIcon 出口此前只有消费方侧断言(ResultTable 展开行),
// 组件自身的回退分支、legacy 键与 zh 算法名无用例,删代码不红。
describe("AlgorithmIcon (#854; 修批 P2-3c 补口)", () => {
  it("已知算法:role=img + en 算法名(logodds → Posterior)", () => {
    renderWithI18n(<AlgorithmIcon algo="logodds" />);
    expect(screen.getByRole("img", { name: "Posterior" })).toBeInTheDocument();
  });

  it("zh 算法名(logodds → 后验)", () => {
    renderWithI18n(<AlgorithmIcon algo="logodds" />, { locale: "zh-CN" });
    expect(screen.getByRole("img", { name: "后验" })).toBeInTheDocument();
  });

  it("legacy cascade/pcr6 统一「旧算法」标记(修批 P2-3b:旧键集两个旧值一图一原串,不一致)", () => {
    renderWithI18n(
      <>
        <AlgorithmIcon algo="cascade" />
        <AlgorithmIcon algo="pcr6" />
      </>,
    );
    expect(screen.getAllByRole("img", { name: "Legacy algorithm" })).toHaveLength(2);
  });

  it("zh legacy 名(旧算法)", () => {
    renderWithI18n(<AlgorithmIcon algo="pcr6" />, { locale: "zh-CN" });
    expect(screen.getByRole("img", { name: "旧算法" })).toBeInTheDocument();
  });

  it("未知算法回退原串文本(回退分支;变异:删回退分支本条红)", () => {
    renderWithI18n(<AlgorithmIcon algo="totally_new_algo" />);
    expect(screen.getByText("totally_new_algo")).toBeInTheDocument();
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
  });
});
