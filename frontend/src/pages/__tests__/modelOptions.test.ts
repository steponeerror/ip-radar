import { describe, it, expect } from "vitest";
import { modelItems, providerItems, splitQualified } from "../modelOptions";
import type { OpsAgentConfig } from "../../api";

// 模型页下拉选项纯函数(#815 PR②,设计稿 §D):自 OpsPage ConfigSection
// 搬出后单独可测。t 用恒等探针(键 + vars 拼串)断言翻译意图,不依赖真 i18n。
const tProbe = ((key: string, vars?: Record<string, string | number>) =>
  vars ? `${key}?${Object.entries(vars).map(([k, v]) => `${k}=${v}`).join("&")}` : key) as never;

const CFG = {
  model_health: "zai-coding-cn/glm-5.3-flash",
  model_discover: "zai-coding-cn/glm-5.3",
  api_keys: { "zai-coding-cn": { configured: true, tail4: "9988" } },
  tool_keys: {},
  catalog: {
    "zai-coding-cn": [
      { id: "glm-5.3", name: "GLM-5.3", cost: null },
      { id: "glm-5.3-flash", name: "GLM-5.3-Flash", cost: null },
    ],
    "fake-prov": [{ id: "fake-7b", name: "Fake 7B", cost: null }],
  },
  catalog_source: "dynamic" as const,
} as OpsAgentConfig;

describe("splitQualified", () => {
  it("qualified 值拆 provider/model;无斜杠整串归 mid、pid 空", () => {
    expect(splitQualified("zai-coding-cn/glm-5.3")).toEqual({ pid: "zai-coding-cn", mid: "glm-5.3" });
    expect(splitQualified("bare-value")).toEqual({ pid: "", mid: "bare-value" });
  });
});

describe("providerItems", () => {
  it("目录键序;缺 key 家标注 needsKey(只标注不阻断,ADR 0005 裁③)", () => {
    const items = providerItems(CFG, "zai-coding-cn", tProbe);
    expect(items.map((i) => i.id)).toEqual(["zai-coding-cn", "fake-prov"]);
    expect(items[0].label).toBe("zai-coding-cn");
    expect(items[1].label).toBe("fake-prov settings.models.needsKey");
  });

  it("现值不在目录 → 补成第一项,label 恒用「当前值,不在目录里」", () => {
    const items = providerItems(CFG, "other-prov", tProbe);
    expect(items.map((i) => i.id)).toEqual(["other-prov", "zai-coding-cn", "fake-prov"]);
    expect(items[0].label).toBe("settings.models.currentNotInCatalog?id=other-prov");
  });
});

describe("modelItems", () => {
  it("该家目录序;现值 mid 不在目录 → 补成第一项", () => {
    expect(modelItems(CFG, "zai-coding-cn", "glm-5.3", tProbe).map((i) => i.id))
      .toEqual(["glm-5.3", "glm-5.3-flash"]);
    const patched = modelItems(CFG, "zai-coding-cn", "glm-gone", tProbe);
    expect(patched.map((i) => i.id)).toEqual(["glm-gone", "glm-5.3", "glm-5.3-flash"]);
    expect(patched[0].label).toBe("settings.models.currentNotInCatalog?id=glm-gone");
  });
});
