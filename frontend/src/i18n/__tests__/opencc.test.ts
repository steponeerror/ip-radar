import { describe, it, expect } from "vitest";
import { ensureOpenCC, toTraditional } from "../opencc";

describe("opencc s2t", () => {
  it("converts simplified to traditional after ensureOpenCC resolves", async () => {
    await ensureOpenCC();
    expect(toTraditional("国家")).toBe("國家");
    expect(toTraditional("威胁")).toBe("威脅");
    expect(toTraditional("恶意软件")).toBe("惡意軟件");
  });
  it("memoizes: repeated calls return the same converted string", async () => {
    await ensureOpenCC();
    expect(toTraditional("代理")).toBe(toTraditional("代理"));
  });
  it("matches the pre-cn2t full-package cn→tw output sample-for-sample (#1629)", async () => {
    // Expected values captured from Converter({ from: "cn", to: "tw" }) of the
    // full opencc-js package before the switch to the cn2t subset entry.
    await ensureOpenCC();
    const samples: Array<[string, string]> = [
      ["威胁情报", "威脅情報"],
      ["网络爬虫", "網絡爬蟲"],
      ["恶意域名", "惡意域名"],
      ["僵尸网络", "殭屍網絡"],
      ["数据泄露", "數據洩露"],
      ["钓鱼网站", "釣魚網站"],
      ["端口扫描", "端口掃描"],
      ["内存泄漏", "內存洩漏"],
      ["网络安全", "網絡安全"],
      ["简体中文转换测试，包括标点、数字123与ASCII", "簡體中文轉換測試，包括標點、數字123與ASCII"],
    ];
    for (const [input, expected] of samples) {
      expect(toTraditional(input)).toBe(expected);
    }
  });
});
