import { describe, it, expect } from "vitest";
import { truncateMiddle } from "../lib/truncateMiddle";

describe("truncateMiddle (#678 F1a 评审 P2:首列中间省略)", () => {
  it("短串原样返回(不追加省略号)", () => {
    expect(truncateMiddle("evil.com", 32)).toBe("evil.com");
    expect(truncateMiddle("d41d8cd98f00b204e9800998ecf8427e", 32)).toBe(
      "d41d8cd98f00b204e9800998ecf8427e",
    );
  });

  it("长串保留头尾、中段出省略号,总长不超 max", () => {
    const sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const out = truncateMiddle(sha256, 32);
    expect(out.length).toBe(32);
    expect(out).toContain("…");
    expect(out.startsWith(sha256.slice(0, 16))).toBe(true);
    expect(out.endsWith(sha256.slice(-15))).toBe(true);   // 哈希区分部分常在末尾
  });

  it("max=1 只剩省略号;max<1 返回空串(防御)", () => {
    expect(truncateMiddle("abcdef", 1)).toBe("…");
    expect(truncateMiddle("abcdef", 0)).toBe("");
  });
});
