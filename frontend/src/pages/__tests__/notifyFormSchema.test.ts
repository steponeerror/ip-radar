import { describe, it, expect } from "vitest";
import {
  buildChannelValue, validateForm, MAX_URL_LEN,
  type WebhookValues, type EmailValues,
} from "../notifyFormSchema";

// 拼法表单测(#768 设计稿 §2.4 逐行 + §8.2 N5–N8;组件测试只打接线)。
// 端口语义按所有者 2026-12-02 裁决:默认端口一律省略(§2.4 为准;
// 留空 + SSL 不写 :465,显式 587 + STARTTLS 也省略),N8 断言按此调整。

const LARK_OK = "https://open.feishu.cn/open-apis/bot/v2/hook/abc123";

describe("notifyFormSchema — 飞书群机器人(N5)", () => {
  it("国内版 webhook URL → feishu://<token>", () => {
    expect(buildChannelValue("lark", { url: LARK_OK }).value).toBe("feishu://abc123");
  });

  it("国际版 larksuite → lark://<token>", () => {
    expect(buildChannelValue("lark", {
      url: "https://open.larksuite.com/open-apis/bot/v2/hook/lk99",
    }).value).toBe("lark://lk99");
  });

  it("直接贴 feishu:// / lark:// 原样(裁决 A)", () => {
    expect(buildChannelValue("lark", { url: "lark://raw-tok" }).value).toBe("lark://raw-tok");
    expect(buildChannelValue("lark", { url: "feishu://raw-tok" }).value).toBe("feishu://raw-tok");
  });

  it("裸 token(≥16 位 [A-Za-z0-9-])→ 归一 feishu://<token>(#812,默认飞书国内版)", () => {
    expect(buildChannelValue("lark", { url: "tok-Abc123456789xyz" }).value)
      .toBe("feishu://tok-Abc123456789xyz");
    expect(buildChannelValue("lark", { url: "  a1B2c3D4e5F6g7H8  " }).value)
      .toBe("feishu://a1B2c3D4e5F6g7H8");
  });

  it("裸 token 太短(8 位)→ larkUrlInvalid,value null(#812)", () => {
    const r = buildChannelValue("lark", { url: "shorttok" });
    expect(r.value).toBeNull();
    expect(r.errors.url).toBe("ops.notify.larkUrlInvalid");
  });

  it("裸 token 恰 15 位 → 不收(larkUrlInvalid;边界 = ≥16,#813 评审 S-1)", () => {
    expect(buildChannelValue("lark", { url: "a1B2c3D4e5F6g7H" }).errors.url)
      .toBe("ops.notify.larkUrlInvalid");
  });

  it("裸 token 含下划线 → 不收(larkUrlInvalid;key 实际形状无下划线,#812)", () => {
    expect(buildChannelValue("lark", { url: "tok_with_underscore123" }).errors.url)
      .toBe("ops.notify.larkUrlInvalid");
  });

  it("不合形 → 字段错 larkUrlInvalid,value null(不 PUT 由组件保证)", () => {
    const r = buildChannelValue("lark", { url: "https://evil.example.com/hook/abc" });
    expect(r.value).toBeNull();
    expect(r.errors.url).toBe("ops.notify.larkUrlInvalid");
  });

  it("空值 → required", () => {
    expect(validateForm("lark", { url: "  " })).toEqual({ url: "ops.notify.required" });
  });
});

describe("notifyFormSchema — 通用 Webhook(N7)", () => {
  const base: WebhookValues = {
    url: "", encoding: "json", authUser: "", authPassword: "",
  };

  it("https + query → jsons:// 且 query 键加 - 前缀", () => {
    expect(buildChannelValue("webhook", {
      ...base, url: "https://h.example.com:8443/x?token=a&b=c",
    }).value).toBe("jsons://h.example.com:8443/x?-token=a&-b=c");
  });

  it("http → json://", () => {
    expect(buildChannelValue("webhook", {
      ...base, url: "http://h.example.com:8080/hook",
    }).value).toBe("json://h.example.com:8080/hook");
  });

  it("默认端口省略(https :443 / http :80)", () => {
    expect(buildChannelValue("webhook", {
      ...base, url: "https://h.example.com:443/x",
    }).value).toBe("jsons://h.example.com/x");
    expect(buildChannelValue("webhook", {
      ...base, url: "http://h.example.com:80/x",
    }).value).toBe("json://h.example.com/x");
  });

  it("表单编码 → forms:// / form://(分叉 G)", () => {
    expect(buildChannelValue("webhook", {
      ...base, url: "https://h.example.com/hook", encoding: "form",
    }).value).toBe("forms://h.example.com/hook");
    expect(buildChannelValue("webhook", {
      ...base, url: "http://h.example.com/hook", encoding: "form",
    }).value).toBe("form://h.example.com/hook");
  });

  it("值里字面 + 不改写成 %20(S-7:query 原串带过去,不经 searchParams)", () => {
    expect(buildChannelValue("webhook", {
      ...base, url: "https://h.example.com/x?sig=a+b&n=50%25",
    }).value).toBe("jsons://h.example.com/x?-sig=a+b&-n=50%25");
  });

  it("Basic Auth:用户名密码各 encodeURIComponent 进 userinfo", () => {
    expect(buildChannelValue("webhook", {
      ...base, url: "https://h.example.com/x", authUser: "u:1", authPassword: "p@ss",
    }).value).toBe("jsons://u%3A1:p%40ss@h.example.com/x");
  });

  it("Basic Auth 只填一个 → authBoth;url 不可解析 / 非 http(s) → webhookUrlInvalid", () => {
    expect(validateForm("webhook", { ...base, url: "https://h.example.com", authUser: "u" }))
      .toEqual({ authUser: "ops.notify.authBoth" });
    expect(validateForm("webhook", { ...base, url: "ftp://h.example.com" }).url)
      .toBe("ops.notify.webhookUrlInvalid");
    expect(validateForm("webhook", { ...base, url: "not a url" }).url)
      .toBe("ops.notify.webhookUrlInvalid");
  });
});

describe("notifyFormSchema — 邮件(N8,§2.4 裁决口径:默认端口省略)", () => {
  const base: EmailValues = {
    host: "smtp.x.com", port: "", mode: "starttls",
    user: "u@x.com", password: "p@ss", to: "t@x.com", from: "",
  };

  it("全字段:starttls(默认)端口省略、mode 不出现、from 带 query", () => {
    expect(buildChannelValue("email", { ...base, from: "f@x.com" }).value)
      .toBe("mailto://u%40x.com:p%40ss@smtp.x.com/t%40x.com?from=f%40x.com");
  });

  it("端口留空 + SSL → 不写 :465(裁决:默认端口一律省略),mode=ssl 在", () => {
    expect(buildChannelValue("email", { ...base, mode: "ssl" }).value)
      .toBe("mailto://u%40x.com:p%40ss@smtp.x.com/t%40x.com?mode=ssl");
  });

  it("显式 587 + STARTTLS 也省略;非默认端口照写", () => {
    expect(buildChannelValue("email", { ...base, port: "587" }).value)
      .toBe("mailto://u%40x.com:p%40ss@smtp.x.com/t%40x.com");
    expect(buildChannelValue("email", { ...base, port: "2525" }).value)
      .toBe("mailto://u%40x.com:p%40ss@smtp.x.com:2525/t%40x.com");
  });

  it("多收件人 → /a/b 逐段编码;mode=insecure → ?mode=insecure", () => {
    expect(buildChannelValue("email", {
      ...base, to: "a@x.com, b@y.com", mode: "insecure",
    }).value).toBe(
      "mailto://u%40x.com:p%40ss@smtp.x.com/a%40x.com/b%40y.com?mode=insecure");
  });

  it("校验:必填 / 邮箱形状 / 端口范围 / 主机形状(S-6)", () => {
    expect(validateForm("email", { ...base, host: "" }).host).toBe("ops.notify.required");
    expect(validateForm("email", { ...base, host: "smtp.example.com/x" }).host)
      .toBe("ops.notify.hostShape");
    expect(validateForm("email", { ...base, host: "[2001:db8::1]" }).host)
      .toBeUndefined();
    expect(validateForm("email", { ...base, user: "no-at-sign" }).user)
      .toBe("ops.notify.emailShape");
    expect(validateForm("email", { ...base, to: "a@x.com,bad" }).to)
      .toBe("ops.notify.emailShape");
    expect(validateForm("email", { ...base, port: "70000" }).port)
      .toBe("ops.notify.portRange");
    expect(validateForm("email", { ...base, from: "also-bad" }).from)
      .toBe("ops.notify.emailShape");
    expect(validateForm("email", base)).toEqual({});
  });
});

describe("notifyFormSchema — 超长拦截(§2.4:拼完 ≤512,前端先拦)", () => {
  it("拼出值 > 512 → 表单级 tooLong 错,value null", () => {
    const r = buildChannelValue("webhook", {
      url: `https://h.example.com/${"x".repeat(MAX_URL_LEN)}`, encoding: "json",
      authUser: "", authPassword: "",
    });
    expect(r.value).toBeNull();
    expect(r.errors.form).toBe("ops.notify.tooLong");
  });
});
