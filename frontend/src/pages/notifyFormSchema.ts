// 三类通知渠道表单的字段、校验与地址拼法(#768 设计稿 §2.3/§2.4)。
// 纯函数、零 React 依赖——单测直打(pages/__tests__/notifyFormSchema.test.ts),
// 组件(OpsChannelForm)只做接线。
//
// 拼法依据(设计稿 §2.4 表,逐行有 apprise 源码行号出处;2026-12-02 已在本地
// 镜像 ipradar:latest / apprise 2.3.0 实测 add()=True,见实现报告):
// - 飞书群机器人:https://open.feishu.cn/… → feishu://<token>;larksuite →
//   lark://<token>(apprise 2.3.0 不认整条 feishu.cn URL,add()=False;
//   用户直贴 feishu:// / lark:// 原样 —— 所有者裁决 A)。#812 起另收裸
//   token(≥16 位 [A-Za-z0-9-])→ 归一 feishu://<token>。
// - 通用 webhook:json[s]:// / form[s]://{enc(u)}:{enc(p)}@host[:port]{path}
//   ?-{k}={v};query 键加 `-` 前缀才被 apprise 当 GET 参数保留
//   (custom_json.py:450-456 只消费 qsd-;裸 ?k=v 会被丢);默认端口省略。
// - 邮件:mailto://{enc(u)}:{enc(w)}@host[:port]/{enc(t1)}/{enc(t2)}
//   [?from=…][&mode=…];端口 = 该加密方式默认端口时省略,mode=starttls
//   省略(email/base.py:186-192 默认 STARTTLS)。
// 拼出的值只用于提交,不回显;长度上限与后端同源(512,_alert_channels.MAX_URL_LEN),
// 超长前端先拦。

export type ChannelType = "lark" | "webhook" | "email";
export type EmailMode = "starttls" | "ssl" | "insecure";

export interface LarkValues {
  url: string;
}

export interface WebhookValues {
  url: string;
  encoding: "json" | "form";
  authUser: string;
  authPassword: string;
}

export interface EmailValues {
  host: string;
  port: string; // 留空 = 按加密方式取默认
  mode: EmailMode;
  user: string;
  password: string;
  to: string; // 逗号分隔多个
  from: string; // 留空 = 账号
}

export type FormValues = LarkValues | WebhookValues | EmailValues;

// 字段校验错:字段名 → i18n 键;组件在字段下红字渲染 t(key)。
// "form" 是表单级错(超长拦截),不打在单个字段上。
export type FieldErrors = Record<string, string>;

export const MAX_URL_LEN = 512;

// 邮箱形状(校验用宽口径:非空白@非空白.非空白,不做 RFC 级)
const EMAIL_SHAPE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// 主机形状(设计 §2.3「像主机名 / IP」;S-6,PR #773 评审):普通主机名 /
// IP = 字母数字点连字符,或方括号 IPv6 字面量;含 / @ ? 空格的主机会拼出坏地址
const HOST_SHAPE_RE = /^(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])$/;

// 飞书 webhook 两种官方域 + token 形(设计稿 §2.3 ①;token = [A-Za-z0-9_-]+;
// S-8,#773 评审:尾部 / 可选——飞书后台复制偶带)
const LARK_WEBHOOK_RE =
  /^https:\/\/(open\.feishu\.cn|open\.larksuite\.com)\/open-apis\/bot\/v2\/hook\/([A-Za-z0-9_-]+)\/?$/;

// 裸 token(#812):不带 scheme、不带斜杠,只有 [A-Za-z0-9-] 且 ≥16 位——
// 飞书自定义机器人 key 的实际形状。正则出处(#813 评审 S-1):apprise
// feishu.py:85 的 token 正则是 ^[A-Z0-9_-]+$(i),更宽;这里收窄(无 _、
// ≥16)是防误收,不是飞书约束;官方示例 token 段为 UUID。归一成
// feishu://(默认飞书国内版——所有者的站是飞书;国际版走 lark:// 或整条
// larksuite 地址)。归一只发生在 buildLark,校验与拼装同源。
const LARK_BARE_TOKEN_RE = /^[A-Za-z0-9-]{16,}$/;

// 邮件加密方式 → apprise 默认端口(email/smtp.py:60-64)
const MODE_DEFAULT_PORT: Record<EmailMode, number> = {
  starttls: 587,
  ssl: 465,
  insecure: 25,
};

// kind(后端 _kind_of 真源)→ 表单类型;「更换」打开同类型表单用。
// lark_app / 未知 kind 不该出现(调用方保证),保守回 null。
export function typeOfKind(kind: string): ChannelType | null {
  if (kind === "lark") return "lark";
  if (kind === "email") return "email";
  if (kind === "generic") return "webhook";
  return null;
}

export function validateForm(
  type: ChannelType,
  values: FormValues,
): FieldErrors {
  const errors: FieldErrors = {};
  if (type === "lark") {
    const v = values as LarkValues;
    const url = v.url.trim();
    if (!url) errors.url = "ops.notify.required";
    else if (
      !LARK_WEBHOOK_RE.test(url) &&
      !url.startsWith("feishu://") &&
      !url.startsWith("lark://") &&
      !LARK_BARE_TOKEN_RE.test(url)
    ) {
      errors.url = "ops.notify.larkUrlInvalid";
    }
    return errors;
  }
  if (type === "webhook") {
    const v = values as WebhookValues;
    const url = v.url.trim();
    if (!url) {
      errors.url = "ops.notify.required";
    } else {
      let parsed: URL | null = null;
      try {
        parsed = new URL(url);
      } catch {
        // 保持 null:非合法 URL → webhookUrlInvalid
      }
      if (!parsed || (parsed.protocol !== "http:" && parsed.protocol !== "https:") || !parsed.host) {
        errors.url = "ops.notify.webhookUrlInvalid";
      }
    }
    const hasUser = v.authUser.trim() !== "";
    const hasPass = v.authPassword !== "";
    if (hasUser !== hasPass) errors.authUser = "ops.notify.authBoth";
    return errors;
  }
  // email
  const v = values as EmailValues;
  if (!v.host.trim()) errors.host = "ops.notify.required";
  else if (!HOST_SHAPE_RE.test(v.host.trim())) errors.host = "ops.notify.hostShape";
  if (v.port.trim() !== "") {
    const p = Number(v.port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      errors.port = "ops.notify.portRange";
    }
  }
  if (!v.user.trim()) errors.user = "ops.notify.required";
  else if (!EMAIL_SHAPE.test(v.user.trim())) errors.user = "ops.notify.emailShape";
  if (!v.password) errors.password = "ops.notify.required";
  const tos = v.to.split(",").map((s) => s.trim()).filter(Boolean);
  if (tos.length === 0) errors.to = "ops.notify.required";
  else if (tos.some((t) => !EMAIL_SHAPE.test(t))) errors.to = "ops.notify.emailShape";
  if (v.from.trim() !== "" && !EMAIL_SHAPE.test(v.from.trim())) {
    errors.from = "ops.notify.emailShape";
  }
  return errors;
}

// 校验通过 → 拼出提交值;有错/超长 → value null(超长挂 "form" 字段)。
export function buildChannelValue(
  type: ChannelType,
  values: FormValues,
): { value: string | null; errors: FieldErrors } {
  const errors = validateForm(type, values);
  if (Object.keys(errors).length > 0) return { value: null, errors };
  const value =
    type === "lark"
      ? buildLark(values as LarkValues)
      : type === "webhook"
        ? buildWebhook(values as WebhookValues)
        : buildEmail(values as EmailValues);
  if (value.length > MAX_URL_LEN) {
    return { value: null, errors: { form: "ops.notify.tooLong" } };
  }
  return { value, errors: {} };
}

function buildLark(v: LarkValues): string {
  const url = v.url.trim();
  if (url.startsWith("feishu://") || url.startsWith("lark://")) return url;
  // 裸 token(#812):validateForm 已保证形状;默认按飞书国内版归一
  if (LARK_BARE_TOKEN_RE.test(url)) return `feishu://${url}`;
  // validateForm 已保证匹配;非捕获组的第 2 段 = token
  const m = LARK_WEBHOOK_RE.exec(url)!;
  const scheme = m[1] === "open.feishu.cn" ? "feishu" : "lark";
  return `${scheme}://${m[2]}`;
}

function buildWebhook(v: WebhookValues): string {
  const parsed = new URL(v.url.trim());
  const secure = parsed.protocol === "https:";
  const base = v.encoding === "json" ? (secure ? "jsons" : "json")
    : (secure ? "forms" : "form");
  const hasAuth = v.authUser.trim() !== "" && v.authPassword !== "";
  const userinfo = hasAuth
    ? `${encodeURIComponent(v.authUser.trim())}:${encodeURIComponent(v.authPassword)}@`
    : "";
  const defaultPort = secure ? 443 : 80;
  const port = parsed.port !== "" && Number(parsed.port) !== defaultPort
    ? `:${parsed.port}`
    : "";
  // 用户地址 query 原串按键加 `-` 前缀(apprise 只消费带前缀键,§2.4);
  // 不经 searchParams 解码再编码(S-7,PR #773 评审:那会把值里字面 +
  // 改写成 %20),键值保持原样逐段处理,重复键各自保留。
  const rawQuery = parsed.search.startsWith("?") ? parsed.search.slice(1) : "";
  const qs = rawQuery
    .split("&")
    .filter((pair) => pair !== "")
    .map((pair) => {
      const eq = pair.indexOf("=");
      return eq === -1 ? `-${pair}=` : `-${pair.slice(0, eq)}=${pair.slice(eq + 1)}`;
    })
    .join("&");
  // hostname = host 去端口(端口已按默认省略规则单独拼)
  return `${base}://${userinfo}${parsed.hostname}${port}${parsed.pathname}${qs ? `?${qs}` : ""}`;
}

function buildEmail(v: EmailValues): string {
  const enc = encodeURIComponent;
  const defaultPort = MODE_DEFAULT_PORT[v.mode];
  const portNum = v.port.trim() === "" ? defaultPort : Number(v.port);
  const port = portNum !== defaultPort ? `:${portNum}` : "";
  const targets = v.to.split(",").map((s) => s.trim()).filter(Boolean).map(enc).join("/");
  const qsParts: string[] = [];
  if (v.from.trim() !== "") qsParts.push(`from=${enc(v.from.trim())}`);
  if (v.mode !== "starttls") qsParts.push(`mode=${v.mode}`);
  const qs = qsParts.length > 0 ? `?${qsParts.join("&")}` : "";
  return `mailto://${enc(v.user.trim())}:${enc(v.password)}@${v.host.trim()}${port}/${targets}${qs}`;
}
