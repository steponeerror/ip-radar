import { useCallback, useEffect, useState } from "react";
import type { ReactNode } from "react";
import {
  clearAdminToken,
  enqueueBatch,
  enqueueSingle,
  fetchEvalModel,
  getAdminTokens,
  getSources,
  isUnauthorized,
  putAdminToken,
  removeSource,
  rescanSources,
  setSourceEnabled,
} from "../api";
import type { ApiError, BatchState, EvalModelScore, RescanResult, RetentionLag, SourceInfo, SourceKeyType, SourceKeys, TaskState, TokenStatus } from "../api";
// #1372:类型页签(与 ops/settings 共用 SubNav)+ 查询类型站点级总开关(D4/D7)
import SubNav from "../admin/SubNav";
import type { SubNavItem } from "../admin/SubNav";
import type { TFn } from "../i18n";

import { Switch } from "../components/ui/switch";
import { useKeyTypes } from "../admin/useKeyTypes";
import { isIndeterminate, isTaskActive, isTaskTerminal, stagedFrac } from "../tasks/progress";
import { useI18n } from "../i18n";
import ResidueSection from "../components/ResidueSection";

// 源页重设计(2026-10-17 grill 裁决)三级扫读结构:组头(可收起 button)→
// 主行(单行 6 元素)→ 详情层(点行非控件区展开的 region)。页面第一用途 =
// 扫一眼发现异常源:正常源安静成行,诊断数据(r/θ/评估/年龄·周期/feeds/
// 最近错误)按需下沉详情层。任务/批量态由 AdminPage 在其 TaskProvider 内
// 取好下传;manage=false 公开变体已删(唯一调用方恒传全套 props)。
export interface SourcesPageProps {
  tasks: TaskState[];
  batch: BatchState | null;
  // #1372:类型页签(地址栏 sub;null/非法 = IP 页签)与切页回调(AdminPage 的 goSources)
  sub: string | null;
  onSubChange: (id: string) => void;
  // 会话中 401 → 踢回登录页
  onUnauthorized: () => void;
}

const CATEGORY_ORDER = ["geo_asn", "threat", "asset", "other"];

// 组展开态持久化键:localStorage 记 {cat: expanded},缺省(无键/坏 JSON)
// = 全收起 —— 扫读优先,异常从组头计数进,不靠铺开全表。
const GROUPS_LS_KEY = "ipradar.sources.groups";

// #1372:类型页签(D1 顺序 IP→域名→URL→文件哈希)。IP 页签 = sub 为空(地址
// 栏不写 sub,useAdminRoute 既有机制);其余三页签 sub=domain|url|hash。页签
// 成员按后端声明(D2):IP 页签 = health.ip_rows !== false 的源;类型页签 =
// key_types 声明含该类型的源(不论证据索引建没建——声明代表能力)。
const TYPE_TABS: readonly SourceKeyType[] = ["domain", "url", "hash"];
type TypeTab = SourceKeyType;
type SourcesTab = "ip" | TypeTab;
const TAB_KEYS: readonly SourcesTab[] = ["ip", "domain", "url", "hash"];
// 类型 → 类型名词条(B1 全流程同词:页签名/开关名/横幅/小字共用 sources.keys.type*)
const TYPE_LABEL_KEY: Record<TypeTab, string> = {
  domain: "sources.keys.typeDomain",
  url: "sources.keys.typeUrl",
  hash: "sources.keys.typeHash",
};

function inTab(s: SourceInfo, tab: SourcesTab): boolean {
  if (tab === "ip") return s.health.ip_rows !== false;
  return (s.key_types ?? []).includes(tab);
}

// 组展开态按页签分记的持久化键(brief 2.1):IP 页签沿用既有键(「group
// collapse」三条用例钉住它),类型页签追加 .<sub> 后缀——各页签展开态各记
// 各的,既有展开态天然保留。
function groupsLsKey(tab: SourcesTab): string {
  return tab === "ip" ? GROUPS_LS_KEY : `${GROUPS_LS_KEY}.${tab}`;
}

// 详情层「从不」阈值:≥1000d 的内容年龄/刷新周期数字无信息量(如
// infra_services 周期 36500h),裁决以「从不」替显。
const NEVER_H = 24_000;

// 主行单行 grid 五轨(状态点/源名/字段/覆盖/更新)在行按钮内;源名
// minmax(0,1fr) 弹性吸收剩余宽(旧 8rem 固定轨曾截断源名)。操作区
// (Toggle+更新)是行按钮的兄弟节点 —— 控件点击永不触发行展开。
const ROW_TEMPLATE = "grid-cols-[1rem_minmax(0,1fr)_6rem_6rem_6rem]";

// #1797 T4b:页头主按钮样式,重新扫描 / 全部刷新共用(回修 P2-6:原两处整串复制)
const HEADER_BTN = "rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 transition-colors hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-50";

function formatCount(n: number): string {
  if (n <= 0) return "-";
  if (n >= 1_000_000_000) return (n / 1_000_000_000).toFixed(1).replace(/\.0$/, "") + "B";
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1).replace(/\.0$/, "") + "M";
  if (n >= 1_000) return Math.round(n / 1_000) + "K";
  return String(n);
}

function timeAgo(iso: string | null): { key: string; vars?: Record<string, string | number> } {
  if (!iso) return { key: "sources.timeAgo.noData" };
  const ms = Date.now() - Date.parse(iso);
  if (Number.isNaN(ms)) return { key: "sources.timeAgo.unknown" };
  const min = Math.floor(ms / 60000);
  if (min < 1) return { key: "sources.timeAgo.justNow" };
  if (min < 60) return { key: "sources.timeAgo.minutes", vars: { n: min } };
  const hr = Math.floor(min / 60);
  if (hr < 24) return { key: "sources.timeAgo.hours", vars: { n: hr } };
  return { key: "sources.timeAgo.days", vars: { n: Math.floor(hr / 24) } };
}

// 与后端推送 _fmt_hours 同规(约束 6):<48h → ceil 整数 + "h";≥48h →
// 一位小数 + "d"。终审 P2-1:时钟回拨/未来 mtime 可致负时长,展示层
// clamp 0;null(无文件/旧 payload 无键)→ "—"。≥1000d「从不」由调用侧
// 裁决(需 i18n,fmtHours 保持纯函数)。
function fmtHours(h: number | null): string {
  if (h == null) return "—";
  const v = Math.max(0, h);
  return v < 48 ? `${Math.ceil(v)}h` : `${(v / 24).toFixed(1)}d`;
}

// 行内按钮相位文案:downloading/loading 带百分比。百分比唯一算法 =
// progress.ts stagedFrac(#486 收编:此前裸 Math.floor(received/total*100),
// 与批量条各说各话 —— 下载一半时行上 50%、批量条 25%);取整同批量面板
// 逐行/批量条 Math.round(#486 评审 S2)。总数未知(isIndeterminate)只出
// 文字:段内锚点(下载 0.25/载入 0.5)是分段模型的占位数,不是量出来的
// 进度,不当百分比报给用户 —— 与批量面板逐行的 --% 同口径(评审 S1 裁)。
// queued/throttled 共用"排队中"。translate() 对未替换占位符原样保留,此处
// 未知总数传空 pct,渲染成纯文案(词表形如 "Downloading…{pct}")。
function phaseLabel(tk: TaskState): { key: string; vars?: Record<string, string | number> } {
  if (tk.state !== "downloading" && tk.state !== "loading") return { key: "sources.queued" };
  const suffix = isIndeterminate(tk) ? "" : ` ${Math.round(stagedFrac(tk) * 100)}%`;
  return {
    key: tk.state === "downloading" ? "sources.downloading" : "sources.loading",
    vars: { pct: suffix },
  };
}

// 四态主行呈现:id 供 data-status 测试定位与 dot title 键拼接;dot = 行首
// 状态点(fresh 近隐形 bg-zinc-800,error 红,stale/notLoaded 琥珀,off 灰蓝);
// tint = 异常行轻微底色(随异常类着色);rank = 组内排序(异常置顶,内部序
// error>stale/notLoaded>off,健康按 name 字母序 —— rank 3 = fresh)。
type RowStatus = { id: string; dot: string; tint: string; rank: number };

// #1999:留档点悬停文案;每个状态写字面键调 t()(拼键会红
// check_locale_keys 的死键门)。hours 与后端 _fmt_hours 同一位小数;
// archived / age_s 缺失时传 "–",不虚构数字。
function retentionTitle(t: TFn, l: RetentionLag): string {
  const hours = l.age_s == null ? "\u2013" : (l.age_s / 3600).toFixed(1);
  const archived = l.archived_epoch == null ? "\u2013" : String(l.archived_epoch);
  switch (l.state) {
    case "behind":
      return t("sources.retention.behind", { keys: String(l.keys_epoch), archived, hours });
    case "interrupted":
      return t("sources.retention.interrupted");
    case "long_running":
      return t("sources.retention.longRunning", { hours });
    case "anomaly":
      // #1999 R1 裁决通过(2026-12-26):留档纪元新于键库 → 第五种可见状态。
      // en = 设计 §4.2 逐字;zh 在设计句上补「纪元」量词、去括号(与 behind 句同构)。
      // 带两个纪元数、不写成因(成因无证据:归档取的就是归档当时键库的已提交
      // 纪元,留档领先只能是键库指针回退)。
      return t("sources.retention.anomaly", { keys: String(l.keys_epoch), archived });
    default:      // "ok" 不出点
      return "";
  }
}

function statusOf(s: SourceInfo): RowStatus {
  if (s.health.error) return { id: "error", dot: "bg-red-400", tint: "bg-red-400/5", rank: 0 };
  if (!s.enabled) return { id: "off", dot: "bg-sky-700", tint: "bg-sky-700/5", rank: 2 };
  if (!s.health.loaded) return { id: "notLoaded", dot: "bg-amber-400", tint: "bg-amber-400/5", rank: 1 };
  if (s.health.is_stale) return { id: "stale", dot: "bg-amber-400", tint: "bg-amber-400/5", rank: 1 };
  return { id: "fresh", dot: "bg-zinc-800", tint: "", rank: 3 };
}

// eval verdict 徽章色:W4 "NO-DATA" 精确串(backend verdict.py 钉死,reason
// empty/collapsed)→ 灰底红字 —— 死源告警,与 NEGATIVE 的全红区分。
function evalBadgeClass(verdict: string): string {
  if (verdict === "NO-DATA") return "text-red-400 border-zinc-700 bg-zinc-800/50";
  if (verdict.startsWith("POSITIVE-VERIFIED")) return "text-emerald-400 border-emerald-400/30 bg-emerald-400/10";
  if (verdict.startsWith("POSITIVE")) return "text-sky-400 border-sky-400/30 bg-sky-400/10";
  if (verdict.startsWith("NEGATIVE")) return "text-red-400 border-red-400/30 bg-red-400/10";
  return "text-muted-foreground border-zinc-700 bg-zinc-800/50";
}

// 评估禁用源(spec 2026-11-02 §3:查询池照常成员,评估面恒禁用 → 永无
// θ/评估 verdict;当前 = honyport,backend HonyportSource.eval_excluded)。
// /api/sources 树上契约不携该标志(#272),前端按源名点名,仅展示面。
// θ 无数据时以「评估禁用」徽标替 —(文案四字钉死,不造新词)。
const EVAL_EXCLUDED_SOURCES = new Set(["honyport"]);

// 徽标样式复用:评估 verdict 徽标中性档同款(zinc 灰 —— 禁用 ≠ NO-DATA
// 死源红,不得用告警色)。
const EVAL_EXCLUDED_BADGE =
  "rounded-md border border-zinc-700 bg-zinc-800/50 px-2 py-0.5 text-muted-foreground";

// 署名行许可串的文案映射(#1808):键 = 后端 data_license 字段的许可 ID
// (单一出处 = 源类 data_license ClassVar),值 = locale 键。四个键 =
// 旧 CSV_ATTRIBUTION 的缺省 CC BY 与三个专用键(#1457/#1458/#1459)按
// 许可 ID 重排,不是按源名——新增受限源只要后端 data_license 落在表里
// 就自动拿到对应文案,不在表里的许可(如 CC-BY-SA、EULA)不出许可串,
// 只出名字+链接。用 Map 不用普通对象:#1808 回修评审 P2-4,普通对象查表
// 会命中原型链键(constructor 等;data_license 是闭集当前不可达,防呆)。
const ATTRIBUTION_LICENSE_KEYS: ReadonlyMap<string, string> = new Map([
  ["CC-BY-4.0", "sources.detail.attributionLicense"],
  ["CC-BY-NC-4.0", "sources.detail.attributionLicenseByNc"],
  ["LicenseRef-ThreatCluster-Community", "sources.detail.attributionLicenseThreatcluster"],
  ["LicenseRef-Sgitf-Attribution-Pending", "sources.detail.attributionLicenseOnyphe"],
]);

// #1808 回修(评审 1878 P1 主裁决):票面要解决的是「许可受限的源没有
// 署名行」,不是「所有源都加一行」——改后全源出行会在页面多出约 88 行
// 噪音(自建源、CC0/MIT 源、许可停用源都在内)。规则:只有许可要求
// 署名的源才出「数据来源」行;许可落在免署名名单的不出行。名单按后端
// 各源类 data_license 实测枚举(2026-12-23,backend/ipdb/_sources 全量:
// 声明 attribution 的 96 源里 CC0-1.0 六家、MIT 十一家、Unlicense 三家、
// PDDL-1.0 一家共 21 家免署名 → 出行 75 / 不出行 21);拿不准的许可
// (unknown ≠ 清白,全部 LicenseRef-*、GPL/MPL/BSD/Apache 族)一律
// 出行——宁可多出。新增免署名许可要先进 check_data_license.py 的闭集,
// 再进这份名单。
const ATTRIBUTION_EXEMPT_LICENSES: ReadonlySet<string> = new Set([
  "CC0-1.0",
  "MIT",
  "Unlicense",
  "PDDL-1.0",
]);
const attributionRequired = (s: SourceInfo): boolean =>
  s.data_license == null || !ATTRIBUTION_EXEMPT_LICENSES.has(s.data_license);

function loadExpandedGroups(key: string): Record<string, boolean> {
  try {
    const raw = localStorage.getItem(key);
    const v = raw ? JSON.parse(raw) : null;
    return v && typeof v === "object" ? (v as Record<string, boolean>) : {};
  } catch { /* localStorage 可能不可用 / 坏 JSON → 全收起 */ }
  return {};
}

function Toggle({ on, disabled, onChange, label }: {
  on: boolean; disabled: boolean; onChange: (v: boolean) => void; label: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!on)}
      // #887 A1:开关本体即点击目标,高度提到 24px 地板(规范 §五 A4 / D-16
      // 「行内紧凑按钮 ≥24px(h-6)」;原 h-5 w-9 实测 20px 高不达)。滑块
      // h-5 w-5、行程 translate-x-5 随 24×44 外框重算(44−20−2×2=20px)。
      className={`relative h-6 w-11 shrink-0 rounded-full transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
        on ? "bg-emerald-500" : "bg-zinc-700"
      } ${disabled ? "cursor-not-allowed opacity-50" : ""}`}
    >
      <span className={`absolute left-0.5 top-0.5 h-5 w-5 rounded-full bg-white transition-transform ${
        on ? "translate-x-5" : "translate-x-0"
      }`} />
    </button>
  );
}

// 详情层标签/值行:标签固定宽对齐扫读,值区右延
function DetailRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex gap-3">
      <span className="w-44 shrink-0 text-muted-foreground">{label}</span>
      <span className="min-w-0 text-zinc-300">{children}</span>
    </div>
  );
}

/** 证据索引详情值(#1002;三型条数并排小段借鉴 Uptime Kuma 监控列表
 * MonitorListItem/HeartbeatBar 的多段紧凑密度与文字语义表达:每段带
 * 明确文字与数字,不靠纯色表达)。四态:not_built(未建)/ unknown
 * 无 counts(老纪元有 epoch:纪元号 + 等它下一次刷新;epoch 也缺 =
 * 读盘探测出意外,只写「状态未知」,修批 P2-4:不冒充「等刷新」)/
 * 有 counts(ok / lagging / 原始文件缺失的 unknown 兜底,
 * 两行:状态徽章·纪元·写入时间·总行数 + 三型并排)。 */
function KeysDetailValue({ keys }: { keys: SourceKeys }) {
  const { t } = useI18n();
  if (keys.status === "not_built") {
    return (
      <span data-detail="keys" className="text-muted-foreground">
        {t("sources.keys.notBuilt")}
      </span>
    );
  }
  if (keys.counts == null) {
    // 未知就不猜——没有任何三型数字。老纪元有 epoch:纪元号 + 等它
    // 下一次刷新;epoch 也缺(读盘探测出意外)只写「状态未知」,
    // 不冒充「等刷新」(修批 P2-4)
    return (
      <span data-detail="keys" className="text-muted-foreground">
        {keys.epoch != null ? (
          <>
            <span>{t("sources.keys.epoch", { n: keys.epoch })} · </span>
            <span>{t("sources.keys.waitingRefresh")}</span>
          </>
        ) : (
          <span>{t("sources.keys.statusUnknown")}</span>
        )}
      </span>
    );
  }
  const ta = keys.built_at != null ? timeAgo(keys.built_at) : null;
  return (
    <span data-detail="keys" className="flex flex-col gap-1">
      <span className="flex flex-wrap items-center gap-2">
        {keys.status === "lagging" && (
          <span
            data-keys-badge="lagging"
            title={t("sources.keys.laggingTitle")}
            className="shrink-0 rounded-md border border-amber-400/40 bg-amber-400/10 px-1.5 py-0.5 text-xs text-amber-400"
          >
            {t("sources.keys.lagging")}
          </span>
        )}
        {keys.status === "unknown" && (
          <span className="text-muted-foreground">{t("sources.keys.statusUnknown")}</span>
        )}
        {keys.epoch != null && (
          <span className="text-muted-foreground">{t("sources.keys.epoch", { n: keys.epoch })}</span>
        )}
        {ta != null && (
          <span className="text-muted-foreground" title={keys.built_at ?? undefined}>
            {t(ta.key, ta.vars)}
          </span>
        )}
        {keys.total != null && (
          <span className="text-muted-foreground">
            {t("sources.keys.total", { n: keys.total.toLocaleString() })}
          </span>
        )}
      </span>
      <span className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono tabular-nums">
        <span>
          <span className="text-muted-foreground">{t("sources.keys.typeDomain")} </span>
          <span className="text-zinc-200">{keys.counts.domain.toLocaleString()}</span>
        </span>
        <span>
          <span className="text-muted-foreground">{t("sources.keys.typeUrl")} </span>
          <span className="text-zinc-200">{keys.counts.url.toLocaleString()}</span>
        </span>
        <span>
          <span className="text-muted-foreground">{t("sources.keys.typeHash")} </span>
          <span className="text-zinc-200">{keys.counts.hash.toLocaleString()}</span>
        </span>
      </span>
    </span>
  );
}

export default function SourcesPage({ tasks, batch, sub, onSubChange, onUnauthorized }: SourcesPageProps) {
  const { t } = useI18n();
  // #1372:当前类型页签(地址栏 sub;非法/缺省 → IP 页签)
  const activeTab: SourcesTab =
    sub != null && (TYPE_TABS as readonly string[]).includes(sub) ? (sub as TypeTab) : "ip";
  const typeLabel = (tab: TypeTab) => t(TYPE_LABEL_KEY[tab]);
  // #1372:查询类型站点级总开关状态(挂一次,四页签共享;关掉时页签标签带
  // 「已关闭」标记,D7)
  const keyTypes = useKeyTypes();
  const [sources, setSources] = useState<SourceInfo[]>([]);
  // P2-1(#1377 评审):首次 /api/sources 拉取成功前页签不出计数——初值 []
  // 会让三类型页签显「0」,失败时这个 0 会一直挂着冒充空页签(与页头同一
  // 口径:加载中/失败都不出数字,「不用 0 冒充」G-05)。
  const [sourcesLoaded, setSourcesLoaded] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  // A2 双轨:每源实测 θ(印证率,advisory)。拉不到/无报告 → 空表,详情层 —。
  const [thetaBySource, setThetaBySource] = useState<Map<string, EvalModelScore>>(new Map());
  // 三级结构状态:组展开态(持久化 localStorage,#1372 按页签分记)+ 行详情
  // 展开态(会话内,同组多行可同时展开,不持久化)
  const [expandedByTab, setExpandedByTab] = useState<Record<SourcesTab, Record<string, boolean>>>(
    () => {
      const out = {} as Record<SourcesTab, Record<string, boolean>>;
      for (const k of TAB_KEYS) out[k] = loadExpandedGroups(groupsLsKey(k));
      return out;
    },
  );
  const [openDetails, setOpenDetails] = useState<Set<string>>(() => new Set());
  // token 状态(T3):null = 未拉到(失败静默/未返回)→ 全视为已配置,入口全隐。
  // 裁决:不新增轮询,挂载一次性拉取;写/清除成功只翻本地态,不重拉。
  const [tokens, setTokens] = useState<TokenStatus[] | null>(null);
  // 行内简易对话框:记源名(非 env_var —— OTX 双源共享一 var,按 var 记会两行同开)
  const [tokenDialogFor, setTokenDialogFor] = useState<string | null>(null);
  const [tokenDraft, setTokenDraft] = useState("");
  const [tokenBusy, setTokenBusy] = useState(false);
  // #1797 T4b:重新扫描结果面板(留在页上直到下次扫描/移除替换)+ 进行中标记。
  // 两步确认只记一行名字,换行点击自动取消上一行——行内两步(第一下换标签、
  // 第二下确认)是本页自选的交互;OpsNotifySection 的删除确认其实是 Modal,
  // 「照它写法」的说法已在回修轮改实;行内 vs Modal 待所有者裁(评审 P2-3)。
  const [rescan, setRescan] = useState<RescanResult | null>(null);
  const [rescanning, setRescanning] = useState(false);
  const [removeConfirmFor, setRemoveConfirmFor] = useState<string | null>(null);
  // #1797 评审 P1-2:移除在途标记(DELETE 要拿重扫锁、全量重扫、可能换池,
  // 期间确认区保留、双钮禁用,页面级扫描/刷新与该行的更新/开关一并禁用,
  // 防止第二次移除;反向(重扫在途时移除)由 rescanning 守卫/禁用
  // (P2-b,review-1797-t4b-r2),两个请求在后端仍由 _RESCAN_LOCK 串行。
  const [removing, setRemoving] = useState<string | null>(null);
  // #1799 单元 2:移除成功后重拉残留清单并提示「数据还在盘上」;
  // lastRemoved 只记最近一次移除的源名(下一节顶的提示行)。
  const [residueRefreshKey, setResidueRefreshKey] = useState(0);
  const [lastRemoved, setLastRemoved] = useState<string | null>(null);


  // 401 = 会话失效 → 踢回登录页;其余错误走原错误文案路径。
  const failWith = (e: unknown, fallback: string) => {
    if (isUnauthorized(e)) { onUnauthorized(); return; }
    setError(e instanceof Error ? e.message : fallback);
  };

  const fmtTime = (s: SourceInfo) => {
    const ta = timeAgo(s.health.last_updated);
    return t(ta.key, ta.vars);
  };

  // #1372 D5/G-04/G-11:类型页签源名下小字行——列出该源另外几类有数据的
  // 行数(人话化 formatCount + title 精确值);一行都没有 → null(不渲染该行;
  // 只有 IP 数据的源在 IP 页签与现样一样)。
  const typeRowFor = (s: SourceInfo): { text: string; title: string } | null => {
    const counts = s.keys?.counts;
    if (counts == null) return null;
    const parts: Array<{ label: string; n: number }> = [];
    for (const ty of TYPE_TABS) {
      if (activeTab === ty) continue; // 主数字已显示该类型
      const n = counts[ty];
      if (n > 0) parts.push({ label: t(TYPE_LABEL_KEY[ty]), n });
    }
    if (parts.length === 0) return null;
    return {
      text: parts.map((p) => `${p.label} ${formatCount(p.n)}`).join(" · "),
      title: parts.map((p) => `${p.label} ${p.n.toLocaleString()}`).join(" · "),
    };
  };

  // #1372 D5:主行数字格——IP 页签沿用覆盖 IP 数(现样不变);类型页签 = 该
  // 类型行数(keys.counts);not_built/未建库显状态词,不用 0 冒充无数据(无
  // 证据≠清白,G-04);人话化 formatCount + title 精确值(G-04/G-10)。
  const mainCountCell = (s: SourceInfo) => {
    if (activeTab === "ip") {
      return (
        <span className="truncate text-right font-mono text-sm tabular-nums text-zinc-300">
          {formatCount(s.health.covered_ips)}
        </span>
      );
    }
    if (s.keys == null || s.keys.status === "not_built") {
      return (
        <span className="truncate text-right text-xs text-muted-foreground">
          {t("sources.keys.notBuilt")}
        </span>
      );
    }
    if (s.keys.counts == null) {
      return (
        <span className="truncate text-right text-xs text-muted-foreground">
          {t("sources.keys.statusUnknown")}
        </span>
      );
    }
    const n = s.keys.counts[activeTab];
    return (
      <span
        className="truncate text-right font-mono text-sm tabular-nums text-zinc-300"
        title={n.toLocaleString()}
      >
        {formatCount(n)}
      </span>
    );
  };

  const fetchSources = useCallback(async () => {
    setError(null);
    try {
      setSources(await getSources());
      setSourcesLoaded(true);
    } catch (e) {
      failWith(e, t("sources.loadFailed"));
    } finally {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [t, onUnauthorized]);

  // Initial fetch: setState is reached only after `await getSources()` inside the
  // async callback, but react-hooks/set-state-in-effect is a heuristic flag.
  // Same idiom as ResultTable.tsx (pre-existing); pattern mandated by task brief.
  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { fetchSources(); }, [fetchSources]);

  // A2:拉一次最新评估模型报告,按源名建 θ 索引。失败静默降级 ——
  // θ 是 advisory 展示,不得拖垮主列表(与主 fetch 的容错语义一致)。
  useEffect(() => {
    fetchEvalModel()
      .then((m) => {
        if (m?.scores) setThetaBySource(new Map(m.scores.map((sc) => [sc.source, sc])));
      })
      .catch(() => { /* 无报告/接口失败:详情层 θ 保持 — */ });
  }, []);

  // token 状态挂载一次性拉取;失败静默保持 null(grill 冻结:拉取失败 →
  // 全部视为已配置,入口隐藏,不得拖垮主列表/不出错误横幅)。
  useEffect(() => {
    getAdminTokens().then(setTokens).catch(() => { /* 静默降级 */ });
  }, []);

  // 源名 → token 状态索引(OTX 一 key 双源:两行取同一 status,配置一次双双消失)。
  const tokenBySource = new Map<string, TokenStatus>();
  for (const tk of tokens ?? []) {
    for (const sn of tk.sources) tokenBySource.set(sn, tk);
  }

  // Debounce-refetch: when the count of finished tasks (done/failed/cancelled,
  // isTaskTerminal) changes, re-sync the source list after 500ms so health/
  // record_count updates.
  const doneCount = tasks.filter(isTaskTerminal).length;
  useEffect(() => {
    if (doneCount === 0) return;
    const id = setTimeout(() => { void fetchSources(); }, 500);
    return () => clearTimeout(id);
  }, [doneCount, fetchSources]);

  const toggleGroup = (cat: string) => {
    setExpandedByTab((prev) => {
      const cur = prev[activeTab];
      const nextTab = { ...cur, [cat]: !cur[cat] };
      try { localStorage.setItem(groupsLsKey(activeTab), JSON.stringify(nextTab)); } catch { /* ignore */ }
      return { ...prev, [activeTab]: nextTab };
    });
  };

  const toggleDetail = (name: string) => {
    setOpenDetails((prev) => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  };

  const patch = (name: string, change: Partial<SourceInfo>) => {
    setSources((prev) => prev.map((s) => (s.name === name ? { ...s, ...change } : s)));
  };

  const handleToggle = async (s: SourceInfo, next: boolean) => {
    patch(s.name, { enabled: next });
    try {
      const updated = await setSourceEnabled(s.name, next);
      // keys(#1002):PATCH 返回同构对象,证据索引状态一并同步(徽章不闪旧态)
      patch(s.name, { enabled: updated.enabled, health: updated.health, keys: updated.keys });
    } catch (e) {
      patch(s.name, { enabled: s.enabled });  // rollback
      failWith(e, t("sources.toggleFailed", { name: s.name }));
    }
  };

  const handleUpdate = async (name: string) => {
    try {
      await enqueueSingle(name);
    } catch (e) {
      failWith(e, t("sources.updateOneFailed", { name }));
    }
  };

  // 保存即 PUT,成功即关;本地翻 configured + 尾 4 位(与后端 status 同源算
  // 法:value.slice(-4)),不重拉。空值/重复提交在按钮 disabled + guard 双挡
  // (后端 422 兕底)。
  const handleTokenSave = async (envVar: string) => {
    const value = tokenDraft;
    if (!value.trim() || tokenBusy) return;
    setTokenBusy(true);
    try {
      await putAdminToken(envVar, value);
      setTokens((prev) => prev!.map((x) =>
        x.env_var === envVar ? { ...x, configured: true, tail4: value.slice(-4) } : x,
      ));
      setTokenDialogFor(null);
    } catch (e) {
      failWith(e, t("sources.token.saveFailed"));
    } finally {
      setTokenBusy(false);
    }
  };

  const handleTokenClear = async (envVar: string) => {
    try {
      await clearAdminToken(envVar);
      setTokens((prev) => prev!.map((x) =>
        x.env_var === envVar ? { ...x, configured: false, tail4: null } : x,
      ));
    } catch (e) {
      failWith(e, t("sources.token.clearFailed"));
    }
  };

  const handleRefreshAll = async () => {
    setInfo(null);
    try {
      const { refreshed } = await enqueueBatch();
      if (refreshed === 0) setInfo(t("sources.allFresh"));
    } catch (e) {
      failWith(e, t("sources.refreshAllFailed"));
    }
  };

  const handleRescan = async () => {
    if (rescanning || removing != null) return;
    setRescanning(true);
    setInfo(null);
    try {
      setRescan(await rescanSources());
      // 扫描结果落地后重拉列表:新源/被移除的源行在这里出现或消失。
      await fetchSources();
    } catch (e) {
      failWith(e, t("sources.rescanFailed"));
    } finally {
      setRescanning(false);
    }
  };

  // 两步移除(#1797 T4b):第一下只翻确认态不发请求;确认才调 DELETE。
  // 在途(评审 P1-2)不清确认区,双钮禁用直到请求落地。
  // 409(评审 P1-1):信封 message 只说「文件已放回」,原因在字符串 detail
  // 里,两段一起显示;409 文案是后端英文原句,本地化另议(后端文案不在本页)。
  const handleRemoveConfirm = async (name: string) => {
    if (removeConfirmFor !== name || removing != null || rescanning) return;
    setRemoving(name);
    try {
      setRescan(await removeSource(name));
      await fetchSources();
      // #1799:源已移除但库族还在盘上 → 让残留一节重拉,并提示可清盘。
      setResidueRefreshKey((k) => k + 1);
      setLastRemoved(name);
    } catch (e) {
      const apiErr = e as ApiError;
      if (isUnauthorized(e)) { onUnauthorized(); return; }
      if (apiErr.code === "source_not_removable" && typeof apiErr.detail === "string") {
        setError(`${apiErr.message}：${apiErr.detail}`);
      } else {
        failWith(e, t("sources.removeFailed"));
      }
    } finally {
      setRemoving(null);
      setRemoveConfirmFor(null);
    }
  };

  // Batch active → global "refreshing" indicator (disables per-row Update + the
  // Refresh-all button). Derived from the batch prop, no local state.
  const refreshingAll = batch?.state === "running";

  // #1372 D2:页签成员按后端声明过滤(inTab),各页签清单独立
  const tabSources = sources.filter((s) => inTab(s, activeTab));

  const grouped = CATEGORY_ORDER
    .map((cat) => {
      // 组内序:异常(状态≠fresh)置顶,内部序 error>stale/notLoaded>off;
      // 健康按 name 字母序(filter 产新数组,原地排序不动 sources state)
      const items = tabSources
        .filter((s) => s.category === cat)
        .sort((a, b) => statusOf(a).rank - statusOf(b).rank || a.name.localeCompare(b.name));
      return { cat, items };
    })
    .filter((g) => g.items.length > 0);

  // #1372 D6/G-05:页签标签 = 页签名 + 源数;类型页签异常追加「· N 异常」
  // 文字+颜色(D-14 照组头记法),0 异常不显示;IP 页签不带任何后缀(缺省
  // 全量清单,页头已有总数)。关掉时追加「已关闭」中性色标记(D7)。
  const subTabs: Array<SubNavItem<SourcesTab>> = TAB_KEYS.map((id) => {
    const members = sources.filter((s) => inTab(s, id));
    const item: SubNavItem<SourcesTab> = {
      id,
      label: t(`sources.sub.${id}`),
      href: id === "ip" ? "/admin?tab=sources" : `/admin?tab=sources&sub=${id}`,
    };
    if (id !== "ip") {
      // P2-1:计数只在首拉成功后写(挂起/失败期页签不带数字,见 sourcesLoaded)
      if (sourcesLoaded) item.count = String(members.length);
      const anomalies = members.filter((s) => statusOf(s).rank < 3);
      const hasError = anomalies.some((s) => statusOf(s).rank === 0);
      const marks: Array<{ text: string; tone: "anomaly" | "error" | "closed" }> = [];
      if (anomalies.length > 0) {
        marks.push({
          text: `· ${anomalies.length} ${t("sources.group.anomalyUnit")}`,
          tone: hasError ? "error" : "anomaly",
        });
      }
      if (keyTypes.state != null && !keyTypes.state.enabled[id]) {
        marks.push({ text: `· ${t("sources.keyType.closedMark")}`, tone: "closed" });
      }
      if (marks.length > 0) item.state = marks;
    }
    return item;
  });

  // tasks arrive oldest-first and a source accumulates terminal tasks across
  // batches; the last task seen per source is the current one (whole TaskState:
  // the row needs received/total for the phase percentage). Index once so
  // re-updating a previously-updated source still reflects its live phase
  // (regression: `find()` returned the stale first task and hid the progress).
  const phaseBySource = new Map<string, TaskState>();
  for (const tk of tasks) phaseBySource.set(tk.source, tk);

  return (
    <section className="space-y-6">
      <div>
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-medium text-zinc-400">
            {sources.length > 0 ? t("sources.titleCount", { n: sources.length }) : t("sources.title")}
          </h2>
          <div className="flex items-center gap-3">
            {/* #1372 D-16/E-2/D4:查询类型总开关放页头(与标题、「刷新全部」
                同基准,次级样式,新控件 ≥28px)。GET 完成前不渲染(避免闪
                一下错误状态);IP 页签不设开关(D4)。 */}
            {activeTab !== "ip" && keyTypes.state != null && (
              <span className="flex items-center gap-2">
                <span id="sources-keytype-label" className="text-xs text-muted-foreground">
                  {t("sources.keyType.switchName", {
                    type: typeLabel(activeTab),
                    Type: typeLabel(activeTab),
                  })}
                </span>
                <Switch
                  aria-labelledby="sources-keytype-label"
                  checked={keyTypes.state.enabled[activeTab]}
                  disabled={keyTypes.busy}
                  onCheckedChange={(checked) => keyTypes.setEnabled(activeTab, checked)}
                />
              </span>
            )}
            {/* #1797 T4b:重新扫描数据目录声明源;样式照「刷新全部」 */}
            <button
              onClick={handleRescan}
              disabled={rescanning || refreshingAll || loading || removing != null}
              className={HEADER_BTN}
            >
              {rescanning ? t("sources.rescanning") : t("sources.rescan")}
            </button>
            <button
              onClick={handleRefreshAll}
              disabled={refreshingAll || loading || removing != null}
              className={HEADER_BTN}
            >
              {refreshingAll ? t("sources.refreshingAll") : t("sources.refreshAll")}
            </button>
          </div>
        </div>
        {/* #1372 D7:关掉时中性色横幅(禁用≠告警,EVAL_EXCLUDED_BADGE 先例色;
            文案定稿③) */}
        {activeTab !== "ip" && keyTypes.state != null && !keyTypes.state.enabled[activeTab] && (
          <div className="mt-2 rounded-lg border border-zinc-700 bg-zinc-800/50 px-4 py-2 text-sm text-muted-foreground">
            {t("sources.keyType.banner", {
              type: typeLabel(activeTab),
              Type: typeLabel(activeTab),
            })}
          </div>
        )}
        {/* #1372 B4:后果行——长在界面里,不加确认框(开关可撤销);定稿文案 */}
        {activeTab !== "ip" && keyTypes.state != null && (
          <p className="mt-1 text-xs text-muted-foreground">
            {t("sources.keyType.consequence", {
              type: typeLabel(activeTab),
              Type: typeLabel(activeTab),
            })}
          </p>
        )}
        {/* #1372 B2:开关错误行(GET/PATCH 失败)——出了什么 + 下一步;信封
            message 原文进 title */}
        {keyTypes.error != null && (
          <p role="alert" title={keyTypes.error.title} className="mt-1 text-xs text-red-400">
            {t(keyTypes.error.key)}
          </p>
        )}
      </div>

      {error && (
        <div className="rounded-lg border border-red-400/30 bg-red-400/10 px-4 py-2 text-sm text-red-400">
          {error}
        </div>
      )}

      {info && !error && (
        <div className="rounded-lg border border-emerald-400/30 bg-emerald-400/10 px-4 py-2 text-sm text-emerald-400">
          {info}
        </div>
      )}

      {/* #1797 T4b:扫描/移除结果面板(头部横幅区;留在页上直到下次操作替换) */}
      {rescan && <RescanPanel result={rescan} />}

      {/* #1372:子页导航 + 内容(照 ops/settings 骨架:窄屏横排,md: 左导航右内容) */}
      <div className="flex flex-col gap-6 md:flex-row">
        <SubNav
          ariaLabel={t("sources.subnav.label")}
          items={subTabs}
          current={activeTab}
          onSelect={onSubChange}
        />
        <div className="min-w-0 flex-1">
          {loading ? (
            <div className="space-y-2">
              {Array.from({ length: 6 }).map((_, i) => (
                <div key={i} className="h-12 animate-pulse rounded-lg bg-zinc-900" />
              ))}
            </div>
          ) : grouped.length === 0 ? (
            activeTab === "ip" ? (
              <div className="flex h-48 items-center justify-center rounded-lg border border-zinc-800 text-sm text-muted-foreground">
                {t("sources.none")}
              </div>
            ) : (
              /* #1372 G-06/B3:类型页签空态——不留白,给出下一步(文案定稿⑦ + 提示行) */
              <div className="flex h-48 flex-col items-center justify-center gap-1 rounded-lg border border-zinc-800 text-center text-sm text-muted-foreground">
                <span>{t("sources.empty", { type: typeLabel(activeTab), Type: typeLabel(activeTab) })}</span>
                <span className="text-xs">{t("sources.emptyHint")}</span>
              </div>
            )
          ) : (
            <div className="space-y-4">
              {grouped.map(({ cat, items }) => {
                const expanded = !!expandedByTab[activeTab][cat];
                const anomalies = items.filter((s) => statusOf(s).rank < 3);
                const hasError = anomalies.some((s) => statusOf(s).rank === 0);
                return (
                  <div key={cat}>
                    {/* 组头:类别 · N 源 · M 异常(琥珀;含 error 源时红)。
                        可收起 button + aria-expanded;默认全收起,展开态记
                        localStorage。 */}
                    <button
                      type="button"
                      aria-expanded={expanded}
                      aria-controls={`sources-group-${cat}`}
                      onClick={() => toggleGroup(cat)}
                      className="flex w-full items-baseline gap-2 rounded px-1 py-1.5 text-left text-xs font-semibold uppercase tracking-wider text-muted-foreground transition-colors hover:text-zinc-300"
                    >
                      <span aria-hidden="true" className="w-3 shrink-0">{expanded ? "▾" : "▸"}</span>
                      <span className="text-zinc-400">{t(`sources.cat.${cat}`)}</span>
                      <span className="font-normal normal-case tracking-normal text-muted-foreground">
                        {`· ${items.length} ${t("sources.group.sourcesUnit")}`}
                      </span>
                      {anomalies.length > 0 && (
                        <span
                          className={`font-normal normal-case tracking-normal ${
                            hasError ? "text-red-400" : "text-amber-400"
                          }`}
                        >
                          {`· ${anomalies.length} ${t("sources.group.anomalyUnit")}`}
                        </span>
                      )}
                    </button>
                    {expanded && (
                      <ul
                        id={`sources-group-${cat}`}
                        className="fade-in divide-y divide-zinc-900 overflow-hidden rounded-lg border border-zinc-800"
                      >
                        {items.map((s) => {
                          const st = statusOf(s);
                          // #1999:留档状态点只在 behind / interrupted /
                          // long_running / anomaly 出(R1 裁决通过,
                          // 2026-12-26);ok / null / 缺键不渲染。
                          const lagMark =
                            s.retention_lag
                            && (s.retention_lag.state === "behind"
                              || s.retention_lag.state === "interrupted"
                              || s.retention_lag.state === "long_running"
                              || s.retention_lag.state === "anomaly")
                              ? s.retention_lag
                              : null;
                          // #1372 D5:源名下小字行(另外几类有数据的行数;G-04 精确值进 title)
                          const typeRow = typeRowFor(s);
                          const open = openDetails.has(s.name);
                          const detailId = `sources-detail-${s.name}`;
                          const ms = thetaBySource.get(s.name);
                          const tokenSt = tokenBySource.get(s.name);
                          // Per-row phase comes from the tasks prop (AdminPage passes
                          // the SSE-driven context state down). A row is "busy" when
                          // a task for this source is in any of the four idempotent
                          // enqueue states (isTaskActive; rationale in progress.ts:
                          // re-clicking during throttled is a silent no-op, hence
                          // throttled must read as busy too).
                          const phase = phaseBySource.get(s.name);
                          const busy = phase != null && isTaskActive(phase);
                          const label = busy && phase ? phaseLabel(phase) : null;
                          // 详情层诊断值:fmtHours 档位 + ≥1000d「从不」裁决;
                          // cadence 为 null 时直出 "—",不套 cadence 模板
                          const fmtDetailHours = (h: number | null | undefined) =>
                            h == null ? "—" : h >= NEVER_H ? t("sources.detail.never") : fmtHours(h);
                          const ageStr = fmtDetailHours(s.health.content_age_h);
                          // #1677:内容未变行 —— 未变时长,拉到 ≥2 次时附次数
                          // 旁证(与后端 frozen 前提同口径);null = 旧 payload /
                          // 无状态行 → "—"(同 content_age_h 的缺省)。
                          const unchanged = s.health.content_unchanged_h;
                          const unchangedStr =
                            unchanged == null
                              ? "—"
                              : fmtDetailHours(unchanged)
                                + ((s.health.content_same_fetches ?? 0) > 1
                                  ? ` (×${s.health.content_same_fetches})`
                                  : "");
                          const periodStr = s.health.refresh_period_h == null
                            ? "—"
                            : s.health.refresh_period_h >= NEVER_H
                              ? t("sources.detail.never")
                              : t("sources.health.cadence", {
                                  v: fmtHours(s.health.refresh_period_h),
                                });
                          return (
                            <li key={s.name} className={st.tint}>
                              {/* 主行 = 行按钮(点非控件区展开详情)+ 兄弟操作区。
                                  行按钮承载五轨 grid;aria-label 用 expandAria 而
                                  非拼单元格文本(读屏听整行噪声)。 */}
                              <div className="flex items-center gap-4 px-4 py-2.5">
                                <button
                                  type="button"
                                  id={`sources-row-${s.name}`}
                                  aria-expanded={open}
                                  aria-controls={detailId}
                                  aria-label={t("sources.row.expandAria", { name: s.name })}
                                  onClick={() => toggleDetail(s.name)}
                                  // #887 A1:源名行按钮补 24px 高度地板(原实测 20px)
                                  className={`grid min-h-6 flex-1 items-center gap-x-3 rounded text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${ROW_TEMPLATE}`}
                                >
                                  <span className="flex items-center gap-0.5">
                                    <span
                                      data-status={st.id}
                                      title={t(`sources.status.${st.id}`)}
                                      className={`h-2 w-2 rounded-full ${st.dot}`}
                                    />
                                    {/* #1999:留档状态点(同行第二个点);
                                        裁决 Q4 = 琥珀色点,四态同一
                                        bg-amber-400;ok / null / 缺键不渲染。 */}
                                    {lagMark && (
                                      <span
                                        data-retention-lag={lagMark.state}
                                        title={retentionTitle(t, lagMark)}
                                        className="h-2 w-2 rounded-full bg-amber-400"
                                      />
                                    )}
                                  </span>
                                  <span className="flex min-w-0 flex-col gap-0.5">
                                    <span className="flex min-w-0 items-center gap-2">
                                      <span
                                        className="truncate font-mono text-sm text-zinc-200"
                                        title={s.name}
                                      >
                                        {s.name}
                                      </span>
                                      {/* 证据索引落后一轮(#1002,Grafana 数据源列表的
                                          条件徽章交互:健康行零徽章,只有异常主行出
                                          琥珀色小徽章,悬停说明);其余状态主行不渲染 */}
                                      {s.keys?.status === "lagging" && (
                                        <span
                                          data-keys-badge="lagging"
                                          title={t("sources.keys.laggingTitle")}
                                          className="shrink-0 rounded-md border border-amber-400/40 bg-amber-400/10 px-1.5 py-0.5 text-xs text-amber-400"
                                        >
                                          {t("sources.keys.lagging")}
                                        </span>
                                      )}
                                      {/* #1857:私源徽章(env 私源 ∪ 数据目录声明源;公开源不渲染) */}
                                      {s.private && (
                                        <span
                                          data-private-badge="true"
                                          className="shrink-0 rounded-md border border-zinc-500/40 bg-zinc-500/10 px-1.5 py-0.5 text-xs text-zinc-300"
                                        >
                                          {t("sources.privateChip")}
                                        </span>
                                      )}
                                    </span>
                                    {/* #1372 D5:源名下小字行——另外几类有数据的行数 */}
                                    {typeRow != null && (
                                      <span
                                        className="truncate text-xs text-muted-foreground"
                                        title={typeRow.title}
                                      >
                                        {typeRow.text}
                                      </span>
                                    )}
                                  </span>
                                  <span
                                    className="truncate text-xs text-muted-foreground"
                                    title={s.fields[0] ?? s.archetype}
                                  >
                                    {s.fields[0] ?? s.archetype}
                                  </span>
                                  {mainCountCell(s)}
                                  <span className="truncate text-xs text-muted-foreground">{fmtTime(s)}</span>
                                </button>
                                <div className="flex shrink-0 items-center gap-3">
                                  {/* 未配置 token 源的入口(琥珀边);已配置/拉取失败均隐 */}
                                  {tokenSt && !tokenSt.configured && (
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setTokenDraft("");   // 不回显既有值(API 也不出值)
                                        setTokenDialogFor(s.name);
                                      }}
                                      aria-label={t("sources.token.fillAria", { name: s.name })}
                                      className="rounded-md border border-amber-400/40 px-2.5 py-1 text-xs text-amber-400 transition-colors hover:bg-amber-400/10"
                                    >
                                      {t("sources.token.fill")}
                                    </button>
                                  )}
                                  <Toggle
                                    on={s.enabled}
                                    disabled={busy || removing === s.name}
                                    onChange={(v) => handleToggle(s, v)}
                                    label={t("sources.toggleAria", { name: s.name })}
                                  />
                                  <button
                                    onClick={() => handleUpdate(s.name)}
                                    disabled={busy || refreshingAll || removing === s.name}
                                    className="rounded-md border border-zinc-700 px-2.5 py-1 text-xs text-zinc-200 transition-colors hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-50"
                                  >
                                    {label ? t(label.key, label.vars) : t("sources.update")}
                                  </button>
                                  {/* #1797 T4b:数据目录声明源的移除入口(仓内源不渲染);
                                      两步确认,换行点击取消上一行确认态 */}
                                  {s.declared_in === "data" && removeConfirmFor !== s.name && (
                                    <button
                                      disabled={rescanning}
                                      onClick={() => setRemoveConfirmFor(s.name)}
                                      className="rounded-md border border-red-400/40 px-2.5 py-1 text-xs text-red-400 transition-colors hover:bg-red-400/10"
                                    >
                                      {t("sources.remove")}
                                    </button>
                                  )}
                                  {s.declared_in === "data" && removeConfirmFor === s.name && (
                                    <>
                                      <button
                                        disabled={removing === s.name || rescanning}
                                        onClick={() => { void handleRemoveConfirm(s.name); }}
                                        className="rounded-md border border-red-400/40 bg-red-400/10 px-2.5 py-1 text-xs font-semibold text-red-400 transition-colors hover:bg-red-400/20 disabled:cursor-not-allowed disabled:opacity-50"
                                      >
                                        {t("sources.removeConfirm")}
                                      </button>
                                      <button
                                        disabled={removing === s.name || rescanning}
                                        onClick={() => setRemoveConfirmFor(null)}
                                        className="rounded-md border border-zinc-700 px-2.5 py-1 text-xs text-zinc-200 transition-colors hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-50"
                                      >
                                        {t("sources.removeCancel")}
                                      </button>
                                    </>
                                  )}
                                </div>
                              </div>
                              {/* 行内简易对话框:密码型输入,保存即 PUT,成功即关;
                                  不设 role=dialog(无焦点陷阱,伪语义) */}
                              {tokenSt && !tokenSt.configured && tokenDialogFor === s.name && (
                                <form
                                  onSubmit={(e) => { e.preventDefault(); void handleTokenSave(tokenSt.env_var); }}
                                  className="flex flex-wrap items-center gap-2 border-t border-zinc-900 bg-zinc-950/60 px-4 py-3 text-xs"
                                >
                                  <span className="font-mono text-zinc-400">{tokenSt.env_var}</span>
                                  <input
                                    type="password"
                                    // new-password:防浏览器把 token 存进站点密码管理器
                                    autoComplete="new-password"
                                    autoFocus
                                    value={tokenDraft}
                                    onChange={(e) => setTokenDraft(e.target.value)}
                                    aria-label={t("sources.token.inputAria")}
                                    className="w-56 rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono text-zinc-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                  />
                                  <button
                                    type="submit"
                                    disabled={tokenBusy || !tokenDraft.trim()}
                                    className="rounded-md border border-emerald-400/40 px-2 py-1 text-emerald-400 transition-colors hover:bg-emerald-400/10 disabled:cursor-not-allowed disabled:opacity-50"
                                  >
                                    {t("sources.token.save")}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setTokenDialogFor(null)}
                                    className="rounded-md border border-zinc-700 px-2 py-1 text-zinc-400 transition-colors hover:bg-zinc-800"
                                  >
                                    {t("sources.token.cancel")}
                                  </button>
                                </form>
                              )}
                              {/* 详情层:r(声明)/θ+CI(实测)/评估 verdict/内容年龄·
                                  刷新周期/feeds 芯片/最近错误 —— 按需查看 */}
                              {open && (
                                <div
                                  role="region"
                                  id={detailId}
                                  aria-labelledby={`sources-row-${s.name}`}
                                  className="space-y-1.5 border-t border-zinc-900 bg-zinc-950/60 px-4 py-3 text-xs"
                                >
                                  <DetailRow label={t("sources.detail.r")}>
                                    <span data-detail="r" className="font-mono">
                                      r {s.reliability.toFixed(2)}
                                    </span>
                                  </DetailRow>
                                  {tokenSt?.configured && (
                                    <DetailRow label={tokenSt.env_var}>
                                      <span data-detail="token" className="flex items-center gap-2">
                                        <span className="font-mono text-zinc-300">
                                          {t("sources.token.configured")}
                                          {tokenSt.tail4 ? ` ····${tokenSt.tail4}` : ""}
                                        </span>
                                        <button
                                          type="button"
                                          onClick={() => void handleTokenClear(tokenSt.env_var)}
                                          aria-label={t("sources.token.clearAria", { name: tokenSt.env_var })}
                                          className="rounded border border-zinc-700 px-1.5 py-0.5 min-h-6 text-zinc-400 transition-colors hover:bg-zinc-800 hover:text-zinc-200"
                                        >
                                          {t("sources.token.clear")}
                                        </button>
                                      </span>
                                    </DetailRow>
                                  )}
                                  <DetailRow label={t("sources.detail.theta")}>
                                    {ms && ms.theta != null ? (
                                      <span
                                        data-detail="theta"
                                        className="font-mono text-sky-400"
                                        title={t("sources.thetaTooltip")}
                                      >
                                        θ {ms.theta.toFixed(2)}
                                        {ms.ci_lo != null &&
                                          ` [${ms.ci_lo.toFixed(2)}–${ms.ci_hi!.toFixed(2)}]`}
                                      </span>
                                    ) : EVAL_EXCLUDED_SOURCES.has(s.name) ? (
                                      <span
                                        data-detail="theta"
                                        className={EVAL_EXCLUDED_BADGE}
                                        title={t("sources.evalExcludedTitle")}
                                      >
                                        {t("sources.evalExcluded")}
                                      </span>
                                    ) : (
                                      <span data-detail="theta" className="text-muted-foreground">—</span>
                                    )}
                                  </DetailRow>
                                  <DetailRow label={t("sources.detail.eval")}>
                                    {s.eval ? (
                                      <span
                                        data-detail="eval"
                                        className={`rounded-md border px-2 py-0.5 ${evalBadgeClass(s.eval.verdict)}`}
                                        // NO-DATA:说明性 title(数据为空/坍塌)替代评估日期
                                        title={s.eval.verdict === "NO-DATA"
                                          ? t("sources.eval.noDataTitle")
                                          : s.eval.at}
                                      >
                                        {t("sources.eval." + s.eval.verdict.toLowerCase().replace(/-/g, "_"))}
                                      </span>
                                    ) : (
                                      <span data-detail="eval" className="text-muted-foreground">
                                        {t("sources.detail.evalNone")}
                                      </span>
                                    )}
                                  </DetailRow>
                                  <DetailRow label={t("sources.detail.contentAge")}>
                                    <span data-detail="age" className="font-mono tabular-nums">
                                      {ageStr}
                                    </span>
                                  </DetailRow>
                                  {/* #1677:内容未变(设计件 §6-3:旧「内容年龄」行
                                      其实是本地文件年龄,已改名;本行才是真内容年龄。
                                      第一版不动状态点与排序,只加一行。) */}
                                  <DetailRow label={t("sources.detail.contentUnchanged")}>
                                    <span data-detail="unchanged" className="font-mono tabular-nums">
                                      {unchangedStr}
                                    </span>
                                  </DetailRow>
                                  <DetailRow label={t("sources.detail.refreshPeriod")}>
                                    <span data-detail="period" className="font-mono tabular-nums">
                                      {periodStr}
                                    </span>
                                  </DetailRow>
                                  {/* 取源地址(wave-2 task 3):有 url → 新窗口链接,>64 字符截断 +
                                      title 全文;null → —。break-all 防长 URL 撑破详情层 */}
                                  <DetailRow label={t("sources.detail.url")}>
                                    {s.url ? (
                                      <a
                                        href={s.url}
                                        target="_blank"
                                        rel="noreferrer"
                                        data-detail="url"
                                        title={s.url}
                                        className="break-all text-zinc-400 transition-colors hover:text-zinc-200"
                                      >
                                        {s.url.length > 64 ? s.url.slice(0, 64) + "…" : s.url}
                                      </a>
                                    ) : (
                                      <span data-detail="url" className="text-muted-foreground">—</span>
                                    )}
                                  </DetailRow>
                                  {/* 署名(#1079;#1808 起改读后端声明,回修后按许可判行):
                                      源类声明了 attribution(#1742 后单一出处 = 源类
                                      ClassVar,经 /api/sources 透出)且许可要求署名
                                      (attributionRequired:免署名名单 = CC0/MIT/
                                      Unlicense/PDDL,拿不准一律出行)的源在此显示
                                      一行署名。许可串按 data_license 查
                                      ATTRIBUTION_LICENSE_KEYS;没有对应文案键的源只
                                      出名字+链接(无证据即无话,不拿缺省 CC BY 文案
                                      顶到 SA/EULA 源头上;许可串本身在下方数据许可
                                      行)。CSV 导出署名表仍在 csvExport.ts,导出文件
                                      字节不变 */}
                                  {s.attribution && attributionRequired(s) && (
                                    <DetailRow label={t("sources.detail.attribution")}>
                                      <span data-detail="attribution" className="break-all text-zinc-400">
                                        <a
                                          href={s.attribution.url}
                                          target="_blank"
                                          rel="noreferrer"
                                          data-detail="attribution-url"
                                          title={s.attribution.url}
                                          className="break-all text-zinc-400 transition-colors hover:text-zinc-200"
                                        >
                                          {s.attribution.name}
                                        </a>
                                        {ATTRIBUTION_LICENSE_KEYS.get(s.data_license ?? "") && (
                                          <>
                                            {" · "}
                                            {t(ATTRIBUTION_LICENSE_KEYS.get(s.data_license ?? "")!)}
                                          </>
                                        )}
                                      </span>
                                    </DetailRow>
                                  )}
                                  {/* 数据许可行(#1622):全源读 /api/sources 透出的
                                      data_license 字段(此前手写 i18n 死文案);unknown ≠ 清白
                                      → 出「待核对」文案。上方署名行的许可串(#1808 起)按
                                      本字段的映射键取文案 */}
                                  {s.data_license != null && (
                                    <DetailRow label={t("sources.detail.license")}>
                                      <span data-detail="data-license" className="break-all text-zinc-400">
                                        {s.data_license === "unknown"
                                          ? t("sources.detail.licenseUnknown")
                                          : s.data_license}
                                      </span>
                                    </DetailRow>
                                  )}
                                  {/* 停用原因(#1747 评审 P1-2):许可停用·代码钉死源
                                      才有此键;其余源零变化。先前开关拨开会被服务端
                                      盖回且无提示,现在详情层直接显示原因 */}
                                  {s.disabled_reason != null && (
                                    <DetailRow label={t("sources.detail.disabledReason")}>
                                      <span data-detail="disabled-reason" className="break-all text-zinc-400">
                                        {t(`sources.detail.disabledReason.${s.disabled_reason}`)}
                                      </span>
                                    </DetailRow>
                                  )}
                                  {/* 证据索引(#1002):仅带证据索引的源有这块;其余源零变化 */}
                                  {s.keys != null && (
                                    <DetailRow label={t("sources.detail.keys")}>
                                      <KeysDetailValue keys={s.keys} />
                                    </DetailRow>
                                  )}
                                  {s.health.feeds && s.health.feeds.length > 0 && (
                                    <DetailRow label={t("sources.detail.feeds")}>
                                      <span className="flex flex-wrap gap-x-3 gap-y-0.5">
                                        {s.health.feeds.map((f) => (
                                          <span
                                            key={f.name}
                                            data-feed={f.name}
                                            data-stale={f.is_stale}
                                            className={f.is_stale ? "text-red-400" : "text-zinc-400"}
                                          >
                                            {f.name}
                                          </span>
                                        ))}
                                      </span>
                                    </DetailRow>
                                  )}
                                  {s.health.error && (
                                    <DetailRow label={t("sources.detail.lastError")}>
                                      <span data-detail="error" className="text-red-400">
                                        {s.health.error}
                                      </span>
                                    </DetailRow>
                                  )}
                                </div>
                              )}
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* #1799 单元 2:已移除源的残留清盘(design-T5 D 节衔接:移除成功后
          重拉清单 + 节顶提示;enabled 为假或清单为空时节不渲染)。 */}
      <ResidueSection
        onUnauthorized={onUnauthorized}
        refreshKey={residueRefreshKey}
        lastName={lastRemoved}
      />
    </section>
  );
}

// #1797 T4b:重新扫描 / 移除的结果面板。逐文件一行 = 文件名(只显最后一段,
// 不把服务器上的完整路径露到页面)+ 状态文案 + 后端原话 reason(前端不另写
// 一套原因文案,「skipped」的 .py 行同理)。视觉沿用本页横幅的边框/文字色。
function RescanPanel({ result }: { result: RescanResult }) {
  const { t } = useI18n();
  const lastSegment = (file: string) => file.split("/").pop() ?? file;
  return (
    <div aria-live="polite" className="rounded-lg border border-zinc-700 bg-zinc-800/50 px-4 py-2 text-sm text-zinc-200">
      {result.applied === false && result.not_applied_reason != null && (
        <p role="note" className="mb-2 text-amber-400">
          {t("sources.rescan.notApplied")}
          {result.not_applied_reason}
        </p>
      )}
      {result.changed.length > 0 && (
        <p className="mb-2 text-xs text-muted-foreground">
          {t("sources.rescan.changed")}
          {result.changed.join(", ")}
        </p>
      )}
      {result.files.length === 0 && (
        <p className="text-muted-foreground">{t("sources.rescan.empty")}</p>
      )}
      <ul className="font-mono text-xs">
        {result.files.map((f) => (
          <li key={f.file}>
            <span>{lastSegment(f.file)}</span>
            {" — "}
            <span>{t(`sources.rescan.status.${f.status}`)}</span>
            {f.reason != null && f.reason !== "" && (
              <span className="text-amber-400"> ({f.reason})</span>
            )}
          </li>
        ))}
      </ul>
      {result.pool.attempted && result.pool.rebuilt === false && result.pool.reason != null && (
        <p role="note" className="mt-2 text-amber-400">
          {t("sources.rescan.poolFailed")}
          {result.pool.reason}
        </p>
      )}
    </div>
  );
}
