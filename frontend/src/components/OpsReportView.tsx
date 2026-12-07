import { useMemo, useState } from "react";
import { useI18n } from "../i18n";
import { ChevronRight } from "lucide-react";
import { MarkdownDoc } from "./MarkdownDoc";
import {
  DISCOVER_GATE_EXPLAINERS, DISCOVER_GATE_HUMAN, HEALTH_GATE_EXPLAINERS, HEALTH_GATE_HUMAN,
  cnyHuman, nameInfo, parseReport, reportStatus, TIER_TO_STATUS,
  type GateRow, type ReportDoc, type ReportStatus, type Step,
} from "../pages/opsReport";

// OpsReportView — 报告详情(档案页改造第 1 步,brief §B)。
// 内容真源 = report-content-spec.md(所有者 2026-12-07 对稿定稿):报告文件一字不改
// (证据),本组件只做呈现层——三路渲染:新格式(spec §1 段序)/ 旧格式(相位表换
// 步骤列表 + 门表增强)/ 早期包(MarkdownDoc 降级 + 一行副注,D-08 只说一次)。
// 门点开四块 = spec §2.1/§3.1 对照表(opsReport.ts);状态带文字(D-14);title 留
// 原文(G-04);折叠件 = 既有受控 details 判例(票 #742,ui/ 无 shadcn Collapsible,
// D-09 自造按 Geist Collapse);零写路径。

// 相位中文名对照(出处:ops/pipeline-core/pipeline/health-round.mjs 相位集 /
// ops/agent-v2/tasks/discover-round.mjs 相位集;未知相位名原样直出=不编译名)。
const PHASE_I18N: Record<string, string> = {
  PROBE: "ops.phase.PROBE", VERIFY: "ops.phase.VERIFY", TRIAGE: "ops.phase.TRIAGE",
  DISPATCH: "ops.phase.DISPATCH", DEEP: "ops.phase.DEEP", ITEMIZE: "ops.phase.ITEMIZE",
  SYNTH: "ops.phase.SYNTH", CLOSE: "ops.phase.CLOSE", ANCHOR_SWEEP: "ops.phase.ANCHOR_SWEEP",
  RETRO: "ops.phase.RETRO", SAME_START_AUDIT: "ops.phase.SAME_START_AUDIT",
  SCAN: "ops.phase.SCAN", SHORTLIST: "ops.phase.SHORTLIST", MEASURE: "ops.phase.MEASURE",
  ENQUEUE: "ops.phase.ENQUEUE", AUTO_EMIT: "ops.phase.AUTO_EMIT",
};

const STEP_STATE: Record<string, string> = {
  done: "ops.step.done", skipped: "ops.step.skipped",
  failed: "ops.step.failed", degraded: "ops.step.degraded",
};

// 人话耗时(#961 修批第 6 条 + 评审 S-1 入 i18n):与生成器 humanDur 同一套——
// 「42 秒」/「1 分 01 秒」/「1 小时 03 分」(en: 42 s / 1 min 01 s / 1 h 03 min);
// 毫秒精确值进 title(G-04 证据不灭失)。
const fmtDur = (ms: number, w: { s: string; m: string; h: string }) => {
  const totalS = Math.round(ms / 1000);
  if (totalS < 60) return `${totalS} ${w.s}`;
  if (totalS < 3600) return `${Math.floor(totalS / 60)} ${w.m} ${String(totalS % 60).padStart(2, "0")} ${w.s}`;
  return `${Math.floor(totalS / 3600)} ${w.h} ${String(Math.floor((totalS % 3600) / 60)).padStart(2, "0")} ${w.m}`;
};

// 状态点 + 状态词同排(D-14:不只靠颜色);#961 修批第 2 条状态词统一三档 + 失败:
// 不用管 emerald / 看一眼 amber / 要你裁 amber / 失败 destructive / 旧格式 灰。
// 推不出:显 — 带 title(宁少算),只在「全部」里出。
export function StatusChip({ status, className }: { status: string; className?: string }) {
  const { t } = useI18n();
  const spec: Record<string, { dot: string; key: string } | null> = {
    ignore: { dot: "bg-emerald-500", key: "ops.pkgs.statusIgnore" },
    look: { dot: "bg-amber-400", key: "ops.pkgs.statusLook" },
    ruling: { dot: "bg-amber-400", key: "ops.pkgs.statusRuling" },
    failed: { dot: "bg-destructive", key: "ops.pkgs.statusFailed" }, // P2-10:失败走 destructive 令牌
    old: { dot: "bg-muted-foreground", key: "ops.pkgs.oldFormat" },
    unknown: null, // 推不出:显 — 带 title(宁少算)
  };
  const s = spec[status] ?? null;
  if (!s) {
    return (
      <span className={`inline-flex items-center gap-1.5 text-xs text-muted-foreground ${className ?? ""}`} title={t("ops.pkgs.unknownTitle")}>
        <span aria-hidden className="inline-block size-2 rounded-full bg-muted-foreground/50" />
        —
      </span>
    );
  }
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap text-xs ${className ?? ""}`}>
      <span aria-hidden className={`inline-block size-2 rounded-full ${s.dot}`} />
      {t(s.key)}
    </span>
  );
}

function CopyNameButton({ name }: { name: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      aria-label={t("ops.report.copyName")}
      title={copied ? t("ops.report.copied") : name}
      onClick={() => {
        navigator.clipboard?.writeText(name).then(() => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1500);
        }).catch(() => { /* 剪贴板不可用静默(title 仍有全文) */ });
      }}
      className="inline-flex h-6 items-center gap-1 rounded-md border border-zinc-700 px-2 font-mono text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      {name}
      <span aria-hidden>{copied ? "✓" : "⧉"}</span>
    </button>
  );
}

// 受控折叠件(票 #742 判例:jsdom/浏览器双可测;触发钮 ≥24px D-16,aria-expanded)
// #961 评审 S-2:标签随开合变(展开后换「收起」,D-14 状态带文字)。
function Collapse({ label, openLabel, open, onToggle, children }: {
  label: string; openLabel?: string; open: boolean; onToggle: () => void; children: React.ReactNode;
}) {
  return (
    <details open={open} className="mt-3 rounded-md border border-zinc-800">
      <summary
        onClick={(e) => { e.preventDefault(); onToggle(); }}
        aria-expanded={open}
        className="min-h-6 cursor-pointer px-3 py-2 text-xs text-zinc-400 transition-colors hover:text-zinc-200 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
      >
        {open && openLabel ? openLabel : label}
      </summary>
      {open && <div className="px-3 pb-3">{children}</div>}
    </details>
  );
}

function StepLine({ s }: { s: Step }) {
  const { t } = useI18n();
  const weak = s.status === "skipped" || s.dur === "0.0s" || s.dur === "0s"; // 跳过与 0.0s 弱化(仍可见)
  const stateKey = STEP_STATE[s.status];
  return (
    <li className={`flex items-baseline gap-x-2 py-0.5 ${weak ? "text-xs text-muted-foreground" : "text-sm text-zinc-200"}`}>
      <span aria-hidden
        className={`size-2 shrink-0 translate-y-0.5 rounded-full ${s.status === "failed" ? "bg-destructive" : s.status === "degraded" ? "bg-amber-400" : s.status === "skipped" ? "bg-muted-foreground/60" : "bg-emerald-500"}`}
      />
      <span title={`${s.name} ${s.status}` /* G-04:原相位名与状态留 title */}>
        {PHASE_I18N[s.name] ? t(PHASE_I18N[s.name]) : s.name}
      </span>
      <span className="text-xs">
        {stateKey ? t(stateKey) : s.status}
        {s.dur && <span className="ml-1 font-mono text-muted-foreground">{s.dur}</span>}
      </span>
    </li>
  );
}

function GateRowLine({ g, type, explainOpen, onToggleExplain }: {
  g: GateRow; type: "health" | "discover" | null; explainOpen: boolean; onToggleExplain: () => void;
}) {
  const { t, locale } = useI18n();
  const pickMap = <T,>(health: Record<string, T>, discover: Record<string, T>): T | null =>
    type === "discover"
      ? (discover[g.name] ?? health[g.name] ?? null)
      : (health[g.name] ?? discover[g.name] ?? null);
  const table = pickMap(HEALTH_GATE_EXPLAINERS, DISCOVER_GATE_EXPLAINERS);
  const humanFn = pickMap(HEALTH_GATE_HUMAN, DISCOVER_GATE_HUMAN);
  // locale 直查每块(zh-TW 回落 zh-CN,繁化由 translate 层做;对照表是内容非 UI 词条)
  const pick = (m: Record<string, string>) => m[locale] ?? m["zh-CN"];
  const expl = table ? { step: pick(table.step), checks: pick(table.checks), impact: pick(table.impact) } : null;
  // 人话数字(#961 修批第 4 条):每门格式化函数从 reason 解析;抽不出 → 原样。
  // 机器串一律进 title(G-04)。
  const human = humanFn ? humanFn(g.reason, locale === "en" ? "en" : "zh-CN") : null;
  const explName = expl ? expl.step : g.name;
  const rowTitle = `${g.name} ${g.reason ?? ""}`.trim();
  const chip = (
    <>
      <span aria-hidden className={`size-2 shrink-0 rounded-full ${g.pass ? "bg-emerald-500" : "bg-destructive"}`} />
      <span className={`shrink-0 whitespace-nowrap ${g.pass ? "text-emerald-400" : "font-medium"}`}>
        {g.pass ? t("ops.gate.pass") : t("ops.gate.fail")}
      </span>
    </>
  );
  // #961 跟进(2026-12-07 所有者令「每行后面的『这是干嘛的?』很奇怪」):逐行
  // 文字钮退役,整行变折叠开关(D-09 折叠件范式 + D-08 副注只说一次):行 =
  // 状态芯片(过/没过带文字,D-14)+ 可见分隔 + 人话名 + 人话数字 + 行尾
  // chevron(展开转 90°);点任意处展开/收起,键盘 Enter/Space 同(button 原生);
  // aria 词条 ops.gate.expand/collapse;行 title = 机器 reason 原文(G-04);
  // 行高 ≥ min-h-7(D-16)。无对照表条目(自造门名)不可展开,静态行。
  if (!expl) {
    return (
      <li className={`flex min-h-7 items-center gap-x-2 px-3 py-2 text-xs ${g.pass ? "" : "text-destructive"}`} title={rowTitle}>
        {chip}
        <span aria-hidden className="h-4 w-px shrink-0 bg-zinc-700" />
        <span className="shrink-0 font-medium text-zinc-200">{explName}</span>
        <span className="min-w-0 flex-1 truncate text-muted-foreground">{human ?? g.reason ?? "—"}</span>
      </li>
    );
  }
  return (
    <li className={g.pass ? "" : "text-destructive"}>
      <button
        type="button"
        aria-expanded={explainOpen}
        // 可及名 = 按钮内容(P1-1 修批:aria-label 会盖掉「过/没过」与人话数字,
        // 读屏就听不到每道门的过/没过);展开/收起词走行尾 sr-only 补充
        title={rowTitle}
        onClick={onToggleExplain}
        className="flex min-h-7 w-full items-center gap-x-2 px-3 py-2 text-left text-xs transition-colors hover:bg-zinc-900/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        {chip}
        {/* 过/没过 与人话名之间的可见分隔(拷贝出来也能读) */}
        <span aria-hidden className="h-4 w-px shrink-0 bg-zinc-700" />
        <span className="shrink-0 font-medium text-zinc-200">{explName}</span>
        <span className="min-w-0 flex-1 truncate text-muted-foreground">{human ?? g.reason ?? "—"}</span>
        <ChevronRight aria-hidden className={`size-3.5 shrink-0 text-muted-foreground transition-transform motion-reduce:transition-none ${explainOpen ? "rotate-90" : ""}`} />
        <span className="sr-only">{explainOpen ? t("ops.gate.collapse") : t("ops.gate.expand")}</span>
      </button>
      {explainOpen && (
        <dl className="mx-3 mb-2 grid gap-1 rounded-md bg-zinc-900/60 p-2 text-zinc-300">
          <div className="flex gap-2"><dt className="shrink-0 text-muted-foreground">{t("ops.gate.qStep")}</dt><dd>{expl.step}</dd></div>
          <div className="flex gap-2"><dt className="shrink-0 text-muted-foreground">{t("ops.gate.qChecks")}</dt><dd>{expl.checks}</dd></div>
          <div className="flex gap-2"><dt className="shrink-0 text-muted-foreground">{t("ops.gate.qNumbers")}</dt><dd title={g.reason ?? undefined}>{human ?? g.reason ?? "—"}</dd></div>
          <div className="flex gap-2"><dt className="shrink-0 text-muted-foreground">{t("ops.gate.qImpact")}</dt><dd>{expl.impact}</dd></div>
          {g.inputs.length > 0 && (
            <div className="flex gap-2"><dt className="shrink-0 text-muted-foreground">{t("ops.gate.qFiles")}</dt><dd className="font-mono">{g.inputs.join("、")}</dd></div>
          )}
        </dl>
      )}
    </li>
  );
}

function GatesBlock({ doc, type }: { doc: ReportDoc; type: "health" | "discover" | null }) {
  const { t } = useI18n();
  const nFail = doc.gates.filter((g) => !g.pass).length;
  const [open, setOpen] = useState(nFail > 0); // 有没过的缺省展开置顶(spec §1.3)
  const [explainName, setExplainName] = useState<string | null>(null);
  if (doc.gates.length === 0) return null;
  const sorted = [...doc.gates].sort((a, b) => Number(a.pass) - Number(b.pass)); // 没过的置顶
  return (
    // #961 评审 P2-4:误用的 ops.pkgs.title aria-label 删除(h3「门」已命名,
    // 两个同名 landmark 不可及名混乱)
    <section className="mt-4">
      {/* 标题收尾(G-07):「门」不带括号限定词;详情态无计数(G-05) */}
      <h3 className="text-sm font-semibold text-zinc-100">{t("ops.gate.title")}</h3>
      {nFail === 0 && (
        <p className="mt-1 text-xs text-emerald-400">{t("ops.gate.allPass", { n: doc.gates.length })}</p>
      )}
      {nFail > 0 && (
        <p className="mt-1 text-xs text-destructive">{t("ops.gate.someFail", { n: nFail })}</p>
      )}
      <Collapse
        label={t("ops.gates.expandAll", { n: doc.gates.length })}
        openLabel={t("ops.gates.collapseAll", { n: doc.gates.length })}
        open={open} onToggle={() => setOpen((v) => !v)}>
        <ul className="divide-y divide-zinc-800/60">
          {sorted.map((g) => (
            <GateRowLine key={g.name} g={g} type={type} explainOpen={explainName === g.name} onToggleExplain={() => setExplainName((v) => (v === g.name ? null : g.name))} />
          ))}
        </ul>
      </Collapse>
    </section>
  );
}

// 「没做的检查 / 没做的」段(#961 修批第 5 条页面侧;评审 P2-6):生成器人话句
// 进正文,尾注「(原因原文:…)」抽出进 title(证据不灭失,G-04);相位名与原因
// 之间给分隔;非「相位:原因」形的行原样。
function NotDoneList({ lines, renderInline }: { lines: string[]; renderInline: (s: string) => React.ReactNode }) {
  const { t } = useI18n();
  // 原因原文尾注(#961 评审 P2-6)+ 工件出处(#961 复审 P2-C):正文显人话,
  // 原文与工件名进 title;行尾「 — 工件」源注以等宽字体补回正文尾(G-04);
  // 没有尾注/源注的行原样
  const splitRaw = (s: string): { text: string; raw: string | null; src: string | null } => {
    let text = s;
    let raw: string | null = null;
    let src: string | null = null;
    const sm = /\s*—\s*([^\s—]+)$/.exec(text);
    if (sm) { src = sm[1]; text = text.slice(0, sm.index); }
    const rm = /\(原因原文:(.+)\)$/.exec(text);
    if (rm) { raw = rm[1]; text = text.slice(0, rm.index); }
    return { text, raw, src };
  };
  const items = lines.filter((l) => /^[-*] /.test(l)).map((l) => l.slice(2));
  const others = lines.filter((l) => !/^[-*] /.test(l) && l.trim());
  return (
    <div className="max-h-[28rem] overflow-auto rounded-md border border-zinc-800 bg-zinc-950 p-3 text-xs leading-relaxed text-zinc-300">
      <ul className="list-disc space-y-0.5 pl-5">
        {items.map((l, i) => {
          const m = /^([A-Z_]+):(.*)$/.exec(l);
          if (!m) return <li key={i}>{renderInline(l)}</li>;
          const key = PHASE_I18N[m[1]];
          const { text, raw, src } = splitRaw(m[2]);
          const titleTxt = [m[1], raw, src].filter(Boolean).join(" ");
          return (
            <li key={i}>
              {/* S-4:title 恒原相位名(条件式两臂同值是空写法) */}
              <span className="font-medium text-zinc-200" title={m[1]}>{key ? t(key) : m[1]}</span>
              <span className="text-muted-foreground" title={titleTxt}>
                {" — "}{renderInline(text)}
                {src && <span className="font-mono"> — {src}</span>}
              </span>
            </li>
          );
        })}
      </ul>
      {others.length > 0 && (
        <p className="mt-1 whitespace-pre-line text-muted-foreground">{others.join("\n")}</p>
      )}
    </div>
  );
}

export default function OpsReportView({ name, text, onOpenPrecedent }: {
  name: string;
  text: string;
  onOpenPrecedent: (name: string) => void;
}) {
  const { t } = useI18n();
  const doc = useMemo(() => parseReport(text), [text]);
  const [rawOpen, setRawOpen] = useState(false);
  const [viewRaw, setViewRaw] = useState(false); // 「查看原始 Markdown」整页切换
  // 耗时单位词(S-1 入 i18n;fmtDur 是模块级纯函数,词由调用方供给)
  const durWords = { s: t("ops.report.durSec"), m: t("ops.report.durMin"), h: t("ops.report.durHour") };
  const info = nameInfo(name);
  const typeCn = info.type === "health" ? t("ops.pkgs.typeHealth") : info.type === "discover" ? t("ops.pkgs.typeDiscover") : null;
  // 详情状态(#961 修批第 2 条):门红 / 相位 failed → 失败(destructive);
  // 否则 = 标题三档词;推不出回落列表推桶(reportStatus 带 tier_hint(P1-3 修批:
  // 详情态与列表同词同推导),旧格式= ignore/look/ruling/unknown)。
  const status: ReportStatus = doc.gates.some((g) => !g.pass) || doc.steps.some((s) => s.status === "failed")
    ? "failed"
    : doc.tier != null && doc.tier in TIER_TO_STATUS
      ? TIER_TO_STATUS[doc.tier as keyof typeof TIER_TO_STATUS]
      : reportStatus({ name, headline: doc.headline, tier_hint: doc.tierHint });
  // 行内交互件:判例引用(*.md → 可点开)+ 工单 id(显尾段「…hex」,
  // title = 完整 id,#961 修批第 3 条;报告文件里写完整 id,页面缩显)。
  // 行内引用钮不补 24px 点击目标(主检出 OpsPackagesSection.tsx:41-42 原注,#836
  // 修批 S-2 主会话裁:WCAG 2.5.8 对句内目标豁免,加了会把正文行撑高)。
  const renderInline = (run: string) =>
    run.split(/(\d{4}-\d{2}-\d{2}-[A-Za-z0-9._-]+\.md|\d{4}-\d{2}-\d{2}-item-[0-9a-f]+)/).map((p, i) => {
      if (i % 2 === 0 || !p) return <span key={i}>{p}</span>;
      if (p.endsWith(".md")) {
        return (
          <button key={i} type="button" onClick={() => onOpenPrecedent(p)}
            className="font-mono text-emerald-400 underline decoration-emerald-500/40 underline-offset-2 transition-colors hover:text-emerald-300">
            {p}
          </button>
        );
      }
      const tail = p.replace(/^\d{4}-\d{2}-\d{2}-item-/, "");
      return <span key={i} className="font-mono" title={p}>…{tail}</span>;
    });

  if (viewRaw) {
    return (
      <div>
        <button
          type="button"
          onClick={() => setViewRaw(false)}
          className="mb-3 inline-flex h-7 items-center rounded-md border border-zinc-700 px-3 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {t("ops.report.viewHuman")}
        </button>
        <MarkdownDoc text={text} renderInline={renderInline} />
      </div>
    );
  }

  if (doc.kind === "early") {
    // 早期包降级:MarkdownDoc + 一行副注(只说一次,D-08)
    return (
      <div>
        <p className="mb-2 text-xs text-muted-foreground">{t("ops.report.oldNote")}</p>
        <MarkdownDoc text={text} renderInline={renderInline} />
      </div>
    );
  }

  return (
    <div>
      {/* 头部:标题收尾(G-07,D-07 无括号限定词)+ 状态点与状态词同排(D-14) */}
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h3 className="text-base font-semibold text-zinc-100">
          {typeCn ? `${typeCn} · ${info.clock ?? ""}` : (doc.headline ?? name)}
        </h3>
        <StatusChip status={status} />
        <CopyNameButton name={name} />
      </div>
      {doc.conclusion && (
        // 一句人话结论(title 留 headline 原文,G-04);标题与结论行不再重复
        <p className="mt-2 text-sm text-zinc-200" title={doc.headline ?? undefined}>{doc.conclusion}</p>
      )}
      {(doc.usage || doc.monthly || doc.durationMs != null) && (
        // 元数据网格:耗时/用量/成本/月度准入(spec §1.5)
        <dl className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {doc.durationMs != null && (
            <div className="flex gap-1"><dt>{t("ops.report.dur")}</dt><dd className="font-mono text-zinc-300" title={`${doc.durationMs} ms`}>{fmtDur(doc.durationMs, durWords)}</dd></div>
          )}
          {doc.usage && (
            <div className="flex gap-1">
              <dt>{t("ops.report.usage")}</dt>
              <dd className="font-mono text-zinc-300" title={`in ${doc.usage.input} · out ${doc.usage.output} · total ${doc.usage.total}`}>
                {t("ops.report.usageVals", { i: doc.usage.input, o: doc.usage.output, n: doc.usage.total })}
              </dd>
            </div>
          )}
          {doc.usage?.cost && (
            // #961 评审 P2-5:头部金额人话值(4 位小数),精确值进 title(G-04)
            <div className="flex gap-1"><dt>{t("ops.report.cost")}</dt><dd className="font-mono text-zinc-300" title={`¥${doc.usage.cost}`}>¥{cnyHuman(doc.usage.cost, 4)}</dd></div>
          )}
          {doc.monthly && (
            <div className="flex gap-1">
              <dt>{t("ops.report.monthly")}</dt>
              <dd className="font-mono text-zinc-300" title={`${doc.monthly.month} 已花 ¥${doc.monthly.spend} / 上限 ¥${doc.monthly.cap}`}>
                {t("ops.report.monthlyVals", { spent: cnyHuman(doc.monthly.spend, 3), cap: doc.monthly.cap })}
              </dd>
            </div>
          )}
        </dl>
      )}

      {/* 新格式:正文人话段(spec §1 段序,文件序逐字;旧格式无此段);
          「没做的检查/没做的」走 NotDoneList(相位名与原因分隔,#961 第 5 条);
          成本段不再单列(#961 第 7 条,头部元数据行已含) */}
      {doc.sections.map((s) => (
        <section key={s.heading} className="mt-4">
          <h3 className="text-sm font-semibold text-zinc-100">{s.heading}</h3>
          {s.heading === "没做的检查" || s.heading === "没做的" ? (
            <NotDoneList lines={s.lines} renderInline={renderInline} />
          ) : (
            <MarkdownDoc text={s.lines.join("\n").trim()} renderInline={renderInline} />
          )}
        </section>
      ))}

      {/* 这轮做了什么:旧格式才有(相位表换步骤列表;新格式相位沉原始记录) */}
      {doc.steps.length > 0 && (
        <section className="mt-4">
          <h3 className="text-sm font-semibold text-zinc-100">{t("ops.report.steps")}</h3>
          <ol className="mt-1">
            {doc.steps.map((s) => <StepLine key={s.name} s={s} />)}
          </ol>
        </section>
      )}

      {/* 门(两版共用):人话名 · 过/没过 · 人话数字(#961 第 4 条)+ 对照表四块 */}
      <GatesBlock doc={doc} type={info.type} />

      {/* 分型读数(旧格式正文才有;bullets 逐字) */}
      {doc.readings.length > 0 && (
        <section className="mt-4">
          <h3 className="text-sm font-semibold text-zinc-100">{t("ops.report.readings")}</h3>
          <ul className="mt-1 space-y-0.5 text-xs leading-relaxed text-zinc-300">
            {doc.readings.map((r, i) => {
              const m = /^([^:：]+)([:：])(.*)$/.exec(r);
              return (
                <li key={i}>
                  {m ? (<><strong className="font-medium text-zinc-100">{m[1]}</strong>{m[2]}{renderInline(m[3])}</>) : renderInline(r)}
                </li>
              );
            })}
          </ul>
        </section>
      )}

      {/* 原始记录(页底,缺省折叠):新格式 = 「## 原始记录」全文;旧格式 = 信封 JSON */}
      {doc.kind === "new" && doc.rawText && (
        <Collapse
          label={t("ops.report.raw", { n: doc.rawText.split("\n").length })}
          openLabel={t("ops.report.rawHide")}
          open={rawOpen} onToggle={() => setRawOpen((v) => !v)}>
          <MarkdownDoc text={doc.rawText} renderInline={renderInline} />
        </Collapse>
      )}
      {doc.kind === "legacy" && doc.envelopeJson && (
        <Collapse
          label={t("ops.report.rawJson", { n: doc.envelopeJson.split("\n").length })}
          openLabel={t("ops.report.rawJsonHide")}
          open={rawOpen} onToggle={() => setRawOpen((v) => !v)}>
          <pre className="overflow-x-auto rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs leading-relaxed whitespace-pre text-zinc-300">
            <code>{doc.envelopeJson}</code>
          </pre>
        </Collapse>
      )}
      <button
        type="button"
        onClick={() => setViewRaw(true)}
        className="mt-3 inline-flex h-6 items-center rounded-md border border-zinc-700 px-2 text-xs text-muted-foreground transition-colors hover:border-emerald-500/50 hover:text-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        {t("ops.report.viewRaw")}
      </button>
    </div>
  );
}
