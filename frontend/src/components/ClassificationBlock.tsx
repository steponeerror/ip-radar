import type { ClassificationAssessment } from "../api";
import {
  classLabel, verdictLabelKey, VERDICT_STYLE, confTextColor,
} from "./threatDisplay";
import { AlgorithmIcon } from "./AlgorithmIcon";
import { useI18n } from "../i18n";
import { SourceDetailRow } from "./SourceDetailRow";
import { isFamilyEntry } from "./reverseLookup";

// 详情增量汇总行(ADR 0027 决策 5,设计稿 §5.1 方案 1):逐源行之上一条,归一家族
// 词元 chips(与上方 malware_names 家族 chip 同样式)+「首见 — 末见」(到天,任一缺
// 则只显另一头)。三键由后端 _detail_summary.summarize_details 一处算,前端只读;
// 两头都缺且无家族 → 整行不渲染。逐源行照旧(#869「威胁明细是证据清单,不压」);
// 前端 familyShort 的 8 前缀表与后端词元表并不并(主会话裁定 2026-12-06,逐源行
// familyShort 行为本票不动)。默认不折叠 ≥4 源组(主会话裁定 2026-12-06)。
function DetailSummaryLine({ ca }: { ca: ClassificationAssessment }) {
  const { t } = useI18n();
  const families = ca.detail_families ?? [];
  const first = ca.detail_first_seen ?? null;
  const last = ca.detail_last_seen ?? null;
  if (families.length === 0 && !first && !last) return null;
  return (
    <div className="ml-3 mt-1 flex flex-wrap items-center gap-x-1 gap-y-0.5 text-xs">
      {families.length > 0 && (
        <>
          <span className="text-muted-foreground">{t("classification.summaryFamilies")}</span>
          {families.map((f) => (
            <span key={f} className="rounded bg-purple-500/10 px-1 py-px font-mono text-purple-400">{f}</span>
          ))}
        </>
      )}
      {(first || last) && (
        <span className="text-muted-foreground">
          {families.length > 0 && " · "}{t("classification.summaryFirstLast")}{" "}
          {first && <span className="text-zinc-300">{first.slice(0, 10)}</span>}
          {first && last && " — "}
          {last && <span className="text-zinc-300">{last.slice(0, 10)}</span>}
        </span>
      )}
    </div>
  );
}

export function ClassificationBlock({ type, ca, onFamilyNameClick, openFamilyName, familySectionId }: {
  type: string;
  ca: ClassificationAssessment;
  // #1033 K3:传了才把家族名 chip 变成切换按钮(反查入口);不传(IP 面板)
  // 与原来完全一样,全是 span。排除名单里的名字(unknown / unknown_loader,
  // 与 _revindex.py FAMILY_EXCLUDED 一致)不进反查索引,不变成按钮。
  onFamilyNameClick?: (name: string) => void;
  // 面板当前开着的家族名(chip 的 aria-pressed)+ 家族段 id(aria-controls);
  // 与 onFamilyNameClick 同源传进,任务书 4.4 只列了回调 prop,这两项是
  // 4.5 的 chip 切换语义(aria-pressed / aria-controls)落地所必需。
  openFamilyName?: string | null;
  familySectionId?: string;
}) {
  const { t } = useI18n();
  return (
    <div>
      <div className="flex items-center gap-1.5 flex-wrap">
        {/* #842 H3:检出点原是无文字装饰节点,读屏拿不到状态;补 sr-only 文字,
            点本身纯视觉不加 aria-hidden(空节点读屏本就不念,标注反而多余)。 */}
        <span className={`inline-block h-1.5 w-1.5 rounded-full ${ca.detected ? "bg-orange-400" : "bg-zinc-600"}`} />
        <span className="sr-only">{ca.detected ? t("classification.detected") : t("classification.notDetected")}</span>
        <span className="text-xs text-zinc-400 font-medium">{classLabel(type, t)}</span>
        <span className={`rounded px-1 py-px text-xs font-medium ${VERDICT_STYLE[ca.verdict] ?? VERDICT_STYLE.informational}`}>
          {t(verdictLabelKey(ca.verdict))}
        </span>
        {/* #1041:哈希组不打分(confidence null、algorithm "none")——数字与算法图标整段不渲染
            (AlgorithmIcon 遇不认识的算法名会原样显示成灰字;confTextColor(null) 会走红分支,
            所以不是只藏数字) */}
        {ca.confidence !== null && (
          <span className={`text-xs ${confTextColor(ca.confidence)}`}>{ca.confidence}</span>
        )}
        {ca.confidence !== null && <AlgorithmIcon algo={ca.algorithm} />}
        {ca.corroborated && (
          <span className="text-xs text-amber-400" title={t("common.corroboratedTitle")}>{t("common.corroborated")}</span>
        )}
        {ca.has_archive && (
          // #842:text-amber-500/90 浅色 2.73:1 不过线,amber-400 浅色 6.05、深色也随存档徽标
          // amber-500/90→amber-400 换色(评审修批 S-3 改准:旧注「浅色 4.81、深色不变」失实),双轨过 4.5:1
          <span className="text-xs text-amber-400" title={t("common.archiveTooltip")}>
            {t("common.archiveBadge")}
          </span>
        )}
        {ca.verdict_conflict && (
          <span className="text-xs text-red-400" title={t("common.conflictTitle")}>{t("common.conflict")}</span>
        )}
        {ca.reporter_total > 0 && (
          <span className="text-xs text-muted-foreground">·{t("classification.reporters", { n: ca.reporter_total })}</span>
        )}
      </div>

      {ca.malware_names.length > 0 && (
        <div className="ml-3 mt-1 flex flex-wrap gap-1">
          {ca.malware_names.map((m) => (
            onFamilyNameClick && isFamilyEntry(m) ? (
              // 切换按钮:点开 = 面板末尾出家族反查段,再点收起(aria-pressed);
              // chip 用的仍是原串——端点要求原串一字不差,归一词元(detail_families)不可点
              <button
                key={m}
                type="button"
                aria-pressed={openFamilyName === m}
                aria-controls={openFamilyName === m ? familySectionId : undefined}
                title={t("result.reverse.familyChip.title")}
                onClick={() => onFamilyNameClick(m)}
                // 高度照 ResultTable.tsx:560-564 的 24px 点击地板做法(inline-flex
                // min-h-6 -my-1 items-center);悬停 / 开着加底色变化(修批 P2-5:
                // 原先和不可点的 unknown span 一模一样,只能靠 aria-pressed 分),
                // 文字色不动(purple-400 已全局覆写为 #7e22ce,对比度门扫过),
                // 只调底色透明度最不容易把已调校的对比度打折
                className="inline-flex min-h-6 -my-1 items-center rounded bg-purple-500/10 px-1 py-px text-xs text-purple-400 font-mono transition-colors hover:bg-purple-500/25 aria-pressed:bg-purple-500/25 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
              >{m}</button>
            ) : (
              <span key={m} className="rounded bg-purple-500/10 px-1 py-px text-xs text-purple-400 font-mono">{m}</span>
            )
          ))}
        </div>
      )}

      {/* 汇总行在逐源行之上;details 为空(无逐源记录)时汇总键仍可能在场(存档
          章观测同例计入汇总,评审 #948 S-5),所以独立于 details.length 渲染 */}
      <DetailSummaryLine ca={ca} />
      {(ca.same_publisher ?? []).map((g) => (
        <div key={g.publisher} className="ml-3 mt-1 text-xs text-muted-foreground">
          {t("classification.samePublisher", { sources: g.sources.join(", "), publisher: g.publisher })}
        </div>
      ))}
      {ca.details.length > 0 && (
        <div className="ml-3 mt-1 space-y-1">
          {ca.details.map((d, idx) => (
            <SourceDetailRow key={`${d.source}#${idx}`} detail={d} />
          ))}
        </div>
      )}
    </div>
  );
}
