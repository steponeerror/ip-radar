import type { ClassificationAssessment } from "../api";
import {
  classLabel, verdictLabelKey, VERDICT_STYLE, confTextColor,
} from "./threatDisplay";
import { AlgorithmIcon } from "./AlgorithmIcon";
import { useI18n } from "../i18n";
import { SourceDetailRow } from "./SourceDetailRow";

export function ClassificationBlock({ type, ca }: { type: string; ca: ClassificationAssessment }) {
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
        <span className={`text-xs ${confTextColor(ca.confidence)}`}>{ca.confidence}</span>
        {/* #854:emoji 算法标记换 AlgorithmIcon(lucide 线性图标 + 两语算法名) */}
        <AlgorithmIcon algo={ca.algorithm} />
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
            <span key={m} className="rounded bg-purple-500/10 px-1 py-px text-xs text-purple-400 font-mono">{m}</span>
          ))}
        </div>
      )}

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
