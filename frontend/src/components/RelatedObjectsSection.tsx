import { useState } from "react";
import type { RelatedObjectRef, StixObjectRef } from "../api";
import { useI18n } from "../i18n";
// #1018(#678 刀 B):区块样式串改为按视图取色(原 DETAIL_BLOCK_SECTION 常量退役)。
// #1018 评审修批 P2-2:kind 随所在面板的种类走(调用方传,缺省 "ip" 兼容
// IpDetailPanel 侧)——非 IP 面板里本段不再是写死的 IP 绿条。
import { detailBlockSection } from "./detailBlockStyles";
import type { ResultKind } from "./resultKinds";

// #1017 Ransomware.live:详情面板的「关联对象」段(B3 §4.3)。这个面板当初
// 照 OpenCTI 可观察对象详情页做(ObservableDetailPanel.tsx 文件头);本段的
// 交互再照两处:
// - 列表怎么排:OpenCTI StixCyberObservableIndicators.jsx——小标题(某类关系
//   的名字)下一列列表,每行「类型标记 + 名字(可点)+ 浅色次要信息」;
// - 关系怎么分组:OpenCTI EntityStixCoreRelationshipsStixCyberObservable.tsx
//   的按方向 / 按关系类型分组(本机无存档,未读源码;按该描述实现,见
//   work-log-B3.md)。
// 与 OpenCTI 的差别(本项目裁剪):这些对象不是可查的键,点了不发起查询,
// 只打开发布者页面(新标签页);条目多走「展开全部」,不分页(数据一次全在
// 响应里)。数据来自面板展开时已调过的单键查询(lookupKeyCache),本组件
// 不发请求。

// 区块底样式 = 所在面板同款(detailBlockStyles.ts,#1017 修批 P2-2b 收拢)。

// 团伙描述截断:超过 120 字符截断加「…」,完整文字进 title
// (先例 = SourceDetailRow 的 comment 截断画法)。
const DESCRIPTION_MAX = 120;
// 技术与工具默认行数:超过出「展开全部」按钮(不做分页,数据一次全在响应里)。
const TECHNIQUES_PREVIEW = 12;

// external_references 里第一条指定 source_name 且带 http(s) url 的条目 →
// 链接地址;没有、或地址不是 http(s) 时返回 null(不自己拼网址;做链接
// 前查协议,P2-3,与 SourceDetailRow.extraHref 同规)。
function refUrl(o: StixObjectRef, sourceName: string): string | null {
  // r && typeof r === "object":防御后端老版本或别的源原样带的非对象元素
  // (#1017 终审 P2-5b)——find 回调先验形状再取字段。
  const found = o.external_references.find(
    (r) => r && typeof r === "object" && r.source_name === sourceName && r.url);
  return found?.url && /^https?:\/\//.test(found.url) ? found.url : null;
}

// mitre-attack 引用(带编号的才算):ATT&CK 群组 / 技术编号 chip 的来源;
// url 同样过 ^https?:// 才保留(P2-3),否则 chip 退成纯文字。
function mitreRef(o: StixObjectRef): { external_id: string; url?: string } | null {
  const found = o.external_references.find(
    (r) => r && typeof r === "object" && r.source_name === "mitre-attack" && typeof r.external_id === "string");
  const url = found?.url && /^https?:\/\//.test(found.url) ? found.url : undefined;
  return found && found.external_id ? { external_id: found.external_id, url } : null;
}

const MITRE_CHIP =
  "rounded bg-zinc-700/40 px-1 py-px font-mono text-zinc-300 transition-colors hover:text-sky-400";

// MITRE 编号 chip:带 http(s) url 时是链接(新标签页),没有就纯文字
// (P2-2a:链接版与纯文字版两处逐字拷贝收拢成一处)。
function MitreChip({ mitre }: { mitre: { external_id: string; url?: string } }) {
  return mitre.url ? (
    <a href={mitre.url} target="_blank" rel="noopener" className={MITRE_CHIP} title="MITRE ATT&CK">
      [{mitre.external_id}]
    </a>
  ) : (
    <span className="rounded bg-zinc-700/40 px-1 py-px font-mono text-zinc-400">[{mitre.external_id}]</span>
  );
}

function GroupRow({ o }: { o: StixObjectRef }) {
  const { t } = useI18n();
  const url = refUrl(o, "ransomware.live");
  const mitre = mitreRef(o);
  const aliases = o.aliases.filter(Boolean);
  const year = o.first_seen ? o.first_seen.slice(0, 4) : null;
  return (
    <div>
      <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
        {url ? (
          <a href={url} target="_blank" rel="noopener" className="text-sky-400 hover:underline">{o.name}</a>
        ) : (
          <span className="text-zinc-100">{o.name}</span>
        )}
        {aliases.length > 0 && (
          <span className="text-muted-foreground">
            {t("result.relatedObjects.aliases")}: {aliases.join(", ")}
          </span>
        )}
        {year && (
          <span className="text-muted-foreground">
            {t("result.relatedObjects.firstSeen")} {year}
          </span>
        )}
        {mitre && <MitreChip mitre={mitre} />}
      </div>
      {o.description && (
        <div className="text-muted-foreground" title={o.description}>
          {o.description.length > DESCRIPTION_MAX ? o.description.slice(0, DESCRIPTION_MAX) + "…" : o.description}
        </div>
      )}
    </div>
  );
}

function TechniqueRow({ o }: { o: StixObjectRef }) {
  const { t } = useI18n();
  const mitre = mitreRef(o);
  const url = mitre?.url ?? null;
  return (
    <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
      {o.stix_type === "tool" && (
        <span className="rounded bg-sky-800/40 px-1 py-px text-sky-300">{t("result.relatedObjects.tool")}</span>
      )}
      {mitre && <MitreChip mitre={mitre} />}
      {url ? (
        <a href={url} target="_blank" rel="noopener" className="text-sky-400 hover:underline">{o.name}</a>
      ) : (
        <span className="text-zinc-300">{o.name}</span>
      )}
    </div>
  );
}

export function RelatedObjectsSection({ objects, kind = "ip" }: {
  objects: RelatedObjectRef[];
  // 所在面板的种类(修批 P2-2):非 IP 面板传自己的种类,色条随面板取色;
  // 缺省 "ip"(IpDetailPanel 侧不传)
  kind?: ResultKind;
}) {
  const { t } = useI18n();
  const [showAllTechniques, setShowAllTechniques] = useState(false);
  const SECTION = detailBlockSection(kind);
  // 按 relationship_type 分三组(闭集 = design.md §5;组内次序照后端给的来,
  // 不重排——发布者顺序即原始文件顺序,证据不重排)。
  const groups = objects.filter((o) => o.relationship_type === "indicates");
  const techniques = objects.filter((o) => o.relationship_type === "uses");
  const lineage = objects.filter((o) => o.relationship_type === "derived-from");
  if (groups.length === 0 && techniques.length === 0 && lineage.length === 0) return null;

  const visibleTechniques = showAllTechniques ? techniques : techniques.slice(0, TECHNIQUES_PREVIEW);

  return (
    <div className={SECTION}>
      <span className="text-xs font-medium text-zinc-300">{t("result.relatedObjects.title")}</span>
      <div className="ml-3 mt-1 space-y-2 text-xs">
        {/* 团伙(indicates):每组独立出,某组没有条目就不出 */}
        {groups.length > 0 && (
          <div>
            <div className="text-muted-foreground">{t("result.relatedObjects.group")}</div>
            <div className="mt-0.5 space-y-1.5">
              {groups.map((g) => (
                <GroupRow key={g.relationship_id ?? g.object.stix_id} o={g.object} />
              ))}
            </div>
          </div>
        )}

        {/* 攻击技术与工具(uses):小标题带条数;默认前 12 行,超出可展开 */}
        {techniques.length > 0 && (
          <div>
            <div className="text-muted-foreground">
              {t("result.relatedObjects.techniques", { n: techniques.length })}
            </div>
            <div className="mt-0.5 space-y-1">
              {visibleTechniques.map((u) => (
                <TechniqueRow key={u.relationship_id ?? u.object.stix_id} o={u.object} />
              ))}
            </div>
            {techniques.length > TECHNIQUES_PREVIEW && (
              <button
                type="button"
                aria-expanded={showAllTechniques}
                onClick={() => setShowAllTechniques((v) => !v)}
                className="mt-0.5 min-h-6 text-muted-foreground hover:text-zinc-400"
              >
                {showAllTechniques ? "▾" : "▸"}{" "}
                {t(showAllTechniques ? "result.relatedObjects.collapse" : "result.relatedObjects.showAll", {
                  n: techniques.length,
                })}
              </button>
            )}
          </div>
        )}

        {/* 改名与承继(derived-from):out = 承继自,in = 后继 */}
        {lineage.length > 0 && (
          <div className="space-y-0.5">
            {lineage.map((l) => {
              const url = refUrl(l.object, "ransomware.live");
              const name = url ? (
                <a href={url} target="_blank" rel="noopener" className="text-sky-400 hover:underline">{l.object.name}</a>
              ) : (
                <span className="text-zinc-300">{l.object.name}</span>
              );
              return (
                // key 带方向(P2-6):同一条改名关系在前后两个团伙两头各登记
                // 一次、用同一个关系 id(B1 建索引,ransomware_live.py 两头
                // 入表),不带方向会出重复 key。
                <div key={`${l.direction}-${l.relationship_id ?? l.object.stix_id}`}>
                  <span className="text-muted-foreground">
                    {t(l.direction === "in" ? "result.relatedObjects.lineageTo" : "result.relatedObjects.lineageFrom")}{" "}
                  </span>
                  {name}
                </div>
              );
            })}
          </div>
        )}

        {/* 许可署名:中英文同一串原文(design.md §6;文案不走翻译差异) */}
        <div>
          <a href="https://www.ransomware.live" target="_blank" rel="noopener" className="text-sky-400 hover:underline">
            {t("result.relatedObjects.source")}
          </a>
        </div>
      </div>
    </div>
  );
}
