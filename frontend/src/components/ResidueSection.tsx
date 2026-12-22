import { useCallback, useEffect, useState } from "react";
import { useI18n } from "../i18n";
import { Modal } from "./Modal";
import { getResidue, purgeResidue, isUnauthorized, type ResidueList, type ResidueItem } from "../api";

// 已移除源留下的数据(#1799 单元 2,design-T5 B/D 节):来源页末尾一节,
// 列出「不在注册表里但库族还在盘上」的源文件名,管理员逐个确认后清盘。
// 缺省只列不删:页面只有确认框这一道闸,服务端在执行时还会现过四道闸
// (purge_residue),客户端传上来的条目清单不存在——删除集合永远由服务端
// purge_targets 现算。enabled 为假或清单为空 → 整节不渲染(design-T5 E 节:
// 页面不自己判断演示模式,只看 enabled);例外:带「已清盘/失败」提示或
// 载入失败错误时仍出节、只退节头与列表(r2 N1/N2,见守卫处注释)。

interface ResidueSectionProps {
  /** 401 = 会话失效,交给来源页踢回登录页(isUnauthorized 统一判定,#486)。 */
  onUnauthorized: () => void;
  /** 来源页改它就重拉清单(T4b 移除成功后 +1)。 */
  refreshKey: number;
  /** 最近一次移除的源名;提示行只在节内且清单有残留时出现
   *  (review-1799-u2-r2 N1:节不渲染时什么都不渲染,否则「有提示没清盘钮」;
   *  清单空 = 服务端说没有残留,前端没有「数据还在盘上」的证据)。 */
  lastName?: string | null;
}

// 人类可读字节(B/KB/MB/GB/TB,一位小数,整数不带 .0);F3 断言锚点。
function formatBytes(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u += 1;
  }
  const s = u === 0 ? String(v) : v.toFixed(1).replace(/\.0$/, "");
  return `${s} ${units[u]}`;
}

export default function ResidueSection({ onUnauthorized, refreshKey, lastName }: ResidueSectionProps) {
  const { t } = useI18n();
  const [list, setList] = useState<ResidueList | null>(null);
  const [confirmFor, setConfirmFor] = useState<ResidueItem | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const fetchList = useCallback(async () => {
    try {
      const data = await getResidue();
      setList(data);
    } catch (e) {
      if (isUnauthorized(e)) { onUnauthorized(); return; }
      setError(e instanceof Error ? e.message : t("sources.residue.purgeFailed"));
    }
  }, [onUnauthorized, t]);

  // 挂载与 refreshKey 变化都重拉;fetchList 体里有 setState(await 之后),
  // 同页 OpsNotifySection 的 load() 同款豁免(set-state-in-effect 误报)。
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void fetchList();
  }, [fetchList, refreshKey]);

  // review-1799-u2 P1-2:新一次移除重拉清单时,上一轮的「已清盘/失败」提示
  // 不许留着(否则旧提示会重新出现在新一节的顶部)。
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setInfo(null);
    setError(null);
  }, [refreshKey]);

  const hasItems = list != null && list.enabled && list.residue.length > 0;
  // 节不渲染的路(r2 N1:节不渲染就什么都不渲染,lastName 提示行不许单独出现,
  // 否则「有提示没清盘钮」):清单还没到且无错误(r2 N2:载入失败要在节里显出来)、
  // 开关关、清单空且无提示无错误。其余形态(空清单带提示/错误、载入失败带错误)
  // 都出节,节头与列表退场(review P1-2:管理员得分得清「干净」和「没拿到数据」;
  // error/info 非空就不退场,P2-C 的「开关中途关掉后清盘 403」也由此留在节里)。
  if (
    (list == null && error == null) ||
    (list != null && (!list.enabled || !hasItems) && info == null && error == null)
  ) {
    return null;
  }
  const hintLine = lastName == null || !hasItems ? null : (
    <p role="note" className="text-xs text-amber-400">
      {t("sources.residue.stillOnDisk", { name: lastName })}
    </p>
  );

  const purgeConfirmed = async () => {
    if (!confirmFor || busy) return;
    setBusy(true);
    setError(null);
    setInfo(null);
    try {
      const result = await purgeResidue(confirmFor.name, true);
      setInfo(t("sources.residue.purged", { size: formatBytes(result.total_bytes) }));
      setConfirmFor(null);
      await fetchList();
    } catch (e) {
      if (isUnauthorized(e)) { onUnauthorized(); return; }
      setError(e instanceof Error ? e.message : t("sources.residue.purgeFailed"));
      setConfirmFor(null);
      await fetchList();
    } finally {
      setBusy(false);
    }
  };

  const totalBytes = hasItems ? list.residue.reduce((a, r) => a + r.total_bytes, 0) : 0;
  return (
    <section
      aria-label={
        hasItems
          ? t("sources.residue.title", { count: list.residue.length, size: formatBytes(totalBytes) })
          : t("sources.residue.title", { count: 0, size: formatBytes(0) })
      }
      className="rounded-lg border border-zinc-700 bg-zinc-800/50 px-4 py-3 text-sm text-zinc-200"
    >
      {hintLine}
      {hasItems && (
        <>
          <h3 className="text-base font-semibold">
            {t("sources.residue.title", { count: list.residue.length, size: formatBytes(totalBytes) })}
          </h3>
          {/* 固定说明(design-T5 风险 6:哈希留档按源名存、清盘按源文件名,接口算不出
              每行留档状态,只给一句页面用语;键已登记 copy sync,review P1-4)。 */}
          <p className="mt-1 text-xs text-muted-foreground">{t("sources.residue.note")}</p>
        </>
      )}

      {error != null && (
        <p role="alert" className="mt-2 text-xs text-red-400">{error}</p>
      )}
      {info != null && (
        <p role="status" className="mt-2 text-xs text-emerald-400">{info}</p>
      )}

      {hasItems && (
        <ul className="mt-2 space-y-1 font-mono text-xs">
          {list.residue.map((r) => (
            <li key={r.name} className="flex items-center justify-between gap-3">
              <span>{r.name}</span>
              <span className="text-muted-foreground">
                {t("sources.residue.entries", { n: r.entries.length })} · {formatBytes(r.total_bytes)}
              </span>
              <button
                type="button"
                disabled={busy}
                onClick={() => { setConfirmFor(r); setError(null); setInfo(null); }}
                className="rounded-md border border-zinc-700 px-2 py-0.5 text-xs text-zinc-200 transition-colors hover:bg-zinc-800 disabled:opacity-40"
              >
                {t("sources.residue.purge")}
              </button>
            </li>
          ))}
        </ul>
      )}

      {/* 清盘确认(design-T5 C 节):危险确认框,initialFocus="title" 焦点落标题
          (回车不误删,#839 B2);动作钮(children)在上,Modal 关闭钮收尾,
          照 OpsNotifySection 删除确认框的既有形态。标题 = 源文件名,正文逐条
          列将删的条目和大小;真正删什么由服务端执行时现算。 */}
      <Modal
        open={confirmFor != null}
        title={confirmFor ? confirmFor.name : ""}
        onClose={() => { if (!busy) setConfirmFor(null); }}
        initialFocus="title"
      >
        <p>{t("sources.residue.confirmBody")}</p>
        <ul className="mt-1 space-y-0.5 font-mono text-xs">
          {confirmFor?.entries.map((e) => (
            <li key={e.path}>
              {e.path} — {formatBytes(e.bytes)}
            </li>
          ))}
        </ul>
        <button
          type="button"
          disabled={busy}
          onClick={purgeConfirmed}
          className="mt-3 rounded-md bg-red-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-red-600 active:scale-[0.98] disabled:opacity-40"
        >
          {t("sources.residue.confirmYes")}
        </button>
      </Modal>
    </section>
  );
}
