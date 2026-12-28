import { useEffect, useState } from "react";
import { useI18n } from "../i18n";
import {
  countExportIps,
  exportUrl,
  getExportStatus,
  getSources,
  isUnauthorized,
  type ExportIpFilters,
  type ExportStatus,
  type SourceInfo,
} from "../api";
import { classLabel } from "../components/threatDisplay";

// IP 清单的类别复选集(设计稿 7.2:14 个威胁类别 = CLASS_KEYS 的威胁子集;
// 资产类 tor/proxy/hosting/vpn 与词表空位不进导出筛选)。
const EXPORT_CLASSES = [
  "c2_server", "botnet_cc", "scanner", "brute_force", "malware", "malware_distribution",
  "infected_system", "exploit", "phishing", "ddos", "blacklist", "abuse_reports",
  "spam", "other",
] as const;

// IP 清单的来源 = 威胁类、有判定类别声明、非私源、启用(设计稿 7.2;
// 后端 _export_eligible_sources 同一口径:/api/sources 返回全部已发现的源,
// 停用的源带 enabled:false 也在其中,后端导出词表只认启用的)
function ipExportSources(sources: SourceInfo[]): SourceInfo[] {
  return sources.filter((s) => s.enabled && s.category === "threat" && s.classification_type != null && !s.private);
}

// 键清单的来源 = 非私源、启用、声明带所选键型(后端 key_source_names 同一口径)
function keyExportSources(sources: SourceInfo[], keyType: "domain" | "url" | "hash"): SourceInfo[] {
  return sources.filter((s) => s.enabled && !s.private && (s.key_types ?? []).includes(keyType));
}

function splitList(text: string): string[] {
  return text.split(",").map((x) => x.trim()).filter((x) => x !== "");
}

// ISO 时间串 → 本地可读(与 KeysSection 同一写法)
const fmtTime = (iso: string | null): string => (iso ? new Date(iso).toLocaleString() : "");

// 「值 → 文案键」查表(评审 F9/OCR-2146-4 的可读性顺手改,替代内联三元)
const FAMILY_LABEL_KEYS = { all: "export.family.all", 4: "export.family.ipv4", 6: "export.family.ipv6" } as const;
const KEY_TYPE_LABEL_KEYS = { domain: "export.keyType.domain", url: "export.keyType.url", hash: "export.keyType.hash" } as const;

export default function ExportPage({ onUnauthorized }: { onUnauthorized: () => void }) {
  const { t } = useI18n();
  const [status, setStatus] = useState<ExportStatus | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [sources, setSources] = useState<SourceInfo[] | null>(null);
  // IP 表单状态
  const [classes, setClasses] = useState<string[]>([]);
  const [minConfidence, setMinConfidence] = useState(0);
  const [minSources, setMinSources] = useState(1);
  const [countryText, setCountryText] = useState("");
  const [asnText, setAsnText] = useState("");
  const [family, setFamily] = useState<"all" | "4" | "6">("all");
  const [includeCidr, setIncludeCidr] = useState(false);
  const [format, setFormat] = useState<"txt" | "csv">("txt");
  const [allIpSources, setAllIpSources] = useState(true);
  const [pickedIpSources, setPickedIpSources] = useState<string[]>([]);
  // 键表单状态
  const [keyType, setKeyType] = useState<"domain" | "url" | "hash">("domain");
  const [pickedKeySources, setPickedKeySources] = useState<string[]>([]);
  // 行数(点了「查看行数」才有;有行数才给下载直链)。存的时候带上算它时的
  // 筛选键(F1:筛选一变,旧行数与下载链接一起作废 —— 派生值比对,不用
  // useEffect 清 state,同 ErrorBoundary 的 render-time adjust 先例)
  const [countEntry, setCountEntry] = useState<{ key: string; data: { table_date: string; rows: number } } | null>(null);
  const [counting, setCounting] = useState(false);
  const [countError, setCountError] = useState<string | null>(null);

  // 进页面拉一次状态与来源;不轮询(任务书:状态只在进页面时拉一次)
  useEffect(() => {
    let live = true;
    (async () => {
      try {
        const [st, srcs] = await Promise.all([getExportStatus(), getSources()]);
        if (!live) return;
        setStatus(st);
        setSources(srcs);
      } catch (e) {
        if (!live) return;
        if (isUnauthorized(e)) { onUnauthorized(); return; }
        setStatusError(e instanceof Error ? e.message : t("export.loadFailed"));
      }
    })();
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const available = status?.available === true;
  const geoFilled = status?.table?.geo?.state === "filled";
  // 筛选键(F1):存行数时带上,变了 = 旧行数作废。format 不进键——换格式不需要重数
  const ipFilterKey = JSON.stringify([
    classes, minConfidence, minSources, countryText, asnText,
    family, includeCidr, allIpSources, pickedIpSources,
  ]);
  const count = countEntry?.key === ipFilterKey ? countEntry.data : null;
  // F2:后端把「不传 sources」当全部源,零勾选语义必须在页面拦
  const ipSourcesEmpty = !allIpSources && pickedIpSources.length === 0;

  const ipFilters = (): ExportIpFilters => ({
    classes,
    minConfidence,
    minSources,
    sources: allIpSources ? [] : pickedIpSources,
    country: splitList(countryText),
    asn: splitList(asnText),
    family,
    includeCidr,
  });

  const onCount = async () => {
    // R3-6:计数进行中改筛选时,过期请求的失败不能写进新筛选下的红字
    const key = ipFilterKey;
    setCounting(true);
    setCountEntry(null);
    setCountError(null);
    try {
      setCountEntry({ key, data: await countExportIps(ipFilters()) });
    } catch (e) {
      if (isUnauthorized(e)) { onUnauthorized(); return; }
      if (key === ipFilterKey) {
        setCountError(e instanceof Error ? e.message : t("export.countFailed"));
      }
    } finally {
      setCounting(false);
    }
  };

  const ipSourceList = ipExportSources(sources ?? []);
  const keySourceList = keyExportSources(sources ?? [], keyType);

  // 状态行文案(设计稿 7.2:没有表 / 进行中 / 上一轮失败 / 正常四种样子;
  // F3b:扫描中 / 上一轮失败不要求有表——失败夜 read_status 回 available:false
  // 也照出,F3a:geo 提示只在真有表时出)
  const lastAttempt = status?.last_attempt ?? null;
  const scanning = lastAttempt != null && lastAttempt.finished_at == null;
  const lastFailed = lastAttempt != null && lastAttempt.finished_at != null && !lastAttempt.ok;
  const lastOk = lastAttempt != null && lastAttempt.finished_at != null && lastAttempt.ok;

  // 状态行拆成早返回(评审 F3b 顺手项:消掉大三元分支)
  const renderStatus = () => {
    if (statusError != null) {
      return <p className="mt-2 text-red-400">{statusError}</p>;
    }
    if (status === null) {
      return <p className="mt-2 text-muted-foreground">…</p>;
    }
    return (
      <div className="mt-2 space-y-1">
        {/* F8:status.json 坏了后端回 error;「读不到」不能说成「没有」 */}
        {status.error && (
          <p className="text-red-400">{status.error}</p>
        )}
        {!status.available && <p>{t("export.noTable")}</p>}
        {scanning && (
          <p>
            {t("export.scanRunning")}
            {lastAttempt != null && <span className="text-muted-foreground"> · {t("export.startedAt", { time: fmtTime(lastAttempt.started_at) })}</span>}
          </p>
        )}
        {lastFailed && (
          <p className="text-amber-400">
            {t("export.lastFailed", { reason: lastAttempt?.error ?? "" })}
          </p>
        )}
        {status.available && status.table != null && (
          <p>
            {t("export.tableDate", { date: status.table.date })}
            {status.counts != null && (
              <span className="text-muted-foreground">
                {" · "}{t("export.counts", { units: status.counts.units, malicious: status.counts.malicious })}
              </span>
            )}
          </p>
        )}
        {/* F8:上一轮成功 → 那次扫描的开始 / 结束时间 */}
        {lastOk && lastAttempt != null && (
          <p className="text-muted-foreground">
            {t("export.lastScanTimes", { start: fmtTime(lastAttempt.started_at), end: fmtTime(lastAttempt.finished_at) })}
          </p>
        )}
        {/* F8:retained[1] 在 → 上一份日期 */}
        {status.retained.length > 1 && (
          <p className="text-muted-foreground">{t("export.prevTable", { date: status.retained[1] })}</p>
        )}
        <p className="text-muted-foreground">{t("export.retained", { count: status.retained.length })}</p>
      </div>
    );
  };

  const toggleFrom = (list: string[], name: string, on: boolean): string[] =>
    on ? (list.includes(name) ? list : [...list, name]) : list.filter((x) => x !== name);

  return (
    <div className="space-y-8">
      <h2 className="text-lg font-semibold text-zinc-100">{t("export.heading")}</h2>

      {/* 状态行 */}
      <section aria-label={t("export.statusTitle")} className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-4 text-sm text-zinc-300">
        <p className="font-medium text-zinc-100">{t("export.statusTitle")}</p>
        {renderStatus()}
      </section>

      {/* 第一块:IP 清单 */}
      <section aria-label={t("export.ipsHeading")} className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
        <h3 className="text-base font-semibold text-zinc-100">{t("export.ipsHeading")}</h3>
        <p className="mt-1 text-xs text-muted-foreground">{t("export.selfUse")}</p>
        <div className="mt-4 space-y-4 text-sm text-zinc-300">
          <fieldset>
            <legend className="text-xs text-muted-foreground">{t("export.classes")}</legend>
            <div className="mt-1 grid grid-cols-2 gap-x-4 gap-y-1 sm:grid-cols-3">
              {EXPORT_CLASSES.map((c) => (
                <label key={c} className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={classes.includes(c)}
                    onChange={(e) => setClasses(toggleFrom(classes, c, e.target.checked))}
                    className="h-4 w-4 accent-emerald-500"
                  />
                  <span>{classLabel(c, t)}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <div className="flex flex-wrap gap-4">
            <label className="flex items-center gap-2">
              <span className="text-xs text-muted-foreground">{t("export.minConfidence")}</span>
              <input
                type="number" min={0} max={100} value={minConfidence}
                // R3-6:手敲超范围值钳到 0..100,免得把后端 422 的原始报错当红字显示
                onChange={(e) => setMinConfidence(Math.min(100, Math.max(0, Number(e.target.value))))}
                className="w-20 rounded border border-zinc-700 bg-zinc-950 px-2 py-1"
              />
            </label>
            <label className="flex items-center gap-2">
              <span className="text-xs text-muted-foreground">{t("export.minSources")}</span>
              <input
                type="number" min={1} value={minSources}
                onChange={(e) => setMinSources(Math.max(1, Number(e.target.value)))}
                className="w-20 rounded border border-zinc-700 bg-zinc-950 px-2 py-1"
              />
            </label>
          </div>
          <div className="flex flex-wrap gap-4">
            <label className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{t("export.country")}</span>
              <input
                type="text" value={countryText} disabled={!geoFilled}
                onChange={(e) => setCountryText(e.target.value)}
                className="w-48 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 disabled:opacity-50"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{t("export.asn")}</span>
              <input
                type="text" value={asnText} disabled={!geoFilled}
                onChange={(e) => setAsnText(e.target.value)}
                className="w-48 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 disabled:opacity-50"
              />
            </label>
          </div>
          {status != null && available && !geoFilled && (
            <p className="text-xs text-amber-400">{t("export.geoUnavailable")}</p>
          )}
          <fieldset>
            <legend className="text-xs text-muted-foreground">{t("export.family")}</legend>
            <div className="mt-1 flex gap-4">
              {(["all", "4", "6"] as const).map((f) => (
                <label key={f} className="flex items-center gap-2">
                  <input
                    type="radio" name="export-family" checked={family === f}
                    onChange={() => setFamily(f)}
                    className="h-4 w-4 accent-emerald-500"
                  />
                  <span>{t(FAMILY_LABEL_KEYS[f])}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <label className="flex items-center gap-2">
            <input
              type="checkbox" role="switch" checked={includeCidr}
              onChange={(e) => setIncludeCidr(e.target.checked)}
              className="h-4 w-4 accent-emerald-500"
            />
            <span>{t("export.includeCidr")}</span>
          </label>
          <fieldset>
            <legend className="text-xs text-muted-foreground">{t("export.format")}</legend>
            <div className="mt-1 flex gap-4">
              {(["txt", "csv"] as const).map((f) => (
                <label key={f} className="flex items-center gap-2">
                  <input
                    type="radio" name="export-format" checked={format === f}
                    onChange={() => setFormat(f)}
                    className="h-4 w-4 accent-emerald-500"
                  />
                  <span>{f}</span>
                </label>
              ))}
            </div>
          </fieldset>
          {/* 来源:全部源开关 + 逐源勾选(照 KeysSection 的做法) */}
          <label className="flex items-center gap-2">
            <input
              type="checkbox" role="switch" checked={allIpSources}
              onChange={(e) => setAllIpSources(e.target.checked)}
              className="h-4 w-4 accent-emerald-500"
            />
            <span>{t("admin.keys.allSources")}</span>
          </label>
          {!allIpSources && (
            <div className="grid grid-cols-2 gap-x-4 gap-y-1">
              {ipSourceList.map((s) => (
                <label key={s.name} className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={pickedIpSources.includes(s.name)}
                    onChange={(e) => setPickedIpSources(toggleFrom(pickedIpSources, s.name, e.target.checked))}
                    className="h-4 w-4 accent-emerald-500"
                  />
                  <span className="font-mono text-xs">{s.name}</span>
                </label>
              ))}
            </div>
          )}
          {!allIpSources && ipSourcesEmpty && (
            <p className="text-xs text-amber-400">{t("admin.keys.sourcesEmptyHint")}</p>
          )}
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={onCount}
              disabled={!available || counting || ipSourcesEmpty}
              className="rounded-md border border-zinc-700 px-3 py-1.5 text-sm text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {t("export.viewRows")}
            </button>
            {counting && <span className="text-xs text-muted-foreground">{t("export.counting")}</span>}
          </div>
          {countError != null && <p className="text-xs text-red-400">{countError}</p>}
          {count != null && count.rows === 0 && <p className="text-xs text-amber-400">{t("export.noRows")}</p>}
          {count != null && count.rows > 0 && (
            <div className="flex items-center gap-3">
              <span>{t("export.rowsWillExport", { rows: count.rows })}</span>
              <a
                href={exportUrl("ips", ipFilters(), format)}
                download
                className="rounded-md border border-emerald-500/50 px-3 py-1.5 text-sm text-emerald-400 hover:bg-emerald-500/10"
              >
                {format === "txt" ? t("export.downloadTxt") : t("export.downloadCsv")}
              </a>
            </div>
          )}
          <div className="space-y-1 text-xs text-muted-foreground">
            <p>{t("export.noteMaliciousOnly")}</p>
            <p>{t("export.noteSuspiciousExcluded")}</p>
            <p>{t("export.noteCidrGeo")}</p>
          </div>
        </div>
      </section>

      {/* 第二块:域名 / 网址 / 哈希原始清单 */}
      <section aria-label={t("export.keysHeading")} className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
        <h3 className="text-base font-semibold text-zinc-100">{t("export.keysHeading")}</h3>
        <p className="mt-1 text-xs text-muted-foreground">{t("export.selfUse")}</p>
        <div className="mt-4 space-y-4 text-sm text-zinc-300">
          <fieldset>
            <legend className="text-xs text-muted-foreground">{t("export.keyType")}</legend>
            <div className="mt-1 flex gap-4">
              {(["domain", "url", "hash"] as const).map((k) => (
                <label key={k} className="flex items-center gap-2">
                  <input
                    type="radio" name="export-keytype" checked={keyType === k}
                    onChange={() => { setKeyType(k); setPickedKeySources([]); }}
                    className="h-4 w-4 accent-emerald-500"
                  />
                  <span>{t(KEY_TYPE_LABEL_KEYS[k])}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <p className="text-xs text-muted-foreground">{t("export.keysDupNote")}</p>
          <div className="grid grid-cols-2 gap-x-4 gap-y-1">
            {keySourceList.map((s) => (
              <label key={s.name} className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={pickedKeySources.includes(s.name)}
                  onChange={(e) => setPickedKeySources(toggleFrom(pickedKeySources, s.name, e.target.checked))}
                  className="h-4 w-4 accent-emerald-500"
                />
                <span className="font-mono text-xs">{s.name}</span>
                <span className="text-xs text-muted-foreground">
                  {s.keys?.counts != null ? s.keys.counts[keyType] : ""}
                </span>
              </label>
            ))}
          </div>
          {pickedKeySources.length === 0 && (
            <p className="text-xs text-amber-400">{t("export.keysPickSource")}</p>
          )}
          {/* 直链下载;没表或没勾源时禁用(不给 href,浏览器默认行为无从触发;
           * F10:role="link" + tabIndex 让键盘与读屏也能到这颗禁用链) */}
          <a
            href={available && pickedKeySources.length > 0 ? exportUrl("keys", keyType, pickedKeySources) : undefined}
            download
            role="link"
            tabIndex={available && pickedKeySources.length > 0 ? undefined : 0}
            aria-disabled={!(available && pickedKeySources.length > 0)}
            className={`inline-block rounded-md border px-3 py-1.5 text-sm ${
              available && pickedKeySources.length > 0
                ? "border-emerald-500/50 text-emerald-400 hover:bg-emerald-500/10"
                : "cursor-not-allowed border-zinc-700 text-muted-foreground opacity-50"
            }`}
          >
            {t("export.downloadTxt")}
          </a>
        </div>
      </section>
    </div>
  );
}
