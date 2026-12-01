import { useCallback, useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";
import { useTasks } from "../tasks/useTasks";
import { Modal } from "../components/Modal";
import {
  readOpsLedger, listOpsPrecedents, readOpsPrecedent, exportOpsPrecedents,
  getOpsAgentConfig, putOpsAgentConfig, clearOpsApiKey,
  getOpsItems,
  isUnauthorized,
  type OpsAgentConfig, type TaskState,
} from "../api";
import OpsPackagesSection from "./OpsPackagesSection";
import OpsNotifySection from "./OpsNotifySection";
import OpsPendingSection from "./OpsPendingSection";
import { OpsCockpit, OpsPastRounds } from "./OpsCockpit";
import { OpsSearchInput } from "./OpsSearchInput";
import { SectionHead } from "./OpsSectionHead";
import { ledgerRows, splitUsage } from "./opsLedger";
import { LEDGER_CELL, LEDGER_COL_KEYS, relTime, noteText, precDate, thClass, tdNumClass, tdTimeClass, usageText } from "./opsTable";
import { useArrivalNow } from "./useArrivalNow";
import { opsErrorText } from "./opsErrorText";
import { getAgentConfigCache, setAgentConfigCache } from "./agentConfigCache"; // 票 #742 模块级缓存(独立模块:react-refresh/only-export-components)

// P4 admin 第四 tab「运营」(票 #136):①轮次触发 ②裁决包区(OpsPackagesSection)
// ③台账只读 ④判例浏览+检索只读 ⑤导出。裁⑦:顶部恒挂「仅立项」注记;无在线
// 编辑、无重复面板。进度面 = 任务链徽章/mini bar 形态复用(BatchMiniBar 同款
// 视觉),数据源 = TaskProvider 的 ops 任务(source="ops",running 相位 +
// task_log 行)。
// 票 #142 子 tab 重组:轮次(默认)/审阅(四键动作面)/档案(历史+规则
// +报告,只读审计面)/设置(#140 配置)。票 #156(P1 T4,ADR 0006):旧
// 「裁决」子 tab →「审阅」(OpsReviewSection);旧包(OpsPackagesSection)
// 降级只读报告驻档案。票 #148:轮次 tab = 驾驶舱单卡(触发入卡,
// OpsCockpit)+ 过往轮次表;原独立「轮次」触发节撤除。

// 票 #140「agent 配置」子区(票 #142 起驻「设置」子 tab;票 #143 多供应商;
// 票 #150 视觉修约;票 #742 key 格子重做):两轮次 {provider, model} 双下拉
// (目录由后端 GET catalog 驱动,单一真相源;缺 key 的 provider 在下拉内标
// 「需先填 key」——零硬闸只标注不阻断,ADR 0005 裁③)+ 模型行参考成本提示
// (cost 来自目录数据,无价即隐)+ 逐 provider key write-only 输入(状态只显
// configured+tail4,永不回填;保存成功后清空)。
// 票 #742 key 格子三改:①默认列出全部厂商(不只已配置——「列出全部厂商」
// 票面明写,搜索框保留作过滤);②每格配置后带「清除」(打桩 DELETE
// /api/ops/agent-config/keys/{kind}/{id},主会话裁 B 案、后端口在 #741;
// 404 = 后端未跟上前,按钮变灰 + 文案,不弹错——「更换」即输入框本身,
// write-only 恒空就是更换面);③补 jina 工具 key 格子(tool_keys 槽闭集
// {"jina"} 真源在后端,前端镜像 "jina" 一格,后端扩槽时这里跟)。
// 票 #150:①四字段同一基线容器(items-start 网格,标签在上/控件在下/帮助行
// 在控件下方——成本行不再抬高标签);②「保存全部」上移节头(节级主操作,
// 实心非描边;一行说明明示单次 PUT 同交模型与 key,契约不变);③API 密钥面
// 说明「只写不回显」仅节头一次 + 网格入等宽通栏容器(硬规①,与全站内容列
// 对齐);④术语对齐全站词汇(「API 密钥」与 keys tab 同词;节标题纯中文)。
// 改完即生效由后端每次 spawn 现读保证;catalog_source=fallback 显式提示
// (不伪装动态)。

// tool key 槽闭集前端镜像(真源 backend/ipdb/_ops_config.py _TOOL_KEY_IDS;
// 后端扩槽时这里跟——格子恒显,未配置也可见,「列出全部」同律)
const TOOL_KEY_IDS = ["jina"] as const;
function ConfigSection({ onUnauthorized }: { onUnauthorized: () => void }) {
  const { t } = useI18n();
  const [cfg, setCfg] = useState<OpsAgentConfig | null>(null);
  const [modelHealth, setModelHealth] = useState("");
  const [modelDiscover, setModelDiscover] = useState("");
  const [keyInputs, setKeyInputs] = useState<Record<string, string>>({});
  const [keySearch, setKeySearch] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  // 清除面状态(#742 B 案):清除中格子 + 后端未支持(404)格子闭集——
  // 变灰不弹错,per-cell 不用全局 error 横幅(后果随键,贴着格子说)
  const [clearingId, setClearingId] = useState<string | null>(null);
  const [clearUnsupported, setClearUnsupported] = useState<ReadonlySet<string>>(new Set());

  const apply = (c: OpsAgentConfig) => {
    setAgentConfigCache(c);
    setCfg(c);
    setModelHealth(c.model_health);
    setModelDiscover(c.model_discover);
    setClearUnsupported(new Set()); // 评审④:重拉成功即复位变灰(404 是 #741 未上线的过渡态,不是永久态)
  };

  const load = useCallback(async () => {
    setError(null);
    try {
      // 先显缓存再后台刷新(#742):缓存命中即刻呈现,fetch 继续在飞,
      // 返回后覆盖(目录 TTL 过期场景首开零等待)
      const cached = getAgentConfigCache();
      if (cached) apply(cached);
      apply(await getOpsAgentConfig());
    } catch (e) {
      if (isUnauthorized(e)) { onUnauthorized(); return; }
      if (!getAgentConfigCache()) setError(opsErrorText(t, e, t("ops.cfg.loadFailed")));
    }
  }, [t, onUnauthorized]);

  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { load(); }, [load]);

  const save = () => {
    if (busy || !modelHealth || !modelDiscover) return;
    // #742:keyInputs 键 = "{kind}:{id}",提交时按 kind 分捅 api_keys/tool_keys
    // (空串 = 该家保持不改;tool_keys 空串后端 422,前端同律不发)
    const api_keys: Record<string, string> = {};
    const tool_keys: Record<string, string> = {};
    for (const [cellKey, raw] of Object.entries(keyInputs)) {
      const key = raw.trim();
      if (!key) continue; // 空串 = 该家保持不改
      if (cellKey.startsWith("tool_keys:")) {
        const tid = cellKey.slice("tool_keys:".length);
        if (TOOL_KEY_IDS.includes(tid as (typeof TOOL_KEY_IDS)[number])) tool_keys[tid] = key;
      } else {
        api_keys[cellKey.slice("api_keys:".length)] = key;
      }
    }
    setBusy(true);
    setSaved(false);
    setError(null);
    putOpsAgentConfig({
      model_health: modelHealth,
      model_discover: modelDiscover,
      ...(Object.keys(api_keys).length ? { api_keys } : {}),
      ...(Object.keys(tool_keys).length ? { tool_keys } : {}),
    })
      .then((c) => {
        apply(c);
        setKeyInputs({}); // write-only:保存后即清,后端永不回填
        setSaved(true);
      })
      .catch((e) => {
        if (isUnauthorized(e)) { onUnauthorized(); return; }
        setError(opsErrorText(t, e, t("ops.cfg.saveFailed")));
      })
      .finally(() => setBusy(false));
  };

  // 表单字段(渲染助手非组件,避免重挂我):#150 四字段同入一个 items-start
  // 网格——单一基线,标签在上/控件在下/帮助行(成本)在控件下方;现值
  // qualified 拆 {provider, model};provider 切换级联模型落该家首项;现值家/型
  // 不在目录(如兜底闭集期存了别家)时补现值选项防空选。
  const renderSelect = (kind: "health" | "discover", part: "provider" | "model") => {
    if (!cfg) return null;
    const value = kind === "health" ? modelHealth : modelDiscover;
    const onChange = kind === "health" ? setModelHealth : setModelDiscover;
    const slash = value.indexOf("/");
    const pid = slash >= 0 ? value.slice(0, slash) : "";
    const mid = slash >= 0 ? value.slice(slash + 1) : value;
    if (part === "provider") {
      const inCatalog = (p: string) => Object.prototype.hasOwnProperty.call(cfg.catalog, p);
      const providers = pid && !inCatalog(pid)
        ? [...Object.keys(cfg.catalog), pid] : Object.keys(cfg.catalog);
      const needsKey = (p: string) => !cfg.api_keys[p]?.configured;
      return (
        <label key={`${kind}-provider`} className="flex flex-col gap-1 text-xs text-zinc-400">
          {kind === "health" ? t("ops.cfg.providerHealth") : t("ops.cfg.providerDiscover")}
          <select
            value={pid}
            onChange={(e) => {
              const next = e.target.value;
              const nextEntries = cfg.catalog[next] ?? [];
              onChange(`${next}/${nextEntries[0]?.id ?? mid}`); // 级联落首家
            }}
            className="rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus:border-emerald-600 focus:outline-none"
          >
            {providers.map((p) => (
              <option key={p} value={p}>
                {needsKey(p) ? `${p} ${t("ops.cfg.needsKey")}` : p}
              </option>
            ))}
          </select>
        </label>
      );
    }
    const rawEntries = cfg.catalog[pid] ?? [];
    const entries = rawEntries.some((e) => e.id === mid)
      ? rawEntries : [{ id: mid, name: mid, cost: null }, ...rawEntries];
    const cost = entries.find((e) => e.id === mid)?.cost;
    const showCost = cost && cost.input != null && cost.output != null;
    return (
      <label key={`${kind}-model`} className="flex flex-col gap-1 text-xs text-zinc-400">
        {kind === "health" ? t("ops.cfg.modelHealth") : t("ops.cfg.modelDiscover")}
        <select
          value={mid}
          onChange={(e) => onChange(`${pid}/${e.target.value}`)}
          className="rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus:border-emerald-600 focus:outline-none"
        >
          {entries.map((m) => <option key={m.id} value={m.id}>{m.id}</option>)}
        </select>
        {/* 帮助行在控件下方(基准表单节奏);不抬任何标签基线 */}
        {showCost && (
          <span className="text-[11px] text-zinc-500">
            {t("ops.cfg.costHint", {
              input: String(cost!.input),
              output: String(cost!.output),
            })}
          </span>
        )}
      </label>
    );
  };

  // 清除单格(#742 B 案):204 → 重拉(回落 env/未配置);404 → 后端未支持,
  // 该格变灰 + 文案,不弹错(主会话裁;后端口在 #741);其余错误(500/网络,
  // #741 后可达)→ 全局错条人话化,不静默吞(评审③)
  const clearCell = (kind: "api_keys" | "tool_keys", id: string) => {
    const cellKey = `${kind}:${id}`;
    setClearingId(cellKey);
    clearOpsApiKey(kind, id)
      .then(() => load())
      .catch((e) => {
        if (isUnauthorized(e)) { onUnauthorized(); return; }
        if ((e as { status?: number }).status === 404) {
          setClearUnsupported((s) => new Set(s).add(cellKey));
        } else {
          setError(t("ops.cfg.clearFailed", { msg: opsErrorText(t, e, t("ops.cfg.loadFailed")) }));
        }
      })
      .finally(() => setClearingId(null));
  };

  // #742 key 面行序 = 全部格子(目录家 ∪ 已配置家 ∪ tool 槽),不只已配置
  // (票面明写「列出全部厂商」);已配置置顶(稳定排序保目录序)。清除钮只
  // 给已配置格(未配置无可清除之物,不占位)。
  type KeyCell = { kind: "api_keys" | "tool_keys"; id: string; cellKey: string };
  const keyCells: KeyCell[] = cfg
    ? [
        ...[...new Set([...Object.keys(cfg.catalog), ...Object.keys(cfg.api_keys)])]
          .map((id) => ({ kind: "api_keys" as const, id, cellKey: `api_keys:${id}` })),
        ...TOOL_KEY_IDS.map((id) => ({ kind: "tool_keys" as const, id, cellKey: `tool_keys:${id}` })),
      ]
    : [];

  // 已配置置顶(#150 保留),其余按目录序;搜索词命中才留
  const q = keySearch.trim().toLowerCase();
  const visibleKeys = keyCells
    .filter((c) => !q || c.id.toLowerCase().includes(q))
    .sort((a, b) =>
      Number(cfg?.[b.kind]?.[b.id]?.configured ?? false)
        - Number(cfg?.[a.kind]?.[a.id]?.configured ?? false));

  return (
    <section aria-label={t("ops.cfg.title")}>
      {/* 票 #147 节头行规范;#150:「保存全部」上移节头 = 节级主操作(实心,
          主操作非次级不描边——硬规④辖次级动作),一行说明明示提交面。 */}
      <SectionHead title={t("ops.cfg.title")}>
        <button
          type="button"
          disabled={busy}
          onClick={save}
          className="rounded-md bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 transition-transform hover:scale-[1.02] disabled:opacity-40"
        >
          {t("ops.cfg.saveAll")}
        </button>
      </SectionHead>
      <p className="mt-1 text-[11px] text-zinc-500">{t("ops.cfg.saveAllNote")}</p>
      {saved && (
        <p className="mt-1 text-xs text-emerald-400">{t("ops.cfg.saved")}</p>
      )}
      {error && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {error}
        </p>
      )}
      {cfg && (
        <>
          {cfg.catalog_source === "fallback" && (
            <p className="mt-3 text-[11px] text-amber-400/90">{t("ops.cfg.fallbackNote")}</p>
          )}
          {/* #150 单一基线容器:四字段 items-start 网格(窄屏两列成对,
              lg 一行四列),成本帮助行只下延不抬标签——四标签同一基线 */}
          <div className="mt-3 grid grid-cols-2 items-start gap-x-4 gap-y-3 lg:grid-cols-4">
            {renderSelect("health", "provider")}
            {renderSelect("health", "model")}
            {renderSelect("discover", "provider")}
            {renderSelect("discover", "model")}
          </div>
          <section aria-label={t("ops.cfg.keysTitle")} className="mt-8">
            <SectionHead title={t("ops.cfg.keysTitle")} />
            {/* 视觉门 2026-10-21 阻断1(硬规⑤):搜索输入统一件(原生蓝清除钮
                同根因,见 OpsSearchInput 头注——含 Chromium UA shadow 不可作者化
                实测结论);此处仅声明调用面。 */}
            <OpsSearchInput
              label={t("ops.cfg.keySearch")}
              placeholder={t("ops.cfg.keySearch")}
              value={keySearch}
              onChange={setKeySearch}
              wrapperClass="mt-3"
            />
            {/* 「只写不回显」说明仅此一次(#150):替代旧 41 格逐格占位噪音 */}
            <p className="mt-2 text-[11px] text-zinc-500">{t("ops.cfg.keysNote")}</p>
            {/* 等宽通栏容器(硬规①):网格填满内容列,不再裸奔页面背景。
                视觉门 2026-10-21 低4:auto-fit 塌空轨道——过滤后空槽不再露
                gap-px 的 zinc-800 底板((39,39,42) 读作无内容灰卡),卡片
                自适应填满行,右侧零灰板。 */}
            <div className="mt-3 overflow-hidden rounded-md border border-zinc-800">
              {visibleKeys.length > 0 ? (
                <div className="grid grid-cols-[repeat(auto-fit,minmax(13rem,1fr))] gap-px bg-zinc-800">
                  {visibleKeys.map(({ kind, id, cellKey }) => {
                    const st = cfg[kind]?.[id];
                    const configured = st?.configured ?? false;
                    const unsupported = clearUnsupported.has(cellKey);
                    return (
                      <label key={cellKey} className="flex flex-col gap-1 bg-zinc-950 p-3 text-xs text-zinc-400">
                        <span className="font-mono">{id}</span>
                        <input
                          type="password"
                          // #399:密码框上的 off 被 Chromium 历来忽略,站点已存
                          // 登录密码会被自动灌入密钥框;new-password 是「非登录
                          // 表单勿灌已存凭据」的标准契约(登录页 AdminPage 的
                          // username/current-password 语义不动)
                          autoComplete="new-password"
                          aria-label={id}
                          value={keyInputs[cellKey] ?? ""}
                          onChange={(e) =>
                            setKeyInputs((v) => ({ ...v, [cellKey]: e.target.value }))}
                          className="w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus:border-emerald-600 focus:outline-none"
                        />
                        <span className="text-[11px] text-zinc-500">
                          {configured
                            ? t("ops.cfg.keyConfigured", { tail4: st?.tail4 ?? "" })
                            : t("ops.cfg.keyMissing")}
                        </span>
                        {/* #742 B 案:清除只给已配置格;后端未支持(404)变灰 +
                            文案贴格子,不弹全局错(后果随键;接口在 #741) */}
                        {configured && (
                          unsupported ? (
                            <span className="text-[11px] text-zinc-600">{t("ops.cfg.clearUnsupported")}</span>
                          ) : (
                            <button
                              type="button"
                              disabled={clearingId === cellKey}
                              onClick={() => clearCell(kind, id)}
                              className="self-start rounded-md border border-zinc-700 px-2.5 py-0.5 text-[11px] text-zinc-400 transition-colors hover:border-red-400/40 hover:text-red-400 disabled:cursor-not-allowed disabled:opacity-40"
                            >
                              {t("ops.cfg.keyClear")}
                            </button>
                          )
                        )}
                      </label>
                    );
                  })}
                </div>
              ) : (
                <p className="px-3 py-6 text-center text-xs text-zinc-500">
                  {cfg != null
                    ? (q ? t("ops.cfg.keysNoMatch") : t("ops.cfg.keysEmpty"))
                    : null /* 加载失败无目录:错误条已在,不谎报「目录为空」(评审③附带) */}
                </p>
              )}
            </div>
          </section>
        </>
      )}
    </section>
  );
}
function LedgerSection({ onUnauthorized }: { onUnauthorized: () => void }) {
  const { t } = useI18n();
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // 相对时间基准 = 台账抵达时刻(useArrivalNow,Date.now 不入 render)
  const [now, markArrived] = useArrivalNow();

  const load = useCallback(async () => {
    setError(null);
    try {
      setText(await readOpsLedger());
      markArrived();
    } catch (e) {
      if (isUnauthorized(e)) { onUnauthorized(); return; }
      setError(opsErrorText(t, e, t("ops.ledger.loadFailed")));
    }
  }, [t, onUnauthorized, markArrived]);

  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { load(); }, [load]);

  const rows = text != null ? ledgerRows(text) : []; // 纯数据行(表头已在解析跳过)
  // #403:台账文件序=旧在前(lib.sh ledger_append 唯一写口=追加);渲染翻序新在前
  // (OpsCockpit 过去轮次 slice(-N).reverse() 同向),max-h-72 滚动容器首行=最新轮。
  // 计数仍取 rows.length(翻序不改账面)。
  const viewRows = [...rows].reverse();

  return (
    <section aria-label={t("ops.ledger.title")}>
      {/* 票 #149:节头计数(台账 N 行;空表显 (0),视觉门 2026-10-21 微5);
          加载中 text=null → 计数 null 不显(无证据不显 0) */}
      <SectionHead title={t("ops.ledger.title")} count={text != null ? rows.length : null}>
        {/* 裸文字链接 → 描边按钮(票 #147;硬规④次级动作一律描边) */}
        <button
          type="button"
          onClick={load}
          className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
        >
          {t("ops.ledger.refresh")}
        </button>
      </SectionHead>
      {error && (
        <p role="alert" className="mt-3 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {error}
        </p>
      )}
      {rows.length > 0 && (
        <div className="mt-3 max-h-72 overflow-auto rounded-md border border-zinc-800">
          {/* 票 #148:台账表走表格统一件——ops.col.* 中文列名(与轮次表同集，
              T4 冻结表头不再入 DOM)+ 用量/成本右对齐 + 相对时间 title +
              备注人话化(title 留原文,证据不灭失)。#149:类件收编 opsTable
              (thClass/tdNumClass),与轮次表同源不漂移。视觉门 2026-10-21 低2:
              用量列人话化(title 挂台账原始串,证据不灭失);低3:表头/时间
              零折行(thClass whitespace-nowrap + tdTimeClass) */}
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-zinc-900 font-mono text-[11px] text-zinc-500">
              <tr>
                {LEDGER_COL_KEYS.map((k) => (
                  <th key={k} scope="col" className={thClass(k)}>
                    {t(`ops.col.${k}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60 font-mono text-zinc-400">
              {viewRows.map((cells, r) => {
                const { usage, cost } = splitUsage(cells[LEDGER_CELL.usage] ?? "");
                const rt = relTime(cells[LEDGER_CELL.time] ?? "", now);
                const note = cells[LEDGER_CELL.note] ?? "";
                const humanNote = noteText(t, note);
                return (
                  <tr key={r}>
                    <td className={tdTimeClass} title={rt.title}>{t(rt.key, rt.vars)}</td>
                    <td className="px-3 py-1.5">{cells[LEDGER_CELL.round]}</td>
                    <td className="px-3 py-1.5">{cells[LEDGER_CELL.model]}</td>
                    <td className={tdNumClass} title={usage}>{usageText(t, usage)}</td>
                    <td className={tdNumClass}>{cost ?? "—"}</td>
                    <td className="px-3 py-1.5" title={note || undefined}>
                      {humanNote ?? note ?? "—"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {/* 票 #149:空台账显基准「暂无」式居中空态(硬规⑥),不留纯空白 */}
      {text != null && rows.length === 0 && !error && (
        <div className="mt-3 rounded-md border border-zinc-800">
          <p className="px-3 py-6 text-center text-xs text-zinc-500">{t("ops.ledger.empty")}</p>
        </div>
      )}
    </section>
  );
}

function PrecedentsSection({ onUnauthorized }: { onUnauthorized: () => void }) {
  const { t } = useI18n();
  const [kws, setKws] = useState("");
  const [names, setNames] = useState<string[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [precName, setPrecName] = useState<string | null>(null);
  const [precText, setPrecText] = useState<string | null>(null);
  const [precError, setPrecError] = useState<string | null>(null);
  // 相对时间基准 = 列表抵达时刻(#149;useArrivalNow,Date.now 不入 render)
  const [now, markArrived] = useArrivalNow();

  const failWith = (set: (s: string) => void, fallback: string) => (e: unknown) => {
    if (isUnauthorized(e)) { onUnauthorized(); return; }
    set(opsErrorText(t, e, fallback));
  };

  const load = useCallback(async (q: string) => {
    setListError(null);
    try {
      setNames(await listOpsPrecedents(q));
      markArrived();
    } catch (e) {
      failWith(setListError, t("ops.prec.loadFailed"))(e);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [t, onUnauthorized, markArrived]);

  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { load(""); }, [load]);

  const openPrecedent = (name: string) => {
    setPrecName(name); setPrecText(null); setPrecError(null);
    readOpsPrecedent(name)
      .then(setPrecText)
      .catch(failWith(setPrecError, t("ops.prec.loadFailed")));
  };

  const onExport = () => {
    setExportError(null);
    exportOpsPrecedents()
      .then((blob) => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "ops-precedents-export.zip";
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      })
      .catch(failWith(setExportError, t("ops.export.failed")));
  };

  return (
    <section aria-label={t("ops.prec.title")} className="mt-8">
      {/* 票 #149:节头计数(判例 N 篇;空库不谎报) */}
      <SectionHead title={t("ops.prec.title")} count={names?.length ?? null}>
        <button
          type="button"
          onClick={onExport}
          className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
        >
          {t("ops.export")}
        </button>
      </SectionHead>
      {/* 票 #742:判例库页顶一句(消费方与配额:DEEP ≤3/假设、SYNTH ≤8;
          数字出处 fact-pack-2 §(c)) */}
      <p className="mt-1 text-[11px] text-zinc-500">{t("ops.prec.note")}</p>
      <div className="mt-3 flex gap-2">
        {/* 视觉门 2026-10-21 同根因补收口:原生蓝清除钮 → 搜索输入统一件
            (OpsSearchInput);Enter 即查行为经 onKeyDown 透传保留 */}
        <OpsSearchInput
          label={t("ops.prec.searchPlaceholder")}
          placeholder={t("ops.prec.searchPlaceholder")}
          value={kws}
          onChange={setKws}
          onKeyDown={(e) => { if (e.key === "Enter") load(kws.trim()); }}
          wrapperClass="min-w-48 flex-1"
        />
        <button
          type="button"
          onClick={() => load(kws.trim())}
          className="rounded-md border border-zinc-700 px-4 py-1.5 text-xs text-zinc-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-400"
        >
          {t("ops.prec.search")}
        </button>
      </div>
      {listError && (
        <p role="alert" className="mt-2 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {listError}
        </p>
      )}
      {/* 票 #149:空库显基准「暂无」式居中空态(硬规⑥) */}
      {names != null && names.length === 0 && !listError && (
        <div className="mt-3 rounded-md border border-zinc-800">
          <p className="px-3 py-6 text-center text-xs text-zinc-500">{t("ops.prec.empty")}</p>
        </div>
      )}
      {names != null && names.length > 0 && (
        <ul className="mt-3 max-h-72 divide-y divide-zinc-800 overflow-auto rounded-md border border-zinc-800">
          {/* 票 #149:行元数据 = 文件名日期派生相对时间(title=日期原文,
              证据不灭失);大小无源(API 仅文件名)零后端红线下降级不显;
              无日期前缀名不显时间(宁少算不猜)。密度向源管理列表看齐
              (px-4 py-2.5,文件名 text-sm) */}
          {names.map((n) => {
            const d = precDate(n);
            const rt = d ? relTime(d, now) : null;
            return (
              <li key={n}>
                <button
                  type="button"
                  onClick={() => openPrecedent(n)}
                  className="flex w-full items-baseline gap-x-3 px-4 py-2.5 text-left transition-colors hover:bg-zinc-900"
                >
                  <span className="font-mono text-sm text-emerald-400">{n}</span>
                  {rt && (
                    <span
                      className="ml-auto whitespace-nowrap font-mono text-xs text-zinc-500"
                      title={rt.title}
                    >
                      {t(rt.key, rt.vars)}
                    </span>
                  )}
                </button>
              </li>
            );
          })}
        </ul>
      )}
      {exportError && (
        <p role="alert" className="mt-2 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400">
          {exportError}
        </p>
      )}
      <Modal
        open={precName != null}
        title={precName ?? ""}
        onClose={() => { setPrecName(null); setPrecText(null); setPrecError(null); }}
        closeLabel={t("ops.prec.close")}
      >
        {precError ? (
          <p role="alert" className="text-xs text-red-400">{precError}</p>
        ) : precText != null ? (
          <pre className="max-h-[60vh] overflow-auto rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap text-zinc-300">
            {precText}
          </pre>
        ) : (
          <p className="text-xs text-zinc-500">{t("sources.pageLoading")}</p>
        )}
      </Modal>
    </section>
  );
}

// 二级子 tab(票 #142 → 票 #742 重组):轮次(默认)/待处理/档案/设置/通知。
// 票 #742:「审阅」撤除(OpsReviewSection 删,四键面退役——Lark 卡片直裁 +
// 待处理两键取代,旧 review 接口保留不显示,#739 §7);「待处理」新设
// (OpsPendingSection);「通知」新设(渠道设置页)。机制层名 goRulings
// 保留:目标 = 档案子 tab(轮次产物 = 报告,只读渲染驻彼处)。
type OpsSubTab = "rounds" | "pending" | "archive" | "settings" | "notify";

// 票 #742 待处理横幅:GET /api/ops/items 的 active 数 N;N=0 不显;N>0 琥珀
// 一行「N 条等你裁 →」点进待处理子 tab(琥珀只给事件,票 #147 硬规⑤——
// 待裁正是事件)。刷新时机 = 轮次收口(roundTick 下降沿,设计稿 §5)+
// 待处理页裁完(onDecided,与 Lark 卡片同一份状态)。
function OpsPendingBanner({ goPending, onUnauthorized, refreshTick }: {
  goPending: () => void;
  onUnauthorized: () => void;
  refreshTick: number;
}) {
  const { t } = useI18n();
  const [count, setCount] = useState<number | null>(null);

  const load = useCallback(async () => {
    try {
      const items = await getOpsItems();
      setCount(items.filter((it) => it.status === "active").length);
    } catch (e) {
      if (isUnauthorized(e)) onUnauthorized();
      // 横幅计数拉取失败静默降级(非阻塞事件面;列表面有显式错误条)
    }
  }, [onUnauthorized]);

  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => { load(); }, [load, refreshTick]);

  if (count == null || count === 0) return null;
  return (
    <button
      type="button"
      onClick={goPending}
      className="flex w-full items-center gap-2 rounded-md border border-amber-400/40 bg-amber-400/10 px-3 py-2 text-left text-xs text-amber-400 transition-colors hover:bg-amber-400/15"
    >
      <span>{t("ops.pending.banner", { n: count })}</span>
      <span aria-hidden>→</span>
    </button>
  );
}

export default function OpsPage({ onUnauthorized }: { onUnauthorized: () => void }) {
  const { t } = useI18n();
  const { tasks } = useTasks();
  const opsTask = tasks.find((tk) => tk.source === "ops");
  const [subTab, setSubTab] = useState<OpsSubTab>("rounds");
  // 机制层名保留 goRulings;目标 = 档案子 tab(轮次产物 = 报告,只读渲染
  // 驻彼处;审阅面由条目探测器驱动,与轮次收口无联动)
  const goRulings = useCallback(() => setSubTab("archive"), []);

  // 轮次收口(running → done/failed/cancelled)→ 报告列表重拉(新报告先见)
  const prevRef = useRef<string | undefined>(undefined);
  const [roundTick, setRoundTick] = useState(0);
  useEffect(() => {
    const cur = opsTask?.state as TaskState["state"] | undefined;
    const prev = prevRef.current;
    prevRef.current = cur;
    if (prev === "running" && cur && cur !== "running") setRoundTick((n) => n + 1);
  }, [opsTask?.state]);

  const subTabs: Array<{ id: OpsSubTab; key: "ops.tab.rounds" | "ops.tab.pending" | "ops.tab.archive" | "ops.tab.settings" | "ops.tab.notify" }> = [
    { id: "rounds", key: "ops.tab.rounds" },
    { id: "pending", key: "ops.tab.pending" },
    { id: "archive", key: "ops.tab.archive" },
    { id: "settings", key: "ops.tab.settings" },
    { id: "notify", key: "ops.tab.notify" },
  ];

  // 票 #742:待处理横幅刷新拍——轮次收口(roundTick 上升)+ 页内裁完(onDecided)
  const [pendingTick, setPendingTick] = useState(0);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- 轮次下降沿转拍(文件内既有同律)
    if (roundTick > 0) setPendingTick((n) => n + 1);
  }, [roundTick]);
  const onPendingDecided = useCallback(() => setPendingTick((n) => n + 1), []);

  return (
    <div>
      {/* 恒挂注记(票 #742 措辞修约:四键审阅退役,两键待处理 + Lark 卡片;
          裁过的进判例库)。票 #147:一行无底色小字注记;琥珀只留给事件性
          警示(硬规⑤)。位置在横幅与子 tab 之上。 */}
      <p className="text-[11px] text-zinc-500">{t("ops.disclaimer")}</p>
      {/* 票 #742:待处理横幅(N=0 不显;琥珀只给事件,硬规⑤) */}
      <div className="mt-2">
        <OpsPendingBanner goPending={() => setSubTab("pending")} onUnauthorized={onUnauthorized} refreshTick={pendingTick} />
      </div>
      {/* 票 #147:二级子 tab underline 式——去 chip 容器、字号较一级 tab
          (text-sm)降一级、与内容列左对齐;与一级 tab 的容器形态拉开两级
          视觉。role=tab / aria-selected 语义不弱化(underline 只换皮肤)。 */}
      <div role="tablist" aria-label={t("ops.cockpit.title")} className="mt-4 flex gap-5 border-b border-zinc-800">
        {subTabs.map(({ id, key }) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={subTab === id}
            className={`border-b-2 px-1 pb-2 pt-1 text-xs font-medium transition-colors ${
              subTab === id
                ? "border-emerald-500 text-emerald-400"
                : "border-transparent text-zinc-500 hover:text-zinc-300"
            }`}
            onClick={() => setSubTab(id)}
          >
            {t(key)}
          </button>
        ))}
      </div>
      <div className="mt-6">
        {subTab === "rounds" && (
          <>
            {/* 票 #148:驾驶舱单卡(状态 chip 内联节头/上一轮结果人话化+原始
                信封/触发动作同卡)+ 过往轮次表;原独立触发节已并入卡 */}
            <OpsCockpit onGoRulings={goRulings} onUnauthorized={onUnauthorized} />
            <OpsPastRounds onGoRulings={goRulings} onUnauthorized={onUnauthorized} />
          </>
        )}
        {subTab === "pending" && (
          <OpsPendingSection onUnauthorized={onUnauthorized} onDecided={onPendingDecided} />
        )}
        {subTab === "archive" && (
          <>
            {/* 票 #149:「(只读)」限定词移出节标题(标题收尾),档案面只读
                声明入一行副注——三节共享一次,不逐节重复(反噪音纪律,
                同 #150 占位说明只现一次);票 #156:旧包降级只读报告入驻 */}
            <p className="text-[11px] text-zinc-500">{t("ops.archive.note")}</p>
            <LedgerSection onUnauthorized={onUnauthorized} />
            <PrecedentsSection onUnauthorized={onUnauthorized} />
            <OpsPackagesSection onUnauthorized={onUnauthorized} roundTick={roundTick} />
          </>
        )}
        {subTab === "settings" && <ConfigSection onUnauthorized={onUnauthorized} />}
        {/* 票 #742:通知渠道子 tab(URL 类增删改 + 发条测试 + lark_app 五凭据卡;
            后端 #741 并行开发,接口形状照 #739 设计稿 §10/§12) */}
        {subTab === "notify" && <OpsNotifySection onUnauthorized={onUnauthorized} />}
      </div>
    </div>
  );
}
