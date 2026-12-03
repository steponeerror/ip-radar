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
import OpsPendingSection from "./OpsPendingSection";
import { OpsCockpit, OpsPastRounds } from "./OpsCockpit";
import { OpsSearchInput } from "./OpsSearchInput";
import { OpsProviderCombobox, type OpsComboItem } from "./OpsProviderCombobox";
import { SectionHead } from "./OpsSectionHead";
import { ledgerRows, splitUsage } from "./opsLedger";
import { LEDGER_CELL, LEDGER_COL_KEYS, relTime, noteText, precDate, thClass, tdNumClass, tdTimeClass, usageText } from "./opsTable";
import { useArrivalNow } from "./useArrivalNow";
import { opsErrorText } from "./opsErrorText";
import { getAgentConfigCache, setAgentConfigCache } from "./agentConfigCache"; // 票 #742 模块级缓存(独立模块:react-refresh/only-export-components)
import SubNav from "../admin/SubNav";

// P4 admin 第四 tab「运营」(票 #136):①轮次触发 ②裁决包区(OpsPackagesSection)
// ③台账只读 ④判例浏览+检索只读 ⑤导出。裁⑦:顶部恒挂「仅立项」注记;无在线
// 编辑、无重复面板。进度面 = 任务链徽章/mini bar 形态复用(BatchMiniBar 同款
// 视觉),数据源 = TaskProvider 的 ops 任务(source="ops",running 相位 +
// task_log 行)。
// 票 #142 子 tab 重组:轮次(默认)/审阅(四键动作面)/档案(历史+规则
// +报告,只读审计面)/设置(#140 配置)。票 #156(P1 T4,ADR 0006):旧
// 「裁决」子 tab →「审阅」(OpsReviewSection);旧包(OpsPackagesSection)
// 降级只读报告驻档案。票 #742:审阅退役,加「待处理」与「通知」子 tab。
// 票 #815 PR①:「通知」搬去新设置顶 tab(SettingsPage,设计稿 docs/reports/
// 2026-12-03-day-batch/815-settings/design.md §F);子页导航换共用 SubNav
// (真链接 + aria-current,§B);subTab 由地址栏 hook(useAdminRoute)经
// props 供给,不再本地 state;aria-label 从误用的 ops.cockpit.title 换
// ops.subnav.label。设置子页为 ①→② 过渡态暂留(§F「照旧能用」),不进
// 地址栏合法集,② 拆走。票 #148:轮次 tab = 驾驶舱单卡(触发入卡,
// OpsCockpit)+ 过往轮次表;原独立「轮次」触发节撤除。

// 票 #140「agent 配置」子区(票 #142 起驻「设置」子 tab)。票 #767 重做
// (设计稿 docs/reports/2026-12-02-settings-ux/design.md §1;所有者 2026-12-02
// 两轮裁决全按推荐):①两轮各一块(健康/发现左右并排),块内供应商
// combobox → 模型 combobox → 成本提示 → 该供应商密钥格;②可搜下拉 =
// shadcn base-nova combobox(包 Base UI Combobox,@base-ui/react 已有,
// 零新依赖)替原生 select,过滤/键盘为 Base UI 内建;③密钥格跟供应商走
// (裁决 2):放第一个用到该供应商的轮块下(健康轮优先),另一块一行指引,
// 两轮同一家只出一格;④「全部厂商密钥网格 + 搜索框 + API 密钥节头」删,
// 工具密钥(jina)单独一行;⑤密钥格状态机(§1.3):未配置 = 密码输入框 /
// 已配置 = 尾 4 + 更换 + 清除(描边)/ 更换中 = 输入框恒空(write-only)+
// 取消更换 / 清除中 = 按钮禁用;DELETE 404 = 后端未支持变灰(#741 过渡态);
// 422 = env 兕底键页面无可清除,事后解释(#767 新分支,「清除」后回落
// 环境变量或变为未配置)。
// 不变契约:保存全部仍单次 PUT 同交两轮模型 + 非空草稿(api_keys/tool_keys
// 分捅;空串 = 保持不改,tool_keys 空串后端 422 前端同律不发);清除走专用
// DELETE;key write-only 永不回显,保存成功草稿清空(更换面随草稿收起);
// 缺 key 供应商只标注不阻断(ADR 0005 裁③);现值家/型不在目录补现值选项
// (可选中可保存);供应商切换级联模型落该家首项;模型行参考成本提示(无价
// 即隐);catalog_source=fallback 显式提示;#399 new-password 同律;模块级
// 缓存(agentConfigCache)先显缓存再后台刷新;改完即生效由后端每次 spawn
// 现读保证。

// tool key 槽闭集前端镜像(真源 backend/ipdb/_ops_config.py _TOOL_KEY_IDS;
// 后端扩槽时这里跟——格子恒显,未配置也可见,「列出全部」同律)
const TOOL_KEY_IDS = ["jina"] as const;
function ConfigSection({ onUnauthorized }: { onUnauthorized: () => void }) {
  const { t, locale } = useI18n();
  const [cfg, setCfg] = useState<OpsAgentConfig | null>(null);
  const [modelHealth, setModelHealth] = useState("");
  const [modelDiscover, setModelDiscover] = useState("");
  const [keyInputs, setKeyInputs] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  // 清除面状态(#742 B 案,#767 扩):清除中格子 + 两个贴格子闭集——变灰/解释
  // 不弹全局错(后果随键):clearUnsupported = DELETE 404(后端未跟上前,
  // #741 过渡态);clearEnvOnly = DELETE 422(env 兕底键:_ops_config 把
  // ZAI_CODING_CN_API_KEY 兑进 api_keys 且 configured:true,delete_key 只删
  // 盘上的,盘上没有就 422——页面无法事先分辨,只能事后解释,#767 §1.3 新分支)
  const [clearingId, setClearingId] = useState<string | null>(null);
  const [clearUnsupported, setClearUnsupported] = useState<ReadonlySet<string>>(new Set());
  const [clearEnvOnly, setClearEnvOnly] = useState<ReadonlySet<string>>(new Set());
  // 更换中格子闭集(#767 §1.3):已配置格点「更换」出输入框(恒空),
  // 「取消更换」收起;保存成功随草稿清空一并收起
  const [replacing, setReplacing] = useState<ReadonlySet<string>>(new Set());

  const apply = (c: OpsAgentConfig) => {
    setAgentConfigCache(c);
    setCfg(c);
    setModelHealth(c.model_health);
    setModelDiscover(c.model_discover);
    setClearUnsupported(new Set()); // 评审④:重拉成功即复位变灰(404 是 #741 未上线的过渡态,不是永久态)
    setClearEnvOnly(new Set()); // #767:422 解释态同律,重拉复位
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
        setReplacing(new Set()); // #767:更换面随草稿清空一并收起
        setSaved(true);
      })
      .catch((e) => {
        if (isUnauthorized(e)) { onUnauthorized(); return; }
        setError(opsErrorText(t, e, t("ops.cfg.saveFailed")));
      })
      .finally(() => setBusy(false));
  };

  // 表单字段(#767 重做):combobox 替原生 select(载体换,逻辑保留);
  // qualified 拆 {provider, model};供应商切换级联模型落该家首项;现值家/型
  // 不在目录(如兜底闭集期存了别家)时补现值选项(「当前值,不在目录里」,
  // 可选中可保存);缺 key 家标注「(需先填 key)」只标注不阻断(ADR 0005 裁③)。
  const notInCatalogLabel = (id: string) => t("ops.cfg.currentNotInCatalog", { id });

  const splitQualified = (value: string) => {
    const slash = value.indexOf("/");
    return {
      pid: slash >= 0 ? value.slice(0, slash) : "",
      mid: slash >= 0 ? value.slice(slash + 1) : value,
    };
  };

  const providerItems = (pid: string): OpsComboItem[] => {
    const inCatalog = (p: string) => Object.prototype.hasOwnProperty.call(cfg!.catalog, p);
    // 现值不在目录 → 补成第一项(设计稿 §1.2「补成第一项」)后再接目录序
    const ids = pid && !inCatalog(pid)
      ? [pid, ...Object.keys(cfg!.catalog)]
      : Object.keys(cfg!.catalog);
    return ids.map((p) => ({
      id: p,
      // 现值补项文字恒用「当前值,不在目录里」(§1.2),不再叠 needsKey 标注;
      // 目录内缺 key 家才标注「(需先填 key)」(ADR 0005 裁③)
      label: !inCatalog(p)
        ? notInCatalogLabel(p)
        : !cfg!.api_keys[p]?.configured ? `${p} ${t("ops.cfg.needsKey")}` : p,
    }));
  };

  const modelItems = (pid: string, mid: string): OpsComboItem[] => {
    const raw = cfg!.catalog[pid] ?? [];
    const inRaw = raw.some((e) => e.id === mid);
    const entries = inRaw ? raw : [{ id: mid, name: mid, cost: null }, ...raw];
    return entries.map((m) => ({ id: m.id, label: !inRaw && m.id === mid ? notInCatalogLabel(mid) : m.id }));
  };

  // 密钥格(#767 §1.3 状态机;api_keys/tool_keys 两桶同型):状态来源 =
  // cfg.{api_keys,tool_keys}[id] + 本地草稿 keyInputs["{kind}:{id}"]。
  // 输入框恒空起步(write-only,永不回填),#399 new-password 同律;草稿按
  // id 存,换供应商再换回来草稿还在。404 变灰 / 422 解释贴格子,不弹全局错。
  const renderKeyCell = (kind: "api_keys" | "tool_keys", id: string) => {
    const cellKey = `${kind}:${id}`;
    const st = cfg![kind]?.[id];
    const configured = st?.configured ?? false;
    const draft = keyInputs[cellKey] ?? "";
    const unsupported = clearUnsupported.has(cellKey);
    const envOnly = clearEnvOnly.has(cellKey);
    const isReplacing = replacing.has(cellKey);
    return (
      <div key={cellKey} className="flex flex-col gap-2 rounded-md border border-zinc-800 bg-zinc-950 p-3 text-xs text-zinc-400">
        <span className="font-mono">{id}</span>
        {(!configured || isReplacing) && (
          <input
            type="password"
            // #399:密码框上的 off 被 Chromium 历来忽略,new-password 是
            // 「非登录表单勿灌已存凭据」的标准契约(登录页 AdminPage 的
            // username/current-password 语义不动)
            autoComplete="new-password"
            aria-label={id}
            placeholder={t("ops.cfg.keyPlaceholder", { provider: id })}
            value={draft}
            onChange={(e) => setKeyInputs((v) => ({ ...v, [cellKey]: e.target.value }))}
            className="w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus:border-emerald-600 focus:outline-none"
          />
        )}
        <span className="text-[11px] text-zinc-500">
          {configured
            ? t("ops.cfg.keyConfigured", { tail4: st?.tail4 ?? "" })
            : t("ops.cfg.keyMissing")}
        </span>
        {configured && (
          unsupported || envOnly ? (
            <span className="text-[11px] text-zinc-600">
              {unsupported ? t("ops.cfg.clearUnsupported") : t("ops.cfg.keyClearEnv")}
            </span>
          ) : (
            <div className="flex gap-2">
              <button
                type="button"
                disabled={clearingId === cellKey} // S-6:清除中与清除钮同禁(设计稿 §1.3)
                onClick={() =>
                  setReplacing((s) => {
                    const next = new Set(s);
                    if (next.has(cellKey)) next.delete(cellKey); else next.add(cellKey);
                    return next;
                  })}
                className="self-start rounded-md border border-zinc-700 px-2.5 py-0.5 text-[11px] text-zinc-400 transition-colors hover:border-emerald-500/40 hover:text-emerald-400 disabled:cursor-not-allowed disabled:opacity-40"
              >
                {isReplacing ? t("ops.cfg.keyCancelReplace") : t("ops.cfg.keyReplace")}
              </button>
              <button
                type="button"
                disabled={clearingId === cellKey}
                onClick={() => clearCell(kind, id)}
                className="self-start rounded-md border border-zinc-700 px-2.5 py-0.5 text-[11px] text-zinc-400 transition-colors hover:border-red-400/40 hover:text-red-400 disabled:cursor-not-allowed disabled:opacity-40"
              >
                {t("ops.cfg.keyClear")}
              </button>
            </div>
          )
        )}
      </div>
    );
  };

  // 密钥格归属(裁决 2 + 设计稿 §9 分叉 J 裁「按推荐」):放第一个用到该
  // 供应商的轮块下(健康轮优先,块序健康在左),另一块一行指引;两轮同一家
  // 只出一格。换供应商时,格跟着挪。
  const keyOwner = (pid: string): "health" | "discover" | null => {
    if (modelHealth.startsWith(`${pid}/`)) return "health";
    if (modelDiscover.startsWith(`${pid}/`)) return "discover";
    return null;
  };

  // 轮块(#767 §1.1):供应商 combobox → 模型 combobox(+成本提示)→ 该
  // 供应商密钥格或归属指引。标签在上/控件在下/帮助行在控件下方(表单基线
  // G-08);成本提示 cost.input/output 都非 null 才显(现状保留)。
  const renderRoundBlock = (kind: "health" | "discover") => {
    const value = kind === "health" ? modelHealth : modelDiscover;
    const setValue = kind === "health" ? setModelHealth : setModelDiscover;
    const { pid, mid } = splitQualified(value);
    const raw = cfg!.catalog[pid] ?? [];
    const cost = raw.find((e) => e.id === mid)?.cost;
    const showCost = cost && cost.input != null && cost.output != null;
    const owner = keyOwner(pid);
    const providerLabel = kind === "health" ? t("ops.cfg.providerHealth") : t("ops.cfg.providerDiscover");
    const modelLabel = kind === "health" ? t("ops.cfg.modelHealth") : t("ops.cfg.modelDiscover");
    return (
      <div key={`${kind}-block`} className="flex flex-col gap-3">
        <div className="grid grid-cols-1 items-start gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1">
            {/* S-4:label 包住标签 + 控件(点标签聚焦输入框);combobox 自带 aria-label 同词保留 */}
            <label className="text-xs text-zinc-400">
              {providerLabel}
              <OpsProviderCombobox
                items={providerItems(pid)}
                value={pid}
                onChange={(next) => {
                  const nextEntries = cfg!.catalog[next] ?? [];
                  setValue(`${next}/${nextEntries[0]?.id ?? mid}`); // 级联落首家
                }}
                label={providerLabel}
                placeholder={t("ops.cfg.comboPlaceholder")}
              />
            </label>
          </div>
          <div className="flex flex-col gap-1">
            <label className="text-xs text-zinc-400">
              {modelLabel}
              <OpsProviderCombobox
                items={modelItems(pid, mid)}
                value={mid}
                onChange={(m) => setValue(`${pid}/${m}`)}
                label={modelLabel}
                placeholder={t("ops.cfg.comboPlaceholder")}
              />
            </label>
            {/* 帮助行在控件下方(基准表单节奏);不抬任何标签基线 */}
            {showCost && (
              <span className="text-[11px] text-zinc-500">
                {t("ops.cfg.costHint", {
                  input: String(cost!.input),
                  output: String(cost!.output),
                })}
              </span>
            )}
          </div>
        </div>
        {pid && owner === kind
          ? renderKeyCell("api_keys", pid)
          : pid && owner != null && (
              // 归属指引格(#810,所有者 12-03:「这个字的格式下沉了」):原是一行
              // 11px 灰字裸放在 combobox 下,左列是有边框的密钥格,右列像掉下去
              // 一截。改成与密钥格同尺寸的外壳(同圆角/内边距/字号,虚线边框
              // 表示「这里没有输入框」),供应商 id 同样用等宽字体起头,两列底边对齐。
              <div
                key={`key-elsewhere-${pid}`}
                className="flex flex-col gap-2 rounded-md border border-dashed border-zinc-800 bg-zinc-950 p-3 text-xs text-zinc-400"
              >
                <span className="font-mono">{pid}</span>
                <span className="text-[11px] text-zinc-500">
                  {t("ops.cfg.keyElsewhere", {
                    provider: pid,
                    round: owner === "health" ? t("ops.cfg.roundHealth") : t("ops.cfg.roundDiscover"),
                  })}
                </span>
              </div>
            )}
      </div>
    );
  };

  // #781 孤儿草稿(review S-1):草稿按供应商 id 存、不清(design §1.3),
  // 某家两轮都不用时草稿页面看不见但「保存全部」照提交。行内列名字可点。
  // 判据(#792 评审 P1)=「草稿对应的输入框当前没渲染」:输入框只在
  // (!configured || isReplacing) 且格子在场时渲染(OpsPage renderKeyCell),
  // 所以隐藏 = api_keys 格不在两轮选中集合,或已配置且不在更换态;
  // 工具密钥格恒显,只看后半句(已配置+取消更换的 jina 草稿同样要列)。
  const hiddenDrafts = () => {
    const selected = new Set([splitQualified(modelHealth).pid, splitQualified(modelDiscover).pid]);
    const out: string[] = [];
    for (const [cellKey, raw] of Object.entries(keyInputs)) {
      if (!raw.trim()) continue; // 空串/空格 = save() 同口径跳过
      const [kind, id] = cellKey.split(":");
      if (kind !== "api_keys" && kind !== "tool_keys") continue; // 收窄成 OpsAgentConfig 的键
      const displayed = kind === "api_keys" ? selected.has(id) : true;
      if (!displayed || (cfg![kind]?.[id]?.configured && !replacing.has(cellKey))) out.push(id);
    }
    return [...new Set(out)];
  };

  const jumpToDraft = (pid: string) => {
    if (keyOwner(pid) == null) {
      const first = cfg!.catalog[pid]?.[0]?.id;
      setModelHealth(`${pid}/${first ?? splitQualified(modelHealth).mid}`); // 级联落首家,同供应商 onChange
    }
    // P1(#792 评审):已配置格的输入框只在更换态渲染——点名字先把更换框
    // 撩开,草稿才真的可见(未配置格本就渲染输入框,加进集合无副作用)
    const cellKey = `api_keys:${pid}`;
    if (!replacing.has(cellKey)) setReplacing((s) => new Set(s).add(cellKey));
  };

  // 清除单格(#742 B 案,#767 扩):204 → 重拉(回落 env/未配置);404 → 后端未支持,
  // 该格变灰 + 文案;422 → env 兕底键事后解释(#767 §1.3);其余错误(500/网络,
  // #741 后可达)→ 全局错条人话化,不静默吞(评审③)
  const clearCell = (kind: "api_keys" | "tool_keys", id: string) => {
    const cellKey = `${kind}:${id}`;
    setClearingId(cellKey);
    clearOpsApiKey(kind, id)
      .then(() => load())
      .catch((e) => {
        if (isUnauthorized(e)) { onUnauthorized(); return; }
        const status = (e as { status?: number }).status;
        if (status === 404) {
          // 后端未支持(#741 前的过渡态):该格变灰 + 文案,不弹全局错
          setClearUnsupported((s) => new Set(s).add(cellKey));
        } else if (status === 422) {
          // #767 §1.3:env 兕底键盘上无可清除(多半来自环境变量),事后解释,
          // 下次重拉复位(apply 内)
          setClearEnvOnly((s) => new Set(s).add(cellKey));
        } else {
          // 其余错误(500/网络,#741 后可达)→ 全局错条人话化,不静默吞(评审③)
          setError(t("ops.cfg.clearFailed", { msg: opsErrorText(t, e, t("ops.cfg.loadFailed")) }));
        }
      })
      .finally(() => setClearingId(null));
  };

  // S-1(#792 评审):提示行判据每渲染算一次,存常量,不在 JSX 里算两遍
  const drafts = hiddenDrafts();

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
          {/* 两轮块左右并排(窄屏上下;#767 §1.1),块内标签在上/控件在下/
              帮助行在下(表单基线 G-08);密钥格跟各自轮块的当前供应商走 */}
          <div className="mt-3 grid grid-cols-1 items-start gap-x-4 gap-y-3 lg:grid-cols-2">
            {renderRoundBlock("health")}
            {renderRoundBlock("discover")}
          </div>
          {/* 「只写不回显」说明全节只此一次(D-08;#150 同律,位置升到两轮块下) */}
          <p className="mt-2 text-[11px] text-zinc-500">{t("ops.cfg.keysNote")}</p>
          {/* #781 孤儿草稿提示行(review S-1 / design §1.3):保存成功草稿
              清空后自然消失;名字可点切回对应轮块/撩开更换框。P2:分隔符
              按界面语言,英文用逗号,中文用顿号(useI18n locale,不加键) */}
          {drafts.length > 0 && (
            <p className="mt-2 text-[11px] text-zinc-500">
              {t("ops.cfg.unsavedKeyDrafts")}
              {drafts.map((pid, i) => (
                <span key={pid}>
                  {i > 0 && (locale === "en" ? ", " : "、")}
                  <button
                    type="button"
                    onClick={() => jumpToDraft(pid)}
                    className="font-mono text-zinc-400 underline decoration-dotted transition-colors hover:text-emerald-400"
                  >
                    {pid}
                  </button>
                </span>
              ))}
            </p>
          )}
          {/* 工具密钥行(#767 §1.4):槽闭集真源在后端(_TOOL_KEY_IDS),前端
              镜像;状态机同密钥格,走 tool_keys 桶(空串后端 422,不填就不发) */}
          <section aria-label={t("ops.cfg.toolKeysTitle")} className="mt-6">
            <h3 className="text-sm font-medium text-zinc-400">{t("ops.cfg.toolKeysTitle")}</h3>
            <div className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:max-w-2xl">
              {TOOL_KEY_IDS.map((id) => renderKeyCell("tool_keys", id))}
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

// 二级子 tab(票 #142 → 票 #742 重组):轮次(默认)/待处理/档案/设置。
// 票 #742:「审阅」撤除(OpsReviewSection 删,四键面退役——Lark 卡片直裁 +
// 待处理两键取代,旧 review 接口保留不显示,#739 §7);「待处理」新设
// (OpsPendingSection);「通知」新设(渠道设置页)。机制层名 goRulings
// 保留:目标 = 档案子 tab(轮次产物 = 报告,只读渲染驻彼处)。
// 票 #815 PR①:「通知」搬去设置顶 tab(type 去掉 notify);「设置」为
// ①→② 过渡子页暂留(ConfigSection 原样不动,② 拆)。
type OpsSubTab = "rounds" | "pending" | "archive" | "settings";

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

export default function OpsPage({ sub, onSubChange, onUnauthorized }: {
  /** 地址栏 hook 解析出的子页(合法集见 useAdminRoute.ts SUB_TABLE;null = 缺省轮次)。 */
  sub: string | null;
  onSubChange: (id: OpsSubTab) => void;
  onUnauthorized: () => void;
}) {
  const { t } = useI18n();
  const { tasks } = useTasks();
  const opsTask = tasks.find((tk) => tk.source === "ops");
  // subTab 由地址栏(props)供给(#815 PR①):无参数 = 缺省轮次。
  // "settings" 是 ①→② 过渡子页:不在 SUB_TABLE 合法集,仅经 goTo 瞬时可达,
  // 刷新 / popstate 被规范形改写回落轮次(useAdminRoute.ts 注)。
  const subTab: OpsSubTab =
    sub === "pending" || sub === "archive" || sub === "settings" ? sub : "rounds";
  // 机制层名保留 goRulings;目标 = 档案子 tab(轮次产物 = 报告,只读渲染
  // 驻彼处;审阅面由条目探测器驱动,与轮次收口无联动)
  const goRulings = useCallback(() => onSubChange("archive"), [onSubChange]);

  // 轮次收口(running → done/failed/cancelled)→ 报告列表重拉(新报告先见)
  const prevRef = useRef<string | undefined>(undefined);
  const [roundTick, setRoundTick] = useState(0);
  useEffect(() => {
    const cur = opsTask?.state as TaskState["state"] | undefined;
    const prev = prevRef.current;
    prevRef.current = cur;
    if (prev === "running" && cur && cur !== "running") setRoundTick((n) => n + 1);
  }, [opsTask?.state]);

  const subTabs: Array<{ id: OpsSubTab; key: "ops.tab.rounds" | "ops.tab.pending" | "ops.tab.archive" | "ops.tab.settings" }> = [
    { id: "rounds", key: "ops.tab.rounds" },
    { id: "pending", key: "ops.tab.pending" },
    { id: "archive", key: "ops.tab.archive" },
    // ①→② 过渡:设置子页暂留运营页(设计稿 §F「照旧能用」),② 拆走
    { id: "settings", key: "ops.tab.settings" },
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
        <OpsPendingBanner goPending={() => onSubChange("pending")} onUnauthorized={onUnauthorized} refreshTick={pendingTick} />
      </div>
      {/* 票 #147 underline 子 tab → 票 #815 PR① 换共用 SubNav(真链接 +
          aria-current,设计稿 §B;href 为真地址,中键/复制可用)。外层 flex:
          窄屏导航横排在顶,md: 起左侧竖排(与设置页同款骨架)。 */}
      <div className="mt-4 flex flex-col gap-6 md:flex-row">
        <SubNav
          ariaLabel={t("ops.subnav.label")}
          items={subTabs.map(({ id, key }) => ({ id, label: t(key), href: `/admin?tab=ops&sub=${id}` }))}
          current={subTab}
          onSelect={onSubChange}
        />
        <div className="min-w-0 flex-1">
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
      </div>
      </div>
    </div>
  );
}
