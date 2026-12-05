import { useEffect, useState, type ReactNode } from "react";
import { DbStatusBar } from "./components/DbStatusBar";
import { LocaleSwitcher } from "./components/LocaleSwitcher";
import { Modal } from "./components/Modal";
import { ThemeToggle } from "./components/ThemeToggle";
import { UpdateOverlay, TOKEN_KEY } from "./components/UpdateOverlay";
import { VersionBanner } from "./components/VersionBanner";
import { DemoBanner } from "./components/DemoBanner";
import { getDbStatus, getVersion, getPublicDemo, postUpdate } from "./api";
import { useI18n } from "./i18n";

// ponytail: 开闸后不再重臂——中途 backend 重启进新冷启动时横幅可能与 warmup 横幅
// 短暂并存(罕见;更新触发的重启由 UpdateOverlay 全屏盖住)。要严格 D9 再加轮询重臂。
function useWarmupGate(): boolean {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    let alive = true;
    let timer: number | undefined;
    const poll = async () => {
      // WarmingProvider 挂在 LookupView(Layout 之下),这里够不到 context——
      // D9 让位只能自带最小轮询:见首个非 warming 即永久开闸(api 挂了也开,
      // 横幅自身的 getVersion 失败会静默不渲染)。
      const s = await getDbStatus().catch(() => null);
      if (!alive) return;
      if (!s || !s.warming_up) { setOpen(true); return; }
      timer = window.setTimeout(poll, 5000);
    };
    poll();
    return () => { alive = false; if (timer !== undefined) clearTimeout(timer); };
  }, []);
  return open;
}

export default function Layout({ children }: { children: ReactNode }) {
  // #845:壳顶单 tab 导航退役(page/onNavigate props 与 App 的 hash 路由一并删)
  // ——只有一个「查询」、点了只回到自己的 nav 不给信息量;输入方式切换
  // 在 LookupView 的分段控件(role=tablist)里。
  const { t } = useI18n();
  const warmGate = useWarmupGate();
  const [demo, setDemo] = useState(false);
  const [selfUpdateEnabled, setSelfUpdateEnabled] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [token, setToken] = useState("");
  const [tokenError, setTokenError] = useState<string | null>(null);
  const [overlayActive, setOverlayActive] = useState(false);
  // 更新开始时的版本快照:UpdateOverlay 判断「新 current !== 起始版本」即成功。
  // 曾用 ref 在 render 读取(react-hooks/refs 违例);改 state,beginOverlay 异步落位。
  const [overlayStartedVersion, setOverlayStartedVersion] = useState("");

  useEffect(() => {
    // 横幅按钮可见性所需的 self_update_enabled;L2 解锁需改 compose+重启(整页重载),挂载拉一次即够
    getVersion().then((v) => setSelfUpdateEnabled(v.self_update_enabled)).catch(() => {});
  }, []);

  useEffect(() => {
    // demo 模式探测(getPublicDemo 缓存/失败=false):挂演示横幅;修批 S-3:
    // 公开壳已无任何导航(数据源导航随 #845 退役),更新入口由 !demo 守在
    // VersionBanner 的渲染条件里
    getPublicDemo().then(setDemo).catch(() => {});
  }, []);

  const openConfirm = () => {
    setToken(localStorage.getItem(TOKEN_KEY) ?? "");
    setTokenError(null);
    setConfirmOpen(true);
  };

  const beginOverlay = async () => {
    setConfirmOpen(false);
    try { setOverlayStartedVersion((await getVersion()).current); } catch { /* 快照失败置空:首个成功的 current !== "" 即判成功 */ }
    setOverlayActive(true);
  };

  const startUpdate = async () => {
    const tk = token.trim();
    if (!tk) { setTokenError(t("update.tokenMissing")); return; }
    try {
      const r = await postUpdate(tk);
      if (r.status === 202 || r.status === 409) {  // 已接受 / 已在更新中,都进全屏态
        localStorage.setItem(TOKEN_KEY, tk);
        await beginOverlay();
      } else {
        setTokenError(t("update.tokenInvalid"));  // 403:令牌错(未配 token 时后端恒 403,同文案覆盖)
      }
    } catch {
      setTokenError(t("update.failed"));
    }
  };

  // Task 9:TaskProvider 不再全局挂载 —— 公开页零任务上下文(匿名对
  // /api/events 的 401 重连循环随之消除),管理态在 AdminPage 登录壳内自挂。
  return (
    <>
      {/* #887 E6(修批 P2-3 改实情):页脚不被固定状态栏盖住,靠 pb-14(56px)
          + 内层容器 py-8(32px)合计 88px 的竖向余量。状态栏高度来自它自己的
          令牌:成功态 py-2 16px + 两行 text-xs 32px + gap 4px + border 1px,
          768 单行实测 33px,390 窄屏折三行约 69px,都在 88px 内。已知残留:
          390 过期名单态名单再折 2–3 行,栏高可达约 101–121px,页脚底会被压
          进栏下——E6 只审 768(实测滚到底页脚完整),这是算术推算的残留,
          不是本票回归。 */}
      <div className="dot-grid min-h-screen pb-14">
      <div className="mx-auto max-w-7xl px-4 py-8 lg:px-8">
        <header className="mb-8">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h1 className="text-2xl font-bold tracking-tight text-zinc-100">
                {t("layout.title")}
              </h1>
              <p className="mt-1 text-sm text-muted-foreground">{t("layout.subtitle")}</p>
            </div>
            <div className="flex items-center gap-2">
              <ThemeToggle />
              <LocaleSwitcher />
            </div>
          </div>
        </header>
        {demo && <DemoBanner />}
        {warmGate && !demo && (
          <VersionBanner
            selfUpdateEnabled={selfUpdateEnabled}
            onStartUpdate={openConfirm}
          />
        )}
        {children}
        {/* #845:去「© 2026 steponeerror」版权行(对访客没信息量);状态栏
            数据(DbStatusBar)与 GitHub/Desktop 链接保留 */}
        <footer className="mt-10 flex items-center justify-center gap-2 text-xs text-muted-foreground">
          <a
            href="https://github.com/steponeerror/ip-radar-desktop"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex min-h-6 min-w-6 items-center justify-center text-muted-foreground transition-colors hover:text-zinc-300"
          >
            Desktop
          </a>
          <span aria-hidden="true">·</span>
          <a
            href="https://github.com/steponeerror/ip-radar"
            target="_blank"
            rel="noopener noreferrer"
            aria-label="GitHub"
            className="inline-flex min-h-6 min-w-6 items-center justify-center text-muted-foreground transition-colors hover:text-zinc-300"
          >
            <svg viewBox="0 0 16 16" width="14" height="14" fill="currentColor" aria-hidden="true">
              <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
            </svg>
          </a>
        </footer>
      </div>
      <DbStatusBar />
    </div>

    <Modal
      open={confirmOpen}
      title={t("update.confirmTitle")}
      onClose={() => setConfirmOpen(false)}
      // 修批 P2-1(#893 评审):问句标题的确认框关闭即取消,HIG alerts.md
      // 「Always use "Cancel"」;缺省 closeLabel 是「关闭」,三处危险框同款问题已改,这里跟上
      closeLabel={t("modal.cancel")}
    >
      <label className="block text-xs text-muted-foreground" htmlFor="update-token">
        {t("update.tokenLabel")}
      </label>
      <input
        id="update-token"
        type="password"
        // #399 同族(评审 P2-1):裸密码框会被密码管理器双套——既可能灌入站点
        // 已存登录密码,也可能弹「保存密码」把更新 token 收进密码管理器
        // (SourcesPage token 框同款防护,new-password = 非登录表单勿碰凭据)
        autoComplete="new-password"
        value={token}
        onChange={(e) => { setToken(e.target.value); setTokenError(null); }}
        className="mt-1 w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      />
      {tokenError && <p className="mt-2 text-xs text-red-400">{tokenError}</p>}
      <button
        type="button"
        onClick={startUpdate}
        className="mt-3 rounded-lg bg-emerald-500 px-5 py-2 text-sm font-semibold text-zinc-950 transition-colors hover:bg-emerald-600 active:scale-[0.98]"
      >
        {t("update.start")}
      </button>
    </Modal>

    <UpdateOverlay
      active={overlayActive}
      startedVersion={overlayStartedVersion}
      reload={() => location.reload()}
    />
    </>
  );
}
