# e2e 阶段截屏脚本 — 部署后对演示站做页面级端到端验证并落验收截图。
# 出处:2026-12-21 stage 2c 部署 e2e(票 #1692)用的
# scripts/e2e_stage2c_screenshot.py 一次性脚本,收编成可复用版:
# 阶段名参数化(--stage),输出统一 assets/verification/<阶段>/
# (AGENTS.md 文件放置规范;截屏默认不入 git,报告引用时再入)。
#
# 用法:
#   uv run --with playwright python scripts/e2e_stage_screenshot.py --stage 2d
#   可选:--base <URL>(缺省演示站域名)、--executable-path <chrome 路径>
#   (缺省让 Playwright 用自己管理的浏览器;`uv run --with playwright
#   playwright install chromium` 装)。
#   管理台登录:环境变量 ADMIN_PW,或密码文件——ADMIN_PW_FILE 指向只
#   含密码的文件;未设 ADMIN_PW_FILE 时试缺省路径 dev/.admin-pw(dev/
#   整目录在 .gitignore,密码不入 git)。文件内容读后按整文件 strip
#   (密码末尾的换行由 here-doc / echo 追加是常见污染源);权限非 0600
#   告警不拒用。文件命中就不读环境变量;文件读不了告警后回落环境变量;
#   两者都没有时不记 FAIL——登录态各步按「跳过」汇总,退出码 0,让
#   无人值守跑批能把「没配密码」与「真失败」区分开。(不提供
#   --admin-password 命令行参数:密码进进程参数会被本机所有进程的
#   ps / /proc/<pid>/cmdline 看到,字面量敲还会进 shell 历史;stage 2g
#   起的三步——模型设置页 / 来源页停用原因——都要登录后才看得到。
#   ADMIN_PW_FILE 的来历(2026-12-22 stage 2j e2e):无人值守跑批
#   (子代理 / cron)的 shell 环境带不进 ADMIN_PW,登录态三步整体 FAIL——
#   文件通道让跑批只需把密码文件路径写进环境,密码本体不进命令行也不进
#   父 shell 历史。)
#
# 步骤清单(每步截图;失败 = 该步截图留证 + 返回码 1):
#   1. 首页 + 批量查询 1.1.1.1/8.8.8.8(expect_response 抓真实状态码)
#   2. 上传超限:17MB 合成 .txt 经首页 FileUpload,前端预检(16MiB 帽,
#      #1740)就地拒 —— role=alert 出「16MB」文案、零 /api/upload/stream
#      请求(体被拒,不落盘、不出网;upload_file_stream 后端同帽 400)
#   3. 管理台登录(有密码时)+ 模型设置页 /admin?tab=settings&sub=models
#      (SettingsModels.tsx:section[aria-label=Models/模型] + health/
#      discover 两轮各 provider+model,共 4 个 combobox 下拉)
#   4. 来源页 greensnow / ip2proxy 行详情展开后「停用原因」行可见
#      (#1747 许可停用;DetailRow 文案键 sources.detail.disabledReason*)
#   5. 管理台三页签截图(匿名 = 登录门,演示守卫预期;登录态则实页)
#
# 与 ops_*_screenshot.py 的关系:那些是纯前端 mock 面(共享骨架
# ops_screenshot_common,dist 静态服务 + /api/* 拦截,不起后端,不碰网络);
# 本脚本是真站点 e2e,走 Cloudflare 到生产演示站,不直打源站 IP
# (B8 非 CF 网段 403)。写法参照 docs/reports/2026-12-21-e2e-stage-2c/e2e.md。
# 本脚本不在 CI 里跑(需要真浏览器与外网)。
#
# 演示站双头约定(#933 起限流口径;e2e 报告检查表「批量查询冒烟」一行):
#   POST /api/query/stream 带 x-ipradar-client: web + Origin: <base>
# (--api-smoke 开时对 API 冒烟;页面导航时浏览器自动带 Origin,无需手工设)。
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_BASE = "https://ipradar.huxiao0207.dpdns.org"
REPO_ROOT = Path(__file__).resolve().parents[1]

# 上传预检用的合成体大小:17MB > 16MiB 全局帽(#1740),必被前端
# validateFile 就地拒(FileUpload.tsx),不出网。
OVERLIMIT_BYTES = 17 * 1024 * 1024


def _load_playwright():
    """缺 playwright 时报清楚怎么装,不甩栈 traceback。"""
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except ImportError:
        print(
            "缺 playwright。安装方式(二选一):\n"
            "  uv run --with playwright python scripts/e2e_stage_screenshot.py --stage <阶段>\n"
            "  python3 -m pip install playwright && python3 -m playwright install chromium",
            file=sys.stderr,
        )
        raise SystemExit(2)
    from playwright.sync_api import sync_playwright

    return sync_playwright


def api_smoke(base: str) -> bool:
    """批量查询冒烟:双头 POST /api/query/stream,3 个公共 IP。
    返回是否拿到 200 且 row 事件数 == 3。
    响应是 NDJSON(application/x-ndjson),每行一个 JSON 事件
    (backend/ipdb/_stream.py 的 _row_event/_done_event):按 type=="row"
    计数,终态读 done.error——done 无 error 才算通过。"""
    req = urllib.request.Request(
        base + "/api/query/stream",
        data=json.dumps({"ips": ["1.1.1.1", "8.8.8.8", "9.9.9.9"]}).encode(),
        headers={
            "Content-Type": "application/json",
            "x-ipradar-client": "web",
            "Origin": base,
            # 演示站前置 Cloudflare:urllib 缺省 UA(Python-urllib/3.x)
            # 被 CF 当 bot 回 403(2026-12-21 fix1734 实跑);带浏览器 UA 直过。
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            body = resp.read().decode()
        rows = 0
        done = None
        for ln in body.splitlines():
            if not ln.strip():
                continue
            evt = json.loads(ln)
            if evt.get("type") == "row":
                rows += 1
            elif evt.get("type") == "done":
                done = evt
        if done is not None and done.get("error"):
            print(f"api-smoke: FAIL,done.error = {done.get('error')}", file=sys.stderr)
            return False
        print(f"api-smoke: 200, row 事件 {rows} 条")
        return rows == 3
    except urllib.error.HTTPError as e:
        msg = f"api-smoke: HTTP {e.code}"
        if e.code == 429:
            retry_after = e.headers.get("Retry-After", "?")
            msg += f" (Retry-After: {retry_after};匿名桶 12 次/分,等 60 秒再试)"
        print(msg, file=sys.stderr)
        return False
    except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError) as e:
        print(f"api-smoke: FAIL,{type(e).__name__}: {e}", file=sys.stderr)
        return False


class _StepSkipped(Exception):
    """步骤 2 内部:页签缺失时跳过后续 input 查找,避免记两条 FAIL。"""


def resolve_admin_pw(repo_root: Path) -> str | None:
    """管理台密码解析:密码文件优先,环境变量兜底;都缺回 None。

    密码文件路径 = 环境变量 ADMIN_PW_FILE,未设时缺省 dev/.admin-pw
    (dev/ 整目录在 .gitignore,密码不入 git);文件不存在不算错(缺省
    路径本就常缺),读不了才告警;权限非 0600 告警不拒用——密码文件放
    本机自己的家目录树之外时提醒收紧。文件命中就不再读 ADMIN_PW。
    """
    pw_path_env = os.environ.get("ADMIN_PW_FILE")
    pw_path = Path(pw_path_env) if pw_path_env else repo_root / "dev" / ".admin-pw"
    if pw_path.exists():
        try:
            mode = pw_path.stat().st_mode & 0o777
            if mode != 0o600:
                print(f"WARN: 密码文件 {pw_path} 权限 {oct(mode)} 非 0600,建议 chmod 600",
                      file=sys.stderr)
            return pw_path.read_text().strip()
        except OSError as e:
            print(f"WARN: 密码文件 {pw_path} 读不了({e}),回落环境变量", file=sys.stderr)
    elif pw_path_env:
        print(f"WARN: ADMIN_PW_FILE={pw_path_env} 不存在,回落环境变量", file=sys.stderr)
    return os.environ.get("ADMIN_PW")


def first_visible(page, css_candidates: list[str], timeout_ms: int = 5000,
                  state: str = "visible"):
    """多候选选择器逐个等 state(缺省 visible;隐藏元素如 input[type=file]
    用 attached),返回第一个命中的 locator,全落空回 None。
    (stage 2g 教训:固定 text= 选择器在 React i18n 页上四次全落空;
    候选从组件源码现读,EN/ZH 双语词条并列。)"""
    for css in css_candidates:
        loc = page.locator(css).first
        try:
            loc.wait_for(state=state, timeout=timeout_ms)
            return loc
        except Exception:
            continue
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="部署 e2e 阶段截屏(演示站)")
    ap.add_argument("--stage", required=True, help="阶段名,如 2d;输出 assets/verification/<stage>/")
    ap.add_argument("--base", default=DEFAULT_BASE, help=f"站点根(缺省 {DEFAULT_BASE})")
    ap.add_argument("--executable-path", default=None,
                    help="chromium 可执行文件路径(缺省用 Playwright 管理的浏览器)")
    ap.add_argument("--api-smoke", action="store_true",
                    help="先跑一次双头 /api/query/stream 冒烟,非 200/3 行记 FAIL")
    args = ap.parse_args()

    sync_playwright = _load_playwright()   # 在 mkdir 之前:缺 playwright 退 2 时不留空目录
    out = REPO_ROOT / "assets" / "verification" / args.stage
    out.mkdir(parents=True, exist_ok=True)
    ok = True
    # 密码只走环境变量 / 密码文件,不设命令行参数(--admin-password 会被 ps 看到)
    admin_pw = resolve_admin_pw(REPO_ROOT)
    skipped: list[str] = []   # 缺密码时整批跳过的登录态步骤(汇总报数,不记 FAIL)

    if args.api_smoke and not api_smoke(args.base):
        ok = False

    with sync_playwright() as p:
        launch_kwargs = {}
        if args.executable_path:
            launch_kwargs["executable_path"] = args.executable_path
        browser = p.chromium.launch(**launch_kwargs)
        page = browser.new_page(viewport={"width": 1440, "height": 900})

        # 步骤 2 要证明上传超限零出网:全页请求监听(在导航前挂)
        upload_requests: list[str] = []
        page.on("request", lambda r: upload_requests.append(r.url)
                if "/api/upload/stream" in r.url else None)

        def shot(name: str) -> None:
            ts = datetime.now(timezone.utc).strftime("%H%MZ")
            path = out / f"{name}-{ts}.png"
            page.screenshot(path=str(path), full_page=True)
            print("shot:", path)

        def fail(name: str, msg: str) -> None:
            nonlocal ok
            shot(name + "-fail")   # 失败现场留证
            print(f"FAIL: {msg}", file=sys.stderr)
            ok = False

        # ── 步骤 1:首页 + 批量查询 ─────────────────────────────
        page.goto(args.base, wait_until="networkidle", timeout=60000)
        shot("home")
        target = first_visible(page, ["textarea", "input[type='text']", "#ip-input"])
        if target is None:
            fail("query-input", "首页没找到查询输入框")
        else:
            target.click()
            target.fill("1.1.1.1\n8.8.8.8")
            btn = None
            for name in ("查询", "Query", "查 询", "Search"):
                try:
                    btn = page.get_by_role("button", name=name).first
                    btn.wait_for(state="visible", timeout=3000)
                    break
                except Exception:
                    btn = None
                    continue
            if btn is None:
                fail("query-button", "没找到查询按钮")
            else:
                # P1-2(#1734 评审):点击后用 expect_response 抓
                # /api/query/stream 的真实状态码,非 200 记 FAIL——
                # 冷启窗内页面只出「预热中/查询失败」横幅,固定等待
                # 会假绿。截图照留(失败现场也要图)。
                try:
                    with page.expect_response(
                            lambda r: "/api/query/stream" in r.url,
                            timeout=60000) as resp_info:
                        btn.click()
                    status = resp_info.value.status
                    page.wait_for_timeout(3000)   # 行上屏动画
                    shot("query-results")
                    if status != 200:
                        fail("query-status", f"批量查询 HTTP {status}")
                except Exception as e:
                    shot("query-results")
                    fail("query-response", f"批量查询无响应/异常: {type(e).__name__}: {e}")

        # ── 步骤 2:上传超限(17MB 合成体,前端预检就地拒,零出网)──
        # 体是 17MB 的重复字节,在临时目录生成用完即删;前端 validateFile
        # (>16MiB,#1740)拒在后端 upload_file_stream 之前,不落盘、不出网。
        upload_alert = None
        try:
            with tempfile.TemporaryDirectory(prefix="e2e-overlimit-") as td:
                big = Path(td) / "overlimit.txt"
                with open(big, "wb") as f:
                    f.write(b"1.1.1.1\n" * (OVERLIMIT_BYTES // 8 + 1))
                    f.truncate(OVERLIMIT_BYTES)
                # 输入方式切到「File Upload」页签(lookup-tab-file,LookupView
                # 双页签;FileUpload 只在 file 页签渲染),再把 17MB 体喂给隐藏 input
                file_tab = first_visible(page, ["#lookup-tab-file"], timeout_ms=5000)
                if file_tab is None:
                    fail("upload-tab", "首页没找到 File Upload 页签(#lookup-tab-file)")
                    raise _StepSkipped()   # 页签没找到就不再找 input
                file_tab.click()
                file_input = first_visible(
                    page, ["input[type='file'][accept='.txt,.csv']", "input[type='file']"],
                    state="attached")   # FileUpload 的 input 是 hidden className,不能等 visible
                if file_input is None:
                    fail("upload-input", "首页没找到文件上传入口(input[type=file])")
                else:
                    file_input.set_input_files(str(big))   # 隐藏 input 也可设文件
                    # role=alert 红条就地出「16MB」文案(EN/ZH 双语词条都含 16MB)
                    upload_alert = first_visible(
                        page, ["[role='alert']"], timeout_ms=5000)
                    alert_text = upload_alert.inner_text() if upload_alert else ""
                    page.wait_for_timeout(500)
                    shot("upload-too-large")
                    if upload_alert is None or not re.search(r"16\s*MB", alert_text):
                        fail("upload-alert",
                             f"上传超限未出 16MB 拒收文案(role=alert = {alert_text!r})")
                    else:
                        print("upload-too-large: alert 命中 16MB 文案")
                    # 零出网是独立判断:alert 文案没命中也要报告有没有出网
                    if upload_requests:
                        fail("upload-network",
                             f"上传超限竟发了 {len(upload_requests)} 个 /api/upload/stream 请求(应前端预检拒)")
                    elif upload_alert is not None:
                        print("upload-too-large: 零 /api/upload/stream 请求")
        except _StepSkipped:
            pass
        except Exception as e:
            fail("upload-step", f"上传超限步骤异常: {type(e).__name__}: {e}")

        # ── 管理台登录(有密码才做;2g 起三步都要登录态)────────────
        logged_in = False
        page.goto(args.base + "/admin", wait_until="networkidle", timeout=60000)
        if first_visible(page, ["#admin-password"], timeout_ms=5000) is None:
            # 登录门没出现 ≠ 已登录:每次都是新 browser.new_page(),不
            # 可能残留会话——真实含义是「登录门没渲染」(如 Cloudflare
            # 502 页)。仍往下走,步骤 3/4 会 FAIL 截图留证,偏保守。
            logged_in = True
        elif admin_pw is None:
            # 缺密码不是站点失败:按跳过计,退出码仍 0(2026-12-22 stage 2j
            # 教训——无人值守跑批没带密码,三步 FAIL 让整脚本退出 1,「没配」
            # 被伪装成「坏了」)。截图登录门留证但不计入 ok。
            shot("admin-login-skip")
            print("SKIP: 缺管理台密码(ADMIN_PW 或 ADMIN_PW_FILE/dev/.admin-pw;"
                  "不设命令行参数避免 ps 泄露),登录态各步跳过", file=sys.stderr)
            skipped = ["admin-login", "admin-settings-models",
                       "sources-disabled-greensnow", "sources-disabled-ip2proxy"]
        else:
          try:
            page.fill("#admin-email", "admin@ipradar.local")
            page.fill("#admin-password", admin_pw)
            page.click("form button[type='submit']")
          except Exception as e:
            fail("admin-login", f"登录填表/提交异常: {type(e).__name__}: {e}")
          try:
            page.wait_for_selector("#admin-password", state="hidden", timeout=15000)
            logged_in = True
          except Exception:
            fail("admin-login", "登录提交后登录门未消失(密码错或限流)")

        if logged_in:
            # ── 步骤 3:模型设置页(stage 2g 四次选择器未命中的那步)──
            # 选择器现读 SettingsModels.tsx:section[aria-label] 用词条
            # settings.models.title(EN=Models / ZH=模型);页内两行各是
            # OpsProviderCombobox(带 aria-label 的 input,非 <select>——
            # 这正是 2g 里 select 探针全落空的原因)。
            page.goto(args.base + "/admin?tab=settings&sub=models",
                      wait_until="networkidle", timeout=60000)
            section = first_visible(
                page,
                ["section[aria-label='Models']", "section[aria-label='模型']",
                 "section:has(h2:text-is('Models'))", "section:has(h2:text-is('模型'))"])
            if section is None:
                fail("admin-settings-models", "模型设置页 section 未渲染(aria-label Models/模型)")
            else:
                page.wait_for_timeout(2000)   # 目录 GET 落地、成本提示补齐
                # count() 只数挂载节点不看可见性:等完再数,并逐个 is_visible 验。
                # SettingsModels.tsx:health/discover 两轮各 provider+model,共 4 个
                combos = section.locator("input[role='combobox']")
                n_combo = combos.count()
                n_visible = sum(1 for i in range(n_combo) if combos.nth(i).is_visible())
                shot("admin-settings-models")
                if n_combo != 4 or n_visible != 4:
                    fail("admin-settings-models-combo",
                         f"模型页 section 里 combobox = {n_combo} 挂载 / {n_visible} 可见(应 4:health/discover × provider/model)")
                else:
                    print("admin-settings-models: section 命中,4 个 combobox 挂载且可见")

            # ── 步骤 4:来源页停用源(greensnow / ip2proxy)「停用原因」行 ──
            # SourcesPage.tsx:组头默认全收起,行按钮 id=sources-row-<源名>,
            # 详情展开后 DetailRow label = sources.detail.disabledReason
            # (EN=Disabled reason / ZH=停用原因),值为 disabledReason.license。
            page.goto(args.base + "/admin?tab=sources", wait_until="networkidle",
                      timeout=60000)
            if first_visible(page, ["h2"], timeout_ms=10000) is None:
                fail("sources-page", "来源页标题未渲染")
            else:
                # 组头点一个 React 就重渲染整列表,预收集的 handle 会失效——
                # 每次现查第一个仍收起的组头点下去,直到全开(2h 实跑教训:
                # .all() 一次性收集只展开了第一组,THREAT INTEL 组没开)
                for _ in range(8):
                    collapsed = page.locator(
                        "button[aria-controls^='sources-group-'][aria-expanded='false']")
                    if collapsed.count() == 0:
                        break
                    try:
                        collapsed.first.click()
                        page.wait_for_timeout(300)
                    except Exception:
                        break
                for src in ("greensnow", "ip2proxy"):
                    row = first_visible(page, [f"#sources-row-{src}"], timeout_ms=5000)
                    if row is None:
                        fail(f"sources-disabled-{src}", f"来源页找不到 {src} 行")
                        continue
                    try:
                        row.click()
                    except Exception as e:
                        fail(f"sources-disabled-{src}", f"{src} 行点击异常: {type(e).__name__}: {e}")
                        continue
                    # 断言限定到本行详情面板(#sources-detail-<源名>):全页
                    # text= 子串匹配会命中其他仍展开着的行(openDetails 是 Set,
                    # 同组多行可同时展开),本行点击没生效也恒绿
                    panel = page.locator(f"#sources-detail-{src}")
                    reason = first_visible(
                        page,
                        [f"#sources-detail-{src} >> text=Disabled reason",
                         f"#sources-detail-{src} >> text=停用原因",
                         f"#sources-detail-{src} >> text=Disabled for a license conflict",
                         f"#sources-detail-{src} >> text=许可冲突停用"])
                    page.wait_for_timeout(500)
                    shot(f"sources-disabled-{src}")
                    expanded = row.get_attribute("aria-expanded")
                    if reason is None or expanded != "true" or panel.count() == 0:
                        fail(f"sources-disabled-{src}-reason",
                             f"{src} 详情面板未见「停用原因」行(aria-expanded={expanded}, panel={panel.count()})")
                    else:
                        print(f"sources-disabled-{src}: 停用原因行可见(本行详情面板内)")

        # ── 步骤 5:管理台页签截图(匿名 = 登录门,演示守卫预期)────
        for tab in ("sources", "keys", "settings"):
            page.goto(args.base + "/admin?tab=" + tab,
                      wait_until="networkidle", timeout=60000)
            page.wait_for_timeout(3000)
            shot("admin-" + tab)

        browser.close()

    if skipped:
        print(f"done: 跳过 {len(skipped)} 步(缺管理台密码): " + ", ".join(skipped))
    else:
        print("done" if ok else "done (有 FAIL 项,见上)")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
