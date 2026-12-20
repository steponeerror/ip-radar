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
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_BASE = "https://ipradar.huxiao0207.dpdns.org"
REPO_ROOT = Path(__file__).resolve().parents[1]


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


def main() -> int:
    ap = argparse.ArgumentParser(description="部署 e2e 阶段截屏(演示站)")
    ap.add_argument("--stage", required=True, help="阶段名,如 2d;输出 assets/verification/<stage>/")
    ap.add_argument("--base", default=DEFAULT_BASE, help=f"站点根(缺省 {DEFAULT_BASE})")
    ap.add_argument("--executable-path", default=None,
                    help="chromium 可执行文件路径(缺省用 Playwright 管理的浏览器)")
    ap.add_argument("--api-smoke", action="store_true",
                    help="先跑一次双头 /api/query/stream 冒烟,非 200/3 行记 FAIL")
    args = ap.parse_args()

    out = REPO_ROOT / "assets" / "verification" / args.stage
    out.mkdir(parents=True, exist_ok=True)
    ok = True

    if args.api_smoke and not api_smoke(args.base):
        ok = False

    sync_playwright = _load_playwright()
    with sync_playwright() as p:
        launch_kwargs = {}
        if args.executable_path:
            launch_kwargs["executable_path"] = args.executable_path
        browser = p.chromium.launch(**launch_kwargs)
        page = browser.new_page(viewport={"width": 1440, "height": 900})

        def shot(name: str) -> None:
            ts = datetime.now(timezone.utc).strftime("%H%MZ")
            path = out / f"{name}-{ts}.png"
            page.screenshot(path=str(path), full_page=True)
            print("shot:", path)

        # 首页 + 批量查询 1.1.1.1 / 8.8.8.8
        page.goto(args.base, wait_until="networkidle", timeout=60000)
        shot("home")
        target = None
        for css in ("textarea", "input[type='text']", "#ip-input"):
            try:
                target = page.locator(css).first
                target.wait_for(state="visible", timeout=5000)
                break
            except Exception:
                target = None
                continue
        if target is None:
            print("FAIL: 首页没找到查询输入框", file=sys.stderr)
            ok = False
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
                print("FAIL: 没找到查询按钮", file=sys.stderr)
                ok = False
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
                        print(f"FAIL: 批量查询 HTTP {status}", file=sys.stderr)
                        ok = False
                except Exception as e:
                    shot("query-results")
                    print(f"FAIL: 批量查询无响应/异常: {type(e).__name__}: {e}",
                          file=sys.stderr)
                    ok = False

        # 管理台 /admin:演示站匿名 = 登录门;逐页签只看不改(演示守卫预期)
        for tab in ("sources", "keys", "settings"):
            page.goto(args.base + "/admin?tab=" + tab,
                      wait_until="networkidle", timeout=60000)
            page.wait_for_timeout(3000)
            shot("admin-" + tab)

        browser.close()

    print("done" if ok else "done (有 FAIL 项,见上)")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
