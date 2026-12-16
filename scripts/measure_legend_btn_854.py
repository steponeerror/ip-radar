# P1-1 实测(#854 评审修批):图例开关钮「? 算法说明」点击目标 ≥24px(规范 §四 D-16)。
# 夹具与服务复用 scripts/contrast_scan.py(dist 静态服务 + /api/* 拦截、query/stream
# 六行 NDJSON 夹具,不起后端):提交查询 → 结果表上屏 → 读开关钮
# getBoundingClientRect().height(修前按类名推算 20px:text-xs 行高 16 + py-0.5×2;
# 修后 min-h-6 应为 24)。深浅两轨各读一遍。
# 读数(修批后,1440×900):dark height = 24px(min-height=24px, line-height=16px);
# light height = 24px(同)。 -my-1 抵回行高,图例行不被撑高。
# 用法:python3 scripts/measure_legend_btn_854.py
import sys
import threading
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from contrast_scan import DIST, PORT, make_handle_api, run_public_query
from _browser import sync_playwright  # #1124:Playwright → Vibium 垫层


def main() -> int:
    if not (DIST / "index.html").exists():
        print(f"frontend/dist 不存在({DIST}),先跑 `cd frontend && npm run build`")
        return 2
    handle_api = make_handle_api()
    handler = partial(SimpleHTTPRequestHandler, directory=str(DIST))
    httpd = HTTPServer(("127.0.0.1", PORT), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            for theme in ("dark", "light"):
                # #1124:垫层 new_context(locale=) 抛 NotImplementedError(Vibium 无
                # locale),contrast_scan.open_public 带 locale 复用不了 → 按
                # open_public 原文内联(去 locale,init_script 写 localStorage 顶)
                ctx = browser.new_context(viewport={"width": 1440, "height": 900})
                ctx.add_init_script(
                    f"localStorage.setItem('ipradar-theme','{theme}');"
                    "localStorage.setItem('iplookup.locale','zh-CN')")
                page = ctx.new_page()
                page.route("**/api/**", handle_api)
                page.goto("http://127.0.0.1:%d/" % PORT,
                          wait_until="domcontentloaded", timeout=45000)
                page.wait_for_selector("#ips", timeout=45000)
                run_public_query(page)
                btn = page.wait_for_selector('button[aria-controls="score-legend"]',
                                             state="visible")
                h = btn.evaluate("el => el.getBoundingClientRect().height")
                line_h = btn.evaluate("el => getComputedStyle(el).lineHeight")
                min_h = btn.evaluate(
                    "el => getComputedStyle(el).minHeight")
                print(f"{theme}: legend-toggle height = {h}px "
                      f"(min-height={min_h}, line-height={line_h})")
                ctx.close()
            browser.close()
    finally:
        httpd.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
