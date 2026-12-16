# tr_focus_evidence_843.py — #843 评审修批 P2-2:tr 内画轮廓的真浏览器证据。
#
# 背景:ResultTable 数据行的焦点形态(focus-visible:outline-2
# -outline-offset-2 outline-ring)在 jsdom 里只验类名,Tailwind 不算样式;
# 评审(#851 P2-2)要求与当初审计同级证据 = Chromium 计算样式 + 深/浅截图。
#
# 输入:frontend/dist(vite build 产物,先 `cd frontend && npm run build`)
# + /api/* 夹具(复用 contrast_scan.py 的六 IP 结果夹具,不起后端、不碰网)。
# 聚焦方式 = 键盘 Tab 走进表(文本筛选框后的第 9 个停靠点之后是首个 tr;
# 循环探测 document.activeElement,不数死步数)。
#
# 判定:聚焦 tr 的计算样式必须为 outline-style: solid / outline-width: 2px /
# outline-offset: -2px(#817 S-8 内画轮廓形态),不满足退出 3。
#
# 运行:cd frontend && npm run build && python3 scripts/tr_focus_evidence_843.py
# 工件:assets/verification/843-table-focus/tr-focus-{dark,light}.png(不入仓),
# 计算样式读数打印到 stdout(抄进 work-log)。
import json
import os
import sys
import threading
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

os.environ.setdefault("IP_RADAR_SCAN_PORT", "4193")  # 错开 contrast_scan 的 4177
import contrast_scan as cs  # noqa: E402  (夹具与查询驱动复用,PORT 随环境走)

OUT_DIR = REPO / "assets" / "verification" / "843-table-focus"
PORT = cs.PORT

READ_JS = """() => {
  const el = document.activeElement;
  const cs = getComputedStyle(el);
  return {
    tag: el.tagName,
    text: (el.textContent || '').trim().slice(0, 24),
    outlineStyle: cs.outlineStyle,
    outlineWidth: cs.outlineWidth,
    outlineOffset: cs.outlineOffset,
    outlineColor: cs.outlineColor,
  };
}"""


def focus_first_tr(page):
    """键盘 Tab 走进结果表,停在首个可聚焦的数据行 tr 上。"""
    page.keyboard.press("Tab")
    for _ in range(40):
        info = page.evaluate("() => ({tag: document.activeElement.tagName, row: !!document.activeElement.closest('tbody')})")
        if info["tag"] == "TR" and info["row"]:
            return
        page.keyboard.press("Tab")
    raise RuntimeError("40 次 Tab 内没走到 tbody 里的 tr——聚焦路径失效,证据不可信")


def main():
    from _browser import sync_playwright  # #1124:Playwright → Vibium 垫层

    if not (cs.DIST / "index.html").exists():
        print(f"frontend/dist 不存在({cs.DIST}),先跑 `cd frontend && npm run build`")
        return 2
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    handle_api = cs.make_handle_api()
    handler = partial(SimpleHTTPRequestHandler, directory=str(cs.DIST))
    httpd = HTTPServer(("127.0.0.1", PORT), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    rc = 0
    try:
        with sync_playwright() as p:
            exe = os.environ.get("IP_RADAR_SCAN_CHROMIUM") or None
            browser = p.chromium.launch(executable_path=exe) if exe else p.chromium.launch()
            for theme in ("dark", "light"):
                # locale 模拟 Vibium 无(#1124);下面 add_init_script 已写 localStorage 钉语言
                ctx = browser.new_context(viewport={"width": 1440, "height": 900})
                ctx.add_init_script(
                    f"localStorage.setItem('ipradar-theme','{theme}');"
                    "localStorage.setItem('iplookup.locale','zh-CN')")
                page = ctx.new_page()
                page.route("**/api/**", handle_api)
                page.goto("http://127.0.0.1:%d/" % PORT, wait_until="networkidle", timeout=45000)
                cs.run_public_query(page)
                focus_first_tr(page)
                page.wait_for_timeout(200)
                r = page.evaluate(READ_JS)
                ok = (r["outlineStyle"] == "solid" and r["outlineWidth"] == "2px"
                      and r["outlineOffset"] == "-2px")
                print(f"[{theme}] focused <{r['tag']}>「{r['text']}」 "
                      f"outline-style={r['outlineStyle']} outline-width={r['outlineWidth']} "
                      f"outline-offset={r['outlineOffset']} outline-color={r['outlineColor']} "
                      f"→ {'PASS' if ok else 'FAIL'}")
                if not ok:
                    rc = 3
                page.locator("table").first.screenshot(path=str(OUT_DIR / f"tr-focus-{theme}.png"))
                print(f"saved {OUT_DIR / f'tr-focus-{theme}.png'}")
                ctx.close()
            browser.close()
    finally:
        httpd.shutdown()
    return rc


if __name__ == "__main__":
    sys.exit(main())
