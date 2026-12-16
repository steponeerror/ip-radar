# P1-1 实测(#852 评审修批):prefers-reduced-motion: reduce 下 hover 缩放是否真停。
# 范式同 ops_screenshot_common.py:dist 静态服务 + 不起后端;emulate_media(reduced_motion)
# 后 hover IpInput 提交钮,读 getComputedStyle(btn).scale——hover 后等 500ms 再读
# (transition-transform 含 scale,立即读会截到过渡中间值);再插同款类名探针元素,
# 读真实打包样式表下的 animationName(真实查询无后端 501 回得太快,loading 态上不了屏)。
# 读数(修批后):scale = none;spin/shimmer/ping animationName = none。
# 修前(旧规则 transform: none)实测:scale = 1.02(#852 评审 P1-1 坐实)。
# 用法:python3 scripts/measure_reduce_scale_852.py [dist 路径]
import sys
import threading
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

from _browser import sync_playwright  # #1124:Playwright → Vibium 垫层

DIST = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "frontend" / "dist")


def serve(dist: Path, port: int) -> HTTPServer:
    handler = partial(SimpleHTTPRequestHandler, directory=str(dist))
    httpd = HTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def main() -> int:
    httpd = serve(DIST, 8931)
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page()
            page.emulate_media(reduced_motion="reduce")
            page.goto("http://127.0.0.1:8931/")
            btn = page.wait_for_selector('button[type="submit"]', state="visible")
            btn.hover()
            page.wait_for_timeout(500)  # transition-transform(150ms)走完再读
            scale = btn.evaluate("el => getComputedStyle(el).scale")
            transform = btn.evaluate("el => getComputedStyle(el).transform")
            print(f"submit-button scale        = {scale}")
            print(f"submit-button transform    = {transform}")

            # 第二段:页内探针——插入带同款类名的探针元素,读真实打包样式表下的
            # animationName(真实查询无后端 501 回得太快,loading 态上不了屏);
            # 类名命中的就是 dist 里的真实规则,等价于对真实元素读数
            probes = page.evaluate(
                """() => {
                  const sels = {
                    'animate-spin': 'animate-spin',
                    'shimmer': 'animate-[shimmer_1.5s_ease-in-out_infinite]',
                    'animate-ping': 'animate-ping',
                  };
                  const out = {};
                  for (const [k, cls] of Object.entries(sels)) {
                    const el = document.createElement('div');
                    el.className = cls;
                    document.body.appendChild(el);
                    out[k] = getComputedStyle(el).animationName;
                    el.remove();
                  }
                  return out;
                }"""
            )
            print(f"animate-spin animationName = {probes['animate-spin']}")
            print(f"shimmer    animationName = {probes['shimmer']}")
            print(f"animate-ping animationName = {probes['animate-ping']}")
            browser.close()
    finally:
        httpd.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
