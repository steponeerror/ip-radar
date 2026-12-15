# 票 #821 验收截屏:主查询页标签列(service chip 带厂商:谷歌云 / CDN · Cloudflare;
# cloud 在场压制 is_hosting「机房」)。前端 = 本分支构建产物(dist 静态服务,
# 共享 ops_screenshot_common 骨架);数据 = 演示站真值:page.route 把 /api/*
# 转发到演示站并注入演示站冒烟头(x-ipradar-client: web + Origin;CORS 不经
# 浏览器,代理侧注入;NDJSON 流整体缓冲后回放,query/stream 非常驻连接)。
# 运行:cd frontend && npm run build && python3 scripts/lookup_tags_screenshot.py
# 工件四件(报告引用,不提交):66.249.70.136 + 104.16.0.1 各亮/暗 1440。
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ops_screenshot_common import serve_dist, sync_playwright

PORT = 4181
DEMO = "https://ipradar.huxiao0207.dpdns.org"
# 演示站冒烟头(AGENTS.md「查询冒烟 = POST /api/query/stream 双头」)
INJECTED_HEADERS = {
    "x-ipradar-client": "web", "Origin": DEMO,
    # #1124 实测:Cloudflare 拦 Python-urllib UA(403);仿 Chrome UA 才过
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
}
OUT_DIR = Path(__file__).resolve().parents[1] / "assets" / "verification" / "821-service-chips"
IPS = "66.249.70.136\n104.16.0.1"


def proxy_api(route):
    """/api/* → 演示站同名路径(只换 host,注入冒烟头,其余透传)。"""
    path = urlparse(route.request.url).path
    if path == "/api/events":
        # #1124:任务面 SSE 不能透传(urllib read() 会在流上永久阻塞),
        # 回填空流(同 build_handle_api 形状)
        return route.fulfill(content_type="text/event-stream", body="")
    # Vibium 无 route.fetch(#1124):改 urllib 带注入头自取真实响应再回填;
    # method/post_data 必须透传(query/stream 是 POST,Playwright 的
    # route.fetch 会沿用,urllib 缺省 GET → 演示站 405,行永远不上屏);
    # post_data 是 str,urllib 要 bytes(实测 str 直接报 TypeError)
    data = route.request.post_data
    if isinstance(data, str):
        data = data.encode("utf-8")
    req = urllib.request.Request(DEMO + path,
                                 data=data,
                                 headers=INJECTED_HEADERS,
                                 method=route.request.method)
    # P2-9(#1124 评审):演示站回 4xx/5xx(限流 429 很常见)时 urlopen 抛
    # HTTPError,不再让脚本中断——把上游状态码和错误体原样回给页面
    # (对齐 Playwright route.fetch 把状态码透传的行为)。
    try:
        resp_ctx = urllib.request.urlopen(req, timeout=120)
    except urllib.error.HTTPError as e:
        route.fulfill(status=e.code,
                      content_type=e.headers.get("Content-Type"),
                      body=e.read().decode("utf-8"))
        return
    with resp_ctx as upstream:
        route.fulfill(status=upstream.status,
                      content_type=upstream.headers.get("Content-Type"),
                      body=upstream.read().decode("utf-8"))


def shot(page, theme, name):
    page.add_init_script(f"localStorage.setItem('ipradar-theme', '{theme}')")
    page.add_init_script("localStorage.setItem('iplookup.locale', 'zh-CN')")
    page.goto(f"http://127.0.0.1:{PORT}/")
    page.fill("#ips", IPS)
    page.click("button[type=submit]")
    page.find(text="66.249.70.136", timeout=120000)
    page.find(text="104.16.0.1", timeout=120000)
    page.wait_for_timeout(500)  # 行进场动画(row-in)消停
    page.screenshot(path=str(OUT_DIR / name), full_page=True)
    print(f"saved {OUT_DIR / name}")


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    httpd = serve_dist(PORT)
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.route("**/api/**", proxy_api)
            # 暗/亮都由 shot() 显式写 ipradar-theme(#837 起无存值时跟系统,
            # 「缺省即暗」已不成立)
            shot(page, "dark", "lookup-tags-dark.png")
            shot(page, "light", "lookup-tags-light.png")
            browser.close()
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    main()
