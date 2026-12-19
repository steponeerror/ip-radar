# 2026-12-18 部署(offensive-ai-agent 类型 + offensive_agency 新源)验收截屏。
# 前端 = 主检出 frontend 构建产物(dist 静态服务,共享 ops_screenshot_common
# 骨架,同 lookup_tags_screenshot.py 形状);数据 = 演示站真值:page.route 把
# /api/* 转发到演示站并注入演示站冒烟头(x-ipradar-client: web + Origin)。
# 运行:cd frontend && npm run build && python3 scripts/offensive_agency_screenshot.py
# 工件(报告引用,不提交):assets/verification/offensive-ai-agent/ 下
# 82.158.196.162(probable)/ 98.142.247.31(confirmed)/ 8.163.39.188(双智能体)
# 各一张结果表 + 98.142.247.31 一张详情面板(agent / level 在 extra)。
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ops_screenshot_common import serve_dist, sync_playwright

PORT = 4191
DEMO = "https://ipradar.huxiao0207.dpdns.org"
INJECTED_HEADERS = {
    "x-ipradar-client": "web", "Origin": DEMO,
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
}
OUT_DIR = Path(__file__).resolve().parents[1] / "assets" / "verification" / "offensive-ai-agent"
IPS = "82.158.196.162\n98.142.247.31\n8.163.39.188"


def proxy_api(route):
    """/api/* → 演示站同名路径(只换 host,注入冒烟头,其余透传)。"""
    path = urlparse(route.request.url).path
    if path == "/api/events":
        return route.fulfill(content_type="text/event-stream", body="")
    data = route.request.post_data
    if isinstance(data, str):
        data = data.encode("utf-8")
    req = urllib.request.Request(DEMO + path,
                                 data=data,
                                 headers=INJECTED_HEADERS,
                                 method=route.request.method)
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


def shot_all_rows(page, name):
    page.add_init_script("localStorage.setItem('ipradar-theme', 'dark')")
    page.add_init_script("localStorage.setItem('iplookup.locale', 'zh-CN')")
    page.goto(f"http://127.0.0.1:{PORT}/")
    page.fill("#ips", IPS)
    page.click("button[type=submit]")
    page.find(text="8.163.39.188", timeout=120000)
    page.wait_for_timeout(500)
    page.screenshot(path=str(OUT_DIR / name), full_page=True)
    print(f"saved {OUT_DIR / name}")


def shot_detail(page, ip, name):
    page.add_init_script("localStorage.setItem('ipradar-theme', 'dark')")
    page.add_init_script("localStorage.setItem('iplookup.locale', 'zh-CN')")
    page.goto(f"http://127.0.0.1:{PORT}/")
    page.fill("#ips", ip)
    page.click("button[type=submit]")
    page.find(text=ip, timeout=120000)
    page.wait_for_timeout(500)
    page.locator("tbody tr").first.click()
    page.wait_for_timeout(1000)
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
            shot_all_rows(page, "results-dark.png")
            shot_detail(page, "98.142.247.31", "detail-confirmed-dark.png")
            browser.close()
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    main()
