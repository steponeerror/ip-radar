# 详情增量第 4 票(网页汇总行 + 结果表短名 + CSV 两列)验收截屏。
# 范式同 detail_descr_screenshot.py(第 1 票):dist 静态服务 + /api/* 路由拦截,
# 不起后端;/api/query/stream 回放两段真实结果 —— result 由主检出 backend
# (master,含 #948 汇总层)对主检出纪元只读真实算出,先落 dev/t4-results.json:
#   cd backend && .venv/bin/python -c "..."  (见本仓 t4-work-log.md)
# 地址:RIPE 2.26.0.5(rir_abuse descr 下挂行)+ 114.67.87.14(threatfox +
# urlhaus 同组双证人,汇总行 family=p2pinfect、首见 2026-08-11、末见 2026-08-31)。
# 运行:cd frontend && npm run build && python3 scripts/detail4_screenshot.py
# 工件(报告引用,不提交):主检出 assets/verification/detail-4/ 深/浅各 2 张。
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ops_screenshot_common as osc
from ops_screenshot_common import build_handle_api, serve_dist, sync_playwright

PORT = 4189
WT = Path(__file__).resolve().parents[1]          # .worktrees/detail-4-ui
MAIN = WT.parent.parent                            # 主检出仓根
osc.DIST = WT / "frontend" / "dist"
OUT_DIR = MAIN / "assets" / "verification" / "detail-4"

RESULTS = json.loads((WT / "dev" / "t4-results.json").read_text())

_DB_STATUS = {
    "last_updated": "2026-12-06T14:00:00Z", "total_records": 2,
    "scalar_records": 2, "threat_records": 1, "asset_records": 0,
    "is_stale": False, "stale_sources": [], "stale_source_count": 0,
    "warnings": [], "warming_up": False,
    "auto_refresh": {"enabled": False, "running": False},
}
_handle_api = build_handle_api({"/db-status": _DB_STATUS})


def _ndjson(ip: str) -> str:
    result = RESULTS[ip]
    return "\n".join([
        '{"type": "start", "total": 1}',
        '{"type": "row", "idx": 0, "result": ' +
        json.dumps(result, ensure_ascii=False) + "}",
        '{"type": "progress", "done": 1, "total": 1}',
        '{"type": "done", "invalid_lines": 0, "ipv6_unsupported": 0}',
    ]) + "\n"


def _proxy_api(route):
    from urllib.parse import urlparse
    path = urlparse(route.request.url).path
    if path == "/api/query/stream":
        body = route.request.post_data or ""
        ip = json.loads(body).get("ips", [""])[0]
        return route.fulfill(content_type="application/x-ndjson", body=_ndjson(ip))
    return _handle_api(route)


def shoot(theme: str, ip: str, wait_text: str, fname: str):
    theme_ls = {"dark": "dark", "light": "light"}[theme]
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900},
                                color_scheme=theme)
        page.route("**/api/**", _proxy_api)
        page.add_init_script(
            f"localStorage.setItem('ipradar-theme', '{theme_ls}')")
        page.add_init_script("localStorage.setItem('iplookup.locale', 'zh-CN')")
        page.goto(f"http://127.0.0.1:{PORT}/")
        page.fill("#ips", ip)
        page.click("button[type=submit]")
        page.find(text=ip, timeout=60000)  # #1124:text= 专有语法 → find(text=)
        page.wait_for_timeout(500)
        # #1124:垫层 get_by_text(...).first 命中 TD 内文本元素,Vibium click
        # 不触发行展开(Playwright 同点法可);改点行本身,行为等价(展开详情)
        page.locator("tbody tr").first.click()
        page.find(text=wait_text.removeprefix("text="), timeout=15000)  # #1124:text= → find(text=)
        page.wait_for_timeout(400)
        page.screenshot(path=str(OUT_DIR / fname), full_page=True)
        print(f"saved {OUT_DIR / fname}")
        browser.close()


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    httpd = serve_dist(PORT)
    try:
        # 威胁地址:汇总行(家族 chips + 首见 — 末见)与结果表短名同屏
        shoot("dark", "114.67.87.14", "text=p2pinfect",
              "detail-4-summary-dark-zh-1440.png")
        shoot("light", "114.67.87.14", "text=p2pinfect",
              "detail-4-summary-light-zh-1440.png")
        # RIPE 地址:descr 下挂行照旧(无 classifications,无汇总行)
        shoot("dark", "2.26.0.5", "text=注册描述",
              "detail-4-descr-dark-zh-1440.png")
        shoot("light", "2.26.0.5", "text=注册描述",
              "detail-4-descr-light-zh-1440.png")
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    main()
