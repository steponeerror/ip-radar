# 票 #869 验收截屏:DNS 双芯片合并(同一行已有 service dns 芯片时不再出
# classification dns 芯片)。前端 = 本分支构建产物(dist 静态服务,共享
# ops_screenshot_common 骨架);数据 = 本地 mock(开发机到演示站 203.88.116.84
# 不通,2026-12-05 实测 curl 超时——改走 ops_screenshot_common 同款「纯前端
# mock 面」:/api/query/stream 回放 NDJSON 夹具,夹具行是 1.1.1.1 / 8.8.8.8
# 的真实载荷形状,classifications.dns 双证 + attributes.service dns 双证人且
# native_type 不同(生产形态:dns_public 段落 slug + curated_infra 显示名,
# 照 serviceFold.ts 折并判据厂商为 null → 两枚同为裸 DNS;修批 P2-2:首版
# 单证人「DNS | 厂商」与生产不同构,已改)。改前应见双芯片,改后只剩
# 裸 DNS 牌一枚)。
# 运行:cd frontend && npm run build && python3 scripts/dns_chip_screenshot_869.py [before|after]
# 工件四件(报告引用,不提交):{before,after} × 亮/暗 1440,每张含两行
# (1.1.1.1 / 8.8.8.8)。before 要先用基线 dist 构建再传 before 参数:
# git checkout <压制改动前的提交(如 9ca939d0)> && (npm run build 在 frontend/)
# && 拷回本脚本 → python3 ... before;after 用本分支构建传 after(缺省)。
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ops_screenshot_common import serve_dist

from _browser import sync_playwright  # #1124:Playwright → Vibium 垫层

PORT = 4187
OUT_DIR = Path(__file__).resolve().parents[1] / "assets" / "verification" / "869-dns-chip"
IPS = "1.1.1.1\n8.8.8.8"
STAGE = sys.argv[1] if len(sys.argv) > 1 else "after"  # before | after


def mf(value, confidence=95):
    return {"value": value, "confidence": confidence, "algorithm": "cascade",
            "sources": [{"source": "mock", "value": value, "reliability": 0.9,
                         "authoritative": True}]}


def row(ip, as_name, provider):
    """真实载荷形状:classifications.dns(detected/conf>0)+ attributes.service
    dns 双证人、native_type 不同(照 serviceFold.ts 折并判据厂商为 null)。"""
    return {
        "ip": ip, "country": mf("US"), "city": mf("Mountain View"),
        "asn": mf(13335 if ip == "1.1.1.1" else 15169), "as_name": mf(as_name),
        "ip_range": mf(f"{ip}/24"), "is_isp": False,
        "classifications": {
            "dns": {"type": "dns", "verdict": "benign", "detected": True,
                    "confidence": 80, "algorithm": "voting", "corroborated": False,
                    "reporter_total": 1, "verdict_conflict": False,
                    "has_archive": False, "malware_names": [], "details": [],
                    "sources": []},
        },
        "attributes": {
            "service": [
                {"source": "dns_public", "value": "dns", "native_type": provider},
                # 第二证人(生产双证形态):native_type 与首个不同 → 厂商折并为 null
                {"source": "curated_infra", "value": "dns",
                 "native_type": f"{as_name} (curated)"},
            ],
        },
    }


ROWS = [row("1.1.1.1", "Cloudflare", "Cloudflare"), row("8.8.8.8", "Google", "Google")]
NDJSON = "\n".join([
    json.dumps({"type": "start", "total": len(ROWS)}),
    *[json.dumps({"type": "row", "idx": i, "result": r}) for i, r in enumerate(ROWS)],
    json.dumps({"type": "progress", "done": len(ROWS), "total": len(ROWS)}),
    json.dumps({"type": "done", "invalid_lines": 0, "ipv6_unsupported": 0,
                "error": None, "code": None}),
]) + "\n"

# 壳层最小合法形状(照 ops_screenshot_common._DEFAULTS 的精神,只留本页触发的)
MOCKS = {
    "/api/version": {"current": f"869-{STAGE}-mock", "latest": None,
                     "update_available": False, "summary": None, "release_url": "",
                     "self_update_enabled": False, "public_demo": False},
    # DbStatusBar 直读 scalar_records 等并 toLocaleString,缺键会崩(2026-12-04
    # 教训已录 MEMORY;形状照 contrast_scan.py DB_STATUS 夹具)
    "/api/db-status": {"last_updated": "2026-12-05T00:00:00Z",
                      "total_records": 1234567, "scalar_records": 1100000,
                      "threat_records": 120000, "asset_records": 14567,
                      "is_stale": False, "warnings": [], "warming_up": False},
    "/api/users/me": {"id": "u1", "email": "admin@ipradar.local"},
    "/api/sources": [],
}


def mock_api(route):
    from urllib.parse import urlparse
    path = urlparse(route.request.url).path
    if path == "/api/query/stream":
        route.fulfill(status=200, content_type="application/x-ndjson", body=NDJSON)
    else:
        route.fulfill(status=200, content_type="application/json",
                      body=json.dumps(MOCKS.get(path, {})))


def shot(page, theme, name):
    page.add_init_script(f"localStorage.setItem('ipradar-theme', '{theme}')")
    page.add_init_script("localStorage.setItem('iplookup.locale', 'zh-CN')")
    page.goto(f"http://127.0.0.1:{PORT}/")
    page.fill("#ips", IPS)
    page.click("button[type=submit]")
    page.find(text="8.8.8.8", timeout=60000)  # #1124:text= → find(text=)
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
            page.route("**/api/**", mock_api)
            shot(page, "dark", f"{STAGE}-dark.png")
            shot(page, "light", f"{STAGE}-light.png")
            browser.close()
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    main()
