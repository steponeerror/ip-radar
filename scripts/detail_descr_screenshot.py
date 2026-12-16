# 详情增量第 1 票(descr 出口)验收截屏:滥用联系人下挂行「注册描述」。
# 范式同 lookup_tags_screenshot(#821):dist 静态服务 + /api/* 路由拦截,
# 不起后端;开发机不出网,壳层端点走 ops_screenshot_common 默认夹具,
# /api/query/stream 回放一段真实 NDJSON —— result 由本票 worktree 代码对
# 主检出纪元(只读,IP_RADAR_DATA_DIR 指主检出 backend/data)真实算出:
# RIPE 地址 2.26.0.5(网段 2.26.0.0/21,descr「play2go.cloud - Cheap and
# reliable hosting」,rir_abuse 单证人 context 透传)。
# 运行:cd frontend && npm run build && python3 scripts/detail_descr_screenshot.py
# 工件(报告引用,不提交):assets/verification/detail-1-descr/ 1440 暗色 zh。
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ops_screenshot_common as osc
from ops_screenshot_common import build_handle_api, serve_dist, sync_playwright

PORT = 4187
REPO = Path(__file__).resolve().parents[1]
_wt = REPO / ".worktrees" / "detail-1-descr" / "frontend" / "dist"
osc.DIST = _wt if _wt.exists() else REPO / "frontend" / "dist"   # worktree 删后落主检出
OUT_DIR = REPO / "assets" / "verification" / "detail-1-descr"

RESULT = {'ip': '2.26.0.5',
 'country': {'value': 'FI',
             'confidence': 98,
             'algorithm': 'logodds',
             'sources': [{'source': 'dbip_city',
                          'value': 'FI',
                          'reliability': 0.8,
                          'authoritative': False},
                         {'source': 'geolite_city',
                          'value': 'FI',
                          'reliability': 0.85,
                          'authoritative': False},
                         {'source': 'ipinfo_lite',
                          'value': 'FI',
                          'reliability': 0.95,
                          'authoritative': False},
                         {'source': 'iptoasn',
                          'value': 'GB',
                          'reliability': 0.9,
                          'authoritative': False}],
             'alternatives': [{'value': 'FI', 'probability': 97.7},
                              {'value': 'GB', 'probability': 2.0}]},
 'city': {'value': 'Helsinki',
          'confidence': 100,
          'algorithm': 'voting',
          'sources': [{'source': 'dbip_city',
                       'value': 'Helsinki',
                       'reliability': 0.8,
                       'authoritative': False},
                      {'source': 'geolite_city',
                       'value': 'Helsinki',
                       'reliability': 0.85,
                       'authoritative': False}]},
 'city_zh': '赫尔辛基',
 'location': {'lat': 60.1719, 'lon': 24.9347, 'accuracy_radius': 20},
 'registration': None,
 'asn': {'value': 215439,
         'confidence': 99,
         'algorithm': 'logodds',
         'sources': [{'source': 'ipinfo_lite',
                      'value': 215439,
                      'reliability': 0.95,
                      'authoritative': False},
                     {'source': 'iptoasn',
                      'value': 215439,
                      'reliability': 0.9,
                      'authoritative': False}],
         'alternatives': [{'value': 215439, 'probability': 99.4}]},
 'as_name': {'value': 'PLAY2GO INTERNATIONAL LIMITED',
             'confidence': 95,
             'algorithm': 'authority',
             'sources': [{'source': 'ipinfo_lite',
                          'value': 'PLAY2GO INTERNATIONAL LIMITED',
                          'reliability': 0.95,
                          'authoritative': False},
                         {'source': 'iptoasn',
                          'value': 'PLAY2GO-NET',
                          'reliability': 0.9,
                          'authoritative': False}]},
 'as_org': {'value': 'PLAY2GO INTERNATIONAL LIMITED',
            'confidence': 80,
            'algorithm': 'authority',
            'sources': [{'source': 'caida_asorg',
                         'value': 'PLAY2GO INTERNATIONAL LIMITED',
                         'reliability': 0.8,
                         'authoritative': True}]},
 'abuse_contact': {'value': 'abuse@play2go.cloud',
                   'confidence': 85,
                   'algorithm': 'authority',
                   'sources': [{'source': 'rir_abuse',
                                'value': 'abuse@play2go.cloud',
                                'reliability': 0.85,
                                'authoritative': True}],
                   'context': {'contact_name': 'Abuse contact role object',
                               'descr': 'play2go.cloud - Cheap and reliable hosting',
                               'created': '2026-04-16T16:05:02Z',
                               'last_modified': '2026-04-16T16:05:02Z'}},
 'org_name': {'value': 'PLAY2GO INTERNATIONAL LIMITED',
              'confidence': 85,
              'algorithm': 'authority',
              'sources': [{'source': 'rir_abuse',
                           'value': 'PLAY2GO INTERNATIONAL LIMITED',
                           'reliability': 0.85,
                           'authoritative': True}]},
 'ip_range': {'value': '2.26.0.0/24',
              'confidence': 85,
              'algorithm': 'specificity',
              'sources': [{'source': 'ipinfo_lite',
                           'value': '2.26.0.0/24',
                           'reliability': 0.95,
                           'authoritative': False},
                          {'source': 'iptoasn',
                           'value': '2.26.0.0/22',
                           'reliability': 0.9,
                           'authoritative': False}]},
 'is_isp': False,
 'threat': {'verdict': 'benign',
            'confidence': 0,
            'types': [],
            'is_cdn': False,
            'first_hand_source_count': 0},
 'classifications': {},
 'attributes': {'as_domain': [{'source': 'ipinfo_lite',
                               'value': 'play2go.cloud',
                               'native_type': None}]},
 'is_reserved': False}

_NDJSON = "\n".join([
    '{"type": "start", "total": 1}',
    '{"type": "row", "idx": 0, "result": ' +
    __import__("json").dumps(RESULT, ensure_ascii=False) + "}",
    '{"type": "progress", "done": 1, "total": 1}',
    '{"type": "done", "invalid_lines": 0, "ipv6_unsupported": 0}',
]) + "\n"

_DB_STATUS = {
    "last_updated": "2026-12-06T14:00:00Z", "total_records": 1,
    "scalar_records": 1, "threat_records": 0, "asset_records": 0,
    "is_stale": False, "stale_sources": [], "stale_source_count": 0,
    "warnings": [], "warming_up": False,
    "auto_refresh": {"enabled": False, "running": False},
}
_handle_api = build_handle_api({"/db-status": _DB_STATUS})


def _proxy_api(route):
    from urllib.parse import urlparse
    path = urlparse(route.request.url).path
    if path == "/api/query/stream":
        return route.fulfill(content_type="application/x-ndjson", body=_NDJSON)
    return _handle_api(route)


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    httpd = serve_dist(PORT)
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1440, "height": 900},
                                    color_scheme="dark")
            page.route("**/api/**", _proxy_api)
            page.add_init_script("localStorage.setItem('ipradar-theme', 'dark')")
            page.add_init_script("localStorage.setItem('iplookup.locale', 'zh-CN')")
            page.goto(f"http://127.0.0.1:{PORT}/")
            page.fill("#ips", "2.26.0.5")
            page.click("button[type=submit]")
            page.find(text="2.26.0.5", timeout=60000)  # #1124:text= → find(text=)
            page.wait_for_timeout(500)
            # #1124:垫层 get_by_text(...).first 命中 TD 内文本元素,Vibium click
            # 不触发行展开(Playwright 同点法可);改点行本身,行为等价(展开详情)
            page.locator("tbody tr").first.click()
            page.find(text="注册描述", timeout=15000)  # #1124:text= → find(text=)
            page.wait_for_timeout(400)
            page.screenshot(path=str(OUT_DIR / "detail-1-descr-dark-zh-1440.png"),
                            full_page=True)
            print(f"saved {OUT_DIR / 'detail-1-descr-dark-zh-1440.png'}")
            browser.close()
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    main()
