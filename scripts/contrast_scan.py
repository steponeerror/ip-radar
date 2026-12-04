# contrast_scan.py — 对比度视觉门(票 #842,Critical)。
#
# 输入:frontend/dist(vite build 产物,先跑 `npm run build`)+ /api/* 夹具
# 拦截,不起后端。页面面 = 公开结果页(6 IP 夹具,展开 1 行,判定/类别/
# 证据行芯片全上屏)+ 设置供应商页;深浅两套主题,视口 1440。
#
# 判定:对可见文本叶子算 WCAG 对比度(文字色 vs 向上第一个不透明背景,
# alpha 逐层混合),阈值一律 4.5:1(本仓正文无 ≥18.66px bold 大字面,
# 不按大字 3:1 放宽)。
#
# 白名单:纯分隔符文本(: · | — / 与空白)。分隔符不是正文,不持语义,
# 豁免并逐条打印注明;除此之外任何命中都让本脚本退出 1。
#
# 输出列:页面 主题 文本 选择器 前景 背景 比值。
#
# CI:.github/workflows/ci.yml frontend job,build 之后
# (pip install playwright && playwright install chromium --with-deps)。
# 本机运行:python3 scripts/contrast_scan.py(dist 缺先建;chromium 路径
# 非标准时设 IP_RADAR_SCAN_CHROMIUM=<chrome 可执行文件>)。
import json
import os
import sys
import threading
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DIST = Path(os.environ.get("IP_RADAR_SCAN_DIST", REPO / "frontend" / "dist"))
PORT = int(os.environ.get("IP_RADAR_SCAN_PORT", "4177"))
THRESHOLD = 4.5

IPS = ["1.1.1.1", "5.9.0.1", "173.212.193.1", "8.8.8.8", "185.220.101.1", "205.185.112.1"]

# 纯分隔符白名单:仅由下列字符(含空白)组成的文本叶子
SEPARATOR_CHARS = set(":·|—/-– ")

# ---- /api/* 夹具(形状对齐 backend ipdb/_types.LookupResult.to_dict)----

def _field(v, conf=100, alg="authority"):
    return {"value": v, "confidence": conf, "algorithm": alg, "sources": []}

# 富证据行:判定三色 + 原生类别 + CVE + 恶意软件名 + 厂商名都上屏,
# 让扫描门真见到这些芯片面(#842 第 2 项的验收面)。
RICH_DETAIL = {
    "ip": "185.220.101.1",
    "country": _field("Germany"), "city": _field("Falkenstein"),
    "city_zh": None, "location": None, "registration": None,
    "asn": _field(62041), "as_name": _field("VHOST LNS"),
    "as_org": None, "abuse_contact": None, "org_name": None,
    "ip_range": _field("185.220.101.0/24"), "is_isp": False,
    "classifications": {
        "c2_server": {
            "type": "c2_server", "verdict": "malicious", "detected": True,
            "confidence": 85, "algorithm": "voting", "corroborated": True,
            "reporter_total": 3, "verdict_conflict": False, "has_archive": True,
            "malware_names": ["cobaltstrike"],
            "details": [
                {"source": "threatfox", "verdict": "malicious", "reliability": 90,
                 "malware_name": "cobaltstrike", "native_confidence": "high",
                 "first_seen": "2026-11-01", "last_seen": "2026-12-01",
                 "comment": "C2 payload observed", "tags": ["c2"],
                 "native_categories": ["c2", "botnet"]},
                {"source": "honyport", "verdict": "malicious", "reliability": 80,
                 "native_confidence": None,
                 "extra": {"techniques": ["cmd:whoami"],
                           "user_agents": ["curl/8.0"], "total_events": 12,
                           "cves": ["CVE-2021-44228"]}},
            ],
            "sources": [],
        },
        "scanner": {
            "type": "scanner", "verdict": "suspicious", "detected": True,
            "confidence": 45, "algorithm": "logodds", "corroborated": False,
            "reporter_total": 1, "verdict_conflict": False, "has_archive": False,
            "malware_names": [],
            "details": [{"source": "ipsum", "verdict": "suspicious",
                         "reliability": 55, "native_categories": ["scan"],
                         "native_confidence": 3}],
            "sources": [],
        },
    },
    "attributes": {},
}

BENIGN_DETAIL = {
    "ip": "1.1.1.1",
    "country": _field("Australia"), "city": _field("Brisbane"),
    "city_zh": None, "location": None, "registration": None,
    "asn": _field(13335), "as_name": _field("CLOUDFLARENET"),
    "as_org": None, "abuse_contact": None, "org_name": None,
    "ip_range": _field("1.1.1.0/24"), "is_isp": False,
    "classifications": {
        "service": {
            "type": "service", "verdict": "benign", "detected": False,
            "confidence": 0, "algorithm": "authority", "corroborated": False,
            "reporter_total": 0, "verdict_conflict": False, "has_archive": False,
            "malware_names": [], "details": [], "sources": [],
        },
    },
    "attributes": {"service": [{"source": "cloudflare", "value": True,
                                "native_type": "cdn"}]},
}

PLAIN = {
    "ip": "8.8.8.8",
    "country": _field("United States"), "city": _field("Mountain View"),
    "city_zh": None, "location": None, "registration": None,
    "asn": _field(15169), "as_name": _field("GOOGLE"),
    "as_org": None, "abuse_contact": None, "org_name": None,
    "ip_range": _field("8.8.8.0/24"), "is_isp": False,
    "classifications": {}, "attributes": {},
}

def _plain(ip, country="United States", city="Mobile"):
    d = dict(PLAIN)
    d.update(ip=ip, country=_field(country), city=_field(city))
    return d

RESULTS = {
    "1.1.1.1": BENIGN_DETAIL,
    "185.220.101.1": RICH_DETAIL,
    "8.8.8.8": PLAIN,
    "5.9.0.1": _plain("5.9.0.1", "Germany", "Nuremberg"),
    "173.212.193.1": _plain("173.212.193.1", "Germany", "Falkenstein"),
    "205.185.112.1": _plain("205.185.112.1", "United States", "Las Vegas"),
}

DB_STATUS = {"last_updated": "2026-12-04T00:00:00Z", "total_records": 1234567,
             "scalar_records": 1100000, "threat_records": 120000,
             "asset_records": 14567, "is_stale": False, "warnings": [],
             "warming_up": False}
VERSION = {"current": "contrast-scan-mock", "latest": None,
           "update_available": False, "summary": None, "release_url": "",
           "self_update_enabled": False, "public_demo": False}

# 设置供应商页夹具(对齐 ops_screenshot_common/probe_admin_shots 的形状)
CATALOG = {
    "zai-coding-cn": [
        {"id": "glm-5.3", "name": "GLM-5.3",
         "cost": {"input": 0.6, "output": 2.2, "cacheRead": 0.1, "cacheWrite": 0.6}},
        {"id": "glm-5.3-flash", "name": "GLM-5.3-Flash", "cost": None},
    ],
    "fake-prov": [{"id": "fake-7b", "name": "Fake 7B", "cost": None}],
}
CFG = {"model_health": "fake-prov/fake-7b", "model_discover": "zai-coding-cn/glm-5.3-flash",
       "api_keys": {"zai-coding-cn": {"configured": True, "tail4": "9988"},
                    "fake-prov": {"configured": False, "tail4": None}},
       "tool_keys": {"jina": {"configured": True, "tail4": "ee11"}},
       "catalog": CATALOG, "catalog_source": "dynamic"}

API_ROUTES = {  # 键 = /api 后的路径段(与 handle_api 的 path 口径一致)
    "/db-status": DB_STATUS,
    "/version": VERSION,
    "/users/me": {"id": "u1", "email": "admin@ipradar.local"},
    "/sources": [],
    "/tasks": {"tasks": [], "batch": None},
    "/ops/agent-config": CFG,
    "/ops/precedents": {"precedents": []},
    "/ops/items": {"active": [], "items": []},
    "/ops/notify": {"enabled": False, "webhook_url": "", "channel": "lark",
                   "lark_app_id": "", "lark_secret": ""},
    "/eval/model": {"latest": None},
    "/admin/tokens": [],
}

# 与 backend/ipdb/_stream.py 事件面同形:start/row/done(api.ts readStream 消费)
def stream_body():
    lines = [json.dumps({"type": "start", "total": len(IPS)})]
    for idx, ip in enumerate(IPS):
        lines.append(json.dumps({"type": "row", "idx": idx, "result": RESULTS[ip]}))
    lines.append(json.dumps({"type": "done", "invalid_lines": 0,
                             "ipv6_unsupported": 0}))
    return "\n".join(lines) + "\n"

def make_handle_api():
    def handle_api(route):
        path = route.request.url.split("?")[0].split("/api", 1)[1]
        if path == "/events":
            # SSE 帧层空流:回 JSON 会让 EventSource 反复重连、组件树反复重挂
            return route.fulfill(content_type="text/event-stream", body="")
        if path == "/query/stream":
            return route.fulfill(content_type="application/x-ndjson",
                                 body=stream_body())
        spec = API_ROUTES.get(path, {})
        return route.fulfill(content_type="application/json",
                             body=json.dumps(spec))
    return handle_api

# ---- 对比度探针(改自 docs/reviews/2026-12-04-ui-hig-audit/probe_contrast.py)----
PROBE = """() => {
  const cv = document.createElement('canvas'); cv.width = cv.height = 1;
  const cx = cv.getContext('2d', {willReadFrequently: true});
  const parse = (c) => { cx.clearRect(0,0,1,1); cx.fillStyle = '#000'; cx.fillStyle = c; cx.fillRect(0,0,1,1); const d = cx.getImageData(0,0,1,1).data; return [d[0], d[1], d[2], d[3]/255]; };
  const lum = ([r,g,b]) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v/12.92 : Math.pow((v+0.055)/1.055, 2.4); }; return 0.2126*f(r)+0.7152*f(g)+0.0722*f(b); };
  const ratio = (a, b) => { const la = lum(a), lb = lum(b); return (Math.max(la,lb)+0.05)/(Math.min(la,lb)+0.05); };
  const bgOf = (el) => {
    let layers = []; let e = el;
    while (e) { const [r,g,b,a] = parse(getComputedStyle(e).backgroundColor); if (a > 0) { layers.push([[r,g,b], a]); if (a >= 1) break; } e = e.parentElement; }
    if (layers.length === 0 || layers[layers.length-1][1] < 1) layers.push([[255,255,255], 1]);
    let [bg, _] = layers[layers.length-1];
    for (let i = layers.length-2; i >= 0; i--) { const [[r,g,b], a] = layers[i]; bg = [r*a+bg[0]*(1-a), g*a+bg[1]*(1-a), b*a+bg[2]*(1-a)]; }
    return bg;
  };
  const out = [];
  document.querySelectorAll('body *').forEach(el => {
    if (el.offsetParent === null && getComputedStyle(el).position !== 'fixed') return;
    const txt = [...el.childNodes].filter(n => n.nodeType === 3).map(n => n.textContent.trim()).join('');
    if (!txt) return;
    const cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.opacity === '0') return;
    const [r,g,b,a] = parse(cs.color); const bg = bgOf(el);
    const fg = [r*a+bg[0]*(1-a), g*a+bg[1]*(1-a), b*a+bg[2]*(1-a)];
    const cr = ratio(fg, bg);
    if (cr < 4.5) {
      const cls = String(el.className && el.className.baseVal !== undefined ? el.className.baseVal : el.className).trim().split(/\\s+/).slice(0, 4).join('.');
      out.push({text: txt.slice(0, 24), selector: el.tagName.toLowerCase() + (cls ? '.' + cls : ''),
                fg: cs.color, bg: `rgb(${bg.map(Math.round).join(',')})`, ratio: Math.round(cr*100)/100});
    }
  });
  return out;
}"""

def is_separator(text):
    return bool(text) and set(text) <= SEPARATOR_CHARS

def scan_page(page, page_name, theme):
    page.mouse.move(2, 2)
    page.wait_for_timeout(150)
    hits = page.evaluate(PROBE)
    rows, whitelisted = [], []
    for h in hits:
        if is_separator(h["text"]):
            # 白名单:纯分隔符(: · | — /),非正文不持语义,列出不计数
            whitelisted.append((page_name, theme, h))
        else:
            rows.append((page_name, theme, h))
    return rows, whitelisted

def fmt_row(page_name, theme, h):
    return (f"{page_name:22s} {theme:5s} 「{h['text']}」 {h['selector'][:60]:60s} "
            f"{h['fg']:22s} on {h['bg']:20s} {h['ratio']:.2f}:1")

def open_public(pw_browser, handle_api, theme):
    ctx = pw_browser.new_context(viewport={"width": 1440, "height": 900},
                                 locale="zh-CN")
    ctx.add_init_script(
        f"localStorage.setItem('ipradar-theme','{theme}');"
        "localStorage.setItem('iplookup.locale','zh-CN')")
    page = ctx.new_page()
    page.route("**/api/**", handle_api)
    page.goto("http://127.0.0.1:%d/" % PORT, wait_until="networkidle",
              timeout=45000)
    page.fill("#ips", "\n".join(IPS))
    page.click("button[type=submit]")
    page.wait_for_selector("table tbody tr td", timeout=60000)
    for _ in range(60):
        if page.locator("tr[aria-busy=true]").count() == 0:
            break
        page.wait_for_timeout(500)
    page.wait_for_timeout(500)
    return ctx, page

def open_admin(pw_browser, handle_api, theme):
    ctx = pw_browser.new_context(viewport={"width": 1440, "height": 900},
                                 locale="zh-CN")
    ctx.add_init_script(
        f"localStorage.setItem('ipradar-theme','{theme}');"
        "localStorage.setItem('iplookup.locale','zh-CN')")
    page = ctx.new_page()
    page.route("**/api/**", handle_api)
    page.goto("http://127.0.0.1:%d/admin.html?tab=settings&sub=providers" % PORT)
    page.wait_for_selector("[role=tab]")
    page.wait_for_timeout(700)
    return ctx, page

def main():
    from playwright.sync_api import sync_playwright

    if not (DIST / "index.html").exists():
        print(f"frontend/dist 不存在({DIST}),先跑 `cd frontend && npm run build`")
        return 2
    handle_api = make_handle_api()
    handler = partial(SimpleHTTPRequestHandler, directory=str(DIST))
    httpd = HTTPServer(("127.0.0.1", PORT), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    all_rows, all_wl = [], []
    try:
        with sync_playwright() as p:
            exe = os.environ.get("IP_RADAR_SCAN_CHROMIUM") or None
            browser = p.chromium.launch(executable_path=exe) if exe \
                else p.chromium.launch()
            for theme in ("light", "dark"):
                ctx, page = open_public(browser, handle_api, theme)
                rows, wl = scan_page(page, "public-results", theme)
                all_rows += rows
                all_wl += wl
                # 展开 1 行(富证据行),判定/类别/证据芯片上屏
                page.locator("tbody tr", has_text="185.220.101.1").first.click()
                page.wait_for_timeout(500)
                rows, wl = scan_page(page, "public-expanded", theme)
                all_rows += rows
                all_wl += wl
                ctx.close()
                ctx, page = open_admin(browser, handle_api, theme)
                rows, wl = scan_page(page, "settings-providers", theme)
                all_rows += rows
                all_wl += wl
                ctx.close()
            browser.close()
    finally:
        httpd.shutdown()

    if all_wl:
        print("白名单(纯分隔符,非正文豁免,票 #842):")
        for page_name, theme, h in all_wl:
            print("  WL", fmt_row(page_name, theme, h))
    if all_rows:
        print(f"\n对比度不足(<{THRESHOLD}:1)共 {len(all_rows)} 条:")
        for page_name, theme, h in all_rows:
            print(" ", fmt_row(page_name, theme, h))
        print(f"\nexit 1:{len(all_rows)} 条非分隔符文本低于 {THRESHOLD}:1")
        return 1
    print(f"对比度门通过:4 页面 × 深浅主题 0 条 <{THRESHOLD}:1"
          f"(白名单豁免 {len(all_wl)} 条纯分隔符)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
