# #961 跟进验收截屏(存量旧报告状态翻译 + 门行整行折叠,2026-12-07):
# 01 列表深色(四种状态词都有行)/ 02 「不用管」筛选 / 03 门展开列表 /
# 04 某门点开四块面板。纯前端 mock 面(共享骨架 = ops_screenshot_common),
# 不起后端;产物 assets/verification/ops-archive-legacy/(不提交,报告引用)。
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ops_screenshot_common import VERSION, build_handle_api, open_admin, serve_dist, sync_playwright

PORT = 4187
OUT = Path(__file__).resolve().parents[1] / "assets" / "verification" / "ops-archive-legacy"
OUT.mkdir(parents=True, exist_ok=True)

# 列表夹具:四种状态词 + 存量三路(旧标题翻译 / 中间格式 tier_hint / 早期包)
MOCK_PKGS = [
    {"name": "2026-12-05-1900-health.md", "size": 8192, "modified": "2026-12-05T19:00:20+00:00",
     "headline": "健康轮 12-05 19:00 — 不用管。这轮没有需要你看的新事。"},
    {"name": "2026-12-05-1100-health.md", "size": 8192, "modified": "2026-12-05T11:00:20+00:00",
     "headline": "健康轮 12-05 11:00 — 看一眼。有新事等你过目:幸存信号 2 条。"},
    {"name": "2026-12-05-0500-discover.md", "size": 6144, "modified": "2026-12-05T05:00:20+00:00",
     "headline": "发现轮 12-05 05:00 — 要你裁。这轮找到 3 个值得加的数据源。"},
    {"name": "2026-12-04-1900-health.md", "size": 8192, "modified": "2026-12-04T19:00:20+00:00",
     "headline": "健康轮 12-04 19:00 — 失败。有门红:G_PROBE。"},
    {"name": "2026-12-02-1100-health.md", "size": 4096, "modified": "2026-12-02T11:00:20+00:00",
     "headline": "健康轮 12-02 11:00 — 有信号待看:抑制信号 1。",
     "conclusion": "有信号待看:抑制信号 1。", "tier_hint": "有信号待看:抑制信号 1。"},
    {"name": "2026-11-22-health-1125.md", "size": 5120, "modified": "2026-11-22T11:25:20+00:00",
     "headline": "运营轮报告 2026-11-22-1125-health",
     "tier_hint": "幸存信号:0 — 02-verify-survivors.json;抑制信号:0(留痕降权) — 02-verify-suppressed.json"},
    {"name": "2026-10-20-health-1126.md", "size": 4096, "modified": "2026-10-20T11:26:20+00:00",
     "headline": None},
]

# 详情夹具 = 生产 ops 树真实新格式报告快照(测试同源)
REPORT_MD = (Path(__file__).resolve().parents[1] / "frontend" / "src" / "__fixtures__"
             / "ops-reports" / "2026-12-05-1900-health.md").read_text(encoding="utf-8")

OVERRIDES = {
    "/version": {**VERSION, "current": "ops-legacy-mock"},
    "/ops/packages": {"packages": MOCK_PKGS},
    "/ops/packages/2026-12-05-1900-health.md": {"text": REPORT_MD},
}

handle_api = build_handle_api(OVERRIDES)
httpd = serve_dist(PORT)
with sync_playwright() as p:
    browser, page = open_admin(p, PORT, handle_api)
    # 01 列表深色:四种状态词都有行
    page.goto(f"http://127.0.0.1:{PORT}/admin.html?tab=ops&sub=archive")
    page.wait_for_timeout(600)
    body = page.inner_text("body")
    for word in ("不用管", "看一眼", "要你裁", "失败"):
        assert word in body, f"状态词「{word}」不在屏:{body[:400]}"
    page.screenshot(path=str(OUT / "01-list-dark.png"), full_page=True)
    # 02 「不用管」筛选
    page.get_by_role("button", name="不用管", exact=True).click()
    page.wait_for_timeout(300)
    body = page.inner_text("body")
    # 「不用管」筛出 3 行:新格式 1 + 旧标题翻译 1 + 中间格式(tier_hint)1
    assert "报告 (3)" in body, "筛选后计数不是 (3):" + body[:400]
    assert "都是老问题,已挂在处理中的工单里" in body and "这轮没有要你看的新信号" in body, \
        "旧报告翻译句不在屏:" + body[:400]
    page.screenshot(path=str(OUT / "02-filter-ignore.png"), full_page=True)
    # 03 门展开列表(详情态)
    page.goto(f"http://127.0.0.1:{PORT}/admin.html?tab=ops&sub=archive"
              "&report=2026-12-05-1900-health.md")
    page.wait_for_timeout(800)
    body = page.inner_text("body")
    assert "不用管" in body, "详情态三档结论不在屏:" + body[:400]
    page.get_by_text("展开 10 道门").click()  # Collapse 壳 = details/summary,非 button role
    page.wait_for_timeout(300)
    assert "检查源之后" in page.inner_text("body"), "门行不在屏"
    page.screenshot(path=str(OUT / "03-gates-expanded.png"), full_page=True)
    # 04 某门点开:整行 button → 四块面板
    page.locator("button[aria-expanded]").first.click()
    for _ in range(10):
        if "这一步在干嘛" in page.inner_text("body"):
            break
        page.wait_for_timeout(300)
    assert "这一步在干嘛" in page.inner_text("body"), "门展开面板四块不在屏"
    assert page.locator("button[aria-expanded]").first.get_attribute("aria-expanded") == "true"
    page.screenshot(path=str(OUT / "04-gate-panel.png"), full_page=True)
    browser.close()
httpd.shutdown()
print("ok:", OUT)
