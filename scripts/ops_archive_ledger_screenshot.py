# 票 #970 修批验收截屏脚本:档案页第 2 步·历史执行大表(一轮一行)三态 ×
# 深浅两主题:①缺省大表态 ②折叠组展开态 ③行细节展开态(含逐步用时/月度
# 准入/查看报告钮,#970 修批 P1-3/P2-1/S-12 验收面)。纯前端 mock 面(共享
# 骨架 = ops_screenshot_common,夹具 = contrast_scan.API_ROUTES 同源,与门
# 扫描态一致)。产物出主检出 assets/verification/ops-archive-ledger/
# (不入仓,报告引用)。
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from contrast_scan import API_ROUTES  # noqa: E402
from ops_screenshot_common import build_handle_api, open_admin, serve_dist, sync_playwright  # noqa: E402

PORT = 4189
OUT_DIR = Path(__file__).resolve().parents[1] / "assets" / "verification" / "ops-archive-ledger"
OUT_DIR.mkdir(parents=True, exist_ok=True)

THEMES = ["dark", "light"]
LEDGER_URL = "http://127.0.0.1:%d/admin.html?tab=ops&sub=archive&view=ledger" % PORT

handle_api = build_handle_api(API_ROUTES)
httpd = serve_dist(PORT)
with sync_playwright() as p:
    browser, page = open_admin(p, PORT, handle_api)
    for theme in THEMES:
        # 主题切换(setup 只钉 dark 缺省;light 走 localStorage 覆写后刷新)
        page.evaluate(f"localStorage.setItem('ipradar-theme','{theme}')")
        page.goto(LEDGER_URL, wait_until="domcontentloaded", timeout=45000)
        for _ in range(20):
            if "启动失败 3 次" in page.inner_text("body"):
                break
            page.wait_for_timeout(500)
        body = page.inner_text("body")
        assert "启动失败 3 次" in body, f"{theme}: 折叠组人话不在屏:{body[:400]}"
        assert "1 分 01 秒" in body, f"{theme}: 耗时列人话不在屏"
        assert "¥0.0017" in body, f"{theme}: 成本人话值不在屏"
        page.screenshot(path=str(OUT_DIR / f"ops-archive-ledger-{theme}.png"), full_page=True)
        print("saved:", OUT_DIR / f"ops-archive-ledger-{theme}.png")

        # ②折叠组展开态:点「这天健康轮启动失败 3 次」组行
        page.get_by_text("这天健康轮启动失败 3 次").click()
        for _ in range(10):
            if "月度预算到顶" in page.inner_text("body"):
                break
            page.wait_for_timeout(300)
        page.screenshot(path=str(OUT_DIR / f"ops-archive-ledger-{theme}-fold-open.png"), full_page=True)
        print("saved:", OUT_DIR / f"ops-archive-ledger-{theme}-fold-open.png")
        # 收回,免得带进下一态
        page.get_by_text("这天健康轮启动失败 3 次").click()
        page.wait_for_timeout(300)

        # ③行细节展开态:点最新轮次行(round_ok,带包名 → 查看报告钮 + 逐步用时)
        page.locator("tr[aria-expanded]").first.click()
        for _ in range(10):
            body = page.inner_text("body")
            if "原始行" in body and "查看报告" in body:
                break
            page.wait_for_timeout(300)
        body = page.inner_text("body")
        assert "原始行" in body and "查看报告" in body, f"{theme}: 细节态未就绪:{body[:400]}"
        assert "TRIAGE" in body, f"{theme}: 逐步用时不在屏(P2-1)"
        page.screenshot(path=str(OUT_DIR / f"ops-archive-ledger-{theme}-detail-open.png"), full_page=True)
        print("saved:", OUT_DIR / f"ops-archive-ledger-{theme}-detail-open.png")
    browser.close()
httpd.shutdown()
