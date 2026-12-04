# 票 #149 验收截屏脚本:档案子页全页(历史统一表/判例行元数据/节头计数/
# 「暂无」空态)。纯前端 mock 面(共享骨架 = ops_screenshot_common),不起
# 后端。产出工作树根一工件(不提交,报告路径);--empty 变体另出空态对照
# 图(硬规⑥验收面)。历史盘点:原「台账」计数断言随 #742 期改名更新;
# 尾部「裁决」子 tab 块随 #742 退役删除(报告只读渲染驻档案页,#817 评审
# S-7 修批时核实)。
import sys
from pathlib import Path

from ops_screenshot_common import PKGS, VERSION, build_handle_api, open_admin, serve_dist, sync_playwright

PORT = 4179
EMPTY = "--empty" in sys.argv
SUFFIX = "-empty" if EMPTY else ""
OUT_DIR = Path(__file__).resolve().parents[1] / "assets" / "verification"
OUT_DIR.mkdir(parents=True, exist_ok=True)
OUT_ARCHIVE = OUT_DIR / f"ops-archive-t149{SUFFIX}.png"

# 判例夹具:文件名日期前缀(行相对时间源)+ 无日期名(不显时间对照)
PRECEDENTS = [
    "2026-10-19-ustc-myip-incremental-queue-signoff.md",
    "2026-10-19-threatview-sunset-dead-feed.md",
    "2026-10-18-sblam-s3-honeypot-methodology.md",
    "2026-10-18-firehol-webserver-unsubscribe.md",
    "2026-10-18-cps-snapshot-paradox.md",
    "2026-10-17-cloudzy-asset-axis-hosting.md",
    "2026-10-17-ziyadnz-aggregator-misjudge.md",
]

# 空态变体(--empty):台账仅标题行 + 判例/包全空(硬规⑥对照图);
# 满态变体:判例库七篇(行元数据/计数验收面)
if EMPTY:
    OVERRIDES = {
        "/version": {**VERSION, "current": "g149-mock"},
        "/ops/ledger": {"text": "# 运营轮次台账\n"},
        "/ops/packages": {"packages": []},
        "/ops/precedents": {"precedents": []},
    }
else:
    OVERRIDES = {
        "/version": {**VERSION, "current": "g149-mock"},
        "/ops/packages": {"packages": PKGS},
        "/ops/precedents": {"precedents": PRECEDENTS},
    }
handle_api = build_handle_api(OVERRIDES)

httpd = serve_dist(PORT)
with sync_playwright() as p:
    browser, page = open_admin(p, PORT, handle_api)
    # 档案子 tab:台账表 + 判例库
    # S-7(#817 评审):子页深链直落(?tab=ops&sub=archive),不点子页链接
    page.goto(f"http://127.0.0.1:{PORT}/admin.html?tab=ops&sub=archive")
    page.wait_for_timeout(300)
    page.wait_for_timeout(400)  # 相对时间渲染稳定
    body_text = page.inner_text("body")
    if EMPTY:
        assert "暂无历史记录" in body_text, "历史空态未渲染:" + body_text[:600]
        assert "暂无判例" in body_text, "判例空态未渲染:" + body_text[:600]
        # 视觉门 2026-10-21 微5:空表计数如实显 (0)(旧断言「空表不应显计数」废止)
        assert "历史 (0)" in body_text, "历史空态计数 (0) 未渲染:" + body_text[:600]
        assert "判例库 (0)" in body_text, "判例空态计数 (0) 未渲染:" + body_text[:600]
    else:
        assert "历史 (5)" in body_text, "历史计数未渲染:" + body_text[:600]
        assert "判例库 (7)" in body_text, "判例计数未渲染:" + body_text[:600]
        assert "天前" in body_text, "判例行相对时间未渲染:" + body_text[:600]
        assert "只读审计面" in body_text, "只读副注未渲染:" + body_text[:600]
        assert "（只读）" not in body_text, "「(只读)」仍在标题"
    page.screenshot(path=str(OUT_ARCHIVE), full_page=True)
    print("saved:", OUT_ARCHIVE)

    # 视觉门 2026-10-21 同根因补收口:判例检索清除钮在场可清(Enter 即查不回归)
    kws = page.get_by_role("searchbox", name="检索词——空格/逗号分隔")
    kws.fill("mirror")
    clear = page.get_by_role("button", name="清除搜索")
    assert clear.is_visible(), "判例检索清除钮未渲染"
    clear.click()
    assert kws.input_value() == "", "判例检索清除钮未清空"
    browser.close()
httpd.shutdown()
