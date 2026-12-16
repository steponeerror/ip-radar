# 票 #157 验收截屏脚本(P1 待处理面,#742 起替旧「审阅」四键裁决面):
# 满态 active 行列表(两键 + 后果文案 + 条目 id 入图)+ 终态行不进列表的
# 过滤断言 + --empty 空态对照(硬规⑥)。纯前端 mock 面(共享骨架 =
# ops_screenshot_common,t149 范式),不起后端;产物 png 落 assets/verification/
# (#1193 终审 P1:旧版落仓库根,违反 AGENTS.md 文件放置规范,ops_*_screenshot.py
# 统一口径)。
# 契约真源:GET /api/ops/items → {items}(OpsItem[]);面只收 status=="active"
# (OpsPendingSection.tsx load,终态条目不再进列表)。新面无展开详情/无
# /ops/items/{id} 路由(旧四键面已裁,#739 §7 不做清单)——行级独有串 =
# 条目 id(mono 分轨,每行唯一);严禁用跨行共享串(impact/后果文案)做行断言
# (Finding 2 二犯教训的移植)。
import sys
from pathlib import Path

from ops_screenshot_common import VERSION, build_handle_api, open_admin, serve_dist, sync_playwright

PORT = 4181
EMPTY = "--empty" in sys.argv
SUFFIX = "-empty" if EMPTY else ""
# 输出路径统一 assets/verification/(AGENTS.md 文件放置规范;照 ops_archive_legacy_screenshot.py)
OUT = Path(__file__).resolve().parents[1] / "assets" / "verification" / f"ops-review-t157{SUFFIX}.png"
OUT.parent.mkdir(parents=True, exist_ok=True)  # assets/verification 不入 git(截屏产物,报告引用时再入)

# 满态三行 active:high/medium/low 各一 + 一行 done(终态)钉「终态不进列表」
ITEMS = [
    {"id": "2026-10-23-2f81c0a4d1", "action": "retry_download",
     "args": {"source": "spamhaus_drop"},
     "impact": "spamhaus_drop 数据停更,威胁覆盖面收缩",
     "dedup_key": "spamhaus_drop|download|http_403_anonymous",
     "severity": "high", "cause_group": "download_failure", "status": "active",
     "modified": "2026-10-23T11:52:09Z"},
    {"id": "2026-10-23-9b04e7c2aa", "action": "refresh_source",
     "args": {"source": "cn_isp"},
     "impact": "cn_isp 内容年龄超 2× 刷新周期,地理标注可能过期",
     "dedup_key": "cn_isp|staleness|age_gt_2x_refresh",
     "severity": "medium", "cause_group": "staleness", "status": "active",
     "modified": "2026-10-23T11:07:44Z"},
    {"id": "2026-10-23-5c19a3f6be", "action": "disable_source",
     "args": {"source": "threatview_c2"},
     "impact": "threatview_c2 间歇 404,建议暂停观察",
     "dedup_key": "threatview_c2|download|http_404",
     "severity": "low", "cause_group": "download_failure", "status": "active",
     "modified": "2026-10-22T18:30:00Z"},
    # 终态条目:读面 load 过滤掉,不渲染(断言 its id 不在正文)
    {"id": "2026-10-22-7d33f8a1c0", "action": "retry_download",
     "args": {"source": "sblam"},
     "impact": "sblam 单次超时已自愈",
     "dedup_key": "sblam|download|timeout",
     "severity": "low", "cause_group": "download_failure", "status": "done",
     "modified": "2026-10-22T09:12:31Z"},
]

if EMPTY:
    OVERRIDES = {"/version": {**VERSION, "current": "g157-mock"},
                 "/ops/items": {"items": []}}
else:
    OVERRIDES = {"/version": {**VERSION, "current": "g157-mock"},
                 "/ops/items": {"items": ITEMS}}
handle_api = build_handle_api(OVERRIDES)

httpd = serve_dist(PORT)
with sync_playwright() as p:
    browser, page = open_admin(p, PORT, handle_api)
    # #1124:#815 后无「审阅」子 tab(现为「待处理」/sub=pending,SubNav 是 <a>
    # 非 role=tab);改深链直落(ops_rounds S-7 范式)
    page.goto(f"http://127.0.0.1:{PORT}/admin.html?tab=ops&sub=pending")
    page.wait_for_timeout(400)  # 相对时间渲染稳定
    if EMPTY:
        assert "没有等你裁的事" in page.inner_text("body"), \
            "空态必须显基准「没有等你裁的事」提示(硬规⑥)"
        page.screenshot(path=str(OUT), full_page=True)
    else:
        body = page.inner_text("body")
        # 横幅计数(票 #742):active 数 = 3,「N 条等你裁」入图
        assert "3 条等你裁" in body, "待处理横幅必须显 active 计数 3"
        # active 行逐条可见(行级独有串 = 条目 id,mono 分轨;impact/后果文案
        # 跨行共享不可作行断言——Finding 2 移植)
        for it_id in ("2026-10-23-2f81c0a4d1", "2026-10-23-9b04e7c2aa",
                      "2026-10-23-5c19a3f6be"):
            assert it_id in body, f"active 行 {it_id} 必须可见"
        # 终态行不进列表(load 过滤 status=="done")
        assert "2026-10-22-7d33f8a1c0" not in body, "终态条目不得出现在待处理列表"
        # 两键钮面(设计稿 §10):每 active 行两键 → 各 3;旧四键全零(面已裁)
        for label, n in (("停用", 3), ("继续观察 7 天", 3)):
            got = page.get_by_role("button", name=label).count()
            assert got == n, f"两键钮面不符:{label} 期望 {n} 实得 {got}"
        for label in ("同意·执行", "修改", "忽略", "稍后"):
            got = page.get_by_role("button", name=label).count()
            assert got == 0, f"旧四键面已裁,不得再渲染:{label} 实得 {got}"
        # 后果随键贴键写清(OpsPendingSection 渲染的两行 consequence 文案)
        assert "不再下载、查询里不再有它" in body, "停用后果文案必须在面"
        assert "7 天内不再提醒" in body, "观察后果文案必须在面"
        page.screenshot(path=str(OUT), full_page=True)
    browser.close()
httpd.shutdown()
print(f"OK {OUT}")
