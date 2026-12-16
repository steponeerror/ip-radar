# 票 #148 验收截屏脚本:轮次子 tab 全页(驾驶舱单卡 + 过往轮次表)。
# 纯前端 mock 面(共享骨架 = ops_screenshot_common),不起后端。
# 产出 assets/verification/ops-rounds-t148.png(不提交,报告路径)。
from pathlib import Path

from ops_screenshot_common import VERSION, build_handle_api, open_admin, serve_dist, sync_playwright

PORT = 4178
OUT_DIR = Path(__file__).resolve().parents[1] / "assets" / "verification"
OUT_DIR.mkdir(parents=True, exist_ok=True)
OUT = OUT_DIR / "ops-rounds-t148.png"

# 轮次态夹具:失败任务在飞历史(上一轮结果卡走内存失败面——人话化错误 +
# 可展开原始信封的验收面)
FAILED_TASK = {
    "id": "t9", "source": "ops", "host": None, "state": "failed",
    "error": "模型失败面 stopReason=error:401 {\"code\":\"401\",\"message\":\"令牌已过期或验证不正确\"}",
    "error_code": "model_face", "batch_id": None,
}

_LEDGER_TOTAL = {
    "ok_by_type": {}, "failed_by_code": {}, "spawn_failed_by_code": {},
    "cancelled": 0, "breaker_events": 0, "cost_ok": None, "cost_failed": None,
    "cost_other": None, "cost_total": None, "cost_missing_rows": 0,
    "usage_totals": {"in": None, "out": None, "total": None},
}
# #1124 收尾:#970 后「上一轮」卡改读结构化台账 /ops/ledger/records(旧全文
# 接口前端不再消费);usage 人话化列已随六列制退役,卡片显 raw `in=… out=…`。
_LEDGER_OK_ROW = {
    "line_no": 4, "raw": "2026-10-20 health glm-5.3-flash in=3076 out=854 total=3930 cost=0.00095368",
    "date": "2026-10-20", "kind": "round_ok", "event": "round", "round_type": "health",
    "round_id": "r-1020", "start_hhmm": "09:02", "model_label": "glm-5.3-flash",
    "usage": {"in": "3076", "out": "854", "total": "3930", "cost": "0.00095368"},
    "note_raw": "", "error_code": "", "channel": "", "breaker_code": "",
    "consec": None, "threshold": None, "malformed": False, "extra_note": "",
}
handle_api = build_handle_api({
    "/version": {**VERSION, "current": "g148-mock"},
    "/tasks": {"tasks": [FAILED_TASK], "batch": None},
    "/ops/precedents": {"precedents": ["2026-10-19-ustc-myip-incremental-queue-signoff.md"]},
    "/ops/ledger/records": {
        "records": [_LEDGER_OK_ROW], "other_records": [], "fold_groups": [],
        "aggregates": {"by_month": {}, "by_day": {}, "total": _LEDGER_TOTAL}, "n": 1,
    },
})

httpd = serve_dist(PORT)
with sync_playwright() as p:
    browser, page = open_admin(p, PORT, handle_api)
    # S-7(#817 评审):子页深链直落(?tab=ops&sub=rounds),不点子页链接
    page.goto(f"http://127.0.0.1:{PORT}/admin.html?tab=ops&sub=rounds")
    page.wait_for_timeout(300)
    page.get_by_text("原始信封").click(timeout=8000)  # 展开原始信封(证据不灭失面入镜)
    page.wait_for_timeout(400)  # 相对时间渲染稳定
    body_text = page.inner_text("body")
    assert "上游令牌过期" in body_text, "人话化错误未渲染:" + body_text[:600]
    # #1124 收尾偏离:旧断言「in 3076 · out 854 · 计 3930」(用量列人话化)已随
    # #970 台账改版退役(六列制无用量列,「上一轮」卡在有内存面时不走台账兑底);
    # 改钉结构化台账行渲染(日期时刻 + 成本人话化),usage 证据在夹具本身
    assert "10-20 09:02" in body_text and "¥0.0010" in body_text, \
        "台账 ok 行未渲染:" + body_text[:600]
    page.screenshot(path=str(OUT), full_page=True)
    print("saved:", OUT)
    # 旧「发现轮输入清除钮」块随 #558 删除(发现轮输入下线;OpsPage.test
    # 钉驾驶舱无 searchbox,#817 评审 S-7 修批时核实)
    browser.close()
httpd.shutdown()
