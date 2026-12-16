# 票 #815 PR② 验收截屏脚本:设置页「供应商」/「模型」两子页(旧 ConfigSection
# 的「保存全部」草稿面已退役,本脚本从「点设置子 tab」改为深链直落
# /admin.html?tab=settings&sub=…;S-7 同律)。纯前端 mock 面(共享骨架 =
# ops_screenshot_common),不起后端。四件工件出 assets/verification/
# 815-settings-pages/(报告引用,不提交):
#   ① 供应商页 1440 亮色(env 只读行 + 未配置行 + 更换态)
#   ② 模型页 1440 暗色(缺 key 家「去供应商页填」+ 参考成本)
#   ③ 清除确认框(Modal)
#   ④ 供应商页 768 窄屏(竖排子导航)
from pathlib import Path

from ops_screenshot_common import VERSION, build_handle_api, serve_dist, sync_playwright

PORT = 4180
OUT_DIR = Path(__file__).resolve().parents[1] / "assets" / "verification" / "815-settings-pages"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# 目录夹具:zai 已配置带价(成本提示有价面)+ fake-prov 未配置(缺 key 提示面)
CATALOG = {
    "zai-coding-cn": [
        {"id": "glm-5.3", "name": "GLM-5.3",
         "cost": {"input": 0.6, "output": 2.2, "cacheRead": 0.1, "cacheWrite": 0.6}},
        {"id": "glm-5.3-flash", "name": "GLM-5.3-Flash",
         "cost": {"input": 0.1, "output": 0.6, "cacheRead": 0.02, "cacheWrite": 0.1}},
        {"id": "glm-4.6v", "name": "GLM-4.6V", "cost": None},
    ],
    "fake-prov": [
        {"id": "fake-7b", "name": "Fake 7B", "cost": None},
    ],
}

# GET /ops/agent-config fixture:zai 已配置(尾 4)+ fake-prov 未配置 +
# env-prov 仅因 env 兜底存在(from:"env",只读行;不在目录,走 api_keys ∪)
CFG = {
    "model_health": "fake-prov/fake-7b",
    "model_discover": "zai-coding-cn/glm-5.3-flash",
    "api_keys": {
        "zai-coding-cn": {"configured": True, "tail4": "9988"},
        "fake-prov": {"configured": False, "tail4": None},
        "env-prov": {"configured": True, "tail4": "env0", "from": "env"},
    },
    "tool_keys": {"jina": {"configured": True, "tail4": "ee11"}},
    "catalog": CATALOG,
    "catalog_source": "dynamic",
}

handle_api = build_handle_api({
    "/version": {**VERSION, "current": "g815pr2-mock"},
    "/ops/agent-config": lambda: CFG,
})

httpd = serve_dist(PORT)
with sync_playwright() as p:
    browser = p.chromium.launch()

    # ② 模型页 1440 暗色(color_scheme 钉暗:#837 起缺省跟系统,Playwright 缺省
    # light):健康轮缺 key(fake-prov)→ 行内
    # 「去供应商页填」;发现轮 zai 带价 → 参考成本提示
    page = browser.new_page(viewport={"width": 1440, "height": 900},
                            color_scheme="dark")
    page.route("**/api/**", handle_api)
    page.add_init_script("localStorage.setItem('iplookup.locale', 'zh-CN')")
    page.goto(f"http://127.0.0.1:{PORT}/admin.html?tab=settings&sub=models")
    page.wait_for_selector("[role=tab]")
    page.wait_for_timeout(400)
    body_text = page.inner_text("body")
    assert "健康轮模型" in body_text, "健康轮行未渲染:" + body_text[:600]
    assert "发现轮模型" in body_text, "发现轮行未渲染:" + body_text[:600]
    assert "改了立刻保存" in body_text, "立即保存说明未渲染:" + body_text[:600]
    assert "参考成本" in body_text, "模型行成本提示未渲染:" + body_text[:600]
    assert "去供应商页填" in body_text, "缺 key 家提示未渲染:" + body_text[:600]
    assert "保存全部" not in body_text, "旧「保存全部」草稿面不应再出现"
    page.screenshot(path=str(OUT_DIR / "settings-models.png"), full_page=True)
    print("saved:", OUT_DIR / "settings-models.png")
    page.close()

    # ① 供应商页 1440 亮色:env 只读行 + 未配置行 + zai 更换态(点「更换」撩开)
    # P2-8(#1124 评审):Vibium browser.new_page() 开在缺省 context(sync_api/
    # browser.py:54「tab in the default context」),上一页 emulate_media 钉的
    # 色板是 context 级 init_script,会串到本页——显式传 color_scheme="light"。
    page = browser.new_page(viewport={"width": 1440, "height": 900},
                            color_scheme="light")
    page.route("**/api/**", handle_api)
    page.add_init_script("localStorage.setItem('iplookup.locale', 'zh-CN')")
    page.add_init_script("localStorage.setItem('ipradar-theme', 'light')")
    page.goto(f"http://127.0.0.1:{PORT}/admin.html?tab=settings&sub=providers")
    page.wait_for_selector("[role=tab]")
    page.wait_for_timeout(400)
    body_text = page.inner_text("body")
    assert "已配置 ·•••• 9988" in body_text, "已配置状态未渲染:" + body_text[:600]
    assert "来自环境变量 ·•••• env0" in body_text, "env 只读行未渲染:" + body_text[:600]
    assert "未配置" in body_text, "未配置状态未渲染:" + body_text[:600]
    assert "密钥只写不回显" in body_text, "只写说明未渲染:" + body_text[:600]
    assert "其他凭据" in body_text and "jina" in body_text, "工具钥小节未渲染:" + body_text[:600]
    page.locator("#zai-coding-cn").get_by_role("button", name="更换").click(timeout=5000)
    page.wait_for_timeout(200)
    assert page.get_by_placeholder("填入 zai-coding-cn 的 API key").is_visible(), "更换态输入框未撩开"
    page.screenshot(path=str(OUT_DIR / "settings-providers.png"), full_page=True)
    print("saved:", OUT_DIR / "settings-providers.png")

    # ③ 清除确认框:先收更换态(§E 更换面里无清除钮),再点「清除」→ Modal
    page.locator("#zai-coding-cn").get_by_role("button", name="取消更换").click(timeout=5000)
    page.wait_for_timeout(200)
    page.locator("#zai-coding-cn").get_by_role("button", name="清除").click(timeout=5000)
    page.wait_for_timeout(200)
    body_text = page.inner_text("body")
    assert "清除后页面无法找回这把 key" in body_text, "清除确认框未渲染:" + body_text[:600]
    page.screenshot(path=str(OUT_DIR / "settings-clear-confirm.png"), full_page=True)
    print("saved:", OUT_DIR / "settings-clear-confirm.png")
    page.get_by_role("button", name="取消", exact=True).click(timeout=5000)  # P2-2:确认框关闭钮不再误用「取消更换」
    page.wait_for_timeout(200)
    assert "清除后页面无法找回这把 key" not in page.inner_text("body"), "确认框未收回"

    # ④ 供应商页 768 窄屏(同页换视口即可;子导航竖排转顶部横排归 CSS 断点)
    page.set_viewport_size({"width": 768, "height": 900})
    page.wait_for_timeout(300)
    page.screenshot(path=str(OUT_DIR / "settings-providers-768.png"), full_page=True)
    print("saved:", OUT_DIR / "settings-providers-768.png")
    page.close()
    browser.close()
httpd.shutdown()
