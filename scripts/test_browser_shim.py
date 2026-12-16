# scripts/_browser.py 垫层单测(#1124 第一刀)。
# 全程用假 Vibium 桩(monkeypatch scripts._browser._vibium),不起真浏览器。
# 钉什么:
# - launch 缺省 headless=True(Vibium 缺省有头,红线);
# - executable_path 收下但忽略 + UserWarning;
# - new_page 的 viewport / color_scheme 真被下发(set_viewport / emulate_media);
# - new_context(locale=...) 抛 NotImplementedError;
# - Playwright 专有选择器(:has-text( / :text( / text= 前缀)抛 ValueError;
# - route 处理器收到垫层 Route,fulfill(SSE 空流)参数透传给 Vibium;
# - route.continue_(headers=) 改头续传透传;
# - screenshot(path=) 拿 bytes 自写盘;
# - get_by_role(exact=True) 按全串文本过滤;
# - locator(...).first / nth / count / input_value / get_attribute;
# - page.on 事件名映射(console/pageerror/response)。
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _browser
from _browser import sync_playwright, DEFAULT_VIEWPORT


class FakeEl:
    def __init__(self, text="", attrs=None, visible=True, value=""):
        self._text = text
        self._attrs = attrs or {}
        self._visible = visible
        self._value = value
        self.calls: list = []

    def inner_text(self):
        return self._text

    def text(self):
        return self._text

    def is_visible(self):
        return self._visible

    def value(self):
        return self._value

    def get_attribute(self, name):
        return self._attrs.get(name)

    def click(self, timeout=None):
        self.calls.append(("click", timeout))

    def fill(self, v, timeout=None):
        self.calls.append(("fill", v))

    def find(self, **kw):
        raise AssertionError(f"unexpected chained find: {kw}")


class FakePage:
    """假 Vibium Page:只实现垫层用到的面。"""
    def __init__(self):
        self.viewport_set = []
        self.emulated = []
        self.find_calls = []
        self.find_all_calls = []
        self.route_calls = []
        self.on_calls = {}
        self.screenshots = []
        self.evals = []
        self.inits = []          # context 级 init script
        self.waits = []
        self.load_waits = []
        self.gos = []
        self.style_added = []
        self.keyboard = object()
        self.mouse = object()
        self.context = self
        self.reloads = []

    def go(self, url):
        self.gos.append(url)

    def wait_for_load(self, state, timeout=None):
        self.load_waits.append((state, timeout))

    def wait(self, ms):
        self.waits.append(ms)

    def set_viewport(self, size):
        self.viewport_set.append(dict(size))

    def emulate_media(self, **kw):
        self.emulated.append(kw)

    def find(self, **kw):
        self.find_calls.append(kw)
        return self._els[0] if self._els else FakeEl()

    def find_all(self, **kw):
        self.find_all_calls.append(kw)
        return list(self._els)

    def evaluate(self, expr):
        self.evals.append(expr)
        return "eval-result"

    def route(self, pattern, handler):
        self.route_calls.append((pattern, handler))

    def on_console(self, fn):
        self.on_calls.setdefault("console", []).append(fn)

    def on_error(self, fn):
        self.on_calls.setdefault("pageerror", []).append(fn)

    def on_response(self, fn):
        self.on_calls.setdefault("response", []).append(fn)

    def on_request(self, fn):
        self.on_calls.setdefault("request", []).append(fn)

    def add_style(self, source):
        self.style_added.append(source)

    def screenshot(self, full_page=None, clip=None):
        self.screenshots.append((full_page, clip))
        return b"PNGBYTES"

    def content(self):
        return "<html></html>"

    def reload(self):
        self.reloads.append(True)

    def close(self):
        pass

    def wait_for_function(self, js, timeout=None):
        return "wff"

    def add_init_script(self, script):
        self.inits.append(script)


class FakeVibRoute:
    def __init__(self):
        self.decision = None

    @property
    def request(self):
        # Vibium 真身返回 dict(2026-12-15 实测 route handler 报
        # 'dict' object has no attribute 'url');垫层包属性访问。
        return {"url": "http://127.0.0.1:4173/api/sources",
                "method": "GET", "headers": {"accept": "*/*"}}

    def fulfill(self, **kw):
        self.decision = ("fulfill", kw)

    def continue_(self, **kw):
        self.decision = ("continue", kw)

    def abort(self):
        self.decision = ("abort",)


class FakeVibBrowser:
    def __init__(self, page):
        self._page = page
        self.started = []
        self.stopped = False

    def new_page(self):
        return self._page

    def new_context(self):
        return self

    def stop(self):
        self.stopped = True


class FakeLauncher:
    def __init__(self):
        self.start_kwargs = None

    def start(self, url=None, **kw):
        self.start_kwargs = {"url": url, **kw}
        return self._browser


@pytest.fixture
def env(monkeypatch):
    fp = FakePage()
    fp._els = []
    browser = FakeVibBrowser(fp)
    launcher = FakeLauncher()
    launcher._browser = browser
    fake = type("V", (), {"browser": launcher,
                          "ElementNotFoundError": type("ENF", (Exception,), {}),
                          "TimeoutError": type("TE", (Exception,), {})})
    monkeypatch.setattr(_browser, "_vibium", fake)
    return fp, browser, launcher


def test_launch_defaults_headless(env):
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
    assert launcher.start_kwargs == {"url": None, "engine": "chrome",
                                     "headless": True}
    assert isinstance(b, _browser.Browser)
    # P1-1(#1124 评审):sync_playwright 退出收掉 launch 出的浏览器。
    assert browser.stopped


def test_sync_playwright_exit_closes_browser_on_exception(env):
    # P1-1(#1124 评审):with 块内抛异常,浏览器仍要收(stop)。
    fp, browser, launcher = env
    with pytest.raises(RuntimeError):
        with sync_playwright() as p:
            p.chromium.launch()
            raise RuntimeError("script assertion blew up")
    assert browser.stopped is True


def test_launch_executable_path_ignored_with_warning(env):
    fp, browser, launcher = env
    with sync_playwright() as p:
        with pytest.warns(UserWarning, match="忽略"):
            p.chromium.launch(executable_path="/no/such/chromium")
    assert launcher.start_kwargs["headless"] is True


def test_launch_sets_playwright_headless_chrome_args(env, monkeypatch):
    # 步骤 3(#1124 第二刀):launch() 补齐 Playwright 无头缺省的三个 flag
    # (chromium.js:284-287);缺它们 hover 媒体查询为假、滚动条占 15px。
    fp, browser, launcher = env
    monkeypatch.delenv("VIBIUM_CHROME_ARGS", raising=False)
    with sync_playwright() as p:
        p.chromium.launch()
    args = os.environ["VIBIUM_CHROME_ARGS"].split()
    assert "--hide-scrollbars" in args
    assert "--mute-audio" in args
    assert ("--blink-settings=primaryHoverType=2,availableHoverTypes=2,"
            "primaryPointerType=4,availablePointerTypes=4") in args


def test_launch_preserves_existing_chrome_args_in_front(env, monkeypatch):
    fp, browser, launcher = env
    monkeypatch.setenv("VIBIUM_CHROME_ARGS", "--lang=zh-CN")
    with sync_playwright() as p:
        p.chromium.launch()
    args = os.environ["VIBIUM_CHROME_ARGS"].split()
    assert args[0] == "--lang=zh-CN"
    assert "--hide-scrollbars" in args
    assert args.count("--hide-scrollbars") == 1


def test_new_page_viewport_and_color_scheme(env):
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        b.new_page(viewport={"width": 1440, "height": 900}, color_scheme="dark")
    assert fp.viewport_set == [{"width": 1440, "height": 900}]
    assert fp.emulated == [{"color_scheme": "dark", "reduced_motion": None}]


def test_new_page_default_viewport_is_playwright_default(env):
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        b.new_page()
    assert fp.viewport_set == [DEFAULT_VIEWPORT]
    # color_scheme 未传则不下发(Vibium 缺省保留,不强行钉 light)
    assert fp.emulated == []


def test_new_context_locale_raises(env):
    with sync_playwright() as p:
        b = p.chromium.launch()
        with pytest.raises(NotImplementedError, match="locale"):
            b.new_context(locale="zh-CN")


def test_context_viewport_applied_per_page(env):
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={"width": 800, "height": 600},
                            color_scheme="light")
        ctx.new_page()
    assert fp.viewport_set == [{"width": 800, "height": 600}]
    assert fp.emulated == [{"color_scheme": "light", "reduced_motion": None}]


@pytest.mark.parametrize("sel", ["h4:has-text('关系')", "text=解析器未配置",
                                 "button:text('x')", "button:text-is('x')",
                                 "div >> button", "button >> nth=2"])
def test_proprietary_selectors_raise_value_error(env, sel):
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        with pytest.raises(ValueError, match="Vibium"):
            page.wait_for_selector(sel)
        with pytest.raises(ValueError, match="Vibium"):
            page.locator(sel)
        with pytest.raises(ValueError, match="Vibium"):
            page.click(sel)


def test_route_fulfill_sse_empty_stream(env):
    fp, browser, launcher = env
    vib_route = FakeVibRoute()
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()

        def handle(route):
            # SSE 空流(ops_screenshot_common 的 /events 面)
            route.fulfill(content_type="text/event-stream", body="")
        page.route("**/api/**", handle)
    assert fp.route_calls[0][0] == "**/api/**"
    fp.route_calls[0][1](vib_route)
    assert vib_route.decision == ("fulfill", {"status": None, "headers": None,
                                              "content_type": "text/event-stream",
                                              "body": ""})


def test_route_continue_with_merged_headers(env):
    fp, browser, launcher = env
    vib_route = FakeVibRoute()
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.route("**/api/query/stream", lambda route: route.continue_(
            headers={**route.request.headers, "x-bench": "1"}))
    fp.route_calls[0][1](vib_route)
    assert vib_route.decision == ("continue", {"headers": {"accept": "*/*",
                                                           "x-bench": "1"}})


def test_route_request_shape(env):
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        seen = {}
        page.route("**/api/**", lambda r: seen.update(
            {"url": r.request.url, "method": r.request.method,
             "headers": r.request.headers}))
    fp.route_calls[0][1](FakeVibRoute())
    assert seen == {"url": "http://127.0.0.1:4173/api/sources",
                    "method": "GET", "headers": {"accept": "*/*"}}


def test_screenshot_writes_bytes_to_path(env, tmp_path):
    fp, browser, launcher = env
    out = tmp_path / "sub" / "shot.png"
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        data = page.screenshot(path=str(out), full_page=True)
    assert data == b"PNGBYTES"
    assert out.read_bytes() == b"PNGBYTES"
    assert fp.screenshots == [(True, None)]


def test_get_by_role_exact_filters_by_full_text(env):
    fp, browser, launcher = env
    fp._els = [FakeEl("取消更换"), FakeEl("取消"), FakeEl("换一个")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        loc = page.get_by_role("button", name="取消", exact=True)
        assert loc.count() == 1
        loc.click(timeout=5000)
    assert any(kw.get("role") == "button" for kw in fp.find_all_calls)
    clicked = [e for e in fp._els if e.calls]
    assert clicked[0].calls == [("click", 5000)]
    assert clicked[0]._text == "取消"


def test_get_by_text_first_is_innermost_shortest(env):
    # P1-2(#1124 评审):text= 定位命中的祖先文本更长,排序后最短者
    # (最内层)排前;夹具故意让 DOM 首个是长文本祖先——删掉排序此测试必红。
    fp, browser, launcher = env
    fp._els = [FakeEl("2.26.0.5 detail"), FakeEl("2.26.0.5")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.get_by_text("2.26.0.5").first.click()
    assert fp._els[1].calls and not fp._els[0].calls


def test_locator_first_keeps_dom_order_for_css_and_role(env):
    # P1-2(#1124 评审):.first / .nth 在 CSS 与 role 定位上是 DOM 顺序,
    # 不做文本排序。
    fp, browser, launcher = env
    fp._els = [FakeEl("abcdef"), FakeEl("x")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.locator("button").first.click()
        page.get_by_role("button", name="x").first.click()
    # 两次 .first 都点 DOM 首个(若 role 路径被文本排序,第二次会点到 _els[1])
    assert fp._els[0].calls == [("click", None), ("click", None)]


def test_locator_nth_count_get_attribute_input_value(env):
    fp, browser, launcher = env
    fp._els = [FakeEl("a", attrs={"aria-expanded": "true"}),
               FakeEl("b", attrs={"aria-expanded": "false"}),
               FakeEl("c")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        loc = page.locator("button[aria-expanded]")
        assert loc.count() == 3
        assert loc.nth(1).get_attribute("aria-expanded") == "false"
        assert loc.first.get_attribute("aria-expanded") == "true"
        fp._els[0]._value = "x"
        assert page.locator("#kws").input_value() == "x"


def test_wait_for_selector_passes_css_and_timeout(env):
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.wait_for_selector("[role=tab]", timeout=1234)
    assert fp.find_calls == [{"css": "[role=tab]", "timeout": 1234}]


def test_goto_wait_until_states(env):
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.goto("http://x/", wait_until="domcontentloaded", timeout=45000)
        page.goto("http://y/", wait_until="networkidle")
    assert fp.gos == ["http://x/", "http://y/"]
    # domcontentloaded 无额外 wait_for_load:vibium navigate 自等到 load
    # (实测 go 返回时 readyState 已 complete);networkidle 只补 500ms 静置。
    assert fp.load_waits == []
    assert 500 in fp.waits


def test_page_inner_text_uses_find(env):
    fp, browser, launcher = env
    fp._els = [FakeEl("body text")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        assert page.inner_text("body") == "body text"
    assert fp.find_calls == [{"css": "body"}]


def test_element_evaluate_wraps_query_selector(env):
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        el = page.wait_for_selector('button[type="submit"]', state="visible")
        assert el.evaluate("el => el.getBoundingClientRect().height") == "eval-result"
    expr = fp.evals[0]
    assert "document.querySelector" in expr
    assert "getBoundingClientRect().height" in expr


def test_element_evaluate_uses_nth_index(env):
    # P2-2(#1124 评审):locator(sel).nth(2).evaluate 算的是第三个命中,
    # 不是 querySelector 的第一个。
    fp, browser, launcher = env
    fp._els = [FakeEl("r0"), FakeEl("r1"), FakeEl("r2"), FakeEl("r3")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        loc = page.locator("tr[data-row]")
        loc.nth(2).evaluate("el => el.innerText")
    expr = fp.evals[0]
    assert "document.querySelectorAll" in expr
    assert "[2]" in expr


def test_route_request_missing_key_returns_none(env):
    # P2-5(#1124 评审):route.request.post_data 缺键(GET 请求)回 None,
    # 不抛 KeyError。
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        seen = {}
        page.route("**/api/**", lambda r: seen.update({"post_data": r.request.post_data}))
    fp.route_calls[0][1](FakeVibRoute())
    assert seen == {"post_data": None}


def test_wait_for_selector_visible_polls_is_visible(env):
    # P2-3(#1124 评审):state="visible" 等到可见;一直不可见则超时抛错。
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        fp._els = [FakeEl("btn", visible=True)]
        el = page.wait_for_selector("#ok", timeout=1000, state="visible")
        assert el.is_visible()
        fp._els = [FakeEl("ghost", visible=False)]
        with pytest.raises(Exception):
            page.wait_for_selector("#ghost", timeout=350, state="visible")


def test_goto_timeout_warns(env):
    # P2-4(#1124 评审):goto 的 timeout 收下但垫层不支持,告警不静默丢。
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        with pytest.warns(UserWarning, match="timeout"):
            page.goto("http://x/", timeout=45000)


def test_page_evaluate_with_arg_embeds_json(env):
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.evaluate("(n) => n * 2", arg=21)
    assert json.dumps(21) in fp.evals[0]


def test_page_on_console_pageerror_raise_not_implemented(env):
    # P2-1(#1124 评审):垫层登记了回调但真浏览器上永不触发(静默失效),
    # 先抛 NotImplementedError,第二刀实现 Vibium 收集模式时放回。
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.on("response", print)
        with pytest.raises(NotImplementedError):
            page.on("console", print)
        with pytest.raises(NotImplementedError):
            page.on("pageerror", print)
        with pytest.raises(ValueError):
            page.on("requestfailed", print)
    assert set(fp.on_calls) == {"response"}


def test_add_init_script_goes_to_context(env):
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.add_init_script("localStorage.setItem('k','v')")
    assert fp.inits == ["localStorage.setItem('k','v')"]


def test_chained_locator_get_by_role(env):
    fp, browser, launcher = env
    host = FakeEl("#zai")
    made = []
    def fake_find(**kw):
        el = FakeEl("更换")
        made.append(el)
        return el
    host.find = fake_find
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        fp._els = [host]
        page.locator("#zai-coding-cn").get_by_role("button", name="更换").click(timeout=5000)
    assert made and made[0].calls == [("click", 5000)]


def test_wait_for_timeout_and_fill_click(env):
    fp, browser, launcher = env
    fp._els = [FakeEl("ip")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.wait_for_timeout(300)
        page.fill("#ips", "1.2.3.4")
        page.click("button[type=submit]")
    assert fp.waits == [300]
    assert fp.find_calls[0]["css"] == "#ips"
    assert ("fill", "1.2.3.4") in fp._els[0].calls


def test_color_scheme_pins_matchmedia_override_init_script(env):
    # Vibium emulate_media 导航即重置(实测);垫层须同时登记 context 级
    # init_script 重写 matchMedia 钉色板,否则暗色主题(#837 口径)会丢。
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        b.new_page(color_scheme="dark")
    assert any("prefers-color-scheme" in s and "'dark'" in s for s in fp.inits)
    assert fp.emulated == [{"color_scheme": "dark", "reduced_motion": None}]


# —— 步骤 4(#1124 第二刀):has_text 过滤 / reload 参数 / 超时归一 ——

def test_locator_has_text_filters_case_insensitive(env):
    # Playwright locator(sel, has_text=字符串) = 文本含子串、不区分大小写;
    # 保持 DOM 序(首个命中是 DOM 首个,不是文本最短者)。
    fp, browser, launcher = env
    fp._els = [FakeEl("Alpha Row"), FakeEl("beta row"), FakeEl("Gamma")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        loc = page.locator("tbody tr", has_text="BETA")
        assert loc.count() == 1
        assert loc.first.inner_text() == "beta row"
        # 不带 has_text 时老行为不变:全量命中。
        assert page.locator("tbody tr").count() == 3


def test_reload_accepts_wait_until_and_timeout_warns(env):
    fp, browser, launcher = env
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.reload()  # 老调用形态不变
        assert fp.reloads == [True]
        with pytest.warns(UserWarning, match="reload"):
            page.reload(wait_until="domcontentloaded", timeout=45000)
    assert fp.reloads == [True, True]


def _enf_fake_vibium(env):
    """返回 env 假件里的两个异常类(动态取,monkeypatch 后才是真身)。"""
    return (_browser._vibium.ElementNotFoundError,
            _browser._vibium.TimeoutError)


def test_find_timeout_raises_shim_timeout_not_element_not_found(env):
    # Vibium find 等不到抛 ElementNotFoundError(evidence-slice2 实测),
    # 垫层须归一成 TimeoutError,脚本 except TimeoutError 才接得住。
    fp, browser, launcher = env
    ENF, TE = _enf_fake_vibium(env)

    class EnfPage(FakePage):
        def find(self, **kw):
            raise ENF("Element not found: timeout waiting for 'css=#nope'")

    browser._page = EnfPage()
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        with pytest.raises(TE) as ei:
            page.find(css="#nope", timeout=300)
    assert not isinstance(ei.value, ENF)


def test_element_click_timeout_normalizes_to_timeout_error(env):
    fp, browser, launcher = env
    ENF, TE = _enf_fake_vibium(env)

    class EnfEl(FakeEl):
        def click(self, timeout=None):
            raise ENF("Element not found: timeout waiting for 'css=#btn'")

    fp._els = [EnfEl()]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        with pytest.raises(TE) as ei:
            page.click("#btn", timeout=300)
    assert not isinstance(ei.value, ENF)


def test_locator_nth_out_of_range_stays_element_not_found(env):
    # 越界是脚本写错,不归一(任务书步骤 4)。
    fp, browser, launcher = env
    ENF, TE = _enf_fake_vibium(env)
    fp._els = [FakeEl("only")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        with pytest.raises(ENF):
            page.locator("tbody tr").nth(5)


# —— 步骤 5(#1124 第二刀):Page.wait_for_text ——

def test_wait_for_text_substring_hit_returns_element(env):
    fp, browser, launcher = env
    fp._els = [FakeEl("blocked ransom.example.com")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        el = page.wait_for_text("example.com", timeout=1000)
        assert el.inner_text() == "blocked ransom.example.com"


def test_wait_for_text_exact_rejects_superset_text(env):
    # 反例(任务书):页面只有 ransom.example.com 时,等 example.com
    # 在 exact=True 下必须超时(子串命中被全等过滤掉)。
    fp, browser, launcher = env
    TE = _browser._vibium.TimeoutError
    fp._els = [FakeEl("ransom.example.com")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        with pytest.raises(TE, match="example.com"):
            page.wait_for_text("example.com", timeout=300, exact=True)


def test_wait_for_text_exact_strips_and_matches(env):
    fp, browser, launcher = env
    fp._els = [FakeEl("  example.com\n")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        el = page.wait_for_text("example.com", timeout=1000, exact=True)
        assert el.inner_text() == "  example.com\n"


def test_wait_for_text_tag_passed_down(env):
    fp, browser, launcher = env
    fp._els = [FakeEl("风险关系")]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.wait_for_text("关系", timeout=1000, tag="h4")
        assert fp.find_all_calls[-1] == {"text": "关系", "tag": "h4"}
        # 不给 tag 时不下发 None(Vibium 侧收不到空参)。
        page.wait_for_text("关系", timeout=1000)
        assert fp.find_all_calls[-1] == {"text": "关系"}


def test_wait_for_text_hidden_only_keeps_polling_to_timeout(env):
    fp, browser, launcher = env
    ENF, TE = _enf_fake_vibium(env)
    fp._els = [FakeEl("hidden target", visible=False)]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        with pytest.raises(TE, match="hidden target"):
            page.wait_for_text("hidden target", timeout=300)


def _obscured_element(env, hits, raise_on_first=True):
    """遮挡 hover 测试的双料假件(#1235 快检版)。hits 是可变 bool 列表,
    假 Page.evaluate 遇 elementFromPoint 快检时按序弹出作为「被遮挡」答案;
    答案耗尽后固定 False(不遮挡)。ObscuredEl 首次 vib hover 报 obscured
    (快检假阴时走旧路径的形态),纠正滚动后重试成功。"""
    fp, browser, launcher = env
    TE = _browser._vibium.TimeoutError

    class BBox:
        x, y, width, height = 159.0, 876.0, 42.0, 24.0

    class ObscuredEl(FakeEl):
        def __init__(self):
            super().__init__("查看")
            self.hover_calls = 0

        def bounding_box(self):
            return BBox()

        def hover(self, timeout=None):
            self.hover_calls += 1
            if self.hover_calls == 1 and raise_on_first:
                raise TE("timeout after 3s: receivesEvents check failed "
                         "— element is obscured")

    class RescuePage(FakePage):
        def evaluate(self, expr, **kw):
            fp.evals.append(expr)
            if "scrollIntoView" in expr:
                return None
            if "elementFromPoint" in expr:
                return hits.pop(0) if hits else False
            if "clientHeight" in expr:
                return {"h": 900, "y": 669}
            assert "scrollTo" in expr
            return None

    el = ObscuredEl()
    fp._els = [el]
    # 页面真身换成会答快检/视口/记录滚动的 RescuePage
    browser._page = RescuePage.__new__(RescuePage)
    browser._page.__dict__.update(fp.__dict__)
    return el, hits


def test_element_hover_obscured_rescues_scroll_then_retries(env):
    # 快检说没遮挡(假阴)→ 走旧路径:vib hover 报 obscured → 纠正滚动
    # (元素中心滚到视口中点)→ 重试成功(#1124 第二刀的原始修法,快检
    # 不得拦截这条兜底路径)。
    fp, browser, launcher = env
    el, _ = _obscured_element(env, [False])
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.locator("#btn").first.hover(timeout=3000)
    assert el.hover_calls == 2
    # 元素中心文档坐标 = 669 + (876 + 24/2) = 1557;视口 900 → 目标 1107
    assert "(() => scrollTo(0, 1107))()" in fp.evals


def test_element_hover_obscured_fastcheck_fails_without_vib_hover(env):
    # #1235:快检三次都判遮挡(纠正滚动、scrollIntoView 后仍遮挡)→ 直接抛
    # 与旧路径同类型同文案的 TimeoutError,且一次 vib hover 都不调。
    fp, browser, launcher = env
    TE = _browser._vibium.TimeoutError
    expected = ("timeout after 3s: receivesEvents check failed "
                "— element is obscured")
    el, _ = _obscured_element(env, [True, True, True])
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        with pytest.raises(TE) as excinfo:
            page.locator("#btn").first.hover(timeout=3000)
    assert str(excinfo.value) == expected  # 全串相等,真钉「同文案」
    assert el.hover_calls == 0
    # 走了纠正滚动与 scrollIntoView 复检(各一次 evaluate)
    assert "(() => scrollTo(0, 1107))()" in fp.evals
    assert any("scrollIntoView" in e for e in fp.evals)
    # P2-2 的 sel/sel_idx 参数断言在假件层观察不到:垫层 Page.evaluate
    # 自己消费 sel/sel_idx(解析出元素再调底层假件,kw 到假件时为空)。
    # 三次快检 evaluate 端到端走通本身就是定位参数有效的行为证据;
    # 参数若漏传,垫层 Page.evaluate 直接 TypeError,本用例即红。


def test_element_hover_obscured_scrollintoview_rescues(env):
    # #1241 评审 P1-1(FP=2 实证):嵌套滚动容器里页级 scrollTo 拉不动
    # 内层容器,scrollIntoView 滚全祖先滚动链后复检不遮挡 → vib hover
    # 成功,不再被静默计成 hidden。
    fp, browser, launcher = env
    el, _ = _obscured_element(env, [True, True, False], raise_on_first=False)
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.locator("#btn").first.hover(timeout=3000)
    assert el.hover_calls == 1
    assert "(() => scrollTo(0, 1107))()" in fp.evals
    assert any("scrollIntoView" in e for e in fp.evals)


def test_element_hover_obscured_rescued_by_fastcheck_then_hover_succeeds(env):
    # #1235:首次快检判遮挡 → 纠正滚动 → 复检不遮挡 → 直通 vib hover 成功。
    fp, browser, launcher = env
    el, _ = _obscured_element(env, [True, False], raise_on_first=False)
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.locator("#btn").first.hover(timeout=3000)
    assert el.hover_calls == 1  # 只调一次 vib hover,且成功(不再报 obscured)
    assert "(() => scrollTo(0, 1107))()" in fp.evals


def test_element_hover_not_obscured_goes_straight_to_vib_hover(env):
    # #1235:未遮挡 → 直通 vib hover,不做纠正滚动(scrollTo 不出现)。
    fp, browser, launcher = env
    el, _ = _obscured_element(env, [False], raise_on_first=False)
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.locator("#btn").first.hover(timeout=3000)
    assert el.hover_calls == 1
    assert not any("scrollTo" in e for e in fp.evals)


def test_element_hover_non_obscured_timeout_no_rescue(env):
    # 非 obscured 的超时(元素等不到)原样抛,不做纠正滚动。
    # 真断言(评审 P2-b):纠正滚动会先查视口再 scrollTo,页面 evaluate
    # 记录在 fp.evals —— 不做纠正就应该一条 evaluate 都没有。
    fp, browser, launcher = env
    TE = _browser._vibium.TimeoutError

    class GoneEl(FakeEl):
        def hover(self, timeout=None):
            raise TE("timeout after 3s: waiting for element")

        def bounding_box(self):
            # 快检首步就调 bounding_box;这里让它炸(#1235:快检内部异常
            # 吞掉不判遮挡,直通原路径),原路径不做纠正就不该再碰到它。
            raise AssertionError("bounding_box beyond fastcheck")

    fp._els = [GoneEl()]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        with pytest.raises(TE, match="waiting for element"):
            page.locator("#btn").first.hover(timeout=3000)
    # #1235:快检因 bounding_box 异常自行放弃(不判遮挡,不 evaluate),
    # 非 obscured 超时仍原样抛,不做纠正滚动。
    assert fp.evals == []
