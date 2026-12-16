# _browser.py — Playwright 形状的 Vibium 垫层(#1124 第一刀)。
# 目的:截图/测量脚本群只改 import(`from _browser import sync_playwright`),
# 其余 Playwright 用法照旧;底层换 vibium==26.11.16(WebDriver BiDi)。
# 每个方法注释写明「对应 Playwright 的什么 / Vibium 里是什么」。
# 红线(#1124 任务书 §〇):Vibium 缺省有头,垫层 launch 一律 headless=True
# (除非调用方显式传 headless=False);Playwright 专有选择器语法拒绝并报错;
# locale 模拟 Vibium 无 → NotImplementedError。
from __future__ import annotations

import json
import os
import warnings
from contextlib import contextmanager
from typing import Any, Callable, Dict, List, Optional

import vibium.sync_api as _vibium  # 单测注入假件时 monkeypatch 本名字

# Playwright 缺省视口 1280×720;Vibium set_viewport 收 {"width","height"}。
DEFAULT_VIEWPORT = {"width": 1280, "height": 720}

def _check_selector(selector: str) -> str:
    """拒绝 Playwright 专有选择器语法(#1124 任务书 §一)。
    支持:标准 CSS。拒绝:`:has-text(`、`:text(`、`text=` 前缀——Vibium 的
    find 里 text 是关键字参数,不是选择器字符串,这类调用改用
    page.find(text=..., timeout=...)。"""
    if ":has-text(" in selector or ":text(" in selector or ":text-is(" in selector:
        raise ValueError(
            f"Playwright 专有选择器 {selector!r} 不被 Vibium 垫层支持:"
            "请改用 page.find(text=..., timeout=...) 或标准 CSS"
        )
    if selector.startswith("text=") or selector.startswith("text:"):
        raise ValueError(
            f"Playwright 专有选择器 {selector!r} 不被 Vibium 垫层支持:"
            "请改用 page.find(text=..., timeout=...)"
        )
    # P2-6(#1124 评审):链式 >> 与 nth= 同为 Playwright 专有语法,到
    # Vibium 那边才报错,这里提前拒绝。
    if ">>" in selector or "nth=" in selector:
        raise ValueError(
            f"Playwright 专有选择器 {selector!r} 不被 Vibium 垫层支持:"
            "请改用 locator(sel).nth(i) 或标准 CSS"
        )
    return selector


class _Namespace:
    """dict → 属性访问(Playwright route.request.url 形态)。"""

    def __init__(self, d: Dict[str, Any]) -> None:
        self._d = d

    def __getattr__(self, name: str) -> Any:
        # P2-5(#1124 评审):缺键回 None(如 GET 请求的 route.request.post_data),
        # 与 Playwright Request 属性缺省 None 对齐,不抛 KeyError。
        return self._d.get(name)


def _find_kwargs(**kw: Any) -> Dict[str, Any]:
    return {k: v for k, v in kw.items() if v is not None}


# Vibium 的 emulate_media 只对当前文档生效,导航即重置(2026-12-15 实测:
# emulate 后 matchMedia 即刻翻转,go 一次就回默认)。Playwright 的
# color_scheme 是跨导航持久的。垫层补法:把钉死的色板以 context 级
# init_script 重写 window.matchMedia(对 prefers-color-scheme 查询返回钉值),
# 脚本在首绘内联判定(theme.ts applyInitialTheme)前生效,跨导航持久。
# CSS 层 prefers-color-scheme 媒体查询仍不持久(本仓主题由 .light 类驱动,
# 不受影响);reduced_motion 无此法(Vibium 缺口,见测脚本偏离记录)。
_MATCH_MEDIA_OVERRIDE = """
(() => {{
  const orig = window.matchMedia.bind(window);
  const scheme = {scheme!r};
  window.matchMedia = (q) => {{
    const m = orig(q);
    if (typeof q === 'string' && q.includes('prefers-color-scheme')) {{
      const want = q.includes('light') ? scheme === 'light' : scheme === 'dark';
      // 纯对象包装,不用 Proxy:原生 MediaQueryList 方法(this=内部槽)挂在
      // Proxy 上调用会 Illegal invocation(2026-12-15 实测,React 挂载即死)。
      return {{
        matches: want,
        media: m.media,
        onchange: null,
        addEventListener: (...a) => m.addEventListener(...a),
        removeEventListener: (...a) => m.removeEventListener(...a),
        addListener: (...a) => m.addListener && m.addListener(...a),
        removeListener: (...a) => m.removeListener && m.removeListener(...a),
        dispatchEvent: (...a) => m.dispatchEvent(...a),
      }};
    }}
    return m;
  }};
}})()
"""


def _is_function_js(js: str) -> bool:
    """"() => ..." / "el => ..." / "async () => ..." / "function..." 判函数形态。"""
    t = js.strip()
    return t.startswith("function") or t.startswith("async") or "=>" in t


class Route:
    """Playwright Route 包装;Vibium 同名 Route(决策模式:处理器里调
    fulfill/continue_/abort 设决策,处理器返回后 Vibium 执行)。"""

    def __init__(self, vib_route: Any) -> None:
        self._vib = vib_route

    @property
    def request(self) -> Any:
        # Playwright:route.request 是 Request 对象(route.request.url);
        # Vibium:.request 返回 {url, method, headers, post_data} **字典**,
        # 属性访问会炸(dict 无 .url)→ 垫层包一层属性访问。
        return _Namespace(self._vib.request)

    def fulfill(self, status: Optional[int] = None,
                headers: Optional[Dict[str, str]] = None,
                content_type: Optional[str] = None,
                body: Optional[str] = None) -> None:
        # 对应 Playwright route.fulfill;Vibium 只收 str body(本仓 mock 全是
        # JSON/SSE 文本,够用)。Playwright 的 response= 参数无等价物(#1124:
        # lookup_tags 的 route.fetch 已改 urllib 自取)。
        self._vib.fulfill(status=status, headers=headers,
                          content_type=content_type, body=body)

    def continue_(self, headers: Optional[Dict[str, str]] = None) -> None:
        # 对应 Playwright route.continue_(headers=...);Vibium 还收
        # url/method/post_data,本仓只改头续传。
        self._vib.continue_(headers=headers)

    def abort(self) -> None:
        self._vib.abort()


class Element:
    """Playwright Locator/ElementHandle 的单元素包装;Vibium Element。
    _css_sel 有值时支持 evaluate(js)(Playwright locator.evaluate 的替代,
    Vibium 元素上无 evaluate,翻成页级 querySelector)。"""

    def __init__(self, vib_el: Any, page: "Page", css_sel: Optional[str],
                 css_idx: Optional[int] = None) -> None:
        self._vib = vib_el
        self._page = page
        self._css_sel = css_sel
        # P2-2(#1124 评审):同一 CSS 定位的第几个命中(locator(sel).nth(i))。
        self._css_idx = css_idx

    def inner_text(self) -> str:
        return self._vib.inner_text()

    def text(self) -> str:
        return self._vib.text()

    def _wait_norm(self, fn, *a, **kw):
        # 步骤 4(#1124 第二刀)超时归一:Vibium 动作等不到元素抛
        # ElementNotFoundError,Playwright 语义是 TimeoutError,统一转
        # (Page.find 同款注释; Locator.nth 越界不在此路,仍是原类)。
        try:
            return fn(*a, **kw)
        except _vibium.ElementNotFoundError as exc:
            raise _vibium.TimeoutError(str(exc)) from exc

    def click(self, timeout: Optional[int] = None) -> None:
        self._wait_norm(self._vib.click, timeout=timeout)

    def _hover_obscured_fastcheck(self) -> bool:
        """#1235(T2 诊断 report-T2-vibium-wait-diagnosis.md):vib hover 的
        hit-target 检查对遮挡元素 3s fatal 且不自动滚动,旧路径每遮挡元素
        白烧 ~6.1s(第一次 3s + 纠正滚动后重试又 3s)。hover 前用一次
        elementFromPoint 快检(~5ms):命中元素不是目标或其后代 = 被遮挡。
        仅 CSS 定位的元素可做页级比对(要靠 querySelector 拿到目标 DOM);
        其它定位或快检本身出错时返回 False 直通原路径——vib hover 仍是
        权威判定,快检假阴由原有双 3s 路径兜底,行为不回退。"""
        if not self._css_sel:
            return False
        try:
            bb = self._vib.bounding_box()
            cx = bb.x + bb.width / 2
            cy = bb.y + bb.height / 2
            js = (f"el => {{ const hit = document.elementFromPoint({cx}, {cy});"
                  " return hit ? !(hit === el || el.contains(hit)) : false; }")
            return bool(self._page.evaluate(js, sel=self._css_sel,
                                            sel_idx=self._css_idx))
        except Exception:
            # 元素尚未挂载等快检前置失败:不判遮挡,交给原路径处理
            return False

    def _hover_rescue_scroll(self) -> None:
        # 遮挡纠正滚动(#1124 第二刀诊断轮 diagnosis-slice2-hover.md §一.6):
        # 元素可见但被固定浮层(如页脚 33px 固定状态栏)盖住时,Vibium 的
        # hit-target 检查直接报 "receivesEvents check failed — element is
        # obscured";Playwright 的重试循环会滚动页面把元素挪出遮挡带再悬停。
        # 这里镜像 Playwright:把元素中心滚到视口竖直中点后重试一次,仍败
        # 则按原样抛 TimeoutError。视口高用 clientHeight 不用 innerHeight
        # (评审 P2-a:innerHeight 含横向滚动条,有横向溢出的页落点会偏;
        # 本仓页面无横向溢出,差值 0,见诊断报告 §二.4)。
        bb = self._vib.bounding_box()
        vp = self._page.evaluate(
            "() => ({h: document.documentElement.clientHeight, y: scrollY})")
        center_doc = vp["y"] + bb.y + bb.height / 2
        self._page.evaluate(f"() => scrollTo(0, {int(center_doc - vp['h'] / 2)})")

    def hover(self, timeout: Optional[int] = None) -> None:
        # 对应 Playwright locator.hover;Vibium Element.hover。
        # #1235 遮挡快检:先 elementFromPoint 判遮挡,被遮挡先复用上面的
        # 滚动纠正,纠正后仍遮挡直接抛与旧路径第二次重试失败**同类型同
        # 文案**的 TimeoutError(contrast_scan 的 except HoverTimeout 靠
        # 它计 hidden 跳过);未遮挡直通原路径(快检不拦,见 fastcheck 注释)。
        if self._hover_obscured_fastcheck():
            self._hover_rescue_scroll()
            if self._hover_obscured_fastcheck():
                # 嵌套滚动容器(#1241 评审 P1-1,FP=2 实证):页级 scrollTo
                # 拉不动内层 overflow-auto 容器,而 vib hover 动作前会自己
                # scrollIntoView。这里用它滚全祖先滚动链后复检一次,仍遮挡
                # 才抛;scrollIntoView 只走元素定位管线,不调 vib hover。
                self._page.evaluate(
                    "el => el.scrollIntoView({block: 'center'})",
                    sel=self._css_sel, sel_idx=self._css_idx)
                if self._hover_obscured_fastcheck():
                    # 文案里「3s」只在 timeout=3000 时逐字一致(P2-3);
                    # 现有调用方只按类型 catch。
                    raise _vibium.TimeoutError(
                        "timeout after 3s: receivesEvents check failed "
                        "— element is obscured")
        try:
            self._wait_norm(self._vib.hover, timeout=timeout)
            return
        except _vibium.TimeoutError as exc:
            if "element is obscured" not in str(exc):
                raise
        self._hover_rescue_scroll()
        self._wait_norm(self._vib.hover, timeout=timeout)

    def fill(self, value: str, timeout: Optional[int] = None) -> None:
        self._wait_norm(self._vib.fill, value, timeout=timeout)

    def press(self, key: str, timeout: Optional[int] = None) -> None:
        self._wait_norm(self._vib.press, key, timeout=timeout)

    def is_visible(self) -> bool:
        return self._vib.is_visible()

    def value(self) -> str:
        # Playwright locator.input_value 的替代;Vibium Element.value()。
        return self._vib.value()

    def get_attribute(self, name: str) -> Optional[str]:
        return self._vib.get_attribute(name)

    def screenshot(self, path: Optional[str] = None) -> bytes:
        # Playwright locator.screenshot(path=);Vibium 只回 bytes,自行写盘。
        data = self._vib.screenshot()
        if path:
            from pathlib import Path
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        return data

    def evaluate(self, js: str, arg: Optional[Any] = None) -> Any:
        # Playwright locator.evaluate("el => ...");Vibium 元素无 evaluate,
        # 翻成页级 document.querySelector + 调用(仅 CSS 定位的元素支持)。
        if not self._css_sel:
            raise ValueError("Element.evaluate 仅支持 CSS 定位的元素(垫层限制)")
        return self._page.evaluate(js, arg=arg, sel=self._css_sel,
                                   sel_idx=self._css_idx)


class Locator:
    """Playwright Locator 包装;Vibium 无 Locator,页级 find/find_all 组合。
    _resolve() 返回 List[Element](DOM 序);.first = 首个(find 本身取文本
    最短者,语义不同,故这里一律走 find_all 取序)。"""

    def __init__(self, page: "Page", css: Optional[str] = None, **kw: Any) -> None:
        self._page = page
        self._css = css
        self._kw = kw  # role/name/text/placeholder/exact 等
        self._chained: Optional[List[Element]] = None  # 链式(get_by_role on locator)的上游

    def _chain_from(self, upstream: List[Element], **kw: Any) -> "Locator":
        loc = Locator(self._page, **kw)
        loc._chained = upstream
        return loc

    _POLL_MS = 200        # find_all 无命中时会等满 timeout(实测),轮询粒度取小
    DEFAULT_TIMEOUT = 30000  # Playwright 动作缺省超时 30s

    def _resolve(self, timeout_ms: int = 200) -> List[Element]:
        if self._chained is not None:
            base = self._chained
            role = self._kw.get("role")
            name = self._kw.get("name")
            text = self._kw.get("text")
            placeholder = self._kw.get("placeholder")
            out: List[Element] = []
            for el in base:
                # Vibium Element.find 与页级 find 同参;多命中取文本最短者
                try:
                    hit = el._vib.find(timeout=timeout_ms,
                                       **_find_kwargs(role=role, name=name,
                                                      text=text, placeholder=placeholder))
                except Exception:
                    continue
                out.append(Element(hit, self._page, None))
            return self._apply_exact(out)
        if self._css is not None:
            els = self._page._vib.find_all(css=self._css, timeout=timeout_ms)
            # P2-2:每个 Element 记下自己在命中序里的序号,evaluate 按序号算。
            out = [Element(e, self._page, self._css, css_idx=i)
                   for i, e in enumerate(els)]
            # 步骤 4(#1124 第二刀):has_text= 按「元素文本含这个子串,不区分
            # 大小写」过滤(Playwright locator(sel, has_text=字符串) 语义),
            # 保持 DOM 序不排序;css_idx 仍是全量命中里的序号,过滤不影响。
            ht = self._kw.get("has_text")
            if ht is not None:
                needle = ht.lower()
                out = [e for e in out if needle in e.text().lower()]
            return self._apply_exact(out)
        els = self._page._vib.find_all(timeout=timeout_ms, **_find_kwargs(
            role=self._kw.get("role"), name=self._kw.get("name"),
            text=self._kw.get("text"), placeholder=self._kw.get("placeholder")))
        out = [Element(e, self._page, None) for e in els]
        # #1124 实测:find_all(text=) 把命中文本的所有祖先(直至 body)一并返回,
        # DOM 序首个是 <body>,els[0].click() 点的是页面中心不是目标。Vibium 页级
        # find 的语义 = 取文本最短者。P1-2(#1124 评审):祖先混入是 text= 特有,
        # 排序只在纯 text= 定位(无 role/name/placeholder/exact)时做;role 与
        # CSS 定位的 .first/.nth 保持 DOM 顺序(Playwright 语义)。
        if set(self._kw) <= {"text"}:
            out.sort(key=lambda e: len(e.text()))
        return self._apply_exact(out)

    def _resolve_wait(self, timeout_ms: Optional[int] = None) -> List[Element]:
        """Playwright Locator 动作自动等待;Vibium find_all 无命中会等满
        timeout 再回 [],这里小步轮询到非空或超时(超时抛 Vibium TimeoutError
        ——与 Playwright 的 TimeoutError 同名不同类,脚本只当失败用)。"""
        import time as _time
        deadline = _time.monotonic() + (timeout_ms or self.DEFAULT_TIMEOUT) / 1000
        while True:
            els = self._resolve(timeout_ms=self._POLL_MS)
            if els:
                return els
            if _time.monotonic() >= deadline:
                raise _vibium.TimeoutError(f"locator 无命中超时:{self._css or self._kw}")
            _time.sleep(self._POLL_MS / 1000)

    def _apply_exact(self, els: List[Element]) -> List[Element]:
        # Playwright get_by_role(..., exact=True) = 全串区分大小写匹配;
        # Vibium find(name=) 语义非全串,这里按文本过滤补齐。
        if self._kw.get("exact") and self._kw.get("name") is not None:
            want = self._kw["name"]
            els = [e for e in els if e.text().strip() == want]
        return els

    @property
    def first(self) -> Element:
        # Playwright 的 .first 是属性(首个 DOM 命中);这里同为属性,自动等待。
        els = self._resolve_wait()
        return els[0]

    def nth(self, i: int) -> Element:
        els = self._resolve_wait()
        if i >= len(els):
            raise _vibium.ElementNotFoundError(f"locator 无第 {i} 个命中")
        return els[i]

    def count(self) -> int:
        return len(self._resolve())

    def inner_text(self) -> str:
        els = self._resolve_wait()
        return els[0].inner_text()

    def is_visible(self) -> bool:
        # Playwright is_visible 不等待(立即回布尔);这里同样不轮询。
        els = self._resolve(timeout_ms=self._POLL_MS)
        return bool(els) and els[0].is_visible()

    def input_value(self) -> str:
        els = self._resolve_wait()
        return els[0].value()

    def click(self, timeout: Optional[int] = None) -> None:
        els = self._resolve_wait(timeout)
        els[0].click(timeout=timeout)

    def fill(self, value: str, timeout: Optional[int] = None) -> None:
        els = self._resolve_wait(timeout)
        els[0].fill(value, timeout=timeout)

    def screenshot(self, path: Optional[str] = None) -> bytes:
        return self.first.screenshot(path=path)

    def evaluate(self, js: str, arg: Optional[Any] = None) -> Any:
        # Playwright locator.evaluate;仅 CSS 定位支持(翻成页级 querySelector)。
        if self._css is None:
            raise ValueError("Locator.evaluate 仅支持 CSS 定位(垫层限制)")
        els = self._resolve_wait()
        return els[0].evaluate(js, arg=arg)

    def get_by_role(self, role: str, name: Optional[str] = None,
                    exact: bool = False) -> "Locator":
        # Playwright 链式 locator.get_by_role;Vibium Element.find(role=, name=)。
        return self._chain_from(self._resolve_wait(), role=role, name=name, exact=exact)

    def get_by_text(self, text: str) -> "Locator":
        return self._chain_from(self._resolve_wait(), text=text)

    def get_by_placeholder(self, text: str) -> "Locator":
        return self._chain_from(self._resolve_wait(), placeholder=text)


class Page:
    """Playwright Page 包装;Vibium Page(go/wait/find/evaluate 等)。"""

    _ACTION_TIMEOUT = 30000  # Playwright 页级动作缺省 30s

    def __init__(self, vib_page: Any, viewport: Optional[Dict[str, int]] = None,
                 color_scheme: Optional[str] = None) -> None:
        self._vib = vib_page
        if viewport is not None:
            self.set_viewport_size(viewport)
        self._color_scheme = None
        if color_scheme is not None:
            # Playwright:new_page(color_scheme=) 跨导航持久;Vibium 拆成
            # emulate_media 且导航即重置 → 垫层另以 init_script 重写
            # matchMedia 钉色板(见 _MATCH_MEDIA_OVERRIDE 注释)。
            self.emulate_media(color_scheme=color_scheme)

    # —— 导航 ——
    def goto(self, url: str, wait_until: str = "load",
             timeout: Optional[int] = None) -> None:
        # P2-4(#1124 评审):timeout 收下但 Vibium go 不支持,告警不静默丢。
        if timeout is not None:
            warnings.warn(
                f"goto(timeout={timeout}) 被忽略:Vibium go 无超时参数"
                "(navigate 自等到 load)")
        # Playwright page.goto(url, wait_until=);Vibium go(url) 不收等待参数,
        # 但 navigate 命令本身等到 load 才返回(2026-12-15 实测:go 返回后
        # document.readyState 已是 "complete");wait_until 缺省 load/domo-
        # contentloaded 都由 navigate 覆盖,不再额外 wait_for_load——go 之后
        # 调 wait_for_load 会等「下一次」load 事件,30s 超时(同日实测踩坑)。
        # networkidle Vibium 无对应:load 已含在 go 里,再补 500ms 静置近似。
        self._vib.go(url)
        if wait_until == "networkidle":
            self._vib.wait(500)

    def reload(self, wait_until: str = "load",
               timeout: Optional[int] = None) -> None:
        # 步骤 4(#1124 第二刀):Playwright reload(wait_until=, timeout=)。
        # timeout 收下只告警(Vibium reload 无超时参数,命令级缺省 60 秒);
        # wait_until 处理与 goto 一致:navigate/reload 自等到 load,实测返回时
        # readyState 已 complete,domcontentloaded 语义满足,不再等 load 事件
        # (wait_for_load 会等「下一次」load,30s 超时,goto 处同日踩坑)。
        if timeout is not None:
            warnings.warn(
                f"reload(timeout={timeout}) 被忽略:Vibium reload 无超时参数"
                "(命令级缺省 60 秒)")
        self._vib.reload()

    def content(self) -> str:
        return self._vib.content()

    def close(self) -> None:
        self._vib.close()

    # —— 等待 ——
    def wait_for_timeout(self, ms: int) -> None:
        # Playwright wait_for_timeout(ms);Vibium wait(ms)。
        self._vib.wait(ms)

    def wait_for_selector(self, selector: str, timeout: int = 30000,
                          state: str = "visible") -> Element:
        # Playwright wait_for_selector;Vibium Python 无页级等价物,用
        # find(css=, timeout=) 顶(find 等待语义未实测,#1124 事实包 §3)。
        # 选择器只支持标准 CSS,专有语法 _check_selector 拒绝。
        _check_selector(selector)
        if state not in ("visible", "attached", None):
            raise ValueError(f"wait_for_selector state={state!r} 垫层不支持")
        el = Element(self._vib.find(css=selector, timeout=timeout),
                     self, css_sel=selector)
        # P2-3(#1124 评审):state="visible" 等到可见(Playwright 语义);
        # attached 不等(元素挂上即回,垫层缺口照旧)。
        if state == "visible":
            import time as _time
            deadline = _time.monotonic() + timeout / 1000
            while not el.is_visible():
                if _time.monotonic() >= deadline:
                    raise _vibium.TimeoutError(
                        f"wait_for_selector visible 超时:{selector}")
                _time.sleep(0.1)
                try:
                    el = Element(self._vib.find(css=selector, timeout=100),
                                 self, css_sel=selector)
                except Exception:
                    continue
        return el

    def wait_for_text(self, text: str, timeout: int = 30000,
                      exact: bool = False, tag: Optional[str] = None) -> Element:
        # 步骤 5(#1124 第二刀):等页面上有一个「文本匹配且可见」的元素,
        # 返回该 Element;到时抛垫层 TimeoutError。给迁移脚本的
        # wait_for_selector('text=…' / 'tag:has-text("…")') 用。
        # 匹配:exact=False = Vibium text= 的子串原样(区分大小写,已量);
        # exact=True = 元素文本去首尾空白后全等(text= 先子串命中再过滤,
        # 例:ransom.example.com 挡不住 example.com 的子串命中);
        # tag 传给 Vibium 限定标签。find_all 有 DOM 命中就回、元素可能还
        # 藏着(实测 D6),所以轮询到有可见的为止。
        import time as _time
        deadline = _time.monotonic() + timeout / 1000
        kw = dict(text=text)
        if tag is not None:
            kw["tag"] = tag
        while True:
            for vib_el in self._vib.find_all(**kw):
                el = Element(vib_el, self, css_sel=None)
                if not el.is_visible():
                    continue
                if exact and el.text().strip() != text:
                    continue
                return el
            if _time.monotonic() >= deadline:
                raise _vibium.TimeoutError(
                    f"wait_for_text 超时({timeout}ms):text={text!r}, "
                    f"exact={exact}, tag={tag!r}")
            _time.sleep(0.1)

    def wait_for_function(self, js: str, timeout: Optional[int] = None) -> Any:
        return self._vib.wait_for_function(js, timeout=timeout)

    def find(self, *, css: Optional[str] = None, role: Optional[str] = None,
             name: Optional[str] = None, text: Optional[str] = None,
             label: Optional[str] = None, placeholder: Optional[str] = None,
             timeout: Optional[int] = None) -> Element:
        """Vibium 原生 find 透传(Playwright 无此名;迁移脚本把
        wait_for_selector('text=…') 改成 find(text=…) 用)。等待语义未实测。"""
        # 步骤 4(#1124 第二刀)超时归一:Vibium find 等不到抛的是
        # ElementNotFoundError(与 TimeoutError 是兄弟类,evidence-slice2 实测);
        # Playwright 的等待超时是 TimeoutError,脚本 except TimeoutError 要能
        # 接住,这里统一转。Locator.nth(i) 越界的 ElementNotFoundError 不转
        # (那是脚本写错,见 nth)。
        try:
            vib_el = self._vib.find(**_find_kwargs(css=css, role=role, name=name,
                                                   text=text, label=label,
                                                   placeholder=placeholder,
                                                   timeout=timeout))
        except _vibium.ElementNotFoundError as exc:
            raise _vibium.TimeoutError(str(exc)) from exc
        return Element(vib_el, self, css_sel=css)

    # —— 读 / 执行 ——
    def inner_text(self, selector: str) -> str:
        # Playwright 页级 inner_text(sel);Vibium 无页级,find 两步。
        return Element(self._vib.find(css=selector), self,
                       css_sel=selector).inner_text()

    def evaluate(self, js: str, arg: Optional[Any] = None,
                 sel: Optional[str] = None,
                 sel_idx: Optional[int] = None) -> Any:
        # Playwright page.evaluate(js[, arg]);Vibium evaluate(expression) 单参。
        # arg 非空时把值 JSON 内嵌进表达式再调(js 须为函数形态);
        # sel 非空时按序号取命中再交给 js(locator.evaluate 的翻译;P2-2:
        # sel_idx 缺省 None 时取第一个,与旧 querySelector 行为一致)。
        if sel is not None:
            if sel_idx is not None:
                get_el = (f"document.querySelectorAll({json.dumps(sel)})"
                          f"[{sel_idx}]")
            else:
                get_el = f"document.querySelector({json.dumps(sel)})"
            call = f"({js})(el)" if arg is None else f"({js})(el, {json.dumps(arg)})"
            expr = (f"(() => {{ const el = {get_el};"
                    f" return el ? {call} : null; }})()")
            return self._vib.evaluate(expr)
        # Vibium evaluate 只求值表达式、不自动调函数(2026-12-15 实测:
        # evaluate("() => document.readyState") 回 None);函数形态一律
        # 包括号后调用,表达式形态原样求值(Playwright 两种都收)。
        if _is_function_js(js):
            if arg is None:
                # IIFE/带括号体("(…)..."开头,如 rAF 探针的多语句块):先原样
                # 求值(表达式语境);SyntaxError 再按函数形态补括号调用
                if js.strip().startswith("(") and not js.strip().startswith("() =>"):
                    try:
                        return self._vib.evaluate(js)
                    except _vibium.BiDiError:
                        pass
                return self._vib.evaluate(f"({js})()")
            return self._vib.evaluate(f"({js})({json.dumps(arg)})")
        if arg is None:
            return self._vib.evaluate(js)
        return self._vib.evaluate(f"(({js})({json.dumps(arg)}))")

    # —— 定位 ——
    def locator(self, selector: str, has_text: Optional[str] = None) -> Locator:
        # 步骤 4(#1124 第二刀):Playwright locator(sel, has_text=字符串)
        # = 行/元素文本含该子串(不区分大小写)过滤;过滤在 Locator._resolve
        # 的 CSS 路径做,保持 DOM 序。
        _check_selector(selector)
        return Locator(self, css=selector, has_text=has_text)

    def get_by_role(self, role: str, name: Optional[str] = None,
                    exact: bool = False) -> Locator:
        # Playwright get_by_role;Vibium find(role=, name=),exact 由垫层过滤。
        return Locator(self, role=role, name=name, exact=exact)

    def get_by_text(self, text: str) -> Locator:
        return Locator(self, text=text)

    def get_by_placeholder(self, text: str) -> Locator:
        return Locator(self, placeholder=text)

    # —— 输入 ——
    def fill(self, selector: str, value: str) -> None:
        # 步骤 4(#1124 第二刀):走 self.find,让等待超时同样归一成 TimeoutError
        # (vibium find 自带服务端等待,缺省 30s,实测 = Playwright 自动等待)。
        _check_selector(selector)
        self.find(css=selector,
                  timeout=self._ACTION_TIMEOUT).fill(value)

    def click(self, selector: str, timeout: Optional[int] = None) -> None:
        # 同上:等待超时经 self.find 归一。
        _check_selector(selector)
        self.find(css=selector,
                  timeout=timeout or self._ACTION_TIMEOUT).click(timeout=timeout)

    @property
    def keyboard(self):
        # Playwright page.keyboard;Vibium 同名属性(Keyboard 命名空间)。
        return self._vib.keyboard

    @property
    def mouse(self):
        return self._vib.mouse

    # —— 环境 / 资源 ——
    def set_viewport_size(self, viewport: Dict[str, int]) -> None:
        # Playwright set_viewport_size({w,h});Vibium set_viewport({w,h})。
        self._vib.set_viewport(dict(viewport))

    def emulate_media(self, color_scheme: Optional[str] = None,
                      reduced_motion: Optional[str] = None) -> None:
        # Vibium emulate_media(color_scheme=, reduced_motion=) 同名同参;
        # 只对当前文档生效,色板另走 init_script 持久化。
        if color_scheme is not None:
            self._color_scheme = color_scheme
            self._vib.context.add_init_script(
                _MATCH_MEDIA_OVERRIDE.format(scheme=color_scheme))
        self._vib.emulate_media(color_scheme=color_scheme,
                                reduced_motion=reduced_motion)

    def add_init_script(self, script: str) -> None:
        # Playwright 页级 add_init_script;Vibium 只有 context 级
        # (page.context 可达),登记后对本页后续导航生效(未实测)。
        self._vib.context.add_init_script(script)

    def add_style_tag(self, content: str) -> None:
        # Playwright add_style_tag(content=);Vibium add_style(source)。
        self._vib.add_style(content)

    def screenshot(self, path: Optional[str] = None,
                   full_page: Optional[bool] = None,
                   clip: Optional[Dict[str, Any]] = None) -> bytes:
        # Playwright screenshot(path=);Vibium 只回 bytes,自行写盘。
        data = self._vib.screenshot(full_page=full_page, clip=clip)
        if path:
            from pathlib import Path
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        return data

    # —— 路由 ——
    def route(self, pattern: str, handler: Callable[[Route], None]) -> None:
        # 同名同形;处理器收垫层 Route 包装(Vibium 决策模式)。
        def _wrapper(vib_route: Any) -> None:
            handler(Route(vib_route))
        self._vib.route(pattern, _wrapper)

    # —— 事件 ——
    def on(self, event: str, fn: Callable) -> None:
        # Playwright page.on("console"/"pageerror"/"response"/"request");
        # Vibium on_console / on_error / on_response / on_request(回调直收)。
        # P2-1(#1124 评审):垫层登记 console/pageerror 回调但 Vibium 真浏览器
        # 上永不触发(静默失效),先抛 NotImplementedError,第二刀实现 Vibium
        # 的收集模式(on_console + errors 缓冲)时再放回。
        if event in ("console", "pageerror"):
            raise NotImplementedError(
                f"page.on({event!r}) 垫层暂不支持(回调登记了也不触发);"
                "第二刀换 Vibium 收集模式")
        mapping = {
            "response": self._vib.on_response,
            "request": self._vib.on_request,
        }
        if event not in mapping:
            raise ValueError(f"page.on({event!r}) 垫层不支持(Vibium 无该事件)")
        mapping[event](fn)


class BrowserContext:
    """Playwright BrowserContext 包装;Vibium BrowserContext(new_page/
    add_init_script/close)。Vibium context 不收 viewport/color_scheme/locale,
    垫层把 viewport/color_scheme 记下,在 new_page 上逐页补。"""

    def __init__(self, vib_ctx: Any, viewport: Optional[Dict[str, int]] = None,
                 color_scheme: Optional[str] = None) -> None:
        self._vib = vib_ctx
        self._viewport = viewport
        self._color_scheme = color_scheme

    def new_page(self) -> Page:
        return Page(self._vib.new_page(),
                    viewport=self._viewport if self._viewport is not None else DEFAULT_VIEWPORT,
                    color_scheme=self._color_scheme)

    def add_init_script(self, script: str) -> None:
        # 同名同形(Vibium context 级,返回 script 字符串,忽略返回值)。
        self._vib.add_init_script(script)

    def close(self) -> None:
        self._vib.close()


class Browser:
    """Playwright Browser 包装;Vibium Browser(start 出的会话,close=stop)。"""

    def __init__(self, vib_browser: Any) -> None:
        self._vib = vib_browser
        self._closed = False  # P1-1:close 幂等(vib stop 对已停会话抛 RuntimeError)

    def new_page(self, viewport: Optional[Dict[str, int]] = None,
                 color_scheme: Optional[str] = None) -> Page:
        # Playwright browser.new_page(viewport=, color_scheme=);Vibium 不收参,
        # 垫层拆成 set_viewport + emulate_media(色板缺省跟 Vibium,不强行
        # 钉 light——需要 dark 的脚本本仓都显式传)。
        return Page(self._vib.new_page(),
                    viewport=viewport if viewport is not None else DEFAULT_VIEWPORT,
                    color_scheme=color_scheme)

    def new_context(self, viewport: Optional[Dict[str, int]] = None,
                    color_scheme: Optional[str] = None,
                    locale: Optional[str] = None) -> BrowserContext:
        # Playwright browser.new_context(...);Vibium new_context() 不收参。
        if locale is not None:
            raise NotImplementedError(
                "Vibium 无 locale 模拟(Accept-Language / 缺省语言),垫层不收"
                " locale;需要页面语言的脚本用 add_init_script 写 localStorage 顶"
                "(本仓脚本均如此,#1124 任务书 §一)")
        return BrowserContext(self._vib.new_context(), viewport=viewport,
                              color_scheme=color_scheme)

    def close(self) -> None:
        # Playwright browser.close();Vibium 是 stop()(连事件循环线程一起收)。
        # P1-1(#1124 评审):脚本已调过 close 后,with 退出再收一次时直接跳过
        # (vib stop 对已停会话抛 RuntimeError: Event loop not started,实测)。
        if self._closed:
            return
        self._closed = True
        self._vib.stop()


class _Chromium:
    """Playwright p.chromium 占位;Vibium 只有 chrome/firefox,无 WebKit。"""

    def __init__(self, pw: "_Playwright") -> None:
        self._pw = pw

    def launch(self, headless: bool = True,
               executable_path: Optional[str] = None) -> Browser:
        # Playwright launch 缺省无头;Vibium browser.start 缺省**有头**,
        # 垫层缺省 headless=True 对齐 Playwright(#1124 红线)。
        # executable_path:Playwright 用于指定浏览器二进制;Vibium 该参是
        # vibium 二进制不是浏览器,指定浏览器二进制无能力 → 收下但忽略并告警。
        if executable_path:
            warnings.warn(
                f"executable_path={executable_path!r} 被忽略:Vibium 不支持指定"
                "浏览器二进制(engine 只能 chrome/firefox),用默认 Chrome for Testing")
        # Playwright 无头启动 Chromium 的缺省参数(playwright/driver/package/lib/
        # server/chromium/chromium.js:284-287,1.58.0,headless 分支):
        # --hide-scrollbars、--mute-audio、--blink-settings=…。Vibium 的 Python
        # 包装不传浏览器参数(binary.py:210-227),只能靠 VIBIUM_CHROME_ARGS 环境
        # 变量补齐;缺这三个时 (hover: hover) 为 false、滚动条占 15px,Tailwind
        # v4 的 hover 样式全哑、768 几何读数偏 15px(evidence-slice2 探针实测)。
        # 已有的值保留在前,三个 flag 不重复追加。
        extra = ["--hide-scrollbars", "--mute-audio",
                 "--blink-settings=primaryHoverType=2,availableHoverTypes=2,"
                 "primaryPointerType=4,availablePointerTypes=4"]
        existing = os.environ.get("VIBIUM_CHROME_ARGS", "")
        keep = [a for a in existing.split() if a and a not in extra]
        os.environ["VIBIUM_CHROME_ARGS"] = " ".join(keep + extra)
        browser = Browser(_vibium.browser.start(engine="chrome", headless=headless))
        # P1-1(#1124 评审):登记给 sync_playwright,with 退出统一收。
        self._pw._browsers.append(browser)
        return browser


class _Playwright:
    """Playwright sync_playwright() 出参;只需 .chromium。"""

    def __init__(self) -> None:
        self.chromium = _Chromium(self)
        self._browsers: List[Browser] = []


@contextmanager
def sync_playwright():
    """Playwright sync_playwright() 上下文管理器换名;Vibium 生命周期归
    Browser.stop()。P1-1(#1124 评审):with 退出(含异常退出)对每次 launch
    出的 Browser 调 close()——Playwright 的 with 退出会连带关浏览器,脚本
    断言抛异常跳过 browser.close() 时不能残留。close 已在脚本里调过的
    (vib stop)重复调一次无副作用(会话已停)。"""
    pw = _Playwright()
    try:
        yield pw
    finally:
        for b in pw._browsers:
            b.close()


__all__ = ["sync_playwright", "Route", "Element", "Locator",
           "Page", "BrowserContext", "Browser", "DEFAULT_VIEWPORT",
           "TimeoutError"]

# Playwright 的 playwright.sync_api.TimeoutError 等名(脚本 except 用);
# 语义同层:超时失败信号,不细分
TimeoutError = _vibium.TimeoutError
