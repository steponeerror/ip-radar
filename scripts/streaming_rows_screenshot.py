# 票 #827 验收截屏 + 流式渲染性能读数:批量查询结果流式上屏。
# 前端 = 本分支构建产物(dist 静态服务);数据 = 纯本地 mock:POST
# /api/query/stream 由本地 HTTP 服务逐段推 NDJSON(20 段、每段 400ms:
# start → 20×[row+progress] → done),中途在 8 行时暂停截「进行中
# (占位行 + 已回来的行)」、发完 done 截「完成」;另跑一遍 1000 行测
# 流式渲染帧时间(rAF 相邻提交间隔;行批量提交是 50ms setTimeout 节流,
# 功能等价于合帧)。读数三条限定:①DOM 行数被分页钉在 ≤50,量的主要是
# 四个 O(n) memo 重算 + 50 行 reconcile;②开发机 headless chromium,
# 非低端设备;③50ms 节流窗口内的空闲帧计入分布。
# 运行:cd frontend && npm run build && python3 scripts/streaming_rows_screenshot.py
# 工件四张(报告引用,不提交):assets/verification/827-streaming-rows/
#   {streaming,done}-{dark,light}.png;性能读数打 stdout,抄进 work-log。
import json
import sys
import threading
import time
from http.server import SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ops_screenshot_common import DIST, VERSION, serve_dist, sync_playwright
from _browser import TimeoutError as BrowserTimeoutError  # #1124:vibium 超时( waitForFunction 单次命令 60s 帽)

PORT = 4182
OUT_DIR = Path(__file__).resolve().parents[1] / "assets" / "verification" / "827-streaming-rows"
N_ROWS = 20
PAUSE_AFTER_ROWS = 8      # 进行中截图时已回来的行数
SEG_DELAY_S = 0.4         # 任务书:每段间隔 400 ms
BENCH_ROWS = 1000         # 任务书性能项:1000 行流式渲染帧时间
BENCH_DELAY_S = 0.02


def make_row(i: int) -> dict:
    return {
        "ip": f"203.0.113.{i + 1}",
        "country": {"value": "US", "confidence": 95, "algorithm": "voting", "sources": []},
        "city": {"value": "Mountain View", "confidence": 90, "algorithm": "voting", "sources": []},
        "asn": {"value": 64500, "confidence": 95, "algorithm": "voting", "sources": []},
        "as_name": {"value": "Example AS", "confidence": 95, "algorithm": "voting", "sources": []},
        "ip_range": {"value": f"203.0.113.{i + 1}/32", "confidence": 90, "algorithm": "voting", "sources": []},
        "is_isp": False,
        "classifications": {},
    }


class StreamServer:
    """query/stream 分段推送控制器:字节流由 handler 线程逐段写;主线程用
    proceed/paused 两个事件在「第 8 行后」暂停,截完图再放行。"""

    def __init__(self, n_rows: int, pause_after: int | None, delay: float):
        self.n_rows = n_rows
        self.pause_after = pause_after
        self.delay = delay
        self.proceed = threading.Event()
        self.paused = threading.Event()

    def ndjson_segments(self):
        """每段一条 row+progress;段间 delay 秒;可选暂停点(进行中截图)。"""
        yield json.dumps({"type": "start", "total": self.n_rows}) + "\n"
        for i in range(self.n_rows):
            time.sleep(self.delay)
            evt_row = json.dumps({"type": "row", "idx": i, "result": make_row(i)}) + "\n"
            evt_prog = json.dumps({"type": "progress", "done": i + 1, "total": self.n_rows}) + "\n"
            yield evt_row + evt_prog
            if self.pause_after is not None and i + 1 == self.pause_after:
                self.paused.set()
                self.proceed.wait(timeout=120)
        yield json.dumps({"type": "done", "invalid_lines": 0, "ipv6_unsupported": 0}) + "\n"


class Handler(SimpleHTTPRequestHandler):
    stream: StreamServer | None = None
    bench: StreamServer | None = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DIST), **kwargs)

    def log_message(self, *args):  # 静音逐请求日志
        pass

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/db-status":
            body = json.dumps({
                "warming_up": False, "total_records": 123456,
                "scalar_records": 100000, "threat_records": 20000,
                "asset_records": 3456, "last_updated": "2026-12-04T05:00:00Z",
                "is_stale": False, "warnings": [],
            }).encode()
        elif path == "/api/version":
            body = json.dumps(VERSION).encode()
        elif path == "/api/events":
            # #1124:空 SSE 流(任务面无事件;同 build_handle_api 形状)。
            # Vibium 的 go 等网络静默,404 会让页面 load 挂死(实测),必须 200
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            return
        else:
            super().do_GET()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if urlparse(self.path).path != "/api/query/stream":
            self.send_error(404)
            return
        srv = self.bench if self.headers.get("X-Bench") == "1" else self.stream
        assert srv is not None
        # HTTP/1.0 + 无 Content-Length:写到连接关闭即 EOF,fetch reader 逐段收到
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.end_headers()
        try:
            for chunk in srv.ndjson_segments():
                self.wfile.write(chunk.encode())
                self.wfile.flush()
        except BrokenPipeError:
            pass   # 页面已关(截图收尾),连接断掉属正常


# 帧时间探针:rAF 相邻间隔(16.7ms 为满帧;批量提交落在哪帧、拖多长,直接看
# 分布)。MutationObserver 只数 DOM 增删,React 复用 key 只改文本时它不响,
# 数不出真实帧时间——所以这里量 rAF。
FRAME_PROBE = """
(() => {
  window.__frames = [];
  window.__commits = 0;
  window.__rafOn = true;
  let lastFrame = performance.now();
  const loop = (now) => {
    window.__frames.push(now - lastFrame);
    lastFrame = now;
    if (window.__rafOn) requestAnimationFrame(loop);
  };
  requestAnimationFrame(loop);
  let lastCommit = null;
  for (const tb of document.querySelectorAll('tbody')) {
    new MutationObserver(() => {
      window.__commits++;
    }).observe(tb, { childList: true, subtree: true });
  }
})();
"""

# 已回来(非 aria-busy)的真实行数
REAL_ROWS_JS = "() => document.querySelectorAll('tbody tr:not([aria-busy=\"true\"])').length"


def start_query(page, ips: list[str], bench: bool = False):
    page.goto(f"http://127.0.0.1:{PORT}/")
    page.fill("#ips", "\n".join(ips))
    if bench:
        # 性能腿打 X-Bench 标,服务端切 1000 行流;前端走同一条渲染路
        page.route("**/api/query/stream", lambda route: route.continue_(
            headers={**route.request.headers, "x-bench": "1"}))
    page.click("button[type=submit]")


def shot(page, name):
    page.screenshot(path=str(OUT_DIR / name), full_page=True)
    print(f"saved {OUT_DIR / name}")


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stream_srv = StreamServer(N_ROWS, PAUSE_AFTER_ROWS, SEG_DELAY_S)
    bench_srv = StreamServer(BENCH_ROWS, None, BENCH_DELAY_S)
    Handler.stream = stream_srv
    Handler.bench = bench_srv
    httpd = serve_dist(PORT)
    httpd.RequestHandlerClass = Handler   # 同一监听口,换成会流式推 /api 的子类
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()

            # —— 截图腿:20 行,400ms/段,深浅色各一组(#837 起缺省跟系统,
            # color_scheme 钉暗保住 dark 腿;light 腿有显式存值,不受影响)——
            for theme, suffix in ((None, "dark"), ("light", "light")):
                page = browser.new_page(viewport={"width": 1440, "height": 900},
                                        color_scheme="dark")
                if theme:
                    page.add_init_script(f"localStorage.setItem('ipradar-theme', '{theme}')")
                page.add_init_script("localStorage.setItem('iplookup.locale', 'zh-CN')")
                start_query(page, [f"203.0.113.{i + 1}" for i in range(N_ROWS)])
                page.find(text="查询中...", timeout=15000)   # 占位行已上屏(垫层:find 带 timeout 等待,未实测语义)
                page.wait_for_function(f"{REAL_ROWS_JS} === {PAUSE_AFTER_ROWS}", timeout=30000)
                stream_srv.paused.wait(timeout=30)                       # 流被掐在 8 行
                page.wait_for_timeout(700)                               # flush(50ms)+进场动画消停
                shot(page, f"streaming-{suffix}.png")
                stream_srv.proceed.set()                                 # 放行剩余行 + done
                page.wait_for_function(
                    "() => !document.body.innerText.includes('查询中...')", timeout=60000)
                page.wait_for_timeout(700)
                shot(page, f"done-{suffix}.png")
                page.close()
                stream_srv.proceed.clear()
                stream_srv.paused.clear()

            # —— 性能腿:1000 行流式渲染帧时间(任务书性能项)——
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            t0 = time.monotonic()
            start_query(page, [f"10.{i // 256 % 256}.{i % 256}.1" for i in range(BENCH_ROWS)],
                        bench=True)
            page.wait_for_selector("tbody tr", timeout=30000)
            page.evaluate(FRAME_PROBE)
            # 流结束 = 占位行全部消失(done 后整体替换)
            # 流结束 = 头部计数到 1,000(「Results (1,000)」只在 done 后出现;
            # 占位文案检查不可用——bench 页缺省 en,占位文案是 Querying…)
            # #1124:vibium 单次 waitForFunction 命令 60s 帽,1000 行流要 180s
            # 预算 → 改 evaluate 轮询(垫层 evaluate 已验可用),总预算 180s
            _wf_deadline = time.monotonic() + 180
            while True:
                # #1124:完成判定双语(vibium chrome 缺省 locale 是 zh,旧注释
                # 「bench 页缺省 en」对 Playwright 的 chrome 成立,这里不成立)
                if page.evaluate("() => /Results \\(1,000\\)|结果（1,000）/.test(document.body.innerText)"):
                    break
                if time.monotonic() >= _wf_deadline:
                    raise BrowserTimeoutError(
                        "bench 1000 行流未在 180s 内完成;末次 body=" +
                        str(page.evaluate("() => document.body.innerText.slice(0, 300)")))
                page.wait_for_timeout(1000)
            page.wait_for_timeout(500)
            page.evaluate("() => { window.__rafOn = false; }")
            frames = sorted(page.evaluate("() => window.__frames"))
            commits = page.evaluate("() => window.__commits")
            wall = time.monotonic() - t0
            n = len(frames)
            slow = [f for f in frames if f > 34]   # 超过 2 个标准帧(2×16.7ms)
            slow.sort()
            print(f"BENCH {BENCH_ROWS} rows: wall={wall:.2f}s (incl. stream pacing "
                  f"{BENCH_ROWS}x{int(BENCH_DELAY_S * 1000)}ms) rAF-frames={n} "
                  f"p50={frames[n // 2]:.1f}ms p95={frames[int(n * 0.95)]:.1f}ms "
                  f"max={frames[-1]:.1f}ms frames>34ms={len(slow)} "
                  f"(p50={slow[len(slow)//2]:.1f}ms max={slow[-1]:.1f}ms)"
                  if slow else
                  f"BENCH {BENCH_ROWS} rows: wall={wall:.2f}s rAF-frames={n} "
                  f"p50={frames[n // 2]:.1f}ms p95={frames[int(n * 0.95)]:.1f}ms "
                  f"max={frames[-1]:.1f}ms frames>34ms=0; dom-commits={commits}")
            page.close()
            browser.close()
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    main()
