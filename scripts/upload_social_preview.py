#!/usr/bin/env python3
"""上传社交预览图 PNG 到 GitHub 仓库 Settings → Social preview(Playwright 驱动网页表单)。

为什么只能走网页:GitHub 没有公开上传 social preview 的 REST/GraphQL 接口
(GraphQL updateRepository 无此字段),唯一入口是仓库 Settings → General 页里的
Social preview 上传表单(匿名访问设置页原地回 404,不跳 /login——公开仓实测
2026-12-23)。表单是 GitHub 的 <file-attachment> 自动上传件:选中文件即触发
POST 到 <repo>/settings/upload_social_preview(该地址只是表单 action,不是页面)。

用 Playwright 持久化浏览器档(dev/playwright-github-profile/,dev/ 已
gitignore,凭据永不入仓)保存登录态:

- 第一次运行会弹出有头 Chromium 窗口到 GitHub 登录页,由所有者在窗口里登录
  一次(可能要两步验证,只能人做),登录态落进浏览器档;
- 之后档里有会话,整条上传链无头全自动。

成功判据:上传前后各读一次 Settings 页 Social preview 区块的当前图 URL
(.js-repository-image-container 的 background-image)与仓库首页匿名可见的
og:image(登录态下 GitHub 首页不给 og:image,只作参考记录),变了才算成功。

用法(仓库根,固定 venv,与 export_social_preview.py 同一套环境):
    dev/venv-preview/bin/python scripts/upload_social_preview.py [PNG 路径]
缺省 PNG = assets/social-preview.png(必须已存在,先用 export_social_preview.py 出图)。
--headed 强制有头(调试用);缺省仅登录时才有头。

退出码:
    0  成功(设置页当前图 URL 与上传前不同)
    2  PNG 不存在 / 参数错误
    3  未用固定 venv 解释器(dev/venv-preview)
    4  上传后当前图 URL 未变化(可能上传失败,重跑或人查)
    5  设置页打不开 / 登录后仍找不到上传表单(HTML 片段写日志)
    6  登录等待超时(有头窗口 5 分钟内未完成登录)
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PNG = REPO_ROOT / "assets" / "social-preview.png"
OWNER = "steponeerror"
REPO = "ip-radar"
REPO_URL = f"https://github.com/{OWNER}/{REPO}"
SETTINGS_URL = f"{REPO_URL}/settings"  # 上传表单在 General 页 Social preview 区块
UPLOAD_POST_MARKER = f"/{OWNER}/{REPO}/settings/upload_social_preview"  # 表单 POST action
PROFILE_DIR = REPO_ROOT / "dev" / "playwright-github-profile"
LOGIN_POLL_SECONDS = 2
LOGIN_TIMEOUT_SECONDS = 300  # 有头登录最多等 5 分钟
UPLOAD_WAIT_SECONDS = 30  # 等表单 POST 响应的最长时间

# Settings 页里展示当前社交预览图的容器;它的 background-image 就是当前图 URL。
PREVIEW_CONTAINER_SELECTOR = ".js-repository-image-container"
OG_IMAGE_SELECTOR = 'meta[property="og:image"]'


def _find_venv_py(repo_root: Path) -> Path:
    """与 export_social_preview.py 同一查找顺序:本检出 dev/venv-preview →
    环境变量 IP_RADAR_PREVIEW_VENV → 主检出 dev/venv-preview(工作树里跑时主检出才有)。"""
    candidates = [repo_root / "dev" / "venv-preview"]
    env_dir = os.environ.get("IP_RADAR_PREVIEW_VENV")
    if env_dir:
        candidates.append(Path(env_dir))
    try:
        common_dir = subprocess.run(
            ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
            cwd=repo_root, capture_output=True, text=True, check=True,
        ).stdout.strip()
        if common_dir:
            candidates.append(Path(common_dir).parent / "dev" / "venv-preview")
    except (OSError, subprocess.CalledProcessError):
        pass
    for cand in candidates:
        if (cand / "bin" / "python").exists():
            return cand / "bin" / "python"
    return candidates[0] / "bin" / "python"


def check_venv() -> int | None:
    """固定环境检查:venv 不存在先报建法退 2,解释器不对退 3(顺序不能反,
    理由同 export_social_preview.py:venv 不存在时解释器比较必然不等)。"""
    venv_py = _find_venv_py(REPO_ROOT)
    if not venv_py.exists():
        print("错误:固定环境 dev/venv-preview 不存在。建法(两条命令,一次性):")
        print("  backend/.venv/bin/python -m venv dev/venv-preview")
        print("  dev/venv-preview/bin/pip install -r dev/venv-preview/requirements.txt")
        return 2
    try:
        same = Path(sys.prefix).resolve() == venv_py.parent.parent.resolve()
    except OSError:
        same = False
    if not same:
        print(
            "错误:请用固定 venv 解释器运行本脚本(dev/venv-preview),"
            f"当前解释器是 {sys.executable}",
            file=sys.stderr,
        )
        return 3
    return None


def _safe_close(page_or_ctx) -> None:
    """收尾关浏览器:窗口可能已被人手关掉,close 报 TargetClosedError 不算失败。"""
    try:
        page_or_ctx.close()
    except Exception:
        pass


def _is_logged_in(page) -> bool:
    """登录态看 GitHub 首页的 <meta name="user-login">:登录了才有,值是登录名。
    不能看设置页标题(私有仓匿名访问原地 404,而且 domcontentloaded 那一刻
    <title> 可能还是上一页的,主会话 2026-12-23 实测误判过)。"""
    try:
        if not page.url.startswith("https://github.com/"):
            page.goto("https://github.com/", wait_until="domcontentloaded", timeout=45000)
        meta = page.query_selector('meta[name="user-login"]')
    except Exception:
        return False
    return meta is not None and bool((meta.get_attribute("content") or "").strip())


def _login_headed(p, profile_dir: str):
    """未登录(设置页 404)时用同一浏览器档开有头窗口到 GitHub 登录页等人登录。
    返回新的 page,超时返回 None。"""
    ctx = p.chromium.launch_persistent_context(profile_dir, headless=False)
    page = ctx.pages[0] if ctx.pages else ctx.new_page()
    page.goto("https://github.com/login", wait_until="domcontentloaded")
    deadline = time.monotonic() + LOGIN_TIMEOUT_SECONDS
    print(
        f"未登录:请在打开的窗口里登录 GitHub(只需一次,最长等 "
        f"{LOGIN_TIMEOUT_SECONDS // 60} 分钟)……",
        flush=True,
    )
    while time.monotonic() < deadline:
        # 登录可能要过两步验证,中间会停在 /sessions/… 或 /login;每轮回首页看
        # user-login meta 出没出现(登录成功后 GitHub 会自己跳回首页)。
        try:
            if _is_logged_in(page):
                print("检测到登录完成,回到设置页。", flush=True)
                page.goto(SETTINGS_URL, wait_until="domcontentloaded")
                return page
        except Exception:
            pass
        time.sleep(LOGIN_POLL_SECONDS)
    print("登录等待超时。", flush=True)
    try:
        ctx.close()  # 窗口可能已被人为关掉,关不掉了不遮掩退出码 6
    except Exception:
        pass
    return None


def _dump_page_fragment(page, log_path: Path) -> None:
    """把页面 HTML 片段写进日志,供人查选择器为什么失配。"""
    try:
        html = page.content()
    except Exception as exc:  # 页面已关/超时,也要留痕
        html = f"<page.content() 失败:{exc}>"
    log_path.write_text(html[:8000], encoding="utf-8")
    print(f"页面 HTML 片段已写入 {log_path}", flush=True)


def _read_preview_url(page) -> str | None:
    """读 Settings 页 Social preview 区块当前图 URL(容器 background-image)。"""
    el = page.query_selector(PREVIEW_CONTAINER_SELECTOR)
    style = el.get_attribute("style") if el else None
    if not style:
        return None
    m = re.search(r"url\('([^']+)'\)", style)
    return m.group(1) if m else None


def _read_anon_og_image(p) -> str | None:
    """匿名(不带档)读仓库首页 og:image,只作参考记录——登录态下 GitHub
    首页不渲染 og:image(实测 2026-12-23),比对以设置页容器 URL 为准。"""
    browser = p.chromium.launch(headless=True)
    try:
        page = browser.new_context().new_page()
        page.goto(REPO_URL, wait_until="domcontentloaded")
        meta = page.query_selector(OG_IMAGE_SELECTOR)
        return meta.get_attribute("content") if meta else None
    except Exception:
        return None
    finally:
        _safe_close(browser)


def main(argv: list[str] | None = None) -> int:
    """入口;参数与路径走形参缝,单测不必碰私有名。"""
    forced_headed = False
    png_path = DEFAULT_PNG
    positional = 0
    for arg in (argv if argv is not None else sys.argv[1:]):
        if arg == "--headed":
            forced_headed = True
        elif arg in ("--help", "-h"):
            print(__doc__, flush=True)
            return 0
        else:
            png_path = Path(arg)
            positional += 1
    if positional > 1:
        print("错误:最多一个 PNG 路径参数(外加 --headed)。", file=sys.stderr, flush=True)
        return 2
    if not png_path.exists():
        print(f"错误:PNG 不存在:{png_path}", file=sys.stderr, flush=True)
        return 2

    venv_rc = check_venv()
    if venv_rc is not None:
        return venv_rc

    from playwright.sync_api import sync_playwright

    fragment_log = REPO_ROOT / "dev" / "upload_social_preview_page.html"
    with sync_playwright() as p:
        # 持久化浏览器档:登录态与缓存都存本地目录,凭据不进仓(dev/ gitignore)。
        ctx = p.chromium.launch_persistent_context(
            str(PROFILE_DIR), headless=not forced_headed
        )
        page = ctx.pages[0] if ctx.pages else ctx.new_page()

        print(f"[1/5] 打开设置页 {SETTINGS_URL}", flush=True)
        if not _is_logged_in(page):
            # 未登录:关掉无头实例,同一档重开有头窗口等人登录。
            _safe_close(ctx)
            page = _login_headed(p, str(PROFILE_DIR))
            if page is None:
                return 6
        page.goto(SETTINGS_URL, wait_until="domcontentloaded")

        print("[2/5] 找上传表单,读上传前图 URL", flush=True)
        try:
            page.wait_for_selector('input[type="file"]', timeout=15000, state="attached")
        except Exception:
            pass
        file_input = page.query_selector('input[type="file"]')
        if file_input is None:
            # 登录后仍没有文件框:不是登录态问题,是真选择器失配,留证据退出。
            print("错误:设置页上找不到 input[type=file](上传表单)。", file=sys.stderr, flush=True)
            _dump_page_fragment(page, fragment_log)
            _safe_close(page.context)
            return 5
        before = _read_preview_url(page)
        print(f"      before = {before}", flush=True)

        print(f"[3/5] 匿名读首页 og:image 作参考: {_read_anon_og_image(p)}", flush=True)

        print("[4/5] 填 PNG(选中即自动 POST),重开设置页等图 URL 变化", flush=True)
        # 主会话 2026-12-23 实测:上传的 POST 逮不到响应事件,上传后原地 DOM 被替换、
        # 容器读不到;每次上传 GitHub 都给新 URL(同字节也是),所以重开设置页读 URL
        # 和上传前比,变了就是成功。
        file_input.set_input_files(str(png_path))
        after = None
        deadline = time.monotonic() + UPLOAD_WAIT_SECONDS
        while time.monotonic() < deadline:
            time.sleep(5)
            page.goto(SETTINGS_URL, wait_until="domcontentloaded")
            after = _read_preview_url(page)
            if after and after != before:
                break
        print(f"      after  = {after}", flush=True)
        _safe_close(page.context)

    print("[5/5] 结论", flush=True)
    if before is not None and after is not None and before != after:
        print(f"成功:社交预览图已更新。before={before}\n      after={after}", flush=True)
        return 0
    print(f"失败:图 URL 未变化(before={before!r}, after={after!r})。", file=sys.stderr, flush=True)
    return 4


if __name__ == "__main__":
    sys.exit(main())
