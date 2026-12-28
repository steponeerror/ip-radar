#!/usr/bin/env python3
"""断更告警(#2135 U1b,接 #448 的班):管理后台导出的 IP 清单表停更了
没人知道。

读数据卷里 blocklist-units/status.json:
- --status 不给时,用 `docker volume inspect`(10 秒超时)取挂载点再拼
  路径;取不到 = 读不出来,按过期处理并写明原因。
- 判旧:status.json 读不出来、available 假、last_attempt.error 非空、
  finished_at 距今超过 --max-age-h(默认 36 小时)→ 告警。
- last_attempt.finished_at 为空 = 正在扫:started_at 不到 8 小时不告警,
  过了 8 小时告警(卡住了)。
- 告警通道与引擎同源:环境变量 IP_RADAR_ALERT_URLS(apprise,逗号/空白
  分隔多个 URL)。URL 未设 = 不发,但 stderr 响亮一行,不静默。
- 每天最多一条:state 文件(--state,默认
  /var/lib/ipradar-blocklist/freshness-state.json)记上次告警的 UTC 日期;
  推送失败不写 state,下次运行重试。
- 只查、只告警:不自动重跑扫描。定时触发见
  ipradar-blocklist-freshness-check.{service,timer}(23:30 UTC)。

stdlib-only + apprise(惰性 import);测试注入缝:notify / now_fn / run_fn
模块级名字(monkeypatch 即可),路径全部参数化。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_VOLUME_NAME = "ip-lookup-tool_ipradar-data"
DEFAULT_STATE = Path("/var/lib/ipradar-blocklist/freshness-state.json")
DEFAULT_MAX_AGE_H = 36.0
SCAN_STARTED_MAX_H = 8.0      # 在扫中超过 8 小时 = 卡住,告警
SCAN_UNIT = "ipradar-blocklist-scan.service"

# 注入缝(测试 monkeypatch 这三个名字)
notify = None          # 延迟到 _apprise_notify 赋值;测试直接替换
now_fn = lambda: datetime.now(timezone.utc)   # noqa: E731


def _default_run_fn(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=10)


run_fn = _default_run_fn


def _status_path_from_volume(volume: str) -> tuple[Path | None, str]:
    """docker volume inspect 取挂载点,拼 blocklist-units/status.json。
    取不到 → (None, 原因),调方按「读不出来」处理。"""
    try:
        proc = run_fn(["docker", "volume", "inspect", volume,
                       "--format", "{{.Mountpoint}}"])
    except Exception as e:    # docker 不在 / 超时 / 其他
        return None, f"docker volume inspect 失败({e!r})"
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()[:200]
        return None, f"docker volume inspect 退出 {proc.returncode}:{err}"
    mount = proc.stdout.strip()
    if not mount:
        return None, "docker volume inspect 没回挂载点"
    return Path(mount) / "blocklist-units" / "status.json", mount


def _status_doc(path: Path) -> tuple[dict | None, str]:
    """status.json → (doc, 读数说明)。读不到 / 解析不了 → (None, 原因)。"""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as e:
        return None, f"status.json 读不到({e.strerror or e})"
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return None, "status.json JSON 解析不了"
    if not isinstance(doc, dict):
        return None, "status.json 不是个对象"
    last = doc.get("last_attempt")
    last = last if isinstance(last, dict) else {}
    return doc, f"上次尝试 {last.get('started_at') or '无'}"


def _iso_age_h(value, now: datetime) -> float | None:
    """ISO 时间串距今的小时数;解析不了返回 None。"""
    if not isinstance(value, str) or not value:
        return None
    try:
        t = datetime.fromisoformat(value)
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return (now - t).total_seconds() / 3600.0


def _journal_tail(lines: int = 5) -> str:
    """扫描单元日志最后几行;读不到就明说,不编造。"""
    try:
        proc = run_fn(["journalctl", "-u", SCAN_UNIT,
                       "-n", str(lines), "--no-pager"])
    except Exception as e:
        return f"(journalctl 读不到:{e!r})"
    if proc.returncode != 0:
        return f"(journalctl 退出 {proc.returncode})"
    text = (proc.stdout or "").strip()
    return text if text else "(journal 没有输出)"


def _alerted_today(state: Path, today: str) -> bool:
    try:
        return json.loads(state.read_text(encoding="utf-8")).get("last_alert") == today
    except (OSError, json.JSONDecodeError, AttributeError):
        return False


def _mark_alerted(state: Path, today: str) -> None:
    try:
        state.parent.mkdir(parents=True, exist_ok=True)
        tmp = state.with_suffix(".tmp")
        tmp.write_text(json.dumps(
            {"last_alert": today,
             "at": now_fn().isoformat(timespec="seconds")}) + "\n",
            encoding="utf-8")
        os.replace(tmp, state)
    except OSError as e:
        print(f"[check_freshness] state 写不进去({e}),明天可能重复告警一次",
              file=sys.stderr)


def _apprise_notify(title: str, body: str) -> bool:
    """引擎 _alerts.push 同款出口:IP_RADAR_ALERT_URLS 逗号/空白分隔;
    惰性 import;任何异常吞掉返回 False(跑在 timer 里,推送失败不得炸)。"""
    urls = [u for u in re.split(r",\s*|\s+",
                                os.environ.get("IP_RADAR_ALERT_URLS", "")) if u]
    if not urls:
        print("[check_freshness] IP_RADAR_ALERT_URLS 未设,告警发不出去"
              "(宿主机上把 URL 写进 /etc/ipradar-blocklist-alert.env,见"
              " deploy/blocklist/README.md)", file=sys.stderr)
        return False
    try:
        import apprise  # 惰性:仅 env 非空才 import(同引擎约束 5)
        ap = apprise.Apprise()
        for url in urls:
            if not ap.add(url):
                scheme = url.split(":", 1)[0]
                print(f"[check_freshness] apprise add 失败,跳过该 URL"
                      f"(scheme={scheme};URL 写错或插件未装)", file=sys.stderr)
        return bool(ap.notify(title=title, body=body))
    except Exception as e:
        print(f"[check_freshness] apprise 推送失败:{e!r}(装了吗?"
              " pip install apprise)", file=sys.stderr)
        return False


notify = _apprise_notify


def _stale_reason(doc: dict | None, note: str, max_age_h: float,
                  now: datetime) -> str | None:
    """过期原因;None = 新鲜。任何读不出/解析不了都算过期(停更最常见
    的形态就是产物残缺,宁误报不漏报)。"""
    if doc is None:
        return note
    last = doc.get("last_attempt")
    last = last if isinstance(last, dict) else {}
    if last.get("error"):
        return f"上一轮失败:{str(last['error'])[:200]}"
    if not doc.get("available"):
        return "available 是假(没有可用的表)"
    finished_at = last.get("finished_at")
    if not finished_at:
        started_age = _iso_age_h(last.get("started_at"), now)
        if started_age is None:
            return "last_attempt 里没有 finished_at,started_at 也解析不了"
        if started_age < SCAN_STARTED_MAX_H:
            return None            # 正在扫,不到 8 小时,不打扰
        return (f"正在扫但已 {started_age:.1f}h 没结束(超过 "
                f"{SCAN_STARTED_MAX_H:g}h,疑似卡住)")
    age = _iso_age_h(finished_at, now)
    if age is None:
        return f"finished_at 解析不了({finished_at!r})"
    if age > max_age_h:
        return f"{note},已完成 {age:.1f}h(超过 {max_age_h:g}h)"
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--status", type=Path, default=None,
                    help="status.json 路径;缺省经 docker volume inspect 取"
                         "数据卷挂载点再拼 blocklist-units/status.json")
    ap.add_argument("--volume", default=None,
                    help="数据卷名(缺省看 IPRADAR_DATA_VOLUME)")
    ap.add_argument("--state", type=Path, default=DEFAULT_STATE)
    ap.add_argument("--max-age-h", type=float, default=DEFAULT_MAX_AGE_H)
    args = ap.parse_args(argv)
    volume = args.volume or os.environ.get("IPRADAR_DATA_VOLUME",
                                           DEFAULT_VOLUME_NAME)

    now = now_fn()
    today = now.strftime("%Y-%m-%d")
    if args.status is not None:
        path, mount_note = args.status, str(args.status)
    else:
        path, mount_note = _status_path_from_volume(volume)
    if path is None:
        doc, note = None, mount_note
    else:
        doc, note = _status_doc(path)

    reason = _stale_reason(doc, note, args.max_age_h, now)
    if reason is None:
        print(f"[check_freshness] 未过期:{note} — 一切正常")
        return 0

    if _alerted_today(args.state, today):
        print(f"[check_freshness] 断更仍在({reason}),今天已告警过,不重复发")
        return 0

    title = "IP 清单表断更"
    body = (
        f"IP 清单表断更:{reason}。管理后台的导出会拿到旧表。\n"
        f"下一步:journalctl -u {SCAN_UNIT} 看失败原因;"
        f"修好后 systemctl start {SCAN_UNIT} 重跑。\n"
        f"扫描日志最后 5 行:\n{_journal_tail()}"
    )
    if notify(title, body):
        _mark_alerted(args.state, today)
        print(f"[check_freshness] 断更告警已发({reason})")
    else:
        print("[check_freshness] 断更告警没发出去(state 不写,下次运行重试)",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
