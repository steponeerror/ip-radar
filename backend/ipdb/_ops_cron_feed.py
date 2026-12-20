"""#1580 C3:cron 车道 itemize「要裁」推送补喂(CLI:python3 -m ipdb._ops_cron_feed)。

why:itemize 推送唯一挂点在 backend 车道(_ops_rounds.round_ok →
_ops_notify.after_round);生产定时轮由 deploy/ops-cron-v2.sh 直跑 node
引擎,不经 backend → 生产条目一次都没推过(#744 探索 33 C3;所有者
2026-12-20 裁「先补推送接定时车道」)。本模块挂在 cron 成功路径尾步:
找最新已收口 health 轮,调 after_round 补喂。

纪律:
- 恒 exit 0(fail-open,#1578 round-fail-alert 判例:通知面故障不反噬轮次);
- 日志恒一行可读([itemize-feed] 前缀,cron 日志逐窗一行);
- 只喂最新一轮(round-fail-alert latestHealthRound 同律:轮号字典序即时间序,
  只认终态镜像在场的轮;宁少算——历史积压不追喂,防首部署推送风暴);
- 幂等闸 = 轮目录 itemize-alert.json 标记,实现在 _ops_notify.after_round 内
  (两车道共闸;本模块只读它做 skip 判定与报数,不另写第二份账);
- dry-run:env IP_RADAR_ITEMIZE_FEED_DRY_RUN=1 → 只报行数(rows=N echo=M),
  零落盘(不调 after_round、不落标记、不碰状态库;#1712 评审 P2:「只报
  将喂内容」说大了,如实改口径;dry-run 期间不落标记,每窗会重复报同一轮)。
"""
import json
import os
import re
from pathlib import Path

from ipdb import _ops_notify, _ops_store

# 轮号形状律 = backend _ops_read._ROUND_ID_RE 同形的 health 子集(本出口只认
# health,同 round-fail-alert HEALTH_ROUND_ID_RE 律)
_HEALTH_ROUND_RE = re.compile(r"^\d{4}-\d{2}-\d{2}-\d{4}-health(?:-r\d{1,3})?$")
_MARKER = _ops_notify._ITEMIZE_ALERT_MARKER


def latest_completed_health_round(rounds_dir: Path | str | None = None) -> str | None:
    """rounds/ 下轮号字典序最大、state.json status=completed 的 health 轮号。

    只认终态镜像在场的轮(round-fail-alert latestHealthRound 同律);镜像
    缺/坏 JSON = 该轮不可证已收口,跳过找更早的(无证据不装清白)。
    """
    base = Path(rounds_dir) if rounds_dir is not None else (
        _ops_store.ops_root() / "rounds")
    try:
        entries = sorted(base.iterdir(), reverse=True)
    except OSError:
        return None
    for d in entries:
        if not _HEALTH_ROUND_RE.match(d.name):
            continue
        try:
            state = json.loads((d / "state.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if state.get("status") == "completed":
            return d.name
    return None


def _manifest_rows(round_dir: Path) -> tuple[int, int] | None:
    """(rows 总数, echo 行数);清单读不到/不可解析 → None(dry-run 如实报
    unknown,不冒充 0——无证据≠清白)。"""
    path = round_dir / _ops_notify._ITEMIZE_MANIFEST
    try:
        manifest = json.loads(path.read_text(encoding="utf-8")) or {}
    except (OSError, ValueError):
        return None
    rows = manifest.get("rows") or []
    return len(rows), sum(1 for r in rows if r.get("echo") is True)


def _marker_note(round_dir: Path) -> str | None:
    """幂等闸标记的 note 字段(after_round 落);标记缺席/不可解析 → None
    (#1712 评审 P1-1:after_round 返回 [] 有三条失真路径——内部异常吞掉、
    推后标记写败、回声轮零喂——日志按标记实况分路径,不再无条件报 fed)。"""
    try:
        return (json.loads((round_dir / _MARKER).read_text(encoding="utf-8"))
                or {}).get("note")
    except (OSError, ValueError):
        return None


def main(log=print, env=None) -> int:
    """cron 尾步入口:恒返回 0(fail-open);一行输出经 log(cron 日志可读面;
    log= 缝给测试注入,CLI 缺省 print 进 stdout → /var/log/ipradar-ops-cron.log)。"""
    env = os.environ if env is None else env
    try:
        rid = latest_completed_health_round()
        if rid is None:
            log("[itemize-feed] skip:无已收口(completed)health 轮")
            return 0
        round_dir = _ops_store.ops_root() / "rounds" / rid
        if (round_dir / _MARKER).exists():
            log(f"[itemize-feed] skip:round={rid} 已喂过(itemize-alert.json 标记在场)")
            return 0
        if not (round_dir / _ops_notify._ITEMIZE_MANIFEST).is_file():
            log(f"[itemize-feed] skip:round={rid} 无 itemize 清单")
            return 0
        counts = _manifest_rows(round_dir)
        if env.get("IP_RADAR_ITEMIZE_FEED_DRY_RUN") == "1":
            face = (f"rows={counts[0]} echo={counts[1]}" if counts
                    else "rows=unknown(清单读不到/不可解析)")
            log(f"[itemize-feed] dry-run:round={rid} {face},未喂(零落盘)")
            return 0
        pushed = _ops_notify.after_round(rid, "health")
        # 日志按实况分路径(#1712 评审 P1-1):推了 / 没推及原因 / 推失败,
        # 每条路径一行可读;发送失败(apprise False)在 evaluate_ops 侧留
        # warning,这里如实报「推 0 条」不冒充成功。标记缺席时推送情况没法
        # 从这里证(after_round 可能在推送之后才失败),只报「未证」(review-1712 r2)。
        note = _marker_note(round_dir)
        if note is None:
            log(f"[itemize-feed] round={rid} 未落标记:after_round 内部失败"
                "或标记写败(推送情况未证:推送可能已发出,详见 ops warning 日志)")
        elif note == "echo":
            log(f"[itemize-feed] round={rid} 回声轮零喂(幂等闸已落)")
        elif note == "suppressed_artifact_absent":
            log(f"[itemize-feed] round={rid} 推 {len(pushed)} 条(抑制工件缺席,"
                "本轮不计健康轮:无证据不计数)")
        elif pushed:
            log(f"[itemize-feed] round={rid} fed:推送 {len(pushed)} 条(幂等闸已落)")
        elif note == "fed:0":
            log(f"[itemize-feed] round={rid} fed:推 0 条(幂等闸已落;零推可能"
                "为发送失败退避——发送失败见 ops warning 日志——或本轮真无可推项)")
        else:
            log(f"[itemize-feed] round={rid} fed:推送 0 条(幂等闸已落,"
                f"标记 note={note})")
    except Exception as e:   # fail-open:补喂故障不反噬 cron 退出码(#1578 判例)
        log(f"[itemize-feed] 补喂失败(fail-open):{type(e).__name__}: {e}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
