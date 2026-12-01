"""scripts/dismiss-stale-items.py 迁移脚本选择逻辑(P1-5 修批)。

修批前年龄过滤读不存在的 created_at → 恒 >7 天 = 无差别 dismiss;修批后
年龄真源 = id 前缀日期(YYYY-MM-DD-item-…,_ops_items 文件名同形),缺/坏
回退 modified,均不可解析不选(宁少算)。脚本不入包,经 importlib 按路径载。
"""
import importlib.util
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "dismiss-stale-items.py"
_spec = importlib.util.spec_from_file_location("dismiss_stale_items", _SCRIPT)
_dsi = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_dsi)


def _item(id_: str, *, action="retry_download", status="active",
          modified=None, dedup=None):
    return {"id": id_, "action": action, "status": status,
            "modified": modified,
            "dedup_key": dedup or {"source": "greensnow",
                                   "probe_class": "download",
                                   "error_signature": "http_503"}}


def _today_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d") + "-item-abcde12345"


def test_select_stale_picks_only_old_retry_download():
    """>7 天 retry_download 命中;7 天内(今天产的)不被选中(P1-5 修批核心:
    修批前 created_at 键不存在 → 年龄恒超窗 → 新条目也被选中)。"""
    old_day = (datetime.now(timezone.utc) - timedelta(days=10)).strftime("%Y-%m-%d")
    items = [
        _item(f"{old_day}-item-old0000001"),
        _item(_today_id()),                              # 刚产:不选
        _item(f"{old_day}-item-notrd0001",
              action="rotate_key"),                      # 非 retry_download:不选
        _item(f"{old_day}-item-done00001",
              status="done"),                            # 非 active:不选
    ]
    stale, ignored = _dsi._select_stale(items, time.time())
    assert [it["id"] for it in stale] == [f"{old_day}-item-old0000001"]
    assert len(ignored) == 3


def test_select_stale_unparseable_age_not_selected():
    """id 无日期前缀且 modified 缺/坏 → 年龄不可解析 → 不选(宁少算)。"""
    items = [_item("no-date-prefix"), _item("", modified="garbage")]
    stale, ignored = _dsi._select_stale(items, time.time())
    assert stale == [] and len(ignored) == 2


def test_select_stale_falls_back_to_modified():
    """id 无日期前缀时回退 modified(ISO);老于 7 天照命中。"""
    old = (datetime.now(timezone.utc) - timedelta(days=9)).isoformat()
    stale, _ = _dsi._select_stale([_item("x-item-000000001", modified=old)],
                                  time.time())
    assert len(stale) == 1


def test_label_reads_dedup_key():
    """标签取 dedup_key.source / dedup_key.error_signature(P1-5 修批:
    修批前读顶层不存在的键,打印 None(None))。"""
    label = _dsi._label(_item("2026-01-01-item-abcde12345"))
    assert "greensnow" in label and "http_503" in label
    assert "None" not in label
