# backend/tests/alerts/test_disk_free_alert.py — #900 A5 磁盘将满告警
"""阈值可配、24h 至多一条、阈值线以上零动作(不推也不记状态)。

disk_usage / push 走显式注入缝(check_disk_free 的 disk_usage_fn / push_fn
参数,#615 纪律免私名 patch);db 经 IP_RADAR_ALERTS_DB 指 tmp(顶层 conftest
autouse 已兜底,本文件再显式钉同一路径)。状态面 = digest_state 表的
disk_free_alert 行(_alerts.DISK_FREE_ALERT_KEY),直读 sqlite 断言。
autouse disk_alert_off(conftest,#900 修批 P2-1)把 check_disk_free 换成了
恒 False 桩;本文件用例经 disk_alert_on 换回真身(模块收集期捕获,先于
任何 patch;与 digest_on 同律)。
"""
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest

from ipdb import _alerts

_ORIG_CHECK_DISK_FREE = _alerts.check_disk_free


@pytest.fixture()
def disk_alert_on(monkeypatch):
    monkeypatch.setattr(_alerts, "check_disk_free", _ORIG_CHECK_DISK_FREE)


NOW = 2_000_000.0
DATA_DIR = "/data"   # 注入缝不吃真路径,disk_usage_fn 恒被调、路径只进文案


@pytest.fixture()
def alerts_db(tmp_path, monkeypatch):
    p = tmp_path / "alerts.db"
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(p))
    return p


def _usage(total_gb: float, free_gb: float):
    return SimpleNamespace(total=total_gb * 1024**3, used=0.0,
                           free=free_gb * 1024**3)


def _marked_rows(db) -> int:
    # 经 _alerts._connect 取连接(建表时机在那里;裸 sqlite3.connect 会撞
    # 「阈值线上零动作、库从未建表」的用例)
    with closing(_alerts._connect()) as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM digest_state WHERE digest_id = ?",
            (_alerts.DISK_FREE_ALERT_KEY,)).fetchone()[0]


def test_disk_alert_pushes_once_per_24h(alerts_db, monkeypatch, disk_alert_on):
    """5% 可用(低于缺省 10)→ 推;24h 内再见不重推;超 24h 再推。"""
    monkeypatch.delenv("IP_RADAR_DISK_FREE_ALERT_PCT", raising=False)   # 修批 S-9:不吃 shell 导出的旋钮
    pushes = []
    pushed = _alerts.check_disk_free(
        NOW, data_dir=DATA_DIR, disk_usage_fn=lambda _: _usage(100, 5),
        push_fn=lambda t, b: pushes.append((t, b)) or True)
    assert pushed is True
    assert len(pushes) == 1
    title, body = pushes[0]
    assert "磁盘将满" in title
    assert "可用 5.0 GB / 共 100.0 GB,5.0%)" in title
    assert DATA_DIR in body                        # 文案带数据目录路径
    assert _marked_rows(alerts_db) == 1            # 推后记状态
    # 24h 内再见:阈值线仍以下,但节律未到 → 不推不重记
    assert _alerts.check_disk_free(
        NOW + 3600, data_dir=DATA_DIR,
        disk_usage_fn=lambda _: _usage(100, 5),
        push_fn=lambda t, b: pushes.append((t, b)) or True) is False
    assert len(pushes) == 1
    assert _marked_rows(alerts_db) == 1
    # 超 24h:再推一条
    assert _alerts.check_disk_free(
        NOW + 25 * 3600, data_dir=DATA_DIR,
        disk_usage_fn=lambda _: _usage(100, 5),
        push_fn=lambda t, b: pushes.append((t, b)) or True) is True
    assert len(pushes) == 2
    assert _marked_rows(alerts_db) == 1            # INSERT OR REPLACE,仍一行


def test_disk_alert_threshold_configurable(alerts_db, monkeypatch, disk_alert_on):
    """12% 可用:缺省阈值 10 不告(且不记状态);env 调到 15 才告。"""
    monkeypatch.delenv("IP_RADAR_DISK_FREE_ALERT_PCT", raising=False)   # 同 S-9:不吃 shell 导出的旋钮
    pushes = []
    kw = dict(data_dir=DATA_DIR, disk_usage_fn=lambda _: _usage(100, 12),
              push_fn=lambda t, b: pushes.append((t, b)) or True)
    assert _alerts.check_disk_free(NOW, **kw) is False
    assert pushes == []
    assert _marked_rows(alerts_db) == 0            # 阈值线上不发声也不记
    monkeypatch.setenv("IP_RADAR_DISK_FREE_ALERT_PCT", "15")
    assert _alerts.check_disk_free(NOW, **kw) is True
    assert len(pushes) == 1
    assert "12.0%)" in pushes[0][0]
    assert "15" in pushes[0][1]                    # 文案报出实际阈值线


def test_disk_alert_bad_env_falls_back_to_default(monkeypatch):
    """非数阈值(含能过 float() 的 nan/inf,修批 S-2:不拦则 nan 恒不告、
    inf 恒告)回落缺省 10。"""
    monkeypatch.delenv("IP_RADAR_DISK_FREE_ALERT_PCT", raising=False)   # 修批 S-9
    assert _alerts.disk_free_threshold_pct() == 10.0
    assert _alerts.disk_free_threshold_pct(env={"IP_RADAR_DISK_FREE_ALERT_PCT": "abc"}) == 10.0
    assert _alerts.disk_free_threshold_pct(env={"IP_RADAR_DISK_FREE_ALERT_PCT": "nan"}) == 10.0
    assert _alerts.disk_free_threshold_pct(env={"IP_RADAR_DISK_FREE_ALERT_PCT": "inf"}) == 10.0
    assert _alerts.disk_free_threshold_pct(env={"IP_RADAR_DISK_FREE_ALERT_PCT": "25"}) == 25.0


def test_disk_alert_no_push_without_urls(alerts_db, monkeypatch, disk_alert_on):
    """#1579 发送失败不 mark:URL 未配 = push False → 保留告警状态,
    记失败行挡 30 分钟内重试(出处 = 调度扫描周期);退避窗后重发,
    成功才 mark。"""
    monkeypatch.delenv("IP_RADAR_ALERT_URLS", raising=False)
    monkeypatch.delenv("IP_RADAR_DISK_FREE_ALERT_PCT", raising=False)   # 修批 S-9:低于缺省线才能判到
    assert _alerts.check_disk_free(
        NOW, data_dir=DATA_DIR, disk_usage_fn=lambda _: _usage(100, 5)) is False
    assert _marked_rows(alerts_db) == 0            # 发送失败不记「已推」(#1579)
    assert _alerts.check_disk_free(                # 退避窗内不重试
        NOW + 60, data_dir=DATA_DIR,
        disk_usage_fn=lambda _: _usage(100, 5)) is False
    assert _alerts.check_disk_free(                # 退避窗后重发,成功 → mark
        NOW + 1900, data_dir=DATA_DIR,
        disk_usage_fn=lambda _: _usage(100, 5), push_fn=lambda t, b: True) is True
    assert _marked_rows(alerts_db) == 1


def test_disk_alert_recovery_notice(alerts_db, monkeypatch, disk_alert_on):
    """#1579:告警后回到线上 → 推一条「已恢复」(与其它恢复通知同款句式),
    成功后清告警状态行;再扫不重推;无告警史不发声;恢复推送失败保留行。"""
    monkeypatch.delenv("IP_RADAR_DISK_FREE_ALERT_PCT", raising=False)
    pushes: list[tuple[str, str]] = []
    # 无告警史先扫线上:不发声
    assert _alerts.check_disk_free(
        NOW - 1, data_dir=DATA_DIR, disk_usage_fn=lambda _: _usage(100, 50),
        push_fn=lambda t, b: pushes.append(("x", t)) or True) is False
    assert _alerts.check_disk_free(
        NOW, data_dir=DATA_DIR, disk_usage_fn=lambda _: _usage(100, 5),
        push_fn=lambda t, b: pushes.append(("alert", t)) or True) is True
    # 回到线上:推「已恢复」一条,成功后清状态
    assert _alerts.check_disk_free(
        NOW + 2, data_dir=DATA_DIR, disk_usage_fn=lambda _: _usage(100, 50),
        push_fn=lambda t, b: pushes.append(("recovered", t)) or True) is True
    assert [k for k, _ in pushes] == ["alert", "recovered"]
    assert "已恢复" in pushes[-1][1]
    assert _marked_rows(alerts_db) == 0   # 告警行已清
    # 线上再扫:无告警史,不重推
    assert _alerts.check_disk_free(
        NOW + 3, data_dir=DATA_DIR, disk_usage_fn=lambda _: _usage(100, 50),
        push_fn=lambda t, b: pushes.append(("x", t)) or True) is False
    assert len(pushes) == 2
    # 恢复推送失败:保留告警行,下轮扫描重发
    assert _alerts.check_disk_free(
        NOW + 4, data_dir=DATA_DIR, disk_usage_fn=lambda _: _usage(100, 5),
        push_fn=lambda t, b: pushes.append(("alert", t)) or True) is True
    assert _alerts.check_disk_free(
        NOW + 5, data_dir=DATA_DIR, disk_usage_fn=lambda _: _usage(100, 50),
        push_fn=lambda t, b: False) is False          # 恢复推送失败
    assert _marked_rows(alerts_db) == 1               # 行保留
    assert _alerts.check_disk_free(
        NOW + 6, data_dir=DATA_DIR, disk_usage_fn=lambda _: _usage(100, 50),
        push_fn=lambda t, b: pushes.append(("recovered", t)) or True) is True
    assert len(pushes) == 4 and pushes[-1][0] == "recovered"   # 下轮重发成功
    assert _marked_rows(alerts_db) == 0


def _fail_rows(db):
    with closing(_alerts._connect()) as conn:
        return conn.execute(
            "SELECT digest_id FROM digest_state WHERE digest_id IN (?,?)",
            (_alerts._DISK_FREE_FAIL_KEY,
             _alerts._DISK_FREE_FAIL_COUNT_KEY)).fetchall()


def test_disk_alert_hysteresis_flapping(alerts_db, monkeypatch, disk_alert_on):
    """1589 评审 P1:用量在阈值附近抖动时,创建与恢复各至多一条——恢复线
    = 告警线 + _DISK_RECOVER_MARGIN_PP(滞回带内不动),抖动不再打穿
    24h 节律。"""
    monkeypatch.delenv("IP_RADAR_ALERT_URLS", raising=False)
    monkeypatch.delenv("IP_RADAR_DISK_FREE_ALERT_PCT", raising=False)
    pushes: list[str] = []
    kw = dict(data_dir=DATA_DIR,
              push_fn=lambda t, b: pushes.append("alert" if "将满" in t
                                                 else "recovered") or True)
    # 低盘告警一条
    assert _alerts.check_disk_free(
        NOW, disk_usage_fn=lambda _: _usage(100, 5), **kw) is True
    # 滞回带 [10, 15) 内上下抖多轮:不动,一条也不出
    for i in range(4):
        for free in (11.0, 9.5, 12.0):
            assert _alerts.check_disk_free(
                NOW + 60 * (i * 3 + 1),
                disk_usage_fn=lambda _, f=free: _usage(100, f), **kw) is False, \
                f"free={free}"
    # 24h 内跌回线下:受节律挡,不重告
    assert _alerts.check_disk_free(
        NOW + 3600, disk_usage_fn=lambda _: _usage(100, 5), **kw) is False
    # 真、持续回到滞回带以上:恰好一条恢复,成功后清告警行
    assert _alerts.check_disk_free(
        NOW + 3601, disk_usage_fn=lambda _: _usage(100, 16), **kw) is True
    assert pushes == ["alert", "recovered"]
    assert _marked_rows(alerts_db) == 0
    # 恢复后新一集:滞回带内/线上仍零条;真跌回线下 = 新一集,重新告
    # (恢复已清行,24h 节律重新起算——评审修法只加恢复滞回,语义照此钉)
    assert _alerts.check_disk_free(
        NOW + 3602, disk_usage_fn=lambda _: _usage(100, 11), **kw) is False
    assert _alerts.check_disk_free(
        NOW + 3603, disk_usage_fn=lambda _: _usage(100, 16), **kw) is False
    assert _alerts.check_disk_free(
        NOW + 3604, disk_usage_fn=lambda _: _usage(100, 9.5), **kw) is True
    assert pushes == ["alert", "recovered", "alert"]


def _fail_sent_at(db, key):
    with closing(_alerts._connect()) as conn:
        return conn.execute(
            "SELECT sent_at FROM digest_state WHERE digest_id = ?",
            (key,)).fetchone()[0]


def test_disk_alert_send_fail_backoff_exponential(alerts_db, monkeypatch,
                                                  disk_alert_on):
    """1589 评审 P2:磁盘发送失败改指数退避(同 evaluate_ops 律),且发送
    成功后失败账(两行)清掉。复审 r2 P2:原用例辨不出指数——现钉住三
    次重试间隔 30 分 / 60 分 / 120 分真翻倍(线性版会在第 2 窗断言红:
    count 会被续写成 3、间隔断言不成立),另直接钉封顶 8h。"""
    monkeypatch.delenv("IP_RADAR_ALERT_URLS", raising=False)
    monkeypatch.delenv("IP_RADAR_DISK_FREE_ALERT_PCT", raising=False)
    ok = dict(disk_usage_fn=lambda _: _usage(100, 5))
    # 败 1 次(时刻 NOW):第 1 窗 = 30 分钟
    assert _alerts.check_disk_free(NOW, **ok) is False
    assert _alerts.check_disk_free(          # 窗内不试
        NOW + 1799, **ok) is False
    assert _alerts.check_disk_free(          # 到窗重试再败 → count 2,sent_at = NOW+1800
        NOW + 1800, **ok) is False
    assert _alerts._disk_send_fail_count() == 2
    assert _fail_sent_at(alerts_db, _alerts._DISK_FREE_FAIL_KEY) == NOW + 1800
    # 第 2 窗 = 60 分钟(指数翻倍;线性版此处已到窗 → 断言红)
    assert _alerts.check_disk_free(          # 60 分窗未到
        NOW + 1800 + 3599, **ok) is False
    assert _alerts._disk_send_fail_count() == 2   # 窗内未试,账不变
    assert _alerts.check_disk_free(          # 到窗重试三败 → count 3
        NOW + 1800 + 3600, **ok) is False
    assert _alerts._disk_send_fail_count() == 3
    assert _fail_sent_at(alerts_db, _alerts._DISK_FREE_FAIL_KEY) == NOW + 5400
    # 第 3 窗 = 120 分钟
    assert _alerts.check_disk_free(
        NOW + 5400 + 7199, **ok) is False
    assert _alerts._disk_send_fail_count() == 3
    # 到窗,成功 → mark + 清失败账
    assert _alerts.check_disk_free(
        NOW + 5400 + 7200,
        disk_usage_fn=lambda _: _usage(100, 5),
        push_fn=lambda t, b: True) is True
    assert _marked_rows(alerts_db) == 1
    assert _fail_rows(alerts_db) == []


def test_disk_alert_send_fail_backoff_caps_at_8h(alerts_db, disk_alert_on):
    """复审 r2:退避封顶 8h——失败账 count 很大时,延迟 = min(…, 8h)。"""
    with closing(_alerts._connect()) as conn, conn:
        conn.execute("INSERT OR REPLACE INTO digest_state VALUES (?,?)",
                     (_alerts._DISK_FREE_FAIL_KEY, NOW))
        conn.execute("INSERT OR REPLACE INTO digest_state VALUES (?,?)",
                     (_alerts._DISK_FREE_FAIL_COUNT_KEY, 10))
    assert _alerts._disk_send_retry_due(NOW + 8 * 3600 - 1) is False
    assert _alerts._disk_send_retry_due(NOW + 8 * 3600) is True


def test_disk_alert_recovery_without_history_clears_fail_ledger(
        alerts_db, disk_alert_on):
    """复审 r2 P3:告警从未送出(只有失败账、无告警行)盘即回线上 →
    恢复通知早退时顺手清失败账,下一集首败不从旧 count 续涨退避。"""
    with closing(_alerts._connect()) as conn, conn:
        conn.execute("INSERT OR REPLACE INTO digest_state VALUES (?,?)",
                     (_alerts._DISK_FREE_FAIL_KEY, NOW))
        conn.execute("INSERT OR REPLACE INTO digest_state VALUES (?,?)",
                     (_alerts._DISK_FREE_FAIL_COUNT_KEY, 2))
    # 回到线上且无告警史:不发声,失败账清掉
    assert _alerts.check_disk_free(
        NOW + 1, data_dir=DATA_DIR,
        disk_usage_fn=lambda _: _usage(100, 50)) is False
    assert _marked_rows(alerts_db) == 0
    assert _fail_rows(alerts_db) == []
    # 下一集首败:count 从 1 重新起算
    assert _alerts.check_disk_free(
        NOW + 2, data_dir=DATA_DIR,
        disk_usage_fn=lambda _: _usage(100, 5)) is False
    assert _alerts._disk_send_fail_count() == 1
