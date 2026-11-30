"""rebuild 低内存检查点:预算内等待(时间换空间)+ env=0 立即中止回归钉。

2026-10-17 用户裁定「构建时间留足,按道理怎样都可以构建成功」:默认行为
改为检查点等待内存窗口(stall-not-abort,IP_RADAR_REBUILD_STALL_S 缺省
3600s);STALL_S="0" 回到 2026-10-11「宁停勿死」立即中止。本文件缺省 env 钉 0,
既有中止用例零语义漂移,等待路径用例显式覆写。历史背景:964MB demo 机
2026-10-11 宿主 OOM 十杀(6.7GB-vm 大源 rebuild 拖死全容器)的对症修。
"""
from pathlib import Path

import pytest

from ipdb._sources._lmdb import (rebuild_lmdb, read_ptr, read_disjoint_flag,
                                 env_dir, open_env_read, RebuildAborted,
                                 count_path)


@pytest.fixture(autouse=True)
def _stall_disabled_by_default(monkeypatch):
    """缺省钉 2026-10-17 前老行为(STALL_S=0 立即中止):既有中止用例
    不因新默认等待而挂起;等待路径用例在体内显式覆写本 env。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_STALL_S", "0")


def _recs(n: int):
    return [(f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}/32",
             {"verdict": "malicious", "reliability": 0.8}) for i in range(n)]


def _set_ratio(monkeypatch, ratio: float):
    monkeypatch.setattr("ipdb._sources._lmdb._avail_ratio", lambda: ratio)


def _epochs(base: Path):
    return sorted(p.name.rsplit(".", 1)[-1]
                  for p in base.parent.glob(f"{base.name}.*")
                  if p.is_dir() and p.name.rsplit(".", 1)[-1].isdigit())


def test_low_memory_aborts_and_keeps_old_epoch(monkeypatch, tmp_path):
    """flush 边界 avail < 8% → RebuildAborted:ptr/epoch/计数原样,staging 清除。
    显式钉 STALL_S="0":env=0 必须逐位回到立即中止老行为(回归钉)。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_STALL_S", "0")
    monkeypatch.setattr("ipdb._sources._lmdb.BATCH_SIZE", 10)
    base = tmp_path / "t.lmdb"
    _set_ratio(monkeypatch, 0.9)
    rebuild_lmdb(_recs(12), base, lambda e, d: None)          # 先建成功 epoch=1
    before_ptr, before_epochs = read_ptr(base), _epochs(base)

    _set_ratio(monkeypatch, 0.05)                          # 5% < 8%
    with pytest.raises(RebuildAborted):
        rebuild_lmdb(_recs(50), base, lambda e, d: None)

    assert read_ptr(base) == before_ptr                    # ptr 不动 = 旧库原样
    assert _epochs(base) == before_epochs                  # 无新 epoch 目录
    assert not list(base.parent.glob(f"{base.name}.*.new.*"))  # staging 已清


def test_healthy_ratio_never_aborts(monkeypatch, tmp_path):
    """多 flush 边界 + 宽裕内存 → 正常完成(ptr 前进)。"""
    monkeypatch.setattr("ipdb._sources._lmdb.BATCH_SIZE", 10)
    base = tmp_path / "t.lmdb"
    _set_ratio(monkeypatch, 0.9)
    n = rebuild_lmdb(_recs(25), base, lambda e, d: None)      # ≥2 次 flush
    assert n == 25
    assert read_ptr(base) is not None


def test_boundary_ratio_exact_threshold_passes(monkeypatch, tmp_path):
    """ratio == 0.08 不中止(严格小于)。"""
    monkeypatch.setattr("ipdb._sources._lmdb.BATCH_SIZE", 10)
    base = tmp_path / "t.lmdb"
    _set_ratio(monkeypatch, 0.08)
    assert rebuild_lmdb(_recs(25), base, lambda e, d: None) == 25


def test_mid_band_ratio_0p10_no_longer_aborts(monkeypatch, tmp_path):
    """ratio 0.10(旧 0.15 与新 0.08 之间)不再中止——钉住 2026-10-14
    标定 0.15→0.08 的行为变化:demo 机常驻 avail 6-12% 属"磨 swap
    但能活"的合法路径,纪元不再冻结。"""
    monkeypatch.setattr("ipdb._sources._lmdb.BATCH_SIZE", 10)
    base = tmp_path / "t.lmdb"
    _set_ratio(monkeypatch, 0.10)
    assert rebuild_lmdb(_recs(25), base, lambda e, d: None) == 25
    assert read_ptr(base) is not None


def test_retry_after_abort_completes(monkeypatch, tmp_path):
    """中止后重试(内存恢复)→ 完成;残留 staging 由重试开头的自清兜底。"""
    monkeypatch.setattr("ipdb._sources._lmdb.BATCH_SIZE", 10)
    base = tmp_path / "t.lmdb"
    _set_ratio(monkeypatch, 0.9)
    rebuild_lmdb(_recs(12), base, lambda e, d: None)
    _set_ratio(monkeypatch, 0.05)
    with pytest.raises(RebuildAborted):
        rebuild_lmdb(_recs(50), base, lambda e, d: None)
    _set_ratio(monkeypatch, 0.9)
    assert rebuild_lmdb(_recs(50), base, lambda e, d: None) == 50
    assert read_ptr(base) is not None


def test_sync_before_abort_recovers_and_completes(monkeypatch, tmp_path):
    """T2(2026-10-14 收敛批)写回后再判死:首测低读数(构建期免刷盘的
    staging 脏页自压)→ env.sync 写回 → 复测恢复 → 不中止完成。avail 序列
    钉住判定序:低 → sync → 复测,而非直接 abort。"""
    monkeypatch.setattr("ipdb._sources._lmdb.BATCH_SIZE", 10)
    seq = [0.05, 0.5]                       # 首边界:低 → sync 后恢复

    def fake_ratio():
        return seq.pop(0) if seq else 0.5   # 后续边界恒健康

    monkeypatch.setattr("ipdb._sources._lmdb._avail_ratio", fake_ratio)
    base = tmp_path / "t.lmdb"
    assert rebuild_lmdb(_recs(25), base, lambda e, d: None) == 25   # ≥2 次 flush 边界
    assert read_ptr(base) is not None


def test_persistent_low_ratio_still_aborts_after_sync(monkeypatch, tmp_path):
    """T2 守卫语义保留:sync 后仍低于线 → 照旧 abort(旧 epoch/ptr 原样、
    staging 清除)—— 写回只是抢救,不悬空宁停勿死语义。"""
    monkeypatch.setattr("ipdb._sources._lmdb.BATCH_SIZE", 10)
    base = tmp_path / "t.lmdb"
    _set_ratio(monkeypatch, 0.9)
    rebuild_lmdb(_recs(12), base, lambda e, d: None)
    before_ptr, before_epochs = read_ptr(base), _epochs(base)
    _set_ratio(monkeypatch, 0.05)                          # 恒低:sync 也救不回
    with pytest.raises(RebuildAborted):
        rebuild_lmdb(_recs(50), base, lambda e, d: None)
    assert read_ptr(base) == before_ptr
    assert _epochs(base) == before_epochs
    assert not list(base.parent.glob(f"{base.name}.*.new.*"))  # staging 已清


def test_stall_waits_for_window_and_completes(monkeypatch, tmp_path):
    """时间换空间(2026-10-17):检查点低 avail → 等内存窗口而非弃进度。
    avail 序列钉判定序:检查点低(0.05)→ sync 复查仍低(0.05)→ 首次
    轮询恢复(≥8%)→ 跳出继续 _flush → rebuild 完成、ptr 前进;poll sleep
    被 monkeypatch 收集(不计真实等待),断言确有等待(次数 ≥1)。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_STALL_S", "300")
    monkeypatch.setattr("ipdb._sources._lmdb.BATCH_SIZE", 10)
    seq = [0.05, 0.05]                       # 检查点、sync 复查各一次低

    def fake_ratio():
        return seq.pop(0) if seq else 0.5    # 首次轮询起恢复,后续边界健康

    monkeypatch.setattr("ipdb._sources._lmdb._avail_ratio", fake_ratio)
    sleeps: list[float] = []
    monkeypatch.setattr("time.sleep", lambda s: sleeps.append(s))
    base = tmp_path / "t.lmdb"
    assert rebuild_lmdb(_recs(25), base, lambda e, d: None) == 25  # ≥2 次 flush 边界
    assert read_ptr(base) is not None
    assert len(sleeps) >= 1                   # 确实在检查点等过,而非直接中止


def test_stall_budget_exhaustion_aborts(monkeypatch, tmp_path):
    """预算耗尽:avail 恒低 + budget=1s + poll 间隔调 0(免真实等待)→
    RebuildAborted 且消息注明 stall 预算耗尽(含已等秒数);比直接 abort
    (0 次 sleep)多等了 ≥2 个 poll;旧 epoch/ptr 原样、staging 清除。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_STALL_S", "1")
    monkeypatch.setattr("ipdb._sources._lmdb._STALL_POLL_S", 0.0)
    monkeypatch.setattr("ipdb._sources._lmdb.BATCH_SIZE", 10)
    _set_ratio(monkeypatch, 0.9)
    base = tmp_path / "t.lmdb"
    rebuild_lmdb(_recs(12), base, lambda e, d: None)          # 先建成功 epoch=1
    before_ptr, before_epochs = read_ptr(base), _epochs(base)
    sleeps: list[float] = []
    monkeypatch.setattr("time.sleep", lambda s: sleeps.append(s))
    _set_ratio(monkeypatch, 0.05)                         # 恒低:等穿预算
    with pytest.raises(RebuildAborted, match="stall budget"):
        rebuild_lmdb(_recs(50), base, lambda e, d: None)
    assert len(sleeps) >= 2                               # 多等了 ≥2 个 poll
    assert read_ptr(base) == before_ptr                   # ptr 不动 = 旧库原样
    assert _epochs(base) == before_epochs                 # 无新 epoch 目录
    assert not list(base.parent.glob(f"{base.name}.*.new.*"))  # staging 已清


def test_zero_records_corrupt_count_sidecar_raises(monkeypatch, tmp_path):
    """零记录守卫加固:count sidecar 存在但不可解析 → raise(损坏=有历史,
    保守守死,grill Q1 批 P2-6);旧 epoch/ptr 原样,staging 清除。
    修复前:int() 失败静默回退 prev=0 → 空重建照常提交清空数据。"""
    _set_ratio(monkeypatch, 0.9)
    base = tmp_path / "t.lmdb"
    rebuild_lmdb(_recs(3), base, lambda e, d: None)       # count sidecar 落盘
    count_path(base).write_text("not-a-number")
    before_ptr, before_epochs = read_ptr(base), _epochs(base)
    with pytest.raises(RuntimeError, match="corrupted"):
        rebuild_lmdb([], base, lambda e, d: None)            # 零记录 rebuild
    assert read_ptr(base) == before_ptr                   # ptr 不动 = 旧库原样
    assert _epochs(base) == before_epochs
    assert not list(base.parent.glob(f"{base.name}.*.new.*"))  # staging 已清


@pytest.mark.parametrize("recs,expected", [
    pytest.param(_recs(3), True, id="disjoint"),      # 不相交单批 → True
    pytest.param([("10.0.0.0/8", {"verdict": "malicious", "reliability": 0.8}),
                  ("10.1.0.0/16", {"verdict": "malicious", "reliability": 0.8})],
                 False, id="nested"),
])
def test_commit_hands_over_one_pair_once(monkeypatch, tmp_path, recs, expected):
    """提交尾只调一次 on_commit,交出 (新 env, 盘上真值) 一对值(#646)。

    #646 前是三步(flag 先压 False → 换 reader → 放真值)且标记回调可漏
    传;现在一对值一次交出,回调次数与取值都钉死在盘上 sidecar 真值
    (structural 证据:并发窗口在 GIL 下不可观测,见 #630 M2a 实测)。"""
    _set_ratio(monkeypatch, 0.9)
    base = tmp_path / "t.lmdb"
    calls = []
    rebuild_lmdb(recs, base, lambda e, d: calls.append((e, d)))
    assert len(calls) == 1
    env, d = calls[0]
    epoch = read_ptr(base)
    assert d is read_disjoint_flag(base, epoch) is expected
    # 同路径同实例(_OPEN_ENVS 复用表);close 后复用表允许重开新 handle,
    # 不影响本文件其它用例(各用例各自 tmp_path)。
    assert env is open_env_read(env_dir(base, epoch))
    env.close()
