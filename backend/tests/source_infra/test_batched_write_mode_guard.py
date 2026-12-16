"""批量写法翻缺省的守卫(#704 PR3b'):batched 只许给内联源或白名单
字典化源,名单与属性双向一致。

背景(实测出处:docs/reports/2026-11-29-lookup-parallel/658/
fact-pack-pr3bprime.md §0/§2.2、704-pr3bprime/server-stopforumspam-
summary.txt):BatchedWriteMode 收尾只 rename 不压实,pidx 反查树 drop
后的空页全留在文件里,字典化源产物膨胀 2.3–4.1×(stopforumspam 服务器
实测 94→395MB);内联源无此问题。唯一例外是载荷字典极小的 ip2proxy
(212 条,名单见 _sources/_base.py 的 _BATCHED_DICTIONARY_ALLOWLIST,
含三条不翻理由与复评条件)。

两条守卫各防一个方向的腐化:
- 规则①:字典化源打开 batched 而不在名单里 → 红
  (变异:给 stopforumspam 加 rebuild_write_mode = "batched" → 红);
- 规则②:名单里的名字不是「batched + 字典化」的活源 → 红
  (变异:删掉 ip2proxy 的 rebuild_write_mode 属性 → 红,规则①仍绿)。
只读属性断言,无任何 patch(补丁基线总数不升)。
"""
import lmdb
import pytest

from pathlib import Path

from ipdb._registry import sources
from ipdb._sources._base import _BATCHED_DICTIONARY_ALLOWLIST

# 主库键数低于此值的纪元视为「测试样本纪元」(#999):全量里某测试经注册表
# 把 2-4 键小样本纪元写进真 backend/data,小样本 payloads/键数比值天然
# ≈100%,撞穿规则③ 1% 复评线。与
# tests/sources/test_dedup_ratio_inline_gate.py 的 MIN_MAIN_KEYS 同口径。
MIN_MAIN_KEYS = 1000


def test_batched_sources_are_inline_or_allowlisted() -> None:
    """规则①:凡 rebuild_write_mode == "batched" 的源,必须内联布局
    或在 _BATCHED_DICTIONARY_ALLOWLIST 里。"""
    for src in sources():
        if getattr(src, "rebuild_write_mode", "legacy") != "batched":
            continue
        inline = not getattr(src, "intern_payloads", True)
        assert inline or src.name in _BATCHED_DICTIONARY_ALLOWLIST, (
            f"{src.name}: 字典化源翻 batched 须经"
            f" _BATCHED_DICTIONARY_ALLOWLIST(产物膨胀红线,"
            f" 见守卫 docstring 实测出处)"
        )


def test_batched_dictionary_allowlist_entries_are_batched_and_dictionary() -> None:
    """规则②:名单每个名字都是现役注册源、确开 batched、且确是字典化
    ——防名单烂掉:源删了属性/关了开关后名单残留,或名单写错非字典化
    源的名字。"""
    by_name = {src.name: src for src in sources()}
    for name in _BATCHED_DICTIONARY_ALLOWLIST:
        src = by_name.get(name)
        assert src is not None, (
            f"名单里的 {name} 不是现役注册源"
            f"(源已下线或改名 → 同步删/改名单条目)"
        )
        assert getattr(src, "rebuild_write_mode", "legacy") == "batched", (
            f"{name} 在名单里但没开 rebuild_write_mode = \"batched\""
            f"(名单与属性必须双向一致)"
        )
        assert getattr(src, "intern_payloads", True), (
            f"{name} 在字典化白名单里但实际是内联源"
            f"(内联源不需要名单,应直接删名单条目)"
        )


def _real_data_dir() -> Path | None:
    """真实本地样本目录(主检出 backend/data,含已建纪元)。工作树没有
    data(untracked 只在主检出),从测试文件向上找第一份含 .ptr 的
    backend/data;CI 无真数据时返回 None → 跳过。与
    tests/sources/test_dedup_ratio_inline_gate.py 的同名助手同口径。"""
    for anc in Path(__file__).resolve().parents:
        cand = anc / "backend" / "data"
        if cand.is_dir() and any(cand.glob("*.lmdb.ptr")):
            return cand
    return None


def test_tiny_test_sample_epochs_are_skipped(tmp_path) -> None:
    """#999 回归钉:测试大小的小样本纪元(2 键,2 条载荷)不得触发规则③
    复评线——小样本 payloads/键数天然 100%,旧写法直接 AssertionError
    (全量偶红根因,见 MIN_MAIN_KEYS 注释)。"""
    by_name = {src.name: src for src in sources()}
    base_name = by_name["ip2proxy"]._lmdb_base.name
    epoch = tmp_path / f"{base_name}.1"
    epoch.mkdir()
    env = lmdb.open(str(epoch), map_size=1 << 20, subdir=True, max_dbs=8)
    pay = env.open_db(b"payloads")
    import struct
    with env.begin(write=True) as txn:
        for i in range(2):
            txn.put(struct.pack(">I", 0x0A000001 + i),
                    b'[0,{"_net":"10.0.0.1"}]')
            txn.put(struct.pack(">Q", i), b'{"_net":"10.0.0.1"}', db=pay)
    env.close()
    (tmp_path / f"{base_name}.ptr").write_text("1\n")

    violations, measured = _allowlist_ratio_violations(tmp_path)
    assert violations == [], ("小样本纪元(键数 < "
                              f"{MIN_MAIN_KEYS})被当成真纪元量占比:{violations}")
    assert measured == 0


def test_corrupt_epoch_lmdb_error_propagates(tmp_path, monkeypatch):
    """#999 评审 P1 回归钉:lmdb.Error 兜底只许接「同进程重开」这一种
    ("already open in this process")。目录在但 data.mdb 不是 LMDB 文件
    (MDB_INVALID)等真坏盘形态必须原样抛出让门红,不得按「无可算纪元」
    静默跳过。monkeypatch 兜底同款异常类型、不同文本,兜底必须放行。"""

    def _boom(*a, **k):
        raise lmdb.Error("data.mdb is not an LMDB file")

    base_name = {s.name: s for s in sources()}["ip2proxy"]._lmdb_base.name
    (tmp_path / f"{base_name}.1").mkdir()          # 目录在,open 才会被走到
    (tmp_path / f"{base_name}.ptr").write_text("1\n")
    monkeypatch.setattr(lmdb, "open", _boom)
    with pytest.raises(lmdb.Error):
        _allowlist_ratio_violations(tmp_path)


def test_tiny_inline_epoch_without_payloads_db_is_skipped(tmp_path):
    """#999 评审 P2 回归钉:键数下限判断必须排在 open_db(「无 payloads
    库」检查)之前——小样本纪元若以无 payloads 库(内联形态)落进真
    目录,不得记「名单与数据漂移」违规。"""

    import struct

    base_name = {s.name: s for s in sources()}["ip2proxy"]._lmdb_base.name
    epoch = tmp_path / f"{base_name}.1"
    epoch.mkdir()
    env = lmdb.open(str(epoch), map_size=1 << 20, subdir=True, max_dbs=8)
    with env.begin(write=True) as txn:
        for i in range(2):
            txn.put(struct.pack(">I", 0x0A000001 + i), b'[0,{"k":1}]')
    env.close()
    (tmp_path / f"{base_name}.ptr").write_text("1\n")

    violations, measured = _allowlist_ratio_violations(tmp_path)
    assert violations == [], ("小样本纪元(键数 < "
                              f"{MIN_MAIN_KEYS})在下限判断之前就被记了"
                              f"「无 payloads 库」违规:{violations}")
    assert measured == 0


def test_zero_measured_epochs_is_reported_not_silent(tmp_path):
    """#999 评审 P2 回归钉:一条纪元都没量到时,助手必须如实返回
    measured = 0(主用例据此 pytest.skip 并写明原因),不再静默绿。
    指针在、纪元目录不在 = 本地无现役纪元的形态。"""
    base_name = {s.name: s for s in sources()}["ip2proxy"]._lmdb_base.name
    (tmp_path / f"{base_name}.ptr").write_text("9\n")

    violations, measured = _allowlist_ratio_violations(tmp_path)
    assert violations == []
    assert measured == 0


def _allowlist_ratio_violations(data_dir: Path) -> tuple[list[str], int]:
    """规则③比值计算(从 test_allowlisted_dictionary_sources_payloads_
    ratio_within_budget 拆出,#999:小样本纪元回归钉要能对 tmp 目录单独
    断言)。名单成员的现役纪元 payloads 条数/主库键数 > 1% 即记一条;
    键数 < MIN_MAIN_KEYS 的纪元视为疑似测试样本纪元,跳过不量(#999)。
    返回 (violations, 实际量到的纪元数):measured == 0 时主用例
    pytest.skip 并写明原因,不静默绿(#999 评审 P2)。"""
    violations: list[str] = []
    measured = 0
    by_name = {src.name: src for src in sources()}
    for name in sorted(_BATCHED_DICTIONARY_ALLOWLIST):
        src = by_name.get(name)
        assert src is not None       # 规则②已钉;此处只防 None 解引用
        base_name = src._lmdb_base.name
        for fam, bn in (("v4", base_name), ("v6", f"{base_name}.v6")):
            ptr = data_dir / f"{bn}.ptr"
            try:
                epoch = int(ptr.read_text().strip())
            except (OSError, ValueError):
                continue             # 该族本地无现役纪元:跳过
            d = data_dir / f"{bn}.{epoch}"
            if not d.is_dir():
                continue
            try:
                env = lmdb.open(str(d), readonly=True, lock=False,
                                subdir=True, max_dbs=8)
            except lmdb.Error as e:
                # 兜底只接「同进程重开」这一种(#999 评审 P1):全量下同进程
                # 里别的测试先打开过同一份 env 且未关,只读重开直接
                # lmdb.Error "already open in this process"(三连跑实测)——
                # 目录正被占用,该族本轮跳过不量(数据目录在变就跳过,工单
                # 原文)。其余 lmdb.Error(坏盘/权限等真故障)原样抛出让门红。
                if "already open in this process" not in str(e):
                    raise
                continue
            try:
                # 主库 entries 含 payloads 描述符键,减 1 即纯数据键数
                # (与 tests/sources/test_dedup_ratio_inline_gate.py 同口径)。
                keys = env.stat()["entries"] - 1
                if keys < MIN_MAIN_KEYS:
                    continue         # 空族(如 ip2proxy v6)或疑似测试样本
                                     # 纪元(#999):键数太小不算比值;排在
                                     # open_db 之前,小样本不得触发「无
                                     # payloads 库」违规(#999 评审 P2)
                measured += 1
                try:
                    pay = env.open_db(b"payloads", create=False)
                except lmdb.NotFoundError:
                    violations.append(
                        f"{name} {fam} 纪元 {epoch} 无 payloads 库"
                        f"(内联形态,名单与数据漂移)"
                    )
                    continue
                with env.begin() as txn:
                    payloads_n = txn.stat(db=pay)["entries"]
            finally:
                env.close()
            ratio = payloads_n / keys
            if ratio > 0.01:
                violations.append(
                    f"{name} {fam} payloads={payloads_n}/keys={keys}="
                    f"{ratio:.2%} (limit 1%) —— 膨胀复评线触发,"
                    f"重新量产物尺寸再决定去留(见 _sources/_base.py 名单注释)"
                )
    return violations, measured


def test_allowlisted_dictionary_sources_payloads_ratio_within_budget() -> None:
    """规则③(#704 修批 S2,复评条件机检;2026-12-01 主会话裁定改比值
    口径):名单成员的现役纪元 payloads 条数/主库键数 ≤ 1%——膨胀由
    payloads 占比决定而非绝对数(seal-compact §2:netua 31% / sfs 97%
    / iptoasn 100% 都膨胀,ip2proxy 0.007% 不膨胀)。v4/v6 两族各自
    算,空族跳过;本地无现役纪元自动跳过(CI 无真数据 → skip)。
    读数定案两条矛盾:现役纪元 6,374 条 = 0.20%(2026-09-29 旧载荷
    schema 时代建的),当前代码全新重建回落 212 条 = 0.007%(2026-12-01
    修批重跑实测),两者都过线——旧的「>1,000 条」绝对数线被纪元时代
    搅动,弃用。"""
    data_dir = _real_data_dir()
    if data_dir is None:
        pytest.skip("本地没有可算的真实纪元(backend/data 无 .ptr)——"
                    "payloads 占比无从量起,跳过")
    violations, measured = _allowlist_ratio_violations(data_dir)
    if measured == 0:
        pytest.skip(f"主检出 {data_dir} 里名单成员的纪元一条都没量到"
                    "(指针/纪元目录缺失,或全部被键数下限跳过)——"
                    "payloads 占比无从量起,跳过(#999 评审:不静默绿)")
    assert not violations, "\n".join(violations)
