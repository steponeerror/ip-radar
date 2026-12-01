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
            env = lmdb.open(str(d), readonly=True, lock=False, subdir=True,
                            max_dbs=8)
            try:
                try:
                    pay = env.open_db(b"payloads", create=False)
                except lmdb.NotFoundError:
                    raise AssertionError(
                        f"{name} {fam} 纪元 {epoch} 无 payloads 库"
                        f"(内联形态,名单与数据漂移)"
                    )
                with env.begin() as txn:
                    payloads_n = txn.stat(db=pay)["entries"]
                # 主库 entries 含 payloads 描述符键,减 1 即纯数据键数
                # (与 tests/sources/test_dedup_ratio_inline_gate.py 同口径)。
                keys = env.stat()["entries"] - 1
            finally:
                env.close()
            if keys <= 0:
                continue             # 空族(如 ip2proxy v6):无键不算比值
            ratio = payloads_n / keys
            assert ratio <= 0.01, (
                f"{name} {fam} payloads={payloads_n}/keys={keys}="
                f"{ratio:.2%} (limit 1%) —— 膨胀复评线触发,"
                f"重新量产物尺寸再决定去留(见 _sources/_base.py 名单注释)"
            )
