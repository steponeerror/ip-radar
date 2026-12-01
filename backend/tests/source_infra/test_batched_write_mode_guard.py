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
        assert src is not None, f"名单里的 {name} 不是现役注册源"
        assert getattr(src, "rebuild_write_mode", "legacy") == "batched", (
            f"{name} 在名单里但没开 rebuild_write_mode = \"batched\""
            f"(名单与属性必须双向一致)"
        )
        assert getattr(src, "intern_payloads", True), (
            f"{name} 在字典化白名单里但实际是内联源"
            f"(内联源不需要名单,应直接删名单条目)"
        )
