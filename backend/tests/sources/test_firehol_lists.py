"""firehol 多 netset 下载:部分失败容忍,全部失败必须 raise(防空库清库)。"""
from unittest.mock import patch

import pytest

from ipdb._sources.firehol import FireholBlocklistSource, _LIST_SPEC


def test_all_lists_failed_raises(tmp_path):
    src = FireholBlocklistSource(tmp_path)
    with patch("ipdb._sources.firehol.download_file",
               side_effect=RuntimeError("boom")):
        with pytest.raises(RuntimeError):
            src.download()


def test_all_lists_failed_raises_even_with_old_files(tmp_path):
    """全挂判据 = 本轮失败计数,非文件存在性(SA-F1 语义修正):旧实现
    在旧文件还在时全挂会静默不 raise,源永远停在旧证据且无信号。"""
    src = FireholBlocklistSource(tmp_path, selected_lists=["firehol_level1",
                                                           "firehol_level2"])
    src._path.mkdir(parents=True)
    (src._path / "firehol_level1.netset").write_bytes(b"1.2.3.0/24\n")
    with patch("ipdb._sources.firehol.download_file",
               side_effect=RuntimeError("boom")):
        with pytest.raises(RuntimeError):
            src.download()
    assert (src._path / "firehol_level1.netset").read_bytes() == b"1.2.3.0/24\n"


def test_partial_failure_tolerated(tmp_path):
    src = FireholBlocklistSource(tmp_path, selected_lists=["firehol_level1",
                                                           "firehol_level2"])
    real = {"firehol_level1": b"1.2.3.0/24\n"}

    def fake_dl(url, dest, token=None, headers=None, **kw):
        name = url.rsplit("/", 1)[-1].removesuffix(".netset")
        if name in real:
            from pathlib import Path
            Path(dest).write_bytes(real[name])
        else:
            raise RuntimeError("network down")

    with patch("ipdb._sources.firehol.download_file", side_effect=fake_dl):
        src.download()          # level2 失败容忍,不 raise
    assert (src._path / "firehol_level1.netset").exists()
    assert not (src._path / "firehol_level2.netset").exists()
    assert src.last_partial_failure == ["firehol_level2"]


def test_partial_failure_keeps_old_file_and_updates_rest(tmp_path):
    """SA-F1(A1/Task 3):单列表失败(mock 500)→ 旧 netset 字节级保留
    (不再 unlink)、其余列表正常更新、失败名记 last_partial_failure;
    scratch(<name>.netset.dl)无残留。全挂 raise 见 test_all_lists_failed_raises。"""
    from pathlib import Path
    src = FireholBlocklistSource(tmp_path, selected_lists=["firehol_level1",
                                                           "firehol_level2"])
    src._path.mkdir(parents=True)
    old = src._path / "firehol_level2.netset"
    old.write_bytes(b"9.9.9.0/24\n")

    def fake_dl(url, dest, token=None, headers=None, **kw):
        if "firehol_level1" in url:
            Path(dest).write_bytes(b"1.2.3.0/24\n")
        else:
            raise RuntimeError("HTTP 500")

    with patch("ipdb._sources.firehol.download_file", side_effect=fake_dl):
        src.download()
    assert (src._path / "firehol_level1.netset").read_bytes() == b"1.2.3.0/24\n"
    assert old.read_bytes() == b"9.9.9.0/24\n"        # 旧文件保留
    assert src.last_partial_failure == ["firehol_level2"]
    assert not (src._path / "firehol_level2.netset.dl").exists()


def test_empty_response_keeps_old_file_and_flags(tmp_path):
    """空响应与拉取失败同语义:旧文件保留(旧实现先覆盖再 unlink,旧证据
    已不可恢复),记入 last_partial_failure。"""
    from pathlib import Path
    src = FireholBlocklistSource(tmp_path, selected_lists=["firehol_level1",
                                                           "firehol_level2"])
    src._path.mkdir(parents=True)
    (src._path / "firehol_level1.netset").write_bytes(b"1.2.3.0/24\n")
    old = src._path / "firehol_level2.netset"
    old.write_bytes(b"9.9.9.0/24\n")

    def fake_dl(url, dest, token=None, headers=None, **kw):
        Path(dest).write_bytes(b"" if "firehol_level2" in url else b"1.2.3.0/24\n")

    with patch("ipdb._sources.firehol.download_file", side_effect=fake_dl):
        src.download()
    assert old.read_bytes() == b"9.9.9.0/24\n"        # 空响应不碰旧文件
    assert src.last_partial_failure == ["firehol_level2"]


# ── per-list classification(2026-08-30 拆子列表)──

def _write(tmp_path, name, text):
    d = tmp_path / "firehol"
    d.mkdir(exist_ok=True)
    (d / f"{name}.netset").write_text(text)


def test_default_lists_cover_four_sublists(tmp_path):
    # webserver 已退订(2026-10-19 矩阵案一),缺省订阅面 = 4 子清单
    src = FireholBlocklistSource(tmp_path)
    assert src._lists == ["firehol_level1", "firehol_level2",
                          "firehol_abusers_30d", "firehol_proxies"]


def test_webserver_unsubscribed_from_spec_and_default_lists(tmp_path):
    """退订回归(2026-10-19 矩阵案一,8.8.8.8 事故执法):firehol_webserver
    不得回流 _LIST_SPEC 或缺省订阅面——回流即权威 DNS 威胁轴显形复发。"""
    assert "firehol_webserver" not in _LIST_SPEC
    assert "firehol_webserver" not in FireholBlocklistSource(tmp_path)._lists


def test_per_list_classification_and_verdict(tmp_path):
    """子列表各投分类(对齐直接源同轴):spam/informational(sfs 轴)、
    proxy/suspicious+is_proxy(代理源轴)、blacklist/malicious(L1/L2 及
    未知列表回退)。"""
    lists = {
        "firehol_level1": "1.0.0.0/24\n",
        "firehol_abusers_30d": "2.0.0.0/24\n",
        "firehol_proxies": "3.0.0.0/24\n",
        "unknown_netset": "5.0.0.0/24\n",
    }
    for name, text in lists.items():
        _write(tmp_path, name, text)
    src = FireholBlocklistSource(tmp_path, selected_lists=list(lists))
    src.rebuild()
    l1 = src.query("1.0.0.1")[0]
    assert (l1["classification_type"], l1["verdict"]) == ("blacklist", "malicious")
    ab = src.query("2.0.0.1")[0]
    assert (ab["classification_type"], ab["verdict"]) == ("spam", "informational")
    px = src.query("3.0.0.1")[0]
    assert (px["classification_type"], px["verdict"]) == ("proxy", "suspicious")
    assert px["is_proxy"] is True
    unk = src.query("5.0.0.1")[0]
    assert (unk["classification_type"], unk["verdict"]) == ("blacklist", "malicious")


def test_same_cidr_different_classification_keeps_both(tmp_path):
    """同 CIDR 异分类(abusers∩proxies 实测 6.9k):两条独立证据共存
    (convention 3),tags 各自带归属。"""
    _write(tmp_path, "firehol_abusers_30d", "10.0.0.0/24\n")
    _write(tmp_path, "firehol_proxies", "10.0.0.0/24\n")
    src = FireholBlocklistSource(tmp_path, selected_lists=[
        "firehol_abusers_30d", "firehol_proxies"])
    n = src.rebuild()
    assert n == 1
    assert src._covered_ips == 256   # #656 建议改 5:firehol 车道 covered 断言(/24 → 256 地址)
    recs = src.query("10.0.0.5")
    assert len(recs) == 2
    by_cls = {r["classification_type"]: r for r in recs}
    assert set(by_cls) == {"spam", "proxy"}
    assert by_cls["spam"]["tags"] == ["firehol_abusers_30d"]
    assert by_cls["proxy"]["tags"] == ["firehol_proxies"]


def test_same_cidr_same_classification_merges_tags(tmp_path):
    """同 CIDR 同分类(L1∩L2,均 blacklist):合并 tags 一条证据
    ——旧推广用例(abusers∩webserver)随 webserver 退订回归 L1∩L2 本体。"""
    _write(tmp_path, "firehol_level1", "10.0.0.0/24\n")
    _write(tmp_path, "firehol_level2", "10.0.0.0/24\n")
    src = FireholBlocklistSource(tmp_path, selected_lists=[
        "firehol_level1", "firehol_level2"])
    n = src.rebuild()
    assert n == 1
    recs = src.query("10.0.0.5")
    assert len(recs) == 1
    assert recs[0]["tags"] == ["firehol_level1", "firehol_level2"]


def test_three_list_cross_hit_union_and_coexistence(tmp_path):
    """三列表同 CIDR 交叉命中(acc 位掩码重建,Task 2 组合断言):
    同模板(L1+L2,均 blacklist)tags 并集一条;异模板(proxies,
    流式列表撞 acc 走置位合并不丢证据)各成一条;extras(is_proxy)在
    吐出时重建保留。"""
    _write(tmp_path, "firehol_level1", "10.0.0.0/24\n")
    _write(tmp_path, "firehol_level2", "10.0.0.0/24\n")
    _write(tmp_path, "firehol_proxies", "10.0.0.0/24\n")
    src = FireholBlocklistSource(tmp_path, selected_lists=[
        "firehol_level1", "firehol_level2", "firehol_proxies"])
    n = src.rebuild()
    assert n == 1
    recs = src.query("10.0.0.5")
    assert len(recs) == 2
    by_cls = {r["classification_type"]: r for r in recs}
    assert set(by_cls) == {"blacklist", "proxy"}
    # 同模板 tags 并集(重建自位掩码,sorted)
    assert by_cls["blacklist"]["tags"] == ["firehol_level1",
                                           "firehol_level2"]
    # 异模板共存 + 流式撞 acc 合并 + extras 保留
    assert by_cls["proxy"]["tags"] == ["firehol_proxies"]
    assert by_cls["proxy"]["is_proxy"] is True


def test_rebuild_aborts_when_netset_swapped_mid_read(tmp_path):
    """#675 接线钉子(返工必改 3):firehol rebuild 把 raw_files=
    self._data_files 传进 rebuild_dual_family——删掉那一行此用例红
    (目录 raw 无清单钩子 = 守卫不设防,照常提交)。firehol 是流式源,
    读发生在 rebuild_lmdb 窗口内:先换一个文件令双腿判未收敛重跑,再在
    进度点(签名一取之后、读循环之中)换另一个 → RuntimeError 弃提交,
    ptr 与 .count 不动。"""
    from ipdb._sources._lmdb import count_path, read_ptr
    src = FireholBlocklistSource(tmp_path, selected_lists=["firehol_level1",
                                                           "firehol_level2"])
    src._path.mkdir(parents=True)
    (src._path / "firehol_level1.netset").write_text("1.2.3.0/24\n")
    (src._path / "firehol_level2.netset").write_text("5.6.7.0/24\n")
    src.rebuild()                                  # 种子纪元
    old_ptr = read_ptr(src._lmdb_base)
    old_count = count_path(src._lmdb_base).read_text()

    import os
    def swap(path, body):
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(body)
        os.replace(tmp, path)

    swap(src._path / "firehol_level2.netset",
         "5.6.8.0/24\n")                           # raw 比 ptr 新:双腿都要重跑
    state = {"n": 0}

    def touch(done, total):                        # 首个进度点换另一个文件
        state["n"] += 1
        if state["n"] == 1:
            swap(src._path / "firehol_level1.netset", "9.9.9.0/32\n")

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        src.rebuild(progress=touch)
    assert read_ptr(src._lmdb_base) == old_ptr
    assert count_path(src._lmdb_base).read_text() == old_count


# ── #1614:刷新周期改 24h 档(上游小时级再生,旧 12h 档一天两拉) ──────────

def test_refresh_period_declared_24h():
    """#1614:声明 refresh_period_h = 24(#1169 旋钮)——上游 blocklist-ipsets
    仓小时级再生,旧 12h 档账本 50% 拉回同一内容(explore-51,2026-12-20),
    每轮白付 ~254s 重建;改 24h 后每轮拉取基本必变。stale_days=1 不动作
    断供告警线;_period_of 走声明分支返回 86400。"""
    from ipdb._scheduler import _period_of
    assert FireholBlocklistSource.refresh_period_h == 24
    assert FireholBlocklistSource.stale_days == 1
    assert _period_of(FireholBlocklistSource.stale_days, FireholBlocklistSource.refresh_period_h) == 86400
