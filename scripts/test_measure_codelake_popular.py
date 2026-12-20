#!/usr/bin/env python3
"""test_measure_codelake_popular.py — 量数脚本单测(review-1501-t5 P2-3)。

合成样本钉三件事:
① 同一主域名下一个写法被拒、另一个照收 → 读数 2 报出该组(修 P1-1
   的「按主机当字典键恒为单元素组」缺陷后,组数 ≥ 1);
② Tranco 快照为空 → main 打 VOID 且退非零(不许输出假的「残余 0」);
③ widened 口径 = 只收「旧语义(第 1 区后缀比、第 2 区整串比)不拒」的
   行(P1-2:第 1 区子域旧版已拒,不许算进新拒)。

跑法: /home/huxiao/dev/pi-ip-lookup-tool/backend/.venv/bin/python -m pytest scripts/test_measure_codelake_popular.py -q
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "measure_codelake_popular", SCRIPTS / "measure_codelake_popular.py")
mcp = importlib.util.module_from_spec(_spec)
sys.modules["measure_codelake_popular"] = mcp
_spec.loader.exec_module(mcp)

# 小替身快照(注入缝 popular_host_reason(snapshot=…),零 patch):
# 一个 Tranco 域,让热门域线可测。
SNAPSHOT = frozenset({"example.com", "github.com"})

FEED = (
    "# codelake Research malicious-domains\n"
    "# regenerated 2026-01-01T00:00Z\n"
    # 同一主域名两个写法:api.example.com 走热门域丙(厂商子域)拒,
    # www.example.com 走甲(www. + 主域名)拒,tenant.example.com 是
    # 乙租户?example.com 不在租户平台表、非 PSL PRIVATE → 也是丙。
    # 换 github.com:github.com 整串走 shared-service(第 2 区整串,
    # 旧版也拒);子域 raw.githubusercontent.com 走 shared-service 子域
    # (旧版不拒 → widened);oast.fun 子域走第 1 区后缀(旧版也拒,
    # 不许算进 widened —— P1-2 的主断言)。
    "api.example.com\tpkg\t1.0\t2026-01-01\n"
    "www.example.com\tpkg\t1.0\t2026-01-01\n"
    "github.com\tpkg\t1.0\t2026-01-01\n"
    "pool.checkip.amazonaws.com\tpkg\t1.0\t2026-01-01\n"
    "foo.oast.fun\tpkg\t1.0\t2026-01-01\n"
    "openchain.xyz\tpkg\t1.0\t2026-01-01\n"
    "api.openchain.xyz\tpkg\t1.0\t2026-01-01\n"
    "fine.example.org\tpkg\t1.0\t2026-01-01\n"
    "shop.nosuchtld\tpkg\t1.0\t2026-01-01\n"
)


def _measured():
    return mcp.measure(FEED, SNAPSHOT)


def test_mixed_group_same_registrable_reported():
    # 读数 2(openchain.xyz 组):同一主域名下 api.openchain.xyz 被第 2 区
    # 整串拒、openchain.xyz 照收 → 组数 ≥ 1,被拒原因串逐条可对账
    # (review-1501 P1-A 的真实形态)。
    r = _measured()
    assert "openchain.xyz" in r["judgement_gap_groups"]
    g = r["judgement_gap_groups"]["openchain.xyz"]
    assert g["accepted"] == ["openchain.xyz"]
    assert g["rejected"] == {"api.openchain.xyz":
                             "shared-service:api.openchain.xyz"}


def test_widened_counts_only_old_semantics_misses():
    # 读数 3:第 1 区子域(foo.oast.fun)旧版已拒 → 不进 widened;
    # 第 2 区子域(pool.checkip.amazonaws.com,子域本身不是表项)旧版
    # 整串比不拒 → 进 widened;整串表项(github.com)不进 widened。
    r = _measured()
    widened_hosts = [h for h, _ in r["widened_rows"]]
    assert "pool.checkip.amazonaws.com" in widened_hosts
    assert "foo.oast.fun" not in widened_hosts
    assert "github.com" not in widened_hosts
    assert r["widened_buckets"].get("zone1-suffix", 0) == 0


def test_bucket_accounting_sums_to_rejected():
    # 逐桶分账总数 = rejected 总数(review-1501-t5 P1-2 的「逐项对上」)。
    r = _measured()
    assert sum(r["buckets"].values()) == r["rejected"]
    assert r["rows"] == r["accepted"] + r["rejected"]


def test_residual_uses_injected_snapshot():
    # 接受行按主域名对注入快照的残余:openchain.xyz 不在快照 → 0。
    r = _measured()
    assert r["residual_popular_hits"] == []


def test_reserved_domain_line_matches_production_path(tmp_path, capsys, monkeypatch):
    # reserved-domain 线复刻(review-1501-t5-r2 P2-4 / r3 P2-1):含 .test 行
    # 与 example.org 族行、主域名都不在 Tranco 的样本。.test 行少了这一步
    # 会被无 TLD 线兜住(对拍仍相等),只有 example.org 族是「其余线都放
    # 行、仅保留域能拒」——所以断言落在它上面,删掉那一步 accepted 变 1、
    # 对拍退 3。生产路径在归一前先过 reserved_domain_reason,脚本同序。
    feed_text = ("# codelake Research malicious-domains\n"
                 "# regenerated 2026-01-01T00:00Z\n"
                 "foo.test\tpkg\t1.0\t2026-01-01\n"
                 "foo.example.org\tpkg\t1.0\t2026-01-01\n")
    monkeypatch.setattr(mcp, "tranco_snapshot",
                        lambda: (frozenset({"example.com"}), "test"))
    r = mcp.measure(feed_text, frozenset({"example.com"}))
    assert r["accepted"] == 0
    assert r["reasons"].get("reserved-domain:.test", 0) == 1
    assert r["reasons"].get("reserved-domain:example.org", 0) == 1
    feed = tmp_path / "codelake.txt"
    feed.write_text(feed_text, encoding="utf-8")
    rc = mcp.main(["--feed", str(feed)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "CROSSCHECK MISMATCH" not in out


def test_main_void_on_empty_snapshot(tmp_path, capsys, monkeypatch):
    # 清单缺失 → VOID + 退非零,不输出读数(P2-3)。
    monkeypatch.setattr(mcp, "tranco_snapshot",
                        lambda: (frozenset(), ""))
    feed = tmp_path / "codelake.txt"
    feed.write_text(FEED, encoding="utf-8")
    rc = mcp.main(["--feed", str(feed), "--no-crosscheck"])
    out = capsys.readouterr().out
    assert rc != 0
    assert "VOID" in out
    assert "readings-1" not in out


def test_main_crosscheck_matches_accepted(tmp_path, capsys, monkeypatch):
    # 生产路径对拍:harvest_keys() 键数 = 脚本 accepted(P2-1)。
    # 接受面只用一条合成主机(不在真 Tranco、不在任何表)对齐两侧口径。
    feed_text = ("# codelake Research malicious-domains\n"
                 "# regenerated 2026-01-01T00:00Z\n"
                 "measure-crosscheck-selftest-2026.net\tpkg\t1.0\t2026-01-01\n")
    monkeypatch.setattr(mcp, "tranco_snapshot",
                        lambda: (frozenset({"example.com"}), "test"))
    feed = tmp_path / "codelake.txt"
    feed.write_text(feed_text, encoding="utf-8")
    rc = mcp.main(["--feed", str(feed)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "harvest_keys()=" in out
    assert "CROSSCHECK MISMATCH" not in out
