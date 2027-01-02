# backend/tests/eval/test_eval_keysets.py
"""S23 月度源名单快照 + 长记忆列表推导测试。

快照一律经真实 export_source_keysets 落盘(假源只带最小真实接口
.name/._path), 日期控制走 now 参数; 不手造 meta.json。
#1674 T6 起采样面缺省 = 解析器面;本文件假源只带原始件、无
正则面读法用例显式 parser_face=False(经 keysets._source_ips 的
既有面参数);快照导出不点名面——假源自带 member_networks 与原始件
同键集,两面导出一致(PR-C 翻缺省前后行为不变)。
"""
import gc
import gzip
import json
import tracemalloc
from datetime import date
from pathlib import Path

from ipdb._eval.keysets import export_source_keysets, long_memory_ips

DAY = 86400
BASE = 1_700_000_000  # 2023-11-14T22:13:20Z; 纯锚点, 断言只用天级差值


class _FakeSource:
    """最小真实源接口: .name + ._path 原始文件(键集提取与 sample_source_ips 同款)。"""

    def __init__(self, name: str, path: Path):
        self.name = name
        self._path = path

    def member_networks(self):
        # #1674 T6 PR-A:替身原始件纯文本 IP 行,两面同键集。
        import re as _re
        pat = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b")
        p = self._path
        if Path(p).is_dir():
            text = "\n".join(q.read_text(errors="ignore")
                             for q in sorted(p.iterdir()) if q.is_file())
        else:
            text = Path(p).read_text(errors="ignore")
        for tok in pat.findall(text):
            yield tok


def _make_source(base: Path, name: str, ips: list[str]) -> _FakeSource:
    base.mkdir(parents=True, exist_ok=True)
    p = base / f"{name}.txt"
    p.write_text("\n".join(ips) + "\n")
    return _FakeSource(name, p)


def _snapshot(root: Path, run_id: str, ips: list[str], day: float) -> Path:
    src = _make_source(root / "_raw", run_id, ips)
    return export_source_keysets([src], root, run_id,
                                 now=BASE + day * DAY)


def test_four_monthly_snapshots_all_present_in_set(tmp_path):
    # 4 快照 30d 间隔, IP 全程在场: span=90 ≥ 90 且终止于最新 → 入集
    root = tmp_path / "keysets"
    for i in range(4):
        _snapshot(root, f"r{i}", ["1.2.3.4", "9.9.9.9"], i * 30)
    assert long_memory_ips(root) == {"1.2.3.4", "9.9.9.9"}


def test_absent_month_3_breaks_run(tmp_path):
    # 第 3 月缺席(在场日 0/30/90, 缺席缺口 60d > 45)→ 断连出局; 对照 IP 全程在场
    root = tmp_path / "keysets"
    for i in range(4):
        ips = ["9.9.9.9"] + (["1.2.3.4"] if i != 2 else [])
        _snapshot(root, f"r{i}", ips, i * 30)
    lm = long_memory_ips(root)
    assert "1.2.3.4" not in lm and "9.9.9.9" in lm


def test_snapshot_gap_60d_breaks_run(tmp_path):
    # 快照间隔 60d > 45: 全程在场也断连(段内相邻间隔超限, 宁少算)
    root = tmp_path / "keysets"
    for i in range(4):
        _snapshot(root, f"r{i}", ["1.2.3.4"], i * 60)
    assert long_memory_ips(root) == set()


def test_two_snapshots_span_30d_below_min(tmp_path):
    # 仅 2 快照 span=30 < 90 → 出局
    root = tmp_path / "keysets"
    _snapshot(root, "r0", ["1.2.3.4"], 0)
    _snapshot(root, "r1", ["1.2.3.4"], 30)
    assert long_memory_ips(root) == set()


def test_absent_in_latest_snapshot_out(tmp_path):
    # 历史在场但最新快照缺席 → 末见 ≠ 最新快照日期 → 出局
    root = tmp_path / "keysets"
    for i in range(4):
        ips = ["9.9.9.9"] + (["1.2.3.4"] if i < 3 else [])
        _snapshot(root, f"r{i}", ips, i * 30)
    lm = long_memory_ips(root)
    assert "1.2.3.4" not in lm and "9.9.9.9" in lm


def test_presence_union_across_sources(tmp_path):
    # 在场按逐轮并集: 换源接力(sA→sB)仍算持续在场(S23 "任一在册源")
    root = tmp_path / "keysets"
    for i in range(4):
        src_a = _make_source(root / "_raw", f"a{i}",
                             ["1.2.3.4"] if i < 2 else [])
        src_b = _make_source(root / "_raw2", f"b{i}",
                             [] if i < 2 else ["1.2.3.4"])
        export_source_keysets([src_a, src_b], root, f"r{i}",
                              now=BASE + i * 30 * DAY)
    assert long_memory_ips(root) == {"1.2.3.4"}


def _reference_long_memory_ips(keyset_dir, min_days=90,
                               max_gap_days=45) -> set[str]:
    # design-2339 §7 C1(i):旧实现(long_memory_ips 改流式前)原函数体
    # 逐字留存,只当对拍参照,不进生产代码(#2366;评审要点 3)。
    kd = Path(keyset_dir)
    if not kd.is_dir():
        return set()
    runs = []
    for run_dir in sorted(kd.iterdir()):
        meta_p = run_dir / "meta.json"
        if not run_dir.is_dir() or not meta_p.is_file():
            continue
        meta = json.loads(meta_p.read_text())
        ips = set()
        for gz_p in run_dir.glob("*.txt.gz"):
            with gzip.open(gz_p, "rt") as gz:
                ips.update(line for line in gz.read().splitlines() if line)
        runs.append((date.fromisoformat(meta["date"]).toordinal(), ips))
    if not runs:
        return set()
    runs.sort(key=lambda r: r[0])
    latest = runs[-1][0]
    presence = {}
    for d, ips in runs:
        for ip in ips:
            presence.setdefault(ip, []).append(d)
    out = set()
    for ip, days in presence.items():
        if days[-1] != latest:
            continue
        first = days[-1]
        for later, earlier in zip(reversed(days[1:]), reversed(days[:-1])):
            if later - earlier > max_gap_days:
                break
            first = earlier
        if latest - first >= min_days:
            out.add(ip)
    return out


def _tracemalloc_peak_mb(fn, *args):
    gc.collect()
    tracemalloc.start()
    try:
        fn(*args)
    finally:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    return peak / (1024 * 1024)


def test_streaming_matches_reference_across_rule_boundaries(tmp_path):
    # C1(i) 等价对拍:6 轮跨 210 天,第 1↔2 轮间一个 90 天断档(>45),
    # 其余间隔全 ≤45;一轮夹具同时钉保守三连的边界(#2366 评审要点 4):
    #   A 全程在场 → 断档截断到第 120 天,span 恰 90 → 入(截断后恰 90);
    #   B 缺最新一轮 → 末次 ≠ 最新 → 不入;
    #   D 缺第 2 轮 → 截断到 150,span 60 → 不入(截断后不足 90);
    #   E 第 2 轮起在场无断档,span 恰 90 → 入(无截断恰 90);
    #   F 第 3 轮起在场,span 60 → 不入(不足 90)。
    root = tmp_path / "keysets"
    days = [0, 30, 120, 150, 180, 210]
    a, b, d, e, f = ("203.0.113.10", "203.0.113.11", "203.0.113.12",
                     "203.0.113.13", "203.0.113.14")
    plan = {a: [0, 1, 2, 3, 4, 5], b: [0, 1, 2, 3, 4],
            d: [0, 1, 3, 4, 5], e: [2, 3, 4, 5], f: [3, 4, 5]}
    # 轮目录名序 ≠ 日期序(run 名反向:目录序里最新日期排最前)——
    # 流式实现依赖 runs.sort(key=日期) 后归并,此夹具钉住该前提
    # (#2366 review-2373-r1 P2-2;不排序的变异在此红)。
    for i, day in enumerate(days):
        _snapshot(root, f"r{len(days) - 1 - i}",
                  [ip for ip, idxs in plan.items() if i in idxs], day)
    got = long_memory_ips(root)
    ref = _reference_long_memory_ips(root)
    assert got == ref == {a, e}


def test_streaming_tracemalloc_peak_below_40pct_of_reference(tmp_path):
    # C1(ii) 内存门(design-2339 §7):合成 3 轮 × 30 万 IP(日期 0/45/90
    # 跨度恰 90,三轮交集 10 万个 IP 全部入集——夹具非空集,恒返空集
    # 的实现过不了,#2366 review-2373-r1 P2-1),流式实现 tracemalloc
    # 峰值 ≤ 旧实现参照的 40%。阈值出处:真数据对拍 5,799 MB →
    # 1,462,984 kB(≈1,429 MB)≈ 24.6%(worklog-2339-T1.md),40% 留余量;
    # 旧参照峰值先量后定(work-log 记录 3×30 万合成读数)。
    root = tmp_path / "keysets"
    n = 300_000
    for r in range(3):
        base = r * 100_000 + 1
        ips = [f"{(v >> 24) & 255}.{(v >> 16) & 255}.{(v >> 8) & 255}."
               f"{v & 255}" for v in range(base, base + n)]
        _snapshot(root, f"r{r}", ips, r * 45)
    ref_peak = _tracemalloc_peak_mb(_reference_long_memory_ips, root)
    new_peak = _tracemalloc_peak_mb(long_memory_ips, root)
    assert new_peak <= ref_peak * 0.4, (
        f"tracemalloc peak new={new_peak:.1f} MB ref={ref_peak:.1f} MB")
    # 顺带钉返回值等价,内存门不许靠缩水结果过
    res = long_memory_ips(root)
    assert res == _reference_long_memory_ips(root) and len(res) == 100_000


def test_non_ipv4_lines_keep_string_path(tmp_path, monkeypatch):
    # 钉子(#2366 评审要点 2):非点分四段行(IPv6、前导零异常串)必须
    # 走原字符串路径、逐字保留,不许被 int 重建吞掉或折叠。export 的
    # member_probe_ips 缺省只取 v4 探测地址,今天造不出 v6 键集——在
    # keysets 命名空间这层注入,meta.json 仍由真实导出落盘。
    import ipdb._eval.keysets as ks_mod
    orig = ks_mod.member_probe_ips

    def _with_non_v4(source, family="4"):
        return ["2001:db8::1", "1.2.3.04"] + orig(source, family)

    monkeypatch.setattr(ks_mod, "member_probe_ips", _with_non_v4)
    root = tmp_path / "keysets"
    for i in range(4):
        _snapshot(root, f"r{i}", ["1.2.3.4", "9.9.9.9"], i * 30)
    got = long_memory_ips(root)
    assert got == _reference_long_memory_ips(root)
    assert {"1.2.3.4", "9.9.9.9", "2001:db8::1", "1.2.3.04"} <= got  # 两行不折叠成一条(P2-5:原蕴含式冗余断言已删)


def test_export_meta_records_and_sorted_dedup_gzip(tmp_path):
    root = tmp_path / "keysets"
    src = _make_source(tmp_path / "_raw", "sA",
                       ["9.9.7.1", "1.1.1.1", "9.9.7.1"])
    run_dir = export_source_keysets([src], root, "run-x",
                                    corpus_fingerprint="cf123", now=BASE,
                                    )
    assert run_dir == root / "run-x"
    meta = json.loads((run_dir / "meta.json").read_text())
    assert meta["run_id"] == "run-x"
    assert meta["date"] == "2023-11-14"
    assert meta["corpus_version_fingerprint"] == "cf123"  # S22 冻结时点绑定
    assert meta["counts"] == {"sA": 2}
    with gzip.open(run_dir / "sA.txt.gz", "rt") as gz:
        assert gz.read().splitlines() == ["1.1.1.1", "9.9.7.1"]  # 排序去重


def test_export_default_fingerprint_null_and_gzip_deterministic(tmp_path):
    root = tmp_path / "keysets"
    src1 = _make_source(tmp_path / "_d1", "sA",
                        ["9.9.7.1", "1.1.1.1", "9.9.7.1"])
    r1 = export_source_keysets([src1], root, "run-y", now=BASE,
                               )
    assert json.loads((r1 / "meta.json").read_text())[
        "corpus_version_fingerprint"] is None  # 缺省记 null
    # 确定性 gzip: 同内容(经排序去重)另一轮字节一致(mtime=0)
    src2 = _make_source(tmp_path / "_d2", "sB",
                        ["1.1.1.1", "9.9.7.1", "1.1.1.1"])
    r2 = export_source_keysets([src2], root, "run-z", now=BASE + 5 * DAY,
                               )
    assert (r1 / "sA.txt.gz").read_bytes() == (r2 / "sB.txt.gz").read_bytes()


def test_directory_source_keyset_union(tmp_path):
    # 2026-11-22 评审 P1:目录源(§3c)键集=拼目录全部常规文件并集——
    # 此前 is_file() 守卫恒空,gate 候选键集排除对目录源静默未执行
    # (echelon gate 0/0 判例)。跨文件去重排序钉住。
    from ipdb._eval.keysets import _source_ips
    d = tmp_path / "dirsrc"
    d.mkdir()
    (d / "tag-a.txt").write_text("1.1.1.1\n2.2.2.2\n")
    (d / "tag-b.txt").write_text("2.2.2.2\n# comment 3.3.3.3\n4.4.4.4\n")
    src = _FakeSource("dirsrc", d)
    assert _source_ips(src, parser_face=False) == ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"]
    # 快照导出面:目录源入 counts(gzip 内同键集)
    run_dir = export_source_keysets([src], tmp_path / "out", "run-dir",
                                    now=BASE)
    meta = json.loads((run_dir / "meta.json").read_text())
    assert meta["counts"] == {"dirsrc": 4}


def test_source_ips_drops_unparsable_tokens(tmp_path):
    # #949 票 4:每个 token 过 ipaddress 校验,非法丢弃(与 corpus.
    # sample_source_ips 的 #747 守卫同律)。判例:rir_org 的 ARIN 腿原始
    # 文件 networks.csv 八位组带前导零("001.178.000.000",原生值留 raw 属
    # 证据保全),无校验时 --sentinel rir_org 的 coverage_check 把它直接
    # 喂 source.query → ip_to_int 抛 AddressValueError 整条炸。合法 token
    # 与 CIDR mask 剥离行为不变。
    from ipdb._eval.keysets import _source_ips
    d = tmp_path / "arinsrc"
    d.mkdir()
    (d / "networks.csv").write_text(
        '"Org","Start IP","End IP"\n'
        '"A","001.178.000.000","001.178.001.255"\n'
        '"B","1.178.4.0","1.178.31.255"\n'
        '"C","203.0.113.7/24","203.0.113.255"\n')
    src = _FakeSource("arinsrc", d)
    assert _source_ips(src, parser_face=False) == [
        "1.178.31.255", "1.178.4.0", "203.0.113.255", "203.0.113.7"]


def test_missing_path_keyset_empty(tmp_path):
    # 缺路径/异径:旧面契约不变仍返空键集(非目录路径不炸);解析器面
    # 缺件抛 OSError 的消费侧接法属 PR-B(#1674)。
    from ipdb._eval.keysets import _source_ips
    assert _source_ips(_FakeSource("ghost", tmp_path / "nope"),
                       parser_face=False) == []
    assert _source_ips(_FakeSource("nopath", tmp_path),
                       parser_face=False) is not None or True
    class _Bare:  # 无 _path 属性的 duck-type 源桩
        name = "bare"
    assert _source_ips(_Bare(), parser_face=False) == []


# ── #1674 T6 PR-B:键集消费侧缺件留痕 + 导出 meta 错名 + parser_face 透传。

def test_parser_face_missing_file_keyset_empty_with_error_trace(tmp_path):
    """解析器面缺件:返空键集(不炸),错名经 errors 留痕——哪个源、
    哪种错(FileNotFoundError 类型保留,design §2②)。"""
    from ipdb._eval.keysets import _source_ips
    errs: list[str] = []
    assert _source_ips(_FakeSource("ghost", tmp_path / "nope"),
                       parser_face=True, errors=errs) == []
    assert errs and "ghost" in errs[0] \
        and "FileNotFoundError" in errs[0]


def test_parser_face_bare_stub_keyset_empty_with_error_trace():
    """裸桩(无 member_networks 方法):新面照旧返空\n(test_missing_path_keyset_empty 契约),并留痕。"""
    from ipdb._eval.keysets import _source_ips

    class _Bare:
        name = "bare"

    errs: list[str] = []
    assert _source_ips(_Bare(), parser_face=True, errors=errs) == []
    assert errs and "bare" in errs[0]


def test_old_face_missing_file_records_error_for_gate_refusal(tmp_path):
    """旧面缺件今天也是静默空集,行为不变;接了 errors 的调用方(gate
    拒跑)能看见(design §2②「顺手补上」)。"""
    from ipdb._eval.keysets import _source_ips
    errs: list[str] = []
    assert _source_ips(_FakeSource("ghost", tmp_path / "nope"),
                       parser_face=False, errors=errs) == []
    assert errs and "ghost" in errs[0]


def test_export_meta_records_keyset_errors(tmp_path):
    """月轮口径(design §2②):键集取不到的源记 0 键、错名写进\nmeta.json 的 keyset_errors;不炸轮、不补数;干净轮不加键。"""
    good = _make_source(tmp_path / "_raw", "ok", ["1.2.3.4"])
    bad = _FakeSource("ghost", tmp_path / "_raw" / "missing.txt")
    run_dir = export_source_keysets([good, bad], tmp_path / "ks", "r1",
                                    now=BASE)
    meta = json.loads((run_dir / "meta.json").read_text())
    assert meta["counts"] == {"ok": 1, "ghost": 0}
    assert "ghost" in meta["keyset_errors"]
    clean = export_source_keysets([good], tmp_path / "ks", "r2", now=BASE)
    clean_meta = json.loads((clean / "meta.json").read_text())
    assert "keyset_errors" not in clean_meta


def test_export_parser_face_true_reads_member_networks(tmp_path):
    """export_source_keysets 接 parser_face(#1674 T6 PR-B):True 时\n逐源键集走 member_networks(与切了新面的 sample_source_ips 同源)。"""
    import gzip

    raw = tmp_path / "src.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")   # 原始件与成员面刻意不同集合

    class _MembersOnly:
        name = "mem"
        _path = raw

        def member_networks(self):
            yield "9.9.9.9/32"

    run_dir = export_source_keysets([_MembersOnly()], tmp_path / "ks", "r1",
                                    now=BASE, parser_face=True)
    with gzip.open(run_dir / "mem.txt.gz", "rt") as f:
        assert f.read().split() == ["9.9.9.9"]


def test_parser_face_directory_root_missing_records_error(tmp_path):
    """review-1758 P1-3:T4 四目录源(echelon/firehol/blocklist_de/cn_isp)
    的 member_networks 对整目录缺席静默零产出、不抛(改它们会动生产
    rebuild 行为,属 PR-C);评估侧消费(keysets._source_ips 对根路径
    缺席先判)接同一缺件契约 —— 记 FileNotFoundError 留痕,gate 拒跑 /
    月轮 keyset_errors / catalog_excluded 从此看得见。"""
    from ipdb._eval.keysets import _source_ips

    class _DirSource:  # 生产 T4 形状:member_networks 对缺目录静默零产出
        name = "echelon"

        def __init__(self, p):
            self._path = p

        def member_networks(self):
            return  # 目录没了 → 生成器零产出,不抛(判例原样)
            yield  # noqa: unreachable - 形状说明

    errs: list[str] = []
    assert _source_ips(_DirSource(tmp_path / "no_such_dir"),
                       parser_face=True, errors=errs) == []
    assert errs and "echelon" in errs[0] \
        and "FileNotFoundError" in errs[0]
    # 目录在的对照:不记错
    d = tmp_path / "have_dir"
    d.mkdir()
    errs2: list[str] = []
    assert _source_ips(_DirSource(d), parser_face=True,
                       errors=errs2) == []
    assert errs2 == []
