# backend/test_eval_corpus.py
import ipaddress, json, tempfile, os, random
from pathlib import Path
from ipdb._eval.corpus import Corpus, sample_source_ips, build_benchmark, stable_seed

class _FakeSource:
    """Stand-in for a source: has _path pointing at a temp raw file.
    member_networks(#1673/#1674 契约面):build_benchmark 经缺省采样面
    (T6 起解析器面)读它 —— 纯文本原始件抽 IP/CIDR token 原样产出
    (member_probe_ips 侧取网络地址);旧正则/CSV 面行为用例一律显式
    parser_face=False 钉住,不走本方法。"""
    def __init__(self, name, path, classification_type="blacklist"):
        self.name = name
        self._path = Path(path)
        self.classification_type = classification_type

    def member_networks(self):
        import re as _re
        pat = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b")
        p = self._path
        if p.is_dir():
            text = "\n".join(q.read_text(errors="ignore")
                              for q in sorted(p.iterdir()) if q.is_file())
        else:
            text = p.read_text(errors="ignore")
        for tok in pat.findall(text):
            yield tok

def test_sample_source_ips_extracts_via_regex(tmp_path):
    raw = tmp_path / "feed.txt"
    raw.write_text("# comment\n10.0.0.1\nnot-an-ip\n192.168.1.5\n8.8.8.8\n")
    src = _FakeSource("s", raw)
    ips = sample_source_ips(src, n=10, rng=random.Random(0), parser_face=False)
    assert set(ips) <= {"10.0.0.1", "192.168.1.5", "8.8.8.8"}
    assert "not-an-ip" not in ips

def test_corpus_save_load_roundtrip(tmp_path):
    c = Corpus(benchmark={"c2-server": ["1.1.1.1"]}, benign=["8.8.8.8"],
               reserved=["10.0.0.0"], candidate_ips=["2.2.2.2"])
    p = tmp_path / "corpus.json"
    c.save(p)
    loaded = Corpus.load(p)
    assert loaded == c

def test_all_ips_union(tmp_path):
    c = Corpus(benchmark={"a": ["1.1.1.1"], "b": ["2.2.2.2"]}, benign=["8.8.8.8"],
               reserved=["10.0.0.0"], candidate_ips=["3.3.3.3"])
    assert set(c.all_ips()) == {"1.1.1.1", "2.2.2.2", "8.8.8.8", "10.0.0.0", "3.3.3.3"}

def test_build_benchmark_partitions_by_type(tmp_path):
    # one fake source per type, 5 IPs each
    sources = []
    for t in ["c2-server", "phishing"]:
        raw = tmp_path / f"{t}.txt"
        raw.write_text("\n".join(f"10.{i}.{i}.{i}" for i in range(1,6)))
        sources.append(_FakeSource(t, raw, classification_type=t))
    bench = build_benchmark(sources, per_type_n=3, rng=random.Random(0))
    assert set(bench.benchmark.keys()) == {"c2-server", "phishing"}
    assert all(len(v) <= 3 for v in bench.benchmark.values())
    # 固定小名单:strata 恒满(曾为旋钮,现硬编码)
    assert len(bench.benign) == 4 and len(bench.reserved) == 4

def test_sample_source_ips_directory_source_concatenates(tmp_path):
    """目录源(archetypes §3c:firehol/blocklist_de/echelon)拼接目录内全部
    常规文件提取成员——2026-11-22 echelon 首个目录源过哨兵时暴露的提取
    缺口(哨兵 NO-MEMBERS 0/0);旧契约「目录返回 []」(skips_directory)
    作废,跨文件去重后采样。"""
    d = tmp_path / "echelon"
    d.mkdir()
    (d / "ssh-bruteforcer.txt").write_text("1.2.3.4\n5.6.7.8\n")
    (d / "port-scan.txt").write_text("5.6.7.8\n9.9.9.9\n")   # 5.6.7.8 跨文件重复
    (d / "tls.txt").write_text("")                           # 合法空标签文件
    src = _FakeSource("echelon", d)                          # _path is a directory
    ips = sample_source_ips(src, n=10, rng=random.Random(0), parser_face=False)
    assert set(ips) == {"1.2.3.4", "5.6.7.8", "9.9.9.9"}   # 去重后全量 ≤ n

def test_sample_source_ips_missing_path_returns_empty(tmp_path):
    src = _FakeSource("ghost", tmp_path / "nope.txt")       # 原始文件缺
    assert sample_source_ips(src, n=10, rng=random.Random(0), parser_face=False) == []


def test_stable_seed_is_deterministic_and_process_independent():
    # same name -> same seed; not hash()-salted
    assert stable_seed("tweetfeed") == stable_seed("tweetfeed")
    assert stable_seed("tweetfeed") != stable_seed("urlhaus")


def test_sample_source_ips_seeded_is_reproducible(tmp_path):
    raw = tmp_path / "big.txt"
    raw.write_text("\n".join(f"10.0.0.{i}" for i in range(1, 201)))  # 200 IPs, sample 100
    src = _FakeSource("cand", raw, "phishing")
    a = sample_source_ips(src, 100, random.Random(stable_seed("cand")),
                          parser_face=False)
    b = sample_source_ips(src, 100, random.Random(stable_seed("cand")),
                          parser_face=False)
    assert a == b                       # same seed -> same sample
    assert len(a) == 100                # actually subsamples (200 available)


def test_sample_respects_run_seed_over_rng(tmp_path):
    # S36:run_seed 覆盖外部 rng —— 同 run_seed 两次采样同序(外部 rng
    # 不同也同),不同 run_seed 不同序:源策展人无法预测采样序列
    raw = tmp_path / "big.txt"
    raw.write_text("\n".join(f"10.0.0.{i}" for i in range(1, 301)))  # 300 IPs, sample 100
    src = _FakeSource("cand", raw, "phishing")
    a = sample_source_ips(src, 100, random.Random(0), run_seed=42,
                          parser_face=False)
    b = sample_source_ips(src, 100, random.Random(1), run_seed=42,
                          parser_face=False)  # 外部 rng 被覆盖
    assert a == b
    assert sample_source_ips(src, 100, random.Random(0), run_seed=43,
                             parser_face=False) != a


# ── SR-T2 D2: benchmark 装配侧剔除自报段(ADR 0011) ────────────

def test_build_benchmark_excludes_selfdeclared_members_all_strata(tmp_path):
    # ①scanner_ranges 源不入采样宇宙(成员=厂商声明的段本身,非指控观测,
    # 入语料=自证污染);②采样/封顶后逐分层剔自报段成员 —— 其他源采出的
    # 段内 IP 同剔(census 实测 80.2% 扫描器 IP 已在自报段)。逐 IP 判定用
    # ipaddress 独立算(非 apply_scanner_filter 回声,防 tautology)。
    sr_csv = tmp_path / "scanner_ranges.csv"
    sr_csv.write_text("40.124.175.0/24,Stretchoid\n203.0.113.0/24,Xpanse\n")
    sr = _FakeSource("scanner_ranges", sr_csv, classification_type="scanner")
    sr.self_declared_ranges = True    # 声明面(#409):装配侧按声明识别自报段源
    sw_raw = tmp_path / "sw.txt"
    sw_raw.write_text("40.124.175.29\n203.0.113.5\n198.51.100.7\n192.0.2.9\n")
    sw = _FakeSource("sw_scanners", sw_raw, classification_type="scanner")
    et_raw = tmp_path / "et.txt"
    et_raw.write_text("40.124.175.30\n198.51.100.8\n")
    et = _FakeSource("et", et_raw, classification_type="exploit-traffic")
    bench = build_benchmark([sr, sw, et], per_type_n=10, rng=random.Random(0))
    nets = [ipaddress.ip_network(p) for p in
            ("40.124.175.0/24", "203.0.113.0/24")]
    for ips in bench.benchmark.values():  # 任一分层零自报段成员
        for ip in ips:
            assert not any(ipaddress.ip_address(ip) in n for n in nets), ip
    # 段外成员存活;scanner 分层只余 sw 的段外两个(sr 零贡献)
    assert set(bench.benchmark["scanner"]) == {"198.51.100.7", "192.0.2.9"}
    assert set(bench.benchmark["exploit-traffic"]) == {"198.51.100.8"}


def test_build_benchmark_without_scanner_ranges_source_unchanged(tmp_path):
    # 回归臂:sources 无 scanner_ranges 源 → 行为与现状一致:段内 IP 照旧
    # 入语料(排除器只在自报段源在场时启动,ADR 0011 只接管在场源)
    raw = tmp_path / "sw.txt"
    raw.write_text("40.124.175.29\n198.51.100.7\n")
    src = _FakeSource("sw", raw, classification_type="scanner")
    bench = build_benchmark([src], per_type_n=10, rng=random.Random(0))
    assert set(bench.benchmark["scanner"]) == {"40.124.175.29", "198.51.100.7"}


def test_build_benchmark_scanner_ranges_missing_csv_noop(tmp_path):
    # 回归臂:CSV 缺失(源未下载)→ 源跳过 + 排除器不启动 = 现状
    # (sample_source_ips 对缺文件本就返 [];前缀只从在场 CSV 载入,
    # 不走 D1 的 raise 语义 —— loader 的 raise 是 truth 装配侧契约)
    sr = _FakeSource("scanner_ranges", tmp_path / "nope.csv",
                     classification_type="scanner")
    sr.self_declared_ranges = True    # 声明面(#409):同上
    raw = tmp_path / "sw.txt"
    raw.write_text("40.124.175.29\n198.51.100.7\n")
    sw = _FakeSource("sw", raw, classification_type="scanner")
    bench = build_benchmark([sr, sw], per_type_n=10, rng=random.Random(0))
    assert set(bench.benchmark["scanner"]) == {"40.124.175.29", "198.51.100.7"}


def test_build_benchmark_two_selfdeclared_sources_accumulate(tmp_path):
    # 评审 P2-2 钉:N≥2 自报段源时前缀累加不重绑(重绑=后来者静默顶掉
    # 先者→先者段内 IP 回流入语料,自回声污染,ADR 0011);scanner_ranges
    # :138 「同型新源声明即入同车道,无需改 corpus.py」的兑现证据
    csv_a = tmp_path / "ranges_a.csv"
    csv_a.write_text("40.124.175.0/24,A\n")
    a = _FakeSource("selfdecl_a", csv_a, classification_type="scanner")
    a.self_declared_ranges = True
    csv_b = tmp_path / "ranges_b.csv"
    csv_b.write_text("203.0.113.0/24,B\n")
    b = _FakeSource("selfdecl_b", csv_b, classification_type="scanner")
    b.self_declared_ranges = True
    raw = tmp_path / "sw.txt"
    raw.write_text("40.124.175.29\n203.0.113.5\n198.51.100.7\n")
    sw = _FakeSource("sw", raw, classification_type="scanner")
    bench = build_benchmark([a, b, sw], per_type_n=10, rng=random.Random(0))
    assert set(bench.benchmark["scanner"]) == {"198.51.100.7"}


def test_run_for_source_records_run_seed(tmp_path):
    # S36:报告 JSON 顶层 run_seed(缺省=secrets.randbits(64) 显式随机,
    # 不得回退源名派生)+ 采样指纹(被采键集 fingerprint,存 metrics 旁)
    from test_eval_cli import _FakeRegistry, _FakeBenign, _CAND_IPS
    from ipdb._eval.__main__ import run_for_source
    from ipdb._eval.assets import fingerprint

    def _run(out: Path):
        reg = _FakeRegistry()
        reg.sources[0]._path = out / "cand.txt"
        out.mkdir(exist_ok=True)
        reg.sources[0]._path.write_text("\n".join(_CAND_IPS) + "\n")
        return run_for_source("cand", registry=reg, corpus_path=out / "c.json",
                              out_dir=out, benign=_FakeBenign())

    _, js, _ = _run(tmp_path)
    rep = json.loads(Path(js).read_text())
    assert isinstance(rep["run_seed"], int)
    # CORPUS_CANDIDATE_N=100 > 可用 25 → 全集被采,指纹=文件全集指纹
    assert rep["sampling_fingerprint"] == fingerprint(_CAND_IPS)
    # 修批 G:指纹是哈希,旁边记候选个数(「指纹非空」只证明 ≥1)
    assert rep["candidate_n"] == len(_CAND_IPS)
    _, js2, _ = _run(tmp_path / "r2")
    assert json.loads(Path(js2).read_text())["run_seed"] != rep["run_seed"]  # 缺省显式随机


def test_sample_source_ips_skips_binary_files_and_invalid_tokens(tmp_path):
    """#747:二进制原始文件整文件跳过 + 非法 IP token 丢弃,跳过必须计数
    进 stats,不静默(12 月月轮 all 腿崩在 ripe.db.gz 被 read_text(
    errors="ignore") 当文本、0xFC 丢失拼出 460.0.3.4 的判例)。
    #754:.gz 改走流式解压分支后,伪 gz(魔数不对)解压失败仍回退守卫
    计数 skipped_binary_files,#747 判例的字节构不回退成文本采样。"""
    from ipdb._eval.corpus import sample_source_ips_with_stats
    d = tmp_path / "rir"
    d.mkdir()
    # 正常文本文件,含一条正则放行但 ip_address 拒收的 token(460 八位组)
    (d / "good.txt").write_text("1.2.3.4\n460.0.3.4\n5.6.7.8\n")
    # 假 .gz:字节与 12 月判例同构(b'$460.0.3' + 0xFC + b'4'),9.9.9.9 在场
    # (#754 后:非 gzip 魔数 → 解压失败 → 回退守卫计数,token 仍不采)
    (d / "ripe.db.gz").write_bytes(b"$460.0.3" + b"\xfc" + b"4 and 9.9.9.9\n")
    # 无扩展名二进制:首 8 KiB 含 NUL 兜底判
    (d / "blob").write_bytes(b"7.7.7.7\x00binaryish")
    src = _FakeSource("rir", d)
    ips, stats = sample_source_ips_with_stats(src, n=10, rng=random.Random(0), parser_face=False)
    assert set(ips) == {"1.2.3.4", "5.6.7.8"}   # 二进制文件里的 token 全不采
    # 修批 D:伪 gz(魔数不对)解压失败单列计数,不再混进「二进制跳过」
    assert stats == {"skipped_binary_files": 1, "invalid_ip_tokens": 1,
                     "gz_files_read": 0, "gz_truncated_files": 0,
                     "gz_failed_decompress_files": 1,
                     "non_ipv4_tokens": 0,
                     "face_error": 0, "members_after_gate": 0,
                     "face": "regex"}
    # 旧签名(不带 stats)行为不变:仍回列表,守卫照常生效
    assert sample_source_ips(src, n=10, rng=random.Random(0), parser_face=False) == ips


def test_sample_source_ips_single_binary_file_returns_empty(tmp_path):
    """#747:单文件源整个是二进制 → 空文本(非「缺路径」的 None 语义)。
    #754 后:gzip 魔数开头的坏 gz(CM 字节=0,BadGzipFile)走解压分支,
    解压失败回退计数,返回同样是空文本、非「缺路径」;修批 C/D:失败
    单列 gz_failed_decompress_files,不再挂「二进制跳过」。"""
    from ipdb._eval.corpus import sample_source_ips_with_stats
    raw = tmp_path / "feed.gz"
    raw.write_bytes(b"\x1f\x8b" + b"\x00" * 64)
    ips, stats = sample_source_ips_with_stats(
        _FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    assert ips == []
    assert stats == {"skipped_binary_files": 0, "invalid_ip_tokens": 0,
                     "gz_files_read": 0, "gz_truncated_files": 0,
                     "gz_failed_decompress_files": 1,
                     "non_ipv4_tokens": 0,
                     "face_error": 0, "members_after_gate": 0,
                     "face": "regex"}


def test_sample_source_ips_gz_with_nul_payload_skipped_as_binary(tmp_path):
    """#754 修批 B(任务书点名,首版漏做):解压出来的文本仍可能是一
    进制(.tar.gz 走解压集、gz 过的 mmdb/sqlite)—— 解压体前 8 KiB 含
    NUL 即判二进制:计 skipped_binary_files、整文件不采(#747「二进制
    垃圾拼 IP」从解压路径回来的堵法;合法形状的垃圾 ipaddress 拦不住)。"""
    import gzip as _gzip
    from ipdb._eval.corpus import sample_source_ips_with_stats
    raw = tmp_path / "bundle.tar.gz"
    raw.write_bytes(_gzip.compress(
        b"1.2.3.4\n" + b"\x00" * 200 + b"5.6.7.8\n"))
    ips, stats = sample_source_ips_with_stats(
        _FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    assert ips == []   # NUL 件里的合法形状 token 也不采
    assert stats == {"skipped_binary_files": 1, "invalid_ip_tokens": 0,
                     "gz_files_read": 0, "gz_truncated_files": 0,
                     "gz_failed_decompress_files": 0,
                     "non_ipv4_tokens": 0,
                     "face_error": 0, "members_after_gate": 0,
                     "face": "regex"}


def test_sample_source_ips_gz_midstream_corrupt_whole_file_not_sampled(tmp_path):
    """#754 修批 D:魔数对、解压中途坏(gzip 多成员:第二成员头被截断
    → EOFError)→ 整文件不采、单列 gz_failed_decompress_files;部分
    文本不回退(「跳过」和「采了」不混在一键里)。"""
    import gzip as _gzip
    from ipdb._eval.corpus import sample_source_ips_with_stats
    raw = tmp_path / "corrupt.gz"
    raw.write_bytes(_gzip.compress(b"203.0.113.5\n")
                    + _gzip.compress(b"9.9.9.9\n")[:10])
    ips, stats = sample_source_ips_with_stats(
        _FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    assert ips == []   # 首成员已解出的 203.0.113.5 也不采
    assert stats == {"skipped_binary_files": 0, "invalid_ip_tokens": 0,
                     "gz_files_read": 0, "gz_truncated_files": 0,
                     "gz_failed_decompress_files": 1,
                     "non_ipv4_tokens": 0,
                     "face_error": 0, "members_after_gate": 0,
                     "face": "regex"}


def test_sample_source_ips_reads_real_gzip_streaming(tmp_path):
    """#754:真 gzip 原始件(rir_abuse/dbip_city 判例)流式解压采样:
    合法 IP 采得到,gz_files_read = 1,不再永远 INSUFFICIENT-SAMPLE
    (geolite_city 原始件是 .mmdb 非 gzip,不走此路)。"""
    import gzip as _gzip
    from ipdb._eval.corpus import sample_source_ips_with_stats
    raw = tmp_path / "ripe.db.gz"
    raw.write_bytes(_gzip.compress(
        b"# comment\n203.0.113.5\n198.51.100.7\n"))
    ips, stats = sample_source_ips_with_stats(
        _FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    assert set(ips) == {"203.0.113.5", "198.51.100.7"}
    assert stats == {"skipped_binary_files": 0, "invalid_ip_tokens": 0,
                     "gz_files_read": 1, "gz_truncated_files": 0,
                     "gz_failed_decompress_files": 0,
                     "non_ipv4_tokens": 0,
                     "face_error": 0, "members_after_gate": 0,
                     "face": "regex"}


def test_sample_source_ips_gz_truncates_at_cap_bounded_memory(
        tmp_path, monkeypatch):
    """#754:解压后字节超 GZ_SAMPLE_BYTES 即停,计 gz_truncated_files;
    峰值内存(tracemalloc)远小于解压全量 —— 流式,不许整文件进内存
    (哲学 9;夹具把帽 monkeypatch 到 1 MiB,解压体 ~70 MiB)。修批 E:
    填充行用注释(正则不命中),变异①几秒即红 —— 本用例证明的是「没
    整文件入内存」(阈值 50 MB vs 帽 1 MiB 有 50 倍余量),不证明峰值与
    帽成比例。"""
    import gzip as _gzip
    import tracemalloc
    import ipdb._eval.corpus as corpus_mod
    from ipdb._eval.corpus import sample_source_ips_with_stats
    monkeypatch.setattr(corpus_mod, "GZ_SAMPLE_BYTES", 1024 * 1024)
    line = b"203.0.113.9\n"
    pad = b"# pad\n"                                    # 注释行:正则不命中
    block = line + pad * (1024 * 1024 // len(pad) - 1)  # ~1 MiB 一块,仅 1 个 IP
    data = block * 70                                   # ~70 MiB 解压后,IP 行共 70 条
    raw = tmp_path / "big.gz"
    raw.write_bytes(_gzip.compress(data))
    tracemalloc.start()
    ips, stats = sample_source_ips_with_stats(
        _FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert stats == {"skipped_binary_files": 0, "invalid_ip_tokens": 0,
                     "gz_files_read": 1, "gz_truncated_files": 1,
                     "gz_failed_decompress_files": 0,
                     "non_ipv4_tokens": 0,
                     "face_error": 0, "members_after_gate": 0,
                     "face": "regex"}
    assert ips                                          # 截断前已解出的 token 仍采(证据不灭失)
    assert peak < 50 * 1024 * 1024


def test_bz2_still_skipped_as_binary(tmp_path):
    """#754:可流式解压本期只开 .gz;.bz2 仍按二进制整文件跳过并计数
    (留扩展位,同型新格式需要时按各自库加分支)。"""
    import bz2
    from ipdb._eval.corpus import sample_source_ips_with_stats
    raw = tmp_path / "feed.bz2"
    raw.write_bytes(bz2.compress(b"203.0.113.5\n198.51.100.7\n"))
    ips, stats = sample_source_ips_with_stats(
        _FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    assert ips == []
    assert stats == {"skipped_binary_files": 1, "invalid_ip_tokens": 0,
                     "gz_files_read": 0, "gz_truncated_files": 0,
                     "gz_failed_decompress_files": 0,
                     "non_ipv4_tokens": 0,
                     "face_error": 0, "members_after_gate": 0,
                     "face": "regex"}


def test_run_for_source_writes_sampling_stats_into_artifact(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_EVAL_PARSER_FACE", "0")  # 旧正则面读法钉住(翻缺省属 PR-C,#1674)
    """#747:该源的样本工件(报告 JSON)带 sampling_stats 键(键恒在,
    未采样 null;有采样时两键恒在),人读 MD 有跳过才占一行。"""
    from test_eval_cli import _FakeRegistry, _FakeBenign, _CAND_IPS
    from ipdb._eval.__main__ import run_for_source

    reg = _FakeRegistry()
    reg.sources[0]._path = tmp_path / "cand.txt"
    reg.sources[0]._path.write_text("\n".join(_CAND_IPS) + "\n")
    _, js, _ = run_for_source("cand", registry=reg,
                              corpus_path=tmp_path / "c.json",
                              out_dir=tmp_path, benign=_FakeBenign())
    rep = json.loads(Path(js).read_text())
    assert rep["sampling_stats"] == {"skipped_binary_files": 0,
                                     "invalid_ip_tokens": 0,
                                     "gz_files_read": 0,
                                     "gz_truncated_files": 0,
                                     "gz_failed_decompress_files": 0,
                                     "non_ipv4_tokens": 0,
                                     "face_error": 0, "members_after_gate": 0,
                                     "face": "regex"}  # 开关缺省关(T6 翻缺省属 PR-C,#1674)
    md = Path(js).with_suffix(".md")
    if md.exists():
        assert "采样跳过" not in md.read_text()   # 无跳过不占人读行

def test_sample_source_ips_csv_indicator_column_only(tmp_path):
    """#1500:CSV 源按列名只取指示符列;slash24 / announced_prefix 派生
    网段列(发布者从指示符地址派生的段)不进采样面 —— 网段列地址
    (x.x.x.0)不是源入库面成员,#1492 artex 判例(哨兵 12/20 假红)。"""
    raw = tmp_path / "feed.csv"
    raw.write_text(
        "indicator,type,last_seen,slash24,announced_prefix\n"
        "1.2.3.4,ipv4,2026-12-01,1.2.3.0/24,1.2.0.0/16\n"
        "5.6.7.8,ipv4,2026-12-02,5.6.7.0/24,\n")
    src = _FakeSource("s", raw)
    ips = sample_source_ips(src, n=10, rng=random.Random(0), parser_face=False)
    assert set(ips) == {"1.2.3.4", "5.6.7.8"}
    assert not any(ip.endswith(".0") for ip in ips)

def test_sample_source_ips_csv_ip_column_selected(tmp_path):
    """#1500:指示符列名 \"ip\"(mirage_feed/reportedip 等现有 CSV 源
    的拼法)被选中;其余列里的 IP 形 token(备注列等)不采。"""
    raw = tmp_path / "feed.csv"
    raw.write_text(
        "ip,tags,notes\n"
        "203.0.113.5,bruteforce,seen near 198.51.100.7\n"
        "203.0.113.6,,\n")
    ips = sample_source_ips(_FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    assert set(ips) == {"203.0.113.5", "203.0.113.6"}

def test_sample_source_ips_cidr_rows_false_and_non_ipv4_counted(tmp_path):
    """#1506:源级 cidr_rows 声明 —— False = 网段形 token 视为噪声丢弃并
    计 non_ipv4_tokens;True(缺省)= 剥掩码保留(现状)。#1509 评审 F8:
    域名 / 哈希 / v6 单元格此前在 count(\".\")==3 处静默丢,现一律计入
    non_ipv4_tokens,不静默。"""
    from ipdb._eval.corpus import sample_source_ips_with_stats
    raw = tmp_path / "feed.csv"
    raw.write_text(
        "indicator,notes\n"
        "1.2.3.4,plain v4\n"
        "evil.example.com,domain cell\n"
        "deadbeefcafe,hash cell\n"
        "2001:db8::1,ipv6 cell\n"
        "9.9.9.9/32,cidr cell\n")
    ips, stats = sample_source_ips_with_stats(
        _FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    assert set(ips) == {"1.2.3.4", "9.9.9.9"}       # 缺省 True:网段剥掩码保留
    assert stats["non_ipv4_tokens"] == 3             # 域名 + 哈希 + v6,不静默
    assert stats["invalid_ip_tokens"] == 0
    # 声明 False:网段 cell 也计 non_ipv4_tokens 且不进采样面
    src_off = _FakeSource("s2", raw)
    src_off.cidr_rows = False
    ips2, stats2 = sample_source_ips_with_stats(src_off, n=10, rng=random.Random(0), parser_face=False)
    assert set(ips2) == {"1.2.3.4"}                  # 9.9.9.9/32 不再采
    assert stats2["non_ipv4_tokens"] == 4

def test_sample_source_ips_non_csv_face_verbatim_unchanged(tmp_path):
    """#1500:非 CSV 面逐字维持旧行为(2026-12-20 所有者裁决):网段
    清单源(spamhaus_drop / emerging-block-ips 判例)的成员本来就是
    x.x.x.0/24 形网段、入库面收整段,排除会把采样面与入库面重新弄错。
    网段 token 照旧剥掩码采样;表头无指示符列的逗号文本回退全文抽取。"""
    from ipdb._eval.corpus import sample_source_ips_with_stats
    raw = tmp_path / "feed.txt"
    raw.write_text("# spamhaus_drop 形网段清单\n"
                   "1.2.3.0/24\n"
                   "9.9.9.9/32\n"
                   "5.6.7.8\n")
    ips, stats = sample_source_ips_with_stats(
        _FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    # 与改前完全一致:网段地址剥掩码后留在采样面,无新增跳过键
    assert set(ips) == {"1.2.3.0", "9.9.9.9", "5.6.7.8"}
    assert stats["invalid_ip_tokens"] == 0
    assert set(stats) >= {"skipped_binary_files", "invalid_ip_tokens",
                          "gz_files_read", "gz_truncated_files",
                          "gz_failed_decompress_files", "non_ipv4_tokens",
                          "face_error", "members_after_gate"}
    assert stats["face"] == "regex"

def test_sample_source_ips_csv_zero_data_rows_returns_empty_not_fallback(tmp_path):
    """#1500 评审 F6:表头有指示符列但零数据行 → 返回空采样面、不回退
    全文抽取(docstring 写明的刻意决定:入库面就是空,空面不该被全文
    抽取救活)。函数级钉:返空列表而非 None(返回 None = 回退全文)。"""
    import ipdb._eval.corpus as corpus_mod
    raw = tmp_path / "feed.csv"
    raw.write_text("indicator,type\n")
    assert corpus_mod._csv_indicator_cells(raw.read_text()) == []
    ips = sample_source_ips(_FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    assert ips == []

def test_sample_source_ips_dir_source_mixed_csv_and_plain(tmp_path):
    """#1500 评审 F6:目录源里 CSV 与非 CSV 混放 → 逐文件判定,CSV 文件
    只取指示符列,非 CSV 文件照旧全文抽取,两边都进面。"""
    d = tmp_path / "src"
    d.mkdir()
    (d / "feed.csv").write_text("indicator,notes\n203.0.113.5,seen near 198.51.100.7\n")
    (d / "plain.txt").write_text("# netlist\n198.51.100.7 seen today\n")
    ips = sample_source_ips(_FakeSource("s", d), n=10, rng=random.Random(0), parser_face=False)
    assert set(ips) == {"203.0.113.5", "198.51.100.7"}

def test_sample_source_ips_csv_hash_header_falls_back(tmp_path):
    """#1500 评审 F6:首非空行以 # 开头的 CSV(honyport_observed /
    drb_ra 判例)不算表头 → 回退全文抽取;备注列里的 IP 形 token 也
    照旧进面(函数级钉:返 None 而非列面)。"""
    import ipdb._eval.corpus as corpus_mod
    raw = tmp_path / "feed.csv"
    raw.write_text("# generated feed\nip,peer\n203.0.113.5,198.51.100.7\n")
    assert corpus_mod._csv_indicator_cells(raw.read_text()) is None
    ips = sample_source_ips(_FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    assert set(ips) == {"203.0.113.5", "198.51.100.7"}

def test_sample_source_ips_csv_header_without_indicator_col_falls_back(tmp_path):
    """#1500 评审 F6:表头无指示符列的 CSV(threatcluster 的 value 列
    判例)→ 回退全文抽取(函数级钉:返 None 而非列面),行内所有
    IP 形 token 照旧采。"""
    import ipdb._eval.corpus as corpus_mod
    raw = tmp_path / "feed.csv"
    raw.write_text("value,category\n203.0.113.5,c2\n198.51.100.7,scan\n")
    assert corpus_mod._csv_indicator_cells(raw.read_text()) is None
    ips = sample_source_ips(_FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    assert set(ips) == {"203.0.113.5", "198.51.100.7"}

def test_sample_source_ips_csv_oversized_field_falls_back(tmp_path):
    """#1500 评审 F7:单行超 csv.field_size_limit 的「CSV」文本抛
    csv.Error → _csv_indicator_cells 按认不出返 None 回退全文抽取,
    不崩整条 eval 腿。"""
    import csv as _csv
    import ipdb._eval.corpus as corpus_mod
    old_limit = _csv.field_size_limit()
    _csv.field_size_limit(10)
    try:
        raw = tmp_path / "feed.csv"
        raw.write_text("ip,blob\n203.0.113.5," + "x" * 64 + "\n")
        # 直测函数面:超限按「认不出」返 None
        assert corpus_mod._csv_indicator_cells(raw.read_text()) is None
        # 采样面:回退全文,IP 照采
        ips = sample_source_ips(_FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
        assert ips == ["203.0.113.5"]
    finally:
        _csv.field_size_limit(old_limit)


def test_sample_source_ips_indicator_columns_declaration(tmp_path):
    """#1516:CSV 指示符列名从模块级硬编码白名单退役成源级声明
    SourceBase.indicator_columns —— 缺省 ("ip", "indicator") 行为逐字
    不变;显式声明单列时只采声明的列(artex_ioc_feed 判例:表头里的
    slash24 / announced_prefix 派生网段列永不采)。"""
    import ipdb._eval.corpus as corpus_mod
    # 缺省两列名,行为与旧白名单一致(ip + indicator 都采)
    raw = tmp_path / "feed.csv"
    raw.write_text("ip,indicator,slash24,announced_prefix\n"
                   "203.0.113.5,,\n"
                   ",203.0.113.6,203.0.113.0/24,203.0.112.0/20\n")
    ips = sample_source_ips(_FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    assert set(ips) == {"203.0.113.5", "203.0.113.6"}
    # 表头有声明列时,派生网段列不进采样面(_csv_indicator_cells 直测)
    assert corpus_mod._csv_indicator_cells(raw.read_text()) == [
        "203.0.113.5", "203.0.113.6"]
    # artex 判例:显式声明单列 indicator,ip 列不再采
    src = _FakeSource("a", raw)
    src.indicator_columns = ("indicator",)
    ips2 = sample_source_ips(src, n=10, rng=random.Random(0), parser_face=False)
    assert set(ips2) == {"203.0.113.6"}
    # 表头没有声明列 → 认不出,回退全文抽取(与旧白名单行为一致)
    other = tmp_path / "other.csv"
    other.write_text("ioc,note\n203.0.113.9,x\n")
    assert corpus_mod._csv_indicator_cells(
        other.read_text(), indicator_columns=("indicator",)) is None


def test_sample_source_ips_exclude_rows_declaration(tmp_path):
    """#1536:源级 exclude_rows 声明(列→值集,与 harvest 判定同口径)——
    声明列取到声明值的行整行不进采样面并计 excluded_rows;其他档照旧;
    缺省空声明 = 存量逐字零漂移。artex_ioc_feed 判例:tier=compromised
    行 harvest 在 _select 整行丢弃,采样面同律(考题只取会入库的档)。"""
    import ipdb._eval.corpus as corpus_mod
    from ipdb._eval.corpus import sample_source_ips_with_stats
    raw = tmp_path / "feed.csv"
    raw.write_text(
        "indicator,type,tier\n"
        "203.0.113.5,ipv4,block\n"          # 入库档:照采
        "203.0.113.6,ipv4,compromised\n"    # 不入库档:整行不采
        "203.0.113.7,ipv4,monitor\n")       # 其他档:照采(过滤只认声明值)
    # 缺省(无声明):三行全采 —— 零漂移
    assert corpus_mod._csv_indicator_cells(raw.read_text()) == [
        "203.0.113.5", "203.0.113.6", "203.0.113.7"]
    ips, stats = sample_source_ips_with_stats(
        _FakeSource("s", raw), n=10, rng=random.Random(0), parser_face=False)
    assert set(ips) == {"203.0.113.5", "203.0.113.6", "203.0.113.7"}
    assert "excluded_rows" not in stats
    # 声明后:compromised 行整行出局并计数,block/monitor 照采
    src = _FakeSource("s2", raw)
    src.exclude_rows = {"tier": frozenset({"compromised"})}
    ips2, stats2 = sample_source_ips_with_stats(src, n=10, rng=random.Random(0), parser_face=False)
    assert set(ips2) == {"203.0.113.5", "203.0.113.7"}
    assert stats2["excluded_rows"] == 1
    # 直测:值带空白也按剥空白后比对(与 harvest 的 strip 同口径);
    # 全部行都被排除 = 空列表(入库面就是空,不回退全文抽取,#1500 同律)
    assert corpus_mod._csv_indicator_cells(
        "indicator,tier\n203.0.113.6, compromised \n",
        exclude_rows={"tier": frozenset({"compromised"})},
        stats={}) == []


def test_exclude_rows_counts_silent_misses(tmp_path):
    """#1536 评审 P2-3:过滤不命中的两种静默各计一键,不静默(#747)——
    声明列不在表头(上游改列名,过滤器永不命中)计
    exclude_rows_column_missing;声明源文本认不出 CSV 面回退全文正则
    (过滤被绕过)计 exclude_rows_bypassed_fallback。"""
    import ipdb._eval.corpus as corpus_mod
    from ipdb._eval.corpus import sample_source_ips_with_stats
    stats: dict[str, int] = {}
    corpus_mod._csv_indicator_cells(
        "indicator,note\n203.0.113.9,x\n",       # 表头无声明列 tier
        exclude_rows={"tier": frozenset({"compromised"})},
        stats=stats)
    assert stats["exclude_rows_column_missing"] == 1
    # 声明源但非 CSV 文本 → 回退全文正则,计绕过键
    raw = tmp_path / "plain.txt"
    raw.write_text("203.0.113.5 not a csv\n")
    src = _FakeSource("s3", raw)
    src.exclude_rows = {"tier": frozenset({"compromised"})}
    ips, stats2 = sample_source_ips_with_stats(src, n=10, rng=random.Random(0), parser_face=False)
    assert ips == ["203.0.113.5"]
    assert stats2["exclude_rows_bypassed_fallback"] == 1
