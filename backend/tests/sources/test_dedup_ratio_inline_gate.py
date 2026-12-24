"""离线体检(#658 补充②,主人裁 2026-11-30):载荷去重率 ≥ 0.9 的源必须
开内联(不字典化)。

口径 = 文档仓 docs/reports/2026-11-29-lookup-parallel/658/dev/ 下的
dedup_table.py:去重率 = 不同载荷数(payloads 库条数)/ 主库
键数。≈ 1.000 表示载荷行行唯一,字典化零收益,却要每批把 pidx 随机序
反查树整棵弄脏(本地写盘 10 倍于产物,#658 设计草案 §1);≤ 0.063 的
源(firehol/geolite/ip2proxy 等)字典化仍在挣钱,缺省不变。

数据 = 真实本地样本(主检出 backend/data 的已建纪元,只读打开);
本地没有可算纪元的源逐个跳过(写明原因)。键数/载荷数用 env/txn stat
(O(1)),不逐键游标——体检是门,不是全量盘点。

cn_isp 原在 #658 时显式豁免(另票处理);本票(#667,主人 2026-11-30 裁
「规则做干净」)已兑现:六个过线源全部内联,EXEMPT 清空。
"""
from pathlib import Path

import pytest

lmdb = pytest.importorskip("lmdb")

from ipdb._sources._lmdb import HARVEST_REV

DEDUP_GATE = 0.9
# 主库键数低于此值的「字典化」纪元视为「测试样本纪元」(#999,2026-12-16
# 全量偶红根因:全量里某测试经注册表把 2-4 键小样本纪元写进真 backend/data,
# 小样本载荷行行唯一,去重率/payloads 占比天然 ≈100%,撞穿两条门)。
# 实测键数(下限只为隔开测试样本,不追求五数量级余量):名单四源 netua
# 187,120、stopforumspam 485,960、iptoasn 723,315(+v6 293,441)、ip2proxy
# 3,183,085(文档仓 2026-11-29-lookup-parallel/658/fact-pack-seal-compact.md);
# 去重率门实测 dshield v4 20 键、bruteforce_blocker 585 键、f3csystems
# 2,827 键(658/704-pr3bprime/findings-impl.md)——前两个真纪元低于本阈值,
# 故下限只对字典化纪元生效,内联纪元(比率为 None)照常进 inline_seen
# (#999 评审裁决,钉:test_small_real_inline_epoch_is_still_counted)。
MIN_MAIN_KEYS = 1000
# 去重率过线的源必须开内联(行为绑定见 test_required_inline_sources_are_inline)。
# 实测读数(2026-11-30 主检出真实纪元,dedup_table.py 同口径,真身见上):
# ipinfo_lite ≈1.000、cn_isp ≈1.011、dataplane 0.935/0.952、
# bruteforce_blocker 1.000、dshield 0.900、f3csystems 0.997。
# ipinfo_lite / voipbl 出册(#1866 PR-3 I-P3):剥掉 _net / ip_range 后
# 载荷不再行行唯一(3–7% / 1 种),字典化翻回缺省,去重率门的前提消掉。
REQUIRED_INLINE = {"cn_isp", "dataplane",
                   "bruteforce_blocker", "dshield", "f3csystems",
                   "gaoyifan_china_operator_ip", "metowolf_iplist_china",
                   "mirage_feed", "netapi.jsonl", "netlas_free_iocs",
                   "offensive_agency.ndjson", "spamhaus_drop",
                   "stopforumspam"}
# 显式豁免(值 = 豁免理由,必须带票号去向);#667 兑现后清空过一次。
EXEMPT: dict[str, str] = {
    # #914(2026-12-06 所有者裁「豁免」):按族去重率 v4 0.951 / v6 0.173——
    # 「≥0.9 即字典化纯开销」的前提对本源不成立,v6 这族字典化反省约 206MB。
    # 同一份生产镜像实测:内联纪元 +212MB(178MB→390MB)、重建 98.6s vs
    # 99.5s、查询热/冷/未命中全打平、峰值 RSS 877 vs 902MB;键集合逐键相同。
    # 读数:docs/reports/2026-12-06-day-batch/914-rir-abuse-inline/readings.md。
    "rir_abuse": "#914 豁免:v6 族字典化更省,内联零时间收益 +212MB",
}
# 机制留着:以后新发现的过线源先登记在这里(带票号去向),裁决后再
# 挪进 REQUIRED_INLINE 或 EXEMPT。
# #1430(2026-12-19):九个源在 12-18 本地新建/重建纪元后去重率首次过线,
# 此前本地无纪元、门看不见,属名册欠账非代码回归(诊断:
# docs/reports/2026-12-19-1430-dedup-ratio-red/diagnosis.md)。
# #1443(2026-12-19)逐源裁决完毕:九个全内联(读数见
# docs/reports/2026-12-19-1443-dedup-roster/fact-pack.md 与同目录
# readings.md)。去重率(gate 口径):gaoyifan_china_operator_ip 1.000、
# metowolf_iplist_china 1.000、mirage_feed 0.996、netapi.jsonl 0.999、
# netlas_free_iocs 0.995、offensive_agency.ndjson 1.000、spamhaus_drop
# 1.001、stopforumspam 0.947、voipbl 1.000;唯一还有字典收益的
# stopforumspam(字典只省 3.3MB,内联估 +0.5% 纪元)实测两臂对比后
# 照裁内联(先例 #667 dataplane 内联 +29% 仍内联)。
# 名字照门产出口径(netapi/offensive_agency 带文件后缀,因 _STRIP_SUFFIXES
# 不剥 .jsonl/.ndjson),不是注册表源名(netapi、offensive_agency)。
PENDING_DECISION: set[str] = set()


def _real_data_dir() -> Path | None:
    """真实本地样本目录(主检出 backend/data,含已建纪元)。工作树没有
    data(untracked 只在主检出),从测试文件向上找第一份含 .ptr 的
    backend/data;CI 无真数据时返回 None → 整文件跳过。"""
    for anc in Path(__file__).resolve().parents:
        cand = anc / "backend" / "data"
        if cand.is_dir() and any(cand.glob("*.lmdb.ptr")):
            return cand
    return None


_STRIP_SUFFIXES = (".v6.lmdb", ".lmdb", ".csv.gz", ".mmdb", ".csv",
                   ".txt", ".md", ".tsv", ".json")


def _source_name(base_name: str) -> str:
    """'ipinfo_lite.csv.lmdb' / 'dataplane.txt.lmdb' / 'cn_isp.lmdb' →
    注册表源名口径('ipinfo_lite' / 'dataplane' / 'cn_isp'):反复去
    已知文件后缀,直到剥不动。与 dedup_table.py 显示的 base 名同一来源
    (同一批 ptr 的 base 文件名;这里再剥后缀得注册表源名)。"""
    n = base_name
    changed = True
    while changed:
        changed = False
        for s in _STRIP_SUFFIXES:
            if n.endswith(s):
                n = n[:-len(s)]
                changed = True
    return n


def _epoch_ratio(data_dir: Path, ptr: Path) -> tuple[str, float | None, int]:
    """一个纪元的 (源名, 去重率 | None=已内联, 主库键数)。

    口径相同(同一公式,各自实现):字典化纪元主库 entries 含 payloads 描述符键
    (减 1 即纯数据键数),去重率 = payloads 条数 / 主库键数;无 payloads
    命名库 = 已是内联形态,返回 None(没有去重率可算,也不需要)。"""
    base = ptr.parent / ptr.name[:-4]          # 去掉 ".ptr"
    try:
        epoch = int(ptr.read_text().strip())
    except (OSError, ValueError):
        return _source_name(base.name), None, 0
    d = data_dir / f"{base.name}.{epoch}"
    if not d.is_dir():
        return _source_name(base.name), None, 0
    try:
        env = lmdb.open(str(d), readonly=True, lock=False, subdir=True,
                        max_dbs=8)
    except lmdb.Error as e:
        # 兜底只接「同进程重开」这一种(#999 评审 P1):全量下同进程里别的
        # 测试先打开过同一份 env 且未关,只读重开直接 lmdb.Error "already
        # open in this process"(三连跑实测)——目录正被占用,按「无可算
        # 纪元」跳过。其余 lmdb.Error(坏盘/权限等真故障)原样抛出让门红。
        if "already open in this process" not in str(e):
            raise
        return _source_name(base.name), None, 0
    try:
        try:
            pay = env.open_db(b"payloads", create=False)
        except lmdb.NotFoundError:
            return _source_name(base.name), None, env.stat()["entries"]
        keys = env.stat()["entries"] - 1       # 描述符键不算数据键
        with env.begin() as txn:
            payloads_n = txn.stat(db=pay)["entries"]
        if keys <= 0:
            return _source_name(base.name), None, keys
        return _source_name(base.name), payloads_n / keys, keys
    finally:
        env.close()


def _gate_findings(data_dir: Path) -> tuple[list[str], list[str]]:
    """逐源算去重率并对册,返回 (offenders, stale)。

    名册过期(stale)只对「本地有可算纪元」的源判(返工必须改 2,评审
    在 /tmp 手搭只建两源的目录复现过假红):没样本的源不参与过期判定,
    否则只建了部分源的机器(新开发机/服务器容器/CI 挂真数据子集)会把
    「没数据」误判成「已不再过线」。"""
    ratios: dict[str, float] = {}          # 源 → 各纪元最大去重率(字典化纪元)
    inline_seen: set[str] = set()          # 已有内联纪元的源
    old_fmt: set[str] = set()              # 旧格式纪元(.rev ≠ 当前代号,跳过)
    for pattern in ("*.lmdb.ptr", "*.lmdb6.ptr", "*.v6.lmdb.ptr"):
        for ptr in sorted(data_dir.glob(pattern)):
            rev = (data_dir / (ptr.name[:-4] + ".rev"))
            try:
                rev_ok = rev.read_text().strip() == str(HARVEST_REV)
            except OSError:
                rev_ok = False
            if not rev_ok:
                # 旧格式纪元(#1866 PR-3 I-P3):带 derivable_fields 的源
                # 在旧代号纪元里没剥 _net / ip_range,载荷行行唯一,去重率
                # ≈ 1.0 是旧格式的影子不是代码现状 —— 部署后第一次启动
                # 自动重建(ADR 0009)迁完,门只判当前代号纪元。
                old_fmt.add(_source_name(ptr.name[:-4]))
                continue
            name, ratio, keys = _epoch_ratio(data_dir, ptr)
            if ratio is None:
                # 内联纪元(比率为 None)不设键数下限(#999 评审裁决):
                # dshield 20 键 / bruteforce 585 键的真纪元也照常进
                # inline_seen。keys<=0 = 指针/目录/打开失败或空纪元,不可量。
                if keys > 0:
                    inline_seen.add(name)
                continue
            if keys < MIN_MAIN_KEYS:
                continue                       # 疑似测试样本的字典化纪元(#999):
                                               # 键数太小,比率无意义且会撞穿门
            ratios[name] = max(ratios.get(name, 0.0), ratio)
    seen_sources = set(ratios) | inline_seen
    offenders: list[str] = []
    over_gate: set[str] = set()
    for name in sorted(seen_sources):
        ratio = ratios.get(name)
        if ratio is None or ratio < DEDUP_GATE:
            continue
        over_gate.add(name)
        if name in REQUIRED_INLINE or name in EXEMPT or name in PENDING_DECISION:
            continue
        offenders.append(f"{name}: 去重率 {ratio:.3f} ≥ {DEDUP_GATE},既没开"
                         "内联也没登记豁免/待裁(字典化纯开销,见 #658 设计"
                         "草案 §1)")
    stale = sorted((PENDING_DECISION & seen_sources) - over_gate)
    return offenders, stale, old_fmt


def test_tiny_test_sample_epochs_are_skipped(tmp_path):
    """#999 回归钉:测试大小的小样本纪元(2 键字典化 + 2 键内联)不得
    参与比值/名册判定——小样本载荷行行唯一,去重率天然 ≈1.0,旧写法会
    产出 offender(全量偶红根因,见 MIN_MAIN_KEYS 注释)。夹具写法与
    test_partial_local_samples_do_not_falsely_flag_roster 同款。"""
    import struct

    epoch = tmp_path / "ip2proxy_px2.csv.lmdb.1"
    epoch.mkdir()
    env = lmdb.open(str(epoch), map_size=1 << 20, subdir=True, max_dbs=8)
    pay = env.open_db(b"payloads")
    with env.begin(write=True) as txn:
        for i in range(2):
            txn.put(struct.pack(">I", 0x0A000001 + i),
                    b'[0,{"_net":"10.0.0.1"}]')
            txn.put(struct.pack(">Q", i), b'{"_net":"10.0.0.1"}', db=pay)
    env.close()
    (tmp_path / "ip2proxy_px2.csv.lmdb.ptr").write_text("1\n")
    (tmp_path / "ip2proxy_px2.csv.lmdb.rev").write_text(f"{HARVEST_REV}\n")

    # 2 键字典化纪元应视同「无可算纪元」,主用例的 skip 判据未跟上阈值。
    assert _gate_findings_seen_empty(tmp_path), (
        "小样本字典化纪元应视同「无可算纪元」,主用例的 skip 判据未跟上阈值")

    epoch6 = tmp_path / "firehol.lmdb.1"
    epoch6.mkdir()
    env6 = lmdb.open(str(epoch6), map_size=1 << 20, subdir=True)
    with env6.begin(write=True) as txn6:
        txn6.put(struct.pack(">I", 0x0A000001), b'[0,{"k":1}]')
    env6.close()
    (tmp_path / "firehol.lmdb.ptr").write_text("1\n")
    (tmp_path / "firehol.lmdb.rev").write_text(f"{HARVEST_REV}\n")

    offenders, stale, _old = _gate_findings(tmp_path)
    assert offenders == [], ("小样本纪元(键数 < "
                             f"{MIN_MAIN_KEYS})被当成真纪元参与比值判定:"
                             f"{offenders}")
    assert stale == []
    # 内联纪元(#999 评审裁决)不设下限、照常计入 skip 判据:
    assert not _gate_findings_seen_empty(tmp_path), (
        "内联纪元不设键数下限,应照常计入(dshield 20 键真纪元同此)")


def test_open_failure_epoch_is_skipped(tmp_path, monkeypatch):
    """#999 三连跑实测的红:同进程里别的测试先打开过同一份 env 未关,
    只读重开直接 lmdb.Error("already open in this process")。门不得因此
    红——该纪元按「无可算」跳过。"""

    def _boom(*a, **k):
        raise lmdb.Error("already open in this process")

    epoch = tmp_path / "firehol.lmdb.1"
    epoch.mkdir()
    (tmp_path / "firehol.lmdb.ptr").write_text("1\n")
    (tmp_path / "firehol.lmdb.rev").write_text(f"{HARVEST_REV}\n")
    monkeypatch.setattr(lmdb, "open", _boom)
    offenders, stale, _old = _gate_findings(tmp_path)
    assert offenders == []
    assert stale == []
    assert _gate_findings_seen_empty(tmp_path)


def test_small_real_inline_epoch_is_still_counted(tmp_path, monkeypatch):
    """#999 评审裁决回归钉:键数下限只对字典化纪元生效——内联纪元
    (比率为 None)照常进 inline_seen,不设下限。实测 dshield v4 真纪元
    只有 20 键、bruteforce 585 键(658/704-pr3bprime/findings-impl.md),
    旧写法(键数 < MIN_MAIN_KEYS 一律 continue)会把这两个真纪元也跳过,
    名册过期判定失去盘上存量这层。这里 tmp 造 20 键内联 dshield 纪元并
    临时登记进待裁册:被计入 → stale 应含 dshield。"""

    import struct
    import sys

    from ipdb._registry import sources

    monkeypatch.setattr(sys.modules[__name__], "PENDING_DECISION",
                        {"dshield"})
    base = {s.name: s for s in sources()}["dshield"]._lmdb_base.name
    epoch = tmp_path / f"{base}.1"
    epoch.mkdir()
    env = lmdb.open(str(epoch), map_size=1 << 20, subdir=True)
    with env.begin(write=True) as txn:
        for i in range(20):
            txn.put(struct.pack(">I", 0x0A000001 + i), b'[0,{"k":1}]')
    env.close()
    (tmp_path / f"{base}.ptr").write_text("1\n")
    (tmp_path / f"{base}.rev").write_text(f"{HARVEST_REV}\n")

    offenders, stale, _old = _gate_findings(tmp_path)
    assert offenders == []
    assert stale == ["dshield"], (
        "20 键内联纪元未进 inline_seen(键数下限误伤内联纪元,"
        f"dshield 真纪元 20 键会被跳过):{stale}")


def test_sources_above_dedup_gate_are_inline_or_exempt():
    """主检出真实纪元逐源算去重率:≥ 0.9 的源必须在 REQUIRED_INLINE
    (本票已开内联)或 EXEMPT(带票号去向)里,否则红——新增大源时,
    这条门逼着实现者在「字典化还是内联」上留下裁决痕迹。"""
    data_dir = _real_data_dir()
    if data_dir is None:
        pytest.skip("本地没有可算的真实纪元(backend/data 无 .ptr)——"
                    "去重率体检无从算起,跳过")
    offenders, stale, old_fmt = _gate_findings(data_dir)
    if not offenders and not stale and _gate_findings_seen_empty(data_dir):
        pytest.skip(f"主检出 {data_dir} 没有可算的纪元(全空/无字典)——跳过")
    assert not offenders, ("去重率过线的源未开内联也未登记豁免/待裁:\n"
                           + "\n".join(offenders)
                           + "\n(若属新发现,请显式登记进 PENDING_DECISION"
                           "并留票号去向,勿静默放过)")
    assert not stale, (f"PENDING_DECISION 名册过期:{stale} 现已不再过线"
                       "(已开内联),请把名字从待裁册里拿掉")
    assert not (set(offenders) & old_fmt), (
        f"旧格式纪元(.rev ≠ {HARVEST_REV})参与了判定:{old_fmt} —— "
        "带 derivable_fields 的源旧纪元没剥字段,去重率 ≈1.0 是旧格式"
        "影子,部署后 ADR 0009 自动重建迁完(跳过并在结论里写明)")


def _gate_findings_seen_empty(data_dir: Path) -> bool:
    """主用例的跳过判据:本地是否一个可算纪元都没有(与 _gate_findings
    同一遍 glob,只为 skip 文案准确;有纪元时不影响断言)。"""
    for pattern in ("*.lmdb.ptr", "*.lmdb6.ptr", "*.v6.lmdb.ptr"):
        for ptr in sorted(data_dir.glob(pattern)):
            rev = (data_dir / (ptr.name[:-4] + ".rev"))
            try:
                if rev.read_text().strip() != str(HARVEST_REV):
                    continue               # 旧格式纪元,与 _gate_findings 同跳
            except OSError:
                continue
            _, ratio, keys = _epoch_ratio(data_dir, ptr)
            if ratio is None:
                if keys > 0:                   # 内联纪元无下限(#999 评审裁决)
                    return False
            elif keys >= MIN_MAIN_KEYS:        # 同 _gate_findings 下限(#999)
                return False
    return True


def test_partial_local_samples_do_not_falsely_flag_roster(tmp_path, monkeypatch):
    """返工必须改 2 的回归钉:只建了部分源的机器上名册过期判定不得假红
    (评审复现:只建 ipinfo_lite+firehol 两源的目录,旧写法把本地无样本
    的待裁册源误判成「名册过期」)。这里 tmp 数据目录只造 ipinfo_lite
    (字典化,去重率 1.0 过线、已在 REQUIRED_INLINE)与 firehol(内联
    形态,无 payloads 命名库);临时登记进待裁册的四个无样本源 →
    offenders 与 stale 都必须为空。键/载荷内容是占位(本门只读 env/txn
    stat,不解值)。

    PENDING_DECISION 本票(#667)已清空(六源全部兑现内联),这里用
    monkeypatch 临时装回四源——否则 stale 恒为 [],这条钉就永真,#668
    返工改 2 的「& seen_sources」被删掉退回旧写法也没人红。"""
    import struct
    import sys

    monkeypatch.setattr(sys.modules[__name__], "PENDING_DECISION",
                        {"dataplane", "bruteforce_blocker", "dshield",
                         "f3csystems"})

    epoch = tmp_path / "ipinfo_lite.csv.lmdb.1"
    epoch.mkdir()
    env = lmdb.open(str(epoch), map_size=1 << 20, subdir=True, max_dbs=8)
    pay = env.open_db(b"payloads")
    with env.begin(write=True) as txn:
        for i in range(4):
            txn.put(struct.pack(">I", 0x0A000001 + i),
                    b'[0,{"_net":"10.0.0.1"}]')
            txn.put(struct.pack(">Q", i), b'{"_net":"10.0.0.1"}', db=pay)
    env.close()
    (tmp_path / "ipinfo_lite.csv.lmdb.ptr").write_text("1\n")
    (tmp_path / "ipinfo_lite.csv.lmdb.rev").write_text(f"{HARVEST_REV}\n")

    epoch6 = tmp_path / "firehol.lmdb.1"
    epoch6.mkdir()
    env6 = lmdb.open(str(epoch6), map_size=1 << 20, subdir=True)
    with env6.begin(write=True) as txn6:
        txn6.put(struct.pack(">I", 0x0A000001), b'[0,{"k":1}]')
    env6.close()
    (tmp_path / "firehol.lmdb.ptr").write_text("1\n")
    (tmp_path / "firehol.lmdb.rev").write_text(f"{HARVEST_REV}\n")

    offenders, stale, _old = _gate_findings(tmp_path)
    assert offenders == []
    assert stale == [], ("本地无样本的源参与了名册过期判定(返工必须改 2 "
                         f"回归):{stale}")


def test_required_inline_sources_are_inline():
    """REQUIRED_INLINE 名册必须钉到产品路径(属性层绑定,返工必须改 1b):
    名 → 类字典先对名册验集合相等(往名册加名字不加类、或反向,都红),
    再逐个断言类属性 False;另钉底座缺省与非名册代表(firehol)仍 True
    ——防止有人把底座缺省翻掉让「其他源不变」变成空话。键用文件名口径
    (_source_name),不用 cls.name(bruteforce_blocker 的注册名是
    bruteforce,两张口径不能混)。"""
    from ipdb._sources._base import SourceBase
    from ipdb._sources.bruteforce import BruteforceSource
    from ipdb._sources.cn_isp import ChineseISPSource
    from ipdb._sources.dataplane import DataplaneSource
    from ipdb._sources.dshield import DshieldSource
    from ipdb._sources.f3csystems import F3cSystemsSource
    from ipdb._sources.firehol import FireholBlocklistSource
    from ipdb._sources.gaoyifan_china_operator_ip import (
        GaoyifanChinaOperatorIPSource)
    from ipdb._sources.metowolf_iplist import MetowolfIplistSource
    from ipdb._sources.mirage_feed import MirageFeedSource
    from ipdb._sources.netapi import NetapiSource
    from ipdb._sources.netlas_free_iocs import NetlasFreeIocsSource
    from ipdb._sources.offensive_agency import OffensiveAgencySource
    from ipdb._sources.spamhaus import SpamhausSource
    from ipdb._sources.stopforumspam import StopForumSpamSource
    # 名 → 类(返工必须改 1b):与 REQUIRED_INLINE 两张表,集合必须相等
    required_classes = {
        "cn_isp": ChineseISPSource,
        "dataplane": DataplaneSource,
        "bruteforce_blocker": BruteforceSource,
        "dshield": DshieldSource,
        "f3csystems": F3cSystemsSource,
        "gaoyifan_china_operator_ip": GaoyifanChinaOperatorIPSource,
        "metowolf_iplist_china": MetowolfIplistSource,
        "mirage_feed": MirageFeedSource,
        "netapi.jsonl": NetapiSource,
        "netlas_free_iocs": NetlasFreeIocsSource,
        "offensive_agency.ndjson": OffensiveAgencySource,
        "spamhaus_drop": SpamhausSource,
        "stopforumspam": StopForumSpamSource,
    }
    assert set(required_classes) == REQUIRED_INLINE, (
        "REQUIRED_INLINE 名册与名→类绑定表不一致——加名必须同时加类,"
        f"否则该源的车道没人钉:{set(REQUIRED_INLINE) ^ set(required_classes)}")
    assert SourceBase.intern_payloads is True          # 底座缺省:其他源不变
    assert FireholBlocklistSource.intern_payloads is True   # 非名册代表,低去重率源仍在挣钱
    for name, cls in required_classes.items():
        assert cls.intern_payloads is False, (
            f"{name}({cls.__name__}) 在 REQUIRED_INLINE 名册里但 "
            "intern_payloads 不是 False——名册与产品路径脱钩了")


def _write_inline_sample(name: str, tmp_path: Path) -> None:
    """按各源自己的解析格式写一份一行小样本(返工必须改 1a;格式出处见
    各源 harvest/parse_row)。样本行沿用评审给的推演 + #658/#667 对拍
    脚本(dev/667/inline_compare.py)同款。"""
    if name == "cn_isp":
        (tmp_path / "isp").mkdir()          # _isp_dir = data_dir / "isp"
        (tmp_path / "isp" / "chinatelecom.txt").write_text("1.2.4.0/24\n")
    elif name == "dataplane":
        # harvest:竖线五列 asn|as_name|ip|last_seen|category(dataplane.py)
        (tmp_path / "dataplane.txt").write_text(
            "13335|Cloudflare|1.2.3.4|2026-11-01 00:00:00|ssh\n")
    elif name == "bruteforce_blocker":
        # harvest:ip 段 # first_seen 时钟 报告数 id(bruteforce.py 模块头)
        (tmp_path / "bruteforce_blocker.txt").write_text(
            "195.178.110.137\t\t# 2026-07-22 00:59:47\t\t30\t2836349\n")
    elif name == "dshield":
        # harvest:制表符六列 start/end/prefix/attacks/as_name/country
        (tmp_path / "dshield.txt").write_text(
            "1.2.3.0\t1.2.3.255\t24\t10\tCloudflare\tUS\n")
    elif name == "f3csystems":
        # CsvSource skip_lines=1 + parse_row 六列(f3csystems.py)
        (tmp_path / "f3csystems.csv").write_text(
            "ip,first_seen,last_seen,scan_count,country,scanner_types\n"
            "1.2.3.4,2026-11-01 00:00:00,2026-11-02 00:00:00,5,US,ssh\n")
    elif name == "gaoyifan_china_operator_ip":
        # harvest:每行一个 CIDR(#1443;gaoyifan_china_operator_ip.py)
        (tmp_path / "gaoyifan_china_operator_ip.txt").write_text("1.2.4.0/24\n")
    elif name == "metowolf_iplist_china":
        # harvest:每行一个 CIDR(metowolf_iplist.py)
        (tmp_path / "metowolf_iplist_china.txt").write_text("1.2.4.0/24\n")
    elif name == "mirage_feed":
        # harvest:csv.DictReader,必列 ip / tags(mirage_feed.py;
        # 空缺列都按空串处理,最少形状两列就出一条 blacklist 证据)
        (tmp_path / "mirage_feed.csv").write_text(
            "ip,tags\n1.2.3.4,brute-force\n")
    elif name == "netapi.jsonl":
        # harvest:JSONL,必填 ip;threats 列表逐条 type/first/last/cve/
        # mitre(netapi.py;不填 threats 走 blacklist 兜底,这里给全形状)
        (tmp_path / "netapi.jsonl").write_text(
            '{"ip":"1.2.3.4","country":"US","asn":13335,'
            '"as_name":"Cloudflare","threats":[{"type":"exploit",'
            '"family":"worm","first":"2026-12-01 00:00:00",'
            '"last":"2026-12-02 00:00:00","cve":"CVE-2017-010",'
            '"mitre":["T1203"]}]}\n')
    elif name == "netlas_free_iocs":
        # harvest:csv.DictReader 十二列真表头(netlas_free_iocs.py;
        # 同行样例,CDN 段表缺席只 WARNING 不丢行)
        (tmp_path / "netlas_free_iocs.csv").write_text(
            "timestamp,host,port,protocol,path,ip,threat,netlas:fseen,"
            "netlas:link,x509:sha1,x509:timestamp,x509:link\n"
            "2026-12-01 00:00:00,1.2.3.4,443,tcp,/x,1.2.3.4,"
            "Gootkit C&C,2026-11-30 00:00:00,https://e/x,"
            "abcd0123,2026-11-29 00:00:00,https://c/y\n")
    elif name == "offensive_agency.ndjson":
        # harvest:NDJSON,一行一 host;active=true、network.kind 非 cdn、
        # sources 非 ["external"]、日期 YYYY-MM-DD 可解析、agents[].level
        # 取 confirmed/probable(offensive_agency.py)
        (tmp_path / "offensive_agency.ndjson").write_text(
            '{"ip":"1.2.3.4","active":true,'
            '"first_seen":"2026-12-01","last_seen":"2026-12-02",'
            '"network":{"asn":13335,"org":"Cloudflare",'
            '"country":"US","kind":"hosting","rdns":[]},'
            '"agents":[{"level":"confirmed","slug":"lolminer",'
            '"name":"lolminer","ports":[3333],"families":[]}],'
            '"sources":["stix"],"domains":[],"cohosting":{},'
            '"links":{}}\n')
    elif name == "spamhaus_drop":
        # rebuild:每行 CIDR + “; SBL<编号>” 尾巴(spamhaus.py)
        (tmp_path / "spamhaus_drop.txt").write_text(
            "1.2.3.0/24 ; SBL123456\n")
    elif name == "stopforumspam":
        # harvest:csv.reader 三列 ip / 次数 / last_seen(stopforumspam.py;
        # last_seen 格式见 _TS_FMT)
        (tmp_path / "stopforumspam.csv").write_text(
            "1.2.3.4,42,2026-12-01 00:00:00\n")
    else:
        raise AssertionError(f"未知名册源 {name}:缺小样本写法")


def test_required_inline_products_have_no_payloads_db(tmp_path):
    """产物层绑定(返工必须改 1a,评审记一笔 2 的补口):十三个名册源每个
    都走它自己真实的车道建一份小样本纪元——cn_isp 自有 rebuild;
    dataplane/bruteforce_blocker/dshield 走 Source.rebuild;
    f3csystems 走 CsvSource.rebuild;ipinfo_lite 自有 rebuild;
    #1443 九源:gaoyifan/metowolf/voipbl 走 Source.rebuild、mirage/
    netapi/netlas/stopforumspam/offensive_agency 走各自自有 harvest 的
    Source.rebuild、spamhaus 走自有覆写 rebuild——产物
    不得有 payloads 命名库。任一源把类属性 intern_payloads 改回 True,
    本用例对应参数必红(类属性缺省翻 True 后车道按它开 payloads 库;
    此前只有 ipinfo_lite 一个参数,三条车道没人钉)。
    本地旧纪元还是字典形态不影响本条——绑定的是代码行为,不是盘上存量。"""
    from ipdb._sources.bruteforce import BruteforceSource
    from ipdb._sources.cn_isp import ChineseISPSource
    from ipdb._sources.dataplane import DataplaneSource
    from ipdb._sources.dshield import DshieldSource
    from ipdb._sources.f3csystems import F3cSystemsSource
    from ipdb._sources.gaoyifan_china_operator_ip import (
        GaoyifanChinaOperatorIPSource)
    from ipdb._sources.metowolf_iplist import MetowolfIplistSource
    from ipdb._sources.mirage_feed import MirageFeedSource
    from ipdb._sources.netapi import NetapiSource
    from ipdb._sources.netlas_free_iocs import NetlasFreeIocsSource
    from ipdb._sources.offensive_agency import OffensiveAgencySource
    from ipdb._sources.spamhaus import SpamhausSource
    from ipdb._sources.stopforumspam import StopForumSpamSource
    classes = {
        "cn_isp": ChineseISPSource,
        "dataplane": DataplaneSource,
        "bruteforce_blocker": BruteforceSource,
        "dshield": DshieldSource,
        "f3csystems": F3cSystemsSource,
        "gaoyifan_china_operator_ip": GaoyifanChinaOperatorIPSource,
        "metowolf_iplist_china": MetowolfIplistSource,
        "mirage_feed": MirageFeedSource,
        "netapi.jsonl": NetapiSource,
        "netlas_free_iocs": NetlasFreeIocsSource,
        "offensive_agency.ndjson": OffensiveAgencySource,
        "spamhaus_drop": SpamhausSource,
        "stopforumspam": StopForumSpamSource,
    }
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    for name, cls in classes.items():
        _write_inline_sample(name, data_dir)
        s = cls(data_dir)
        assert s.rebuild() == 1, f"{name}: 单行小样本 rebuild 应回 1 个键"
        reader = s._pair4[0]
        try:
            reader.open_db(b"payloads", create=False)
        except lmdb.NotFoundError:
            pass                              # 期望:无 payloads 命名库 = 内联生效
        else:
            pytest.fail(f"{name}: 产物有 payloads 命名库 = 车道没传 "
                        "intern_payloads 属性(内联没生效)")
        reader.close()
        s._pair6[0].close()
