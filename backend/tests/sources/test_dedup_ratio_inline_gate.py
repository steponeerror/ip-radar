"""离线体检(#658 补充②,主人裁 2026-11-30):载荷去重率 ≥ 0.9 的源必须
开内联(不字典化)。

口径 = dev/dedup_table.py:去重率 = 不同载荷数(payloads 库条数)/ 主库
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

DEDUP_GATE = 0.9
# 去重率过线的源必须开内联(行为绑定见 test_required_inline_sources_are_inline)。
# 实测读数(2026-11-30 主检出真实纪元,dev/dedup_table.py 同口径):
# ipinfo_lite ≈1.000、cn_isp ≈1.011、dataplane 0.935/0.952、
# bruteforce_blocker 1.000、dshield 0.900、f3csystems 0.997。
REQUIRED_INLINE = {"ipinfo_lite", "cn_isp", "dataplane",
                   "bruteforce_blocker", "dshield", "f3csystems"}
# 显式豁免(值 = 豁免理由,必须带票号去向);#667 兑现后清空。
EXEMPT: dict[str, str] = {}
# 机制留着:以后新发现的过线源先登记在这里(带票号去向),裁决后再
# 挪进 REQUIRED_INLINE 或 EXEMPT。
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
    已知文件后缀,直到剥不动。与 dedup_table.py 显示的 base 名同源。"""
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

    dedup_table.py 同口径:字典化纪元主库 entries 含 payloads 描述符键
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
    env = lmdb.open(str(d), readonly=True, lock=False, subdir=True, max_dbs=8)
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
    for pattern in ("*.lmdb.ptr", "*.lmdb6.ptr", "*.v6.lmdb.ptr"):
        for ptr in sorted(data_dir.glob(pattern)):
            name, ratio, keys = _epoch_ratio(data_dir, ptr)
            if keys <= 0:
                continue                       # 空纪元:无键,比率无意义
            if ratio is None:
                inline_seen.add(name)          # 已内联的纪元不参与过线判定
            else:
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
    return offenders, stale


def test_sources_above_dedup_gate_are_inline_or_exempt():
    """主检出真实纪元逐源算去重率:≥ 0.9 的源必须在 REQUIRED_INLINE
    (本票已开内联)或 EXEMPT(带票号去向)里,否则红——新增大源时,
    这条门逼着实现者在「字典化还是内联」上留下裁决痕迹。"""
    data_dir = _real_data_dir()
    if data_dir is None:
        pytest.skip("本地没有可算的真实纪元(backend/data 无 .ptr)——"
                    "去重率体检无从算起,跳过")
    offenders, stale = _gate_findings(data_dir)
    if not offenders and not stale and _gate_findings_seen_empty(data_dir):
        pytest.skip(f"主检出 {data_dir} 没有可算的纪元(全空/无字典)——跳过")
    assert not offenders, ("去重率过线的源未开内联也未登记豁免/待裁:\n"
                           + "\n".join(offenders)
                           + "\n(若属新发现,请显式登记进 PENDING_DECISION"
                           "并留票号去向,勿静默放过)")
    assert not stale, (f"PENDING_DECISION 名册过期:{stale} 现已不再过线"
                       "(已开内联),请把名字从待裁册里拿掉")


def _gate_findings_seen_empty(data_dir: Path) -> bool:
    """主用例的跳过判据:本地是否一个可算纪元都没有(与 _gate_findings
    同一遍 glob,只为 skip 文案准确;有纪元时不影响断言)。"""
    for pattern in ("*.lmdb.ptr", "*.lmdb6.ptr", "*.v6.lmdb.ptr"):
        for ptr in sorted(data_dir.glob(pattern)):
            _, _, keys = _epoch_ratio(data_dir, ptr)
            if keys > 0:
                return False
    return True


def test_partial_local_samples_do_not_falsely_flag_roster(tmp_path):
    """返工必须改 2 的回归钉:只建了部分源的机器上名册过期判定不得假红
    (评审复现:只建 ipinfo_lite+firehol 两源的目录,旧写法把本地无样本
    的 PENDING_DECISION 四源误判成「名册过期」)。这里 tmp 数据目录只造
    ipinfo_lite(字典化,去重率 1.0 过线、已在 REQUIRED_INLINE)与
    firehol(内联形态,无 payloads 命名库);四源无样本 → offenders 与
    stale 都必须为空。键/载荷内容是占位(本门只读 env/txn stat,不解值)。"""
    import struct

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

    epoch6 = tmp_path / "firehol.lmdb.1"
    epoch6.mkdir()
    env6 = lmdb.open(str(epoch6), map_size=1 << 20, subdir=True)
    with env6.begin(write=True) as txn6:
        txn6.put(struct.pack(">I", 0x0A000001), b'[0,{"k":1}]')
    env6.close()
    (tmp_path / "firehol.lmdb.ptr").write_text("1\n")

    offenders, stale = _gate_findings(tmp_path)
    assert offenders == []
    assert stale == [], ("本地无样本的源参与了名册过期判定(返工必须改 2 "
                         f"回归):{stale}")


def test_required_inline_sources_are_inline(tmp_path):
    """REQUIRED_INLINE 里的源必须真的在产品路径上开内联(行为绑定,不靠
    名册自觉):两层绑定。

    ① 属性层:每个名册源的类 intern_payloads 必须是 False(#667 起走底座
    SourceBase.intern_payloads 属性,三条 rebuild 车道都把它传下去);
    再钉一个非名册代表(firehol)仍是缺省 True——防止有人把底座缺省
    翻掉让「其他源不变」变成空话。

    ② 产物层:小样本走源自己的 rebuild() 后,产物不得有 payloads 命名库
    (拿 ipinfo_lite 钉直调 rebuild_dual_family 车道)。本地旧纪元还是
    字典形态不影响本条——绑定的是代码行为,不是盘上存量。"""
    from ipdb._sources._base import SourceBase
    from ipdb._sources.bruteforce import BruteforceSource
    from ipdb._sources.cn_isp import ChineseISPSource
    from ipdb._sources.dataplane import DataplaneSource
    from ipdb._sources.dshield import DshieldSource
    from ipdb._sources.f3csystems import F3cSystemsSource
    from ipdb._sources.firehol import FireholBlocklistSource
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource
    assert SourceBase.intern_payloads is True          # 底座缺省:其他源不变
    assert FireholBlocklistSource.intern_payloads is True   # 非名册代表,低去重率源仍在挣钱
    assert "ipinfo_lite" in REQUIRED_INLINE     # 名册自检:豁免表不得收编它
    for cls in (IPinfoLiteSource, ChineseISPSource, DataplaneSource,
                BruteforceSource, DshieldSource, F3cSystemsSource):
        assert cls.intern_payloads is False, (
            f"{cls.__name__} 在 REQUIRED_INLINE 名册里但 intern_payloads"
            "不是 False——名册与产品路径脱钩了")
    (tmp_path / "ipinfo_lite.csv").write_text(
        "network,country,country_code,continent,continent_code,"
        "asn,as_name,as_domain\n"
        "1.0.0.0/24,Australia,AU,Oceania,OC,AS13335,Cloudflare,cloudflare.com\n")
    s = IPinfoLiteSource(tmp_path)
    assert s.rebuild() == 1
    with pytest.raises(lmdb.NotFoundError):
        s._reader.open_db(b"payloads", create=False)
    s._reader.close()
    s._reader6.close()
