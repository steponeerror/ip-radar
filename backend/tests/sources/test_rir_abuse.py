"""rir_abuse 源测试(RIR 注册库 abuse contact,类 3 所有权与联系;2026-10-18
重扫批第 1 名交接件,docs/research/2026-10-18-rdns-abuse-contact-rescan.md)。"""
import gzip
import ipaddress

import pytest

from ipdb._sources.rir_abuse import RirAbuseSource


def _rpsl_db(o: int, v6tag: str, dom: str) -> str:
    """同构 RPSL 样本(ripe/afrinic 两文件同构造):对齐/嵌套/非对齐 inetnum、
    孤儿 abuse-c、无邮箱 role、inet6num、带 abuse-mailbox 的 role +
    org_name 扩展形态 ≥10:⑦organisation 对象、⑧org: 可解析 inetnum
    (org_name + 无损长 descr)、⑨org: 悬空引用 inetnum、⑩descr-only /
    org-only(不产键,准入仍 abuse-c 驱动);abuse-context 批(2026-10-18)
    增形:外层 /16 带 notify/created/last-modified/mnt-by×2(登记声明),
    无 `role:` 名的 role 对象(nic-hdl+abuse-mailbox,nameless 形);
    修批 S-3 增形:重复 nic-hdl 两连 role(first/later 两个 abuse-mailbox,
    产键用全表终值=后写覆盖)+ 指向它的 DUP-NET 网段。"""
    return f"""\
% registry dump comment header
inetnum:        {o}.15.0.0 - {o}.15.255.255
netname:        OUTER-NET
notify:         abuse-notify@{dom}
abuse-c:        ACRO15229-RIPE
mnt-by:         RIPE-NCC-HM-MNT
mnt-by:         OUTER-MNT
created:        2002-06-19T09:53:29Z
last-modified:  2025-02-13T15:47:12Z

inetnum:        {o}.16.0.0 - {o}.16.0.255
netname:        NO-ROLE-NAME-NET
abuse-c:        NONAME-RIPE

inetnum:        {o}.15.7.0 - {o}.15.7.255
netname:        INNER-NET
abuse-c:        ACRO15230-RIPE

inetnum:        192.0.{o}.10 - 192.0.{o}.43
netname:        UNALIGNED-NET
abuse-c:        ACRO15229-RIPE

inetnum:        203.0.{o}.0 - 203.0.{o}.255
netname:        ORPHAN-NET
abuse-c:        NOBODY-RIPE

inetnum:        198.51.{o}.0 - 198.51.{o}.255
netname:        NOMAIL-NET
abuse-c:        NOMAIL-RIPE

inet6num:       2001:db8:{v6tag}:: - 2001:db8:{v6tag}:ffff:ffff:ffff:ffff:ffff
netname:        V6-NET
abuse-c:        ACRO15229-RIPE

inet6num:       2a02:{v6tag}::/32
netname:        V6-PFX-NET
abuse-c:        ACRO15230-RIPE

inetnum:        45.{o}.0.0 - 45.{o}.0.255
netname:        ORG-NET
descr:          {_LONG_DESCR}
org:            ORG-ET1-RIPE
abuse-c:        ACRO15229-RIPE

inetnum:        46.{o}.0.0 - 46.{o}.0.255
netname:        GHOST-NET
org:            ORG-GHOST-RIPE
abuse-c:        ACRO15230-RIPE

inetnum:        203.0.{o}.240 - 203.0.{o}.244
netname:        DESCRONLY-NET
descr:          descr alone never admits a key

inetnum:        203.0.{o}.250 - 203.0.{o}.254
netname:        ORGONLY-NET
org:            ORG-ET1-RIPE

inetnum:        {o}.18.0.0 - {o}.18.0.255
netname:        DUP-NET
abuse-c:        DUPHDL-RIPE

role:           Outer Abuse Role
address:        Some Street
                Tel: +31 20 123 4567
nic-hdl:        ACRO15229-RIPE
abuse-mailbox:  abuse@{dom}

role:           Inner Abuse Role
nic-hdl:        ACRO15230-RIPE
abuse-mailbox:  core@{dom}

nic-hdl:        NONAME-RIPE
abuse-mailbox:  noname@{dom}

role:           Role Without Mailbox
nic-hdl:        NOMAIL-RIPE

organisation:   ORG-ET1-RIPE
org-name:       Example Telecom BV

nic-hdl:        DUPHDL-RIPE
abuse-mailbox:  first@{dom}

role:           Dup Later Role
nic-hdl:        DUPHDL-RIPE
abuse-mailbox:  later@{dom}
"""


# ⑧ 形态的 descr:333 字符超长值——无损红线钉死(原样进 extra,不截断不设槽)
_LONG_DESCR = "ERX router block for example telecom." * 9
_RIPE_DB = _rpsl_db(145, "aaaa", "ripe.example")
_AFRINIC_DB = _rpsl_db(196, "bbbb", "afrinic.example")


# ── APNIC 四分片夹具(#744 C7,2026-12-06)──
# 两 role、一 organisation、两 inetnum(一条 org: 悬空、一条 abuse-c 指向
# 不存在 role)、一 inet6num;不含 ripe/afrinic 同构形(那些由 _rpsl_db 钉)
_APNIC_TEXTS = {
    "apnic.db.role.gz": """\
role:           Apnic Abuse Role One
nic-hdl:        AR1-AP
abuse-mailbox:  abuse1@apnic.example

role:           Apnic Abuse Role Two
nic-hdl:        AR2-AP
abuse-mailbox:  abuse2@apnic.example
""",
    "apnic.db.organisation.gz": """\
organisation:   ORG-AP1-AP
org-name:       Apnic Example Org Ltd
""",
    "apnic.db.inetnum.gz": """\
inetnum:        203.10.0.0 - 203.10.0.255
netname:        APNIC-NET1
org:            ORG-AP1-AP
abuse-c:        AR1-AP

inetnum:        203.10.1.0 - 203.10.1.255
netname:        APNIC-GHOST-ORG
org:            ORG-MISSING-AP
abuse-c:        AR2-AP

inetnum:        203.10.2.0 - 203.10.2.255
netname:        APNIC-BAD-HDL
abuse-c:        NOBODY-AP
""",
    "apnic.db.inet6num.gz": """\
inet6num:       2001:db8:cccc::/48
netname:        APNIC-V6-NET
abuse-c:        AR2-AP
""",
}


def _write_apnic_files(tmp_path, order=("role", "organisation",
                                        "inetnum", "inet6num")) -> None:
    """按给定落盘序写 apnic 四分片(默认 = 正常;顺序用例传倒序,验证
    harvest 扫描序与文件到达序无关)。"""
    d = tmp_path / "rir_abuse"
    d.mkdir(exist_ok=True)
    for key in order:
        name = f"apnic.db.{key}.gz"
        with gzip.open(d / name, "wt", encoding="utf-8") as f:
            f.write(_APNIC_TEXTS[name])


def _write_source(tmp_path) -> RirAbuseSource:
    src = RirAbuseSource(data_dir=tmp_path)
    d = tmp_path / "rir_abuse"
    d.mkdir(exist_ok=True)
    for reg, text in (("ripe", _RIPE_DB), ("afrinic", _AFRINIC_DB)):
        with gzip.open(d / f"{reg}.db.gz", "wt", encoding="utf-8") as f:
            f.write(text)
    return src


def _expected_v4() -> int:
    """每文件 = 对齐 6 键(外层 /16 + 内层 /24 + NO-ROLE-NAME /24 + org
    扩展 ORG-NET/GHOST-NET 两 /24 + 修批 S-3 DUP-NET /24)+ 非对齐范围
    展开(stdlib 现场算真值,rir_delegated 同风格);⑩ descr-only/org-only
    不产键不计;两文件同构 ×2。"""
    n = len(list(ipaddress.summarize_address_range(
        ipaddress.IPv4Address("192.0.145.10"),
        ipaddress.IPv4Address("192.0.145.43"))))
    return 2 * (6 + n)


def test_other_sources_still_intern_payloads(tmp_path):
    """#658 反向守卫:只有 ipinfo_lite 关字典化;其它源(rebuild_lmdb 缺省
    intern_payloads=True)重建后必须仍有 payloads 命名库 —— 防有人把缺省
    改掉后所有源静默变成内联形态(产物尺寸与读侧剖面都会漂)。"""
    from ipdb._sources._lmdb import PAYLOADS_NAME
    src = _write_source(tmp_path)
    n = src.rebuild()
    assert n > 0
    env = src._reader
    pay = env.open_db(PAYLOADS_NAME, create=False)   # 无此库会 NotFoundError
    with env.begin() as txn:
        assert txn.stat(db=pay)["entries"] >= 1      # 字典非空:字典化在挣钱
    src._reader.close()
    src._reader6.close()


def test_duplicate_nic_hdl_last_write_wins(tmp_path):
    """重复 nic-hdl 后写覆盖(修批 S-3:改前两遍制的第 2 遍用全表终值;
    #902 合一缓冲行在扫描完成后才解析,同语义)。夹具里 DUPHDL-RIPE
    两连 role(first/later),产键必须解析到 later。"""
    src = _write_source(tmp_path)
    src.rebuild()
    row = src.query("145.18.0.1")[0][0]  # #575 步 2:[0]=记录载荷,[0][0]=证据 dict
    assert row["abuse_contact"] == "later@ripe.example"
    src._reader.close()
    src._reader6.close()


def test_harvest_opens_each_dump_once(monkeypatch, tmp_path):
    """#902 合一的结构钉子(修批 S-3):harvest 对每份 dump 恰 gzip.open
    一次(合一硬性质;stdlib 公有名 monkeypatch,不添 setattr 面)。"""
    src = _write_source(tmp_path)
    real_open = gzip.open
    opened: list[str] = []

    def counting(file, *a, **kw):
        opened.append(str(file))
        return real_open(file, *a, **kw)

    monkeypatch.setattr(gzip, "open", counting)
    list(src.harvest())
    for reg in ("ripe", "afrinic"):
        p = str(tmp_path / "rir_abuse" / f"{reg}.db.gz")
        assert opened.count(p) == 1
    assert sorted(opened) == sorted(
        str(tmp_path / "rir_abuse" / f"{reg}.db.gz") for reg in ("ripe", "afrinic"))


def test_rebuild_count_and_health_record_count(tmp_path):
    src = _write_source(tmp_path)
    n = src.rebuild()
    assert n == _expected_v4()
    assert src.health().record_count == n
    assert src._count6 == 4            # 每文件 2 个 v6 键(范围形 /48 + 前缀形 /32)
    src._reader.close()
    src._reader6.close()
    # LMDB 卫生:同 base 第二实例前先 close;load 读回计数一致
    s2 = RirAbuseSource(data_dir=tmp_path)
    assert s2.load() == n
    s2._reader.close()
    s2._reader6.close()


def test_query_most_specific_hit_and_abstention(tmp_path):
    src = _write_source(tmp_path)
    src.rebuild()
    # 嵌套段:内层 /24 胜外层 /16(最长前缀)
    row = src.query("145.15.7.8")[0][0]  # #575 步 2:[0]=记录载荷,[0][0]=证据 dict
    assert row["abuse_contact"] == "core@ripe.example"
    assert row["extra"]["registry"] == "ripe"
    assert row["extra"]["abuse_c"] == "ACRO15230-RIPE"
    assert row["extra"]["netname"] == "INNER-NET"
    # 外层段命中
    row = src.query("145.15.200.1")[0][0]  # #575 步 2:[0]=记录载荷,[0][0]=证据 dict
    assert row["abuse_contact"] == "abuse@ripe.example"
    assert row["verdict"] == ""       # 弃权拼写:信息位不指控(R17A-1)
    # v6 同链:范围形与 RPSLng 前缀形(RFC 4012,现行 inet6num 标准)双路
    row = src.query("2001:db8:aaaa::1")[0]  # #575 步 2:[0]=记录载荷,[0][0]=证据 dict
    assert row["abuse_contact"] == "abuse@ripe.example"
    row = src.query("2a02:aaaa::1")[0]  # 同上,v6 载荷=单证据 dict
    assert row["abuse_contact"] == "core@ripe.example"
    assert row["extra"]["netname"] == "V6-PFX-NET"
    # afrinic 文件出键且 registry 标注正确
    row = src.query("196.15.0.9")[0][0]  # #575 步 2:[0]=记录载荷,[0][0]=证据 dict
    assert row["abuse_contact"] == "abuse@afrinic.example"
    assert row["extra"]["registry"] == "afrinic"
    src._reader.close()
    src._reader6.close()


def test_query_unresolved_and_uncovered(tmp_path):
    """abuse-c 解不出邮箱(不存在 role / role 无 abuse-mailbox)不产生键;
    未覆盖 IP 返回 {}。"""
    src = _write_source(tmp_path)
    src.rebuild()
    assert src.query("203.0.145.7") == {}    # 指向不存在的 role → 丢
    assert src.query("198.51.145.7") == {}   # role 无 abuse-mailbox → 不进映射
    assert src.query("8.8.8.8") == {}        # 无对象覆盖
    assert src.query("2001:db8::1") == {}    # v6 未覆盖安静
    src._reader.close()
    src._reader6.close()


def test_harvest_unaligned_range_summarizes(tmp_path):
    """非对齐范围展开 = stdlib summarize 真值(对齐快速路等价,dbip_city
    同款断言风格)。"""
    src = _write_source(tmp_path)
    got = {c for c, ev in src.harvest() if c.startswith("192.0.145.")}
    want = {str(n) for n in ipaddress.summarize_address_range(
        ipaddress.IPv4Address("192.0.145.10"),
        ipaddress.IPv4Address("192.0.145.43"))}
    assert got == want


def test_registration_attrs_harvested_verbatim(tmp_path):
    """登记属性增收(abuse-context 批,2026-10-18):外层 /16 行 notify/
    created/last-modified 原样 ISO 串、mnt-by 全值列表(无损,不截断)、
    contact_name = 解析到的 role 对象名;无属性行(内层 /24)五键齐缺
    (宁少算:缺席键不造)。"""
    src = _write_source(tmp_path)
    src.rebuild()
    row = src.query("145.15.200.1")[0][0]  # #575 步 2:[0]=记录载荷,[0][0]=证据 dict
    assert row["extra"]["contact_name"] == "Outer Abuse Role"
    assert row["extra"]["notify"] == "abuse-notify@ripe.example"
    assert row["extra"]["created"] == "2002-06-19T09:53:29Z"      # 原样
    assert row["extra"]["last_modified"] == "2025-02-13T15:47:12Z"
    assert row["extra"]["mnt_by"] == ["RIPE-NCC-HM-MNT", "OUTER-MNT"]  # 全值
    # 无声明属性的行:inetnum 侧四键缺席,既有乘客(registry/abuse_c/
    # netname)不受牵连;contact_name 仍在(角色对象有名,与 inetnum 属性
    # 无关——两路独立解析)
    row = src.query("145.15.7.8")[0][0]  # #575 步 2:[0]=记录载荷,[0][0]=证据 dict
    for k in ("notify", "created", "last_modified", "mnt_by"):
        assert k not in row["extra"]
    assert row["extra"]["contact_name"] == "Inner Abuse Role"
    assert row["extra"]["netname"] == "INNER-NET"
    src._reader.close()
    src._reader6.close()


def test_role_without_name_contact_name_absent_mailbox_survives(tmp_path):
    """role 缺 `role:` 名(真实 dump 存在此形):contact_name 缺席但
    abuse-mailbox 解析存活(乘客缺席不牵连主值,宁少算)。"""
    src = _write_source(tmp_path)
    src.rebuild()
    row = src.query("145.16.0.1")[0][0]  # #575 步 2:[0]=记录载荷,[0][0]=证据 dict
    assert row["abuse_contact"] == "noname@ripe.example"
    assert "contact_name" not in row["extra"]
    src._reader.close()
    src._reader6.close()


def test_download_guard_thin_payload_keeps_old(monkeypatch, tmp_path):
    """守卫 fail-closed:薄载荷(对象计数不足)不替换旧文件;全败 raise。"""
    src = _write_source(tmp_path)      # 先放合法旧文件

    def fake(url, dest, token=None, timeout=None, headers=None):
        with gzip.open(dest, "wt", encoding="utf-8") as f:
            f.write("inetnum: 1.2.3.0 - 1.2.3.255\nabuse-c: X\n")

    monkeypatch.setattr("ipdb._sources.rir_abuse.download_file", fake)
    with pytest.raises(RuntimeError, match="all rir_abuse feeds failed"):
        src.download()
    with gzip.open(tmp_path / "rir_abuse" / "ripe.db.gz", "rt",
                   encoding="utf-8") as f:
        assert "145.15.0.0" in f.read()     # 旧数据保留
    assert not list((tmp_path / "rir_abuse").glob("*.dl"))   # scratch 已清


def test_download_cancel_propagates_not_swallowed(monkeypatch, tmp_path):
    """#923:取消不吃进 except Exception——第一家(ripe)cancel →
    CancelledError 原样抛出(不是 RuntimeError),last_partial_failure
    是本轮 download() 顶部重置后的空表(#880 同轮覆写,这轮清单不落)。"""
    from ipdb._sources._download import CancelledError
    src = _write_source(tmp_path)      # 先放合法旧文件

    def fake(url, dest, token=None, timeout=None, headers=None):
        if "ripe" in url:
            raise CancelledError("cancelled mid-stream")
        with gzip.open(dest, "wt", encoding="utf-8") as f:
            f.write(_AFRINIC_DB)

    monkeypatch.setattr("ipdb._sources.rir_abuse.download_file", fake)
    with pytest.raises(CancelledError):
        src.download()
    assert src.last_partial_failure == []


def test_download_real_failure_then_cancel_keeps_only_real_failure(
        monkeypatch, tmp_path):
    """#924 评审 P2-1(a):先真失败、后取消——第一家(ripe)真挂、
    第二家(afrinic)cancel:CancelledError 原样抛出,清单只含真失败的
    家名(被取消那家不入列),预填的 stale 值不回流(顶部重置钉:
    调度器读不到上一轮家名)。"""
    from ipdb._sources._download import CancelledError
    src = _write_source(tmp_path)
    src.last_partial_failure = ["stale"]

    def fake(url, dest, token=None, timeout=None, headers=None):
        if "ripe" in url:
            raise OSError("network down")
        raise CancelledError("cancelled mid-stream")

    monkeypatch.setattr("ipdb._sources.rir_abuse.download_file", fake)
    with pytest.raises(CancelledError):
        src.download()
    assert src.last_partial_failure == ["ripe"]
    assert src.last_partial_errors == {"ripe": "network down"}


def test_declares_org_name_field_and_authority():
    """类属性快照:fields/authoritative_for 双槽(abuse_contact+org_name);
    descr 永不设槽(extra-only by design)。"""
    assert RirAbuseSource.fields == ("abuse_contact", "org_name")
    assert RirAbuseSource.authoritative_for == ("abuse_contact", "org_name")


def test_org_name_resolved_and_unresolved_rows(tmp_path):
    """⑧ org: 可解析 → org_name 出现 + descr 无损随行(超长原样不截断);
    ⑨ org: 悬空引用 → 只丢 org_name(None 槽被 to_dict 丢),行内
    abuse_contact 仍在(宁少算:整行证据不因单字段缺席而丢)。⑦
    organisation 对象形态经 ORG-NET 解析链隐式钉死。"""
    src = _write_source(tmp_path)
    src.rebuild()
    # ⑧ 可解析
    row = src.query("45.145.0.1")[0][0]  # #575 步 2:[0]=记录载荷,[0][0]=证据 dict
    assert row["org_name"] == "Example Telecom BV"
    assert row["abuse_contact"] == "abuse@ripe.example"
    assert row["extra"]["descr"] == _LONG_DESCR    # 333 字符原样,无损红线
    # ⑨ 悬空引用:org_name 缺席,abuse_contact 存活
    row = src.query("46.145.0.1")[0][0]  # #575 步 2:[0]=记录载荷,[0][0]=证据 dict
    assert "org_name" not in row
    assert row["abuse_contact"] == "core@ripe.example"
    assert "descr" not in row["extra"]
    # afrinic 文件同链同解析(organisation 对象两文件各有)
    row = src.query("45.196.0.1")[0][0]  # #575 步 2:[0]=记录载荷,[0][0]=证据 dict
    assert row["org_name"] == "Example Telecom BV"
    assert row["extra"]["registry"] == "afrinic"
    src._reader.close()
    src._reader6.close()


def test_descr_only_and_org_only_rows_produce_no_key(tmp_path):
    """⑩ 语义钉死(计划歧义裁决):键空间准入仍由 abuse-c 解析驱动
    (现状语义不变,宁少算/no-bloat)——descr 仅随行、org 仅解析,
    均不独立产键;纯 descr 行与 org-only 行都不出键。"""
    src = _write_source(tmp_path)
    src.rebuild()
    assert src.query("203.0.145.242") == {}   # bare descr,无 abuse-c 无 org
    assert src.query("203.0.145.252") == {}   # org 可解析但无 abuse-c
    src._reader.close()
    src._reader6.close()


def test_org_name_full_chain_to_merged_field(monkeypatch, tmp_path):
    """rebuild→query→merge 全链(Task 1 读路径 × 本源真产数据):源行
    org_name 经 SCALAR_SLOTS 收集 → NamingAuthority → LookupResult
    (单证人 conf=85/authority,abuse_contact 同链同证)。"""
    src = _write_source(tmp_path)
    src.rebuild()
    from ipdb import _registry
    import ipdb._merge as _merge
    _registry.install_sources([src])
    _registry.set_disabled(set())
    monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"rir_abuse": 0.85})
    lr = _registry.lookup("45.145.0.1")
    assert lr.org_name.value == "Example Telecom BV"
    assert lr.org_name.confidence == 85          # int(0.85*100+0.5)
    assert lr.org_name.algorithm == "authority"
    assert lr.org_name.sources[0].source == "rir_abuse"
    assert lr.abuse_contact.value == "abuse@ripe.example"
    src._reader.close()
    src._reader6.close()


def test_apnic_two_phase_shards_produce_keys(tmp_path):
    """APNIC 四分片两段式(#744 C7,2026-12-06):role/organisation 独立
    文件建句柄表,inetnum/inet6num 后扫产键。链路钉:abuse-c → role
    的 abuse-mailbox;org: 可解析 → org_name;org: 悬空只丢 org_name
    保留行;坏 abuse-c(不存在 role)的行不入键空间;v6 前缀形同链;
    registry 标注 = "apnic"。"""
    src = _write_source(tmp_path)
    _write_apnic_files(tmp_path)
    src.rebuild()
    # 可解析链:abuse_contact + org_name 双值 + registry=apnic
    row = src.query("203.10.0.1")[0][0]  # #575 步 2
    assert row["abuse_contact"] == "abuse1@apnic.example"
    assert row["org_name"] == "Apnic Example Org Ltd"
    assert row["extra"]["registry"] == "apnic"
    assert row["extra"]["abuse_c"] == "AR1-AP"
    # org: 悬空引用:abuse_contact 存活,org_name 缺席(宁少算)
    row = src.query("203.10.1.1")[0][0]
    assert row["abuse_contact"] == "abuse2@apnic.example"
    assert "org_name" not in row
    # 坏 abuse-c:不入键空间(准入仍由 abuse-c 解析驱动)
    assert src.query("203.10.2.1") == {}
    # v6 前缀形(RFC 4012)经 inet6num 分片同链(网段选在 ripe 夹具
    # /48 之外,避免嵌套多证据返回 list 形)
    row = src.query("2001:db8:cccc::1")[0]
    assert row["abuse_contact"] == "abuse2@apnic.example"
    assert row["extra"]["netname"] == "APNIC-V6-NET"
    src._reader.close()
    src._reader6.close()


def test_apnic_scan_order_fixed_and_arrival_order_irrelevant(
        monkeypatch, tmp_path):
    """两段式顺序钉(#744 C7):①实现不依赖文件到达序——倒序落盘
    (net 分片先写)后键照常产出;②扫描序钉死 = contact 分片先于
    net 分片(删句柄预扫/换序的变异在此变红):gzip.open 实调序里
    role/organisation 必须在 inetnum/inet6num 之前(stdlib 公有名
    monkeypatch,同 test_harvest_opens_each_dump_once 风格)。"""
    src = _write_source(tmp_path)
    _write_apnic_files(tmp_path, order=("inet6num", "inetnum",
                                        "organisation", "role"))
    real_open = gzip.open
    opened: list[str] = []

    def counting(file, *a, **kw):
        opened.append(str(file))
        return real_open(file, *a, **kw)

    monkeypatch.setattr(gzip, "open", counting)
    keys = [c for c, _ in src.harvest() if c.startswith("203.10.0.")]
    assert "203.10.0.0/24" in keys        # 倒序落盘下解析链仍通
    d = tmp_path / "rir_abuse"

    def idx(name):
        return opened.index(str(d / name))

    assert idx("apnic.db.role.gz") < idx("apnic.db.inetnum.gz")
    assert idx("apnic.db.organisation.gz") < idx("apnic.db.inetnum.gz")
    assert idx("apnic.db.role.gz") < idx("apnic.db.inet6num.gz")
    assert idx("apnic.db.organisation.gz") < idx("apnic.db.inet6num.gz")


def test_download_apnic_thin_inetnum_keeps_old(monkeypatch, tmp_path):
    """计数下限 fail-closed(#744 C7):apnic.db.inetnum 对象数不足
    (< 500,000)→ 该分片不替换旧文件、记 last_partial_failure;
    其余分片薄载荷同样过不了各自下限 → 全败 raise。scratch 已清。"""
    src = _write_source(tmp_path)          # ripe/afrinic 旧文件在
    _write_apnic_files(tmp_path)           # apnic 旧文件在

    def fake(url, dest, token=None, timeout=None, headers=None):
        with gzip.open(dest, "wt", encoding="utf-8") as f:
            f.write("inetnum: 1.2.3.0 - 1.2.3.255\nabuse-c: X\n")

    monkeypatch.setattr("ipdb._sources.rir_abuse.download_file", fake)
    with pytest.raises(RuntimeError, match="all rir_abuse feeds failed"):
        src.download()
    assert "apnic.db.inetnum" in src.last_partial_failure
    assert src.last_partial_errors["apnic.db.inetnum"]       # 真因落卷(#880)
    with gzip.open(tmp_path / "rir_abuse" / "apnic.db.inetnum.gz", "rt",
                   encoding="utf-8") as f:
        assert "203.10.0.0" in f.read()    # 旧分片数据保留
    assert not list((tmp_path / "rir_abuse").glob("*.dl"))   # scratch 已清


def test_ripe_path_unchanged_without_apnic(tmp_path):
    """RIPE/AFRINIC 单文件路径不变钉(#744 C7):无 apnic 分片文件时
    harvest 产键数与改前完全一致(v4 = _expected_v4(),v6 = 每文件 2 键
    × 2 文件),且无 registry=apnic 的行。"""
    src = _write_source(tmp_path)
    got = list(src.harvest())
    assert len(got) == _expected_v4() + 4
    assert all(ev.extra.get("registry") in ("ripe", "afrinic")
               for _, ev in got)


def test_net_rows_spill_roundtrip_and_cleanup(tmp_path):
    """落盘兜底钉(C7 实测,2026-12-06):单文件缓冲行超 _NET_SPILL_ROWS
    → 改写 <file>.nets.tmp(JSON lines,orjson 往返)产键段流式读回,
    产出条数/内容与行序不变(头部内存行不丢,行序 = 扫描序);临时
    文件扫描期存在、正常扫完即清;半途弃流(GeneratorExit)同样清。
    不打私有名 patch(#557 基线只能降):夹具真造 _NET_SPILL_ROWS+1
    个对齐 /24 网段,实打实触发落盘。"""
    import ipdb._sources.rir_abuse as mod
    n = mod._NET_SPILL_ROWS + 1
    d = tmp_path / "rir_abuse"
    d.mkdir(parents=True)
    # 第 i 个对齐 /24 的起址 = 0x0A000000 + i*256(十进制位运算出合法点分)
    base = [str(ipaddress.ip_address(0x0A000000 + i * 256)) for i in range(n)]
    rows = [f"inetnum:        {b} - {b.rsplit('.', 1)[0]}.255\n"
            f"netname:        SPILL-{i}\n"
            f"abuse-c:        H1\n" for i, b in enumerate(base)]
    text = ("role:           SPILL ROLE\nnic-hdl:        H1\n"
            "abuse-mailbox:  spill@ripe.example\n\n" + "\n".join(rows))
    with gzip.open(d / "ripe.db.gz", "wt", encoding="utf-8") as f:
        f.write(text)

    src = RirAbuseSource(data_dir=tmp_path)
    gen = src.harvest()
    first_cidr, first_ev = next(gen)
    # 首键产出 = 头部内存行(第 0 行)先出,此时缓冲已落盘
    assert first_cidr == "10.0.0.0/24"
    assert first_ev.abuse_contact == "spill@ripe.example"
    assert first_ev.extra["netname"] == "SPILL-0"
    tmp_files = list(d.glob("*.nets.tmp"))
    assert len(tmp_files) == 1 and tmp_files[0].name == "ripe.db.gz.nets.tmp"
    rest = list(gen)
    assert len(rest) == n - 1                # 每行恰一 CIDR,一行不丢
    assert rest[-1][0] == base[-1] + "/24"
    assert rest[-1][1].extra["netname"] == f"SPILL-{n - 1}"
    assert not list(d.glob("*.nets.tmp"))   # 扫完即清
    src._reader.close() if src._reader is not None else None

    # 半途弃流:close() 在 yield 点注入 GeneratorExit,finally 兜底清理
    gen = RirAbuseSource(data_dir=tmp_path).harvest()
    next(gen)
    gen.close()
    assert not list(d.glob("*.nets.tmp"))
