"""rir_abuse 源测试(RIR 注册库 abuse contact,类 3 所有权与联系;2026-10-18
重扫批第 1 名交接件,docs/research/2026-10-18-rdns-abuse-contact-rescan.md)。"""
import gzip
import ipaddress

import pytest

from ipdb._sources.rir_abuse import RirAbuseSource, admit_abuse_row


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


def test_harvest_opens_each_dump_twice_two_passes(monkeypatch, tmp_path):
    """两遍制的结构钉子(#1978:替代 #902 的「每份恰一次」钉子——两遍制
    每份 dump 恰 gzip.open 两次,第一遍建联系人表、第二遍边扫边产键;
    顺序 = ripe、ripe、afrinic、afrinic。stdlib 公有名 monkeypatch,
    不添 setattr 面)。"""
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
        assert opened.count(p) == 2
    assert opened == [str(tmp_path / "rir_abuse" / f"{reg}.db.gz")
                      for reg in ("ripe", "ripe", "afrinic", "afrinic")]


def test_harvest_memory_flat_in_net_rows(monkeypatch, tmp_path):
    """缓冲不随网段行数线性增长(#1978 设计稿 §6.5 T2;原型读数
    t2_probe.out:缓冲版峰值 20.1 MiB,两遍版 0.32 MiB,线 8 MiB 两边
    都离得远)。合成 50,000 个带 abuse-c 的 /24,role 对象放文件最末
    (这正是需要两遍的原因),只消费产出不保存,tracemalloc 量峰值。"""
    import tracemalloc

    d = tmp_path / "rir_abuse"
    d.mkdir(parents=True)
    n_nets = 50_000
    with gzip.open(d / "ripe.db.gz", "wt", encoding="utf-8") as f:
        for i in range(n_nets):
            o = i % 256
            base3 = 10 + (i // 256) % 170      # 10.0-169.x,避开与 role 段撞
            f.write(f"inetnum:        {base3}.{o}.0.0 - {base3}.{o}.0.255\n"
                    f"netname:        NET-{i}\n"
                    "mnt-by:         RIPE-NCC-HM-MNT\n"
                    "abuse-c:        ROLE-1\n\n")
        f.write("role:           Sole Role\n"
                "nic-hdl:        ROLE-1\n"
                "abuse-mailbox:  abuse@ripe.example\n\n")
    with gzip.open(d / "afrinic.db.gz", "wt", encoding="utf-8") as f:
        f.write("% empty afrinic\n")
    src = RirAbuseSource(data_dir=tmp_path)
    tracemalloc.start()
    rows = [cidr for cidr, _ev in src.harvest()]
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert len(rows) == n_nets
    assert peak < 8 * 1024 * 1024


def test_harvest_yields_in_file_order(tmp_path):
    """产键顺序 = 文件序(#1978 设计稿 §6.5 T3:收尾重写不改键序,但
    载荷编号按首见分配——换序后文件字节就变,本钉子守「不换序」;
    两遍制必须与缓冲版同序)。文件里网段按键值倒序排。"""
    d = tmp_path / "rir_abuse"
    d.mkdir(parents=True)
    with gzip.open(d / "ripe.db.gz", "wt", encoding="utf-8") as f:
        f.write("inetnum:        10.0.9.0 - 10.0.9.255\n"
                "netname:        LATER-NET\n"
                "abuse-c:        ROLE-1\n\n"
                "inetnum:        10.0.0.0 - 10.0.0.255\n"
                "netname:        EARLY-NET\n"
                "abuse-c:        ROLE-1\n\n"
                "role:           Sole Role\n"
                "nic-hdl:        ROLE-1\n"
                "abuse-mailbox:  abuse@ripe.example\n\n")
    with gzip.open(d / "afrinic.db.gz", "wt", encoding="utf-8") as f:
        f.write("% empty afrinic\n")
    src = RirAbuseSource(data_dir=tmp_path)
    cidrs = [c for c, _ev in src.harvest()]
    assert cidrs == ["10.0.9.0/24", "10.0.0.0/24"]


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


def _apnic_like_dump(masked: bool, n_nets: int = 1_001) -> str:
    """过得了对象数下限的合成 dump(afrinic 下限 1,000):n_nets 个带 abuse-c
    的网段 + 3 个 role,邮箱全打码或全真实。C7 撤回后立的打码守卫用例夹具。"""
    parts = ["% synthetic dump\n"]
    for i in range(n_nets):
        a, b = i // 256, i % 256
        parts.append(f"inetnum:        197.{a}.{b}.0 - 197.{a}.{b}.255\n"
                     "abuse-c:        MASKED-AP\n\n")
    for hdl in ("MASKED-AP", "SECOND-AP", "THIRD-AP"):
        mbox = "********" if masked else f"abuse@{hdl.lower()}.example"
        parts.append(f"role:           abuse\nnic-hdl:        {hdl}\n"
                     f"abuse-mailbox:  {mbox}\n\n")
    return "".join(parts)


def test_download_guard_masked_mailboxes_keep_old(monkeypatch, tmp_path):
    """C7 撤回后立(2026-12-06):APNIC 公开镜像 abuse-mailbox 100% 打码,
    属性在场但内容是假值——对象数够、role 数够也不能放行,否则 ~90 万条
    abuse_contact="********" 灌进单证人权威槽。守卫:打码占多数 → 这家
    按失败处理、旧文件保留;全败才 raise。"""
    src = _write_source(tmp_path)      # 先放合法旧文件

    def fake(url, dest, token=None, timeout=None, headers=None):
        if "afrinic" in url:
            text = _apnic_like_dump(masked=True)
        else:
            text = "inetnum: 1.2.3.0 - 1.2.3.255\nabuse-c: X\n"   # 薄载荷
        with gzip.open(dest, "wt", encoding="utf-8") as f:
            f.write(text)

    monkeypatch.setattr("ipdb._sources.rir_abuse.download_file", fake)
    with pytest.raises(RuntimeError, match="all rir_abuse feeds failed"):
        src.download()
    assert "masked" in src.last_partial_errors["afrinic"]
    with gzip.open(tmp_path / "rir_abuse" / "afrinic.db.gz", "rt",
                   encoding="utf-8") as f:
        assert "bbbb" in f.read()          # 旧数据保留,打码件没落地
    assert not list((tmp_path / "rir_abuse").glob("*.dl"))


def test_download_real_mailboxes_pass_guard(monkeypatch, tmp_path):
    """对照腿:同样的合成 dump、邮箱真实 → 这家正常落地(另一家薄载荷照旧
    只记部分失败,不 raise)。钉住守卫不会把真数据一起拦掉。"""
    src = _write_source(tmp_path)

    def fake(url, dest, token=None, timeout=None, headers=None):
        if "afrinic" in url:
            text = _apnic_like_dump(masked=False)
        else:
            text = "inetnum: 1.2.3.0 - 1.2.3.255\nabuse-c: X\n"
        with gzip.open(dest, "wt", encoding="utf-8") as f:
            f.write(text)

    monkeypatch.setattr("ipdb._sources.rir_abuse.download_file", fake)
    src.download()                        # 不 raise
    assert src.last_partial_failure == ["ripe"]
    with gzip.open(tmp_path / "rir_abuse" / "afrinic.db.gz", "rt",
                   encoding="utf-8") as f:
        assert "197.0.0.0" in f.read()    # 新数据落地


def test_mailbox_masked_all_star_local_part_or_no_at():
    """#953(2026-12-07 收紧):打码 = 无 @,或 local-part 全由 "*" 组成。
    原「含 * 即打码」误杀带引号 local-part 的真邮箱(RIPE role
    AR19875-RIPE,`#949` 票 1 字节级一致门发现),本票钉住真邮箱不再判
    打码;无 @ 仍判打码是 APNIC 真文件读数的依据(公开镜像 18,692 条
    abuse-mailbox 全是无 @ 的 "********",见主会话裁 A' 2026-12-07)。
    守卫分工(#944/#949 裁 A):打码守卫只在 download 侧 `_count_objects`
    比例腿(test_download_guard_masked_mailboxes_keep_old,保持不变),
    准入层不查打码。"""
    from ipdb._sources.rir_abuse import _mailbox_masked
    assert _mailbox_masked("********@apnic.net")   # 全星 local-part
    assert _mailbox_masked("********")             # 无 @:APNIC 实际形状,读数不许漂
    assert _mailbox_masked("")                     # 空串:无 @ 同律
    assert not _mailbox_masked(
        '"r:[/r/]*4;e\'*&m\'"@fenix.international')  # 真邮箱(quoted-string,含 *)
    assert not _mailbox_masked("a*b@x")            # 普通 local-part 含 *
    assert not _mailbox_masked('"a*b"@x')           # 引号 local-part 含 *
    assert not _mailbox_masked("* * *@x")          # 星号夹空白 ≠ 全星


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


def test_admit_abuse_row_missing_abuse_c_returns_none():
    """分支钉子①:行缺 abuse-c(或空)→ None,不产键(#949 票 1;
    这正是 rir_org 后票要收的行,互补规则的边界)。"""
    assert admit_abuse_row(abuse_c=None, roles={"AR-1": ("a@b.example", "R")}) is None
    assert admit_abuse_row(abuse_c="", roles={"AR-1": ("a@b.example", "R")}) is None


def test_admit_abuse_row_dangling_reference_returns_none():
    """分支钉子②:abuse-c 引用悬空(nic-hdl 不在 role 表)→ None
    (宁少算:解不出丢对象不造槽)。"""
    assert admit_abuse_row(abuse_c="NOBODY-RIPE",
                           roles={"AR-1": ("a@b.example", "R")}) is None
    assert admit_abuse_row(abuse_c="NOBODY-RIPE", roles={}) is None


def test_admit_abuse_row_masked_role_still_admitted():
    """分支钉子③(反直觉钉,故意钉现状):引用解出的邮箱即使是打码
    占位形状(如 APNIC 镜像的 "********"),准入层也照收——打码守卫
    只在 download 侧(#944,半数以上打码 → 整家保留旧文件),准入层
    不查 _mailbox_masked(#949 票 1 裁 A:字节级一致硬门;实测 RIPE
    AR19875-RIPE 的真邮箱含字面 * 字符,「含 * 即打码」启发式会误杀)。"""
    roles = {"AR-MASK": ("********", "Masked Role")}
    assert admit_abuse_row(abuse_c="AR-MASK", roles=roles) == "********"
    assert admit_abuse_row(
        abuse_c="AR19875-RIPE",
        roles={"AR19875-RIPE": (
            '"r:[/r/]*4;e\'*&m\'"@fenix.international', "Abuse-C Role")}) \
        == '"r:[/r/]*4;e\'*&m\'"@fenix.international'


def test_admit_abuse_row_resolvable_returns_mailbox():
    """分支钉子④:正常引用 → 返回邮箱本体(纯函数,无 IO;role 名
    缺席 None 不影响准入)。"""
    assert admit_abuse_row(
        abuse_c="AR-1",
        roles={"AR-1": ("abuse@ripe.example", "Abuse Role")}) \
        == "abuse@ripe.example"
    assert admit_abuse_row(abuse_c="AR-2",
                           roles={"AR-2": ("a@b.example", None)}) \
        == "a@b.example"


def test_admit_abuse_row_org_only_row_not_admitted():
    """分支钉子⑤(互补规则钉子,设计稿 §3):同一函数对「有 org、
    无 abuse-c」的行返回 None——rir_abuse 不收,正是 rir_org 后票要收
    的行;两源共用本判断,防止任何一方改准入后出现回声或空白。"""
    roles = {"AR-1": ("a@b.example", "R")}
    assert admit_abuse_row(abuse_c=None, roles=roles) is None
    assert admit_abuse_row(abuse_c="AR-1", roles=roles) == "a@b.example"
