# backend/tests/eval/test_face_compare.py
"""#1674 PR-C(design §3 步 4 / §9;所有者 2026-12-21 裁 §6 问题 3):月轮双面对照腿(face_compare)的
接口面钉子。假源不带 LMDB:other 分布走 sample_source_ips 的两面读法 +
query 桩;键集走 keysets._source_ips 两面读法;JSON schema 逐键钉住
(键只增不改义)。"""
import json
import random

from ipdb._eval.face_compare import SCHEMA, compare_source, run_face_compare


class _FakeSource:
    """假源:._path 原始文件(正则面读它)+ member_networks()(解析
    器面按入库行口径)+ query 桩(逐 IP 回指控载荷)。"""
    def __init__(self, name, path, nets, ctypes):
        self.name = name
        self._path = path
        self._nets = list(nets)
        self._ctypes = dict(ctypes)

    def member_networks(self):
        yield from self._nets

    def query(self, ip):
        ct = self._ctypes.get(ip)
        if ct is None:
            return []
        return [{"classification_type": ct}]


def _make_source(tmp_path, name="fc"):
    raw = tmp_path / "feed.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\nhttp://9.9.9.9/p\n")
    return _FakeSource(name, raw, ["1.2.3.4/32", "5.6.7.8/32"],
                       {"1.2.3.4": "blacklist", "5.6.7.8": "c2-server"})


def test_compare_source_both_faces(tmp_path):
    """other 分布与键集两面各一份;解析器面不含 url 行主机、正则面含
    (design §9 对照应见到的差);键集差 = 正则独有 1(9.9.9.9)。"""
    src = _make_source(tmp_path)
    row = compare_source(src)
    assert row["status"] == ""
    # other 分布:解析器面样本 = {1.2.3.4, 5.6.7.8};正则面样本含
    # 9.9.9.9(源对它无指控 → 计入 blacklist 桶,metrics 同口径)。
    assert row["other_parser"] == {"blacklist": 1, "c2-server": 1}
    assert row["other_regex"]["blacklist"] == 2
    assert row["other_regex"]["c2-server"] == 1
    # 键集:解析器面 2,正则面 3;差 = 正则独有 1、解析器独有 0。
    assert row["keyset_parser"] == 2
    assert row["keyset_regex"] == 3
    assert row["keyset_parser_only"] == 0
    assert row["keyset_regex_only"] == 1
    # 对照采样可复算:同源重跑逐字相同(固定种子)。
    assert compare_source(src) == row


def test_compare_source_skip_no_raw(tmp_path):
    """无原始件 → SKIP 不给数(没证据不冒充空证据);解析器面
    OSError(member_probe_ips 契约)同口径 SKIP。"""
    row = compare_source(_FakeSource("nogood", tmp_path / "nope.txt",
                                     [], {}))
    assert row["status"].startswith("SKIP")
    assert "other_parser" not in row and "keyset_parser" not in row

    class _Raising:
        name = "raising"
        _path = tmp_path / "raw.txt"   # 原始件在场 → 过 None 检查,解析器面才走 OSError 路

        def member_networks(self):
            raise OSError("missing")

        def query(self, ip):
            return []          # 正则面样本会走到查询;桩回空
    (tmp_path / "raw.txt").write_text("1.2.3.4\n")
    row2 = compare_source(_Raising())
    assert row2["status"].startswith("SKIP(OSError")

def test_compare_source_skip_not_implemented(tmp_path):
    """无 harvest 面(notImplementedError:caida_asorg 类无 CIDR 的 ASN
    源,基类默认 member_networks 走 _harvest_checked 抛 NotImplementedError,
    2026-12-21 冒烟判例)同口径 SKIP——单源读不出不把整条对照腿崩掉。"""
    class _NoHarvest:
        name = "noharvest"
        _path = tmp_path / "raw.txt"   # 原始件在场 → 过 None 检查

        def member_networks(self):
            raise NotImplementedError

        def query(self, ip):
            return []
    (tmp_path / "raw.txt").write_text("1.2.3.4\n")
    row = compare_source(_NoHarvest())
    assert row["status"].startswith("SKIP(NotImplementedError")
    assert "other_parser" not in row and "keyset_parser" not in row


def test_run_face_compare_json_schema(tmp_path):
    """JSON 形状钉住(#1674 测试项 3:schema 版本化 + generated_utc +
    n_sources/n_skip + sources 逐源行;SKIP 源只带 status)。"""
    good = _make_source(tmp_path, "good")
    bad = _FakeSource("noasset", tmp_path / "nope.txt", [], {})
    out = run_face_compare([good, bad], tmp_path / "out" / "fc.json",
                           now=1765000000)
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["schema"] == SCHEMA == "face-compare/1"
    assert doc["generated_utc"] == "2025-12-06T05:46:40+00:00"
    assert doc["n_sources"] == 2 and doc["n_skip"] == 1
    assert set(doc["sources"]) == {"good", "noasset"}
    assert set(doc["sources"]["good"]) == {
        "source", "status", "other_parser", "other_regex",
        "keyset_parser", "keyset_regex",
        "keyset_parser_only", "keyset_regex_only"}
    assert set(doc["sources"]["noasset"]) == {"source", "status"}
    # 固定时钟重跑逐字节一致(可复算)。
    out2 = run_face_compare([good, bad], tmp_path / "out2" / "fc.json",
                            now=1765000000)
    assert out2.read_bytes() == out.read_bytes()
