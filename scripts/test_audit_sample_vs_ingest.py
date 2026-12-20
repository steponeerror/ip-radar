"""scripts/audit_sample_vs_ingest.py 单测(#1569,#1506 拆票 T0)。

跑法(工作树根,主检出 backend venv 解释器):
    cd .worktrees/1569-audit-1506-t0 && <venv-python> -m pytest -q \
        scripts/test_audit_sample_vs_ingest.py

钉什么:
- 合成小 CSV 源:指示符列 3 个地址、parse_row 只收 2 个 → 踩空 1
  (工单验收的合成用例);
- 变异自证:把解析器面换成正则面(= 「解析器调用换成正则」的变异,
  工单验收 M1)→ 踩空全 0,audit 断言红;故 test_missing_only_via_parser
  与 test_parser_face_differs_from_regex 同时钉住「踩空必须来自真解析器」。
- coverage_index / miss_count 的网段覆盖语义:同一 /24 内地址不踩空,
  /24 外踩空。
- ip_rows=False 的源直接判「仅键源」,s_count = 正则面误抓数,不进踩空
  (#1577 评审 P2-1);harvest 车道 ip_network 失败的 cidr 计数不静默丢
  (#1577 评审 P2-3);_data_files() 滤掉 .lmdb 后为空的源判「未对齐」
  而不是 worker 崩(a40477b5a 的 guard,#1577 评审 P2-2 合成钉)。
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "backend"))

import audit_sample_vs_ingest as audit  # noqa: E402

from ipdb._sources._base import CsvSource  # noqa: E402

FILENAME = "audit_tiny.csv"
MEMBERS = {"1.2.3.4", "5.6.7.8"}      # 解析器面(parse_row 真收的)
NOT_MEMBERS = "9.9.9.9"               # 只被正则面抓到 → 踩空


class _TinyCsv(CsvSource):
    name = "audit_tiny"
    url = ""
    url_exempt = True
    filename = FILENAME
    fields = ("is_malicious",)
    category = "threat"

    def parse_row(self, row):
        ip = (row[0] or "").strip()
        return {"_ip": ip} if ip in MEMBERS else None


@pytest.fixture()
def tiny_source(tmp_path):
    (tmp_path / FILENAME).write_text(
        "ip,type\n1.2.3.4,scan\n5.6.7.8,scan\n9.9.9.9,scan\n")
    return _TinyCsv(data_dir=tmp_path)


def test_synthetic_miss_is_one(tiny_source):
    # 正则面 3 个地址(指示符列全收)、解析器面 2 个 → 踩空 1
    s_ips, _stats = audit.regex_face(tiny_source)
    assert s_ips == MEMBERS | {NOT_MEMBERS}
    _family, nets, reason, _unparseable = audit.parser_face(tiny_source)
    assert reason is None
    import ipaddress
    assert nets == {str(ipaddress.ip_network(f"{ip}/32")) for ip in MEMBERS}
    cov = audit.coverage_index(nets)
    assert audit.miss_count(s_ips, cov) == 1


def test_parser_face_differs_from_regex(tiny_source):
    """钉住「解析器面 ≠ 正则面」:变异(解析器调用换成正则)会让本测试
    与 test_synthetic_miss_is_one 双双红 —— 踩空数只能来自真解析器。"""
    _f, nets, _r, _u = audit.parser_face(tiny_source)
    s_ips, _ = audit.regex_face(tiny_source)
    assert len(nets) < len(s_ips)


def test_mutation_regex_as_parser_yields_zero_miss(tiny_source):
    """变异演示:面全走正则 → 踩空 0。这不是通过用例,而是钉住
    「audit 的踩空语义对解析器面敏感」(工单验收 M1 的守卫)。"""
    s_ips, _ = audit.regex_face(tiny_source)
    cov = audit.coverage_index(s_ips)   # 变异:解析器面 ← 正则面
    assert audit.miss_count(s_ips, cov) == 0


def test_coverage_cidr_contains_member():
    cov = audit.coverage_index({"10.0.0.0/24"})
    assert audit.miss_count({"10.0.0.7"}, cov) == 0
    assert audit.miss_count({"10.0.1.7"}, cov) == 1


def test_harvest_unparseable_cidr_counted():
    """harvest 车道 ip_network 失败的 cidr 要计数(#1577 评审 P2-3):
    跳过必须计数,不静默丢。"""
    import ipdb._source_base as sb

    class _BadCidr(sb.Source):
        name = "audit_bad_cidr"
        infra_noise_filter = None

        def __init__(self):
            pass

        def harvest(self):
            yield "1.2.3.0/24", {}
            yield "not-a-cidr", {}
            yield "10.0.0.0/99", {}

    _f, nets, reason, unparseable = audit.parser_face(_BadCidr())
    assert reason is None
    assert nets == {"1.2.3.0/24"}
    assert unparseable == 2


def test_ip_rows_false_is_key_only(tmp_path, monkeypatch):
    """声明 ip_rows=False 的源(域名/哈希键源)直接判「仅键源」,
    s_count = 正则面误抓数,不进踩空占比排序(#1577 评审 P2-1)。"""

    class _KeyOnly(_TinyCsv):
        name = "audit_keyonly"
        ip_rows = False
        has_keys = True          # 类创建守卫:ip_rows=False 必须 has_keys
        key_types = ("domain",)  # 同上(#1371 同有同无)

    (tmp_path / FILENAME).write_text(
        "ip,type\n1.2.3.4,scan\n9.9.9.9,scan\n")
    src = _KeyOnly(data_dir=tmp_path)
    import ipdb._registry as reg
    monkeypatch.setattr(reg, "_discover_sources", lambda _dd: [src])
    res = audit.audit_one("audit_keyonly", tmp_path)
    assert res["status"] == "key-only"
    assert res["s_count"] == 2
    assert "miss_ratio" not in res


def test_empty_data_files_after_lmdb_filter_is_unaligned(tmp_path,
                                                         monkeypatch):
    """_data_files() 滤掉 .lmdb 后为空的源(如 vps_providers 的 lmdb-only
    布局)判「未对齐」,worker 不崩(a40477b5a 的 guard,#1577 评审 P2-2)。"""

    class _LmdbOnly(_TinyCsv):
        name = "audit_lmdbonly"

        def rebuild(self):
            raise AssertionError("自写 rebuild 模块(本测试文件)→ 先判 unaligned")

        def _data_files(self):
            return [tmp_path / "audit_lmdbonly.lmdb"]

    src = _LmdbOnly(data_dir=tmp_path)
    import ipdb._registry as reg
    monkeypatch.setattr(reg, "_discover_sources", lambda _dd: [src])
    res = audit.audit_one("audit_lmdbonly", tmp_path)
    assert res["status"] == "unaligned"
    assert "自写 rebuild" in res["reason"]


def test_regex_face_honors_exclude_rows(tmp_path):
    """#1536 评审 P1-2:regex_face 与 corpus.sample_source_ips 同一口径
    传 exclude_rows —— 声明行不进审计的正则面(否则 artex 会报假踩空)。"""
    (tmp_path / FILENAME).write_text(
        "ip,tier\n1.2.3.4,scan\n5.6.7.8,compromised\n9.9.9.9,scan\n")
    src = _TinyCsv(data_dir=tmp_path)
    src.exclude_rows = {"tier": frozenset({"compromised"})}
    s_ips, stats = audit.regex_face(src)
    assert s_ips == {"1.2.3.4", NOT_MEMBERS}  # compromised 行整行出局
    assert stats["excluded_rows"] == 1
