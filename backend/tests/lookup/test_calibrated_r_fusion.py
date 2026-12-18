"""DM-1 声明 r 生效:lookup 的 threat 观测改表优先(SOURCE_RELIABILITY,
含 _calibrated.json 运行时覆盖)→ 校准后 details.r 与融合置信度即时反映;
表未收录的源回落 payload/class attr 旧链(无校准文件 = 零漂移)。

单源 conf = r 公理(_logodds 断言路径,无背景质量)给本文件精确钉子:
新鲜单源 r=0.70 → conf 70;r=0.01 → conf 1。
"""
import json
from datetime import datetime, timezone, timedelta

import pytest

import ipdb._registry as reg
from ipdb._merge import SOURCE_RELIABILITY
from ipdb._types import SourceHealth


class FakeThreatSource:
    """最小 threat 假源:新鲜证据(first_seen=now,无衰减),r 走 attr。"""

    name: str
    fields = ("is_malicious",)
    authoritative_for = ()

    def __init__(self, name, reliability=0.70, *, classification_type="blacklist",
                 per_row_reliability=False, payload_reliability=None):
        self.name = name
        self.reliability = reliability
        self.per_row_reliability = per_row_reliability   # #1349 R1 开关
        self._data = {
            "classification_type": classification_type,
            "verdict": "malicious",
            "first_seen": datetime.now(timezone.utc).isoformat(),
        }
        if payload_reliability is not None:
            self._data["reliability"] = payload_reliability

    def query(self, ip):
        return self._data

    def health(self):
        return SourceHealth(name=self.name, loaded=True, record_count=1,
                            last_updated=None, is_stale=False)


@pytest.fixture(autouse=True)
def _restore_reliability():
    # 全局 dict 污染防护:每条用例前后快照还原(同 test_calibrated_loader)
    snap = dict(SOURCE_RELIABILITY)
    yield
    SOURCE_RELIABILITY.clear()
    SOURCE_RELIABILITY.update(snap)


def _lookup_with(source):
    import pytest as _pytest
    mp = _pytest.MonkeyPatch()
    mp.setattr(reg, "default",
            reg.Registry(sources=[source]))   # #556 9b:C 类口径:换缺省实例(整表注入),undo 还原
    try:
        return reg.lookup("1.2.3.4")
    finally:
        mp.undo()


def test_calibrated_r_drives_threat_details_and_confidence(tmp_path):
    """DM-1:注入 _calibrated.json(dshield 0.7→0.01)→ lookup 的
    details.r == 0.01、conf == 1(而非 class attr 0.70 的 conf 70)。"""
    f = tmp_path / "_calibrated.json"
    f.write_text(json.dumps({"dshield": {"default": 0.01}}))
    reg._apply_calibrated(f)
    assert SOURCE_RELIABILITY["dshield"] == 0.01

    r = _lookup_with(FakeThreatSource("dshield", reliability=0.70))
    ca = r.classifications["blacklist"]
    assert ca.details[0]["reliability"] == 0.01
    assert ca.confidence == 1            # 单源 conf = r(0.01)
    assert ca.sources[0].reliability == 0.01


def test_no_calibrated_file_zero_drift():
    """无校准文件:表值 == class attr(注册表灌装),输出与改前
    payload/attr 旧链逐位一致——details.r == attr、conf == r×100。"""
    SOURCE_RELIABILITY["dshield"] = 0.70     # registry 导入态(表=attr)
    r = _lookup_with(FakeThreatSource("dshield", reliability=0.70))
    ca = r.classifications["blacklist"]
    assert ca.details[0]["reliability"] == 0.70
    assert ca.confidence == 70               # 旧链(payload 缺键→attr)同值


def test_table_miss_falls_back_to_payload_then_attr():
    """表未收录(测试假源等未注册名)→ payload/class attr 旧链兜底。"""
    SOURCE_RELIABILITY.pop("zz_unregistered", None)
    r = _lookup_with(FakeThreatSource("zz_unregistered", reliability=0.60))
    ca = r.classifications["blacklist"]
    assert ca.details[0]["reliability"] == 0.60
    assert ca.confidence == 60


def test_freshness_decay_uses_calibrated_r(tmp_path):
    """衰减链路也吃表值:r=0.01 且 first_seen 30d → 系数按 0.01 衰减,
    conf 远低于按 0.70 计算的旧输出(融合权重即时生效的直接证据)。"""
    f = tmp_path / "_calibrated.json"
    f.write_text(json.dumps({"dshield": {"default": 0.01}}))
    reg._apply_calibrated(f)

    src = FakeThreatSource("dshield", reliability=0.70)
    src._data["first_seen"] = (
        datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    r = _lookup_with(src)
    ca_calibrated = r.classifications["blacklist"]

    SOURCE_RELIABILITY["dshield"] = 0.70   # 还原旧表值重跑(改前行为)
    r2 = _lookup_with(src)
    ca_old = r2.classifications["blacklist"]

    assert ca_calibrated.details[0]["reliability"] == 0.01
    assert ca_old.details[0]["reliability"] == 0.70
    assert ca_calibrated.confidence < ca_old.confidence


# ── #1349 per_row_reliability 开关走完整查询路径(R1/D2)──

def test_per_row_reliability_echo_row_not_counted():
    """回声行(0.50):payload reliability 盖过表 0.85,详情照显示、
    conf 50,不算第一手证人(first_hand_source_count 0、不印证)。"""
    SOURCE_RELIABILITY["threatfox"] = 0.85
    r = _lookup_with(FakeThreatSource(
        "threatfox", reliability=0.85,
        classification_type="offensive-ai-agent",
        per_row_reliability=True, payload_reliability=0.50))
    ca = r.classifications["offensive-ai-agent"]
    assert ca.details[0]["reliability"] == 0.50
    assert ca.confidence == 50
    # 单源用例下 corroborated 恒 False(第一手源 < 2),不是断言(评审 P2-4)
    assert r.threat_summary()["first_hand_source_count"] == 0
    # R4:不对 sources[].reliability 下断言


def test_per_row_reliability_witness_row_conf_60():
    """独立证人行(0.60,first_seen 用当前时间免衰减):conf 60。"""
    SOURCE_RELIABILITY["threatfox"] = 0.85
    r = _lookup_with(FakeThreatSource(
        "threatfox", reliability=0.85,
        classification_type="offensive-ai-agent",
        per_row_reliability=True, payload_reliability=0.60))
    ca = r.classifications["offensive-ai-agent"]
    assert ca.details[0]["reliability"] == 0.60
    assert ca.confidence == 60


def test_per_row_switch_off_zero_drift():
    """开关关(存量源缺省):同样的 payload 读回表值 0.85、conf 85——
        证明 per_row 开关对现有源零漂移。"""
    SOURCE_RELIABILITY["threatfox"] = 0.85
    r = _lookup_with(FakeThreatSource(
        "threatfox", reliability=0.85,
        classification_type="offensive-ai-agent",
        payload_reliability=0.50))
    ca = r.classifications["offensive-ai-agent"]
    assert ca.details[0]["reliability"] == 0.85
    assert ca.confidence == 85


def test_per_row_switch_on_payload_missing_still_uses_table():
    """评审 P1-2(M7 守门):开关真但行里没写 reliability 时仍走表值
    0.70,不许回落 class attr 0.85——声明开关 ≠ 关闭校准(DM-1)。"""
    SOURCE_RELIABILITY["threatfox"] = 0.70
    r = _lookup_with(FakeThreatSource(
        "threatfox", reliability=0.85,
        classification_type="offensive-ai-agent",
        per_row_reliability=True, payload_reliability=None))
    ca = r.classifications["offensive-ai-agent"]
    assert ca.details[0]["reliability"] == 0.70
