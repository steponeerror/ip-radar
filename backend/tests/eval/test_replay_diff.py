# backend/tests/eval/test_replay_diff.py — replay_diff 快照脚本纯函数测试
import pytest

from pathlib import Path

from ipdb._eval.replay_diff import _bind, main, sample_ips, snapshot_entry


class _FakeSource:
    def __init__(self, name, classification_type=None):
        self.name = name
        self.classification_type = classification_type

    def member_networks(self):
        # #1674 T6:sample_ips 走缺省采样面;替身原始件纯文本 IP 行,
        # 缺 _path / 文件不在场按 member_networks 契约抛 OSError。
        import re as _re
        p = getattr(self, "_path", None)
        if p is None or not Path(p).exists():
            raise OSError(f"fake: no raw file for {self.name}")
        pat = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b")
        for tok in pat.findall(Path(p).read_text(errors="ignore")):
            yield tok


class _FakeRegistry:
    def __init__(self, sources):
        self.sources = sources


# ── 恒禁用红线:eval_excluded 源不入回放采样面(终审 P0)──

def test_bind_strips_eval_excluded_sources():
    class _Src:
        def __init__(self, name, excluded=False):
            self.name = name
            self.classification_type = "scanner"
            self.eval_excluded = excluded

    class _Reg:
        @staticmethod
        def sources():          # #555 门形替身:_bind 吃裸模块/门,不再吃 _sources
            return [_Src("turris_greylist"), _Src("honyport", excluded=True)]

    names = [s.name for s in _bind(_Reg()).sources]
    assert names == ["turris_greylist"]  # honyport 被剥,不当考生样本来源


def test_sample_ips_skips_eval_excluded_via_bind(monkeypatch, tmp_path):
    from ipdb._eval import replay_diff as rd

    class _Src:
        name = "honyport"
        classification_type = "scanner"
        eval_excluded = True

    class _Reg:
        @staticmethod
        def sources():          # #555 门形替身:_bind 吃裸模块/门,不再吃 _sources
            return [_Src()]

    # 语料面置空(真仓语料在场时 corpus.all_ips 会贡献 IP,与剥源断言无关)
    monkeypatch.setattr(rd, "CORPUS_PATH", tmp_path / "absent.json")
    assert rd.sample_ips(_bind(_Reg())) == []  # 唯一源被剥 → 零采样,不报错


def test_eval_face_wiring_disables_honyport(monkeypatch):
    """钉闸②接线形态(终审 P0 轮 2):_eval_face 必须经 _real_registry()
    namespace 施禁——若回退成喂裸模块(force_eval_excluded 读 sources 面,
    裸模块无此属性 → excluded 恒空 no-op),honyport 留在启用集,本例红。"""
    import ipdb._registry as reg
    from ipdb._eval.replay_diff import _eval_face

    monkeypatch.setattr(reg, "load_db", lambda: None)   # 免重载 LMDB
    reg.set_disabled(set(reg.disabled_names()))   # #556 9b:公开读门  # 恢复靠 conftest 的 registry_snapshot_restore 夹具(#555)
    if not any(getattr(s, "eval_excluded", False) for s in reg.sources()):
        pytest.skip("无 eval_excluded 源注册(树外环境)")
    assert any(s.name == "honyport" for s in reg.enabled_sources())  # 前置:在场且启用
    _eval_face()
    assert "honyport" not in [s.name for s in reg.enabled_sources()]  # 真禁,非 no-op


# ── snapshot_entry:每 IP 的可比视图 ──

def test_snapshot_entry_scalars_picks_confidence():
    r = {"country": {"value": "HK", "confidence": 93},
         "asn": {"value": 4760, "confidence": 70},
         "as_name": {"value": "HKT", "confidence": 50},
         "city": {"value": "X", "confidence": 10}}          # city 不入视图
    e = snapshot_entry(r)
    assert e["scalars"] == {"country": 93, "asn": 70, "as_name": 50}


def test_snapshot_entry_classifications_counts_distinct_sources():
    r = {"classifications": {"c2-server": {
        "verdict": "malicious", "confidence": 88,
        "details": [
            {"source": "a", "verdict": "informational", "first_seen": "2026-01-02T00:00:00+00:00"},
            {"source": "a", "first_seen": "2026-03-04T00:00:00+00:00"},  # 同源去重
            {"source": "b", "verdict": "malicious", "first_seen": "2026-02-01T00:00:00+00:00"},
            {"source": "c"},                                     # 无 first_seen
        ]}}}
    e = snapshot_entry(r)
    c = e["classifications"]["c2-server"]
    assert c["conf"] == 88
    assert c["verdict"] == "malicious"
    assert c["has_archive"] is True                              # a 行 informational
    assert c["n_sources"] == 3                                   # {a, b, c}
    assert c["min_first_seen"] == "2026-01-02T00:00:00+00:00"
    assert c["max_first_seen"] == "2026-03-04T00:00:00+00:00"


def test_snapshot_entry_no_first_seen_gives_none():
    r = {"classifications": {"spam": {
        "verdict": "suspicious", "confidence": 40,
        "details": [{"source": "x", "verdict": "malicious"},
                    {"source": "y", "verdict": "suspicious"}]}}}
    c = snapshot_entry(r)["classifications"]["spam"]
    assert c["min_first_seen"] is None
    assert c["n_sources"] == 2
    assert c["has_archive"] is False                             # 无 informational 行


def test_snapshot_entry_empty_classifications():
    e = snapshot_entry({})
    assert e == {"scalars": {}, "classifications": {}}


# ── sample_ips:corpus 全量 + 分类源 5 抽样,稳定去重 ──

def test_sample_ips_skips_non_classification_sources(monkeypatch, tmp_path):
    raw = tmp_path / "feed.txt"
    raw.write_text("10.0.0.1\n10.0.0.2\n10.0.0.3\n10.0.0.4\n10.0.0.5\n10.0.0.6\n")
    with_cls = _FakeSource("cls", classification_type="blacklist")
    with_cls._path = raw
    (tmp_path / "corpus.json").write_text(
        '{"benchmark": {}, "benign": ["8.8.8.8"], "reserved": [], "candidate_ips": []}')
    monkeypatch.setattr("ipdb._eval.replay_diff.CORPUS_PATH", tmp_path / "corpus.json")
    plain = _FakeSource("plain")            # 无 classification_type → 不抽样
    ips = sample_ips(_FakeRegistry([with_cls, plain]))
    assert ips[0] == "8.8.8.8"              # corpus 全量在前
    assert len(ips) == 6                    # 1 corpus + 5 源抽样
    assert set(ips[1:]) <= {f"10.0.0.{i}" for i in range(1, 7)}
    assert len(set(ips)) == len(ips)        # 去重


def test_sample_ips_dedups_corpus_and_samples(monkeypatch, tmp_path):
    raw = tmp_path / "feed.txt"
    raw.write_text("8.8.8.8\n10.0.0.1\n")
    with_cls = _FakeSource("cls", classification_type="blacklist")
    with_cls._path = raw
    (tmp_path / "corpus.json").write_text(
        '{"benchmark": {}, "benign": ["8.8.8.8", "8.8.8.8"], "reserved": [], "candidate_ips": []}')
    monkeypatch.setattr("ipdb._eval.replay_diff.CORPUS_PATH", tmp_path / "corpus.json")
    ips = sample_ips(_FakeRegistry([with_cls]))
    assert sorted(ips) == ["10.0.0.1", "8.8.8.8"]   # 跨层去重(顺序由种子洗牌决定)


# ── CLI 最小门 ──

def test_main_requires_a_mode():
    with pytest.raises(SystemExit) as e:
        main([])
    assert e.value.code == 2


# ── check_directional:方向断言(spec 2026-09-06 验收断言,旧 8-29 规则作废)──

from ipdb._eval.replay_diff import check_directional


def _snap(conf, has_archive=False):
    return {"scalars": {}, "classifications": {
        "spam": {"conf": conf, "verdict": "malicious", "n_sources": 2,
                 "has_archive": has_archive,
                 "min_first_seen": None, "max_first_seen": None}}}


def test_changed_conf_without_archive_is_violation():
    assert check_directional(_snap(71), _snap(63, has_archive=False))


def test_changed_conf_with_archive_is_legal():
    assert not check_directional(_snap(71), _snap(63, has_archive=True))


def test_unchanged_conf_always_legal():
    assert not check_directional(_snap(71), _snap(71, has_archive=False))


def test_scalar_conf_change_is_violation():
    old = {"scalars": {"country": 99}, "classifications": {}}
    new = {"scalars": {"country": 98}, "classifications": {}}
    assert check_directional(old, new)


def test_clean_ip_phantom_group_violation():
    """spec §9 断言5:旧侧全 clean 的 IP,新实现凭空出现威胁组 → 必须违规。
    (gate 对存在性变化要有牙:幽灵组不该只出现在 markdown 表里。)"""
    old = {"scalars": {"country": 60}, "classifications": {}}
    new = {"scalars": {"country": 60},
           "classifications": {"c2-server": {"conf": 50}}}
    assert check_directional(old, new) != []


def test_clean_ip_stays_clean_no_violation():
    old = {"scalars": {"country": 60}, "classifications": {}}
    new = {"scalars": {"country": 60}, "classifications": {}}
    assert check_directional(old, new) == []


# ── benign-abstention 合法成因(#188 三锚点②;spec 2026-09-06 §2.3 审计 F1)──
# 良性断言源接入后:指控组池不变(conf 恒等),但纯良性/存档+良性组会
# 落 verdict=benign 且 conf 变化;旧 clean IP 会凭空出现纯良性组——
# 这些是 benign 弃权/断言落地后的合法回放差,不得报违例。

def _snap_v(conf, verdict, has_archive=False):
    return {"scalars": {}, "classifications": {
        "dns": {"conf": conf, "verdict": verdict, "n_sources": 1,
                "has_archive": has_archive,
                "min_first_seen": None, "max_first_seen": None}}}


def test_changed_conf_with_benign_assertion_is_legal():
    """存档+良性组(无 informational 亦可):良性断言入组 → dedup 域收窄,
    组 verdict 落 benign + conf 变化 = 合法成因(非存档独占)。"""
    assert not check_directional(
        {"scalars": {}, "classifications": {
            "dns": {"conf": 71, "verdict": "informational"}}},
        _snap_v(63, "benign"))


def test_clean_ip_pure_benign_group_is_legal_not_phantom():
    """旧 clean IP 凭空出现威胁组仍是违规;纯良性组(良性断言面)例外。"""
    old = {"scalars": {"country": 60}, "classifications": {}}
    new = {"scalars": {"country": 60},
           "classifications": {"dns": {"conf": 95, "verdict": "benign"}}}
    assert check_directional(old, new) == []


def test_clean_ip_phantom_threat_group_still_violation_after_benign():
    """良性例外不得松动幽灵威胁组守卫:凭空出现的指控组照报违例。"""
    old = {"scalars": {"country": 60}, "classifications": {}}
    new = {"scalars": {"country": 60},
           "classifications": {"c2-server": {"conf": 50, "verdict": "malicious"}}}
    assert check_directional(old, new) != []
