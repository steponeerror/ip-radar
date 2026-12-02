# backend/test_eval_cli.py
from pathlib import Path
from ipdb._eval.__main__ import run_for_source

# 25 candidate IPs — clears the n-floor (N_FLOOR=20) so the verdict is
# POSITIVE-UNVERIFIED (dead-slot fill, CG=0), not INSUFFICIENT-SAMPLE.
_CAND_IPS = [f"203.0.113.{i}" for i in range(1, 26)]


class _FakeSource:
    """Stand-in source with REAL .name/.classification_type/._path.
    MagicMock's `name=` kwarg sets the repr, not the attribute, so a real
    class is required for `s.name == 'cand'` to match in run_for_source.
    query() returns [] so compute_other_distribution sees no classification.
    health() feeds the W4 NO-DATA 判据(rc = record_count)。"""
    def __init__(self, name, path, classification_type):
        self.name = name
        self._path = path
        self.classification_type = classification_type
        self._rc = 1000
    def query(self, ip):
        return []
    def health(self):
        from types import SimpleNamespace
        return SimpleNamespace(record_count=self._rc, is_stale=False)


class _FakeBenign:
    """Hermetic benign checker: no IPs hit infrastructure (FP=0)."""
    def overall_hit_pct(self, ips): return 0.0
    def hit_pct(self, ips): return {}


class _FakeRegistry:
    """Minimal registry double. Candidate 'cand' fills phishing on _CAND_IPS."""
    def __init__(self):
        self.disabled = set()
        self.sources = [_FakeSource("cand", Path("/nonexistent"), "phishing")]
    def lookup(self, ip):
        if "cand" in self.disabled or ip not in set(_CAND_IPS):
            return {"ip": ip, "classifications": {}}
        return {"ip": ip, "classifications": {"phishing": {
            "type": "phishing", "verdict_conflict": False, "confidence": 50,
            "sources": [{"source": "cand"}]}}}
    def toggle(self, name, enabled):
        self.disabled = (self.disabled - {name}) if enabled else (self.disabled | {name})

def test_run_for_source_produces_verdict_and_report(tmp_path):
    reg = _FakeRegistry()
    reg.sources[0]._path = tmp_path / "cand.txt"
    reg.sources[0]._path.write_text("\n".join(_CAND_IPS) + "\n")
    md, js, verdict = run_for_source("cand", registry=reg, corpus_path=tmp_path / "c.json",
                                     out_dir=tmp_path, benign=_FakeBenign())
    assert verdict.state == "POSITIVE-UNVERIFIED"   # dead-slot fill, CG=0, n>=floor
    assert md.exists() and js.exists()
    # candidate is left enabled (no on-disk state mutation leak)
    assert "cand" not in reg.disabled


def test_run_for_source_dead_source_nodata(tmp_path):
    # W4:rc(record_count)=0 → run_for_source 必须把 health 接进 assess,
    # 死源端到端拿到 NO-DATA/empty(out_dir 无 model/ 历史 → 只判 empty)
    reg = _FakeRegistry()
    reg.sources[0]._rc = 0
    _, _, verdict = run_for_source("cand", registry=reg, corpus_path=tmp_path / "c.json",
                                   out_dir=tmp_path, benign=_FakeBenign())
    assert verdict.state == "NO-DATA"
    assert verdict.reason == "empty"


def test_real_registry_toggle_visible_to_enabled_sources(monkeypatch):
    """消融 CLI 的 _real_registry().toggle 必须「重赋值」_disabled:registry
    身份键控缓存(_enabled_cache/_org_hooks_cache,Task 4)按对象身份失效,
    原地 .add/.discard 令 baseline/candidate 恒同、消融指标静默全零
    (终审 Critical-1)。断言可见性:toggle 后 enabled_sources() 立即反映。"""
    import ipdb._registry as reg
    from ipdb._eval.__main__ import _real_registry

    # 任取当前启用的真实源;恢复靠 conftest 的 registry_snapshot_restore
    # 夹具(#555 正门后不再靠 monkeypatch 充当快照,toggle 本身走 set_disabled)
    name = next(s.name for s in reg.sources() if s.name not in reg.disabled_names())   # #556 9b:公开读门
    reg.set_disabled(reg.disabled_names())

    before = [s.name for s in reg.enabled_sources()]   # 预热身份缓存(命中态)
    assert name in before
    _real_registry().toggle(name, False)
    assert name not in [s.name for s in reg.enabled_sources()]   # 立即可见
    _real_registry().toggle(name, True)
    assert name in [s.name for s in reg.enabled_sources()]       # 往返恢复


def test_real_registry_strips_eval_excluded_sources(monkeypatch):
    """恒禁用红线隔离闸①(#272 P2-1):_real_registry 必须把 eval_excluded
    源从 sources 面剥离并透出到 eval_excluded_sources —— 读原始文件的面
    (键集快照/consensus 层/origin/demand/model suite)只吃 namespace
    .sources,toggle 拦不住;此段被误删时现有 CLI 测试(全部替身内联)
    仍全绿,故必须打真注册表直测。恢复靠 conftest 的
    registry_snapshot_restore 夹具(#555 正门后 install_sources 换表)。"""
    import ipdb._registry as reg_mod
    from ipdb._eval.__main__ import _real_registry

    excluded = [s for s in reg_mod.sources()
                if getattr(s, "eval_excluded", False)]
    assert any(s.name == "honyport" for s in excluded), \
        "honyport 必须声明 eval_excluded=True(#272 规格 §3)"
    reg_mod.install_sources(list(reg_mod.sources()))

    ns = _real_registry()
    names = [s.name for s in ns.sources]
    assert "honyport" not in names
    assert "honyport" in [s.name for s in ns.eval_excluded_sources]
    # 可评估面与禁用面互斥不重不漏(真注册表形状)
    assert not (set(names) & {s.name for s in ns.eval_excluded_sources})


# ---- #757:标量槽源走 field_pairs 分流端到端 ----

class _FakeScalarSource:
    """同 _FakeSource,但不设 classification_type 类属性——#757 分流谓词
    (getattr(...) is None)下走 field_pairs 新路。lookup 由 registry 替身给。"""
    def __init__(self, name, path):
        self.name = name
        self._path = path
        self._rc = 1000
    def query(self, ip):
        return []   # compute_other_distribution 读原始分布,标量源无分类类型
    def health(self):
        from types import SimpleNamespace
        return SimpleNamespace(record_count=self._rc, is_stale=False)


class _FakeScalarRegistry:
    """候选源 'geo_cand' 在 _CAND_IPS 上填 country 字段归因(无分类组);
    其余 ip 零贡献。快照形状 = to_dict() 真子集(field_pairs 只读字段键)。"""
    def __init__(self):
        self.disabled = set()
        self.sources = [_FakeScalarSource("geo_cand", Path("/nonexistent"))]
    def lookup(self, ip):
        if "geo_cand" in self.disabled or ip not in set(_CAND_IPS):
            return {"ip": ip, "classifications": {}}
        return {"ip": ip,
                "country": {"value": "US", "confidence": 50,
                            "algorithm": "voting",
                            "sources": [{"source": "geo_cand", "value": "US",
                                         "reliability": 0.5,
                                         "authoritative": False}]},
                "classifications": {}}
    def toggle(self, name, enabled):
        self.disabled = (self.disabled - {name}) if enabled else (self.disabled | {name})


def test_run_for_source_scalar_source_marginal(tmp_path):
    # 25 个 ip × 1 字段 = 25 ≥ N_FLOOR=20 → 标量源过地板后五指标全 0,
    # 结构性落 MARGINAL;工件顶层 candidate_touched_n = 25。
    reg = _FakeScalarRegistry()
    reg.sources[0]._path = tmp_path / "geo_cand.txt"
    reg.sources[0]._path.write_text("\n".join(_CAND_IPS) + "\n")
    md, js, verdict = run_for_source("geo_cand", registry=reg,
                                     corpus_path=tmp_path / "c.json",
                                     out_dir=tmp_path, benign=_FakeBenign())
    assert verdict.state == "MARGINAL"
    assert verdict.insufficient is False
    import json as _json
    assert _json.loads(js.read_text())["candidate_touched_n"] == 25


def test_run_for_source_scalar_source_below_floor(tmp_path):
    # 3 个 ip × 1 字段 = 3 < 20 → INSUFFICIENT-SAMPLE 不变,真数照记。
    reg = _FakeScalarRegistry()
    few = _CAND_IPS[:3]
    reg.sources[0]._path = tmp_path / "geo_cand.txt"
    reg.sources[0]._path.write_text("\n".join(few) + "\n")
    md, js, verdict = run_for_source("geo_cand", registry=reg,
                                     corpus_path=tmp_path / "c.json",
                                     out_dir=tmp_path, benign=_FakeBenign())
    assert verdict.state == "INSUFFICIENT-SAMPLE"
    assert verdict.insufficient is True
    import json as _json
    assert _json.loads(js.read_text())["candidate_touched_n"] == 3
