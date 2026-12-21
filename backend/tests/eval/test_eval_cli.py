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
    def member_networks(self):
        # #1674 T6:缺省采样面走 member_networks();替身原始件是纯文本
        # IP 行,逐 token 产 /32 形(member_probe_ips 侧取网络地址)。
        import re as _re
        pat = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b")
        for tok in pat.findall(self._path.read_text(errors="ignore")):
            yield tok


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
        self._ips: set[str] = set()   # 真登记表替身非空时才作答的 ip 集(空 = 恒不作答)
    def member_networks(self):
        # #1674 T6:同 _FakeSource.member_networks —— 替身原始件纯文本 IP 行。
        import re as _re
        pat = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b")
        for tok in pat.findall(self._path.read_text(errors="ignore")):
            yield tok
    def query(self, ip):
        # 标量槽载荷:无 classification_type(不进观测/分类组);country_code
        # 在 ALL_KNOWN → route_record 保留顶层,ingest 收进 country_code 槽。
        # compute_other_distribution 侧无类型的行落 blacklist 桶,other% 仍 0。
        return [{"country_code": "US"}] if ip in self._ips else []
    def health(self):
        from types import SimpleNamespace
        # loaded=True:install_sources 整表替换后 db_loaded() 靠它判 True,
        # 真 lookup 门不拒(替身无库,load_db 的逐源 try/except 兼住缺 load)
        return SimpleNamespace(record_count=self._rc, is_stale=False, loaded=True)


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
    def load_db(self):
        pass   # main() 源分派前有无条件 load_db 前置;替身无库可装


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


def test_cli_single_source_run_seed_reaches_artifact(tmp_path, monkeypatch, capsys):
    """#757 修批(裁 A):单源入口的 --run-seed 必须真透传进 run_for_source。
    修前 main() 两处调 run_for_source(cfg.source, registry=registry)不传
    run_seed,旗标被静默丢弃(每次 secrets.randbits(64)),同数据重跑对拍
    没有可复现锚;--run-seed 只在 gate/sentinel 路生效。断言 --run-seed 7
    → 工件顶层 run_seed == 7(修前红:值是随机 64 位)。
    注册表换表走公开正门 install_sources(#555;autouse 夹具快照恢复),
    整表只装替身源 → lookup 只查它,零真库依赖,不打私名 patch(patch
    基线不升)。IP 用公网段:真 lookup 门对保留地址短路,不达源。"""
    import json as _json
    import ipdb._registry as reg_mod
    from ipdb._eval.__main__ import main

    cli_ips = [f"45.76.10.{i}" for i in range(1, 26)]   # 公网段,避开保留短路
    src = _FakeScalarSource("geo_cand", tmp_path / "geo_cand.txt")
    src._path.write_text("\n".join(cli_ips) + "\n")
    src._ips = set(cli_ips)
    # 消融基线腿会把候选源 toggle 关掉;整表只有它一个时 enabled 集变空,
    # db_loaded() 翻 False → 真 lookup 门拒。装个不参选的陪衬源垫住 db_loaded。
    ctrl = _FakeScalarSource("geo_ctrl_pad", tmp_path / "ctrl.txt")
    (tmp_path / "ctrl.txt").write_text("45.76.10.1\n")
    reg_mod.install_sources([ctrl, src])
    monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
    main(["geo_cand", "--run-seed", "7", "--json"])
    out = _json.loads(capsys.readouterr().out)
    assert out["run_seed"] == 7
    assert out["candidate_touched_n"] == 25


def test_cli_all_run_seed_reproducible_per_source(tmp_path, monkeypatch, capsys):
    """#1422:--all 此前静默忽略 --run-seed(help 却写「显式传则可复现」)。
    修前 cfg.all 两循环调 run_for_source 不传 run_seed,旗标被丢弃(每源
    每轮 secrets.randbits(64)),同 seed 重跑采样指纹不可对拍。断言:同
    seed 两遍 --all 每源 sampling_fingerprint 逐源相同;不同 seed 不同。
    注册表换表走公开正门 install_sources(#555;autouse 夹具快照恢复),
    零真库依赖,不打私名 patch(patch 基线不升)。"""
    import json as _json
    import ipdb._registry as reg_mod
    from ipdb._eval.__main__ import main

    cli_ips = [f"45.76.10.{i}" for i in range(1, 151)]   # 公网段,避开保留短路;
    # 150 > CORPUS_CANDIDATE_N=100:样本被 seed 决定的 shuffle 顺序截到 100,
    # 不同 seed 才会采出不同子集(指纹是序无关内容哈希,只有子集变了才变)
    src = _FakeScalarSource("geo_cand", tmp_path / "geo_cand.txt")
    src._path.write_text("\n".join(cli_ips) + "\n")
    src._ips = set(cli_ips)
    pad = _FakeScalarSource("geo_ctrl_pad", tmp_path / "ctrl.txt")
    (tmp_path / "ctrl.txt").write_text("\n".join(cli_ips) + "\n")   # 陪衬源同样 >100,seed 才能改变其采样子集
    reg_mod.install_sources([pad, src])
    monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))

    main(["--all", "--run-seed", "7", "--json"])
    run1 = {r["source"]: r for r in _json.loads(capsys.readouterr().out)}
    main(["--all", "--run-seed", "7", "--json"])
    run2 = {r["source"]: r for r in _json.loads(capsys.readouterr().out)}
    main(["--all", "--run-seed", "8", "--json"])
    run3 = {r["source"]: r for r in _json.loads(capsys.readouterr().out)}
    assert run2["geo_cand"]["run_seed"] == 7 and run2["geo_ctrl_pad"]["run_seed"] == 7
    assert run3["geo_cand"]["run_seed"] == 8 and run3["geo_ctrl_pad"]["run_seed"] == 8
    assert set(run1) == {"geo_cand", "geo_ctrl_pad"}
    for name in sorted(run1):
        assert run1[name]["run_seed"] == 7
        assert run1[name]["sampling_fingerprint"] == \
            run2[name]["sampling_fingerprint"], name
        assert run1[name]["sampling_fingerprint"] != \
            run3[name]["sampling_fingerprint"], name
    # P2-3①人读路(--all 不带 --json)同样透传(#1422 变异锚:单独还原
    # 人读路那一行透传时此段必红——盘上最新 geo_cand-*.json 的 run_seed
    # 会退回随机 64 位,不再是 9)。
    main(["--all", "--run-seed", "9"])
    capsys.readouterr()
    js_paths = sorted(tmp_path.rglob("geo_cand-*.json"),
                      key=lambda p: p.stat().st_mtime)
    assert _json.loads(js_paths[-1].read_text())["run_seed"] == 9
    # P2-3②单源入口与 --all 同 seed 同义(两条入口共用同一条采样缝):
    # --run-seed 7 单源跑的指纹 == run1["geo_cand"] 的指纹。
    main(["geo_cand", "--run-seed", "7", "--json"])
    single = _json.loads(capsys.readouterr().out)
    assert single["sampling_fingerprint"] == \
        run1["geo_cand"]["sampling_fingerprint"]


def test_cli_sentinel_keyed_source_dispatches_lookup_key(tmp_path, capsys):
    """只键源 --sentinel 的 CLI 分派(#1069 实测 #1071 遗漏):评估面
    namespace 此前漏暴露 lookup_key,`--sentinel <只键源>` 在
    key_sentinel_probe 的 registry.lookup_key 调用处 AttributeError——
    前置票测试直传真 Registry 没走 CLI,#1069 顺带修(包装见
    __main__.py lookup_key,与 lookup 同形、零额外过滤)。注册表换表
    走公开正门 install_sources(autouse 夹具快照恢复;真键库 + 真
    lookup_key → 生产读路径,不打私名 patch,patch 基线不升)。20 键
    = 探针全数帽(N=20 时 20/20,不多算不少算)。变异锚:删掉
    __main__.py 的 lookup_key 包装或 namespace 注册行,本用例必红
    (AttributeError);替身 namespace 自带 lookup_key 探不到生产
    namespace 的回归,真锚是同文件的
    test_real_registry_namespace_exposes_lookup_key_delegation。"""

    import pytest

    import ipdb._registry as reg_mod
    from ipdb._eval.__main__ import main
    from ipdb._strkeys import rebuild_with_keys
    from ipdb._source_base import Source

    class _Ev:
        """Evidence 同构最小桩(to_dict 形状,照 test_strkeys.py)。"""

        def __init__(self, d):
            self._d = d

        def to_dict(self):
            return dict(self._d)

    class _KeyedCliSource(Source):
        """只键源桩:harvest 恒空(ip_rows=False 的声明义),键行走
        harvest_keys;rebuild 走真实 Source.rebuild 提交链。"""

        name = "keyonlycli"
        filename = "keyonlycli.csv"
        url = ""
        category = "threat"
        fields = ("marker",)
        has_keys = True
        key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明
        ip_rows = False

        def __init__(self, data_dir):
            super().__init__(Path(data_dir))
            self._path.write_text("# keyed-only cli raw\n")
            self.keys = [f"sink{i}.example.org" for i in range(20)]

        def harvest(self):
            return iter(())

        def harvest_keys(self):
            for k in self.keys:
                yield k, _Ev({"classification_type": "c2-server",
                              "verdict": "malicious", "marker": k})

    src = _KeyedCliSource(tmp_path)
    rebuild_with_keys(src)
    reg_mod.install_sources([src])
    with pytest.raises(SystemExit) as ei:    # rc 契约:pass=True → 0
        main(["--sentinel", "keyonlycli"])
    assert ei.value.code == 0
    out = capsys.readouterr().out
    assert "channel=key" in out
    assert "pass=True" in out
    assert "(20/20," in out          # 探针全数命中才 pass,分数在行里


def test_real_registry_namespace_exposes_lookup_key_delegation(tmp_path):
    """评估面 namespace 暴露 lookup_key 且委托真 Registry.lookup_key
    (#1069 遗漏金丝雀:#1071 的只键源哨兵分支调 registry.lookup_key,评估
    面 namespace 此前漏暴露,--sentinel <只键源> 必 AttributeError;
    前置票测试直传真 Registry 没走到这。删掉 __main__.py 的 lookup_key
    包装或 SimpleNamespace 注册行,本用例必红——CLI 分派替身测不到生产
    namespace,本条是真锚)。最小单键真实键库源走 install_sources 正门
    (#555;autouse 夹具快照恢复),lookup_key 命中该源分类;不存在的
    键回空(调用链活着,不碰库)。"""
    import ipdb._eval.__main__ as M
    import ipdb._registry as reg_mod
    from ipdb._strkeys import rebuild_with_keys
    from ipdb._source_base import Source

    class _Ev:
        """Evidence 同构最小桩(to_dict 形状,照 test_strkeys.py)。"""

        def __init__(self, d):
            self._d = d

        def to_dict(self):
            return dict(self._d)

    class _KeyedNsSource(Source):
        """单键只键源桩:harvest 恒空,键行走 harvest_keys。"""

        name = "keyonlyns"
        filename = "keyonlyns.csv"
        url = ""
        category = "threat"
        fields = ("marker",)
        has_keys = True
        key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明
        ip_rows = False

        def __init__(self, data_dir):
            super().__init__(Path(data_dir))
            self._path.write_text("# keyed-only ns raw\n")

        def harvest(self):
            return iter(())

        def harvest_keys(self):
            yield "hit.example", _Ev({"classification_type": "c2-server",
                                      "verdict": "malicious",
                                      "marker": "hit"})

    src = _KeyedNsSource(tmp_path)
    rebuild_with_keys(src)
    reg_mod.install_sources([src])

    ns = M._real_registry()
    assert hasattr(ns, "lookup_key"), (
        "评估面 namespace 缺 lookup_key —— 只键源 --sentinel 会崩(#1069 遗漏)")
    res = ns.lookup_key("hit.example")
    assert res["error"] is None
    voters = {d["source"] for cls in res["classifications"].values()
              for d in cls["sources"]}
    assert "keyonlyns" in voters, res["classifications"]
    miss = ns.lookup_key("nonexistent-key.example")
    assert miss["error"] is None
    assert miss["classifications"] == {}

    # #1371(P1-1):namespace 的 lookup_key 恒传 enforce_key_types=False,
    # 按类型开关不拦评估(decisions.md D4/D8)。对照组走生产缺省口径
    # (URL 关 → 同一个键必抛),证明开关真的关着;被测组走 ns 不抛。
    # 撤掉 _real_registry 里的透传,本段必红。
    import pytest

    from ipdb._registry import KeyTypeDisabled
    reg_mod.set_key_type_enabled("url", False)   # 落在模块级 default;conftest 逐测还原
    assert reg_mod.is_key_type_enabled("url") is False
    url_key = "http://hit.example/p"
    with pytest.raises(KeyTypeDisabled):
        reg_mod.lookup_key(url_key)          # 对照:拦截在 recognize 之后、问源之前
    assert ns.lookup_key(url_key)["error"] is None   # 被测:评估面不拦
