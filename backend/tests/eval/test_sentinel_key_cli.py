"""--sentinel 键通道 CLI 接线(#1071 修批 P2-7):只键源(ip_rows=False)
经 `python -m ipdb._eval --sentinel <source>` 走键探针 —— 钉 rc 契约
(全命中 rc=0 / 有缺 rc=1)、JSON 信封 channel=="key"、FAIL 行印出没查
到的查询对象、--run-seed 覆盖缺省种子 20261018。

只测接线不测库件(键探针本体单测在 tests/core/test_keyed_only_sources.py);
fake reg + 进程内 main() 调用,零网络零真 DB。夹具复用
test_eval_gate_cli 的 _gate_env/_patch_registry(仓内既有跨测试模块导入
写法,如 tests/sources/test_vps_geofeeds.py;不在本文件另打私名 patch,
补丁闸基线 191 不涨)。
"""
import json
from pathlib import Path

import pytest

import ipdb._eval.__main__ as M
from tests.eval.test_eval_gate_cli import _gate_env, _patch_registry

KEYS30 = [f"evil{i:02d}.example" for i in range(30)]


class _FakeKeyedSource:
    """只键源替身:ip_rows=False 分派键探针的分派面 + harvest_keys 采样面。"""

    name = "keycand"
    filename = "keycand.csv"
    category = "threat"
    ip_rows = False
    has_keys = True
    key_types = ("domain", "url", "hash")

    def __init__(self, keys):
        self.keys = list(keys)

    def harvest_keys(self):
        for k in self.keys:
            yield k, None          # 探针只消费规范键,证据体不经 CLI 面


class _FakeKeyRegistry:
    """指控布局 {规范键}: 键在库 → 本源以指控 verdict 作证
    (_own_accusing_ctypes 消费的 to_dict 形状,照
    test_keyed_only_sources._payload)。"""

    def __init__(self, source, present):
        self.sources = [source]
        self._present = set(present)
        self.disabled = set()

    def lookup_key(self, key, enforce_key_types=False):  # #1371:sentinel 透传开关,评估面恒 False
        if key not in self._present:
            return {"classifications": {}}
        return {"classifications": {"c2-server": {
            "type": "c2-server", "verdict": "malicious", "detected": True,
            "details": [{"source": "keycand", "verdict": "malicious",
                         "reliability": 0.5}]}}}

    def load_db(self):
        pass


def test_key_sentinel_cli_all_hit_rc0(tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    reg = _patch_registry(monkeypatch,
                    _FakeKeyRegistry(_FakeKeyedSource(KEYS30), KEYS30))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "keycand"], registry=reg)
    assert e.value.code == 0                    # 全命中 → rc 0
    out = capsys.readouterr().out
    assert "pass=True" in out and "channel=key" in out
    assert "seed=20261018" in out               # 键通道缺省种子(固定值)
    assert "20/20" in out


def test_key_sentinel_cli_missing_rc1_fail_lines_print_keys(
        tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    present = set(KEYS30[:15])                  # 30 成员仅 15 可指控 → 采 20 必有缺
    reg = _patch_registry(monkeypatch,
                    _FakeKeyRegistry(_FakeKeyedSource(KEYS30), present))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "keycand"], registry=reg)
    assert e.value.code == 1                    # 有缺 → rc 1
    out = capsys.readouterr().out
    assert "pass=False" in out and "FAIL" in out
    absent = set(KEYS30) - present
    printed = {ln.split()[1].rstrip(":")
               for ln in out.splitlines()
               if ln.strip().startswith("FAIL ")}
    assert printed and printed <= absent        # FAIL 行印的都是没查到的查询对象


def test_key_sentinel_cli_json_channel_key(tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    reg = _patch_registry(monkeypatch,
                    _FakeKeyRegistry(_FakeKeyedSource(KEYS30), KEYS30))
    with pytest.raises(SystemExit) as excinfo:
        M.main(["--sentinel", "keycand", "--json"], registry=reg)
    assert excinfo.value.code == 0                # 全命中 → rc 0(契约与 IP 哨兵同一行)
    payload = json.loads(capsys.readouterr().out)   # stdout 恰一 JSON 对象
    assert payload["pass"] is True
    assert payload["channel"] == "key"          # 键探针信封标记


def test_key_sentinel_cli_run_seed_overrides_default(
        tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    reg = _patch_registry(monkeypatch,
                    _FakeKeyRegistry(_FakeKeyedSource(KEYS30), KEYS30))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "keycand", "--run-seed", "1234"], registry=reg)
    assert e.value.code == 0
    assert "seed=1234" in capsys.readouterr().out   # 显式种子覆盖缺省 20261018


# ── 混合带域名 / 网址 / 哈希的源(#1057): IP 腿 + 查询对象腿两腿都跑 ─────────────

IPS30 = [f"10.200.0.{i}" for i in range(1, 31)]


def _sha(i):
    return "sha256:" + format(i, "064x")


# 30 个混合查询对象: 10 域名 / 10 URL / 10 sha256 文件哈希
KEYS_MIXED = ([f"host{i:02d}.example" for i in range(10)]
              + [f"http://host{i:02d}.example/p" for i in range(10)]
              + [_sha(i) for i in range(10)])


class _FakeMixedSource:
    """混合带域名 / 网址 / 哈希的源替身(ip_rows=True + has_keys=True): IP 腿从 _path 原始
    文件采样,查询对象腿从 harvest_keys 采样。"""

    name = "mixedcand"
    filename = "mixedcand.csv"
    category = "threat"
    ip_rows = True
    has_keys = True
    key_types = ("domain", "url", "hash")

    def __init__(self, tmp_path, keys):
        self._path = tmp_path / "mixedcand.txt"
        self._path.write_text("\n".join(IPS30) + "\n")
        self.keys = list(keys)

    def harvest_keys(self):
        for k in self.keys:
            yield k, None

    def member_networks(self):
        # #1674 T6:IP 腿采样走缺省解析器面;替身原始件纯文本 IP 行。
        import re as _re
        pat = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b")
        for tok in pat.findall(self._path.read_text(errors="ignore")):
            yield tok


class _FakeMixedRegistry:
    """同时实现 lookup(IP 腿)与 lookup_key(查询对象腿)的指控替身。
    key_payloads 可逐键给非指控载荷(回声 / informational)。"""

    def __init__(self, source, ips_present, keys_present, key_payloads=None):
        self.sources = [source]
        self._ips = set(ips_present)
        self._keys = set(keys_present)
        self._key_payloads = dict(key_payloads or {})
        self.disabled = set()

    @staticmethod
    def _accusing(name, key):
        return {"classifications": {"c2-server": {
            "type": "c2-server", "verdict": "malicious", "detected": True,
            "details": [{"source": name, "verdict": "malicious",
                         "reliability": 0.5}]}}}

    def lookup(self, ip):
        if ip not in self._ips:
            return {"ip": ip, "classifications": {}}
        return self._accusing("mixedcand", ip)

    def lookup_key(self, key, enforce_key_types=False):  # #1371:sentinel 透传开关,评估面恒 False
        if key in self._key_payloads:
            return self._key_payloads[key]
        if key not in self._keys:
            return {"classifications": {}}
        return self._accusing("mixedcand", key)

    def load_db(self):
        pass


def _echo_payload(key):
    """他源回声: 键在库但证人是别的源。"""
    return {"classifications": {"c2-server": {
        "type": "c2-server", "verdict": "malicious", "detected": True,
        "details": [{"source": "othercand", "verdict": "malicious",
                     "reliability": 0.5}]}}}


def _informational_payload(key):
    """本源在库但只有非指控判定。"""
    return {"classifications": {"info": {
        "type": "info", "verdict": "informational", "detected": True,
        "details": [{"source": "mixedcand", "verdict": "informational",
                     "reliability": 0.5}]}}}


def test_mixed_sentinel_cli_both_legs_pass_rc0(tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    src = _FakeMixedSource(tmp_path, KEYS_MIXED)
    reg = _patch_registry(monkeypatch,
                    _FakeMixedRegistry(src, IPS30, KEYS_MIXED))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "mixedcand"], registry=reg)
    assert e.value.code == 0
    out = capsys.readouterr().out
    assert "sentinel: mixedcand channel=threat pass=True status=OK (20/20" in out
    assert "sentinel-keys: mixedcand channel=key pass=True status=OK (20/20" in out


def test_mixed_sentinel_cli_key_leg_missing_rc1_names_key_leg(
        tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    src = _FakeMixedSource(tmp_path, KEYS_MIXED)
    present = set(KEYS_MIXED[:15])          # 30 个查询对象仅 15 在库
    reg = _patch_registry(monkeypatch, _FakeMixedRegistry(src, IPS30, present))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "mixedcand"], registry=reg)
    assert e.value.code == 1
    out = capsys.readouterr().out
    assert "pass=False" in out and "status=key:FAILED" in out
    absent = set(KEYS_MIXED) - present
    key_fail_lines = [ln.strip() for ln in out.splitlines()
                      if ln.strip().startswith("FAIL ")
                      and ("sha256:" in ln or ".example" in ln)]
    assert key_fail_lines
    printed_keys = {ln.split()[1].rstrip(":") for ln in key_fail_lines}
    assert printed_keys and printed_keys <= absent   # FAIL 行都是缺失的查询对象


def test_mixed_sentinel_cli_key_leg_non_accusing_or_echo_fails_rc1(
        tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    src = _FakeMixedSource(tmp_path, KEYS_MIXED)
    payloads = {k: (_echo_payload(k) if i < 15 else _informational_payload(k))
                for i, k in enumerate(KEYS_MIXED)}
    reg = _patch_registry(monkeypatch,
                    _FakeMixedRegistry(src, IPS30, KEYS_MIXED, payloads))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "mixedcand"], registry=reg)
    assert e.value.code == 1
    out = capsys.readouterr().out
    assert "pass=False" in out and "status=key:FAILED" in out
    fail_lines = [ln.strip() for ln in out.splitlines()
                  if ln.strip().startswith("FAIL ")
                  and ("sha256:" in ln or ".example" in ln)]
    assert fail_lines
    for ln in fail_lines:
        assert ("accused-by-others[othercand]" in ln
                or "not-accused" in ln), ln
    # 15 个回声 + 15 个非指控里抽 20 个,两类必然都出现 —— 用 and 才真钉住
    # 「两种诊断都会打」(只写 or 时这一句恒真)。
    assert any("accused-by-others[othercand]" in ln for ln in fail_lines)
    assert any("not-accused" in ln for ln in fail_lines)


def test_mixed_sentinel_cli_key_leg_no_keys_rc1(
        tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    src = _FakeMixedSource(tmp_path, [])            # harvest_keys 恒空
    reg = _patch_registry(monkeypatch, _FakeMixedRegistry(src, IPS30, set()))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "mixedcand"], registry=reg)
    assert e.value.code == 1
    out = capsys.readouterr().out
    assert "NO-KEYS" in out and "status=key:NO-KEYS" in out
    # IP 腿仍全过(20/20),顶层状态点名先败的查询对象腿
    assert ("sentinel: mixedcand channel=threat pass=False "
            "status=key:NO-KEYS (20/20") in out


def test_mixed_sentinel_cli_ip_leg_fails_rc1_names_ip_leg_and_still_runs_key_leg(
        tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    # 场景 A: IP 腿缺(15/30)、查询对象腿全过
    src = _FakeMixedSource(tmp_path, KEYS_MIXED)
    reg = _patch_registry(monkeypatch,
                    _FakeMixedRegistry(src, IPS30[:15], KEYS_MIXED))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "mixedcand"], registry=reg)
    assert e.value.code == 1
    out = capsys.readouterr().out
    assert "status=ip:FAILED" in out
    assert "FAIL 10.200.0." in out                  # IP 腿 FAIL 行可见
    assert "sentinel-keys: mixedcand channel=key pass=True" in out
    # 场景 B: 两腿都失败 → 顶层仍点名先败的 IP 腿, 两边 FAIL 都印
    reg = _patch_registry(monkeypatch,
                    _FakeMixedRegistry(src, IPS30[:15], set(KEYS_MIXED[:15])))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "mixedcand"], registry=reg)
    assert e.value.code == 1
    out = capsys.readouterr().out
    assert "status=ip:FAILED" in out
    assert "FAIL 10.200.0." in out
    assert "sentinel-keys: mixedcand channel=key pass=False" in out
    key_fail = [ln.strip() for ln in out.splitlines()
                if ln.strip().startswith("FAIL ")
                and ("sha256:" in ln or ".example" in ln)]
    assert key_fail                             # 查询对象腿的 FAIL 行也印了


def test_mixed_sentinel_cli_json_backward_compat_with_key_probe(
        tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    src = _FakeMixedSource(tmp_path, KEYS_MIXED)
    reg = _patch_registry(monkeypatch,
                    _FakeMixedRegistry(src, IPS30, KEYS_MIXED))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "mixedcand", "--json"], registry=reg)
    assert e.value.code == 0
    payload = json.loads(capsys.readouterr().out)
    for k in ("source", "channel", "pass", "status", "seed", "n", "ok",
              "probes", "coverage_check"):
        assert k in payload, k                      # 既有顶层键不动
    assert payload["key_probe"]["channel"] == "key"
    assert payload["key_probe"]["pass"] is True
    assert payload["key_probe"]["ok"] == 20 and payload["key_probe"]["n"] == 20
    # 键腿失败: 顶层合成 pass=False / status=key:FAILED, rc=1
    present = set(KEYS_MIXED[:15])
    reg = _patch_registry(monkeypatch,
                    _FakeMixedRegistry(src, IPS30, present))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "mixedcand", "--json"], registry=reg)
    assert e.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["pass"] is False
    assert payload["status"] == "key:FAILED"
    assert payload["key_probe"]["pass"] is False
    # 对照: 纯 IP 源与只键源 --json 不含 key_probe 键(向后兼容)
    plain = _FakeMixedSource.__new__(_FakeMixedSource)
    plain.name = "plaincand"
    plain.filename = "plaincand.csv"
    plain.category = "threat"
    plain.ip_rows = True
    plain.has_keys = False
    plain._path = tmp_path / "plaincand.txt"
    plain._path.write_text("\n".join(IPS30) + "\n")

    class _PlainRegistry:
        sources = [plain]
        disabled = set()

        def lookup(self, ip):
            return {"ip": ip, "classifications": {"c2-server": {
                "type": "c2-server", "verdict": "malicious",
                "detected": True,
                "details": [{"source": "plaincand",
                             "verdict": "malicious"}]}}}

        def load_db(self):
            pass

    reg = _patch_registry(monkeypatch, _PlainRegistry())
    with pytest.raises(SystemExit):
        M.main(["--sentinel", "plaincand", "--json"], registry=reg)
    assert "key_probe" not in json.loads(capsys.readouterr().out)
    keyonly = _FakeKeyedSource(KEYS30)
    reg = _patch_registry(monkeypatch,
                    _FakeKeyRegistry(keyonly, KEYS30))
    with pytest.raises(SystemExit):
        M.main(["--sentinel", "keycand", "--json"], registry=reg)
    assert "key_probe" not in json.loads(capsys.readouterr().out)


def test_mixed_sentinel_cli_run_seed_controls_both_legs(
        tmp_path, monkeypatch, capsys):
    from ipdb._eval.corpus import stable_seed
    _gate_env(tmp_path, monkeypatch)
    src = _FakeMixedSource(tmp_path, KEYS_MIXED)
    reg = _patch_registry(monkeypatch,
                    _FakeMixedRegistry(src, IPS30, KEYS_MIXED))
    with pytest.raises(SystemExit):
        M.main(["--sentinel", "mixedcand", "--run-seed", "4321", "--json"], registry=reg)
    payload = json.loads(capsys.readouterr().out)
    assert payload["seed"] == 4321
    assert payload["key_probe"]["seed"] == 4321
    reg = _patch_registry(monkeypatch,
                    _FakeMixedRegistry(src, IPS30, KEYS_MIXED))
    with pytest.raises(SystemExit):
        M.main(["--sentinel", "mixedcand", "--json"], registry=reg)
    payload = json.loads(capsys.readouterr().out)
    assert payload["seed"] == stable_seed("mixedcand")
    assert payload["key_probe"]["seed"] == 20261018


def test_real_registry_exposes_lookup_key(tmp_path, monkeypatch):
    """#1057:真注册表 namespace 必须带 lookup_key —— #1071 的 CLI 测试
    全换假注册表、真跑只走过 IP 腿的 threatfox,没撞到这条线;真跑任何
    带域名 / 网址 / 哈希的源的 --sentinel 都会炸 AttributeError。"""
    _gate_env(tmp_path, monkeypatch)
    ns = M._real_registry()
    assert hasattr(ns, "lookup_key") and callable(ns.lookup_key)


def test_mixed_sentinel_end_to_end_real_registry_with_hash_domain_url(tmp_path):
    """端到端(#1057):真 Source 子类 + rebuild_with_keys + 真 Registry,
    IP 行与域名 / URL / sha256 文件哈希行都进库;IP 腿与查询对象腿经
    真实读路径(文件哈希走 _hash_conclusion.conclude)全部判为本源指控。"""
    from ipdb._eval.sentinel import key_sentinel_probe, sentinel_probe
    from ipdb._registry import Registry
    from ipdb._source_base import Source
    from ipdb._strkeys import rebuild_with_keys

    class _Ev:
        def __init__(self, d):
            self._d = dict(d)

        def to_dict(self):
            return dict(self._d)

    class _RealMixed(Source):
        name = "realmixed"
        filename = "realmixed.csv"
        url = ""
        category = "threat"
        fields = ("marker",)
        has_keys = True
        key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

        def __init__(self, data_dir):
            super().__init__(Path(data_dir))
            # 公网样本段(fuse 对私网地址的判定路径不同,见探针读数)
            ips = [f"89.160.20.{i}" for i in range(1, 26)]
            self._path.write_text("\n".join(ips) + "\n")
            self.ips = ips
            self.keys = ([f"rh{i:02d}.example" for i in range(10)]
                         + [f"http://rh{i:02d}.example/x" for i in range(10)]
                         + ["sha256:" + format(i, "064x") for i in range(10)])

        def harvest(self):
            for ip in self.ips:
                yield f"{ip}/32", _Ev({"classification_type": "c2-server",
                                       "verdict": "malicious"})

        def harvest_keys(self):
            for k in self.keys:
                yield k, _Ev({"classification_type": "c2-server",
                              "verdict": "malicious", "marker": k})

    src = _RealMixed(tmp_path)
    n = rebuild_with_keys(src)
    assert n == 25                      # IP 行数(harvest 25 个地址)
    src.load()
    reg = Registry(sources=[src])
    r_ip = sentinel_probe(src, lambda ip: reg.lookup(ip).to_dict())
    r_key = key_sentinel_probe(src, reg.lookup_key)
    assert r_ip["pass"] is True and r_ip["ok"] == 20
    assert r_key["pass"] is True and r_key["ok"] == 20
    # 文件哈希确实走了真实 _hash_conclusion.conclude 路径(结论词 + 本源证人)
    hash_payload = reg.lookup_key("sha256:" + format(3, "064x"))
    assert hash_payload["conclusion"] == "malicious"
    assert any(d["source"] == "realmixed"
               for d in hash_payload["classifications"]["c2-server"]["details"])


# ── #1447 PR A:键侧哨兵的属性作证通道 ───────────────────────────

class _FakeAssetKeySource(_FakeKeyedSource):
    """只出属性的带键源(smet_nrd 形状):category=asset,fields 带
    ASSET_SLOTS 槽,harvest_keys 照旧交键(探针只消费键)。"""

    name = "assetkey"
    category = "asset"
    fields = ("domain_reg_date",)


class _AttrOnlyKeyRegistry:
    """属性作证布局:每个键都由本源以 attributes[domain_reg_date] 作证,
    无任何指控(_own_accusing_ctypes / _own_asset_axes 消费形状)。"""

    def __init__(self, source):
        self.sources = [source]
        self.disabled = set()

    def lookup_key(self, key, enforce_key_types=False):
        return {"classifications": {},
                "attributes": {"domain_reg_date": [
                    {"source": "assetkey", "value": "2026-12-19",
                     "native_type": None}]}}

    def load_db(self):
        pass


def test_key_sentinel_attr_only_source_passes(tmp_path):
    """只出属性的假键源在 key_sentinel_probe 下通过(属性作证 = 生效):
    抽 20 键全带本源陈述 → pass=True、status OK。"""
    from ipdb._eval.sentinel import key_sentinel_probe
    src = _FakeAssetKeySource(KEYS30)
    r = key_sentinel_probe(src, _AttrOnlyKeyRegistry(src).lookup_key)
    assert r["pass"] is True and r["ok"] == 20 and r["n"] == 20
    assert r["status"] == "OK"


def test_key_sentinel_neither_accusing_nor_attr_fails(tmp_path):
    """指控和属性两样都不沾 → FAILED(pass=False;无证据≠生效)。"""
    from ipdb._eval.sentinel import key_sentinel_probe
    src = _FakeAssetKeySource(KEYS30)

    def empty_lookup(key, *, enforce_key_types):
        return {"classifications": {}, "attributes": {}}

    r = key_sentinel_probe(src, empty_lookup)
    assert r["pass"] is False
    assert r["status"] == "FAILED"
    assert all(p["actual"].startswith("not-accused") for p in r["probes"])


def test_key_sentinel_other_source_same_axis_not_substitute(tmp_path):
    """他源同轴陈述不顶替(评审 P3-7):attributes 轴陈述的 source 是
    别的源,_own_asset_axes 不认 → FAILED、逐键 not-accused(IP 哨兵
    asset 通道同口径,回声禁令)。"""
    from ipdb._eval.sentinel import key_sentinel_probe
    src = _FakeAssetKeySource(KEYS30)

    class _OtherSrcRegistry(_AttrOnlyKeyRegistry):
        def lookup_key(self, key, enforce_key_types=False):
            payload = super().lookup_key(key, enforce_key_types)
            payload["attributes"]["domain_reg_date"] = [
                {"source": "othersrc", "value": "2026-12-19",
                 "native_type": None}]
            return payload

    r = key_sentinel_probe(src, _OtherSrcRegistry(src).lookup_key)
    assert r["pass"] is False and r["status"] == "FAILED"
    assert all(p["actual"].startswith("not-accused") for p in r["probes"])


def test_key_sentinel_cli_attr_only_rc0(tmp_path, monkeypatch, capsys):
    """CLI 接线:只出属性的带键源经 --sentinel 走键探针,属性作证全命中
    → rc 0、channel=key(pass=True)。"""
    _gate_env(tmp_path, monkeypatch)
    reg = _patch_registry(monkeypatch, _AttrOnlyKeyRegistry(_FakeAssetKeySource(KEYS30)))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "assetkey"], registry=reg)
    assert e.value.code == 0
    out = capsys.readouterr().out
    assert "pass=True" in out and "channel=key" in out
    # P1-1 回修防复发:命中时 actual = expected,通过不得再印 FAIL 行
    assert "FAIL " not in out


def test_attr_only_source_end_to_end_real_registry_with_keys(tmp_path):
    """端到端(评审 P2-2):真 Source 子类 + rebuild_with_keys + 真
    Registry —— 证据体(Evidence 形状 dict,带 domain_reg_date 槽)经
    route_record → ingest 属性循环 → 键库 → lookup_key 整段真实读路:
    classifications 空、attributes 有槽;key_sentinel_probe 用真注册表
    通过(属性作证通道在生产形状下成立)。"""
    from ipdb._eval.sentinel import key_sentinel_probe
    from ipdb._registry import Registry
    from ipdb._source_base import Source
    from ipdb._strkeys import rebuild_with_keys

    class _Ev:
        def __init__(self, d):
            self._d = dict(d)

        def to_dict(self):
            return dict(self._d)

    class _RealAttrOnly(Source):
        name = "realattr"
        filename = "realattr.csv"
        url = ""
        category = "asset"
        fields = ("domain_reg_date",)
        ip_rows = False                      # 只键源:无 IP 行
        has_keys = True
        key_types = ("domain",)              # #1371 守卫:has_keys=True 必须声明

        def __init__(self, data_dir):
            super().__init__(Path(data_dir))
            self.keys = [f"e2e{i:02d}.example" for i in range(20)]
            # 原始文件必须存在:stage_keys 对缺文件 = 空源(#982 口径)
            self._path.write_text("\n".join(self.keys) + "\n")

        def harvest(self):
            """只键源:零 IP 行(rebuild 的 IP 腿空转)。"""
            return iter(())

        def harvest_keys(self):
            for k in self.keys:
                # 证据体只有槽键、无 classification_type / verdict:
                # ingest 不变观测,只收 attributes(入口保险的另一面)。
                yield k, _Ev({"domain_reg_date": "2026-12-19"})

    src = _RealAttrOnly(tmp_path)
    assert rebuild_with_keys(src) == 0   # 返回值是 IP 行数(只键源恒 0)
    src.load()
    reg = Registry(sources=[src])
    payload = reg.lookup_key("e2e03.example")
    assert payload["classifications"] == {}
    assert payload["threat"]["verdict"] == "benign"   # 无证据≠指控:弃权拼写
    assert payload["attributes"]["domain_reg_date"] == [
        {"source": "realattr", "value": "2026-12-19", "native_type": None}]
    r = key_sentinel_probe(src, reg.lookup_key)
    assert r["pass"] is True and r["ok"] == 20 and r["n"] == 20
    assert r["status"] == "OK"


class _FakeIpRegistry:
    """IP 通道替身:lookup 恒空载荷(sentinel 探针回查面)。"""

    def __init__(self, source):
        self.sources = [source]
        self.disabled = set()

    def lookup(self, ip):
        return {"ip": ip, "classifications": {}}

    def load_db(self):
        pass


class _FakeGeoSourceMissingRaw:
    """geo_asn 源原始件缺席:pass=None(geo 轴 N/A 不查引擎)+ coverage
    键集取不到 → reason 键 + 信息行(review-1758 P2-6 接线用例;
    covered=None 空分母不冒充 0 不变)。"""

    name = "ghostgeo"
    filename = "ghostgeo.txt"
    category = "geo_asn"
    _path = Path("/nonexistent/ghostgeo.txt")


def test_sentinel_cli_coverage_keyset_unavailable_reason_wiring(
        tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    reg = _patch_registry(monkeypatch, _FakeIpRegistry(_FakeGeoSourceMissingRaw()))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "ghostgeo", "--json"], registry=reg)
    assert e.value.code == 0                    # pass=None(N/A)→ rc 0 不变
    payload = json.loads(capsys.readouterr().out)
    cov = payload["coverage_check"]
    assert cov["covered"] is None and cov["hits"] == 0
    assert "ghostgeo" in cov["reason"]          # 错名进 json reason 键
    # 非 json 面:同一信息行(stdout 信息行不改 rc)
    with pytest.raises(SystemExit) as e2:
        M.main(["--sentinel", "ghostgeo"], registry=reg)
    assert e2.value.code == 0
    out = capsys.readouterr().out
    assert "coverage_check: 键集取不到" in out and "ghostgeo" in out
