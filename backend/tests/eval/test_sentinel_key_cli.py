"""--sentinel 键通道 CLI 接线(#1071 修批 P2-7):只键源(ip_rows=False)
经 `python -m ipdb._eval --sentinel <source>` 走键探针 —— 钉 rc 契约
(全命中 rc=0 / 有缺 rc=1)、JSON 信封 channel=="key"、FAIL 行印出没查
到的查询对象、--run-seed 覆盖缺省种子 20261018。

只测接线不测库件(键探针本体单测在 tests/core/test_keyed_only_sources.py);
fake reg + 进程内 main() 调用(照 test_eval_gate_cli.py 的 _FakeRegistry
写法,零网络零真 DB)。
"""
import json

import pytest

import ipdb._eval.__main__ as M

KEYS30 = [f"evil{i:02d}.example" for i in range(30)]


class _FakeKeyedSource:
    """只键源替身:ip_rows=False 分派键探针的分派面 + harvest_keys 采样面。"""

    name = "keycand"
    filename = "keycand.csv"
    category = "threat"
    ip_rows = False
    has_keys = True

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

    def lookup_key(self, key):
        if key not in self._present:
            return {"classifications": {}}
        return {"classifications": {"c2-server": {
            "type": "c2-server", "verdict": "malicious", "detected": True,
            "details": [{"source": "keycand", "verdict": "malicious",
                         "reliability": 0.5}]}}}

    def load_db(self):
        pass


def _gate_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
    monkeypatch.delenv("IP_RADAR_EVAL_ENV", raising=False)


def _patch_registry(monkeypatch, reg):
    monkeypatch.setattr(M, "_real_registry", lambda: reg)


def test_key_sentinel_cli_all_hit_rc0(tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    _patch_registry(monkeypatch,
                    _FakeKeyRegistry(_FakeKeyedSource(KEYS30), KEYS30))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "keycand"])
    assert e.value.code == 0                    # 全命中 → rc 0
    out = capsys.readouterr().out
    assert "pass=True" in out and "channel=key" in out
    assert "seed=20261018" in out               # 键通道缺省种子(固定值)
    assert "20/20" in out


def test_key_sentinel_cli_missing_rc1_fail_lines_print_keys(
        tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    present = set(KEYS30[:15])                  # 30 成员仅 15 可指控 → 采 20 必有缺
    _patch_registry(monkeypatch,
                    _FakeKeyRegistry(_FakeKeyedSource(KEYS30), present))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "keycand"])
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
    _patch_registry(monkeypatch,
                    _FakeKeyRegistry(_FakeKeyedSource(KEYS30), KEYS30))
    with pytest.raises(SystemExit):
        M.main(["--sentinel", "keycand", "--json"])
    payload = json.loads(capsys.readouterr().out)   # stdout 恰一 JSON 对象
    assert payload["pass"] is True
    assert payload["channel"] == "key"          # 键探针信封标记


def test_key_sentinel_cli_run_seed_overrides_default(
        tmp_path, monkeypatch, capsys):
    _gate_env(tmp_path, monkeypatch)
    _patch_registry(monkeypatch,
                    _FakeKeyRegistry(_FakeKeyedSource(KEYS30), KEYS30))
    with pytest.raises(SystemExit) as e:
        M.main(["--sentinel", "keycand", "--run-seed", "1234"])
    assert e.value.code == 0
    assert "seed=1234" in capsys.readouterr().out   # 显式种子覆盖缺省 20261018
