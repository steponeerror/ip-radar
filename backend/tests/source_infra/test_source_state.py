"""Tests for the persisted source enabled/disabled store."""
from ipdb._source_state import load_disabled, save_disabled


def test_missing_file_returns_empty_set(tmp_path):
    assert load_disabled(tmp_path / "missing.json") == set()


def test_round_trip(tmp_path):
    p = tmp_path / "state.json"
    save_disabled({"spamhaus", "otx"}, p)
    assert load_disabled(p) == {"spamhaus", "otx"}


def test_empty_set_persisted(tmp_path):
    p = tmp_path / "state.json"
    save_disabled(set(), p)
    assert load_disabled(p) == set()


def test_save_creates_parent_dirs(tmp_path):
    p = tmp_path / "nested" / "dir" / "state.json"
    save_disabled({"firehol"}, p)
    assert p.exists()
    assert load_disabled(p) == {"firehol"}


def test_corrupt_file_returns_empty(tmp_path):
    p = tmp_path / "state.json"
    p.write_text("{not valid json")
    assert load_disabled(p) == set()


# ── #1371:整文件读写(key_types 块与 disabled 块互不抹除)──────────

from ipdb._source_state import load_state, save_state  # noqa: E402


def test_state_defaults_all_enabled(tmp_path):
    st = load_state(tmp_path / "missing.json")
    assert st["disabled"] == set()
    assert st["key_types"] == {"domain": True, "url": True, "hash": True}


def test_state_round_trip(tmp_path):
    p = tmp_path / "state.json"
    save_state(p, disabled={"a"}, key_types={"url": False})
    st = load_state(p)
    assert st == {"disabled": {"a"},
                  "key_types": {"domain": True, "url": False, "hash": True}}


def test_state_missing_key_type_means_enabled(tmp_path):
    p = tmp_path / "state.json"
    p.write_text('{"disabled": [], "key_types": {"hash": false}}')
    assert load_state(p)["key_types"] == {"domain": True, "url": True,
                                          "hash": False}


def test_state_corrupt_file_all_enabled(tmp_path):
    p = tmp_path / "state.json"
    p.write_text("{not valid json")
    st = load_state(p)
    assert st["disabled"] == set()
    assert st["key_types"] == {"domain": True, "url": True, "hash": True}


def test_save_disabled_preserves_key_types_block(tmp_path):
    """两个写者互不抹除(#1371 任务书 2.3):先存 key_types 块,再走旧
    save_disabled 入口,块必须还在;反向同理。"""
    p = tmp_path / "state.json"
    save_state(p, disabled=set(), key_types={"url": False})
    save_disabled({"spamhaus"}, p)
    st = load_state(p)
    assert st["disabled"] == {"spamhaus"}
    assert st["key_types"]["url"] is False
    save_disabled(set(), p)
    assert load_state(p)["key_types"]["url"] is False


def test_save_state_creates_parent_dirs(tmp_path):
    p = tmp_path / "nested" / "dir" / "state.json"
    save_state(p, disabled=set(), key_types={})
    assert load_state(p)["key_types"]["domain"] is True
