"""Persisted enabled/disabled state for sources.

Stores the set of DISABLED source names plus the per-key-type query
switches (#1371, decisions.md D7) as JSON. Absence from the disabled set
means enabled; a missing key-type entry means enabled (default: all
types on). A missing or corrupt file is treated as all-enabled so the
feature is non-breaking on first deploy.

#1371:the file is read/written as a whole (load_state / save_state) so
the two blocks (disabled sources, key-type switches) never clobber each
other — two independent single-block writers would erase the other
block on every save.
"""
import json
import logging
import os
import threading
from pathlib import Path

logger = logging.getLogger(__name__)

_lock = threading.Lock()

# 三个合法键类型(#1371 decisions.md 接口约定 1:顺序固定 domain→url→hash;
# 缺席的键 = 开,与「块缺失 = 全开」同一语义)。
KEY_TYPES = ("domain", "url", "hash")


def load_state(path: Path) -> dict:
    """Read the whole state file.

    Returns {"disabled": set[str], "key_types": {type: bool}} with all
    three key types always present. Missing or corrupt file → empty
    disabled set + all types enabled."""
    if not path.exists():
        return {"disabled": set(), "key_types": {t: True for t in KEY_TYPES}}
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError) as e:
        logger.warning("source state %s unreadable (%s); treating as all-enabled", path, e)
        return {"disabled": set(), "key_types": {t: True for t in KEY_TYPES}}
    raw_kt = data.get("key_types") or {}
    return {"disabled": set(data.get("disabled", [])),
            "key_types": {t: bool(raw_kt.get(t, True)) for t in KEY_TYPES}}


def save_state(path: Path, *, disabled: set[str], key_types: dict) -> None:
    """Atomically persist both blocks (temp file then os.replace).

    key_types is normalized to the three known types in fixed order;
    unknown entries are dropped (writer-side guard, same three values
    the PATCH route accepts)."""
    payload = json.dumps({
        "disabled": sorted(disabled),
        "key_types": {t: bool(key_types.get(t, True)) for t in KEY_TYPES},
    })
    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(payload)
        os.replace(tmp, path)


def load_disabled(path: Path) -> set[str]:
    """Thin wrapper: disabled set only (#1371 起经 load_state 整文件读)."""
    return load_state(path)["disabled"]


def save_disabled(names: set[str], path: Path) -> None:
    """Thin wrapper: writes the disabled set while preserving the
    key_types block already on disk (整文件读写,不抹对方块).

    #1371 评审 P2-4 起生产写路径不再走这里(Registry.set_source_enabled
    直接 save_state 带内存态 key_types,不做磁盘回读);本包装只留给
    测试与旧调用方——回读把磁盘当 key_types 真源,与「内存态是唯一
    真源」相悖。"""
    save_state(path, disabled=set(names),
               key_types=load_state(path)["key_types"])
