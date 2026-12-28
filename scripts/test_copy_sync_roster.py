#!/usr/bin/env python3
"""test_copy_sync_roster.py — 名单数据文件(copy_sync_roster.json)自身的单测(#2148)。

钉四件事:名单读回后与常量解析完整、$const 指向未登记常量时当场报错、
JSON 里出现的每个 $const 名字都在白名单里、note 字段是搬运注释的字符串。
名单内容与搬运动作的等价性由三道锁锁(before/after 逐字节对拍),不在这里重复。

跑法: /home/huxiao/dev/pi-ip-lookup-tool/backend/.venv/bin/python -m pytest scripts/test_copy_sync_roster.py -q
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("check_copy_sync_roster_test", SCRIPTS / "check_copy_sync.py")
ccs = importlib.util.module_from_spec(_spec)
sys.modules["check_copy_sync_roster_test"] = ccs
_spec.loader.exec_module(ccs)

REPO_ROOT = SCRIPTS.parent
ROSTER_JSON = SCRIPTS / "copy_sync_roster.json"


def test_roster_loads_resolved():
    """名单从 JSON 读回并解掉 $const:长度 105、无残留 $const 对象、schema 全绿。"""
    assert len(ccs.ROSTER) == 105
    found: list[dict] = []

    def walk(node):
        if isinstance(node, dict):
            if set(node.keys()) == {"$const"}:
                found.append(node)
                return
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    for e in ccs.ROSTER:
        walk(e)
    assert found == []
    assert ccs.validate_schema(REPO_ROOT) == []


def test_unknown_const_fails_loudly():
    """$const 指向未登记的常量:_resolve 当场抛 ValueError 并点名。"""
    try:
        ccs._resolve({"x": {"$const": "NOPE"}})
    except ValueError as exc:
        assert "NOPE" in str(exc)
    else:
        raise AssertionError("未登记的常量名没有报错")


def test_every_const_ref_registered():
    """直接读 JSON:所有 $const 名字都落在 _ROSTER_CONSTS 白名单里,且名单非空。"""
    raw = json.loads(ROSTER_JSON.read_text(encoding="utf-8"))
    names: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            if set(node.keys()) == {"$const"}:
                names.add(node["$const"])
                return
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    for e in raw:
        walk(e)
    assert names, "JSON 里没有收集到任何 $const 引用"
    assert names <= set(ccs._ROSTER_CONSTS), names - set(ccs._ROSTER_CONSTS)


def test_note_is_string():
    """note(搬运名单注释的落点)若存在必须是字符串;至少一条有 note。"""
    with_note = [e for e in ccs.ROSTER if "note" in e]
    assert with_note, "没有任何条目带 note(注释搬运丢失)"
    for e in with_note:
        assert isinstance(e["note"], str), e["id"]
