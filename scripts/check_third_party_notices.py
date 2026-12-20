#!/usr/bin/env python3
"""THIRD-PARTY-NOTICES 同步闸(工单 #1625)。

薄壳:用当前解释器重跑 scripts/generate_third_party_notices.py --check,
入库件与重新生成的 doc/THIRD-PARTY-NOTICES.md 逐字节一致才绿(哲学 6:
同数据重跑比对)。backend 面要求当前环境装了 backend 依赖,故本闸挂在
repo_gates job(requirements-dev 含 -r requirements.txt)。

backend 残留包排除表与字节级口径见生成脚本模块 docstring(#1623 待裁)。
"""
from __future__ import annotations

import runpy
import sys
from pathlib import Path

GENERATOR = Path(__file__).resolve().parent / "generate_third_party_notices.py"

if __name__ == "__main__":
    sys.argv = [str(GENERATOR), "--check", *sys.argv[1:]]
    runpy.run_path(str(GENERATOR), run_name="__main__")
