#!/usr/bin/env python3
"""THIRD-PARTY-NOTICES 同步闸(工单 #1625)。

薄壳:用当前解释器跑 scripts/generate_third_party_notices.py --check。
口径(两轮 CI 实跑换来的,详见生成脚本 docstring):frontend/ops 面 +
头部逐字节比对;backend 面 = constraints.txt 钉版行(名+版本必核),许可串
仅当当前环境装了该钉版(且版本与钉版一致,#1659)才重验——CI backend job
环境不装个别钉版(实测 cabby==0.1.23 缺阵),整件逐字节比对在 CI 必红;runner
系统 Python 若预装同名包且版本与钉版不符,也按同一放宽口径(#1659)——runner
预装哪些同名包、什么版本没有量过,#1686 的 CI 只证 frontend 腿在 runner 上过闸。
本地环境齐全时退化为整件逐字节比对。
"""
from __future__ import annotations

import runpy
import sys
from pathlib import Path

GENERATOR = Path(__file__).resolve().parent / "generate_third_party_notices.py"

if __name__ == "__main__":
    sys.argv = [str(GENERATOR), "--check", *sys.argv[1:]]
    runpy.run_path(str(GENERATOR), run_name="__main__")
