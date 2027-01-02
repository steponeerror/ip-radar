"""``python -m ipdb._declarations`` 入口壳(#2388 波7):逻辑一概不复制,
转调包的 ``main``(原 ``ipdb/_declarations.py`` 的命令行,行为不变)。"""
import sys

from ipdb._declarations import main

if __name__ == "__main__":
    sys.exit(main())
