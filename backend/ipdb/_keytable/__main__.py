"""命令行:python -m ipdb._keytable build|status (--help 看全量)。
包搬进 _keytable/ 后保住原模块的 -m 入口(建表子进程车道 _spawn_build
也走这条,#2388 波 4)。"""
import sys

from ipdb._keytable import main

if __name__ == "__main__":
    sys.exit(main())
