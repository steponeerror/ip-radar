"""命令行壳:``python -m ipdb._strkeys`` = 原 ``python -m ipdb._strkeys_negidx``。

卫星 _strkeys_negidx 搬进本包后(#2388 波5)裸名 -m 入口不复存在;
doc/CHANGELOG.md 记录的建边车 CLI 用这个壳保住等价入口。
main() 返回 None,照抄原模块尾部的裸调(不走 sys.exit)。
"""

from ipdb._strkeys._strkeys_negidx import main

if __name__ == "__main__":
    main()
