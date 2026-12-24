"""共享测试工具(评审 review-1907 P2-6):从注册表取迁移源的声明编译类。

#1798 T2 批 1 起迁移源的类文件已删,类属性面钉在声明编译类上;取法
此前在各测试文件各抄一份(收集期就调 reg.sources(),注册表重建时
还会串场)。收成这一个惰性函数:测试体内调用,单点同律。
"""

from ipdb._registry import sources as _reg_sources


def declared_cls(name: str) -> type:
    """按源名取声明编译类(注册表唯一事实源;找不到 = StopIteration 显式炸)。"""
    return type(next(s for s in _reg_sources() if s.name == name))
