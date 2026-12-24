"""源分类只读命令(票 #1487,2026-12-19 所有者裁:运营卡片尾巴按源分类选,
分类来源 = 后端源注册表,JS / feeds.txt / 任何清单不得手抄分类表)。

用法(python 任意解释器,cwd 任意;stdout 每行 `源名<TAB>分类`,覆盖
_sources/ 与 sources.d/ 全部已声明源类(#1798 T2 起含声明源),顺序 = 源名排序):

    python backend/ipdb/_source_categories.py

纯导入即列出:不读数据目录、不联网(运营 cron 与测试都能跑);声明源(#1798 T2)
会实例化 10 个声明实例(与注册表同律,仍不碰网络)。
实现绕开 `ipdb/__init__` 的 import 链——`_registry` 模块体在 import 期就
`default = build_default_registry()`(实例化全部源、读数据目录),而这里
只需要每个源类上的 `name` / `category` / `fields` 类属性。做法:先往
sys.modules 塞一个只有 `__path__` 的 stub 包 `ipdb`,再逐模块 import
`ipdb._sources.<stem>`,源模块的相对导入(`from .._source_base import …`)
照常解析到真实文件,但包 `__init__` 不执行。类判定与 `_discover_sources`
镜像(isinstance type + name/fields 属性 + __module__ 同模块);同一模块
多类各出一行,名字重复不会发生;仓内 sources.d 声明源(#1798 T2)经
`_declarations._scan_repo_yaml` 同一套扫描并进名单,行按源名排序。
测试上下文里 `ipdb` 已被正常导入时不套 stub——此时分类经正常
import 面读到的就是注册表共享表同一套。
"""

import importlib
import sys
import types
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]  # backend/


def discover_categories():
    """返回 [(源名, 分类), …];判定面镜像 _discover_sources 的类筛选。"""
    root_already = "ipdb" in sys.modules
    if not root_already:
        stub = types.ModuleType("ipdb")
        stub.__path__ = [str(BACKEND_DIR / "ipdb")]
        stub.__package__ = "ipdb"
        sys.modules["ipdb"] = stub
        saved_path = list(sys.path)  # 评审 P3-1(#1533):退出时整段恢复,不残留
        sys.path.insert(0, str(BACKEND_DIR))
    try:
        rows = []
        sources_dir = BACKEND_DIR / "ipdb" / "_sources"
        for module_path in sorted(sources_dir.glob("*.py")):
            stem = module_path.stem
            if stem.startswith("_"):
                continue
            mod = importlib.import_module(f"ipdb._sources.{stem}")
            for attr_name in dir(mod):
                obj = getattr(mod, attr_name)
                if (isinstance(obj, type)
                        and hasattr(obj, "name")
                        and hasattr(obj, "fields")
                        and obj.__module__ == mod.__name__):
                    rows.append((obj.name, obj.category))
        # 仓内声明源(#1798 T2):纯 IP 名单源已迁 ipdb/sources.d,类文件
        # 扫描看不见它们——命令镜像 _discover_sources 的发现面,声明半边
        # 经 _declarations 同一套仓内 YAML 扫描(校验 fail-loud 与注册表
        # 同律);经 import_module("ipdb._declarations") 走,本文件被
        # spec_from_file_location / 直接执行时没有父包,相对导入不可用
        # (与上面 _sources 模块同一套 stub 解析);data_dir 传声明目录
        # 本身(声明实例只存不读,同 _sample_errors 的「只读用途;
        # 实例化不碰盘内容」注释),不碰真实数据目录,保住本命令
        # 「不读数据目录、不建目录」的承诺。
        _decl = importlib.import_module("ipdb._declarations")
        known_names, known_filenames, tiers = _decl._python_source_profile()
        repo_insts = _decl._scan_repo_yaml(
            _decl.repo_decl_dir(), known_names, known_filenames,
            tiers)[0]
        for inst in repo_insts:
            rows.append((inst.name, inst.category))
        rows.sort(key=lambda r: r[0])
        return rows
    finally:
        if not root_already:
            # stub 摘除(评审 P3-1,#1533):`ipdb` 与全部 `ipdb.` 前缀子模块
            # 统一摘除,sys.path 整段恢复——只 pop 根包会留下 ipdb._sources.*
            # 等子模块与被 insert 的路径项,测试/工具先调一次就有残留。
            for key in [k for k in sys.modules if k == "ipdb" or k.startswith("ipdb.")]:
                sys.modules.pop(key, None)
            sys.path[:] = saved_path


if __name__ == "__main__":
    for name, category in discover_categories():
        print(f"{name}\t{category}")
