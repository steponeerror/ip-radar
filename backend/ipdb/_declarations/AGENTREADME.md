# _declarations/ — agent 说明页(#2388 波7)

**职责**:声明文件与数据目录源的唯一主人。读 YAML 声明文件(一源一文件),校验后编译成与 Python 源类同构的动态类实例,并入发现期;只读,不下载、不重建、不写文件。原为单文件 `ipdb/_declarations.py`,本波搬进本子包。

**包外出口**:只用 `__all__` 里的名字(见 `__init__.py` 末尾,种子 = 生产调用方实际用的名字)。命令行入口 `python -m ipdb._declarations --validate [--data-dir <路径>]` 走 [__main__.py](__main__.py) 薄壳,逐文件打印 `OK`/`ERR`,任一文件有错退出码 1,不依赖注册表。

**与数据目录 `sources.d/` 的关系**:仓内声明目录 `ipdb/sources.d/`(公开源,走 PR)任一文件校验失败 → 启动即炸;数据目录 `$DATA_DIR/sources.d/`(部署者自己的源)单文件失败 → 记错、跳过、继续启动,错误清单在 `declaration_errors`。逐行解析规则与字段词汇表的用户文档在 [../sources.d/README.md](../sources.d/README.md)。

**私源规则**:数据目录声明的源 = 私源(出处:`docs/research/2026-12-21-config-driven-sources/rulings.md` Q4)——不进匿名缺省集、导出、评估基准、公开源数,按 key 显式勾选才可用。

**改它先读**:`tests/source_infra/test_declarations.py`(行为契约与对拍);进源流程与许可闭集见 `doc/SOURCE-ADMISSION.md`。许可闭集 `ALLOWED_LICENSES` 由 `scripts/check_data_license.py` 按 AST 读取,消费方别处不放。
