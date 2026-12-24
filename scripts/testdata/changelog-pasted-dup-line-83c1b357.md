# Changelog

## Unreleased

### 修复 Fixed

  - **物化脚本 1b/3 键级重合探针实参顺序(#1914,#1859 附录 C.2 完整演练查出)**:`scripts/materialize_source.sh` 的键级重合一步(提示行与实跑两处)写成 `--keyed-overlap --self-source <源名> <文件>`,而 `--keyed-overlap` 自己要紧跟 FEED_FILE(`backend/ipdb/_eval/cli_config.py` 的 argparse 定义),真跑必报 `error: argument --keyed-overlap: expected one argument`——脚本按设计走诚实失败路径(「键级重合没出数」+ 回滚指引,rc=2,非静默错),但声明流程里键级重合这一步(#1914,#1859 附录 C.2 完整演练查出)**:`scripts/materialize_source.sh` 的键级重合一步(提示行与实跑两处)写成 `--keyed-overlap --self-source <源名> <文件>`,而 `--keyed-overlap` 自己要紧跟 FEED_FILE(`backend/ipdb/_eval/cli_config.py` 的 argparse 定义),真跑必报 `error: argument --keyed-overlap: expected one argument`——脚本按设计走诚实失败路径(「键级重合没出数」+ 回滚指引,rc=2,非静默错),但声明流程里键级重合这一步在真链路上永远跑不出数。
