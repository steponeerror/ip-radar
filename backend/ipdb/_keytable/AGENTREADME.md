# `_keytable/`

键表查询层与建表 / 重建 / 预热编排(#2388 波 4,由平铺 `_keytable.py` 原样搬成单文件包;行为零变化,字节级门与等价门把着)。

## 地图

- `__init__.py` — 全部正文(原 `_keytable.py` 一字未改的搬运):建表(`build_table` / `main` CLI)、读侧视图(`get_view` / `bloom_miss` / `retention_skip`)、建表子进程车道(`_spawn_build`,经 `python -m ipdb._keytable` 派生,由 `__main__.py` 承接)。
- `__main__.py` — `-m` 入口薄壳,只 import 包内 `main` 再 `sys.exit`。

## 改它先读

- 两段提交纪律:新纪元目录 → 逐数据文件 fsync → `meta.json` → fsync 目录 → `.ptr` 最后写 → 删旧纪元目录;ptr 没换之前任何失败 = 旧表原样(照 `_segtable.build_family` 顺序)。
- 调度节拍常量与段表共用(10 分钟去抖 / 30 分钟上限,所有者裁决 R2=a):见 `__init__.py` 顶部对 `_segtable` 的注释,不要另立一套。
- 布隆只多报不漏报:键型过滤按 meta 的每源 `key_types` 在读侧做,布隆命中不等于键在表里(读侧逐条核对)。
- 公开测试缝:`GET_VALVE` / `SPAWN_BUILD` / `BUILD_TABLE` 三个模块级名字,测试用 setattr 不 monkeypatch 私名(私名补丁基线闸)。

## 不要放

- 键编码格式(归 `_strkeys`)、段表存储(归 `_segtable`)、哈希留存(归 `_hashretention`)。
- 平铺模块(`ipdb/_xxx.py`)回搬;新文件先进本包,再议。
