# _tasks — 源更新任务管理器子包

`backend/ipdb/_tasks.py`(2388 行)原样搬进包,唯一模块 [__init__.py](__init__.py),
正文零改动(只改相对 import 的层级与头尾注释)。对外名只有
`UpdateManager`(见 `__init__.py` 尾部 `__all__`);`ipdb._tasks` 的模块名
不变,import 侧无需跟着改。

- 职责 / 入口 / 改它先读 / 不要放:见 [__init__.py](__init__.py) 头部
  docstring 地图注释(10 行,四项固定)。
- 任务状态词表与转移表不在这里,在 [_task_state.py](../_task_state.py);
  状态字段直接写只许走 `_write_state` / `_write_batch_state` 两个写入口,
  守卫见 [test_vocab_contract.py](../../tests/core/test_vocab_contract.py)。
- TLC 建模与行为合同钉子:.pi/skills/verify-update-manager/SKILL.md
  (`spec/SYNC_COMMIT` 钉本目录 `__init__.py` 的 blob hash,内容变了会
  STALE 红门,搬家/改名要按该 SKILL 的 Advance 流程重钉)。
- 调度对拍(字符串路径 + 词名):backend/ipdb/_scheduler.py 的
  `ops-lane-yield-queued` 条目;前端机读对拍:
  frontend/src/tasks/\_\_tests\_\_/taskEvents.test.ts(读 `__init__.py` 数
  `_OPS_LOG_KEEP`)。

不要往这里加第二个模块:卫星模块(`_task_state` / `_rebuild_child` /
`_rebuild_log`)留在顶层是 import 图上的硬边裁决(设计稿 §2.2),见
docs/reports/2027-01-02-restructure/design-revised.md。
