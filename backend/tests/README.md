# backend/tests — 写法约定与跑法

写 `tests/core` 之前先读这一页。三条约定来自 #614 评审建议 D(#640 落档),
守的都是同一件事:**不让「上一个文件跑过什么」影响「我这一个文件红不绿」**。

## 怎么跑

挡门跑法与 CI 相同——`tests/core` 整目录一个进程合跑:

```bash
cd backend
python -m pytest tests/core -q
```

CI 从 #557/#614 起,把 `tests/core` 放在**一个进程里整目录合跑并挡门**
(`.github/workflows/ci.yml` 的 "Tests — core/ whole-dir (#557)" 步骤,命令
`python -m pytest tests/core -q`);逐文件各起进程的跑法只在 `backend_reference`
档,`continue-on-error`,**参考不挡门**。所以「单跑绿」只是排查参考,
「整目录一个进程绿」才是挡门标准(The whole-dir single-process run is the
gate; per-file runs are reference only)。

## tests/core 三条写法约定

core 里多个测试文件在同一条 Python 进程里前后脚跑:注册表、`main.manager`
这样的进程级单例、环境变量,全是共享的。下面三条约定逐条有仓内正反例
(反例是留了案底的旧写法,别照抄):

### 1. 不依赖执行顺序

> 不指望别的测试文件先替自己建好状态;自己要的状态自己建。
> (Build your own state; never assume another test file already set it up.)

- 正例:`backend/tests/conftest.py:96` 的 `tiny_db` 夹具——要库就在
  `tmp_path` 里自己 rebuild 一个最小 LMDB,并经正门 `install_sources` 装上。
- 反例(案底):`backend/tests/core/test_main_routes.py:61` 的 `setup_class`
  旧写法在装配期裸 `load_db()`,吃的是「环境碰巧是什么」;#604 的偶红
  (组合跑才红、单跑复现不了)就是这类顺序/状态依赖,取证记录在
  `test_main_routes.py:21-31` 的夹具 docstring 里。

### 2. 不留活的共享对象

> 跑真 lifespan 的测试,结束时要把自己留下的后台线程、任务队列、监听端口
> 收干净。(Don't leave live shared objects behind — threads, task queues,
> listening ports — after a test that runs the real lifespan.)
> 先例:`backend/tests/core/test_main_routes.py` 的卸载夹具。

- 正例:`backend/tests/core/test_main_routes.py:20` 的
  `_drain_singleton_manager` 夹具——每个用例结束逐任务 `cancel()`、轮询到
  全部终态;真排任务想不打就打桩的先例是 `tests/core/test_startup.py:75`
  (`enqueue_stale` 打桩)。
- 反例(案底):`test_main_routes.py:634-637`——不打桩时 warm 分支真
  `_startup` 会往进程级单例 manager 排几十条补账任务,其中三条真 urlopen;
  这正是 #604 偶红的真因。整目录合跑下,谁留了活口由
  `backend/tests/core/test_rebuild_subprocess.py:28` 的进场断言当场指出。

### 3. 不往真数据目录写

> 要数据目录的测试用 `tmp_path`,或显式设 `IP_RADAR_DATA_DIR`;不设时
> conftest 会兜底到临时目录并告警(#606/#604)。(Never write the real
> `<backend>/data`: use `tmp_path` or set `IP_RADAR_DATA_DIR` explicitly.)

- 正例:`backend/tests/conftest.py:96-110`(`tiny_db` 显式把
  `IP_RADAR_DATA_DIR` setenv 到 `tmp_path`);确需真数据的用例先例是
  `tests/core/test_eval_cli_json.py:60`(显式声明真数据目录 + 同源 skip
  判据,`:113` 再 setenv 给子进程)。
- 反例(案底):`test_main_routes.py:61-66`——ambient env 未设时真读/
  自愈写真 `backend/data`(#606 取证 data_writes.md 写者表)。

## conftest 兜底规则(各一句)

- `backend/tests/conftest.py:41` `_default_data_dirs_off_real_checkout`
  (会话级 autouse):整个测试进程里 `IP_RADAR_DATA_DIR` / `IP_RADAR_AUTH_DB`
  未设时,兜底指到 pytest 临时目录并告警一次——生产的「未设回落
  `<backend>/data`」在测试进程里不可达,暗依赖真数据的用例当场暴露;
  之所以是 session 级而不是用例级,是因为 core 多个文件在 `setup_class`
  里 `load_db`,用例级夹具盖不住装配窗口(conftest.py:46-52)。
- `tests/core/` **没有自己的 conftest.py**,上面这份会话级兜底原样覆盖
  core;core 特有的共用夹具不进 conftest,在各文件内 autouse 定义
  (卸载夹具 `test_main_routes.py:20`、进场断言
  `test_rebuild_subprocess.py:28`)。
