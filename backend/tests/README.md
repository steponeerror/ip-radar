# backend/tests — 写法约定与跑法

写 `tests/core` 之前先读这一页。三条约定来自 #614 评审建议 D(#640 落档),
守的都是同一件事:**不让「上一个文件跑过什么」影响「我这一个文件红不绿」**。

## 怎么跑

挡门口径是整目录合跑(CI 另开 xdist,见下);单进程形态:

```bash
cd backend
python -m pytest tests/core -q
```

CI 从 #557/#614 起把 `tests/core` 整目录合跑并挡门(`.github/workflows/ci.yml`
的 "Tests — core/ whole-dir (#557)" 步骤);#2232 起这一步开 xdist
(`-n auto --dist loadfile`:同一文件始终在同一个 worker,每个 worker 内按
字母序合跑)。整目录单进程(`python -m pytest tests/core -q`)和逐文件两种
跑法都在夜间参考跑 `.github/workflows/backend-reference.yml`(#1172 起:每天
一次 + 手动触发),**参考不挡门**。「单跑绿」只是排查参考,
「整目录绿」才是挡门标准(The whole-dir run is the gate; per-file runs are
reference only)。

## 目录地图(#2113)

backend/tests 顶层不再放测试文件,按主题归目录(#2113 起):

| 目录 | 内容 |
|---|---|
| `tests/ops/` | ops 轮族(spawn 契约、台账、store/read/review/ruling、rounds、precedent schema 等 22 个文件)+ `fixtures/`(ops_archive_rounds 夹具) |
| `tests/core/` | 核心面(paths、SSE 心跳、约定门等) |
| `tests/alerts/` | 告警通道(lark callback 等) |
| `tests/source_infra/` | 源基础设施(分类表、freshness 等) |
| `tests/auth/` | 鉴权与路由门 |
| `tests/sources/` | 情报源下载与重建面(逐源下载/守卫、重建写侧、去重/license 等) |
| `tests/eval/` | eval 套件(评分、裁决、真值层、月度/keyed 轮、CLI 等) |
| `tests/lookup/` | 查询管线(字段拼装、join、归一、schema 路由、错误面等) |
| `tests/evidence/` | 逐源证据面(abuseipdb、firehol、spamhaus 等黑名单证据测试) |

`tests/ops` 挡门跑法(CI backend_toplevel 同口径):

```bash
cd backend
python -m pytest tests/ops -q
```

`backend/scripts/` 每个工具的归属测试登记在 `tests/core/test_scripts_tool_roster.py`;
新工具落地同一提交登记(名册测试会拦没登记的新文件,#2115)。

## tests/core 三条写法约定

core 里多个测试文件在同一条 Python 进程里前后脚跑:注册表、`main.manager`
这样的进程级单例、环境变量,全是共享的。下面三条约定逐条有仓内正反例
(反例是留了案底的旧写法,别照抄):

### 1. 不依赖执行顺序

> 不指望别的测试文件先替自己建好状态;自己要的状态自己建。
> (Build your own state; never assume another test file already set it up.)

- 正例:`backend/tests/conftest.py` 的 `tiny_db` 夹具——要库就在
  `tmp_path` 里自己 rebuild 一个最小 LMDB,并经正门 `install_sources` 装上。
- 反例(案底):`backend/tests/core/test_main_routes.py:63` 的 `setup_class`
  旧写法在装配期裸 `load_db()`,吃的是「环境碰巧是什么」;#604 的偶红
  (组合跑才红、单跑复现不了)就是这类顺序/状态依赖,取证记录在
  `test_main_routes.py:21-31` 的夹具 docstring 里。

### 2. 不留活的共享对象

> 跑真 lifespan 的测试,结束时要把自己留下的后台线程、任务队列、监听端口
> 收干净。(Don't leave live shared objects behind — threads, task queues,
> listening ports — after a test that runs the real lifespan.)
> 先例:`backend/tests/core/test_main_routes.py` 的卸载夹具。
> 反向也一样:#2232 起,前序文件留在线程本地槽里的状态(如 mat_s 读数)
> 会让本文件的进场断言假红——要用线程本地槽的用例进场先取一次丢残留。

- 正例:`backend/tests/core/test_main_routes.py:20` 的
  `_drain_singleton_manager` 夹具——每个用例结束逐任务 `cancel()`、轮询到
  全部终态;真排任务想不打就打桩的先例是 `tests/core/test_startup.py:75`
  (`enqueue_stale` 打桩)。
- 反例(案底):`test_main_routes.py:633-644`——不打桩时 warm 分支真
  `_startup` 会往进程级单例 manager 排几十条补账任务,其中三条真 urlopen;
  这正是 #604 偶红的真因。整目录合跑下,谁留了活口由
  `backend/tests/core/test_rebuild_subprocess.py:31` 的进场断言当场指出。
  xdist 下进场断言只看得见同一个 worker 上的前序文件;跨 worker 的泄漏由每条
  测试后的 `no_inflight_leaks` 夹具抓(`backend/tests/conftest.py`)。

### 3. 不往真数据目录写

> 要数据目录的测试用 `tmp_path`。测试进程里 `IP_RADAR_DATA_DIR` 一律被
> conftest 顶部覆盖为临时目录(#909/#1151;注册表路径在 ipdb 导入期冻结,
> 兜底必须早于任何 ipdb import),卡 4-2(U1)起每测夹具再把它指到当测
> 的 tmp_path/data 并换注册表,测试体永远不写环境目录;显式
> `IP_RADAR_ACCEPT_REAL_DATA=1` 只保留 import 期 / 收集期窗口的旧语义
> (告警),不再能让测试体写到真目录。会话前后 conftest 还会清点比对
> 被盯的真数据目录(#1228 起,环境预设目录只在显式
> `IP_RADAR_ACCEPT_REAL_DATA=1` 时被盯),任何测试写了它,当次会话以
> ERROR 红并点名文件(#1151)。显式 `IP_RADAR_ACCEPT_REAL_DATA=1` 且数据
> 目录指向真目录时,import / 收集期窗口的写入会红——这正是清点比对要
> 抓的行为,运行记录文件不在豁免之列。(Never write the real
> `<backend>/data`: use `tmp_path`; the test process always gets a temp
> `IP_RADAR_DATA_DIR`, and a session-wide inventory check fails the run
> if the real dir changes.)

- 正例:`backend/tests/conftest.py` 的 `tiny_db`(显式把
  `IP_RADAR_DATA_DIR` setenv 到 `tmp_path`);确需真数据的用例先例是
  `tests/core/test_eval_cli_json.py:59`(`:69` 读显式声明的数据目录,
  `:106-:109` 同一判据做 skip)。
- 反例(案底):`test_main_routes.py:63-66`——ambient env 未设时真读/
  自愈写真 `backend/data`(#606 取证 data_writes.md 写者表)。

## conftest 兜底规则(各一句)

- `backend/tests/conftest.py` 模块顶部(修批 P2-5 改实口径,#1151 收紧):
  整个测试进程里 `IP_RADAR_DATA_DIR` 一律覆盖为临时目录,启动 pytest 前
  设的值只在显式 `IP_RADAR_ACCEPT_REAL_DATA=1` 时的 import 期 / 收集期
  窗口被保留(并告警;card4 U1 起每测夹具随后仍隔离到当测临时目录,
  开关不再能让测试体写到环境目录)——注册表
  源路径在 ipdb 导入期一次性冻结,兜底必须在任何 ipdb import 之前生效
  (#909);生产的「未设回落 `<backend>/data`」在测试进程里不可达。
- `backend/tests/conftest.py` `_real_data_dir_inventory_check`(会话级
  autouse,#1151):会话开始(`pytest_sessionstart`)前后各清点一遍被盯
  目录(显式 `IP_RADAR_ACCEPT_REAL_DATA=1` 时的环境预设目录——每测隔离
  后仍盯它是因为 import / 收集期窗口与残留 daemon 线程仍可能写它;本检出
  `<backend>/data`、#999 两条门向上找到
  的目录),收尾只把「本会话自己写过/删过的路径」的差异判红并点名
  文件(#1904 写入归因审计钩子;只跳过 `lock.mdb`,只读打开
  LMDB 也会新建它)。外部并发写入者(别的会话 / 脚本同时写共享真
  目录)造成的差异降为 warning,不再算本会话的错(#1904);
  本会话自己的写入含收集期导入、daemon 线程、经 `lmdb.open` 写库,
  照旧必红(Path 对象写入也一样:review-1906-r2 P1-1 实测 CPython
  3.12.3 的 open 事件参数已是 str,conftest 仍 os.fspath 统一一次)。
  已知盲区(审计钩子是进程级的):经子进程泄漏出去的写入、
  重建子进程车道(`IP_RADAR_REBUILD_SUBPROCESS=1`)与
  `_batch_pool` spawn worker 都看不见,由 #909 顶部兜底拦;
  另有(review-1906-r2 P2-3)三类:④os.* 经 `dir_fd` 传裸文件名
  (如 `backend/ipdb/_ops_store.py` 的 `atomic_write_text`,审计参数
  不含目录、按 cwd 解析匹配不上);⑤sqlite3 在 C 层开文件不发
  open 事件(`backend/ipdb/_alerts/__init__.py`、`_scan.py`,只有
  `IP_RADAR_ACCEPT_REAL_DATA=1` 或 `SOURCE_STATE_PATH` 指真目录才
  碰得到);⑥会话中途才出现的被盯目录不按归因过滤,直接全量判
  本会话(宁多算勿漏算,#1151 修批 P2-a 场景)。开关
  `IP_RADAR_WRITE_AUDIT_HOOK=0` 时整钩子不装,收尾所有差异只
  warning(sessionstart 会打一条 warning,不会静默)。
- `backend/tests/conftest.py` `_default_data_dirs_off_real_checkout`
  (会话级 autouse):`IP_RADAR_AUTH_DB` 未设时兜底指到 pytest 临时目录
  并告警一次(lifespan 运行期才落点,不涉导入期冻结,session 级够用)。
- `tests/core/` **没有自己的 conftest.py**,上面这份会话级兜底原样覆盖
  core;core 特有的共用夹具不进 conftest,在各文件内 autouse 定义
  (卸载夹具 `test_main_routes.py:20`、进场断言
  `test_rebuild_subprocess.py:31`)。
