"""后台线程登记处:一张「名字 →(停止动作,等待动作)」的有序表,加一次
「倒序发停止、倒序限时等」。

为什么没有「起」动作:何时起、以什么参数起仍由各模块自己的 ``_ensure_*``
决定;登记处只管「怎么停、怎么等」。没有开关、没有兼容层——服务关停路径
和测试收尾都只走 ``stop_all_and_wait`` 这一个入口。

为什么倒序:后起的后台件可能依赖先起的(如 manager 依赖已建好的库),
关停按后登记先停,依赖方先退,被依赖方最后退。出处:所有者 2026-12-25
裁决(Q15 用标准库、Q18 关停等待 5 秒均分)+ 设计件
``design-card4-thread-registry.md`` §2(卡 4 / #2055)。

为什么按剩余条数均分而不是按总时限等:保温线程一轮可能要几分钟,若每条
都给满总时限,一条卡死会饿死后面的所有 manager。每条开等前算
「剩余墙钟 ÷ 还没等的条数」,早结束的把时间让给后面;某条超时只进
「没等完」名单,整体不抛异常。

线程模型:模块级表由一把 ``threading.Lock`` 保护,动作一律在锁外调——
worker 在 ``finally`` 里注销自己时不能再要这把锁。import 时不起线程、
不读环境变量、不读写文件、不 import ``ipdb`` 的其他模块(标准库只有
``threading`` / ``time`` / ``logging``,Q15 裁决)。
"""
import logging
import threading
import time

logger = logging.getLogger(__name__)

_lock = threading.Lock()
# 名字 →(停止动作或 None,等待动作或 None);dict 保插入序,同名顶掉旧条
# 并挪到表尾。
_entries: dict = {}
# unique_name 的代发序号,按 kind 计数,注销不回收。
_name_counters: dict = {}


def register(name, stop=None, wait=None):
    """登记一个后台件。``stop`` 是无参停止动作,``wait`` 收「最多等几秒」、
    回「等到了没有」。同名再登记:顶掉旧条并挪到表尾。

    契约(评审 2026-12-26 定,调用方 U3–U5 依此实现):
    - ``stop_all_and_wait`` 每轮只处理调用那一刻的快照;停的过程中
      新登记的条目不在本轮内。
    - 停止动作会被多轮重复调(测试收尾每测一次、服务关停再一次),
      必须幂等。
    - 等待动作必须回真布尔值;回 ``None`` 按「没等到」算
      (``if not ok``),线程对象请用 ``join`` 包装而非直接交 ``join`` 方法。
    - 时限只约束等待阶段;停止动作若阻塞不受它约束
      (现有停止动作都是发信号,非阻塞)。"""
    with _lock:
        _entries.pop(name, None)
        _entries[name] = (stop, wait)


def unregister(name):
    """注销。幂等:没登记过的名字调了也不抛。"""
    with _lock:
        _entries.pop(name, None)


def names():
    """现有名单,按登记先后。"""
    with _lock:
        return list(_entries)


def wait_count():
    """带等待动作的条数(只读快照)。测试收尾的总时限按它算(#2328:
    每条等待者至少拿到 10 秒、封顶 60 秒,均分规则本身不改——所有者
    2026-12-25 裁决 Q18)。"""
    with _lock:
        return sum(1 for _n, (_s, w) in _entries.items() if w is not None)


def unique_name(kind):
    """代发序号:第一个实例叫本名,之后 ``kind-2``、``kind-3``……
    注销不回收序号(测试里同 kind 的实例会互相顶掉名字)。"""
    with _lock:
        n = _name_counters.get(kind, 0) + 1
        _name_counters[kind] = n
    return kind if n == 1 else f"{kind}-{n}"


def join_thread(thread, timeout):
    """等线程退出,回「它已经不在跑」。没起过或已结束的线程不用等。
    各登记点的等待动作统一走这里(U4,#2055)。"""
    if thread is not None and thread.is_alive():
        thread.join(timeout)
    return thread is None or not thread.is_alive()


def stop_all_and_wait(timeout):
    """停全部再等全部,回「没等完的名字」名单;自己不抛异常。

    1. 先取表的倒序快照(后登记的先停)。
    2. 第一阶段:逐条发停止动作;某条抛异常只 ``logger.exception``
       (带名字),继续下一条。
    3. 第二阶段:按同一倒序逐条等。每条开等之前算上限 = 剩余墙钟 ÷
       还没等的条数(含当前这条),早结束的让时间给后面。等待动作回假,
       或自己抛了异常 → 名字进「没等完」名单;没有等待动作的条目不占
       时间、不进名单。
    4. 时限 ≤ 0 或时间已用完:剩下的直接进名单;但第一阶段的停止动作
       仍然全部发过。

    契约(评审 2026-12-26 定):本轮是快照,停的过程中新登记的不在
    本轮内;停止动作会被多轮重复调,必须幂等;等待动作必须回真布尔值,
    回 ``None`` 按没等到算;时限只约束等待阶段。

    用 ``time.monotonic()`` 计时。
    """
    with _lock:
        snapshot = list(_entries.items())
    snapshot.reverse()

    for name, (stop, _wait) in snapshot:
        if stop is None:
            continue
        try:
            stop()
        except Exception:
            logger.exception("后台件 %s 的停止动作抛了异常", name)

    unfinished = []
    waiters_left = sum(1 for _n, (_s, w) in snapshot if w is not None)
    deadline = time.monotonic() + timeout
    for name, (_stop, wait) in snapshot:
        if wait is None:
            continue
        left = deadline - time.monotonic()
        if timeout <= 0 or left <= 0:
            unfinished.append(name)
            waiters_left -= 1
            continue
        budget = left / waiters_left
        try:
            ok = wait(budget)
        except Exception:
            logger.exception("后台件 %s 的等待动作抛了异常", name)
            ok = False
        if not ok:
            unfinished.append(name)
        waiters_left -= 1
    return unfinished
