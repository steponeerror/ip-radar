"""守卫:#1151 — 测试进程的数据目录钉死在临时目录。

写入通道(facts-1151.md;#606 取证抓到过现行):单例 UpdateManager 的
worker 是 daemon 线程,测试结束后继续跑下载+重建,写的是 import 期冻结
的目录。backend/tests/conftest.py 顶部因此把 IP_RADAR_DATA_DIR 一律钉到
临时目录,环境给的值只在显式 IP_RADAR_ACCEPT_REAL_DATA=1 时的 import 期 /
收集期窗口被保留(card4 U1 起每测夹具随后仍隔离到当测临时目录,开关
不再能让测试体写到环境目录)。

用最小 pytest 子进程验证两支:子进程里 PYTHONPATH 指到仓里
backend/tests,`-p conftest` 把仓里这份 conftest 当插件加载(试过
cwd/--rootdir/--confcutdir 指法,临时测试文件在 tmp 下、祖先链不含
backend/tests,conftest 不会被正常发现机制加载;`-p conftest` 是唯一
能让子进程加载的就是仓里这份 conftest 的写法)。环境里故意设一个
不存在的 IP_RADAR_DATA_DIR,断言:缺省时子进程看到 ipradar-test-data-*
临时目录(或每测夹具的 data 子目录);显式接受时子进程仍看到当测临时
目录,环境原值不漏进测试进程。
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

_TESTS_DIR = Path(__file__).resolve().parent.parent
_PROBE_ENV_VALUE = "/nonexistent-1151-probe-dir"


def _run_probe_child(accept_real: bool) -> str:
    with tempfile.TemporaryDirectory(prefix="1151-guard-") as td:
        probe = Path(td) / "test_pin_probe.py"
        probe.write_text(
            "import os\n"
            "def test_probe():\n"
            "    print('PROBE:' + os.environ['IP_RADAR_DATA_DIR'])\n"
        )
        env = dict(os.environ)
        env["IP_RADAR_DATA_DIR"] = _PROBE_ENV_VALUE
        env["PYTHONPATH"] = os.pathsep.join(
            [str(_TESTS_DIR), str(_TESTS_DIR.parent)])  # backend/tests + backend/ipdb
        env.pop("IP_RADAR_ACCEPT_REAL_DATA", None)
        if accept_real:
            env["IP_RADAR_ACCEPT_REAL_DATA"] = "1"
        r = subprocess.run(
            [sys.executable, "-m", "pytest", str(probe),
             "-p", "conftest", "-p", "no:cacheprovider", "-q", "-s"],
            cwd=td, env=env, capture_output=True, text=True, timeout=300,
            check=False)
        assert r.returncode == 0, f"子进程 pytest 红:\n{r.stdout}\n{r.stderr}"
        for line in r.stdout.splitlines():
            if line.startswith("PROBE:"):
                return line[len("PROBE:"):]
        raise AssertionError(f"子进程未打印探针值:\n{r.stdout}\n{r.stderr}")


def test_default_pins_registry_to_temp_dir():
    """缺省(未设 IP_RADAR_ACCEPT_REAL_DATA):环境给的目录被覆盖。

    探针若加载不到 conftest,子进程看到的就是环境原值、本用例假绿——
    断言「不是环境原值」即同时钉死「conftest 确实接管了环境」。
    card4 U1 起每测夹具(_data_dir_per_test)把目录换成探针自己的 tmp
    下的 data 子目录(会话级兜底目录只剩 auth.db 兜底一职)。"""
    seen = _run_probe_child(accept_real=False)
    p = Path(seen)
    assert p.name == "data" and "pytest-of-" in str(p)  # 每测数据目录夹具的落点
    assert seen != _PROBE_ENV_VALUE


def test_accept_real_data_still_isolated_per_test():
    """显式 IP_RADAR_ACCEPT_REAL_DATA=1:每测夹具(card4 U1)仍把自己的
    数据目录给探针——每测隔离优先于 ambient 值(#1151 的「尊重环境值」
    旧语义由每测一个数据目录取代);与 test_default 同形正向断言落点,
    钉死环境原值不会漏进测试进程。"""
    seen = _run_probe_child(accept_real=True)
    p = Path(seen)
    assert p.name == "data" and "pytest-of-" in str(p)  # 每测数据目录夹具的落点
    assert seen != _PROBE_ENV_VALUE


def test_ambient_value_recorded():
    """conftest 把覆盖前的环境原值记进模块级常量(诊断用)。本测试进程
    走缺省分支,常量记录的是覆盖前的原值(环境没设时为 None),不等于
    覆盖后的现值(tmp 路径)即说明「记的是原值」这一行为存在。"""
    import conftest  # 同目录 backend/tests/conftest.py,pytest 已导入过
    assert conftest._AMBIENT_IP_RADAR_DATA_DIR != os.environ["IP_RADAR_DATA_DIR"]


def test_ambient_watched_only_when_accept_real_data(tmp_path, monkeypatch):
    """守卫清点面只盯 ambient 目录的两种口径(#1228):缺省(ambient 被
    覆盖为 tmp,本会话不写它)不盯——盯了会逮到上一个测试进程残留
    daemon 线程写它自己 tmp 的噪声,两个会话互踩假红;显式
    IP_RADAR_ACCEPT_REAL_DATA=1 时照旧盯。ambient 直接传参
    (#1228:改用 _watched_real_data_dirs 的 ambient 形参,不 patch
    私有名 _AMBIENT_IP_RADAR_DATA_DIR,patch 基线门 #557 只降不涨)。"""
    import conftest
    ambient = tmp_path / "some-other-session-tmp"
    ambient.mkdir()
    monkeypatch.delenv("IP_RADAR_ACCEPT_REAL_DATA", raising=False)
    assert ambient not in conftest._watched_real_data_dirs(str(ambient))
    monkeypatch.setenv("IP_RADAR_ACCEPT_REAL_DATA", "1")
    assert ambient in conftest._watched_real_data_dirs(str(ambient))
